#[cfg(test)]
mod listener_tests;

pub(crate) mod admission;
mod authorization;
mod config_reload;
mod drain;
mod http_redirect;
#[cfg(test)]
mod http_redirect_tests;
mod managed_adapter;
mod readiness;
mod reaped_tasks;
pub(crate) mod shared_socket;
#[cfg(test)]
mod shared_socket_tests;
mod tunnel_pool;
pub(crate) mod tunnel_router;
mod visitor_listener;
pub(crate) mod visitor_quic;
#[cfg(test)]
mod visitor_quic_runtime_tests;
#[cfg(test)]
mod visitor_quic_tests;
mod visitor_stream;

pub use self::authorization::{AuthorizationSnapshot, RelayAuthorization};
pub(crate) use self::config_reload::RelayConfigReloader;
pub(crate) use self::http_redirect::HttpRedirectSettings;
pub use self::managed_adapter::RelayAuthorizationAdapter;
#[cfg(test)]
pub(crate) use self::visitor_listener::VISITOR_LISTENER_BACKLOG;
pub use crate::relay_admission::RelayAdmission;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use self::drain::RelayDrain;
use crate::metrics::{LabelValue as _, MetricsListener, RelayMetrics, TunnelRejectReason};
use crate::trace_export::TracedStage;
use crate::tunnel::{RelayRuntimeGeneration, RelayTunnel, RelayTunnelEvents, TunnelTiming};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tracing::Instrument as _;

use crate::{
    HANDSHAKE_TIMEOUT, RelayHostname,
    quic::with_handshake_timeout,
    runtime_log,
    shutdown::{OrderlyShutdown, ShutdownMode},
};

use self::admission::{AcceptBackoff, AdmissionLimit, RelayAdmissionLimits, RelayAdmissionPolicy};
/// Sizes the test-only per-limit admission counters in `capacity_benchmark`.
#[cfg(test)]
pub(crate) const ADMISSION_LIMIT_COUNT: usize = AdmissionLimit::ALL.len();
use self::http_redirect::{HttpRedirectLimits, HttpRedirectListeners};
use self::readiness::ReadinessGate;
use self::reaped_tasks::{ReapedTasks, RelayTaskKind};
use self::tunnel_router::{TunnelRegistrationOutcome, TunnelRouter};
use self::visitor_stream::VisitorIntake;

pub const QUIC_CLOSE_FLUSH_DURATION: Duration = Duration::from_millis(100);

/// Signals an unrecoverable Relay failure that must exit nonzero.
///
/// After an authorization commit begins, Core never restores revoked
/// authorization. Fatal local failures drop readiness and stop the runtime so
/// an external supervisor can restart into a clean Unready state.
#[derive(Clone, Debug, Default)]
pub(crate) struct FatalSignal {
    fired: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl FatalSignal {
    fn fire(&self) {
        self.fired.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    fn has_fired(&self) -> bool {
        self.fired.load(Ordering::SeqCst)
    }

    async fn wait(&self) {
        loop {
            let notified = self.notify.notified();
            if self.has_fired() {
                return;
            }
            notified.await;
        }
    }
}

pub struct RelayBindConfig {
    /// One to eight distinct Visitor TCP addresses, sharing all runtime limits.
    pub visitor_bind_addrs: Vec<SocketAddr>,
    /// One to eight distinct Tunnel UDP addresses, sharing authorization and pools.
    pub tunnel_connection_bind_addrs: Vec<SocketAddr>,
    /// Zero, or one to eight distinct probe-only TCP readiness listeners sharing one readiness state.
    pub readiness_bind_addrs: Vec<SocketAddr>,
    /// Zero, or one to eight distinct Prometheus scrape listeners. A bind failure logs and
    /// disables only that listener.
    pub metrics_bind_addrs: Vec<SocketAddr>,
    pub relay_hostname: RelayHostname,
    /// Shared authorization snapshot consulted by Public-hostname routing.
    /// Pass the same handle to the QUIC Endpoint-identity admission builder.
    pub authorization: RelayAuthorization,
    pub visitor_tls_config: Option<Arc<rustls::ServerConfig>>,
    pub quic_server_config: quinn::ServerConfig,
    pub admission: RelayAdmission,
}

pub struct Relay {
    visitor_listeners: Vec<TcpListener>,
    tunnel_endpoints: Vec<quinn::Endpoint>,
    readiness_probes: Vec<ReadinessProbe>,
    tunnel_router: TunnelRouter,
    visitor_intake: VisitorIntake,
    authorization_adapter: RelayAuthorizationAdapter,
    fatal: FatalSignal,
    admission_policy: RelayAdmissionPolicy,
    relay_hostname: RelayHostname,
    tunnel_events: RelayTunnelEvents,
    drain: RelayDrain,
    metrics: RelayMetrics,
    metrics_listeners: Vec<MetricsListener>,
    readiness_metric: AbortOnDrop,
    http_redirect: Option<HttpRedirectListeners>,
    _association_expiry: AbortOnDrop,
    #[cfg(test)]
    visitor_associations: Arc<visitor_quic::VisitorAssociations>,
}

/// Owns a background task that must not outlive its Relay, even when `run` never starts or
/// is cancelled.
struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);

impl AbortOnDrop {
    /// Abort and wait, so no write the task already started can land afterwards.
    async fn stop(mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
        }
    }
}

struct ReadinessProbe {
    bind_address: SocketAddr,
    gate: ReadinessGate,
    task: tokio::task::JoinHandle<()>,
}

enum NextRelayEvent<VisitorAccept, TunnelAccept> {
    Fatal,
    Shutdown,
    Visitor(VisitorAccept),
    Tunnel(TunnelAccept),
}

/// Which accept path `next_relay_event` polls first. The path that did not win the last
/// accept goes first next, so two continuously ready listeners alternate.
#[derive(Default)]
struct AcceptTurn {
    tunnel_first: bool,
}

/// Fatal, then shutdown, always win; the Visitor and Tunnel accepts share the rest fairly.
async fn next_relay_event<Fatal, Shutdown, VisitorAccept, TunnelAccept>(
    turn: &mut AcceptTurn,
    fatal: Fatal,
    shutdown: Shutdown,
    public_accept: VisitorAccept,
    tunnel_accept: TunnelAccept,
) -> NextRelayEvent<VisitorAccept::Output, TunnelAccept::Output>
where
    Fatal: Future<Output = ()>,
    Shutdown: Future<Output = ()>,
    VisitorAccept: Future,
    TunnelAccept: Future,
{
    let event = if turn.tunnel_first {
        tokio::select! {
            biased;
            _ = fatal => NextRelayEvent::Fatal,
            _ = shutdown => NextRelayEvent::Shutdown,
            incoming = tunnel_accept => NextRelayEvent::Tunnel(incoming),
            accept_result = public_accept => NextRelayEvent::Visitor(accept_result),
        }
    } else {
        tokio::select! {
            biased;
            _ = fatal => NextRelayEvent::Fatal,
            _ = shutdown => NextRelayEvent::Shutdown,
            accept_result = public_accept => NextRelayEvent::Visitor(accept_result),
            incoming = tunnel_accept => NextRelayEvent::Tunnel(incoming),
        }
    };
    match event {
        NextRelayEvent::Visitor(_) => turn.tunnel_first = true,
        NextRelayEvent::Tunnel(_) => turn.tunnel_first = false,
        NextRelayEvent::Fatal | NextRelayEvent::Shutdown => {}
    }
    event
}

impl ReadinessProbe {
    async fn bind(
        bind_addr: SocketAddr,
        gate: ReadinessGate,
        fatal: FatalSignal,
    ) -> io::Result<Self> {
        // Reserve the readiness port at startup. For managed admission, keep the
        // socket bound without listen() so probes stay Unready and no other
        // process can claim the port, then listen only after the first apply.
        let socket =
            crate::listener_socket::bind_tcp_socket(bind_addr, false).map_err(|source| {
                io::Error::new(
                    source.kind(),
                    format!("failed to bind readiness-listeners {bind_addr}: {source}"),
                )
            })?;
        let bind_address = socket
            .local_addr()?
            .as_socket()
            .ok_or_else(|| io::Error::other("readiness socket returned non-IP local address"))?;
        let task = if gate.is_ready() {
            let listener = crate::listener_socket::listen_tcp_socket(
                socket,
                crate::listener_socket::DEFAULT_TCP_BACKLOG,
            )
            .map_err(|source| {
                io::Error::new(
                    source.kind(),
                    format!("failed to listen on readiness-listeners {bind_address}: {source}"),
                )
            })?;
            tokio::spawn(async move {
                accept_readiness_connections(listener).await;
            })
        } else {
            let accept_gate = gate.clone();
            tokio::spawn(async move {
                accept_gate.wait_until_ready().await;
                match crate::listener_socket::listen_tcp_socket(
                    socket,
                    crate::listener_socket::DEFAULT_TCP_BACKLOG,
                ) {
                    Ok(listener) => {
                        // Emit gained only after listen succeeds so a failed
                        // listen cannot leave operators thinking readiness is up.
                        runtime_log::relay_readiness_gained(bind_address);
                        accept_readiness_connections(listener).await;
                    }
                    Err(error) => {
                        // Authorization already committed when mark_ready ran.
                        // Never restore revoked authorization: drop readiness
                        // intent and fail the process for supervisor restart.
                        runtime_log::emit(
                            runtime_log::EventLevel::Error,
                            &format!(
                                "failed to listen on relay readiness address {bind_address}: {error}"
                            ),
                        );
                        accept_gate.mark_not_ready();
                        fatal.fire();
                    }
                }
            })
        };
        Ok(Self {
            bind_address,
            gate,
            task,
        })
    }

    fn bind_address(&self) -> SocketAddr {
        self.bind_address
    }

    fn gate(&self) -> ReadinessGate {
        self.gate.clone()
    }

    async fn close(self) {
        self.task.abort();
        let _ = self.task.await;
    }
}

/// Mirror the readiness gate into `runewarp_relay_ready` until the Relay stops accepting.
async fn track_readiness(gate: ReadinessGate, metrics: RelayMetrics) {
    gate.watch(|ready| metrics.set_ready(ready)).await;
}

async fn accept_readiness_connections(listener: TcpListener) {
    while let Ok((stream, _)) = listener.accept().await {
        drop(stream);
    }
}

#[cfg(not(test))]
fn bind_visitor_socket(address: SocketAddr) -> io::Result<TcpListener> {
    visitor_listener::bind_visitor_listener(address)
}

#[cfg(not(test))]
fn bind_tunnel_socket(address: SocketAddr) -> io::Result<std::net::UdpSocket> {
    crate::listener_socket::bind_udp_socket(address)
}

#[cfg(test)]
type VisitorBindOverride = Arc<dyn Fn(SocketAddr) -> io::Result<TcpListener> + Send + Sync>;
#[cfg(test)]
type TunnelBindOverride = Arc<dyn Fn(SocketAddr) -> io::Result<std::net::UdpSocket> + Send + Sync>;

#[cfg(test)]
tokio::task_local! {
    static LISTENER_BIND_OVERRIDES: (VisitorBindOverride, TunnelBindOverride);
}

#[cfg(test)]
pub(crate) async fn with_listener_bind_overrides<F>(
    visitor_bind: impl Fn(SocketAddr) -> io::Result<TcpListener> + Send + Sync + 'static,
    tunnel_bind: impl Fn(SocketAddr) -> io::Result<std::net::UdpSocket> + Send + Sync + 'static,
    future: F,
) -> F::Output
where
    F: Future,
{
    LISTENER_BIND_OVERRIDES
        .scope((Arc::new(visitor_bind), Arc::new(tunnel_bind)), future)
        .await
}

#[cfg(test)]
fn bind_visitor_socket(address: SocketAddr) -> io::Result<TcpListener> {
    let custom = LISTENER_BIND_OVERRIDES
        .try_with(|(visitor, _)| visitor.clone())
        .ok();
    match custom {
        Some(bind) => bind(address),
        None => visitor_listener::bind_visitor_listener(address),
    }
}

#[cfg(test)]
fn bind_tunnel_socket(address: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let custom = LISTENER_BIND_OVERRIDES
        .try_with(|(_, tunnel)| tunnel.clone())
        .ok();
    match custom {
        Some(bind) => bind(address),
        None => crate::listener_socket::bind_udp_socket(address),
    }
}

impl Relay {
    /// Bind a Relay and prepare process descriptor capacity. On Unix this may raise the
    /// process-wide soft RLIMIT_NOFILE to the hard limit, then clamp Visitor admission to fit.
    /// Embedders must account for other socket/file owners in the same process.
    pub async fn bind(config: RelayBindConfig) -> io::Result<Self> {
        Self::bind_with_proxy(config, None, Vec::new()).await
    }

    /// Like `bind`, including its process-wide Unix fd-limit preparation, with Visitor PROXY v2 ingress.
    pub async fn bind_with_proxy(
        config: RelayBindConfig,
        visitor_proxy_protocol: Option<crate::ProxyProtocolVersion>,
        visitor_proxy_trusted_networks: Vec<crate::TrustedNetwork>,
    ) -> io::Result<Self> {
        Self::bind_with_proxy_and_certificate(
            config,
            visitor_proxy_protocol,
            visitor_proxy_trusted_networks,
            None,
            RelayRuntimeGeneration::generate(),
            None,
        )
        .await
    }

    pub(crate) async fn bind_with_proxy_and_certificate(
        config: RelayBindConfig,
        visitor_proxy_protocol: Option<crate::ProxyProtocolVersion>,
        visitor_proxy_trusted_networks: Vec<crate::TrustedNetwork>,
        certificate: Option<crate::relay_certificate::RelayCertificateController>,
        generation: RelayRuntimeGeneration,
        http_redirect: Option<HttpRedirectSettings>,
    ) -> io::Result<Self> {
        let visitor_targets = config
            .visitor_bind_addrs
            .iter()
            .copied()
            .map(crate::listener_socket::ListenerBindTarget::explicit)
            .collect();
        let tunnel_targets = config
            .tunnel_connection_bind_addrs
            .iter()
            .copied()
            .map(crate::listener_socket::ListenerBindTarget::explicit)
            .collect();
        Self::bind_with_listener_targets(
            config,
            visitor_targets,
            tunnel_targets,
            visitor_proxy_protocol,
            visitor_proxy_trusted_networks,
            certificate,
            generation,
            http_redirect,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn bind_with_listener_targets(
        config: RelayBindConfig,
        visitor_targets: Vec<crate::listener_socket::ListenerBindTarget>,
        tunnel_targets: Vec<crate::listener_socket::ListenerBindTarget>,
        visitor_proxy_protocol: Option<crate::ProxyProtocolVersion>,
        visitor_proxy_trusted_networks: Vec<crate::TrustedNetwork>,
        certificate: Option<crate::relay_certificate::RelayCertificateController>,
        generation: RelayRuntimeGeneration,
        http_redirect: Option<HttpRedirectSettings>,
    ) -> io::Result<Self> {
        let mut limits = RelayAdmissionLimits::default();
        let redirect_listeners = http_redirect
            .as_ref()
            .map_or(0, |settings| settings.bind_addrs.len());
        let redirect_connections = if http_redirect.is_some() {
            http_redirect::DEFAULT_MAX_CONNECTIONS
        } else {
            0
        };
        let effective = crate::fd_capacity::relay(
            crate::fd_capacity::RelaySockets {
                pending_visitors: limits.max_pending_visitors,
                pending_stream_opens: limits.max_pending_stream_opens,
                active_routed_streams: limits.max_active_routed_streams,
                http_redirect_connections: redirect_connections,
            },
            redirect_listeners,
        );
        limits.max_pending_visitors = effective.pending_visitors;
        limits.max_pending_stream_opens = effective.pending_stream_opens;
        limits.max_active_routed_streams = effective.active_routed_streams;
        let redirect_connections = effective.http_redirect_connections;
        Self::bind_with_admission_limits_and_proxy(
            config,
            visitor_targets,
            tunnel_targets,
            limits,
            visitor_proxy_protocol,
            visitor_proxy_trusted_networks,
            certificate,
            generation,
            http_redirect.map(|settings| {
                (
                    settings,
                    HttpRedirectLimits::with_max_connections(redirect_connections),
                )
            }),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn bind_with_admission_limits_and_proxy(
        config: RelayBindConfig,
        visitor_targets: Vec<crate::listener_socket::ListenerBindTarget>,
        tunnel_targets: Vec<crate::listener_socket::ListenerBindTarget>,
        admission_limits: RelayAdmissionLimits,
        visitor_proxy_protocol: Option<crate::ProxyProtocolVersion>,
        visitor_proxy_trusted_networks: Vec<crate::TrustedNetwork>,
        certificate: Option<crate::relay_certificate::RelayCertificateController>,
        generation: RelayRuntimeGeneration,
        http_redirect: Option<(HttpRedirectSettings, HttpRedirectLimits)>,
    ) -> io::Result<Self> {
        if config.admission == RelayAdmission::Static
            && config.authorization.current_tunnel_count() == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "relay bind requires at least one configured Tunnel",
            ));
        }
        let admission_policy = RelayAdmissionPolicy::new(admission_limits);
        let metrics = RelayMetrics::new(
            generation,
            config.admission == RelayAdmission::Managed,
            admission_policy.metrics_gauges(),
        );
        let tunnel_router = TunnelRouter::from_authorization_with_admission(
            config.authorization,
            admission_policy.tunnel_connections(),
            metrics.clone(),
        )?;
        let redirect_proxy = (
            visitor_proxy_protocol,
            visitor_proxy_trusted_networks.clone(),
        );
        let visitor_intake = VisitorIntake::new_with_proxy(
            config.relay_hostname.clone(),
            tunnel_router.clone(),
            config.visitor_tls_config.clone(),
            admission_policy.clone(),
            visitor_proxy_protocol,
            visitor_proxy_trusted_networks,
        )?
        .with_certificate(certificate.clone());
        crate::config::validate_bind_addresses("visitor-listeners", &config.visitor_bind_addrs)
            .and_then(|()| {
                crate::config::validate_bind_addresses(
                    "tunnel-listeners",
                    &config.tunnel_connection_bind_addrs,
                )
            })
            .and_then(|()| {
                if config.readiness_bind_addrs.is_empty() {
                    Ok(())
                } else {
                    crate::config::validate_bind_addresses(
                        "readiness-listeners",
                        &config.readiness_bind_addrs,
                    )
                }
            })
            .and_then(|()| {
                if config.metrics_bind_addrs.is_empty() {
                    Ok(())
                } else {
                    crate::config::validate_bind_addresses(
                        "metrics-listeners",
                        &config.metrics_bind_addrs,
                    )
                }
            })
            .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
        // Bind everything before starting readiness or accepting any work. Dropping these
        // collections on an error releases every earlier socket reservation.
        let visitor_listeners = crate::listener_socket::bind_listeners_with(
            "visitor-listeners",
            &visitor_targets,
            bind_visitor_socket,
        )?;
        let tunnel_sockets = crate::listener_socket::bind_listeners_with(
            "tunnel-listeners",
            &tunnel_targets,
            bind_tunnel_socket,
        )?;
        let http_redirect = match http_redirect {
            Some((settings, limits)) => Some(
                HttpRedirectListeners::bind(
                    settings,
                    limits,
                    config.relay_hostname.clone(),
                    config.admission == RelayAdmission::Managed,
                    tunnel_router.clone(),
                    metrics.clone(),
                    redirect_proxy.0,
                    redirect_proxy.1,
                )
                .await?,
            ),
            None => None,
        };
        // Static Relays never publish a replacement hint; only the Managed adapter does.
        // Mint and announce once before readiness can emit from its background task.
        let tunnel_events = RelayTunnelEvents::new(generation);
        runtime_log::relay_runtime_started(tunnel_events.relay_generation());
        let initially_ready = config.admission == RelayAdmission::Static;
        let fatal = FatalSignal::default();
        // One gate drives every optional readiness probe and the readiness metric alike.
        let readiness_gate = ReadinessGate::with_certificate(
            initially_ready,
            certificate
                .as_ref()
                .map(crate::relay_certificate::RelayCertificateController::readiness),
        );
        let mut readiness_probes = Vec::with_capacity(config.readiness_bind_addrs.len());
        for bind_addr in config.readiness_bind_addrs {
            match ReadinessProbe::bind(bind_addr, readiness_gate.clone(), fatal.clone()).await {
                Ok(probe) => readiness_probes.push(probe),
                Err(error) => {
                    for probe in readiness_probes {
                        probe.close().await;
                    }
                    return Err(error);
                }
            }
        }
        // No QUIC driver starts until every TCP, UDP and readiness bind succeeded.
        let quic_server_config =
            tunnel_server_config(config.quic_server_config, &admission_policy.limits());
        // One key per start, shared by every socket's demux and Quinn.
        let connection_ids = shared_socket::RelayConnectionIds::generate();
        // One association table, shared by every socket that carries Visitor QUIC.
        let visitor_associations = visitor_quic::VisitorAssociations::new(
            tunnel_router.clone(),
            admission_policy.limits().visitor_associations,
        );
        let mut tunnel_endpoints = Vec::new();
        for socket in tunnel_sockets {
            // Every Tunnel listener carries Visitor QUIC too until Visitor QUIC can listen
            // elsewhere.
            match shared_socket::tunnel_endpoint(
                socket,
                shared_socket::SocketRole::Shared,
                &connection_ids,
                &config.relay_hostname,
                &visitor_associations,
                quic_server_config.clone(),
            ) {
                Ok(endpoint) => tunnel_endpoints.push(endpoint),
                Err(error) => {
                    for probe in readiness_probes {
                        probe.close().await;
                    }
                    return Err(error);
                }
            }
        }
        for readiness_probe in &readiness_probes {
            runtime_log::relay_readiness_listener_enabled(readiness_probe.bind_address());
            if readiness_probe.gate().is_ready() {
                runtime_log::relay_readiness_gained(readiness_probe.bind_address());
            }
        }
        tunnel_router.set_readiness(readiness_gate.clone());
        let readiness_metric = AbortOnDrop(Some(tokio::spawn(track_readiness(
            readiness_gate,
            metrics.clone(),
        ))));
        if let Some(certificate) = certificate.as_ref() {
            certificate.attach_metrics(metrics.clone());
        }
        // Last, so no other bind failure can leave a scrape listener behind. Never fatal:
        // each metrics listener binds independently and a failure disables only that listener.
        let mut metrics_listeners = Vec::new();
        for bind_addr in config.metrics_bind_addrs {
            if let Some(listener) = MetricsListener::bind_ipv6_only(
                "relay",
                "metrics-listeners",
                bind_addr,
                metrics.collector(),
            )
            .await
            {
                metrics_listeners.push(listener);
            }
        }
        let association_expiry = AbortOnDrop(Some(tokio::spawn(
            Arc::clone(&visitor_associations).run_expiry(),
        )));
        let drain = RelayDrain::new();
        let authorization_adapter = RelayAuthorizationAdapter::new(
            config.relay_hostname.clone(),
            tunnel_router.clone(),
            tunnel_events.clone(),
            drain.clone(),
        );

        Ok(Self {
            visitor_listeners,
            tunnel_endpoints,
            readiness_probes,
            tunnel_router,
            visitor_intake,
            authorization_adapter,
            fatal,
            admission_policy,
            relay_hostname: config.relay_hostname,
            tunnel_events,
            drain,
            metrics,
            metrics_listeners,
            readiness_metric,
            http_redirect,
            _association_expiry: association_expiry,
            #[cfg(test)]
            visitor_associations,
        })
    }

    pub fn visitor_addr(&self) -> io::Result<SocketAddr> {
        self.visitor_listeners[0].local_addr()
    }

    pub fn tunnel_addr(&self) -> io::Result<SocketAddr> {
        self.tunnel_endpoints[0].local_addr()
    }

    /// Bound Visitor addresses in configuration order. `visitor_addr` returns the first.
    pub fn visitor_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.visitor_listeners
            .iter()
            .map(TcpListener::local_addr)
            .collect()
    }

    /// Bound Tunnel addresses in configuration order. `tunnel_addr` returns the first.
    pub fn tunnel_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.tunnel_endpoints
            .iter()
            .map(quinn::Endpoint::local_addr)
            .collect()
    }

    pub fn readiness_addr(&self) -> Option<SocketAddr> {
        self.readiness_probes
            .first()
            .map(ReadinessProbe::bind_address)
    }

    /// Bound readiness addresses in configuration order. `readiness_addr` returns the first.
    pub fn readiness_addrs(&self) -> Vec<SocketAddr> {
        self.readiness_probes
            .iter()
            .map(ReadinessProbe::bind_address)
            .collect()
    }

    /// Bound HTTP redirect addresses in configuration order; empty when redirects are off.
    pub fn http_redirect_addrs(&self) -> Vec<SocketAddr> {
        self.http_redirect
            .as_ref()
            .map(HttpRedirectListeners::local_addrs)
            .unwrap_or_default()
    }

    /// First bound scrape address, or `None` when metrics are off or every bind failed.
    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_listeners
            .first()
            .map(MetricsListener::local_addr)
    }

    /// Bound scrape addresses in configuration order, omitting any listener that failed to bind.
    pub fn metrics_addrs(&self) -> Vec<SocketAddr> {
        self.metrics_listeners
            .iter()
            .map(MetricsListener::local_addr)
            .collect()
    }

    pub(crate) fn metrics(&self) -> RelayMetrics {
        self.metrics.clone()
    }

    /// Move the scrape listeners to a caller that outlives `run`, such as a Managed runtime
    /// that keeps reporting after a drain completes.
    pub(crate) fn take_metrics_endpoints(&mut self) -> Vec<MetricsListener> {
        std::mem::take(&mut self.metrics_listeners)
    }

    /// Shared Managed-session role adapter for atomic authorization applies.
    pub fn authorization_adapter(&self) -> RelayAuthorizationAdapter {
        self.authorization_adapter.clone()
    }

    /// Config reloads for this Relay, applied through the same Authorization commit.
    pub(crate) fn config_reloader(
        &self,
        managed: bool,
        source: crate::RelayConfigSource,
        running: crate::RelayConfig,
        certificate: Option<Arc<crate::tls_material::SwappableCertificate>>,
    ) -> RelayConfigReloader {
        RelayConfigReloader::new(
            self.tunnel_router.clone(),
            self.metrics.clone(),
            managed,
            source,
            running,
            certificate,
        )
    }

    pub async fn run(self) -> io::Result<()> {
        let shutdown = OrderlyShutdown::new(Duration::ZERO, QUIC_CLOSE_FLUSH_DURATION);
        self.run_with_shutdown(&shutdown).await
    }

    pub async fn run_until_shutdown<Shutdown>(self, shutdown_signal: Shutdown) -> io::Result<()>
    where
        Shutdown: Future<Output = ShutdownMode> + Send + 'static,
    {
        let shutdown = OrderlyShutdown::new(Duration::from_secs(60), QUIC_CLOSE_FLUSH_DURATION);
        let runtime = self.run_with_shutdown(&shutdown);
        tokio::pin!(runtime);
        tokio::pin!(shutdown_signal);
        tokio::select! {
            result = &mut runtime => result,
            mode = &mut shutdown_signal => {
                match mode {
                    ShutdownMode::Graceful => { let _ = shutdown.begin_graceful(); }
                    ShutdownMode::Fast => { let _ = shutdown.begin_fast(); }
                }
                runtime.await
            }
        }
    }

    /// Serve until `shutdown` completes, or until a Managed drain completes.
    ///
    /// Drain runs the same bounded graceful path as process shutdown, starting when Control
    /// requests it, then returns `Ok` without the process exiting. Process shutdown during a drain
    /// joins it under the drain's original deadline; Fast still escalates.
    pub async fn run_with_shutdown(self, shutdown: &OrderlyShutdown) -> io::Result<()> {
        let local = OrderlyShutdown::new(
            shutdown.graceful_shutdown_duration(),
            shutdown.quic_close_flush_duration(),
        );
        let drain = self.drain.clone();
        let follow = async {
            let mode = tokio::select! {
                mode = shutdown.wait_started() => mode,
                () = drain.wait() => {
                    runtime_log::relay_drain_started();
                    ShutdownMode::Graceful
                }
            };
            match mode {
                ShutdownMode::Fast => {
                    let _ = local.begin_fast();
                }
                ShutdownMode::Graceful => {
                    let _ = local.begin_graceful();
                    shutdown.wait_for_fast().await;
                    let _ = local.begin_fast();
                }
            }
            std::future::pending::<()>().await;
        };
        tokio::select! {
            biased;
            result = self.serve(&local) => result,
            () = follow => unreachable!("shutdown following never completes"),
        }
    }

    async fn serve(self, shutdown: &OrderlyShutdown) -> io::Result<()> {
        let Self {
            visitor_listeners,
            tunnel_endpoints,
            readiness_probes,
            tunnel_router,
            visitor_intake,
            authorization_adapter: _,
            fatal,
            admission_policy,
            relay_hostname,
            tunnel_events,
            drain: _,
            metrics,
            metrics_listeners,
            readiness_metric,
            http_redirect,
            _association_expiry,
            #[cfg(test)]
                visitor_associations: _,
        } = self;
        // Redirects never gate drain: the task stops accepting as soon as shutdown or drain
        // starts, and anything still running is aborted when the Relay stops.
        let http_redirect = AbortOnDrop(http_redirect.map(|listeners| {
            let shutdown = shutdown.clone();
            tokio::spawn(listeners.serve(shutdown))
        }));
        let mut public_cursor = 0;
        let mut tunnel_cursor = 0;
        let mut tunnel_accepts: Vec<std::pin::Pin<Box<quinn::Accept<'_>>>> = tunnel_endpoints
            .iter()
            .map(|endpoint| Box::pin(endpoint.accept()))
            .collect();
        let mut accept_backoff = AcceptBackoff::default();
        let mut accept_turn = AcceptTurn::default();
        let mut public_accept_not_before = None;
        let mut handshakes = ReapedTasks::new(RelayTaskKind::TunnelHandshake);
        let mut visitor_intakes = ReapedTasks::new(RelayTaskKind::VisitorIntake);
        let mut terminal_error = None;
        loop {
            match next_relay_event(
                &mut accept_turn,
                async {
                    fatal.wait().await;
                },
                async {
                    let _ = shutdown.wait_started().await;
                },
                accept_public_connections(
                    &visitor_listeners,
                    &mut public_cursor,
                    public_accept_not_before,
                ),
                poll_tunnel_connections(&tunnel_endpoints, &mut tunnel_accepts, &mut tunnel_cursor),
            )
            .await
            {
                NextRelayEvent::Fatal => {
                    terminal_error = Some(io::Error::other(
                        "unrecoverable relay failure after authorization commit",
                    ));
                    let _ = shutdown.begin_fast();
                    break;
                }
                NextRelayEvent::Shutdown => break,
                NextRelayEvent::Visitor(accept_result) => {
                    let mut current = Some(accept_result);
                    let mut drained = 0usize;
                    while let Some(result) = current.take() {
                        match process_public_accept(
                            result,
                            &mut accept_backoff,
                            &admission_policy,
                            &visitor_intake,
                            shutdown.clone(),
                            &mut visitor_intakes,
                            tunnel_events.relay_generation(),
                        ) {
                            Ok(not_before) => {
                                public_accept_not_before = not_before;
                                if not_before.is_some() {
                                    break;
                                }
                            }
                            Err(error) => {
                                terminal_error = Some(error);
                                let _ = shutdown.begin_fast();
                                break;
                            }
                        }
                        drained += 1;
                        if drained >= 32 || fatal.has_fired() || shutdown.mode().is_some() {
                            break;
                        }
                        current =
                            try_accept_public_connection(&visitor_listeners, &mut public_cursor);
                    }
                    if terminal_error.is_some() {
                        break;
                    }
                }
                NextRelayEvent::Tunnel(incoming) => {
                    let Some(incoming) = incoming else {
                        let _ = shutdown.begin_fast();
                        break;
                    };

                    let context = match crate::relay_connection_log::ConnectionLogContext::allocate(
                        tunnel_events.relay_generation(),
                    ) {
                        Ok(context) => context,
                        Err(error) => {
                            incoming.refuse();
                            terminal_error = Some(error);
                            let _ = shutdown.begin_fast();
                            break;
                        }
                    };
                    crate::relay_connection_log::CONNECTION_LOG.sync_scope(context, || {
                        admit_tunnel_handshake(
                            &admission_policy,
                            tunnel_router.clone(),
                            incoming,
                            &mut handshakes,
                            relay_hostname.clone(),
                            tunnel_events.clone(),
                            metrics.clone(),
                        )
                    });
                }
            }
        }

        let mode = shutdown
            .mode()
            .expect("shutdown must be started before the relay leaves the accept loop");
        tunnel_router.stop_accepting_new_work();
        readiness_metric.stop().await;
        metrics.set_ready(false);
        metrics.set_draining();
        for readiness_probe in readiness_probes {
            runtime_log::relay_readiness_lost(readiness_probe.bind_address());
            readiness_probe.close().await;
        }
        drop(visitor_listeners);
        drop(tunnel_accepts);
        drop(tunnel_endpoints);
        // A handshake cut short by shutdown records no outcome of its own.
        for _ in 0..handshakes.abort_and_join().await {
            metrics.tunnel_connection_rejected(TunnelRejectReason::Shutdown);
        }

        if mode == ShutdownMode::Graceful && shutdown.graceful_shutdown_duration() > Duration::ZERO
        {
            tokio::select! {
                _ = async {
                    tokio::join!(
                        tunnel_router.shutdown_connections(shutdown.graceful_shutdown_duration()),
                        tunnel_router.wait_quiescent(),
                    );
                } => {}
                _ = tokio::time::sleep(shutdown.graceful_shutdown_duration()) => {
                    if tunnel_router.has_outstanding_visitor_work() {
                        runtime_log::relay_graceful_shutdown_deadline_expired(
                            tunnel_router.active_connection_count().await,
                        );
                    }
                }
                _ = shutdown.wait_for_fast() => {}
            }
        }

        let active_connections = tunnel_router.active_connection_count().await;
        runtime_log::relay_orderly_shutdown_closing_tunnel_connections(mode, active_connections);
        let _ = tunnel_router.close_all(b"graceful shutdown").await;
        visitor_intakes.abort_and_join().await;
        tokio::time::sleep(shutdown.quic_close_flush_duration()).await;
        http_redirect.stop().await;
        // Scrapes stay available through the whole drain.
        drop(metrics_listeners);
        terminal_error.map_or(Ok(()), Err)
    }
}

/// Quinn drops new connection attempts while its pending-Incoming queue is full. Holding
/// that queue to the handshake budget bounds each Tunnel endpoint's work ahead of admission.
fn tunnel_server_config(
    mut config: quinn::ServerConfig,
    limits: &RelayAdmissionLimits,
) -> quinn::ServerConfig {
    config.max_incoming(limits.max_pending_handshakes);
    config
}

fn poll_public_listeners(
    listeners: &[TcpListener],
    cursor: &mut usize,
    cx: &mut std::task::Context<'_>,
) -> std::task::Poll<io::Result<(tokio::net::TcpStream, SocketAddr)>> {
    for offset in 0..listeners.len() {
        let index = (*cursor + offset) % listeners.len();
        if let std::task::Poll::Ready(result) = listeners[index].poll_accept(cx) {
            *cursor = (index + 1) % listeners.len();
            return std::task::Poll::Ready(result);
        }
    }
    std::task::Poll::Pending
}

fn try_accept_public_connection(
    listeners: &[TcpListener],
    cursor: &mut usize,
) -> Option<io::Result<(tokio::net::TcpStream, SocketAddr)>> {
    use futures_util::FutureExt as _;
    std::future::poll_fn(|cx| poll_public_listeners(listeners, cursor, cx)).now_or_never()
}

// Poll every listener without spawning accept tasks or buffering accepted work ahead
// of admission. Rotate after each accept so a busy address cannot starve its siblings.
async fn accept_public_connections(
    listeners: &[TcpListener],
    cursor: &mut usize,
    not_before: Option<tokio::time::Instant>,
) -> io::Result<(tokio::net::TcpStream, SocketAddr)> {
    wait_before_public_accept(not_before).await;
    std::future::poll_fn(|cx| poll_public_listeners(listeners, cursor, cx)).await
}

async fn poll_tunnel_connections<'a>(
    endpoints: &'a [quinn::Endpoint],
    accepts: &mut [std::pin::Pin<Box<quinn::Accept<'a>>>],
    cursor: &mut usize,
) -> Option<quinn::Incoming> {
    // Keep Quinn's Accept futures pinned across Visitor accepts so each Visitor
    // does not reallocate and re-register Notify waiters on every Tunnel endpoint.
    std::future::poll_fn(|cx| {
        for offset in 0..accepts.len() {
            let index = (*cursor + offset) % accepts.len();
            if let std::task::Poll::Ready(incoming) = accepts[index].as_mut().poll(cx) {
                accepts[index] = Box::pin(endpoints[index].accept());
                *cursor = (index + 1) % accepts.len();
                return std::task::Poll::Ready(incoming);
            }
        }
        std::task::Poll::Pending
    })
    .await
}

async fn wait_before_public_accept(not_before: Option<tokio::time::Instant>) {
    if let Some(not_before) = not_before {
        tokio::time::sleep_until(not_before).await;
    }
}

fn process_public_accept(
    accept_result: io::Result<(tokio::net::TcpStream, SocketAddr)>,
    accept_backoff: &mut AcceptBackoff,
    admission_policy: &RelayAdmissionPolicy,
    visitor_intake: &VisitorIntake,
    shutdown: OrderlyShutdown,
    visitor_intakes: &mut ReapedTasks,
    generation: RelayRuntimeGeneration,
) -> io::Result<Option<tokio::time::Instant>> {
    match accept_result {
        Ok((visitor_stream, _peer_address)) => {
            #[cfg(test)]
            crate::burst_diagnostic::accepted(_peer_address.port());
            #[cfg(feature = "latency-probes")]
            crate::latency_probes::record(
                _peer_address.port(),
                crate::latency_probes::Stage::RelayAccepted,
            );
            if accept_backoff.on_success() {
                runtime_log::relay_visitor_listener_accept_recovered();
            }
            let context = crate::relay_connection_log::ConnectionLogContext::allocate(generation)?;
            crate::relay_connection_log::CONNECTION_LOG.sync_scope(context, || {
                visitor_intake.accept_scoped(visitor_stream, shutdown, visitor_intakes);
            });
            Ok(None)
        }
        Err(error) => {
            let Some(delay) = accept_backoff.on_error(&error) else {
                return Err(error);
            };
            if admission_policy.should_log_public_accept_retry() {
                runtime_log::relay_visitor_listener_accept_retry(&error, delay);
            }
            Ok(Some(tokio::time::Instant::now() + delay))
        }
    }
}

fn admit_tunnel_handshake(
    admission_policy: &RelayAdmissionPolicy,
    tunnel_router: TunnelRouter,
    incoming: quinn::Incoming,
    handshakes: &mut ReapedTasks,
    relay_hostname: RelayHostname,
    tunnel_events: RelayTunnelEvents,
    metrics: RelayMetrics,
) {
    let handshake = handshake_span();
    let handshake_permit = match admission_policy.try_admit_handshake() {
        Ok(permit) => permit,
        Err(rejection) => {
            incoming.refuse();
            metrics.tunnel_connection_rejected(TunnelRejectReason::HandshakeFailed);
            handshake
                .span()
                .in_scope(|| admission_policy.report_saturation(rejection));
            handshake.fail(TunnelRejectReason::HandshakeFailed.as_str());
            return;
        }
    };
    handshake
        .span()
        .in_scope(|| admission_policy.report_recovery(&[AdmissionLimit::Handshakes]));
    let admission_policy = admission_policy.clone();
    handshakes.spawn(async move {
        // Quinn's connection driver adopts the current span and lives as long as the
        // connection, so accept outside the span, which ends at registration.
        let connecting = incoming.accept();
        let span = handshake.span().clone();
        let outcome = register_tunnel_connection(
            tunnel_router,
            connecting,
            handshake_permit,
            admission_policy,
            relay_hostname,
            tunnel_events,
            metrics,
        )
        .instrument(span)
        .await;
        // Unauthorized, pool-full and shutdown rejections are expected, not Relay failures.
        if outcome == TunnelRejectReason::HandshakeFailed.as_str() {
            handshake.fail(outcome);
        } else {
            handshake.finish(outcome);
        }
    });
}

/// Root span for one Tunnel connection handshake, ending at registration or rejection.
fn handshake_span() -> TracedStage {
    let span = tracing::info_span!(
        target: crate::trace_export::TARGET,
        parent: None,
        "tunnel_connection.handshake",
        runewarp.outcome = tracing::field::Empty,
        "runewarp.relay_generation" = tracing::field::Empty,
    );
    if !span.is_disabled()
        && let Some(context) = crate::relay_connection_log::current()
    {
        span.record(
            "runewarp.relay_generation",
            tracing::field::display(context.generation),
        );
    }
    TracedStage::new(span)
}

async fn register_tunnel_connection(
    tunnel_router: TunnelRouter,
    connecting: Result<quinn::Connecting, quinn::ConnectionError>,
    handshake_permit: tokio::sync::OwnedSemaphorePermit,
    admission_policy: RelayAdmissionPolicy,
    relay_hostname: RelayHostname,
    tunnel_events: RelayTunnelEvents,
    metrics: RelayMetrics,
) -> &'static str {
    let connecting = match connecting {
        Ok(connecting) => connecting,
        Err(error) => {
            metrics.tunnel_connection_rejected(TunnelRejectReason::HandshakeFailed);
            report_tunnel_handshake_failure(&admission_policy, &tunnel_handshake_failure(&error));
            return TunnelRejectReason::HandshakeFailed.as_str();
        }
    };
    let handshake = async {
        let connection = with_handshake_timeout(
            async {
                connecting.await.map_err(|error| {
                    // The pinned-identity verifier refuses unknown Endpoints with access_denied.
                    let reason = if crate::quic::is_tls_access_denied(&error) {
                        TunnelRejectReason::Unauthorized
                    } else {
                        TunnelRejectReason::HandshakeFailed
                    };
                    (reason, tunnel_handshake_failure(&error))
                })
            },
            HANDSHAKE_TIMEOUT,
            || {
                (
                    TunnelRejectReason::HandshakeFailed,
                    "tunnel handshake timed out".to_owned(),
                )
            },
        )
        .await?;
        // Establishment through the Endpoint's control stream has its own deadline.
        RelayTunnel::establish_with(
            connection,
            relay_hostname,
            tunnel_events,
            TunnelTiming::default(),
            admission_policy.limits().association_contexts,
        )
        .await
        .map(Arc::new)
        .map_err(|error| (TunnelRejectReason::HandshakeFailed, error.to_string()))
    }
    .await;
    drop(handshake_permit);
    match handshake {
        Ok(connection) => {
            if admission_policy.take_tunnel_handshake_failure_recovered() {
                runtime_log::relay_admission_recovered("quic-handshake-failure");
            }
            let rejected = match tunnel_router.register(connection).await {
                TunnelRegistrationOutcome::Rejected(rejection) => {
                    admission_policy.report_saturation(rejection);
                    TunnelRejectReason::PoolFull
                }
                TunnelRegistrationOutcome::Registered => {
                    admission_policy.report_recovery(&[
                        AdmissionLimit::TunnelConnectionsGlobal,
                        AdmissionLimit::TunnelConnectionsPerTunnel,
                        AdmissionLimit::TunnelConnectionsPerIdentity,
                    ]);
                    return "accepted";
                }
                TunnelRegistrationOutcome::Closed => TunnelRejectReason::Shutdown,
                TunnelRegistrationOutcome::Unmapped => TunnelRejectReason::Unauthorized,
            };
            metrics.tunnel_connection_rejected(rejected);
            rejected.as_str()
        }
        Err((reason, error)) => {
            metrics.tunnel_connection_rejected(reason);
            report_tunnel_handshake_failure(&admission_policy, &error);
            reason.as_str()
        }
    }
}

/// The cause a Relay logs for a failed Tunnel handshake.
fn tunnel_handshake_failure(error: &quinn::ConnectionError) -> String {
    if crate::quic::is_key_exchange_policy_failure(error) {
        format!("Endpoint {}", crate::crypto::HYBRID_KEY_EXCHANGE_REQUIRED)
    } else {
        error.to_string()
    }
}

fn report_tunnel_handshake_failure(admission_policy: &RelayAdmissionPolicy, error: &str) {
    if admission_policy.should_log_tunnel_handshake_failure() {
        runtime_log::relay_tunnel_connection_failed(error);
    }
}

#[cfg(test)]
mod tests {
    use std::future::ready;
    use std::time::Duration;

    use super::{
        AcceptTurn, FatalSignal, NextRelayEvent, QUIC_CLOSE_FLUSH_DURATION, ReapedTasks,
        RelayAdmissionLimits, RelayAdmissionPolicy, RelayHostname, RelayRuntimeGeneration,
        RelayTaskKind, RelayTunnelEvents, TunnelRouter, admit_tunnel_handshake, next_relay_event,
        wait_before_public_accept,
    };
    use crate::metrics::test_support::sample;
    use crate::shutdown::{OrderlyShutdown, ShutdownMode, ShutdownTransition};

    #[tokio::test]
    async fn shutdown_wins_when_accepts_are_also_ready() {
        let mut turn = AcceptTurn::default();
        for _ in 0..2 {
            let event = next_relay_event(
                &mut turn,
                std::future::pending::<()>(),
                ready(()),
                ready("visitor"),
                ready("tunnel"),
            )
            .await;
            assert!(matches!(event, NextRelayEvent::Shutdown));
            // A Visitor accept hands the next turn to the Tunnel listener.
            let accepted = next_relay_event(
                &mut turn,
                std::future::pending::<()>(),
                std::future::pending::<()>(),
                ready("visitor"),
                std::future::pending::<&str>(),
            )
            .await;
            assert!(matches!(accepted, NextRelayEvent::Visitor("visitor")));
        }
    }

    #[tokio::test]
    async fn fatal_wins_over_shutdown_and_accepts() {
        let fatal = FatalSignal::default();
        fatal.fire();
        let mut turn = AcceptTurn::default();
        for _ in 0..2 {
            let event = next_relay_event(
                &mut turn,
                fatal.wait(),
                ready(()),
                ready("visitor"),
                ready("tunnel"),
            )
            .await;
            assert!(matches!(event, NextRelayEvent::Fatal));
            // A Visitor accept hands the next turn to the Tunnel listener.
            let accepted = next_relay_event(
                &mut turn,
                std::future::pending::<()>(),
                std::future::pending::<()>(),
                ready("visitor"),
                std::future::pending::<&str>(),
            )
            .await;
            assert!(matches!(accepted, NextRelayEvent::Visitor("visitor")));
        }
    }

    #[tokio::test]
    async fn tunnel_accepts_progress_while_both_listeners_stay_ready() {
        let mut turn = AcceptTurn::default();
        let mut accepted = Vec::new();
        for _ in 0..6 {
            match next_relay_event(
                &mut turn,
                std::future::pending::<()>(),
                std::future::pending::<()>(),
                ready("visitor"),
                ready("tunnel"),
            )
            .await
            {
                NextRelayEvent::Visitor(listener) | NextRelayEvent::Tunnel(listener) => {
                    accepted.push(listener);
                }
                NextRelayEvent::Fatal | NextRelayEvent::Shutdown => {
                    panic!("only accepts are ready")
                }
            }
        }

        assert_eq!(
            accepted,
            [
                "visitor", "tunnel", "visitor", "tunnel", "visitor", "tunnel"
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn tunnel_events_do_not_restart_public_accept_backoff() {
        let not_before = tokio::time::Instant::now() + Duration::from_millis(10);
        let event = next_relay_event(
            &mut AcceptTurn::default(),
            std::future::pending::<()>(),
            std::future::pending::<()>(),
            wait_before_public_accept(Some(not_before)),
            ready(()),
        )
        .await;
        assert!(matches!(event, NextRelayEvent::Tunnel(())));

        tokio::time::advance(Duration::from_millis(9)).await;
        let retry = tokio::spawn(wait_before_public_accept(Some(not_before)));
        tokio::task::yield_now().await;
        assert!(!retry.is_finished());

        tokio::time::advance(Duration::from_millis(1)).await;
        retry
            .await
            .expect("retry wait should finish at original deadline");
    }

    #[tokio::test]
    async fn sequential_failed_handshakes_leave_bounded_handshake_task_storage()
    -> Result<(), Box<dyn std::error::Error>> {
        use rustls::pki_types::pem::PemObject as _;

        let hostname = RelayHostname::try_from("tunnel.example.test").expect("literal hostname");
        let cert = rcgen::generate_simple_self_signed(vec![hostname.to_string()])?;
        let relay_endpoint = quinn::Endpoint::server(
            crate::tunnel::test_support::test_relay_tunnel_config(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())
                    .into(),
                &[],
            )?,
            "127.0.0.1:0".parse()?,
        )?;
        let relay_addr = relay_endpoint.local_addr()?;
        // An empty root store rejects the Relay certificate, so every handshake fails.
        let identity = crate::generate_endpoint_identity()?;
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
        client.set_default_client_config(crate::make_endpoint_tunnel_h3_config(
            rustls::RootCertStore::empty(),
            rustls::pki_types::CertificateDer::pem_slice_iter(identity.certificate_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()?,
            rustls::pki_types::PrivateKeyDer::from_pem_slice(identity.private_key_pem.as_bytes())?,
        )?);
        let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits::for_test());
        let router = TunnelRouter::single(vec![
            crate::PublicHostname::try_from("app.example.test").expect("literal hostname"),
        ])?;
        let metrics = router.metrics();
        let events = RelayTunnelEvents::new(RelayRuntimeGeneration::generate());
        let mut handshakes = ReapedTasks::new(RelayTaskKind::TunnelHandshake);
        tokio::time::timeout(Duration::from_secs(20), async {
            for attempt in 1..=50_u32 {
                let connecting = client.connect(relay_addr, hostname.as_str())?;
                let incoming = relay_endpoint
                    .accept()
                    .await
                    .ok_or("relay endpoint closed")?;
                admit_tunnel_handshake(
                    &policy,
                    router.clone(),
                    incoming,
                    &mut handshakes,
                    hostname.clone(),
                    events.clone(),
                    metrics.clone(),
                );
                assert!(connecting.await.is_err(), "handshake should fail");
                let series =
                    r#"runewarp_relay_tunnel_connections_rejected_total{reason="handshake_failed"}"#;
                while sample(&metrics.render(), series) != Some(f64::from(attempt)) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                assert!(
                    handshakes.len() <= 2,
                    "stored handshake tasks: {}",
                    handshakes.len()
                );
            }
            Ok::<_, Box<dyn std::error::Error>>(())
        })
        .await
        .map_err(|_| "failed handshakes should finish")?
    }

    #[tokio::test]
    async fn handshake_refused_at_the_admission_limit_sets_error_status()
    -> Result<(), Box<dyn std::error::Error>> {
        if !crate::trace_export::test_support::isolated(
            module_path!(),
            "handshake_refused_at_the_admission_limit_sets_error_status",
        ) {
            return Ok(());
        }
        use crate::trace_export::test_support::{CapturedSpans, attribute};
        let captured = CapturedSpans::new(1.0);
        let _trace = captured.set_default();
        let hostname = RelayHostname::try_from("tunnel.example.test").expect("literal hostname");
        let cert = rcgen::generate_simple_self_signed(vec![hostname.to_string()])?;
        let relay_endpoint = quinn::Endpoint::server(
            crate::tunnel::test_support::test_relay_tunnel_config(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())
                    .into(),
                &[],
            )?,
            "127.0.0.1:0".parse()?,
        )?;
        let relay_addr = relay_endpoint.local_addr()?;
        let client = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone())?;
        let client_config =
            quinn::ClientConfig::with_root_certificates(std::sync::Arc::new(roots))?;
        // No handshake budget, so the Relay refuses the connection before the handshake.
        let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits {
            max_pending_handshakes: 0,
            ..RelayAdmissionLimits::for_test()
        });
        let router = TunnelRouter::single(vec![
            crate::PublicHostname::try_from("app.example.test").expect("literal hostname"),
        ])?;
        let metrics = router.metrics();
        let mut handshakes = ReapedTasks::new(RelayTaskKind::TunnelHandshake);
        let connecting = client.connect_with(client_config, relay_addr, hostname.as_str())?;
        let incoming = tokio::time::timeout(Duration::from_secs(5), relay_endpoint.accept())
            .await?
            .ok_or("relay endpoint closed")?;
        admit_tunnel_handshake(
            &policy,
            router,
            incoming,
            &mut handshakes,
            hostname,
            RelayTunnelEvents::new(RelayRuntimeGeneration::generate()),
            metrics,
        );
        drop(connecting);

        let span = captured
            .span("tunnel_connection.handshake")
            .ok_or("handshake span")?;
        assert_eq!(
            attribute(&span, crate::trace_export::OUTCOME).as_deref(),
            Some("handshake_failed")
        );
        assert_eq!(span.status, opentelemetry::trace::Status::error(""));
        Ok(())
    }

    #[test]
    fn tunnel_endpoints_queue_at_most_the_handshake_budget()
    -> Result<(), Box<dyn std::error::Error>> {
        let cert = rcgen::generate_simple_self_signed(vec!["tunnel.example.test".to_owned()])?;
        let config = super::tunnel_server_config(
            crate::tunnel::test_support::test_relay_tunnel_config(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())
                    .into(),
                &[],
            )?,
            &RelayAdmissionLimits::default(),
        );

        // Quinn exposes the limit only through Debug.
        assert!(
            format!("{config:?}").contains("max_incoming: 256"),
            "{config:?}"
        );
        Ok(())
    }

    #[test]
    fn orderly_shutdown_starts_and_escalates() {
        let shutdown = OrderlyShutdown::new(Duration::from_secs(60), QUIC_CLOSE_FLUSH_DURATION);

        assert_eq!(
            shutdown.begin_graceful(),
            ShutdownTransition::Started(ShutdownMode::Graceful)
        );
        assert_eq!(shutdown.begin_fast(), ShutdownTransition::EscalatedToFast);
    }
}
