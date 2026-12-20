use crate::RelayRuntimeGeneration;
use std::error::Error;
use std::io;
use std::net::SocketAddr;

use tokio::sync::oneshot;

use crate::{
    ControlRoleIdentityMaterial, ManagedSession, ManagedSessionRole, OrderlyShutdown,
    PreparedRelay, QUIC_CLOSE_FLUSH_DURATION, RelayAuthorizationAdapter, RelayConfig,
    SessionMaterial, ShutdownMode,
};

enum RelayRuntimeMode {
    Static,
    Managed {
        session: Box<ManagedSession>,
        adapter: Box<RelayAuthorizationAdapter>,
    },
}

/// One running Relay process.
///
/// The caller mints the runtime `generation`, so trace export can tag spans before the runtime
/// exists. Mint a fresh [`RelayRuntimeGeneration`] for every start and pass the same value to
/// [`crate::TraceRole::Relay`]. The runtime reports it to Endpoints, in logs and in metrics.
pub struct RelayRuntime {
    relay: PreparedRelay,
    shutdown: OrderlyShutdown,
    mode: RelayRuntimeMode,
}

impl RelayRuntime {
    pub async fn prepare(
        config: &RelayConfig,
        visitor_bind_addr: SocketAddr,
        tunnel_bind_addr: SocketAddr,
        generation: RelayRuntimeGeneration,
    ) -> Result<Self, Box<dyn Error>> {
        Self::prepare_listeners(
            config,
            vec![visitor_bind_addr],
            vec![tunnel_bind_addr],
            generation,
        )
        .await
    }

    /// Prepare all listeners from `config`, preserving implicit-default listener provenance.
    pub async fn prepare_configured(
        config: &RelayConfig,
        generation: RelayRuntimeGeneration,
    ) -> Result<Self, Box<dyn Error>> {
        Self::prepare_internal(config, None, None, generation).await
    }

    /// Prepare all listeners as one Relay runtime with shared admission and shutdown.
    /// Caller-supplied bind addresses are always treated as explicit.
    pub async fn prepare_listeners(
        config: &RelayConfig,
        visitor_bind_addrs: Vec<SocketAddr>,
        tunnel_bind_addrs: Vec<SocketAddr>,
        generation: RelayRuntimeGeneration,
    ) -> Result<Self, Box<dyn Error>> {
        Self::prepare_internal(
            config,
            Some((visitor_bind_addrs, tunnel_bind_addrs)),
            None,
            generation,
        )
        .await
    }

    /// Prepare the process runtime with an external consumed-route observer and explicit
    /// certificate lifetime/recovery policy. The returned controller uses these listeners.
    pub async fn prepare_listeners_with_acme(
        config: &RelayConfig,
        visitor_bind_addrs: Vec<SocketAddr>,
        tunnel_bind_addrs: Vec<SocketAddr>,
        options: crate::relay_certificate::RelayAcmeOptions,
        generation: RelayRuntimeGeneration,
    ) -> Result<Self, Box<dyn Error>> {
        Self::prepare_internal(
            config,
            Some((visitor_bind_addrs, tunnel_bind_addrs)),
            Some(options),
            generation,
        )
        .await
    }

    async fn prepare_internal(
        config: &RelayConfig,
        explicit_listeners: Option<(Vec<SocketAddr>, Vec<SocketAddr>)>,
        options: Option<crate::relay_certificate::RelayAcmeOptions>,
        generation: RelayRuntimeGeneration,
    ) -> Result<Self, Box<dyn Error>> {
        let session = if let Some(control) = config.control.as_ref() {
            let identity = config.identity.as_ref().ok_or_else(|| {
                io::Error::other("managed Relay admission requires Relay identity")
            })?;
            crate::private_permissions::warn_if_loose(
                "relay",
                crate::private_permissions::PrivatePath::IdentityKey,
                &identity.key_path,
            );
            let material = SessionMaterial {
                control_hostname: control.address.hostname().as_str().to_owned(),
                trust: control.trust.clone(),
                identity: ControlRoleIdentityMaterial::relay(identity.key_path.clone()),
            };
            let session = ManagedSession::new(
                control.address.clone(),
                ManagedSessionRole::Relay(generation),
                material,
            )?;
            if session.process_identity().as_bytes() != identity.identity.as_bytes() {
                return Err(Box::new(io::Error::other(format!(
                    "managed relay identity fingerprint changed from {} to {}; restart the process to use a new identity",
                    identity.identity,
                    session.process_identity()
                ))));
            }
            Some(Box::new(session))
        } else {
            None
        };

        let relay = match explicit_listeners {
            Some((visitor_bind_addrs, tunnel_bind_addrs)) => {
                PreparedRelay::bind_with_acme_options(
                    config,
                    visitor_bind_addrs,
                    tunnel_bind_addrs,
                    options,
                    generation,
                )
                .await?
            }
            None => {
                PreparedRelay::bind_configured_with_acme_options(config, options, generation)
                    .await?
            }
        };
        for address in relay.visitor_addrs()? {
            crate::runtime_log::relay_visitor_listener_ready(address);
        }
        for address in relay.tunnel_addrs()? {
            crate::runtime_log::relay_tunnel_listener_ready(address);
        }

        let mode = if let Some(session) = session {
            let adapter = relay
                .authorization_adapter()
                .expect("managed Relay preparation constructs an authorization adapter");
            RelayRuntimeMode::Managed {
                session,
                adapter: Box::new(adapter),
            }
        } else {
            RelayRuntimeMode::Static
        };

        Ok(Self {
            relay,
            shutdown: OrderlyShutdown::new(
                config.graceful_shutdown_duration,
                QUIC_CLOSE_FLUSH_DURATION,
            ),
            mode,
        })
    }

    pub fn visitor_addr(&self) -> io::Result<SocketAddr> {
        self.relay.visitor_addr()
    }

    pub fn tunnel_addr(&self) -> io::Result<SocketAddr> {
        self.relay.tunnel_addr()
    }

    pub fn visitor_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.relay.visitor_addrs()
    }

    pub fn tunnel_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.relay.tunnel_addrs()
    }

    pub fn readiness_addr(&self) -> Option<SocketAddr> {
        self.relay.readiness_addr()
    }

    /// Bound readiness probe addresses in configuration order. `readiness_addr` returns the first.
    pub fn readiness_addrs(&self) -> Vec<SocketAddr> {
        self.relay.readiness_addrs()
    }

    /// First bound metrics scrape address, if `metrics-listeners` bound at least one listener.
    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.relay.metrics_addr()
    }

    /// Bound metrics scrape addresses in configuration order, omitting any listener that failed to bind.
    pub fn metrics_addrs(&self) -> Vec<SocketAddr> {
        self.relay.metrics_addrs()
    }

    pub fn shutdown(&self) -> OrderlyShutdown {
        self.shutdown.clone()
    }

    pub fn certificate_controller(
        &self,
    ) -> Option<crate::relay_certificate::RelayCertificateController> {
        self.relay.certificate_controller()
    }

    /// Run as [`Self::run`] while applying config reloads from `requests`.
    ///
    /// `source` and `running` are the pinned config inputs and the config this runtime was
    /// prepared from. A Static Relay applies each candidate's `[[tunnel]]` list; a Managed Relay
    /// logs each request as ignored. Once shutdown starts, waiting requests are discarded and a
    /// reload already committing finishes.
    pub async fn run_with_reloads(
        self,
        requests: crate::ConfigReloadRequests,
        source: crate::RelayConfigSource,
        running: RelayConfig,
    ) -> io::Result<()> {
        let reloader = self.relay.config_reloader(source, running);
        let (stop_tx, stop_rx) = oneshot::channel();
        let reloads = tokio::spawn(reloader.serve(requests, self.shutdown.clone(), stop_rx));
        let result = self.run().await;
        let _ = stop_tx.send(());
        let _ = reloads.await;
        result
    }

    pub async fn run(self) -> io::Result<()> {
        let Self {
            mut relay,
            shutdown,
            mode,
        } = self;
        // Held until the whole runtime returns: a Managed Relay keeps its session and keeps
        // reporting after a drain completes, so scrapes must outlive the serving loop.
        let _metrics_endpoints = relay.take_metrics_endpoints();
        match mode {
            RelayRuntimeMode::Static => relay.run_with_shutdown(&shutdown).await,
            RelayRuntimeMode::Managed {
                mut session,
                mut adapter,
            } => run_managed(relay, shutdown, session.as_mut(), adapter.as_mut()).await,
        }
    }
}

async fn run_managed(
    relay: PreparedRelay,
    shutdown: OrderlyShutdown,
    session: &mut ManagedSession,
    adapter: &mut RelayAuthorizationAdapter,
) -> io::Result<()> {
    let (session_stop_tx, session_stop_rx) = oneshot::channel::<()>();
    let shutdown_for_session = shutdown.clone();
    let metrics = relay.metrics();
    let role = session.role();
    let session_runtime = async {
        let _ = session
            .run(
                adapter,
                |event| {
                    metrics.managed_session_event(&event);
                    async move {
                        crate::runtime_log::managed_session_event(role, &event);
                    }
                },
                async move {
                    tokio::select! {
                        biased;
                        _ = session_stop_rx => {}
                        _ = async {
                            match shutdown_for_session.wait_started().await {
                                ShutdownMode::Fast => {}
                                ShutdownMode::Graceful => shutdown_for_session.wait_for_fast().await,
                            }
                        } => {}
                    }
                },
            )
            .await;
    };
    let relay_runtime = relay.run_with_shutdown(&shutdown);
    coordinate_managed_relay(relay_runtime, session_runtime, &shutdown, session_stop_tx).await
}

async fn coordinate_managed_relay<RelayFuture, SessionFuture>(
    relay: RelayFuture,
    session: SessionFuture,
    shutdown: &OrderlyShutdown,
    session_stop: oneshot::Sender<()>,
) -> io::Result<()>
where
    RelayFuture: std::future::Future<Output = io::Result<()>>,
    SessionFuture: std::future::Future<Output = ()>,
{
    tokio::pin!(relay);
    tokio::pin!(session);

    let mut session_finished = false;
    let result = tokio::select! {
        relay_result = &mut relay => {
            // A completed Managed drain returns Ok before process shutdown: keep applying input
            // and reporting state until the process is terminated.
            if relay_result.is_ok() && shutdown.mode().is_none() {
                tokio::select! {
                    _ = shutdown.wait_started() => relay_result,
                    _ = &mut session => {
                        session_finished = true;
                        Err(io::Error::other("managed session stopped unexpectedly"))
                    }
                }
            } else {
                relay_result
            }
        }
        _ = &mut session => {
            session_finished = true;
            if matches!(shutdown.mode(), Some(ShutdownMode::Fast)) {
                relay.await
            } else {
                let original = io::Error::other("managed session stopped unexpectedly");
                let _ = shutdown.begin_fast();
                let _ = relay.await;
                Err(original)
            }
        }
    };
    if !session_finished {
        let _ = session_stop.send(());
        let _ = session.await;
    }
    result
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use tokio::sync::oneshot;

    use super::coordinate_managed_relay;
    use crate::OrderlyShutdown;

    #[tokio::test]
    async fn relay_failure_stops_and_awaits_managed_session_before_returning() {
        let shutdown = OrderlyShutdown::new(Duration::ZERO, Duration::ZERO);
        let (stop_tx, stop_rx) = oneshot::channel();
        let session_finished = Arc::new(AtomicBool::new(false));
        let observed_finished = Arc::clone(&session_finished);

        let result = coordinate_managed_relay(
            async { Err(io::Error::other("relay failed")) },
            async move {
                let _ = stop_rx.await;
                observed_finished.store(true, Ordering::SeqCst);
            },
            &shutdown,
            stop_tx,
        )
        .await;

        assert_eq!(result.unwrap_err().to_string(), "relay failed");
        assert!(session_finished.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn a_drained_relay_keeps_its_managed_session_until_process_shutdown() {
        let shutdown = OrderlyShutdown::new(Duration::ZERO, Duration::ZERO);
        let (stop_tx, stop_rx) = oneshot::channel();
        let session_finished = Arc::new(AtomicBool::new(false));
        let observed_finished = Arc::clone(&session_finished);
        let coordinated = tokio::spawn({
            let shutdown = shutdown.clone();
            async move {
                coordinate_managed_relay(
                    async { Ok(()) },
                    async move {
                        let _ = stop_rx.await;
                        observed_finished.store(true, Ordering::SeqCst);
                    },
                    &shutdown,
                    stop_tx,
                )
                .await
            }
        });

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !coordinated.is_finished(),
            "drain keeps the runtime and session alive"
        );
        assert!(!session_finished.load(Ordering::SeqCst));

        let _ = shutdown.begin_graceful();
        coordinated.await.unwrap().unwrap();
        assert!(session_finished.load(Ordering::SeqCst));
    }
}
