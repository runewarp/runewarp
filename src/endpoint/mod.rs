mod acme_hostnames;
mod address_controller;
mod address_worker;
mod assignment_convergence;
mod config_reload;
pub(crate) mod connect;
pub(crate) mod dial;
pub(crate) mod forwarding;
pub(crate) mod links;
mod managed_adapter;
pub(crate) mod peer;
mod service;
mod stream_limits;
mod termination_tls;
mod tunnel_attempt;
mod tunnel_stream;

pub(crate) use acme_hostnames::{
    AcmeTlsConfigs, EndpointAcmeRuntimes, acme_directory_client_config, prepare_acme_hostnames,
};
#[cfg(test)]
pub(crate) use address_controller::MAX_ADDRESS_WORKERS;
pub(crate) use address_controller::StaticRelays;
pub use address_controller::{
    AddressController, AddressControllerShutdown, AddressControllerView, AddressWorkerControl,
    AddressWorkerFactory, MaintenanceIntent,
};
pub(crate) use address_worker::run_address_worker_with_reconnect_policy;
pub use address_worker::{
    AddressWorkerBackoff, AddressWorkerDial, AddressWorkerHooks, FixedBackoff,
    SilentAddressWorkerHooks, run_address_worker,
};
#[cfg(test)]
pub(crate) use address_worker::{
    connected_session_until, production_address_worker_factory, wait_for_retry_delay,
    wait_for_shutdown,
};
pub use assignment_convergence::EndpointAssignmentConvergence;
pub(crate) use config_reload::EndpointConfigReloader;
pub use managed_adapter::EndpointAssignmentAdapter;
pub(crate) use tunnel_attempt::display_relay_address;
pub use tunnel_attempt::{
    EndpointTunnelAttempt, TunnelAttemptFailure, TunnelAttemptOutcome, TunnelConnectionEnd,
    TunnelConnectionRun,
};

use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use crate::tunnel::{
    EndpointTunnel, EndpointTunnelStream, RelayRuntimeGeneration, ReplacementHint, TunnelError,
    UnconfirmedDrain, WithdrawalOutcome,
};
use tokio::sync::watch;

pub(crate) use self::stream_limits::{EndpointStreamBudget, EndpointStreamLimits};
pub(crate) use self::termination_tls::TerminationTlsConfigs;
use self::tunnel_stream::TunnelConnectionStreamHandler;
use crate::{
    EndpointTlsMode, HANDSHAKE_TIMEOUT, ServiceConfig,
    quic::with_handshake_timeout,
    shutdown::{OrderlyShutdown, ShutdownMode},
};

pub use crate::config::endpoint::{
    EndpointConfigResolutionDefaults, EndpointConfigResolutionError, EndpointRuntimeArgs,
    SelectedEndpointConfig, resolve_endpoint_config_from_cli, resolve_selected_endpoint_config,
    select_endpoint_config,
};
pub(crate) use service::{
    LiveServices, MISSING_SERVICE_CERTIFICATE_MESSAGE, MISSING_SERVICE_CERTIFICATE_REASON,
    ServicesSnapshot, WILDCARD_ACME_MESSAGE, WILDCARD_ACME_REASON, load_service_certificate,
    validate_services,
};

#[derive(Clone)]
pub struct EndpointConnectConfig {
    pub local_bind_addr: SocketAddr,
    pub relay_addr: SocketAddr,
    pub server_name: String,
    pub backend_address: String,
    pub quic_client_config: quinn::ClientConfig,
}

#[derive(Clone)]
pub(crate) struct RoutedEndpointConnectConfig {
    pub(crate) local_bind_addr: SocketAddr,
    pub(crate) relay_addr: SocketAddr,
    pub(crate) server_name: String,
    pub(crate) services: LiveServices,
    pub(crate) quic_client_config: quinn::ClientConfig,
    pub(crate) stream_budget: Arc<EndpointStreamBudget>,
    /// A candidate attempt requires the Relay to report this runtime generation.
    pub(crate) expected_generation: Option<RelayRuntimeGeneration>,
}

enum EndpointRouteMode {
    CatchAll {
        backend_address: String,
    },
    Routed {
        services: LiveServices,
        stream_budget: Arc<EndpointStreamBudget>,
    },
}

pub struct Endpoint {
    endpoint: quinn::Endpoint,
    connection: EndpointTunnel,
    tunnel_stream_handler: TunnelConnectionStreamHandler,
    /// Where this connection calls and hosts peers, and the Relay address it was dialed for.
    forwarding: Option<(Arc<forwarding::Forwarding>, crate::RelayAddress)>,
}

#[derive(Debug)]
pub enum EndpointConnectError {
    Bind(io::Error),
    Connect(quinn::ConnectError),
    Handshake(quinn::ConnectionError),
    Tunnel(TunnelError),
}

impl fmt::Display for EndpointConnectError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bind(_) => formatter.write_str("failed to bind the QUIC socket"),
            Self::Connect(_) => formatter.write_str("failed to start the QUIC connection"),
            Self::Handshake(error) if crate::quic::is_key_exchange_policy_failure(error) => {
                write!(
                    formatter,
                    "Relay {}",
                    crate::crypto::HYBRID_KEY_EXCHANGE_REQUIRED
                )
            }
            Self::Handshake(_) => formatter.write_str("QUIC handshake failed"),
            Self::Tunnel(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for EndpointConnectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Bind(error) => Some(error),
            Self::Connect(error) => Some(error),
            Self::Handshake(error) => Some(error),
            Self::Tunnel(error) => Some(error),
        }
    }
}

impl EndpointConnectError {
    pub fn is_unauthorized_endpoint_identity(&self) -> bool {
        match self {
            Self::Handshake(error) => is_tls_access_denied(error),
            Self::Tunnel(error) => error.is_unauthorized_endpoint_identity(),
            _ => false,
        }
    }
}

pub(crate) use crate::quic::is_tls_access_denied;

/// Closes an owned `quinn::Endpoint` when dropped unless explicitly disarmed on success.
///
/// Used so losing raced handshakes and failed setup attempts close their QUIC socket promptly.
struct ClosingEndpointGuard(Option<quinn::Endpoint>);

impl ClosingEndpointGuard {
    fn new(endpoint: quinn::Endpoint) -> Self {
        Self(Some(endpoint))
    }

    fn disarm(mut self) -> Option<quinn::Endpoint> {
        self.0.take()
    }
}

impl Drop for ClosingEndpointGuard {
    fn drop(&mut self) {
        if let Some(endpoint) = self.0.take() {
            endpoint.close(quinn::VarInt::from_u32(0), b"");
        }
    }
}

impl Endpoint {
    pub async fn connect(config: EndpointConnectConfig) -> Result<Self, EndpointConnectError> {
        Self::connect_internal(
            config.local_bind_addr,
            config.relay_addr,
            config.server_name,
            config.quic_client_config,
            EndpointRouteMode::CatchAll {
                backend_address: config.backend_address,
            },
            None,
        )
        .await
    }

    pub(crate) async fn connect_with_services(
        config: RoutedEndpointConnectConfig,
    ) -> Result<Self, EndpointConnectError> {
        Self::connect_internal(
            config.local_bind_addr,
            config.relay_addr,
            config.server_name,
            config.quic_client_config,
            EndpointRouteMode::Routed {
                services: config.services,
                stream_budget: config.stream_budget,
            },
            config.expected_generation,
        )
        .await
    }

    /// Perform only the QUIC/TLS handshake on an already-bound family-specific UDP socket.
    ///
    /// Dropping the returned future before completion closes and drops the underlying
    /// `quinn::Endpoint`. Callers apply the handshake timeout or overall race budget.
    pub(crate) async fn handshake_quic_with_socket(
        socket: std::net::UdpSocket,
        relay_addr: SocketAddr,
        server_name: &str,
        quic_client_config: quinn::ClientConfig,
    ) -> Result<(quinn::Endpoint, quinn::Connection), EndpointConnectError> {
        // The drivers outlive the `endpoint.tunnel_connect` span, so they must not adopt it.
        let (endpoint_guard, connecting) = crate::trace_export::outside_spans(|| {
            let runtime = quinn::default_runtime().ok_or_else(|| {
                EndpointConnectError::Bind(io::Error::other("no async runtime found"))
            })?;
            let mut endpoint =
                quinn::Endpoint::new(quinn::EndpointConfig::default(), None, socket, runtime)
                    .map_err(EndpointConnectError::Bind)?;
            endpoint.set_default_client_config(quic_client_config);
            let connecting = endpoint
                .connect(relay_addr, server_name)
                .map_err(EndpointConnectError::Connect);
            match connecting {
                Ok(connecting) => Ok((ClosingEndpointGuard::new(endpoint), connecting)),
                Err(error) => {
                    endpoint.close(quinn::VarInt::from_u32(0), b"");
                    Err(error)
                }
            }
        })?;

        let connection = connecting.await.map_err(EndpointConnectError::Handshake)?;
        // Quinn resolves `Connecting` as soon as the client completes its TLS side, before the
        // Relay verifies the Endpoint's mTLS certificate and sends `HANDSHAKE_DONE`. Wait for peer
        // confirmation (or connection close, such as TLS `access_denied`) within the race budget
        // so a fast rejecting Relay cannot win over an authorized alternative.
        wait_for_peer_handshake_confirmation(&connection)
            .await
            .map_err(EndpointConnectError::Handshake)?;
        let endpoint = endpoint_guard
            .disarm()
            .expect("endpoint guard is armed until handshake completes");
        Ok((endpoint, connection))
    }

    /// Run the WebTransport session and the Tunnel control-stream gate on an
    /// already-handshaked QUIC connection.
    pub(crate) async fn establish_routed_tunnel(
        endpoint: quinn::Endpoint,
        connection: quinn::Connection,
        hostname: &crate::RelayHostname,
        services: LiveServices,
        stream_budget: Arc<EndpointStreamBudget>,
        expected_generation: Option<RelayRuntimeGeneration>,
        forwarding: Option<(Arc<forwarding::Forwarding>, crate::RelayAddress)>,
    ) -> Result<Self, EndpointConnectError> {
        let endpoint_guard = ClosingEndpointGuard::new(endpoint);
        // Without peers a connection hosts Visitors only.
        let offer = forwarding.as_ref().map_or(
            crate::tunnel::Availability {
                visitor: true,
                peer: false,
            },
            |(forwarding, _)| forwarding.offer(),
        );
        let connection = EndpointTunnel::establish_with_budget_observer(
            connection,
            hostname,
            stream_budget.semaphore(),
            {
                let stream_budget = stream_budget.clone();
                Arc::new(move |available| {
                    if available {
                        stream_budget.note_recovery();
                    } else {
                        stream_budget.note_saturation();
                    }
                })
            },
            stream_budget.metrics().credit_gauges(),
            offer,
            expected_generation,
        )
        .await
        .map_err(EndpointConnectError::Tunnel)?;
        let tunnel_stream_handler =
            TunnelConnectionStreamHandler::new(services, stream_budget.limits())
                .with_metrics(stream_budget.metrics().clone());

        let endpoint = endpoint_guard
            .disarm()
            .expect("endpoint guard is armed until tunnel establishment completes");
        Ok(Self {
            endpoint,
            connection,
            tunnel_stream_handler,
            forwarding,
        })
    }

    async fn connect_internal(
        local_bind_addr: SocketAddr,
        relay_addr: SocketAddr,
        server_name: String,
        quic_client_config: quinn::ClientConfig,
        route_mode: EndpointRouteMode,
        expected_generation: Option<RelayRuntimeGeneration>,
    ) -> Result<Self, EndpointConnectError> {
        let hostname = crate::RelayHostname::try_from(server_name.as_str()).map_err(|_| {
            EndpointConnectError::Connect(quinn::ConnectError::InvalidServerName(
                server_name.clone(),
            ))
        })?;
        if local_bind_addr.is_ipv6() != relay_addr.is_ipv6() {
            return Err(EndpointConnectError::Bind(io::Error::new(
                io::ErrorKind::InvalidInput,
                "local bind address and Relay address must use the same IP address family",
            )));
        }
        let socket =
            dial::bind_explicit_udp_socket(local_bind_addr).map_err(EndpointConnectError::Bind)?;
        let (endpoint, connection) = with_handshake_timeout(
            Self::handshake_quic_with_socket(socket, relay_addr, &server_name, quic_client_config),
            HANDSHAKE_TIMEOUT,
            || EndpointConnectError::Handshake(quinn::ConnectionError::TimedOut),
        )
        .await?;
        let (services, stream_budget) = services_for_route_mode(route_mode);
        Self::establish_routed_tunnel(
            endpoint,
            connection,
            &hostname,
            services,
            stream_budget,
            expected_generation,
            None,
        )
        .await
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Generation of the Relay runtime this connection reached.
    pub fn relay_generation(&self) -> crate::tunnel::RelayRuntimeGeneration {
        self.connection.relay_generation()
    }

    /// Replacement hint the address worker may act on for this connection.
    pub fn replacement_hint(&self) -> watch::Receiver<ReplacementHint> {
        self.connection.replacement_hint()
    }

    /// Run until the connection closes.
    pub async fn run(self) -> Result<(), quinn::ConnectionError> {
        let never = OrderlyShutdown::new(
            std::time::Duration::ZERO,
            crate::relay::QUIC_CLOSE_FLUSH_DURATION,
        );
        self.run_with_shutdown(&never).await.map(|_| ())
    }

    /// Run until `shutdown_signal`, then close at once in either mode.
    pub async fn run_until_shutdown<Shutdown>(
        self,
        shutdown_signal: Shutdown,
    ) -> Result<(), quinn::ConnectionError>
    where
        Shutdown: Future<Output = ShutdownMode> + Send + 'static,
    {
        let shutdown = OrderlyShutdown::new(
            std::time::Duration::from_secs(0),
            crate::relay::QUIC_CLOSE_FLUSH_DURATION,
        );
        let shutdown_trigger = shutdown.clone();
        tokio::spawn(async move {
            match shutdown_signal.await {
                ShutdownMode::Graceful => {
                    let _ = shutdown_trigger.begin_graceful();
                }
                ShutdownMode::Fast => {
                    let _ = shutdown_trigger.begin_fast();
                }
            }
        });
        // A zero graceful duration never withdraws, so there is no outcome to report.
        self.run_with_shutdown(&shutdown).await.map(|_| ())
    }

    /// Run until the connection closes or `shutdown` starts.
    ///
    /// Fast shutdown, or Graceful with a zero duration, closes at once and returns `None`.
    /// Graceful withdraws this connection from placement while continuing to accept Visitors the
    /// Relay committed first, and returns the withdrawal outcome. The shared graceful deadline
    /// or a later Fast escalation closes the connection with an unconfirmed drain.
    pub async fn run_with_shutdown(
        mut self,
        shutdown: &OrderlyShutdown,
    ) -> Result<Option<WithdrawalOutcome>, quinn::ConnectionError> {
        let handler = &self.tunnel_stream_handler;
        let on_visitor = |connection: &EndpointTunnel, stream| {
            spawn_stream_handler(handler, connection, stream);
        };
        match self.forwarding.take() {
            Some((forwarding, address)) => {
                forwarding
                    .run(address, &mut self.connection, shutdown, on_visitor)
                    .await
            }
            None => run_tunnel(&mut self.connection, shutdown, on_visitor).await,
        }
    }
}

/// Run one Tunnel connection as [`EndpointClient::run_with_shutdown`] describes, giving each
/// Visitor the Relay places on it to `on_visitor`.
pub(crate) async fn run_tunnel(
    connection: &mut EndpointTunnel,
    shutdown: &OrderlyShutdown,
    mut on_visitor: impl FnMut(&EndpointTunnel, EndpointTunnelStream),
) -> Result<Option<WithdrawalOutcome>, quinn::ConnectionError> {
    // A candidate starts offering credit only once it runs, which joining decides.
    connection.release_credit();
    let closed = connection.closed();
    tokio::pin!(closed);
    let mut accepting = true;
    let mut withdrawal = None;
    loop {
        let withdrawing = withdrawal.is_some();
        let outcome = tokio::select! {
            biased;
            // The withdrawal observes connection loss itself, so only its result counts.
            outcome = async {
                withdrawal.as_mut().expect("withdrawal started").await
            }, if withdrawing => outcome,
            _ = shutdown.wait_for_fast(), if withdrawing => {
                WithdrawalOutcome::Unconfirmed(UnconfirmedDrain::FastShutdown)
            }
            _ = async {
                match shutdown.graceful_deadline() {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            }, if withdrawing => WithdrawalOutcome::Unconfirmed(UnconfirmedDrain::Deadline),
            mode = shutdown.wait_started(), if !withdrawing => {
                if mode == ShutdownMode::Graceful
                    && !shutdown.graceful_shutdown_duration().is_zero()
                {
                    withdrawal = Some(Box::pin(connection.withdrawal()));
                    continue;
                }
                crate::runtime_log::endpoint_graceful_shutdown_closing_tunnel_connection();
                connection.close();
                tokio::time::sleep(shutdown.quic_close_flush_duration()).await;
                return Ok(None);
            }
            error = &mut closed, if !withdrawing => return Err(error),
            stream = connection.accept_tunnel_stream(), if accepting => {
                match stream {
                    Some(stream) => on_visitor(connection, stream),
                    None => accepting = false,
                }
                continue;
            }
        };
        // A `204` already received stays confirmed even if Fast or the deadline wins while
        // local Visitor leases drain.
        let outcome = if connection.withdrawal_confirmed() {
            WithdrawalOutcome::Confirmed
        } else {
            outcome
        };
        connection.close();
        tokio::time::sleep(shutdown.quic_close_flush_duration()).await;
        return Ok(Some(outcome));
    }
}

fn spawn_stream_handler(
    handler: &TunnelConnectionStreamHandler,
    connection: &EndpointTunnel,
    stream: EndpointTunnelStream,
) {
    #[cfg(test)]
    crate::burst_diagnostic::ENDPOINT_STREAMS_ACCEPTED
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tunnel_stream_handler = handler.clone();
    // Start at accept, so the span includes the wait for the handler task to run.
    let trace = tunnel_stream::endpoint_visitor_span();
    let connection_closed = connection.closed();
    tokio::spawn(async move {
        let connection_closed = async move {
            connection_closed.await;
        };
        let _ = tunnel_stream_handler
            .handle_traced(stream, trace, connection_closed)
            .await;
    });
}

/// Wait until the peer confirms the QUIC handshake (`HANDSHAKE_DONE`) or closes the connection.
async fn wait_for_peer_handshake_confirmation(
    connection: &quinn::Connection,
) -> Result<(), quinn::ConnectionError> {
    if connection.stats().frame_rx.handshake_done > 0 {
        return Ok(());
    }
    let closed = connection.closed();
    tokio::pin!(closed);
    let mut poll = tokio::time::interval(std::time::Duration::from_millis(5));
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if connection.stats().frame_rx.handshake_done > 0 {
            return Ok(());
        }
        tokio::select! {
            biased;
            error = &mut closed => return Err(error),
            _ = poll.tick() => {}
        }
    }
}

fn services_for_route_mode(
    route_mode: EndpointRouteMode,
) -> (LiveServices, Arc<EndpointStreamBudget>) {
    match route_mode {
        EndpointRouteMode::CatchAll { backend_address } => (
            LiveServices::new(ServicesSnapshot::new(
                vec![ServiceConfig {
                    name: "svc-0".to_owned(),
                    public_hostnames: None,
                    backend_address,
                    tls_mode: EndpointTlsMode::Passthrough,
                    proxy_protocol: None,
                    certificate: None,
                }],
                TerminationTlsConfigs::empty(),
            )),
            Arc::new(EndpointStreamBudget::new(EndpointStreamLimits::default())),
        ),
        EndpointRouteMode::Routed {
            services,
            stream_budget,
        } => (services, stream_budget),
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;

    use rcgen::generate_simple_self_signed;
    use rustls::RootCertStore;
    use rustls::pki_types::pem::Error as PemError;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::time::timeout;

    use super::{Endpoint, EndpointConnectConfig};
    use crate::tls_material::{certificate_chain_from_pem, private_key_from_pem};
    use crate::tunnel::test_support::test_relay_tunnel_config;
    use crate::{
        GeneratedEndpointIdentity, generate_endpoint_identity, make_endpoint_tunnel_h3_config,
    };

    #[tokio::test]
    async fn handshake_errors_detect_unauthorized_endpoint_identity() -> io::Result<()> {
        let authorized_endpoint_identity = generate_test_endpoint_identity()?;
        let unauthorized_endpoint_identity = generate_test_endpoint_identity()?;
        let (certificate, private_key) = make_self_signed_cert("tunnel.example.test")?;
        let relay_endpoint = quinn::Endpoint::server(
            test_relay_tunnel_config(
                vec![certificate.clone()],
                private_key_from_der(&private_key),
                std::slice::from_ref(&authorized_endpoint_identity.endpoint_identity),
            )
            .map_err(io::Error::other)?,
            localhost(0),
        )
        .map_err(io::Error::other)?;

        let endpoint_config = EndpointConnectConfig {
            local_bind_addr: localhost(0),
            relay_addr: relay_endpoint.local_addr()?,
            server_name: "tunnel.example.test".to_owned(),
            backend_address: "127.0.0.1:443".to_owned(),
            quic_client_config: make_endpoint_tunnel_h3_config(
                root_store_with(&certificate)?,
                endpoint_certificate_chain(&unauthorized_endpoint_identity)?,
                endpoint_private_key(&unauthorized_endpoint_identity)?,
            )
            .map_err(io::Error::other)?,
        };

        let accept_task = tokio::spawn(async move {
            let incoming = timeout(Duration::from_secs(1), relay_endpoint.accept())
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "accept timed out"))?
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "relay QUIC socket closed")
                })?;
            let _ = timeout(Duration::from_secs(1), incoming)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "handshake timed out"))?;
            Ok::<(), io::Error>(())
        });

        match Endpoint::connect(endpoint_config).await {
            Err(error) => {
                assert!(error.is_unauthorized_endpoint_identity(), "{error:?}");
            }
            Ok(endpoint) => {
                let run_error = timeout(Duration::from_secs(1), endpoint.run())
                    .await
                    .map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::TimedOut,
                            "unauthorized connection should close quickly",
                        )
                    })?
                    .expect_err("unauthorized connection should not stay open");
                assert!(
                    run_error
                        .to_string()
                        .contains("ApplicationVerificationFailure")
                );
            }
        }
        accept_task.await.map_err(|join_error| {
            io::Error::other(format!("accept task failed: {join_error}"))
        })??;
        Ok(())
    }

    /// A Relay peer and a routed Endpoint sharing `budget`; a `candidate` Endpoint requires the
    /// Relay's generation.
    async fn pair(
        budget: Arc<super::EndpointStreamBudget>,
        candidate: bool,
    ) -> (crate::tunnel::RelayTunnel, Endpoint) {
        pair_with_backend(budget, candidate, "127.0.0.1:9").await
    }

    async fn pair_with_backend(
        budget: Arc<super::EndpointStreamBudget>,
        candidate: bool,
        backend_address: &str,
    ) -> (crate::tunnel::RelayTunnel, Endpoint) {
        let generation = crate::tunnel::RelayRuntimeGeneration::generate();
        let identity = generate_test_endpoint_identity().unwrap();
        let (certificate, private_key) = make_self_signed_cert("tunnel.example.test").unwrap();
        let endpoint = quinn::Endpoint::server(
            test_relay_tunnel_config(
                vec![certificate.clone()],
                private_key_from_der(&private_key),
                std::slice::from_ref(&identity.endpoint_identity),
            )
            .unwrap(),
            localhost(0),
        )
        .unwrap();
        let config = super::RoutedEndpointConnectConfig {
            local_bind_addr: localhost(0),
            relay_addr: endpoint.local_addr().unwrap(),
            server_name: "tunnel.example.test".to_owned(),
            services: super::LiveServices::new(super::ServicesSnapshot::new(
                vec![crate::ServiceConfig {
                    name: "svc-1".to_owned(),
                    public_hostnames: None,
                    backend_address: backend_address.to_owned(),
                    tls_mode: crate::EndpointTlsMode::Passthrough,
                    proxy_protocol: None,
                    certificate: None,
                }],
                super::TerminationTlsConfigs::empty(),
            )),
            quic_client_config: make_endpoint_tunnel_h3_config(
                root_store_with(&certificate).unwrap(),
                endpoint_certificate_chain(&identity).unwrap(),
                endpoint_private_key(&identity).unwrap(),
            )
            .unwrap(),
            stream_budget: budget,
            expected_generation: candidate.then_some(generation),
        };
        let relay = async {
            let connection = endpoint.accept().await.unwrap().await.unwrap();
            crate::tunnel::RelayTunnel::establish(
                connection,
                crate::RelayHostname::try_from("tunnel.example.test").unwrap(),
                generation,
            )
            .await
            .unwrap()
        };
        let (relay, endpoint) = tokio::join!(relay, Endpoint::connect_with_services(config));
        (relay, endpoint.unwrap())
    }

    fn budget(permits: usize) -> Arc<super::EndpointStreamBudget> {
        Arc::new(super::EndpointStreamBudget::new(
            super::EndpointStreamLimits {
                max_stream_handlers: permits,
                ..super::EndpointStreamLimits::default()
            },
        ))
    }

    #[tokio::test]
    async fn a_candidate_receives_visitors_only_once_it_runs() {
        let budget = budget(8);
        let (relay, endpoint) = pair(budget.clone(), true).await;
        // An unjoined candidate holds no credit, so dropping it can cut no Visitor.
        assert!(
            relay
                .open_tunnel_stream(Duration::from_millis(200))
                .await
                .is_err()
        );
        assert_eq!(budget.semaphore().available_permits(), 8);

        let shutdown = crate::OrderlyShutdown::new(Duration::from_secs(30), Duration::ZERO);
        let _task = tokio::spawn(async move { endpoint.run_with_shutdown(&shutdown).await });
        let _visitor = relay
            .open_tunnel_stream(Duration::from_secs(2))
            .await
            .expect("a running candidate offers credit");
    }

    #[tokio::test]
    async fn tunnel_connection_loss_releases_a_finished_passthrough_stream_while_the_backend_stays_open()
     {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let backend_listener = tokio::net::TcpListener::bind(localhost(0)).await.unwrap();
        let backend_address = backend_listener.local_addr().unwrap().to_string();
        let budget = budget(4);
        let (relay, endpoint) = pair_with_backend(budget.clone(), false, &backend_address).await;
        let _task = tokio::spawn(endpoint.run());

        let stream = relay
            .open_tunnel_stream(Duration::from_secs(2))
            .await
            .expect("the Endpoint offers credit");
        let (_relay_recv, mut relay_send) = stream.into_split();
        let client_hello = client_hello("app.example.test");
        let addresses = crate::VisitorTcpAddresses {
            source: "192.0.2.10:12345".parse().unwrap(),
            destination: "198.51.100.20:443".parse().unwrap(),
        };
        relay_send
            .write_all(&crate::tunnel_framing::encode_tunnel_stream(
                addresses,
                &client_hello,
            ))
            .await
            .unwrap();
        // The Relay finishes its direction; the backend stays open and idle.
        relay_send.shutdown().await.unwrap();
        let (mut backend, _) = timeout(Duration::from_secs(2), backend_listener.accept())
            .await
            .expect("the backend is dialed")
            .unwrap();
        let mut forwarded = Vec::new();
        timeout(Duration::from_secs(2), backend.read_to_end(&mut forwarded))
            .await
            .expect("the Relay FIN reaches the backend")
            .unwrap();
        assert_eq!(forwarded, client_hello);
        assert!(budget.semaphore().available_permits() < 4);

        relay.close(b"lost");
        timeout(Duration::from_secs(2), async {
            while budget.semaphore().available_permits() != 4 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the lost connection returns every Visitor credit permit");
        drop(backend);
    }

    fn client_hello(server_name: &str) -> Vec<u8> {
        let config = crate::crypto::client_config_builder()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        let mut connection = rustls::ClientConnection::new(
            Arc::new(config),
            rustls::pki_types::ServerName::try_from(server_name.to_owned()).unwrap(),
        )
        .unwrap();
        let mut bytes = Vec::new();
        connection.write_tls(&mut bytes).unwrap();
        bytes
    }

    fn generate_test_endpoint_identity() -> io::Result<GeneratedEndpointIdentity> {
        generate_endpoint_identity().map_err(io::Error::other)
    }

    fn localhost(port: u16) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, port))
    }

    fn make_self_signed_cert(server_name: &str) -> io::Result<(CertificateDer<'static>, Vec<u8>)> {
        let certified_key =
            generate_simple_self_signed(vec![server_name.to_owned()]).map_err(io::Error::other)?;
        Ok((
            CertificateDer::from(certified_key.cert),
            certified_key.signing_key.serialize_der(),
        ))
    }

    fn private_key_from_der(der: &[u8]) -> PrivateKeyDer<'static> {
        PrivatePkcs8KeyDer::from(der.to_vec()).into()
    }

    fn endpoint_certificate_chain(
        endpoint_identity: &GeneratedEndpointIdentity,
    ) -> io::Result<Vec<CertificateDer<'static>>> {
        certificate_chain_from_pem(endpoint_identity.certificate_pem.as_bytes())
            .map_err(io::Error::other)
    }

    fn endpoint_private_key(
        endpoint_identity: &GeneratedEndpointIdentity,
    ) -> io::Result<PrivateKeyDer<'static>> {
        private_key_from_pem(endpoint_identity.private_key_pem.as_bytes()).map_err(|source| {
            match source {
                PemError::NoItemsFound => {
                    io::Error::new(io::ErrorKind::InvalidData, "missing endpoint private key")
                }
                other => io::Error::other(other),
            }
        })
    }

    fn root_store_with(certificate: &CertificateDer<'static>) -> io::Result<RootCertStore> {
        let mut roots = RootCertStore::empty();
        roots.add(certificate.clone()).map_err(io::Error::other)?;
        Ok(roots)
    }
}
