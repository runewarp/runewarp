//! One production **Tunnel connection** attempt for an Endpoint **Relay address**.
//!
//! DNS is the only internal seam: production uses the system resolver while deterministic
//! tests script results. Resolution order, material reload, QUIC establishment, connection-end
//! classification, and lifecycle reporting stay behind this module's interface.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use futures_util::future::BoxFuture;
use tokio::sync::watch;

use super::AddressWorkerDial;
use crate::tunnel::{RelayRuntimeGeneration, ReplacementHint};
use crate::{EndpointInstancePrep, PreparedEndpoint, RelayAddress};

/// Runs one authenticated Tunnel connection until remote close or process shutdown.
///
/// The argument is the Endpoint-instance [`crate::OrderlyShutdown`]: Graceful withdraws the
/// connection under its shared deadline, and Fast closes it at once.
pub type TunnelConnectionRun = Box<
    dyn FnOnce(crate::OrderlyShutdown) -> BoxFuture<'static, Result<(), TunnelConnectionEnd>>
        + Send,
>;

/// Typed result of one production Tunnel-connection attempt.
pub enum TunnelAttemptOutcome {
    Connected {
        configured_relay_addr: String,
        run: TunnelConnectionRun,
        /// Replacement hint the address worker follows while this connection is its primary.
        hints: watch::Receiver<ReplacementHint>,
        /// Generation of the Relay runtime this connection reached.
        generation: crate::tunnel::RelayRuntimeGeneration,
    },
    Retryable(TunnelAttemptFailure),
    FatalLocalMaterial(String),
}

/// Typed retryable attempt failure with its operator-reporting context.
pub struct TunnelAttemptFailure {
    kind: AttemptFailureKind,
    message: String,
}

enum AttemptFailureKind {
    Resolution(AttemptContext),
    Unauthorized(AttemptContext),
    Transport(AttemptContext, SocketAddr),
    /// A candidate reached a Relay runtime generation other than the hinted one.
    WrongGeneration,
    Unclassified,
}

/// Typed end of an authenticated Tunnel connection.
pub struct TunnelConnectionEnd {
    kind: ConnectionEndKind,
    message: Option<String>,
}

enum ConnectionEndKind {
    Clean(ConnectionContext),
    Unauthorized(ConnectionContext),
    Transport(ConnectionContext),
    /// The Relay violated the withdrawal contract during graceful shutdown.
    WithdrawalProtocolFailure,
    Unclassified,
}

#[derive(Clone)]
struct AttemptContext {
    phase: crate::runtime_log::EndpointTunnelPhase,
    attempt_kind: crate::runtime_log::EndpointTunnelAttemptKind,
    configured_relay_addr: String,
}

#[derive(Clone)]
struct ConnectionContext {
    configured_relay_addr: String,
    resolved_relay_addr: SocketAddr,
}

impl TunnelAttemptFailure {
    pub fn unclassified(message: impl Into<String>) -> Self {
        Self {
            kind: AttemptFailureKind::Unclassified,
            message: message.into(),
        }
    }

    pub(crate) fn unclassified_message(&self) -> Option<&str> {
        matches!(self.kind, AttemptFailureKind::Unclassified).then_some(&self.message)
    }

    pub(crate) fn report_after_retry_delay(&self, delay_secs: u64) {
        match &self.kind {
            AttemptFailureKind::Resolution(context) => {
                crate::runtime_log::endpoint_tunnel_resolution_failed(
                    context.phase,
                    context.attempt_kind,
                    &context.configured_relay_addr,
                    delay_secs,
                    &self.message,
                );
            }
            AttemptFailureKind::Unauthorized(context) => {
                crate::runtime_log::endpoint_tunnel_unauthorized(
                    context.attempt_kind,
                    &context.configured_relay_addr,
                    delay_secs,
                    &self.message,
                );
            }
            AttemptFailureKind::Transport(context, resolved_relay_addr) => {
                crate::runtime_log::endpoint_tunnel_connect_failed(
                    context.phase,
                    context.attempt_kind,
                    &context.configured_relay_addr,
                    *resolved_relay_addr,
                    delay_secs,
                    &self.message,
                );
            }
            AttemptFailureKind::WrongGeneration | AttemptFailureKind::Unclassified => {}
        }
    }

    /// Report a failed candidate attempt. The primary connection is unaffected.
    pub(crate) fn report_candidate_after_retry_delay(&self, relay_address: &str, delay_secs: u64) {
        if matches!(self.kind, AttemptFailureKind::WrongGeneration) {
            crate::runtime_log::endpoint_tunnel_candidate_rejected(relay_address, delay_secs);
        } else {
            crate::runtime_log::endpoint_tunnel_candidate_failed(
                relay_address,
                delay_secs,
                &self.message,
            );
        }
    }

    fn resolution(context: AttemptContext, message: String) -> Self {
        Self {
            kind: AttemptFailureKind::Resolution(context),
            message,
        }
    }

    fn unauthorized(context: AttemptContext, message: String) -> Self {
        Self {
            kind: AttemptFailureKind::Unauthorized(context),
            message,
        }
    }

    fn transport(
        context: AttemptContext,
        resolved_relay_addr: SocketAddr,
        message: String,
    ) -> Self {
        Self {
            kind: AttemptFailureKind::Transport(context, resolved_relay_addr),
            message,
        }
    }

    fn wrong_generation(message: String) -> Self {
        Self {
            kind: AttemptFailureKind::WrongGeneration,
            message,
        }
    }
}

impl TunnelConnectionEnd {
    pub fn unclassified(message: impl Into<String>) -> Self {
        Self {
            kind: ConnectionEndKind::Unclassified,
            message: Some(message.into()),
        }
    }

    pub(crate) fn unclassified_message(&self) -> Option<&str> {
        matches!(self.kind, ConnectionEndKind::Unclassified)
            .then_some(self.message.as_deref())
            .flatten()
    }

    /// A withdrawal protocol failure, which becomes the process error after teardown.
    pub fn withdrawal_protocol_failure(message: impl Into<String>) -> Self {
        Self {
            kind: ConnectionEndKind::WithdrawalProtocolFailure,
            message: Some(message.into()),
        }
    }

    pub(crate) fn withdrawal_protocol_failure_message(&self) -> Option<&str> {
        matches!(self.kind, ConnectionEndKind::WithdrawalProtocolFailure)
            .then_some(self.message.as_deref())
            .flatten()
    }

    pub(crate) fn report_after_retry_delay(&self, delay_secs: u64) {
        match &self.kind {
            ConnectionEndKind::Clean(context) => {
                crate::runtime_log::endpoint_tunnel_closed(
                    &context.configured_relay_addr,
                    context.resolved_relay_addr,
                    delay_secs,
                );
            }
            ConnectionEndKind::Unauthorized(context) => {
                crate::runtime_log::endpoint_tunnel_unauthorized(
                    crate::runtime_log::EndpointTunnelAttemptKind::Initial,
                    &context.configured_relay_addr,
                    delay_secs,
                    self.message.as_deref().unwrap_or_default(),
                );
            }
            ConnectionEndKind::Transport(context) => {
                crate::runtime_log::endpoint_tunnel_disconnected(
                    &context.configured_relay_addr,
                    context.resolved_relay_addr,
                    delay_secs,
                    self.message.as_deref().unwrap_or_default(),
                );
            }
            ConnectionEndKind::WithdrawalProtocolFailure | ConnectionEndKind::Unclassified => {}
        }
    }
}

trait TunnelResolver: Send + Sync {
    fn resolve(&self, address: RelayAddress) -> BoxFuture<'static, io::Result<Vec<SocketAddr>>>;
}

struct SystemTunnelResolver;

impl TunnelResolver for SystemTunnelResolver {
    fn resolve(&self, address: RelayAddress) -> BoxFuture<'static, io::Result<Vec<SocketAddr>>> {
        Box::pin(async move {
            tokio::net::lookup_host((address.hostname().as_str(), address.port()))
                .await
                .map(|addresses| addresses.collect())
        })
    }
}

/// Reusable production attempt for one Endpoint **Relay address** worker.
pub struct EndpointTunnelAttempt {
    settings: Arc<crate::EndpointConfig>,
    instance: Arc<EndpointInstancePrep>,
    local_bind_addr: SocketAddr,
    resolver: Arc<dyn TunnelResolver>,
    connected_once: Arc<AtomicBool>,
    establish_attempts: Arc<AtomicUsize>,
}

impl EndpointTunnelAttempt {
    pub fn new(
        settings: Arc<crate::EndpointConfig>,
        instance: Arc<EndpointInstancePrep>,
        local_bind_addr: SocketAddr,
    ) -> Self {
        Self::with_resolver(
            settings,
            instance,
            local_bind_addr,
            Arc::new(SystemTunnelResolver),
        )
    }

    fn with_resolver(
        settings: Arc<crate::EndpointConfig>,
        instance: Arc<EndpointInstancePrep>,
        local_bind_addr: SocketAddr,
        resolver: Arc<dyn TunnelResolver>,
    ) -> Self {
        Self {
            settings,
            instance,
            local_bind_addr,
            resolver,
            connected_once: Arc::new(AtomicBool::new(false)),
            establish_attempts: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl AddressWorkerDial for EndpointTunnelAttempt {
    fn establish(&self, address: RelayAddress) -> BoxFuture<'static, TunnelAttemptOutcome> {
        Box::pin(self.attempt(address, None))
    }

    fn establish_candidate(
        &self,
        address: RelayAddress,
        expected_generation: RelayRuntimeGeneration,
    ) -> BoxFuture<'static, TunnelAttemptOutcome> {
        Box::pin(self.attempt(address, Some(expected_generation)))
    }
}

impl EndpointTunnelAttempt {
    /// One attempt for `address`: a primary, or a candidate when `expected_generation` is set.
    ///
    /// Candidates share resolution, material reload, QUIC/H3, mTLS and the event-stream gate, but
    /// leave primary reconnect reporting and phase tracking alone; the address worker logs them.
    fn attempt(
        &self,
        address: RelayAddress,
        expected_generation: Option<RelayRuntimeGeneration>,
    ) -> impl std::future::Future<Output = TunnelAttemptOutcome> + Send + 'static + use<> {
        let settings = Arc::clone(&self.settings);
        let instance = Arc::clone(&self.instance);
        let local_bind_addr = self.local_bind_addr;
        let resolver = Arc::clone(&self.resolver);
        let connected_once = Arc::clone(&self.connected_once);
        let establish_attempts = Arc::clone(&self.establish_attempts);
        let candidate = expected_generation.is_some();
        let metrics = self.instance.stream_budget().metrics().clone();
        let attempt = async move {
            let phase = endpoint_tunnel_phase(connected_once.load(Ordering::SeqCst));
            let attempt_kind = if candidate {
                crate::runtime_log::EndpointTunnelAttemptKind::Retry
            } else {
                let attempt_number = establish_attempts.fetch_add(1, Ordering::SeqCst);
                endpoint_tunnel_attempt_kind(attempt_number == 0)
            };
            let configured_relay_addr = display_relay_address(&address);
            let context = AttemptContext {
                phase,
                attempt_kind,
                configured_relay_addr: configured_relay_addr.clone(),
            };

            let resolved_relay_addr = match resolve_first(resolver.as_ref(), address.clone()).await
            {
                Ok(resolved_relay_addr) => resolved_relay_addr,
                Err(error) => {
                    let message = error.to_string();
                    return TunnelAttemptOutcome::Retryable(TunnelAttemptFailure::resolution(
                        context, message,
                    ));
                }
            };

            let connected = match expected_generation {
                None => {
                    crate::runtime_log::endpoint_tunnel_connecting(
                        phase,
                        attempt_kind,
                        &configured_relay_addr,
                        resolved_relay_addr,
                    );
                    PreparedEndpoint::connect_to_relay_address(
                        &settings,
                        &instance,
                        local_bind_addr,
                        &address,
                        resolved_relay_addr,
                    )
                    .await
                }
                Some(expected_generation) => {
                    PreparedEndpoint::connect_candidate_to_relay_address(
                        &settings,
                        &instance,
                        local_bind_addr,
                        &address,
                        resolved_relay_addr,
                        expected_generation,
                    )
                    .await
                }
            };
            let endpoint = match connected {
                Ok(endpoint) => endpoint,
                Err(error) => {
                    return classify_connect_failure(error, context, resolved_relay_addr);
                }
            };

            if !candidate {
                connected_once.store(true, Ordering::SeqCst);
                establish_attempts.store(0, Ordering::SeqCst);
                crate::runtime_log::endpoint_tunnel_connected(
                    phase,
                    &configured_relay_addr,
                    resolved_relay_addr,
                );
            }
            let connection_context = ConnectionContext {
                configured_relay_addr: configured_relay_addr.clone(),
                resolved_relay_addr,
            };
            let hints = endpoint.replacement_hint();
            let generation = endpoint.relay_generation();
            TunnelAttemptOutcome::Connected {
                configured_relay_addr,
                hints,
                generation,
                run: Box::new(move |shutdown| {
                    Box::pin(async move {
                        match endpoint.run_with_shutdown(&shutdown).await {
                            Ok(withdrawal) => report_withdrawal(withdrawal, &connection_context),
                            Err(error) => {
                                let message = error.to_string();
                                Err(classify_connection_end(error, connection_context, message))
                            }
                        }
                    })
                }),
            }
        };
        async move {
            let span = crate::trace_export::TracedStage::new(tracing::info_span!(
                    target: crate::trace_export::TARGET,
            parent: None,
                    "endpoint.tunnel_connect",
                    runewarp.outcome = tracing::field::Empty,
                    runewarp.candidate = candidate,
                ));
            // Lines logged during the attempt carry the span's trace IDs. The connection's run
            // happens later, outside it.
            let outcome = tracing::Instrument::instrument(attempt, span.span().clone()).await;
            record_attempt(&metrics, outcome, span)
        }
    }
}

/// Count one attempt by outcome. A connection counts as live until its run ends or the
/// address worker drops it unrun.
fn record_attempt(
    metrics: &crate::metrics::EndpointMetrics,
    outcome: TunnelAttemptOutcome,
    span: crate::trace_export::TracedStage,
) -> TunnelAttemptOutcome {
    use crate::metrics::EndpointTunnelAttemptOutcome as Outcome;
    use crate::metrics::LabelValue as _;

    let label = match &outcome {
        TunnelAttemptOutcome::Connected { .. } => Outcome::Connected,
        TunnelAttemptOutcome::Retryable(failure) => match failure.kind {
            AttemptFailureKind::Resolution(_) => Outcome::ResolutionFailed,
            AttemptFailureKind::Unauthorized(_) => Outcome::Unauthorized,
            AttemptFailureKind::WrongGeneration => Outcome::WrongGeneration,
            AttemptFailureKind::Transport(..) | AttemptFailureKind::Unclassified => Outcome::Failed,
        },
        TunnelAttemptOutcome::FatalLocalMaterial(_) => Outcome::Failed,
    };
    metrics.tunnel_connection_attempt(label);
    // Unauthorized and wrong-generation attempts are Relay answers, not failures.
    match label {
        Outcome::Failed | Outcome::ResolutionFailed => span.fail(label.as_str()),
        Outcome::Connected | Outcome::Unauthorized | Outcome::WrongGeneration => {
            span.finish(label.as_str())
        }
    }
    match outcome {
        TunnelAttemptOutcome::Connected {
            configured_relay_addr,
            run,
            hints,
            generation,
        } => {
            let live = metrics.tunnel_connection_opened();
            TunnelAttemptOutcome::Connected {
                configured_relay_addr,
                run: Box::new(move |shutdown| {
                    let run = run(shutdown);
                    Box::pin(async move {
                        let _live = live;
                        run.await
                    })
                }),
                hints,
                generation,
            }
        }
        outcome => outcome,
    }
}

/// Report how graceful withdrawal ended. Only a protocol failure fails the process.
fn report_withdrawal(
    withdrawal: Option<crate::WithdrawalOutcome>,
    context: &ConnectionContext,
) -> Result<(), TunnelConnectionEnd> {
    use crate::WithdrawalOutcome;
    let address = &context.configured_relay_addr;
    match withdrawal {
        None => Ok(()),
        Some(WithdrawalOutcome::Confirmed) => {
            crate::runtime_log::endpoint_tunnel_withdrawal_confirmed(address);
            Ok(())
        }
        Some(WithdrawalOutcome::Unconfirmed(reason)) => {
            crate::runtime_log::endpoint_tunnel_withdrawal_unconfirmed(address, reason);
            Ok(())
        }
        Some(WithdrawalOutcome::ProtocolFailure(failure)) => {
            crate::runtime_log::endpoint_tunnel_withdrawal_failed(address, failure);
            Err(TunnelConnectionEnd::withdrawal_protocol_failure(format!(
                "tunnel placement withdrawal failed for {address}: {failure}"
            )))
        }
    }
}

async fn resolve_first(
    resolver: &dyn TunnelResolver,
    address: RelayAddress,
) -> Result<SocketAddr, crate::EndpointStartupError> {
    let relay_hostname = address.hostname().to_string();
    resolver
        .resolve(address)
        .await
        .map_err(crate::EndpointStartupError::Resolve)?
        .into_iter()
        .next()
        .ok_or(crate::EndpointStartupError::MissingRelayAddress { relay_hostname })
}

fn endpoint_tunnel_phase(connected_once: bool) -> crate::runtime_log::EndpointTunnelPhase {
    if connected_once {
        crate::runtime_log::EndpointTunnelPhase::Reconnecting
    } else {
        crate::runtime_log::EndpointTunnelPhase::Establishing
    }
}

fn endpoint_tunnel_attempt_kind(
    is_fresh_attempt: bool,
) -> crate::runtime_log::EndpointTunnelAttemptKind {
    if is_fresh_attempt {
        crate::runtime_log::EndpointTunnelAttemptKind::Initial
    } else {
        crate::runtime_log::EndpointTunnelAttemptKind::Retry
    }
}

/// Operator-facing `host:port` form of a Relay address, bracketing IPv6 literals.
pub(crate) fn display_relay_address(address: &RelayAddress) -> String {
    configured_relay_addr(address.hostname().as_str(), address.port())
}

fn configured_relay_addr(relay_hostname: &str, relay_port: u16) -> String {
    if relay_hostname.contains(':') && !relay_hostname.starts_with('[') {
        format!("[{relay_hostname}]:{relay_port}")
    } else {
        format!("{relay_hostname}:{relay_port}")
    }
}

fn is_unauthorized_endpoint_connection_error(error: &quinn::ConnectionError) -> bool {
    super::is_tls_access_denied(error)
}

fn is_clean_endpoint_tunnel_close(error: &quinn::ConnectionError) -> bool {
    match error {
        quinn::ConnectionError::ApplicationClosed(close) => close.error_code.into_inner() == 0x100,
        quinn::ConnectionError::ConnectionClosed(close) => {
            close.error_code == quinn::TransportErrorCode::NO_ERROR
        }
        _ => false,
    }
}

fn classify_connect_failure(
    error: crate::EndpointStartupError,
    context: AttemptContext,
    resolved_relay_addr: SocketAddr,
) -> TunnelAttemptOutcome {
    let crate::EndpointStartupError::Connect(connect_error) = error else {
        return TunnelAttemptOutcome::FatalLocalMaterial(error.to_string());
    };
    let unauthorized = connect_error.is_unauthorized_endpoint_identity();
    let wrong_generation = matches!(
        &connect_error,
        crate::EndpointConnectError::Tunnel(error) if error.is_wrong_generation()
    );
    let message = connect_error.to_string();
    TunnelAttemptOutcome::Retryable(if wrong_generation {
        TunnelAttemptFailure::wrong_generation(message)
    } else if unauthorized {
        TunnelAttemptFailure::unauthorized(context, message)
    } else {
        TunnelAttemptFailure::transport(context, resolved_relay_addr, message)
    })
}

fn classify_connection_end(
    error: quinn::ConnectionError,
    context: ConnectionContext,
    message: String,
) -> TunnelConnectionEnd {
    if is_unauthorized_endpoint_connection_error(&error) {
        TunnelConnectionEnd {
            kind: ConnectionEndKind::Unauthorized(context),
            message: Some(message),
        }
    } else if is_clean_endpoint_tunnel_close(&error) {
        TunnelConnectionEnd {
            kind: ConnectionEndKind::Clean(context),
            message: None,
        }
    } else {
        TunnelConnectionEnd {
            kind: ConnectionEndKind::Transport(context),
            message: Some(message),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    fn attempt_context() -> AttemptContext {
        AttemptContext {
            phase: crate::runtime_log::EndpointTunnelPhase::Establishing,
            attempt_kind: crate::runtime_log::EndpointTunnelAttemptKind::Initial,
            configured_relay_addr: "tunnel.example.test:443".to_owned(),
        }
    }

    fn connection_context() -> ConnectionContext {
        ConnectionContext {
            configured_relay_addr: "tunnel.example.test:443".to_owned(),
            resolved_relay_addr: "127.0.0.1:443".parse().unwrap(),
        }
    }

    struct ScriptedResolver {
        results: Mutex<VecDeque<io::Result<Vec<SocketAddr>>>>,
    }

    impl TunnelResolver for ScriptedResolver {
        fn resolve(
            &self,
            _address: RelayAddress,
        ) -> BoxFuture<'static, io::Result<Vec<SocketAddr>>> {
            let result = self.results.lock().unwrap().pop_front().unwrap();
            Box::pin(async move { result })
        }
    }

    #[tokio::test]
    async fn resolution_preserves_the_resolvers_first_address() {
        let ipv6 = "[::1]:443".parse().unwrap();
        let ipv4 = "127.0.0.1:443".parse().unwrap();
        let resolver = ScriptedResolver {
            results: Mutex::new(VecDeque::from([Ok(vec![ipv6, ipv4])])),
        };

        let resolved = resolve_first(
            &resolver,
            RelayAddress::parse("tunnel.example.test").unwrap(),
        )
        .await
        .unwrap();

        assert_eq!(resolved, ipv6);
    }

    #[tokio::test]
    async fn resolution_accepts_a_single_ipv4_address() {
        let ipv4 = "127.0.0.1:443".parse().unwrap();
        let resolver = ScriptedResolver {
            results: Mutex::new(VecDeque::from([Ok(vec![ipv4])])),
        };

        assert_eq!(
            resolve_first(
                &resolver,
                RelayAddress::parse("tunnel.example.test").unwrap(),
            )
            .await
            .unwrap(),
            ipv4
        );
    }

    #[tokio::test]
    async fn resolution_accepts_a_single_ipv6_address() {
        let ipv6 = "[2001:db8::1]:443".parse().unwrap();
        let resolver = ScriptedResolver {
            results: Mutex::new(VecDeque::from([Ok(vec![ipv6])])),
        };

        assert_eq!(
            resolve_first(
                &resolver,
                RelayAddress::parse("tunnel.example.test").unwrap(),
            )
            .await
            .unwrap(),
            ipv6
        );
    }

    #[tokio::test]
    async fn resolution_preserves_ipv4_before_ipv6_order() {
        let ipv4 = "127.0.0.1:443".parse().unwrap();
        let ipv6 = "[::1]:443".parse().unwrap();
        let resolver = ScriptedResolver {
            results: Mutex::new(VecDeque::from([Ok(vec![ipv4, ipv6])])),
        };

        assert_eq!(
            resolve_first(
                &resolver,
                RelayAddress::parse("tunnel.example.test").unwrap(),
            )
            .await
            .unwrap(),
            ipv4
        );
    }

    #[tokio::test]
    async fn empty_resolution_is_retryable() {
        let resolver = ScriptedResolver {
            results: Mutex::new(VecDeque::from([Ok(Vec::new())])),
        };

        let error = resolve_first(
            &resolver,
            RelayAddress::parse("tunnel.example.test").unwrap(),
        )
        .await
        .unwrap_err();

        assert!(matches!(
            error,
            crate::EndpointStartupError::MissingRelayAddress { .. }
        ));
    }

    #[tokio::test]
    async fn every_retry_resolves_again() {
        let first = "127.0.0.1:443".parse().unwrap();
        let second = "127.0.0.2:443".parse().unwrap();
        let resolver = ScriptedResolver {
            results: Mutex::new(VecDeque::from([Ok(vec![first]), Ok(vec![second])])),
        };
        let address = RelayAddress::parse("tunnel.example.test").unwrap();

        assert_eq!(
            resolve_first(&resolver, address.clone()).await.unwrap(),
            first
        );
        assert_eq!(resolve_first(&resolver, address).await.unwrap(), second);
    }

    #[tokio::test]
    async fn cancelling_resolution_drops_the_dns_future() {
        struct HangingResolver(Arc<AtomicBool>);
        struct DropGuard(Arc<AtomicBool>);

        impl Drop for DropGuard {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        impl TunnelResolver for HangingResolver {
            fn resolve(
                &self,
                _address: RelayAddress,
            ) -> BoxFuture<'static, io::Result<Vec<SocketAddr>>> {
                let dropped = Arc::clone(&self.0);
                Box::pin(async move {
                    let _guard = DropGuard(dropped);
                    std::future::pending().await
                })
            }
        }

        let dropped = Arc::new(AtomicBool::new(false));
        let resolver: Arc<dyn TunnelResolver> = Arc::new(HangingResolver(Arc::clone(&dropped)));
        let task = tokio::spawn(async move {
            resolve_first(
                resolver.as_ref(),
                RelayAddress::parse("tunnel.example.test").unwrap(),
            )
            .await
        });
        tokio::task::yield_now().await;
        task.abort();
        let _ = task.await;

        assert!(dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn unauthorized_failure_has_a_typed_outcome() {
        let outcome = TunnelAttemptOutcome::Retryable(TunnelAttemptFailure::unauthorized(
            attempt_context(),
            "access denied".to_owned(),
        ));
        assert!(matches!(
            outcome,
            TunnelAttemptOutcome::Retryable(TunnelAttemptFailure {
                kind: AttemptFailureKind::Unauthorized(_),
                ..
            })
        ));
    }

    #[test]
    fn transient_handshake_is_a_typed_transport_failure() {
        let error = crate::EndpointStartupError::Connect(crate::EndpointConnectError::Handshake(
            quinn::ConnectionError::TimedOut,
        ));

        let outcome =
            classify_connect_failure(error, attempt_context(), "127.0.0.1:443".parse().unwrap());

        assert!(matches!(
            outcome,
            TunnelAttemptOutcome::Retryable(TunnelAttemptFailure {
                kind: AttemptFailureKind::Transport(_, _),
                ..
            })
        ));
    }

    #[tokio::test]
    async fn incompatible_h3_peer_fails_the_attempt_without_offering_visitor_credit() {
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            use rustls::pki_types::pem::PemObject;
            let directory = tempfile::tempdir().unwrap();
            let identity = crate::generate_endpoint_identity().unwrap();
            let certificate =
                rcgen::generate_simple_self_signed(vec!["tunnel.example.test".to_owned()]).unwrap();
            std::fs::write(directory.path().join("ca.pem"), certificate.cert.pem()).unwrap();
            std::fs::write(
                directory.path().join("endpoint.key"),
                &identity.private_key_pem,
            )
            .unwrap();
            std::fs::write(
                directory.path().join("config.toml"),
                r#"
relays = ["tunnel.example.test"]
ca-file = "ca.pem"
identity-key = "endpoint.key"

[[service]]
backend = "tls://127.0.0.1:443"
"#,
            )
            .unwrap();
            let settings = Arc::new(
                crate::load_endpoint_config(&directory.path().join("config.toml")).unwrap(),
            );
            let endpoint = quinn::Endpoint::server(
                crate::tunnel::test_support::test_relay_h3_config(
                    vec![rustls::pki_types::CertificateDer::from(certificate.cert)],
                    rustls::pki_types::PrivateKeyDer::from_pem_slice(
                        certificate.signing_key.serialize_pem().as_bytes(),
                    )
                    .unwrap(),
                    &[identity.endpoint_identity],
                )
                .unwrap(),
                "127.0.0.1:0".parse().unwrap(),
            )
            .unwrap();
            let target = endpoint.local_addr().unwrap();
            let peer = tokio::spawn(async move {
                let connection = endpoint.accept().await.unwrap().await.unwrap();
                let mut relay = h3::server::builder()
                    .build::<_, bytes::Bytes>(h3_quinn::Connection::new(connection.clone()))
                    .await
                    .unwrap();
                let (request, mut stream) = relay
                    .accept()
                    .await
                    .unwrap()
                    .unwrap()
                    .resolve_request()
                    .await
                    .unwrap();
                assert_eq!(request.method(), http::Method::GET);
                assert_eq!(request.uri().path(), "/v1/tunnel/events");
                stream
                    .send_response(
                        http::Response::builder()
                            .header("content-type", "text/event-stream")
                            .body(())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                // The pre-`snapshot` event type is no longer compatible.
                let state = concat!(
                    "event: state\n",
                    "data: {\"generation\":\"01928f3e-7b6a-7c3d-8e4f-0123456789ab\"}\n\n",
                );
                stream
                    .send_data(bytes::Bytes::from_static(state.as_bytes()))
                    .await
                    .unwrap();
                // The incompatible state must close the connection, before session establishment or Visitor credit.
                assert!(relay.accept().await.unwrap_or(None).is_none());
            });
            let instance = EndpointInstancePrep::prepare(&settings).await.unwrap();
            let dial = EndpointTunnelAttempt::with_resolver(
                settings,
                instance,
                "127.0.0.1:0".parse().unwrap(),
                Arc::new(ScriptedResolver {
                    results: Mutex::new(VecDeque::from([Ok(vec![target])])),
                }),
            );
            let outcome = dial
                .establish(RelayAddress::parse("tunnel.example.test").unwrap())
                .await;
            assert!(matches!(
                outcome,
                TunnelAttemptOutcome::Retryable(TunnelAttemptFailure {
                    kind: AttemptFailureKind::Transport(_, _),
                    ..
                })
            ));
            peer.await.unwrap();
        })
        .await
        .expect("incompatible attempt finishes promptly");
    }

    #[tokio::test]
    async fn resolution_failure_sets_error_status_on_the_tunnel_connect_span() {
        if !crate::trace_export::test_support::isolated(
            module_path!(),
            "resolution_failure_sets_error_status_on_the_tunnel_connect_span",
        ) {
            return;
        }
        let captured = crate::trace_export::test_support::CapturedSpans::with_role(
            1.0,
            crate::TraceRole::Endpoint,
        );
        let _trace = captured.set_default();
        let directory = tempfile::tempdir().unwrap();
        let identity = crate::generate_endpoint_identity().unwrap();
        let certificate =
            rcgen::generate_simple_self_signed(vec!["tunnel.example.test".to_owned()]).unwrap();
        std::fs::write(directory.path().join("ca.pem"), certificate.cert.pem()).unwrap();
        std::fs::write(
            directory.path().join("endpoint.key"),
            &identity.private_key_pem,
        )
        .unwrap();
        std::fs::write(
            directory.path().join("config.toml"),
            r#"
relays = ["tunnel.example.test"]
ca-file = "ca.pem"
identity-key = "endpoint.key"

[[service]]
backend = "tls://127.0.0.1:443"
"#,
        )
        .unwrap();
        let settings =
            Arc::new(crate::load_endpoint_config(&directory.path().join("config.toml")).unwrap());
        let instance = EndpointInstancePrep::prepare(&settings).await.unwrap();
        let dial = EndpointTunnelAttempt::with_resolver(
            settings,
            instance,
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(ScriptedResolver {
                results: Mutex::new(VecDeque::from([Err(io::Error::other("no such host"))])),
            }),
        );

        let outcome = dial
            .establish(RelayAddress::parse("tunnel.example.test").unwrap())
            .await;

        assert!(matches!(
            outcome,
            TunnelAttemptOutcome::Retryable(TunnelAttemptFailure {
                kind: AttemptFailureKind::Resolution(_),
                ..
            })
        ));
        let span = captured.span("endpoint.tunnel_connect").expect("span");
        assert_eq!(
            crate::trace_export::test_support::attribute(&span, crate::trace_export::OUTCOME)
                .as_deref(),
            Some("resolution_failed")
        );
        assert_eq!(span.status, opentelemetry::trace::Status::error(""));
    }

    #[test]
    fn a_wrong_generation_candidate_is_a_typed_retryable_failure() {
        let error = crate::EndpointStartupError::Connect(crate::EndpointConnectError::Tunnel(
            crate::tunnel::TunnelError::WrongGeneration,
        ));

        let outcome =
            classify_connect_failure(error, attempt_context(), "127.0.0.1:443".parse().unwrap());

        assert!(matches!(
            outcome,
            TunnelAttemptOutcome::Retryable(TunnelAttemptFailure {
                kind: AttemptFailureKind::WrongGeneration,
                ..
            })
        ));
    }

    #[test]
    fn local_material_failure_is_fatal() {
        let outcome = classify_connect_failure(
            crate::EndpointStartupError::InvalidSettings("invalid material".to_owned()),
            attempt_context(),
            "127.0.0.1:443".parse().unwrap(),
        );

        assert!(matches!(
            outcome,
            TunnelAttemptOutcome::FatalLocalMaterial(message) if message == "invalid material"
        ));
    }

    #[test]
    fn h3_no_error_application_close_is_clean() {
        let error = quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
            error_code: quinn::VarInt::from_u32(0x100),
            reason: bytes::Bytes::new(),
        });

        let end = classify_connection_end(error, connection_context(), "closed".to_owned());

        assert!(matches!(end.kind, ConnectionEndKind::Clean(_)));
    }

    #[test]
    fn other_application_close_is_transport_failure() {
        let error = quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
            error_code: quinn::VarInt::from_u32(1),
            reason: bytes::Bytes::from_static(b"failed"),
        });

        let end = classify_connection_end(error, connection_context(), "failed".to_owned());

        assert!(matches!(end.kind, ConnectionEndKind::Transport(_)));
    }
}
