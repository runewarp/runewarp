use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use crate::tunnel::RelayTunnel;
use tokio::sync::RwLock;
use tokio::task::AbortHandle;

use crate::metrics::{RelayMetrics, TunnelCloseReason};
use crate::{EndpointIdentity, runtime_log};

use super::admission::{
    AdmissionLimit, AdmissionRejection, TunnelConnectionAdmission, TunnelConnectionPermit,
};

struct PoolMember {
    member_id: u64,
    endpoint_identity: EndpointIdentity,
    connection: Arc<RelayTunnel>,
    active_streams: Arc<AtomicUsize>,
    close_watcher: AbortHandle,
    _admission_permit: TunnelConnectionPermit,
    lifecycle: MemberLifecycle,
}

impl PoolMember {
    fn hosts(&self, identity: &EndpointIdentity) -> bool {
        self.endpoint_identity == *identity && self.connection.accepts_peers()
    }

    fn can_host_link(&self) -> bool {
        self.connection.contexts().can_host_link()
    }

    fn is_promising(&self) -> bool {
        self.can_host_link() && !self.connection.contexts().is_suspect()
    }

    fn replaces(&self, tried: &SelectedTunnelConnection) -> bool {
        !Arc::ptr_eq(&self.connection, &tried.connection)
            && self.hosts(&tried.endpoint_identity)
            && self.is_promising()
    }
}

/// Why the Relay itself closed a member, set before the close so the watcher can report it.
const CLOSE_CAUSE_NONE: u8 = 0;
const CLOSE_CAUSE_SHUTDOWN: u8 = 1;
const CLOSE_CAUSE_REPLACED: u8 = 2;

/// Accepted-connection facts that follow a member across pool realignment.
#[derive(Clone)]
struct MemberLifecycle {
    registered_at: Instant,
    close_cause: Arc<AtomicU8>,
    /// A realigned member gets a new watcher; a close the old watcher already counted must
    /// not be counted again.
    close_counted: Arc<std::sync::atomic::AtomicBool>,
}

impl MemberLifecycle {
    fn new() -> Self {
        Self {
            registered_at: Instant::now(),
            close_cause: Arc::new(AtomicU8::new(CLOSE_CAUSE_NONE)),
            close_counted: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// Record a local close cause. The first cause wins.
    fn mark(&self, cause: u8) {
        let _ = self.close_cause.compare_exchange(
            CLOSE_CAUSE_NONE,
            cause,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }

    fn close_reason(&self, error: &quinn::ConnectionError) -> TunnelCloseReason {
        match self.close_cause.load(Ordering::Relaxed) {
            CLOSE_CAUSE_SHUTDOWN => TunnelCloseReason::Shutdown,
            CLOSE_CAUSE_REPLACED => TunnelCloseReason::Replaced,
            _ => classify_close(error),
        }
    }
}

/// A close the Relay did not cause: clean only with session close code 0, which both peers use
/// for every orderly Tunnel close, or with no error.
fn classify_close(error: &quinn::ConnectionError) -> TunnelCloseReason {
    match error {
        quinn::ConnectionError::ApplicationClosed(close)
            if close.error_code == crate::tunnel::session_close_code(0) =>
        {
            TunnelCloseReason::Closed
        }
        quinn::ConnectionError::ConnectionClosed(close)
            if close.error_code == quinn::TransportErrorCode::NO_ERROR =>
        {
            TunnelCloseReason::Closed
        }
        // The Relay closes locally when the Endpoint's session close capsule arrives.
        quinn::ConnectionError::LocallyClosed => TunnelCloseReason::Closed,
        _ => TunnelCloseReason::Dropped,
    }
}

#[derive(Clone)]
pub(crate) struct SelectedTunnelConnection {
    member_id: u64,
    endpoint_identity: EndpointIdentity,
    connection: Arc<RelayTunnel>,
    active_streams: Arc<AtomicUsize>,
}

impl SelectedTunnelConnection {
    pub(crate) fn connection(&self) -> Arc<RelayTunnel> {
        self.connection.clone()
    }

    pub(crate) fn member_id(&self) -> u64 {
        self.member_id
    }

    pub(crate) fn endpoint_identity(&self) -> &EndpointIdentity {
        &self.endpoint_identity
    }

    pub(crate) fn record_open_stream(&self) -> ActiveStreamGuard {
        self.active_streams.fetch_add(1, Ordering::Relaxed);
        ActiveStreamGuard {
            active_streams: self.active_streams.clone(),
        }
    }

    #[cfg(test)]
    pub(crate) fn active_stream_count(&self) -> usize {
        self.active_streams.load(Ordering::Relaxed)
    }
}

pub(crate) struct ActiveStreamGuard {
    active_streams: Arc<AtomicUsize>,
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.active_streams.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
impl ActiveStreamGuard {
    pub(crate) fn for_test() -> Self {
        Self {
            active_streams: Arc::new(AtomicUsize::new(1)),
        }
    }
}

#[derive(Clone)]
pub(crate) struct TunnelPool {
    members: Arc<RwLock<Vec<PoolMember>>>,
    next_member_id: Arc<AtomicU64>,
    next_round_robin_offset: Arc<AtomicU64>,
    max_members: usize,
    /// Whether the members host for a Tunnel. The caller collection is no Tunnel's pool.
    hosting: bool,
    admission: TunnelConnectionAdmission,
    metrics: RelayMetrics,
}

/// A pool member detached from its previous Tunnel pool without closing the connection.
pub(crate) struct TakenPoolMember {
    pub(crate) endpoint_identity: EndpointIdentity,
    connection: Arc<RelayTunnel>,
    active_streams: Arc<AtomicUsize>,
    close_watcher: AbortHandle,
    admission_permit: TunnelConnectionPermit,
    lifecycle: MemberLifecycle,
}

impl TakenPoolMember {
    pub(crate) fn connection(&self) -> &RelayTunnel {
        &self.connection
    }

    /// Keep global and Endpoint-identity capacity charged while a revoked
    /// connection finishes closing after it has left every Tunnel pool.
    pub(crate) fn release_admission_after_close(self) {
        let connection = self.connection;
        let admission_permit = self.admission_permit;
        tokio::spawn(async move {
            let _ = connection.closed().await;
            drop(admission_permit);
        });
    }
}

/// Choose a member from concurrent active-load observations, preserving round-robin ties.
/// `load` returns `None` for a member that accepts no new Visitors.
fn least_active_index(
    len: usize,
    start: usize,
    mut load: impl FnMut(usize) -> Option<usize>,
) -> Option<usize> {
    // Read each live member once. A second pass can observe different counts and fail to
    // find the old minimum, incorrectly treating a live Tunnel as unavailable.
    (0..len)
        .map(|offset| (start + offset) % len)
        .filter_map(|index| load(index).map(|active| (index, active)))
        .min_by_key(|&(_, active)| active)
        .map(|(index, _)| index)
}

impl TunnelPool {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::with_admission(
            TunnelConnectionAdmission::new(super::admission::RelayAdmissionLimits::default()),
            RelayMetrics::for_test(),
        )
    }

    pub(crate) fn with_admission(
        admission: TunnelConnectionAdmission,
        metrics: RelayMetrics,
    ) -> Self {
        Self {
            members: Arc::new(RwLock::new(Vec::new())),
            next_member_id: Arc::new(AtomicU64::new(1)),
            next_round_robin_offset: Arc::new(AtomicU64::new(0)),
            max_members: admission.max_per_tunnel(),
            hosting: true,
            admission,
            metrics,
        }
    }

    /// Joined connections that host nothing. They belong to no Tunnel, so only the session budget
    /// they share with every host bounds them.
    pub(crate) fn callers(admission: TunnelConnectionAdmission, metrics: RelayMetrics) -> Self {
        Self {
            max_members: usize::MAX,
            hosting: false,
            ..Self::with_admission(admission, metrics)
        }
    }

    /// Report a change in how many members there are. Callers never make a Tunnel connected.
    fn resized(&self, before: usize, after: usize) {
        if self.hosting {
            self.metrics.tunnel_pool_resized(before, after);
        }
    }

    /// Watch one member until its connection ends: log, count, then leave the pool.
    fn spawn_close_watcher(
        &self,
        member_id: u64,
        endpoint_identity: EndpointIdentity,
        connection: Arc<RelayTunnel>,
        lifecycle: MemberLifecycle,
    ) -> AbortHandle {
        let pool = self.clone();
        tokio::spawn(async move {
            let close_error = connection.closed().await;
            crate::relay_connection_log::sync_in_context(connection.log_context(), || {
                runtime_log::relay_tunnel_connection_terminated(&endpoint_identity, &close_error);
            });
            if !lifecycle.close_counted.swap(true, Ordering::Relaxed) {
                pool.metrics.tunnel_connection_closed(
                    lifecycle.close_reason(&close_error),
                    lifecycle.registered_at.elapsed(),
                );
            }
            let mut members_guard = pool.members.write().await;
            let before = members_guard.len();
            members_guard.retain(|member| member.member_id != member_id);
            pool.resized(before, members_guard.len());
        })
        .abort_handle()
    }

    pub(crate) async fn select_connection(&self) -> Option<SelectedTunnelConnection> {
        // Withdrawn members stay registered for admission accounting until they close.
        self.select(|member| member.connection.accepts_visitors())
            .await
    }

    /// The least active connection that hosts links to exactly `identity`. One that let an offer
    /// time out comes after those that did not. One that cannot carry another link comes last, so
    /// that the caller still learns why.
    pub(crate) async fn select_host(
        &self,
        identity: &EndpointIdentity,
    ) -> Option<SelectedTunnelConnection> {
        let preferences = [
            PoolMember::is_promising,
            PoolMember::can_host_link,
            |_: &PoolMember| true,
        ];
        for preferred in preferences {
            let host = self.select(|member| member.hosts(identity) && preferred(member));
            if let Some(host) = host.await {
                return Some(host);
            }
        }
        None
    }

    /// The least active other connection worth offering a link that `tried` left unanswered.
    pub(crate) async fn select_other_host(
        &self,
        tried: &SelectedTunnelConnection,
    ) -> Option<SelectedTunnelConnection> {
        self.select(|member| member.replaces(tried)).await
    }

    /// Whether [`Self::select_other_host`] would find one now. It takes no turn.
    pub(crate) async fn has_other_host(&self, tried: &SelectedTunnelConnection) -> bool {
        let members = self.members.read().await;
        members.iter().any(|member| member.replaces(tried))
    }

    async fn select(
        &self,
        eligible: impl Fn(&PoolMember) -> bool,
    ) -> Option<SelectedTunnelConnection> {
        let members = self.members.read().await;
        let len = members.len();
        if len == 0 {
            return None;
        }

        let start = (self.next_round_robin_offset.fetch_add(1, Ordering::Relaxed) as usize) % len;
        let index = least_active_index(len, start, |index| {
            let member = &members[index];
            eligible(member).then(|| member.active_streams.load(Ordering::Relaxed))
        })?;
        let member = &members[index];
        Some(SelectedTunnelConnection {
            member_id: member.member_id,
            endpoint_identity: member.endpoint_identity.clone(),
            connection: member.connection.clone(),
            active_streams: member.active_streams.clone(),
        })
    }

    pub(crate) async fn try_register(
        &self,
        connection: Arc<RelayTunnel>,
        endpoint_identity: EndpointIdentity,
    ) -> Result<(), AdmissionRejection> {
        let mut members_guard = self.members.write().await;
        if members_guard.len() >= self.max_members {
            return Err(AdmissionRejection {
                limit: AdmissionLimit::TunnelConnectionsPerTunnel,
                active_work: members_guard.len(),
            });
        }
        let admission_permit = self.admission.try_acquire(&endpoint_identity)?;
        let member_id = self.next_member_id.fetch_add(1, Ordering::Relaxed);
        let lifecycle = MemberLifecycle::new();
        // Count before the watcher can observe a close, so the live gauge never goes negative.
        self.metrics.tunnel_connection_accepted();
        let close_watcher = self.spawn_close_watcher(
            member_id,
            endpoint_identity.clone(),
            connection.clone(),
            lifecycle.clone(),
        );

        let log_context = connection.log_context();
        let before = members_guard.len();
        members_guard.push(PoolMember {
            member_id,
            endpoint_identity: endpoint_identity.clone(),
            connection,
            active_streams: Arc::new(AtomicUsize::new(0)),
            close_watcher,
            _admission_permit: admission_permit,
            lifecycle,
        });
        self.resized(before, members_guard.len());
        drop(members_guard);
        crate::relay_connection_log::sync_in_context(log_context, || {
            runtime_log::relay_tunnel_connection_accepted(&endpoint_identity);
        });
        Ok(())
    }

    #[cfg(test)]
    pub(crate) async fn register(
        &self,
        connection: Arc<RelayTunnel>,
        endpoint_identity: EndpointIdentity,
    ) {
        self.try_register(connection, endpoint_identity)
            .await
            .expect("default test admission limits should accept the connection");
    }

    /// Every member's connection, each marked as ending for Relay shutdown.
    pub(crate) async fn connections_for_shutdown(&self) -> Vec<Arc<RelayTunnel>> {
        self.members
            .read()
            .await
            .iter()
            .map(|member| {
                member.lifecycle.mark(CLOSE_CAUSE_SHUTDOWN);
                member.connection.clone()
            })
            .collect()
    }

    pub(crate) async fn connections(&self) -> Vec<Arc<RelayTunnel>> {
        self.members
            .read()
            .await
            .iter()
            .map(|member| member.connection.clone())
            .collect()
    }

    /// Close every member for Relay shutdown.
    pub(crate) async fn close_all_connections(&self, reason: &'static [u8]) -> usize {
        let connections = self.connections_for_shutdown().await;
        for connection in &connections {
            connection.close(reason);
        }
        connections.len()
    }

    pub(crate) async fn close_connections_for_identities(
        &self,
        identities: &std::collections::HashSet<EndpointIdentity>,
        reason: &'static [u8],
    ) -> usize {
        let connections = self
            .members
            .read()
            .await
            .iter()
            .filter(|member| identities.contains(&member.endpoint_identity))
            .map(|member| {
                member.lifecycle.mark(CLOSE_CAUSE_REPLACED);
                member.connection.clone()
            })
            .collect::<Vec<_>>();
        let mut closed = 0;
        for connection in connections {
            connection.close(reason);
            closed += 1;
        }
        closed
    }

    /// Remove every live member without closing their connections.
    ///
    /// Used when Tunnel indices change across an authorization commit so
    /// surviving connections can be adopted into the pool that matches their
    /// Endpoint identity under the new snapshot. The caller's `adopt_member`
    /// aborts the previous close watcher; members that are not adopted keep
    /// their watcher so revocation still logs termination against the empty
    /// prior pool list.
    pub(crate) async fn take_members(&self) -> Vec<TakenPoolMember> {
        let members = std::mem::take(&mut *self.members.write().await);
        self.resized(members.len(), 0);
        members
            .into_iter()
            .map(|member| TakenPoolMember {
                endpoint_identity: member.endpoint_identity,
                connection: member.connection,
                active_streams: member.active_streams,
                close_watcher: member.close_watcher,
                admission_permit: member._admission_permit,
                lifecycle: member.lifecycle,
            })
            .collect()
    }

    /// Keep the members as they are until the guard goes, which stops a policy change there.
    #[cfg(test)]
    pub(crate) async fn hold_members(&self) -> impl Sized + use<> {
        self.members.clone().read_owned().await
    }

    /// Remove `connection`'s membership without closing it.
    pub(crate) async fn take_member(
        &self,
        connection: &Arc<RelayTunnel>,
    ) -> Option<TakenPoolMember> {
        let mut members = self.members.write().await;
        let index = members
            .iter()
            .position(|member| Arc::ptr_eq(&member.connection, connection))?;
        let before = members.len();
        let member = members.remove(index);
        self.resized(before, members.len());
        Some(TakenPoolMember {
            endpoint_identity: member.endpoint_identity,
            connection: member.connection,
            active_streams: member.active_streams,
            close_watcher: member.close_watcher,
            admission_permit: member._admission_permit,
            lifecycle: member.lifecycle,
        })
    }

    /// Whether `connection` is a member here.
    pub(crate) async fn has_member(&self, connection: &Arc<RelayTunnel>) -> bool {
        self.members
            .read()
            .await
            .iter()
            .any(|member| Arc::ptr_eq(&member.connection, connection))
    }

    /// Move `connection` here from `other` if it is a member there and another member fits under
    /// this pool's limit. Returns whether it moved.
    pub(crate) async fn adopt_from(&self, other: &Self, connection: &Arc<RelayTunnel>) -> bool {
        // Held throughout, so that several moves at once share the room there is.
        let mut members = self.members.write().await;
        if members.len() >= self.max_members {
            return false;
        }
        let Some(member) = other.take_member(connection).await else {
            return false;
        };
        member.close_watcher.abort();
        self.place(&mut members, member);
        true
    }

    /// Place a previously taken member into this pool with exactly one close watcher.
    ///
    /// Aborts the watcher from the previous pool and starts a new one bound to
    /// this pool so remaps do not accumulate duplicate termination tasks.
    /// Realignment preserves existing healthy connections even if combining
    /// pools temporarily exceeds the per-Tunnel admission limit; subsequent
    /// registrations remain rejected until churn restores capacity.
    pub(crate) async fn adopt_member(&self, member: TakenPoolMember) {
        member.close_watcher.abort();
        // Hold the destination lock first, as registration does: a watcher that observes an
        // early close must find this member to remove.
        let mut members = self.members.write().await;
        self.place(&mut members, member);
    }

    /// Add a member whose previous close watcher was aborted.
    fn place(&self, members: &mut Vec<PoolMember>, member: TakenPoolMember) {
        let TakenPoolMember {
            endpoint_identity,
            connection,
            active_streams,
            admission_permit,
            lifecycle,
            ..
        } = member;
        let member_id = self.next_member_id.fetch_add(1, Ordering::Relaxed);
        let close_watcher = self.spawn_close_watcher(
            member_id,
            endpoint_identity.clone(),
            connection.clone(),
            lifecycle.clone(),
        );
        let before = members.len();
        members.push(PoolMember {
            member_id,
            endpoint_identity,
            connection,
            active_streams,
            close_watcher,
            _admission_permit: admission_permit,
            lifecycle,
        });
        self.resized(before, members.len());
    }

    #[cfg(test)]
    pub(crate) async fn retained_endpoint_identities(&self) -> Vec<EndpointIdentity> {
        self.members
            .read()
            .await
            .iter()
            .map(|member| member.endpoint_identity.clone())
            .collect()
    }

    pub(crate) async fn connection_count(&self) -> usize {
        self.members.read().await.len()
    }
}

#[cfg(test)]
mod tests {
    use crate::metrics::RelayMetrics;

    #[test]
    fn peer_closes_count_as_clean_only_with_session_code_zero_or_no_error() {
        use super::{TunnelCloseReason, classify_close};
        use crate::tunnel::session_close_code;

        let application = |code: quinn::VarInt| {
            quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
                error_code: code,
                reason: bytes::Bytes::new(),
            })
        };
        let transport = |code| {
            quinn::ConnectionError::ConnectionClosed(quinn::ConnectionClose {
                error_code: code,
                frame_type: None,
                reason: bytes::Bytes::new(),
            })
        };
        assert_eq!(
            classify_close(&application(session_close_code(0))),
            TunnelCloseReason::Closed
        );
        for dropped in [
            session_close_code(1),
            quinn::VarInt::from_u32(0),
            // HTTP/3 H3_NO_ERROR, the code before the WebTransport cutover.
            quinn::VarInt::from_u32(0x100),
        ] {
            assert_eq!(
                classify_close(&application(dropped)),
                TunnelCloseReason::Dropped,
                "{dropped}"
            );
        }
        assert_eq!(
            classify_close(&transport(quinn::TransportErrorCode::NO_ERROR)),
            TunnelCloseReason::Closed
        );
        assert_eq!(
            classify_close(&transport(quinn::TransportErrorCode::PROTOCOL_VIOLATION)),
            TunnelCloseReason::Dropped
        );
        assert_eq!(
            classify_close(&quinn::ConnectionError::LocallyClosed),
            TunnelCloseReason::Closed
        );
        assert_eq!(
            classify_close(&quinn::ConnectionError::TimedOut),
            TunnelCloseReason::Dropped
        );
        assert_eq!(
            classify_close(&quinn::ConnectionError::Reset),
            TunnelCloseReason::Dropped
        );
    }
    use std::io::{self, Write};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::{Arc, Mutex};

    use crate::tunnel::{
        RelayTunnel,
        test_support::{EndpointPeer, establish_peers, test_relay_tunnel_config},
    };
    use quinn::Endpoint;
    use rcgen::generate_simple_self_signed;
    use rustls::RootCertStore;
    use rustls::pki_types::pem::Error as PemError;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::time::{Duration, timeout};
    use tracing_subscriber::Layer;
    use tracing_subscriber::fmt::writer::MakeWriter;
    use tracing_subscriber::layer::SubscriberExt;

    use super::TunnelPool;

    use crate::relay::admission::{
        AdmissionLimit, RelayAdmissionLimits, TunnelConnectionAdmission,
    };
    use crate::tls_material::{certificate_chain_from_pem, private_key_from_pem};
    use crate::{
        GeneratedEndpointIdentity, generate_endpoint_identity, make_endpoint_tunnel_h3_config,
    };

    #[tokio::test(flavor = "current_thread")]
    async fn closes_only_connections_matching_endpoint_identities() -> io::Result<()> {
        let first_identity = generate_test_endpoint_identity()?;
        let second_identity = generate_test_endpoint_identity()?;
        let first_fixture = TunnelConnectionFixture::connect(&first_identity).await?;
        let second_fixture = TunnelConnectionFixture::connect(&second_identity).await?;
        let pool = TunnelPool::new();
        pool.register(
            first_fixture.relay_connection.clone(),
            first_identity.endpoint_identity.clone(),
        )
        .await;
        pool.register(
            second_fixture.relay_connection.clone(),
            second_identity.endpoint_identity.clone(),
        )
        .await;

        let mut revoke = std::collections::HashSet::new();
        revoke.insert(first_identity.endpoint_identity.clone());
        assert_eq!(
            pool.close_connections_for_identities(&revoke, b"authorization revoked")
                .await,
            1
        );

        timeout(
            Duration::from_secs(1),
            first_fixture.relay_connection.closed(),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "revoked connection should close"))?;
        timeout(Duration::from_secs(1), async {
            loop {
                if pool.connection_count().await == 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "revoked pool member should be removed after close",
            )
        })?;
        assert_eq!(
            pool.retained_endpoint_identities().await,
            vec![second_identity.endpoint_identity.clone()]
        );
        assert_eq!(pool.connection_count().await, 1);
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn registers_multiple_same_tunnel_connections_without_replacement() -> io::Result<()> {
        let endpoint_identity = generate_test_endpoint_identity()?;
        let first_fixture = TunnelConnectionFixture::connect(&endpoint_identity).await?;
        let second_fixture = TunnelConnectionFixture::connect(&endpoint_identity).await?;
        let pool = TunnelPool::new();
        let first_remote_addr = first_fixture.relay_connection.remote_address();
        let second_remote_addr = second_fixture.relay_connection.remote_address();
        let expected_first_log = format!(
            "relay tunnel connection accepted: endpoint-identity={}",
            endpoint_identity.endpoint_identity
        );
        let expected_second_log = format!(
            "relay tunnel connection accepted: endpoint-identity={}",
            endpoint_identity.endpoint_identity
        );
        let pool_for_registration = pool.clone();
        let endpoint_identity_for_registration = endpoint_identity.endpoint_identity.clone();
        let expected_first_log_for_wait = expected_first_log.clone();
        let expected_second_log_for_wait = expected_second_log.clone();

        let output = capture_logs(|buffer| async move {
            pool_for_registration
                .register(
                    first_fixture.relay_connection.clone(),
                    endpoint_identity_for_registration.clone(),
                )
                .await;
            wait_for_log(&buffer, expected_first_log_for_wait.as_str()).await;
            pool_for_registration
                .register(
                    second_fixture.relay_connection.clone(),
                    endpoint_identity_for_registration,
                )
                .await;
            wait_for_log(&buffer, expected_second_log_for_wait.as_str()).await;
        })
        .await;

        assert!(output.contains(&expected_first_log));
        assert!(output.contains(&expected_second_log));
        assert!(!output.contains(first_remote_addr.to_string().as_str()));
        assert!(!output.contains(second_remote_addr.to_string().as_str()));
        assert_eq!(pool.connection_count().await, 2);
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn per_tunnel_saturation_preserves_existing_connection_and_recovers_after_churn()
    -> io::Result<()> {
        let endpoint_identity = generate_test_endpoint_identity()?;
        let first_fixture = TunnelConnectionFixture::connect(&endpoint_identity).await?;
        let rejected_fixture = TunnelConnectionFixture::connect(&endpoint_identity).await?;
        let limits = RelayAdmissionLimits {
            max_tunnel_connections: 4,
            max_tunnel_connections_per_tunnel: 1,
            max_tunnel_connections_per_identity: 4,
            ..RelayAdmissionLimits::for_test()
        };
        let pool = TunnelPool::with_admission(
            TunnelConnectionAdmission::new(limits),
            RelayMetrics::for_test(),
        );

        assert!(
            pool.try_register(
                first_fixture.relay_connection.clone(),
                endpoint_identity.endpoint_identity.clone(),
            )
            .await
            .is_ok()
        );
        assert!(matches!(
            pool.try_register(
                rejected_fixture.relay_connection,
                endpoint_identity.endpoint_identity.clone(),
            )
            .await,
            Err(crate::relay::admission::AdmissionRejection {
                limit: AdmissionLimit::TunnelConnectionsPerTunnel,
                active_work: 1,
            })
        ));
        assert_eq!(pool.connection_count().await, 1);

        first_fixture.relay_connection.close(b"test churn");
        timeout(Duration::from_secs(1), async {
            while pool.connection_count().await != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "pool should release capacity"))?;

        let recovered_fixture = TunnelConnectionFixture::connect(&endpoint_identity).await?;
        assert!(
            pool.try_register(
                recovered_fixture.relay_connection,
                endpoint_identity.endpoint_identity,
            )
            .await
            .is_ok()
        );
        assert_eq!(pool.connection_count().await, 1);
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn selects_least_active_connection_and_round_robins_equal_load_ties() -> io::Result<()> {
        let endpoint_identity = generate_test_endpoint_identity()?;
        let first_fixture = TunnelConnectionFixture::connect(&endpoint_identity).await?;
        let second_fixture = TunnelConnectionFixture::connect(&endpoint_identity).await?;
        let pool = TunnelPool::new();
        pool.register(
            first_fixture.relay_connection.clone(),
            endpoint_identity.endpoint_identity.clone(),
        )
        .await;
        pool.register(
            second_fixture.relay_connection.clone(),
            endpoint_identity.endpoint_identity.clone(),
        )
        .await;

        let first_selection = pool
            .select_connection()
            .await
            .expect("first pool member should be selectable");
        let first_selected_addr = first_selection.connection().remote_address();
        let first_stream_guard = first_selection.record_open_stream();

        let second_selection = pool
            .select_connection()
            .await
            .expect("second pool member should be selectable");
        assert_ne!(
            second_selection.connection().remote_address(),
            first_selected_addr,
            "equal-load ties should rotate to the other member"
        );
        let second_stream_guard = second_selection.record_open_stream();

        drop(first_stream_guard);
        drop(second_stream_guard);

        let third_selection = pool
            .select_connection()
            .await
            .expect("pool should still select a member after loads return to zero");
        let third_selected_addr = third_selection.connection().remote_address();
        let third_stream_guard = third_selection.record_open_stream();

        let fourth_selection = pool
            .select_connection()
            .await
            .expect("pool should place onto the least-active member");
        assert_ne!(
            fourth_selection.connection().remote_address(),
            third_selected_addr,
            "the zero-load member should win once the selected member becomes busier"
        );
        assert_eq!(third_selection.active_stream_count(), 1);
        assert_eq!(fourth_selection.active_stream_count(), 0);

        drop(third_stream_guard);
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn never_selects_a_withdrawn_connection_even_with_the_lowest_load() -> io::Result<()> {
        let endpoint_identity = generate_test_endpoint_identity()?;
        let withdrawn = TunnelConnectionFixture::connect(&endpoint_identity).await?;
        let eligible = TunnelConnectionFixture::connect(&endpoint_identity).await?;
        let pool = TunnelPool::new();
        for fixture in [&withdrawn, &eligible] {
            pool.register(
                fixture.relay_connection.clone(),
                endpoint_identity.endpoint_identity.clone(),
            )
            .await;
        }

        withdrawn.endpoint_connection.send_withdrawal().await?;
        timeout(Duration::from_secs(1), async {
            while withdrawn.relay_connection.accepts_visitors() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "withdrawal should commit"))?;

        let mut guards = Vec::new();
        for _ in 0..3 {
            let selected = pool
                .select_connection()
                .await
                .expect("the eligible member stays selectable");
            assert_eq!(
                selected.connection().remote_address(),
                eligible.relay_connection.remote_address()
            );
            guards.push(selected.record_open_stream());
        }
        drop(guards);

        eligible.relay_connection.close(b"test churn");
        timeout(Duration::from_secs(1), async {
            while pool.connection_count().await != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "closed member should leave"))?;
        assert!(
            pool.select_connection().await.is_none(),
            "a pool of withdrawn members has no placement target"
        );
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn closes_all_connections_and_clears_the_pool() -> io::Result<()> {
        let endpoint_identity = generate_test_endpoint_identity()?;
        let fixture = TunnelConnectionFixture::connect(&endpoint_identity).await?;
        let pool = TunnelPool::new();
        let remote_addr = fixture.relay_connection.remote_address();
        let expected_closed_log = format!(
            "relay tunnel connection closed: endpoint-identity={}",
            endpoint_identity.endpoint_identity
        );
        let pool_for_registration = pool.clone();
        let endpoint_identity_for_registration = endpoint_identity.endpoint_identity.clone();
        let expected_closed_log_for_wait = expected_closed_log.clone();

        let output = capture_logs(|buffer| async move {
            pool_for_registration
                .register(
                    fixture.relay_connection.clone(),
                    endpoint_identity_for_registration,
                )
                .await;
            assert_eq!(
                pool_for_registration
                    .close_all_connections(b"graceful shutdown")
                    .await,
                1
            );
            wait_for_log(&buffer, expected_closed_log_for_wait.as_str()).await;
        })
        .await;

        assert!(output.contains(&expected_closed_log));
        assert!(!output.contains(remote_addr.to_string().as_str()));
        assert_eq!(pool.connection_count().await, 0);
        Ok(())
    }

    #[derive(Clone, Default)]
    struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

    struct BufferWriter(SharedBuffer);

    impl SharedBuffer {
        fn read(&self) -> String {
            String::from_utf8(self.0.lock().expect("buffer mutex poisoned").clone())
                .expect("runtime log output must be valid UTF-8")
        }
    }

    impl Write for BufferWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .0
                .lock()
                .expect("buffer mutex poisoned")
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'writer> MakeWriter<'writer> for SharedBuffer {
        type Writer = BufferWriter;

        fn make_writer(&'writer self) -> Self::Writer {
            BufferWriter(self.clone())
        }
    }

    async fn capture_logs<F, Fut>(action: F) -> String
    where
        F: FnOnce(SharedBuffer) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let buffer = SharedBuffer::default();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_writer(buffer.clone())
                .with_ansi(false)
                .without_time()
                .with_target(false)
                .with_filter(
                    tracing_subscriber::filter::Targets::new()
                        .with_target("runewarp", tracing::Level::DEBUG),
                ),
        );
        let _guard = tracing::subscriber::set_default(subscriber);
        action(buffer.clone()).await;
        buffer.read()
    }

    async fn wait_for_log(buffer: &SharedBuffer, needle: &str) {
        timeout(Duration::from_secs(1), async {
            loop {
                if buffer.read().contains(needle) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("expected log line to be emitted within timeout");
    }

    struct TunnelConnectionFixture {
        _relay_endpoint: Endpoint,
        _endpoint_quic: Endpoint,
        endpoint_connection: EndpointPeer,
        relay_connection: Arc<RelayTunnel>,
    }

    impl TunnelConnectionFixture {
        async fn connect(endpoint_identity: &GeneratedEndpointIdentity) -> io::Result<Self> {
            let (certificate, private_key) = make_self_signed_cert("tunnel.example.test")?;
            let relay_endpoint = Endpoint::server(
                test_relay_tunnel_config(
                    vec![certificate.clone()],
                    private_key_from_der(&private_key),
                    std::slice::from_ref(&endpoint_identity.endpoint_identity),
                )
                .map_err(io::Error::other)?,
                localhost(0),
            )
            .map_err(io::Error::other)?;
            let relay_addr = relay_endpoint.local_addr()?;

            let mut endpoint_quic = Endpoint::client(localhost(0)).map_err(io::Error::other)?;
            endpoint_quic.set_default_client_config(
                make_endpoint_tunnel_h3_config(
                    root_store_with(&certificate)?,
                    endpoint_certificate_chain(endpoint_identity)?,
                    endpoint_private_key(endpoint_identity)?,
                )
                .map_err(io::Error::other)?,
            );

            let accept_connection = async {
                let incoming = timeout(Duration::from_secs(1), relay_endpoint.accept())
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "accept timed out"))?
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::UnexpectedEof, "relay QUIC socket closed")
                    })?;
                timeout(Duration::from_secs(1), incoming)
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "handshake timed out"))?
                    .map_err(io::Error::other)
            };
            let connect_endpoint = async {
                let connect = endpoint_quic
                    .connect(relay_addr, "tunnel.example.test")
                    .map_err(io::Error::other)?;
                timeout(Duration::from_secs(1), connect)
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))?
                    .map_err(io::Error::other)
            };
            let (relay_connection, endpoint_connection) =
                tokio::try_join!(accept_connection, connect_endpoint)?;
            let (relay_connection, endpoint_connection) =
                establish_peers(relay_connection, endpoint_connection, 1024).await?;

            Ok(Self {
                _relay_endpoint: relay_endpoint,
                _endpoint_quic: endpoint_quic,
                endpoint_connection,
                relay_connection,
            })
        }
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
    #[test]
    fn changing_active_load_cannot_hide_a_nonempty_pool() {
        let mut observations = 0;
        let selected = super::least_active_index(1, 0, |_| {
            observations += 1;
            // Another Visitor registers after the first observation, while the member stays live.
            Some(observations - 1)
        });
        assert_eq!(selected, Some(0));
    }
}
