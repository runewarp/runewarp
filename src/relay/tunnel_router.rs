use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::sync::RwLock as StdRwLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::tunnel::RelayTunnel;
use futures_util::future::{AbortHandle, AbortRegistration, Abortable, Aborted};
use tokio::sync::{Notify, OwnedSemaphorePermit, RwLock};

use crate::metrics::RelayMetrics;
use crate::{EndpointIdentity, PublicHostname, RelayHostname, RelayTunnelConfig};

#[cfg(test)]
use super::admission::AdmissionRejection;
#[cfg(test)]
use super::admission::RelayAdmissionLimits;
use super::admission::{RelayAdmissionPolicy, TunnelConnectionAdmission};
use super::authorization::{
    AuthorizationContinuity, AuthorizationSnapshot, AuthorizationState, PeerPolicy,
    PreparedAuthorization, RelayAuthorization,
};
use super::readiness::ReadinessGate;
use super::tunnel_pool::{ActiveStreamGuard, SelectedTunnelConnection, TunnelPool};

pub(crate) enum TunnelRouteOutcome {
    Unauthorized,
    /// The Public hostname is authorized, but the canonical Visitor source IP is outside the
    /// winning Tunnel's `visitor-networks` allowlist.
    SourceNotAllowed,
    /// An Authorization replacement committed between Tunnel selection and pending reservation.
    Superseded,
    PendingLimit {
        active_work: usize,
        limit: usize,
    },
    NoActiveTunnelConnection,
    /// Shutdown or drain sealed new Visitor placement.
    ShuttingDown,
    Connected(VisitorRoute),
}

/// Why a routed Visitor could not register as active work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum VisitorWorkRejection {
    /// Shutdown or drain sealed new Visitor placement after routing.
    ShuttingDown,
    /// An Authorization replacement after routing no longer maps the hostname to this
    /// connection's Tunnel.
    Unauthorized,
}

#[cfg(test)]
pub(crate) enum TunnelRegistrationOutcome {
    Registered,
    Rejected(AdmissionRejection),
    /// The router stopped accepting connections for shutdown.
    Closed,
    /// The Endpoint identity maps to no Tunnel under the current authorization.
    Unmapped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LiveWorkDispatch {
    pub connections_closed: usize,
    pub streams_reset: usize,
}

/// What one Static Authorization replacement did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StaticAuthorizationChange {
    /// The candidate is equivalent to the live snapshot: nothing was committed or rebuilt.
    Unchanged,
    Applied(AuthorizationChangeSummary),
}

/// Counts for one committed Authorization replacement.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct AuthorizationChangeSummary {
    pub identities_added: usize,
    pub identities_removed: usize,
    pub hostname_patterns_added: usize,
    pub hostname_patterns_removed: usize,
    pub connections_closed: usize,
    pub streams_reset: usize,
}

struct ActiveVisitorWorkRecord {
    public_hostname: PublicHostname,
    visitor_source: IpAddr,
    member_id: u64,
    endpoint_identity: EndpointIdentity,
    abort_handle: AbortHandle,
    abort_requested: bool,
}

struct PendingVisitorWorkRecord {
    /// Index in the current snapshot. None once cancelled, while cleanup still owns the route.
    tunnel_index: Option<usize>,
    public_hostname: PublicHostname,
    visitor_source: IpAddr,
    endpoint_identity: EndpointIdentity,
    abort_handle: AbortHandle,
}

#[derive(Clone, Default)]
pub(super) struct RedirectCancel {
    cancelled: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl RedirectCancel {
    pub(super) fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    pub(super) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub(super) async fn wait_cancelled(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

struct ActiveHttpRedirectRecord {
    public_hostname: PublicHostname,
    visitor_source: IpAddr,
    cancel: RedirectCancel,
    abort_requested: bool,
}

/// Tracks an authorized HTTP redirect from decision until its socket closes.
pub(super) struct ActiveHttpRedirect {
    redirect_id: u64,
    state: Arc<ActiveVisitorWorkState>,
}

impl Drop for ActiveHttpRedirect {
    fn drop(&mut self) {
        let removed = self
            .state
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .redirects
            .remove(&self.redirect_id)
            .is_some();
        if removed {
            self.state.work_released.notify_waiters();
        }
    }
}

struct PendingLinkWorkRecord {
    caller: EndpointIdentity,
    target: EndpointIdentity,
    abort_handle: AbortHandle,
    abort_requested: bool,
}

/// Tracks a pending Endpoint link setup from admission through offer and commit.
pub(super) struct PendingLinkWork {
    pending_id: u64,
    state: Arc<ActiveVisitorWorkState>,
    abort_registration: Option<AbortRegistration>,
}

impl PendingLinkWork {
    pub(super) async fn run<F>(mut self, future: F) -> Result<F::Output, Aborted>
    where
        F: Future,
    {
        let registration = self
            .abort_registration
            .take()
            .expect("pending link work abort registration is consumed once");
        // Drop the inner setup future (and its HostLeg, LinkPermits, ActiveStreamGuard and
        // LinkRequest) before `self` drops and notifies release.
        let output = Abortable::new(future, registration).await;
        drop(self);
        output
    }
}

impl Drop for PendingLinkWork {
    fn drop(&mut self) {
        let removed = self
            .state
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pending_links
            .remove(&self.pending_id)
            .is_some();
        if removed {
            self.state.work_released.notify_waiters();
        }
    }
}

struct CancelledVisitorWork {
    pending: Vec<u64>,
    streams: Vec<u64>,
    redirects: Vec<u64>,
    pending_links: Vec<u64>,
}

impl CancelledVisitorWork {
    fn is_empty(&self) -> bool {
        self.pending.is_empty()
            && self.streams.is_empty()
            && self.redirects.is_empty()
            && self.pending_links.is_empty()
    }
}

struct ActiveVisitorWorkState {
    inner: StdMutex<ActiveVisitorWorkSet>,
    quiescent: Notify,
    /// Signals waiting authorization withdrawals that a tracked work item was released.
    work_released: Notify,
    /// Signals the Managed state reporter that a reported fact may have changed.
    reported_state_changed: Arc<Notify>,
}

struct ActiveVisitorWorkSet {
    work: HashMap<u64, ActiveVisitorWorkRecord>,
    pending_work: HashMap<u64, PendingVisitorWorkRecord>,
    pending_by_tunnel: Vec<usize>,
    /// Active authorized HTTP redirects (decision through socket close). Never counted as Visitors.
    redirects: HashMap<u64, ActiveHttpRedirectRecord>,
    /// Pending Endpoint link setups (admission through offer and commit).
    pending_links: HashMap<u64, PendingLinkWorkRecord>,
    /// Legs of committed links, two for each, until each leg retires.
    link_legs: usize,
    sealed: bool,
}

impl ActiveVisitorWorkSet {
    fn remove_pending(&mut self, id: u64) -> bool {
        let Some(record) = self.pending_work.remove(&id) else {
            return false;
        };
        if let Some(index) = record.tunnel_index {
            self.pending_by_tunnel[index] -= 1;
        }
        true
    }

    /// Indices are snapshot-local. Even when a pool survives, its grants can split or merge.
    fn reassign_pending(&mut self, snapshot: &AuthorizationSnapshot) -> Vec<u64> {
        self.pending_by_tunnel = vec![0; snapshot.tunnel_count()];
        let mut cancelled = Vec::new();
        for (&id, record) in &mut self.pending_work {
            if record.tunnel_index.is_some() {
                record.tunnel_index = authorized_tunnel(
                    &record.public_hostname,
                    record.visitor_source,
                    &record.endpoint_identity,
                    snapshot,
                );
                if record.tunnel_index.is_none() {
                    record.abort_handle.abort();
                }
            }
            if let Some(index) = record.tunnel_index {
                self.pending_by_tunnel[index] += 1;
            } else {
                cancelled.push(id);
            }
        }
        cancelled
    }

    /// Placed work that has not ended.
    fn in_flight(&self) -> usize {
        let in_flight = self.work.len();
        in_flight + self.link_legs
    }
}

/// One leg of a link as placed work. Dropping it returns the charge.
pub(super) struct LinkLegCharge(Arc<ActiveVisitorWorkState>);

impl Drop for LinkLegCharge {
    fn drop(&mut self) {
        let mut inner = self
            .0
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.link_legs -= 1;
        drop(inner);
        self.0.quiescent.notify_waiters();
        self.0.reported_state_changed.notify_one();
    }
}

pub(super) struct ActiveVisitorAdmission {
    pending_id: u64,
    state: Arc<ActiveVisitorWorkState>,
    abort_registration: Option<AbortRegistration>,
    pending: bool,
}

impl Drop for ActiveVisitorAdmission {
    fn drop(&mut self) {
        if self.pending {
            let removed = self
                .state
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove_pending(self.pending_id);
            if removed {
                self.state.quiescent.notify_waiters();
                self.state.work_released.notify_waiters();
            }
        }
    }
}

pub(crate) struct VisitorRoute {
    connection: SelectedTunnelConnection,
    authorization: Arc<AuthorizationSnapshot>,
    admission: ActiveVisitorAdmission,
}

impl std::fmt::Debug for VisitorRoute {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VisitorRoute")
            .field("pending_id", &self.admission.pending_id)
            .finish_non_exhaustive()
    }
}

impl VisitorRoute {
    pub(crate) fn connection(&self) -> Arc<RelayTunnel> {
        self.connection.connection()
    }

    pub(crate) async fn run_pending<F>(&mut self, future: F) -> Result<F::Output, Aborted>
    where
        F: Future,
    {
        let registration = self
            .admission
            .abort_registration
            .take()
            .expect("pending Visitor placement abort registration is consumed once");
        Abortable::new(future, registration).await
    }

    #[cfg(test)]
    fn selected_connection(&self) -> SelectedTunnelConnection {
        self.connection.clone()
    }

    #[cfg(test)]
    fn endpoint_identity(&self) -> &EndpointIdentity {
        self.connection.endpoint_identity()
    }
}

pub(crate) struct ActiveVisitorWork {
    stream_id: u64,
    state: Arc<ActiveVisitorWorkState>,
    abort_registration: Option<AbortRegistration>,
    active_stream_permit: Option<OwnedSemaphorePermit>,
    member_load: Option<ActiveStreamGuard>,
}

impl ActiveVisitorWork {
    pub(crate) async fn run<F>(mut self, future: F) -> Result<F::Output, Aborted>
    where
        F: Future,
    {
        let registration = self
            .abort_registration
            .take()
            .expect("active Visitor work abort registration is consumed once");
        // Drop the inner future (and its sockets/Tunnel streams) before `self` drops and notifies release.
        let output = Abortable::new(future, registration).await;
        drop(self);
        output
    }
}

impl Drop for ActiveVisitorWork {
    fn drop(&mut self) {
        drop(self.active_stream_permit.take());
        drop(self.member_load.take());
        let removed = self
            .state
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .work
            .remove(&self.stream_id)
            .is_some();
        if removed {
            self.state.quiescent.notify_waiters();
            self.state.work_released.notify_waiters();
            self.state.reported_state_changed.notify_one();
        }
    }
}

#[derive(Clone)]
pub(crate) struct TunnelRouter {
    authorization: Arc<AuthorizationState>,
    tunnel_pools: Arc<RwLock<Vec<TunnelPool>>>,
    /// Joined connections that host no Tunnel. They hold a session slot and are never placed on.
    /// Joined connections that host nothing: callers only.
    callers: TunnelPool,
    // std lock so registration, revocation, and drop cleanup stay synchronous.
    visitor_work: Arc<ActiveVisitorWorkState>,
    /// Serializes authorization commits through cleanup wait without blocking unrelated routing.
    commit_lock: Arc<tokio::sync::Mutex<()>>,
    next_stream_id: Arc<AtomicU64>,
    accepting_tunnel_connections: Arc<AtomicBool>,
    tunnel_connection_admission: TunnelConnectionAdmission,
    shared_pending_limit: Option<usize>,
    readiness: Arc<StdRwLock<Option<ReadinessGate>>>,
    first_apply_completed: Arc<AtomicBool>,
    /// Set once shutdown starts closing every Tunnel connection, so Visitors cut by that close
    /// count as cancelled rather than as errors.
    closing_all: Arc<AtomicBool>,
    metrics: RelayMetrics,
    /// Test-only pause between choosing a Tunnel pool and inserting into it.
    #[cfg(test)]
    registration_pause: Arc<StdMutex<Option<RegistrationPause>>>,
    /// Test-only pause right before `Setup::commit` acquires the pools lock.
    #[cfg(test)]
    link_commit_pause: Arc<StdMutex<Option<RegistrationPause>>>,
    /// Test-only pause in `admit` between `callable_pool` and `reserve_pending_link_work`.
    #[cfg(test)]
    link_admit_pause: Arc<StdMutex<Option<RegistrationPause>>>,
}

#[cfg(test)]
struct RegistrationPause {
    reached: tokio::sync::oneshot::Sender<()>,
    resume: tokio::sync::oneshot::Receiver<()>,
}

impl TunnelRouter {
    /// Pause the next registration after it chooses its pool. Returns (reached, resume).
    #[cfg(test)]
    pub(crate) fn pause_next_registration(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        *self
            .registration_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(RegistrationPause {
            reached: reached_tx,
            resume: resume_rx,
        });
        (reached_rx, resume_tx)
    }

    #[cfg(test)]
    async fn registration_paused(&self) {
        let pause = self
            .registration_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(pause) = pause {
            let _ = pause.reached.send(());
            let _ = pause.resume.await;
        }
    }

    /// Pause the next link setup right before `Setup::commit` (after `offer.accept()`).
    #[cfg(test)]
    pub(crate) fn pause_next_link_commit(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        *self
            .link_commit_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(RegistrationPause {
            reached: reached_tx,
            resume: resume_rx,
        });
        (reached_rx, resume_tx)
    }

    #[cfg(test)]
    pub(super) async fn link_commit_paused(&self) {
        let pause = self
            .link_commit_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(pause) = pause {
            let _ = pause.reached.send(());
            let _ = pause.resume.await;
        }
    }

    /// Pause the next link admission between pool lookup and pending reservation.
    #[cfg(test)]
    pub(crate) fn pause_next_link_admit(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        *self
            .link_admit_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(RegistrationPause {
            reached: reached_tx,
            resume: resume_rx,
        });
        (reached_rx, resume_tx)
    }

    #[cfg(test)]
    pub(super) async fn link_admit_paused(&self) {
        let pause = self
            .link_admit_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(pause) = pause {
            let _ = pause.reached.send(());
            let _ = pause.resume.await;
        }
    }

    /// Whether new Visitor placement could still be admitted.
    pub(crate) fn admits_new_visitor_work(&self) -> bool {
        !self
            .visitor_work
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .sealed
    }

    /// Charge both legs of a link that is about to commit, the caller's first. `None` once
    /// placement is sealed: what the seal finds charged is all that can still commit.
    pub(super) fn charge_link(&self) -> Option<[LinkLegCharge; 2]> {
        let mut inner = self
            .visitor_work
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if inner.sealed {
            return None;
        }
        inner.link_legs += 2;
        drop(inner);
        self.visitor_work.reported_state_changed.notify_one();
        Some([(); 2].map(|()| LinkLegCharge(self.visitor_work.clone())))
    }

    pub(super) fn reserve_pending_link_work(
        &self,
        caller: EndpointIdentity,
        target: EndpointIdentity,
    ) -> Result<PendingLinkWork, crate::tunnel::LinkRefusal> {
        let mut inner = self
            .visitor_work
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let current = self.authorization.current();
        let allowed = current
            .tunnel_index_for_endpoint_identity(&target)
            .is_some_and(|index| current.allows_caller(index, &caller));
        if inner.sealed || !allowed {
            return Err(crate::tunnel::LinkRefusal::Unavailable);
        }
        let pending_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let (abort_handle, abort_registration) = AbortHandle::new_pair();
        inner.pending_links.insert(
            pending_id,
            PendingLinkWorkRecord {
                caller,
                target,
                abort_handle,
                abort_requested: false,
            },
        );
        Ok(PendingLinkWork {
            pending_id,
            state: self.visitor_work.clone(),
            abort_registration: Some(abort_registration),
        })
    }

    fn reserve_pending_visitor_work(
        &self,
        snapshot: &Arc<AuthorizationSnapshot>,
        tunnel_index: usize,
        public_hostname: PublicHostname,
        visitor_source: IpAddr,
        endpoint_identity: EndpointIdentity,
    ) -> Result<ActiveVisitorAdmission, TunnelRouteOutcome> {
        let mut inner = self
            .visitor_work
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if inner.sealed {
            return Err(TunnelRouteOutcome::ShuttingDown);
        }
        if !Arc::ptr_eq(snapshot, &self.authorization.current()) {
            return Err(TunnelRouteOutcome::Superseded);
        }
        let count = &mut inner.pending_by_tunnel[tunnel_index];
        if let Some(limit) = self.shared_pending_limit
            && snapshot.shares_visitor_capacity()
            && *count >= limit
        {
            return Err(TunnelRouteOutcome::PendingLimit {
                active_work: *count,
                limit,
            });
        }
        *count += 1;
        let pending_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let (abort_handle, abort_registration) = AbortHandle::new_pair();
        inner.pending_work.insert(
            pending_id,
            PendingVisitorWorkRecord {
                tunnel_index: Some(tunnel_index),
                public_hostname,
                visitor_source,
                endpoint_identity,
                abort_handle,
            },
        );
        Ok(ActiveVisitorAdmission {
            pending_id,
            state: self.visitor_work.clone(),
            abort_registration: Some(abort_registration),
            pending: true,
        })
    }

    #[cfg(test)]
    pub(crate) fn single(public_hostnames: Vec<PublicHostname>) -> io::Result<Self> {
        use std::collections::{HashMap, HashSet};

        use super::authorization::AuthorizationSnapshot;

        let mut public_hostname_to_tunnel = crate::hostname::PublicHostnameMap::default();
        for hostname in public_hostnames {
            public_hostname_to_tunnel
                .insert(hostname.into(), 0)
                .map_err(|hostname| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "authorized_public_hostnames must be unique after normalization: {hostname}"
                        ),
                    )
                })?;
        }
        let snapshot = AuthorizationSnapshot::from_parts_for_test(
            HashMap::new(),
            public_hostname_to_tunnel,
            HashSet::new(),
            1,
        );
        let tunnel_connection_admission =
            TunnelConnectionAdmission::new(RelayAdmissionLimits::default());
        Ok(Self {
            authorization: Arc::new(AuthorizationState::from_snapshot_for_test(snapshot)),
            tunnel_pools: Arc::new(RwLock::new(vec![TunnelPool::with_admission(
                tunnel_connection_admission.clone(),
                RelayMetrics::for_test(),
            )])),
            callers: TunnelPool::callers(
                tunnel_connection_admission.clone(),
                RelayMetrics::for_test(),
            ),
            visitor_work: Arc::new(ActiveVisitorWorkState {
                inner: StdMutex::new(ActiveVisitorWorkSet {
                    work: HashMap::new(),
                    pending_by_tunnel: vec![0],
                    pending_work: HashMap::new(),
                    redirects: HashMap::new(),
                    pending_links: HashMap::new(),
                    link_legs: 0,
                    sealed: false,
                }),
                quiescent: Notify::new(),
                work_released: Notify::new(),
                reported_state_changed: Arc::new(Notify::new()),
            }),
            commit_lock: Arc::new(tokio::sync::Mutex::new(())),
            next_stream_id: Arc::new(AtomicU64::new(1)),
            accepting_tunnel_connections: Arc::new(AtomicBool::new(true)),
            shared_pending_limit: None,
            tunnel_connection_admission,
            readiness: Arc::new(StdRwLock::new(None)),
            first_apply_completed: Arc::new(AtomicBool::new(false)),
            closing_all: Arc::new(AtomicBool::new(false)),
            metrics: RelayMetrics::for_test(),
            registration_pause: Arc::default(),
            link_commit_pause: Arc::default(),
            link_admit_pause: Arc::default(),
        })
    }

    #[cfg(test)]
    pub(crate) fn configured(
        relay_hostname: &RelayHostname,
        tunnels: &[RelayTunnelConfig],
    ) -> io::Result<Self> {
        Self::from_authorization(RelayAuthorization::from_static_tunnels(
            relay_hostname,
            tunnels,
        )?)
    }

    #[cfg(test)]
    pub(crate) fn configured_managed(
        relay_hostname: &RelayHostname,
        tunnels: &[RelayTunnelConfig],
    ) -> io::Result<Self> {
        Self::from_authorization(RelayAuthorization::from_managed_tunnels(
            relay_hostname,
            tunnels,
        )?)
    }

    #[cfg(test)]
    pub(crate) fn empty_managed() -> Self {
        Self::from_authorization(RelayAuthorization::empty_managed())
            .expect("empty managed authorization always builds")
    }

    #[cfg(test)]
    pub(crate) fn from_authorization(authorization: RelayAuthorization) -> io::Result<Self> {
        Self::from_authorization_with_admission(
            authorization,
            &RelayAdmissionPolicy::new(RelayAdmissionLimits::default()),
            RelayMetrics::for_test(),
        )
    }

    pub(crate) fn from_authorization_with_admission(
        authorization: RelayAuthorization,
        policy: &RelayAdmissionPolicy,
        metrics: RelayMetrics,
    ) -> io::Result<Self> {
        let tunnel_connection_admission = policy.tunnel_connections();
        let tunnel_count = authorization.current_tunnel_count();
        let mut tunnel_pools = Vec::with_capacity(tunnel_count);
        for _ in 0..tunnel_count {
            tunnel_pools.push(TunnelPool::with_admission(
                tunnel_connection_admission.clone(),
                metrics.clone(),
            ));
        }
        Ok(Self {
            authorization: authorization.state().clone(),
            tunnel_pools: Arc::new(RwLock::new(tunnel_pools)),
            callers: TunnelPool::callers(tunnel_connection_admission.clone(), metrics.clone()),
            visitor_work: Arc::new(ActiveVisitorWorkState {
                inner: StdMutex::new(ActiveVisitorWorkSet {
                    work: HashMap::new(),
                    pending_work: HashMap::new(),
                    pending_by_tunnel: vec![0; tunnel_count],
                    redirects: HashMap::new(),
                    pending_links: HashMap::new(),
                    link_legs: 0,
                    sealed: false,
                }),
                quiescent: Notify::new(),
                work_released: Notify::new(),
                reported_state_changed: Arc::new(Notify::new()),
            }),
            commit_lock: Arc::new(tokio::sync::Mutex::new(())),
            next_stream_id: Arc::new(AtomicU64::new(1)),
            accepting_tunnel_connections: Arc::new(AtomicBool::new(true)),
            shared_pending_limit: policy.limits().shared_pending_limit(),
            tunnel_connection_admission,
            readiness: Arc::new(StdRwLock::new(None)),
            first_apply_completed: Arc::new(AtomicBool::new(false)),
            closing_all: Arc::new(AtomicBool::new(false)),
            metrics,
            #[cfg(test)]
            registration_pause: Arc::default(),
            #[cfg(test)]
            link_commit_pause: Arc::default(),
            #[cfg(test)]
            link_admit_pause: Arc::default(),
        })
    }

    pub(crate) fn metrics(&self) -> RelayMetrics {
        self.metrics.clone()
    }

    pub(crate) fn set_readiness(&self, readiness: ReadinessGate) {
        *self
            .readiness
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(readiness);
    }

    /// Whether a Managed Authorization replacement has ever committed.
    pub(crate) fn first_apply_completed(&self) -> bool {
        self.first_apply_completed.load(Ordering::SeqCst)
    }

    /// The redirect decision for `public_hostname` and canonical `source` from the current
    /// snapshot, regardless of connected Tunnel connections.
    #[cfg(test)]
    pub(crate) fn http_redirect_for_public_hostname(
        &self,
        public_hostname: &PublicHostname,
        source: IpAddr,
    ) -> super::http_redirect::HostnameRedirect {
        self.authorization
            .current()
            .http_redirect_for_public_hostname(public_hostname, source)
    }

    /// Decide an HTTP redirect under the same lock as authorization commits and, when enabled,
    /// register it so a concurrent withdrawal cancels and awaits its socket close.
    pub(super) fn decide_and_register_http_redirect(
        &self,
        public_hostname: &PublicHostname,
        source: IpAddr,
        cancel: RedirectCancel,
    ) -> (
        super::http_redirect::HostnameRedirect,
        Option<ActiveHttpRedirect>,
    ) {
        let mut inner = self
            .visitor_work
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let redirect = self
            .authorization
            .current()
            .http_redirect_for_public_hostname(public_hostname, source);
        if redirect != super::http_redirect::HostnameRedirect::Enabled {
            return (redirect, None);
        }
        let redirect_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        inner.redirects.insert(
            redirect_id,
            ActiveHttpRedirectRecord {
                public_hostname: public_hostname.clone(),
                visitor_source: source,
                cancel,
                abort_requested: false,
            },
        );
        (
            redirect,
            Some(ActiveHttpRedirect {
                redirect_id,
                state: self.visitor_work.clone(),
            }),
        )
    }

    #[cfg(test)]
    pub(crate) fn authorization(&self) -> Arc<AuthorizationState> {
        self.authorization.clone()
    }

    /// One Authorization replacement: validate beside the live snapshot, commit
    /// routing and handshake admission atomically, realign Tunnel pools, dispatch
    /// selective live-work revocation, and open readiness after first success.
    #[cfg(test)]
    pub(crate) async fn replace_authorization(
        &self,
        relay_hostname: &RelayHostname,
        tunnels: &[(RelayTunnelConfig, PeerPolicy)],
    ) -> io::Result<LiveWorkDispatch> {
        self.apply_managed_authorization(relay_hostname, tunnels, |_| {})
            .await
    }

    /// Cancel-safe Managed Authorization replacement: once preparation succeeds and the commit
    /// lock is acquired, snapshot swap, pool realignment, local cleanup wait, first-apply
    /// readiness, and `on_committed` finish atomically even if the caller is dropped on Control
    /// disconnect.
    pub(crate) async fn apply_managed_authorization<F>(
        &self,
        relay_hostname: &RelayHostname,
        tunnels: &[(RelayTunnelConfig, PeerPolicy)],
        on_committed: F,
    ) -> io::Result<LiveWorkDispatch>
    where
        F: FnOnce(&TunnelRouter) + Send + 'static,
    {
        let prepared = self
            .authorization
            .prepare_managed_replacement(relay_hostname, tunnels)?;
        let commit_guard = self.commit_lock.clone().lock_owned().await;
        let router = self.clone();
        let dispatch = UninterruptibleCommit::new(async move {
            let _commit = commit_guard;
            let dispatch = router.commit_authorization_locked(prepared).await;
            // Mark readiness only after atomic commit and local revocation cleanup.
            // Do not await peer acknowledgment or remote closure.
            router.mark_first_apply_ready();
            on_committed(&router);
            dispatch
        })
        .await;
        Ok(dispatch)
    }

    fn mark_first_apply_ready(&self) {
        if !self.first_apply_completed.swap(true, Ordering::SeqCst) {
            let readiness = self
                .readiness
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            if let Some(readiness) = readiness {
                readiness.mark_ready();
            }
        }
    }

    /// One Static Authorization replacement (a config reload): validate beside the live
    /// snapshot, then run the same commit as Managed replacement. An equivalent candidate
    /// commits nothing. Readiness is untouched: Static readiness never depends on it.
    pub(crate) async fn replace_static_authorization(
        &self,
        relay_hostname: &RelayHostname,
        tunnels: &[(RelayTunnelConfig, PeerPolicy)],
    ) -> io::Result<StaticAuthorizationChange> {
        let prepared = self
            .authorization
            .prepare_static_replacement(relay_hostname, tunnels)?;
        let previous = self.authorization.current();
        if previous.is_equivalent_to(prepared.snapshot()) {
            return Ok(StaticAuthorizationChange::Unchanged);
        }
        let next = prepared.snapshot().clone();
        let dispatch = self.commit_authorization(prepared).await;
        Ok(StaticAuthorizationChange::Applied(
            AuthorizationChangeSummary::between(&previous, &next, dispatch),
        ))
    }

    pub(super) async fn commit_authorization(
        &self,
        prepared: PreparedAuthorization,
    ) -> LiveWorkDispatch {
        let commit_guard = self.commit_lock.clone().lock_owned().await;
        let router = self.clone();
        UninterruptibleCommit::new(async move {
            let _commit = commit_guard;
            router.commit_authorization_locked(prepared).await
        })
        .await
    }

    async fn commit_authorization_locked(
        &self,
        prepared: PreparedAuthorization,
    ) -> LiveWorkDispatch {
        let previous = self.authorization.current();
        // Hold the pools write lock across snapshot commit and realignment so
        // concurrent route/register cannot observe new Tunnel indices against
        // the previous pool layout. Readers acquire this lock before reading
        // the authorization snapshot for the same reason.
        let mut pools = self.tunnel_pools.write().await;
        // Retire affected committed links and fail affected link requests before publishing
        // `prepared` while holding `tunnel_pools.write()` (which excludes `Setup::commit`),
        // so no affected link can forward a Flow packet after the new snapshot is visible.
        self.revoke_calls(&pools, prepared.snapshot()).await;

        let (next, streams_reset, cancelled) = {
            let mut inner = self
                .visitor_work
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let next = self.authorization.commit(prepared);
            let pending = inner.reassign_pending(&next);
            let (streams_reset, streams) =
                cancel_streams_matching(&mut inner.work, &mut |stream| {
                    !stream_remains_authorized(stream, &next)
                });
            let redirects = cancel_redirects_matching(&mut inner.redirects, |redirect| {
                next.http_redirect_for_public_hostname(
                    &redirect.public_hostname,
                    redirect.visitor_source,
                ) != super::http_redirect::HostnameRedirect::Enabled
            });
            let pending_links = cancel_pending_links_matching(&mut inner.pending_links, |link| {
                !pending_link_remains_authorized(link, &next)
            });
            (
                next,
                streams_reset,
                CancelledVisitorWork {
                    pending,
                    streams,
                    redirects,
                    pending_links,
                },
            )
        };

        let removed_identities = previous
            .trusted_endpoint_identities()
            .difference(next.trusted_endpoint_identities())
            .cloned()
            .collect::<HashSet<_>>();
        let connections_closed = if removed_identities.is_empty() {
            0
        } else {
            let mut closed = 0;
            for pool in pools.iter() {
                closed += pool
                    .close_connections_for_identities(&removed_identities, b"authorization revoked")
                    .await;
            }
            closed += self
                .callers
                .close_connections_for_identities(&removed_identities, b"authorization revoked")
                .await;
            closed
        };

        // Managed continuity rematches pools by Tunnel ID. Surviving members are
        // always rehomed by Endpoint identity under the new snapshot.
        let mut taken = Vec::new();
        for pool in pools.iter() {
            taken.extend(pool.take_members().await);
        }
        taken.extend(self.callers.take_members().await);

        let new_pool = || {
            TunnelPool::with_admission(
                self.tunnel_connection_admission.clone(),
                self.metrics.clone(),
            )
        };
        let rebuilt = match (previous.continuity(), next.continuity()) {
            (
                AuthorizationContinuity::Managed(previous_ids),
                AuthorizationContinuity::Managed(next_ids),
            ) => {
                let mut pools_by_id = std::collections::HashMap::new();
                for (index, id) in previous_ids.iter().enumerate() {
                    if index < pools.len() {
                        pools_by_id.insert(id.clone(), pools[index].clone());
                    }
                }
                next_ids
                    .iter()
                    .map(|id| pools_by_id.remove(id).unwrap_or_else(new_pool))
                    .collect()
            }
            // Static Tunnels have no ID to match pools by, so every pool is new. Prepare never
            // mixes continuities; either way members are rehomed by identity below.
            _ => (0..next.tunnel_count()).map(|_| new_pool()).collect(),
        };
        *pools = rebuilt;

        for member in taken {
            let tunnel_index = next.tunnel_index_for_endpoint_identity(&member.endpoint_identity);
            let tunnel_index = match super::join::remaining_role(&member, tunnel_index, &next) {
                super::join::RemainingRole::Host(tunnel_index) => Some(tunnel_index),
                super::join::RemainingRole::Caller => {
                    self.callers.adopt_member(member).await;
                    continue;
                }
                super::join::RemainingRole::None => None,
            };
            let Some(tunnel_index) = tunnel_index else {
                // Identity was revoked; close already signaled above. Drop the
                // detached member and leave its prior close watcher to log
                // termination against the empty previous pool list. Admission
                // capacity remains charged until peer closure completes.
                member.release_admission_after_close();
                continue;
            };
            if let Some(pool) = pools.get(tunnel_index) {
                pool.adopt_member(member).await;
            }
        }
        drop(pools);

        // Await release of cancelled pending placements and active streams after releasing
        // `tunnel_pools` so unrelated routing, joins, and cleanup proceed unimpeded.
        self.wait_work_released(&cancelled).await;

        LiveWorkDispatch {
            connections_closed,
            streams_reset,
        }
    }

    pub(crate) async fn route_tunnel_connection(
        &self,
        public_hostname: &PublicHostname,
        visitor_source: IpAddr,
    ) -> TunnelRouteOutcome {
        if !self.admits_new_visitor_work() {
            return TunnelRouteOutcome::ShuttingDown;
        }
        // Lock pools before reading authorization so the index→pool view stays
        // coherent with replace_authorization's write-locked swap+realign.
        let pools = self.tunnel_pools.read().await;
        let snapshot = self.authorization.current();
        let Some(tunnel_index) = snapshot.tunnel_index_for_public_hostname(public_hostname) else {
            return TunnelRouteOutcome::Unauthorized;
        };
        if !snapshot.allows_visitor_source(tunnel_index, visitor_source) {
            return TunnelRouteOutcome::SourceNotAllowed;
        }
        let Some(pool) = pools.get(tunnel_index).cloned() else {
            return TunnelRouteOutcome::NoActiveTunnelConnection;
        };
        drop(pools);
        let Some(connection) = pool.select_connection().await else {
            return TunnelRouteOutcome::NoActiveTunnelConnection;
        };
        let admission = match self.reserve_pending_visitor_work(
            &snapshot,
            tunnel_index,
            public_hostname.clone(),
            visitor_source,
            connection.endpoint_identity().clone(),
        ) {
            Ok(admission) => admission,
            Err(outcome) => return outcome,
        };
        TunnelRouteOutcome::Connected(VisitorRoute {
            connection,
            authorization: snapshot,
            admission,
        })
    }

    /// Reserve the member place and session slot of a joining connection, and accept the part of
    /// its offer that current policy grants.
    pub(super) async fn admit(
        &self,
        connection: &Arc<RelayTunnel>,
        offered: crate::tunnel::Availability,
    ) -> Result<(), super::join::JoinRefusal> {
        use super::admission::AdmissionLimit::TunnelConnectionsPerTunnel;
        use super::join::JoinRefusal;

        if !self.accepting_tunnel_connections.load(Ordering::SeqCst) {
            return Err(JoinRefusal::ShuttingDown);
        }
        // Held until the join is accepted: a commit then either comes first, and this reads its
        // policy, or finds an accepted member to narrow.
        let (pools, snapshot) = self.pools_and_authorization().await;
        let identity = connection.endpoint_identity();
        let calls = snapshot.is_caller(identity);
        let hosting = snapshot
            .tunnel_index_for_endpoint_identity(identity)
            .and_then(|index| {
                let effective = offered.intersect(snapshot.hosted_work(index));
                (!effective.is_empty()).then_some((pools.get(index)?, effective))
            });
        #[cfg(test)]
        self.registration_paused().await;
        if let Some((pool, effective)) = hosting {
            match pool
                .try_register(connection.clone(), identity.clone())
                .await
            {
                Ok(()) => {
                    connection.admit(effective);
                    return Ok(());
                }
                // A full Tunnel takes no more hosts, but a key that also calls still may.
                Err(rejection) if calls && rejection.limit == TunnelConnectionsPerTunnel => {}
                Err(rejection) => return Err(JoinRefusal::Saturated(rejection)),
            }
        }
        if !calls {
            return Err(JoinRefusal::Unauthorized);
        }
        self.callers
            .try_register(connection.clone(), identity.clone())
            .await
            .map_err(JoinRefusal::Saturated)?;
        connection.admit(crate::tunnel::Availability::default());
        Ok(())
    }

    /// End every link and link request whose caller may no longer call its target under `next`.
    async fn revoke_calls(&self, pools: &[TunnelPool], next: &AuthorizationSnapshot) {
        let allowed = |caller: &EndpointIdentity, target: &EndpointIdentity| {
            next.tunnel_index_for_endpoint_identity(target)
                .is_some_and(|index| next.allows_caller(index, caller))
        };
        for pool in pools.iter().chain([&self.callers]) {
            for connection in pool.connections().await {
                connection
                    .contexts()
                    .revoke_calls(connection.endpoint_identity(), allowed);
            }
        }
    }

    /// Joined connections that host nothing.
    pub(super) fn callers(&self) -> &TunnelPool {
        &self.callers
    }

    /// The pools with the policy they were built for. The guard keeps both current.
    pub(super) async fn pools_and_authorization(
        &self,
    ) -> (
        tokio::sync::RwLockReadGuard<'_, Vec<TunnelPool>>,
        Arc<AuthorizationSnapshot>,
    ) {
        let pools = self.tunnel_pools.read().await;
        let snapshot = self.authorization.current();
        (pools, snapshot)
    }

    /// Report a connection now that it has joined, and again when it closes.
    pub(super) fn report_joined(&self, connection: &RelayTunnel) {
        let changed = self.visitor_work.reported_state_changed.clone();
        changed.notify_one();
        tokio::spawn(connection.watch_open_session(move || changed.notify_one()));
    }

    #[cfg(test)]
    pub(crate) async fn register(&self, connection: Arc<RelayTunnel>) -> TunnelRegistrationOutcome {
        if !self.accepting_tunnel_connections.load(Ordering::SeqCst) {
            connection.close(b"relay shutting down");
            return TunnelRegistrationOutcome::Closed;
        }
        // Same pools-before-authorization lock order as route_tunnel_connection. Hold the
        // read lock through insertion: a commit takes every member and replaces the pools under
        // the write lock, so a connection inserted after it would be stranded in a detached pool.
        let pools = self.tunnel_pools.read().await;
        let Some((tunnel_index, endpoint_identity)) = self.tunnel_registration_context(&connection)
        else {
            connection.close(b"unmapped endpoint identity");
            return TunnelRegistrationOutcome::Unmapped;
        };
        let Some(pool) = pools.get(tunnel_index) else {
            connection.close(b"unmapped endpoint identity");
            return TunnelRegistrationOutcome::Unmapped;
        };
        #[cfg(test)]
        self.registration_paused().await;
        let registered = pool
            .try_register(connection.clone(), endpoint_identity)
            .await;
        drop(pools);
        match registered {
            Ok(()) => {
                let changed = self.visitor_work.reported_state_changed.clone();
                // Establishment already opened the session, so registration is the change.
                changed.notify_one();
                tokio::spawn(connection.watch_open_session(move || changed.notify_one()));
                TunnelRegistrationOutcome::Registered
            }
            Err(rejection) => {
                connection.close(b"relay tunnel admission saturated");
                TunnelRegistrationOutcome::Rejected(rejection)
            }
        }
    }

    /// Every pool that holds an admitted connection, for work that concerns the whole Relay.
    async fn every_pool(&self) -> Vec<TunnelPool> {
        let pools = self.tunnel_pools.read().await.clone();
        pools.into_iter().chain([self.callers.clone()]).collect()
    }

    pub(crate) async fn close_all(&self, reason: &'static [u8]) -> usize {
        self.closing_all.store(true, Ordering::SeqCst);
        let pools = self.every_pool().await;
        let mut closed = 0;
        for pool in pools.iter() {
            closed += pool.close_all_connections(reason).await;
        }
        closed
    }

    /// Whether shutdown has started closing every Tunnel connection.
    pub(crate) fn is_closing_all(&self) -> bool {
        self.closing_all.load(Ordering::SeqCst)
    }

    pub(crate) async fn shutdown_connections(&self, deadline: std::time::Duration) {
        let pools = self.every_pool().await;
        let mut shutdowns = tokio::task::JoinSet::new();
        for pool in pools {
            for connection in pool.connections_for_shutdown().await {
                shutdowns.spawn(async move { connection.shutdown(deadline).await });
            }
        }
        while shutdowns.join_next().await.is_some() {}
    }

    pub(crate) fn register_active_visitor_work(
        &self,
        public_hostname: &PublicHostname,
        visitor_source: IpAddr,
        route: VisitorRoute,
        active_stream_permit: OwnedSemaphorePermit,
    ) -> Result<ActiveVisitorWork, (VisitorWorkRejection, VisitorRoute)> {
        let mut inner = self
            .visitor_work
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let snapshot = self.authorization.current();
        let remains_current_and_authorized = Arc::ptr_eq(&route.authorization, &snapshot)
            && authorized_tunnel(
                public_hostname,
                visitor_source,
                route.connection.endpoint_identity(),
                &snapshot,
            )
            .is_some();
        if inner.sealed || !remains_current_and_authorized {
            let rejection = if inner.sealed {
                VisitorWorkRejection::ShuttingDown
            } else {
                VisitorWorkRejection::Unauthorized
            };
            drop(inner);
            // Keep `route` pending until the caller drops its Tunnel stream and Visitor socket.
            return Err((rejection, route));
        }
        let VisitorRoute {
            connection,
            authorization: _,
            mut admission,
        } = route;
        inner.remove_pending(admission.pending_id);
        admission.pending = false;
        Ok(self.register_active_visitor_work_locked(
            &mut inner,
            public_hostname.clone(),
            visitor_source,
            connection.member_id(),
            connection.endpoint_identity().clone(),
            active_stream_permit,
            connection.record_open_stream(),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn register_active_visitor_work_locked(
        &self,
        inner: &mut ActiveVisitorWorkSet,
        public_hostname: PublicHostname,
        visitor_source: IpAddr,
        member_id: u64,
        endpoint_identity: EndpointIdentity,
        active_stream_permit: OwnedSemaphorePermit,
        member_load: ActiveStreamGuard,
    ) -> ActiveVisitorWork {
        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let (abort_handle, abort_registration) = AbortHandle::new_pair();
        inner.work.insert(
            stream_id,
            ActiveVisitorWorkRecord {
                public_hostname,
                visitor_source,
                member_id,
                endpoint_identity,
                abort_handle,
                abort_requested: false,
            },
        );
        self.visitor_work.reported_state_changed.notify_one();
        ActiveVisitorWork {
            stream_id,
            state: self.visitor_work.clone(),
            abort_registration: Some(abort_registration),
            active_stream_permit: Some(active_stream_permit),
            member_load: Some(member_load),
        }
    }

    #[cfg(test)]
    fn spawn_active_visitor_work_for_test<F>(
        &self,
        public_hostname: PublicHostname,
        member_id: u64,
        endpoint_identity: EndpointIdentity,
        future: F,
    ) -> tokio::task::JoinHandle<Result<F::Output, Aborted>>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let permit = Arc::new(tokio::sync::Semaphore::new(1))
            .try_acquire_owned()
            .expect("test Visitor work permit must be available");
        let mut inner = self
            .visitor_work
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let work = self.register_active_visitor_work_locked(
            &mut inner,
            public_hostname,
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            member_id,
            endpoint_identity,
            permit,
            ActiveStreamGuard::for_test(),
        );
        tokio::spawn(work.run(future))
    }

    #[allow(dead_code)] // selective hostname revocation; also used by tests
    pub(crate) fn reset_streams_for_public_hostname(
        &self,
        public_hostname: &PublicHostname,
    ) -> usize {
        self.reset_streams_matching(|stream| &stream.public_hostname == public_hostname)
    }

    #[allow(dead_code)] // selective serving-connection revocation
    pub(crate) fn reset_streams_for_member(&self, member_id: u64) -> usize {
        self.reset_streams_matching(|stream| stream.member_id == member_id)
    }

    fn reset_streams_matching(
        &self,
        mut should_reset: impl FnMut(&ActiveVisitorWorkRecord) -> bool,
    ) -> usize {
        let mut inner = self
            .visitor_work
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        reset_streams_matching(&mut inner.work, &mut should_reset)
    }

    #[cfg(test)]
    pub(crate) fn tracked_visitor_stream_count(&self) -> usize {
        self.active_stream_count()
    }

    #[cfg(test)]
    pub(crate) fn tracked_visitor_hostnames(&self) -> Vec<PublicHostname> {
        self.visitor_work
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .work
            .values()
            .map(|stream| stream.public_hostname.clone())
            .collect()
    }

    #[cfg(test)]
    pub(crate) async fn pool_count(&self) -> usize {
        self.tunnel_pools.read().await.len()
    }

    pub(crate) async fn active_connection_count(&self) -> usize {
        let pools = self.every_pool().await;
        let mut active = 0;
        for pool in pools.iter() {
            active += pool.connection_count().await;
        }
        active
    }

    /// Every connection that joined as `identity`, hosts and callers alike.
    #[cfg(test)]
    pub(crate) async fn connections_of(
        &self,
        identity: &EndpointIdentity,
    ) -> Vec<Arc<RelayTunnel>> {
        let pools = self.every_pool().await;
        let mut connections = Vec::new();
        for pool in pools.iter() {
            connections.extend(pool.connections().await);
        }
        connections.retain(|connection| connection.endpoint_identity() == identity);
        connections
    }

    #[cfg(test)]
    pub(crate) fn active_stream_count(&self) -> usize {
        self.visitor_work
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .work
            .len()
    }

    /// Signals that a fact a Managed Relay reports may have changed: a Visitor started or
    /// finished, or a Tunnel connection established its session or closed.
    pub(crate) fn reported_state_changed(&self) -> Arc<Notify> {
        self.visitor_work.reported_state_changed.clone()
    }

    /// Placed Visitors still running. After [`Self::stop_accepting_new_work`], zero means
    /// quiescent: sealed admissions never become placed work.
    pub(crate) fn in_flight_visitor_count(&self) -> usize {
        self.visitor_work
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .in_flight()
    }

    /// Each authorized Managed Tunnel ID with its number of open Tunnel connections that have
    /// established a WebTransport session. Static authorization has no Tunnel IDs and reports none.
    pub(crate) async fn reported_tunnel_connections(&self) -> Vec<(String, usize)> {
        // Hold the pools read lock throughout, as routing does, so an Authorization apply cannot
        // realign or rehome members between reads and count a connection twice or not at all.
        let pools = self.tunnel_pools.read().await;
        let snapshot = self.authorization.current();
        let Some(ids) = snapshot.managed_tunnel_ids() else {
            return Vec::new();
        };
        let mut reported = Vec::with_capacity(ids.len());
        for (id, pool) in ids.iter().zip(pools.iter()) {
            let count = pool
                .connections()
                .await
                .iter()
                .filter(|connection| connection.has_open_session())
                .count();
            reported.push((id.as_str().to_owned(), count));
        }
        reported
    }

    pub(crate) fn has_outstanding_visitor_work(&self) -> bool {
        let inner = self
            .visitor_work
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.in_flight() > 0 || !inner.pending_work.is_empty()
    }

    pub(crate) async fn wait_quiescent(&self) {
        loop {
            let notified = self.visitor_work.quiescent.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let quiescent = {
                let inner = self
                    .visitor_work
                    .inner
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                inner.in_flight() == 0 && inner.pending_work.is_empty()
            };
            if quiescent {
                return;
            }
            notified.await;
        }
    }

    async fn wait_work_released(&self, cancelled: &CancelledVisitorWork) {
        if cancelled.is_empty() {
            return;
        }
        loop {
            let notified = self.visitor_work.work_released.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let released = {
                let inner = self
                    .visitor_work
                    .inner
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                cancelled
                    .pending
                    .iter()
                    .all(|id| !inner.pending_work.contains_key(id))
                    && cancelled
                        .streams
                        .iter()
                        .all(|id| !inner.work.contains_key(id))
                    && cancelled
                        .redirects
                        .iter()
                        .all(|id| !inner.redirects.contains_key(id))
                    && cancelled
                        .pending_links
                        .iter()
                        .all(|id| !inner.pending_links.contains_key(id))
            };
            if released {
                return;
            }
            notified.await;
        }
    }

    pub(crate) fn stop_accepting_new_work(&self) {
        self.accepting_tunnel_connections
            .store(false, Ordering::SeqCst);
        self.visitor_work
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .sealed = true;
    }

    #[cfg(test)]
    fn tunnel_registration_context(
        &self,
        connection: &RelayTunnel,
    ) -> Option<(usize, EndpointIdentity)> {
        let identity = connection.endpoint_identity().clone();
        let tunnel_index = self
            .authorization
            .current()
            .tunnel_index_for_endpoint_identity(&identity)?;
        Some((tunnel_index, identity))
    }
}

impl AuthorizationChangeSummary {
    fn between(
        previous: &AuthorizationSnapshot,
        next: &AuthorizationSnapshot,
        dispatch: LiveWorkDispatch,
    ) -> Self {
        let previous_patterns = previous
            .authorized_public_hostnames()
            .collect::<HashSet<_>>();
        let next_patterns = next.authorized_public_hostnames().collect::<HashSet<_>>();
        let previous_identities = previous.trusted_endpoint_identities();
        let next_identities = next.trusted_endpoint_identities();
        Self {
            identities_added: next_identities.difference(previous_identities).count(),
            identities_removed: previous_identities.difference(next_identities).count(),
            hostname_patterns_added: next_patterns.difference(&previous_patterns).count(),
            hostname_patterns_removed: previous_patterns.difference(&next_patterns).count(),
            connections_closed: dispatch.connections_closed,
            streams_reset: dispatch.streams_reset,
        }
    }
}

/// Runs an authorization commit inline while the caller awaits it; if the caller is dropped
/// mid-commit (for example on a Control disconnect), hands the in-progress future, still holding
/// `commit_lock`, to a detached Tokio task so pool realignment and local cleanup finish atomically.
struct UninterruptibleCommit<F>
where
    F: Future + Send + 'static,
{
    future: Option<std::pin::Pin<Box<F>>>,
}

impl<F> UninterruptibleCommit<F>
where
    F: Future + Send + 'static,
{
    fn new(future: F) -> Self {
        Self {
            future: Some(Box::pin(future)),
        }
    }
}

impl<F> Future for UninterruptibleCommit<F>
where
    F: Future + Send + 'static,
{
    type Output = F::Output;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let future = self
            .future
            .as_mut()
            .expect("UninterruptibleCommit polled after completion");
        match future.as_mut().poll(cx) {
            std::task::Poll::Ready(output) => {
                self.future = None;
                std::task::Poll::Ready(output)
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl<F> Drop for UninterruptibleCommit<F>
where
    F: Future + Send + 'static,
{
    fn drop(&mut self) {
        if let Some(future) = self.future.take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(async move {
                let _ = future.await;
            });
        }
    }
}

fn reset_streams_matching(
    streams: &mut HashMap<u64, ActiveVisitorWorkRecord>,
    should_reset: &mut impl FnMut(&ActiveVisitorWorkRecord) -> bool,
) -> usize {
    cancel_streams_matching(streams, should_reset).0
}

fn cancel_streams_matching(
    streams: &mut HashMap<u64, ActiveVisitorWorkRecord>,
    should_reset: &mut impl FnMut(&ActiveVisitorWorkRecord) -> bool,
) -> (usize, Vec<u64>) {
    let mut reset = 0;
    let mut affected = Vec::new();
    for (&id, stream) in streams.iter_mut() {
        if stream.abort_requested || should_reset(stream) {
            if !stream.abort_requested {
                stream.abort_requested = true;
                stream.abort_handle.abort();
                reset += 1;
            }
            affected.push(id);
        }
    }
    (reset, affected)
}

fn cancel_redirects_matching(
    redirects: &mut HashMap<u64, ActiveHttpRedirectRecord>,
    mut should_cancel: impl FnMut(&ActiveHttpRedirectRecord) -> bool,
) -> Vec<u64> {
    let mut affected = Vec::new();
    for (&id, record) in redirects.iter_mut() {
        if record.abort_requested || should_cancel(record) {
            if !record.abort_requested {
                record.abort_requested = true;
                record.cancel.cancel();
            }
            affected.push(id);
        }
    }
    affected
}

fn cancel_pending_links_matching(
    pending: &mut HashMap<u64, PendingLinkWorkRecord>,
    mut should_cancel: impl FnMut(&PendingLinkWorkRecord) -> bool,
) -> Vec<u64> {
    let mut affected = Vec::new();
    for (&id, record) in pending.iter_mut() {
        if record.abort_requested || should_cancel(record) {
            if !record.abort_requested {
                record.abort_requested = true;
                record.abort_handle.abort();
            }
            affected.push(id);
        }
    }
    affected
}

fn pending_link_remains_authorized(
    pending: &PendingLinkWorkRecord,
    snapshot: &AuthorizationSnapshot,
) -> bool {
    snapshot
        .tunnel_index_for_endpoint_identity(&pending.target)
        .is_some_and(|index| snapshot.allows_caller(index, &pending.caller))
}

fn stream_remains_authorized(
    stream: &ActiveVisitorWorkRecord,
    snapshot: &AuthorizationSnapshot,
) -> bool {
    authorized_tunnel(
        &stream.public_hostname,
        stream.visitor_source,
        &stream.endpoint_identity,
        snapshot,
    )
    .is_some()
}

fn authorized_tunnel(
    public_hostname: &PublicHostname,
    visitor_source: IpAddr,
    endpoint_identity: &EndpointIdentity,
    snapshot: &AuthorizationSnapshot,
) -> Option<usize> {
    let index = snapshot.tunnel_index_for_public_hostname(public_hostname)?;
    (snapshot.tunnel_index_for_endpoint_identity(endpoint_identity)? == index
        && snapshot.allows_visitor_source(index, visitor_source))
    .then_some(index)
}

#[cfg(test)]
#[path = "tunnel_router_static_tests.rs"]
mod static_tests;

#[cfg(test)]
mod tests {
    use crate::metrics::RelayMetrics;
    use std::collections::HashSet;
    use std::io;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;

    use crate::tunnel::{
        RelayTunnel,
        test_support::{EndpointPeer, establish_peers, test_relay_tunnel_config},
    };
    use quinn::Endpoint;
    use rcgen::generate_simple_self_signed;
    use rustls::RootCertStore;
    use rustls::pki_types::pem::Error as PemError;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::time::timeout;

    use super::{TunnelRegistrationOutcome, TunnelRouteOutcome, TunnelRouter};
    use crate::relay::admission::{
        AdmissionLimit, AdmissionRejection, RelayAdmissionLimits, RelayAdmissionPolicy,
    };
    use crate::relay::readiness::ReadinessGate;
    use crate::tls_material::{certificate_chain_from_pem, private_key_from_pem};
    use crate::{
        GeneratedEndpointIdentity, PublicHostname, RelayAuthorization, RelayHostname,
        RelayTunnelConfig, TunnelId, generate_endpoint_identity, make_endpoint_tunnel_h3_config,
    };

    fn public_hostname(hostname: &str) -> PublicHostname {
        PublicHostname::try_from(hostname).unwrap()
    }

    fn relay_hostname(hostname: &str) -> RelayHostname {
        RelayHostname::try_from(hostname).unwrap()
    }

    async fn admitted_work(
        router: &TunnelRouter,
        policy: &super::super::admission::RelayAdmissionPolicy,
        hostname: &PublicHostname,
    ) -> (super::ActiveVisitorWork, super::SelectedTunnelConnection) {
        let TunnelRouteOutcome::Connected(route) = router
            .route_tunnel_connection(hostname, std::net::IpAddr::V4(Ipv4Addr::LOCALHOST))
            .await
        else {
            panic!("test route should select its registered connection");
        };
        let selected_connection = route.selected_connection();
        let permit = policy
            .try_admit_active_routed_stream()
            .expect("test active work should be admitted");
        let work = router
            .register_active_visitor_work(
                hostname,
                std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
                route,
                permit,
            )
            .expect("current test route should register");
        (work, selected_connection)
    }

    fn assert_work_accounting(
        router: &TunnelRouter,
        policy: &super::super::admission::RelayAdmissionPolicy,
        connection: &super::SelectedTunnelConnection,
        active: bool,
    ) {
        assert_eq!(router.active_stream_count(), usize::from(active));
        assert_eq!(connection.active_stream_count(), usize::from(active));
        let admission = policy.try_admit_active_routed_stream();
        if active {
            assert!(admission.is_err(), "active work must retain its permit");
        } else {
            drop(admission.expect("finished work must release its permit"));
        }
    }

    #[tokio::test]
    async fn returns_unauthorized_when_public_hostname_is_not_authorized() -> io::Result<()> {
        let router = TunnelRouter::single(vec![public_hostname("app.example.test")])?;

        assert!(matches!(
            router
                .route_tunnel_connection(
                    &public_hostname("other.example.test"),
                    std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)
                )
                .await,
            TunnelRouteOutcome::Unauthorized
        ));
        Ok(())
    }

    #[tokio::test]
    async fn returns_no_active_tunnel_connection_for_authorized_public_hostname() -> io::Result<()>
    {
        let router = TunnelRouter::single(vec![public_hostname("app.example.test")])?;

        assert!(matches!(
            router
                .route_tunnel_connection(
                    &public_hostname("app.example.test"),
                    std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)
                )
                .await,
            TunnelRouteOutcome::NoActiveTunnelConnection
        ));
        Ok(())
    }

    #[tokio::test]
    async fn returns_connected_tunnel_connection_for_authorized_public_hostname() -> io::Result<()>
    {
        let endpoint_identity = generate_test_endpoint_identity()?;
        let fixture = TunnelConnectionFixture::connect(&endpoint_identity).await?;
        let router = TunnelRouter::configured(
            &relay_hostname("tunnel.example.test"),
            &[RelayTunnelConfig {
                id: None,
                public_hostnames: vec![public_hostname("app.example.test").into()],
                authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?;
        router.register(fixture.relay_connection).await;

        assert!(matches!(
            router
                .route_tunnel_connection(
                    &public_hostname("app.example.test"),
                    std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)
                )
                .await,
            TunnelRouteOutcome::Connected(_)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn flipping_only_http_redirect_keeps_live_work_and_routing() -> io::Result<()> {
        let identity = generate_test_endpoint_identity()?;
        let hostname = public_hostname("app.example.test");
        let tunnel = |http_redirect| RelayTunnelConfig {
            id: Some(TunnelId::parse("tunnel-1").unwrap()),
            public_hostnames: vec![hostname.clone().into()],
            authorized_endpoint_identities: vec![identity.endpoint_identity.clone()],
            http_redirect,
            visitor_networks: None,
        };
        let router = TunnelRouter::configured_managed(
            &relay_hostname("tunnel.example.test"),
            &[tunnel(true)],
        )?;
        let fixture = TunnelConnectionFixture::connect(&identity).await?;
        router.register(fixture.relay_connection).await;
        let TunnelRouteOutcome::Connected(route) = router
            .route_tunnel_connection(&hostname, std::net::IpAddr::V4(Ipv4Addr::LOCALHOST))
            .await
        else {
            panic!("registered Tunnel connection must be routable");
        };
        let policy =
            super::super::admission::RelayAdmissionPolicy::new(RelayAdmissionLimits::for_test());
        let permit = policy
            .try_admit_active_routed_stream()
            .expect("test active work should be admitted");
        let work = router
            .register_active_visitor_work(
                &hostname,
                std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
                route,
                permit,
            )
            .expect("current route should register");

        let dispatch = router
            .replace_authorization(
                &relay_hostname("tunnel.example.test"),
                &[(tunnel(false), None)],
            )
            .await?;

        assert_eq!(dispatch.connections_closed, 0);
        assert_eq!(dispatch.streams_reset, 0);
        assert_eq!(router.active_stream_count(), 1);
        assert_eq!(
            router.http_redirect_for_public_hostname(
                &hostname,
                std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)
            ),
            super::super::http_redirect::HostnameRedirect::Disabled
        );
        assert!(matches!(
            router
                .route_tunnel_connection(&hostname, std::net::IpAddr::V4(Ipv4Addr::LOCALHOST))
                .await,
            TunnelRouteOutcome::Connected(_)
        ));
        drop(work);
        assert_eq!(router.active_stream_count(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn active_visitor_work_dropped_before_first_poll_releases_all_accounting()
    -> io::Result<()> {
        let endpoint_identity = generate_test_endpoint_identity()?;
        let fixture = TunnelConnectionFixture::connect(&endpoint_identity).await?;
        let router = TunnelRouter::configured(
            &relay_hostname("tunnel.example.test"),
            &[RelayTunnelConfig {
                id: None,
                public_hostnames: vec![public_hostname("app.example.test").into()],
                authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?;
        router.register(fixture.relay_connection).await;
        let TunnelRouteOutcome::Connected(connection) = router
            .route_tunnel_connection(
                &public_hostname("app.example.test"),
                std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
            )
            .await
        else {
            panic!("registered Tunnel connection must be routable");
        };
        let policy = super::super::admission::RelayAdmissionPolicy::new(RelayAdmissionLimits {
            max_active_routed_streams: 1,
            ..RelayAdmissionLimits::for_test()
        });
        let permit = policy
            .try_admit_active_routed_stream()
            .expect("first Visitor work should be admitted");

        let selected_connection = connection.selected_connection();
        let work = router
            .register_active_visitor_work(
                &public_hostname("app.example.test"),
                std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
                connection,
                permit,
            )
            .expect("current route should register");

        assert_eq!(router.active_stream_count(), 1);
        assert_eq!(selected_connection.active_stream_count(), 1);
        assert!(policy.try_admit_active_routed_stream().is_err());

        drop(work);

        assert_eq!(router.active_stream_count(), 0);
        assert_eq!(selected_connection.active_stream_count(), 0);
        assert!(policy.try_admit_active_routed_stream().is_ok());
        timeout(Duration::from_millis(10), router.wait_quiescent())
            .await
            .expect("quiescence should be observable without polling");
        Ok(())
    }

    #[tokio::test]
    async fn authorization_commit_cannot_miss_work_registering_from_an_old_route() -> io::Result<()>
    {
        let old_identity = generate_test_endpoint_identity()?;
        let hostname = public_hostname("app.example.test");
        let router = TunnelRouter::configured_managed(
            &relay_hostname("tunnel.example.test"),
            &[RelayTunnelConfig {
                id: Some(TunnelId::parse("tunnel-1").unwrap()),
                public_hostnames: vec![hostname.clone().into()],
                authorized_endpoint_identities: vec![old_identity.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?;
        let fixture = TunnelConnectionFixture::connect(&old_identity).await?;
        router.register(fixture.relay_connection).await;
        let TunnelRouteOutcome::Connected(old_route) = router
            .route_tunnel_connection(&hostname, std::net::IpAddr::V4(Ipv4Addr::LOCALHOST))
            .await
        else {
            panic!("old Authorization route should select its connection");
        };
        let selected_connection = old_route.selected_connection();

        let dispatch = router
            .replace_authorization(
                &relay_hostname("tunnel.example.test"),
                &[(
                    RelayTunnelConfig {
                        id: Some(TunnelId::parse("tunnel-2").unwrap()),
                        public_hostnames: vec![hostname.clone().into()],
                        authorized_endpoint_identities: vec![
                            old_identity.endpoint_identity.clone(),
                        ],
                        http_redirect: true,
                        visitor_networks: None,
                    },
                    None,
                )],
            )
            .await?;
        assert_eq!(dispatch.streams_reset, 0);

        let policy =
            super::super::admission::RelayAdmissionPolicy::new(RelayAdmissionLimits::for_test());
        let permit = policy
            .try_admit_active_routed_stream()
            .expect("test active work should be admitted");
        assert!(
            router
                .register_active_visitor_work(
                    &hostname,
                    std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
                    old_route,
                    permit
                )
                .err()
                .map(|(rejection, _)| rejection)
                == Some(super::VisitorWorkRejection::Unauthorized),
            "registration after commit must reject a route from the prior snapshot"
        );
        assert_eq!(router.active_stream_count(), 0);
        assert_eq!(selected_connection.active_stream_count(), 0);
        assert!(policy.try_admit_active_routed_stream().is_ok());
        timeout(Duration::from_millis(10), router.wait_quiescent())
            .await
            .expect("rejected old route must release its pending admission");
        Ok(())
    }

    #[tokio::test]
    async fn shutdown_quiescence_waits_for_a_zero_count_route_to_register_or_reject()
    -> io::Result<()> {
        let endpoint_identity = generate_test_endpoint_identity()?;
        let hostname = public_hostname("app.example.test");
        let fixture = TunnelConnectionFixture::connect(&endpoint_identity).await?;
        let router = TunnelRouter::configured(
            &relay_hostname("tunnel.example.test"),
            &[RelayTunnelConfig {
                id: None,
                public_hostnames: vec![hostname.clone().into()],
                authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?;
        router.register(fixture.relay_connection).await;
        let TunnelRouteOutcome::Connected(route) = router
            .route_tunnel_connection(&hostname, std::net::IpAddr::V4(Ipv4Addr::LOCALHOST))
            .await
        else {
            panic!("authorized route should select its connection");
        };
        let selected_connection = route.selected_connection();
        assert_eq!(router.active_stream_count(), 0);

        router.stop_accepting_new_work();
        let waiting_registry = router.clone();
        let waiter = tokio::spawn(async move { waiting_registry.wait_quiescent().await });
        tokio::task::yield_now().await;
        assert!(
            !waiter.is_finished(),
            "zero active leases are not quiescent while a pre-seal route is pending"
        );

        let policy =
            super::super::admission::RelayAdmissionPolicy::new(RelayAdmissionLimits::for_test());
        let permit = policy
            .try_admit_active_routed_stream()
            .expect("test active work should be admitted");
        assert!(
            router
                .register_active_visitor_work(
                    &hostname,
                    std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
                    route,
                    permit
                )
                .err()
                .map(|(rejection, _)| rejection)
                == Some(super::VisitorWorkRejection::ShuttingDown),
            "registration after shutdown seals admission must fail"
        );
        timeout(Duration::from_millis(100), waiter)
            .await
            .expect("rejected late registration must wake quiescence")
            .expect("quiescence waiter should not panic");
        assert_eq!(router.active_stream_count(), 0);
        assert_eq!(selected_connection.active_stream_count(), 0);
        assert!(policy.try_admit_active_routed_stream().is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn active_visitor_work_cleans_up_after_normal_error_cancel_and_panic() -> io::Result<()> {
        let endpoint_identity = generate_test_endpoint_identity()?;
        let hostname = public_hostname("app.example.test");
        let fixture = TunnelConnectionFixture::connect(&endpoint_identity).await?;
        let router = TunnelRouter::configured(
            &relay_hostname("tunnel.example.test"),
            &[RelayTunnelConfig {
                id: None,
                public_hostnames: vec![hostname.clone().into()],
                authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?;
        router.register(fixture.relay_connection).await;
        let policy = super::super::admission::RelayAdmissionPolicy::new(RelayAdmissionLimits {
            max_active_routed_streams: 1,
            ..RelayAdmissionLimits::for_test()
        });

        let (normal, normal_connection) = admitted_work(&router, &policy, &hostname).await;
        assert_work_accounting(&router, &policy, &normal_connection, true);
        assert_eq!(normal.run(async { 7_u8 }).await, Ok(7));
        assert_work_accounting(&router, &policy, &normal_connection, false);

        let (error, error_connection) = admitted_work(&router, &policy, &hostname).await;
        assert_work_accounting(&router, &policy, &error_connection, true);
        assert!(
            error
                .run(async { Err::<(), _>(io::Error::other("proxy failed")) })
                .await
                .expect("work was not revoked")
                .is_err()
        );
        assert_work_accounting(&router, &policy, &error_connection, false);

        let (cancelled, cancelled_connection) = admitted_work(&router, &policy, &hostname).await;
        assert_work_accounting(&router, &policy, &cancelled_connection, true);
        let cancelled = tokio::spawn(cancelled.run(std::future::pending::<()>()));
        cancelled.abort();
        assert!(
            cancelled
                .await
                .expect_err("cancelled work task should not join normally")
                .is_cancelled()
        );
        assert_work_accounting(&router, &policy, &cancelled_connection, false);

        let (panicked, panicked_connection) = admitted_work(&router, &policy, &hostname).await;
        assert_work_accounting(&router, &policy, &panicked_connection, true);
        let panicked = tokio::spawn(panicked.run(async { panic!("proxy panic") }));
        assert!(
            panicked
                .await
                .expect_err("panicked work task should not join normally")
                .is_panic()
        );
        assert_work_accounting(&router, &policy, &panicked_connection, false);
        Ok(())
    }

    #[tokio::test]
    async fn wait_quiescent_cannot_miss_the_last_work_drop() -> io::Result<()> {
        let router = TunnelRouter::single(vec![public_hostname("app.example.test")])?;
        let identity = generate_test_endpoint_identity()?.endpoint_identity;
        let work = router.spawn_active_visitor_work_for_test(
            public_hostname("app.example.test"),
            1,
            identity,
            std::future::pending::<()>(),
        );
        let waiting_registry = router.clone();
        let waiter = tokio::spawn(async move {
            waiting_registry.wait_quiescent().await;
        });

        tokio::task::yield_now().await;
        work.abort();
        let _ = work.await;

        timeout(Duration::from_millis(100), waiter)
            .await
            .expect("last work drop must wake quiescence waiters")
            .expect("quiescence waiter should not panic");
        assert_eq!(router.active_stream_count(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn stopped_router_rejects_late_tunnel_registration() -> io::Result<()> {
        let endpoint_identity = generate_test_endpoint_identity()?;
        let fixture = TunnelConnectionFixture::connect(&endpoint_identity).await?;
        let router = TunnelRouter::configured(
            &relay_hostname("tunnel.example.test"),
            &[RelayTunnelConfig {
                id: None,
                public_hostnames: vec![public_hostname("app.example.test").into()],
                authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?;

        router.stop_accepting_new_work();
        router.register(fixture.relay_connection).await;

        assert!(matches!(
            router
                .route_tunnel_connection(
                    &public_hostname("app.example.test"),
                    std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)
                )
                .await,
            TunnelRouteOutcome::ShuttingDown
        ));
        Ok(())
    }

    #[tokio::test]
    async fn replace_authorization_rehomes_surviving_connection_when_tunnel_index_shifts()
    -> io::Result<()> {
        let first_identity = generate_test_endpoint_identity()?;
        let second_identity = generate_test_endpoint_identity()?;
        let router = TunnelRouter::configured_managed(
            &relay_hostname("tunnel.example.test"),
            &[
                RelayTunnelConfig {
                    id: Some(TunnelId::parse("tunnel-1").unwrap()),
                    public_hostnames: vec![public_hostname("app.example.test").into()],
                    authorized_endpoint_identities: vec![first_identity.endpoint_identity.clone()],
                    http_redirect: true,
                    visitor_networks: None,
                },
                RelayTunnelConfig {
                    id: Some(TunnelId::parse("tunnel-2").unwrap()),
                    public_hostnames: vec![public_hostname("api.example.test").into()],
                    authorized_endpoint_identities: vec![second_identity.endpoint_identity.clone()],
                    http_redirect: true,
                    visitor_networks: None,
                },
            ],
        )?;

        let first_fixture = TunnelConnectionFixture::connect(&first_identity).await?;
        let second_fixture = TunnelConnectionFixture::connect(&second_identity).await?;
        router.register(first_fixture.relay_connection).await;
        router
            .register(second_fixture.relay_connection.clone())
            .await;
        assert!(matches!(
            router
                .route_tunnel_connection(
                    &public_hostname("api.example.test"),
                    std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)
                )
                .await,
            TunnelRouteOutcome::Connected(_)
        ));

        let dispatch = router
            .replace_authorization(
                &relay_hostname("tunnel.example.test"),
                &[(
                    RelayTunnelConfig {
                        id: Some(TunnelId::parse("tunnel-3").unwrap()),
                        public_hostnames: vec![public_hostname("api.example.test").into()],
                        authorized_endpoint_identities: vec![
                            second_identity.endpoint_identity.clone(),
                        ],
                        http_redirect: true,
                        visitor_networks: None,
                    },
                    None,
                )],
            )
            .await?;
        assert_eq!(dispatch.connections_closed, 1);
        assert_eq!(router.pool_count().await, 1);
        assert_eq!(
            router
                .authorization()
                .current()
                .tunnel_index_for_endpoint_identity(&second_identity.endpoint_identity),
            Some(0)
        );

        let routed = router
            .route_tunnel_connection(
                &public_hostname("api.example.test"),
                std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
            )
            .await;
        assert!(
            matches!(routed, TunnelRouteOutcome::Connected(_)),
            "surviving Endpoint identity must remain routable after lower Tunnel index is removed"
        );
        assert!(matches!(
            router
                .route_tunnel_connection(
                    &public_hostname("app.example.test"),
                    std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)
                )
                .await,
            TunnelRouteOutcome::Unauthorized
        ));
        Ok(())
    }

    #[tokio::test]
    async fn realignment_grandfathers_existing_connections_but_rejects_newest_over_limit()
    -> io::Result<()> {
        let first_identity = generate_test_endpoint_identity()?;
        let second_identity = generate_test_endpoint_identity()?;
        let initial_tunnels = [
            RelayTunnelConfig {
                id: Some(TunnelId::parse("tunnel-1").unwrap()),
                public_hostnames: vec![public_hostname("app.example.test").into()],
                authorized_endpoint_identities: vec![first_identity.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            },
            RelayTunnelConfig {
                id: Some(TunnelId::parse("tunnel-2").unwrap()),
                public_hostnames: vec![public_hostname("api.example.test").into()],
                authorized_endpoint_identities: vec![second_identity.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            },
        ];
        let authorization = RelayAuthorization::from_managed_tunnels(
            &relay_hostname("tunnel.example.test"),
            &initial_tunnels,
        )?;
        let limits = RelayAdmissionLimits {
            max_tunnel_connections: 4,
            max_tunnel_connections_per_tunnel: 1,
            max_tunnel_connections_per_identity: 4,
            ..RelayAdmissionLimits::for_test()
        };
        let router = TunnelRouter::from_authorization_with_admission(
            authorization,
            &RelayAdmissionPolicy::new(limits),
            RelayMetrics::for_test(),
        )?;

        let first_fixture = TunnelConnectionFixture::connect(&first_identity).await?;
        let second_fixture = TunnelConnectionFixture::connect(&second_identity).await?;
        assert!(matches!(
            router
                .register(first_fixture.relay_connection.clone())
                .await,
            TunnelRegistrationOutcome::Registered
        ));
        assert!(matches!(
            router
                .register(second_fixture.relay_connection.clone())
                .await,
            TunnelRegistrationOutcome::Registered
        ));

        let dispatch = router
            .replace_authorization(
                &relay_hostname("tunnel.example.test"),
                &[(
                    RelayTunnelConfig {
                        id: Some(TunnelId::parse("tunnel-3").unwrap()),
                        public_hostnames: vec![
                            public_hostname("app.example.test").into(),
                            public_hostname("api.example.test").into(),
                        ],
                        authorized_endpoint_identities: vec![
                            first_identity.endpoint_identity.clone(),
                            second_identity.endpoint_identity.clone(),
                        ],
                        http_redirect: true,
                        visitor_networks: None,
                    },
                    None,
                )],
            )
            .await?;
        assert_eq!(dispatch.connections_closed, 0);
        assert_eq!(router.active_connection_count().await, 2);
        let mut retained_identities = HashSet::new();
        for _ in 0..2 {
            let TunnelRouteOutcome::Connected(connection) = router
                .route_tunnel_connection(
                    &public_hostname("app.example.test"),
                    std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
                )
                .await
            else {
                panic!("grandfathered connection should remain routable");
            };
            retained_identities.insert(connection.endpoint_identity().clone());
        }
        assert_eq!(
            retained_identities,
            HashSet::from([
                first_identity.endpoint_identity.clone(),
                second_identity.endpoint_identity.clone(),
            ])
        );

        let newest_fixture = TunnelConnectionFixture::connect(&first_identity).await?;
        assert!(matches!(
            router.register(newest_fixture.relay_connection).await,
            TunnelRegistrationOutcome::Rejected(AdmissionRejection {
                limit: AdmissionLimit::TunnelConnectionsPerTunnel,
                active_work: 2,
            })
        ));
        assert_eq!(router.active_connection_count().await, 2);
        Ok(())
    }

    #[tokio::test]
    async fn replace_authorization_reuses_pools_by_tunnel_id_when_order_changes() -> io::Result<()>
    {
        let first_identity = generate_test_endpoint_identity()?;
        let second_identity = generate_test_endpoint_identity()?;
        let id_a = TunnelId::parse("tunnel-a").unwrap();
        let id_b = TunnelId::parse("tunnel-b").unwrap();
        let router = TunnelRouter::configured_managed(
            &relay_hostname("tunnel.example.test"),
            &[
                RelayTunnelConfig {
                    id: Some(id_a.clone()),
                    public_hostnames: vec![public_hostname("app.example.test").into()],
                    authorized_endpoint_identities: vec![first_identity.endpoint_identity.clone()],
                    http_redirect: true,
                    visitor_networks: None,
                },
                RelayTunnelConfig {
                    id: Some(id_b.clone()),
                    public_hostnames: vec![public_hostname("api.example.test").into()],
                    authorized_endpoint_identities: vec![second_identity.endpoint_identity.clone()],
                    http_redirect: true,
                    visitor_networks: None,
                },
            ],
        )?;

        let first_fixture = TunnelConnectionFixture::connect(&first_identity).await?;
        let second_fixture = TunnelConnectionFixture::connect(&second_identity).await?;
        router.register(first_fixture.relay_connection).await;
        router
            .register(second_fixture.relay_connection.clone())
            .await;

        // Swap order only — same Tunnel IDs and identities.
        let dispatch = router
            .replace_authorization(
                &relay_hostname("tunnel.example.test"),
                &[
                    (
                        RelayTunnelConfig {
                            id: Some(id_b.clone()),
                            public_hostnames: vec![public_hostname("api.example.test").into()],
                            authorized_endpoint_identities: vec![
                                second_identity.endpoint_identity.clone(),
                            ],
                            http_redirect: true,
                            visitor_networks: None,
                        },
                        None,
                    ),
                    (
                        RelayTunnelConfig {
                            id: Some(id_a.clone()),
                            public_hostnames: vec![public_hostname("app.example.test").into()],
                            authorized_endpoint_identities: vec![
                                first_identity.endpoint_identity.clone(),
                            ],
                            http_redirect: true,
                            visitor_networks: None,
                        },
                        None,
                    ),
                ],
            )
            .await?;
        assert_eq!(dispatch.connections_closed, 0);
        assert_eq!(router.pool_count().await, 2);
        assert!(matches!(
            router
                .route_tunnel_connection(
                    &public_hostname("app.example.test"),
                    std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)
                )
                .await,
            TunnelRouteOutcome::Connected(_)
        ));
        assert!(matches!(
            router
                .route_tunnel_connection(
                    &public_hostname("api.example.test"),
                    std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)
                )
                .await,
            TunnelRouteOutcome::Connected(_)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn replace_authorization_rehomes_identity_moving_between_tunnel_ids() -> io::Result<()> {
        let identity = generate_test_endpoint_identity()?;
        let other = generate_test_endpoint_identity()?;
        let id_a = TunnelId::parse("tunnel-a").unwrap();
        let id_b = TunnelId::parse("tunnel-b").unwrap();
        let router = TunnelRouter::configured_managed(
            &relay_hostname("tunnel.example.test"),
            &[
                RelayTunnelConfig {
                    id: Some(id_a.clone()),
                    public_hostnames: vec![public_hostname("app.example.test").into()],
                    authorized_endpoint_identities: vec![identity.endpoint_identity.clone()],
                    http_redirect: true,
                    visitor_networks: None,
                },
                RelayTunnelConfig {
                    id: Some(id_b.clone()),
                    public_hostnames: vec![public_hostname("api.example.test").into()],
                    authorized_endpoint_identities: vec![other.endpoint_identity.clone()],
                    http_redirect: true,
                    visitor_networks: None,
                },
            ],
        )?;

        let fixture = TunnelConnectionFixture::connect(&identity).await?;
        router.register(fixture.relay_connection.clone()).await;
        assert!(matches!(
            router
                .route_tunnel_connection(
                    &public_hostname("app.example.test"),
                    std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)
                )
                .await,
            TunnelRouteOutcome::Connected(_)
        ));

        // Move `identity` from Tunnel A to Tunnel B; swap `other` onto A.
        let dispatch = router
            .replace_authorization(
                &relay_hostname("tunnel.example.test"),
                &[
                    (
                        RelayTunnelConfig {
                            id: Some(id_a.clone()),
                            public_hostnames: vec![public_hostname("app.example.test").into()],
                            authorized_endpoint_identities: vec![other.endpoint_identity.clone()],
                            http_redirect: true,
                            visitor_networks: None,
                        },
                        None,
                    ),
                    (
                        RelayTunnelConfig {
                            id: Some(id_b.clone()),
                            public_hostnames: vec![public_hostname("api.example.test").into()],
                            authorized_endpoint_identities: vec![
                                identity.endpoint_identity.clone(),
                            ],
                            http_redirect: true,
                            visitor_networks: None,
                        },
                        None,
                    ),
                ],
            )
            .await?;
        assert_eq!(
            dispatch.connections_closed, 0,
            "identity move between Tunnel IDs must rehome, not close"
        );
        assert!(matches!(
            router
                .route_tunnel_connection(
                    &public_hostname("api.example.test"),
                    std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)
                )
                .await,
            TunnelRouteOutcome::Connected(_)
        ));
        assert!(matches!(
            router
                .route_tunnel_connection(
                    &public_hostname("app.example.test"),
                    std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)
                )
                .await,
            TunnelRouteOutcome::NoActiveTunnelConnection
        ));
        Ok(())
    }

    #[tokio::test]
    async fn replace_authorization_grows_pools_and_revokes_removed_identities() -> io::Result<()> {
        let first_identity = generate_test_endpoint_identity()?;
        let second_identity = generate_test_endpoint_identity()?;
        let router = TunnelRouter::configured_managed(
            &relay_hostname("tunnel.example.test"),
            &[RelayTunnelConfig {
                id: Some(TunnelId::parse("tunnel-1").unwrap()),
                public_hostnames: vec![public_hostname("app.example.test").into()],
                authorized_endpoint_identities: vec![first_identity.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?;
        assert_eq!(router.pool_count().await, 1);

        let first_fixture = TunnelConnectionFixture::connect(&first_identity).await?;
        router
            .register(first_fixture.relay_connection.clone())
            .await;

        let dispatch = router
            .replace_authorization(
                &relay_hostname("tunnel.example.test"),
                &[
                    (
                        RelayTunnelConfig {
                            id: Some(TunnelId::parse("tunnel-2").unwrap()),
                            public_hostnames: vec![public_hostname("app.example.test").into()],
                            authorized_endpoint_identities: vec![
                                first_identity.endpoint_identity.clone(),
                            ],
                            http_redirect: true,
                            visitor_networks: None,
                        },
                        None,
                    ),
                    (
                        RelayTunnelConfig {
                            id: Some(TunnelId::parse("tunnel-3").unwrap()),
                            public_hostnames: vec![public_hostname("api.example.test").into()],
                            authorized_endpoint_identities: vec![
                                second_identity.endpoint_identity.clone(),
                            ],
                            http_redirect: true,
                            visitor_networks: None,
                        },
                        None,
                    ),
                ],
            )
            .await?;
        assert_eq!(dispatch.connections_closed, 0);
        assert_eq!(dispatch.streams_reset, 0);
        assert_eq!(router.pool_count().await, 2);
        assert!(
            router
                .authorization()
                .current()
                .authorizes_endpoint_identity(&second_identity.endpoint_identity)
        );

        let dispatch = router
            .replace_authorization(
                &relay_hostname("tunnel.example.test"),
                &[(
                    RelayTunnelConfig {
                        id: Some(TunnelId::parse("tunnel-4").unwrap()),
                        public_hostnames: vec![public_hostname("api.example.test").into()],
                        authorized_endpoint_identities: vec![
                            second_identity.endpoint_identity.clone(),
                        ],
                        http_redirect: true,
                        visitor_networks: None,
                    },
                    None,
                )],
            )
            .await?;
        assert_eq!(dispatch.connections_closed, 1);
        assert_eq!(dispatch.streams_reset, 0);
        assert!(
            !router
                .authorization()
                .current()
                .authorizes_endpoint_identity(&first_identity.endpoint_identity)
        );
        Ok(())
    }

    #[tokio::test]
    async fn connection_metrics_follow_revocation_realignment_and_shutdown() -> io::Result<()> {
        use crate::metrics::test_support::sample;

        async fn eventually(router: &TunnelRouter, expected: &[(&str, f64)]) {
            for _ in 0..100 {
                let text = router.metrics().render();
                if expected
                    .iter()
                    .all(|(series, value)| sample(&text, series) == Some(*value))
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("{expected:?}\n{}", router.metrics().render());
        }

        let revoked = generate_test_endpoint_identity()?;
        let surviving = generate_test_endpoint_identity()?;
        let tunnel =
            |id: &str, hostname: &str, identity: &GeneratedEndpointIdentity| RelayTunnelConfig {
                id: Some(TunnelId::parse(id).unwrap()),
                public_hostnames: vec![public_hostname(hostname).into()],
                authorized_endpoint_identities: vec![identity.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            };
        let router = TunnelRouter::configured_managed(
            &relay_hostname("tunnel.example.test"),
            &[
                tunnel("tunnel-1", "app.example.test", &revoked),
                tunnel("tunnel-2", "api.example.test", &surviving),
            ],
        )?;
        let revoked_fixture = TunnelConnectionFixture::connect(&revoked).await?;
        let surviving_fixture = TunnelConnectionFixture::connect(&surviving).await?;
        router
            .register(revoked_fixture.relay_connection.clone())
            .await;
        router
            .register(surviving_fixture.relay_connection.clone())
            .await;
        eventually(
            &router,
            &[
                ("runewarp_relay_tunnel_connections_accepted_total", 2.0),
                ("runewarp_relay_tunnel_connections", 2.0),
                ("runewarp_relay_tunnels_connected", 2.0),
            ],
        )
        .await;

        // Revoke one identity; the surviving member is rehomed without being counted again.
        router
            .replace_authorization(
                &relay_hostname("tunnel.example.test"),
                &[(tunnel("tunnel-2", "api.example.test", &surviving), None)],
            )
            .await?;
        eventually(
            &router,
            &[
                (
                    r#"runewarp_relay_tunnel_connections_closed_total{reason="replaced"}"#,
                    1.0,
                ),
                ("runewarp_relay_tunnel_connections", 1.0),
                ("runewarp_relay_tunnels_connected", 1.0),
            ],
        )
        .await;

        router.close_all(b"graceful shutdown").await;
        eventually(
            &router,
            &[
                (
                    r#"runewarp_relay_tunnel_connections_closed_total{reason="shutdown"}"#,
                    1.0,
                ),
                (
                    r#"runewarp_relay_tunnel_connections_closed_total{reason="replaced"}"#,
                    1.0,
                ),
                ("runewarp_relay_tunnel_connections", 0.0),
                ("runewarp_relay_tunnels_connected", 0.0),
                (
                    "runewarp_relay_tunnel_connection_duration_seconds_count",
                    2.0,
                ),
            ],
        )
        .await;
        Ok(())
    }

    #[tokio::test]
    async fn reset_streams_for_public_hostname_aborts_only_matching_tracked_streams()
    -> io::Result<()> {
        let router = TunnelRouter::single(vec![
            public_hostname("app.example.test"),
            public_hostname("api.example.test"),
        ])?;
        let keep_running = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let app_keep = keep_running.clone();
        let api_keep = keep_running.clone();
        let app_identity = generate_test_endpoint_identity()?.endpoint_identity;
        let api_identity = generate_test_endpoint_identity()?.endpoint_identity;
        let app_task = router.spawn_active_visitor_work_for_test(
            public_hostname("app.example.test"),
            1,
            app_identity,
            async move {
                while app_keep.load(std::sync::atomic::Ordering::Relaxed) {
                    tokio::task::yield_now().await;
                }
            },
        );
        let api_task = router.spawn_active_visitor_work_for_test(
            public_hostname("api.example.test"),
            2,
            api_identity,
            async move {
                while api_keep.load(std::sync::atomic::Ordering::Relaxed) {
                    tokio::task::yield_now().await;
                }
            },
        );

        assert_eq!(
            router.reset_streams_for_public_hostname(&public_hostname("app.example.test")),
            1
        );
        assert_eq!(
            router.reset_streams_for_public_hostname(&public_hostname("app.example.test")),
            0,
            "revocation dispatch must be counted once while lease cleanup is pending"
        );
        assert!(app_task.await.expect("app work task should join").is_err());
        assert_eq!(
            router.tracked_visitor_hostnames(),
            vec![public_hostname("api.example.test")]
        );

        keep_running.store(false, std::sync::atomic::Ordering::Relaxed);
        assert!(api_task.await.expect("api work task should join").is_ok());
        assert_eq!(router.tracked_visitor_stream_count(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn replace_authorization_resets_streams_for_revoked_identities_and_remapped_hostnames()
    -> io::Result<()> {
        let first_identity = generate_test_endpoint_identity()?;
        let second_identity = generate_test_endpoint_identity()?;
        let router = TunnelRouter::configured_managed(
            &relay_hostname("tunnel.example.test"),
            &[RelayTunnelConfig {
                id: Some(TunnelId::parse("tunnel-1").unwrap()),
                public_hostnames: vec![
                    public_hostname("app.example.test").into(),
                    public_hostname("shared.example.test").into(),
                ],
                authorized_endpoint_identities: vec![first_identity.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?;

        let keep_running = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let remapped_keep = keep_running.clone();
        let surviving_keep = keep_running.clone();
        let revoked_keep = keep_running.clone();
        let remapped_task = router.spawn_active_visitor_work_for_test(
            public_hostname("shared.example.test"),
            1,
            first_identity.endpoint_identity.clone(),
            async move {
                while remapped_keep.load(std::sync::atomic::Ordering::Relaxed) {
                    tokio::task::yield_now().await;
                }
            },
        );
        let surviving_task = router.spawn_active_visitor_work_for_test(
            public_hostname("app.example.test"),
            1,
            first_identity.endpoint_identity.clone(),
            async move {
                while surviving_keep.load(std::sync::atomic::Ordering::Relaxed) {
                    tokio::task::yield_now().await;
                }
            },
        );

        let dispatch = router
            .replace_authorization(
                &relay_hostname("tunnel.example.test"),
                &[
                    (
                        RelayTunnelConfig {
                            id: Some(TunnelId::parse("tunnel-2").unwrap()),
                            public_hostnames: vec![public_hostname("app.example.test").into()],
                            authorized_endpoint_identities: vec![
                                first_identity.endpoint_identity.clone(),
                            ],
                            http_redirect: true,
                            visitor_networks: None,
                        },
                        None,
                    ),
                    (
                        RelayTunnelConfig {
                            id: Some(TunnelId::parse("tunnel-3").unwrap()),
                            public_hostnames: vec![public_hostname("shared.example.test").into()],
                            authorized_endpoint_identities: vec![
                                second_identity.endpoint_identity.clone(),
                            ],
                            http_redirect: true,
                            visitor_networks: None,
                        },
                        None,
                    ),
                ],
            )
            .await?;
        assert_eq!(dispatch.streams_reset, 1);
        assert!(
            remapped_task
                .await
                .expect("remapped work task should join")
                .is_err()
        );
        assert_eq!(
            router.tracked_visitor_hostnames(),
            vec![public_hostname("app.example.test")]
        );

        let revoked_task = router.spawn_active_visitor_work_for_test(
            public_hostname("app.example.test"),
            1,
            first_identity.endpoint_identity.clone(),
            async move {
                while revoked_keep.load(std::sync::atomic::Ordering::Relaxed) {
                    tokio::task::yield_now().await;
                }
            },
        );

        let dispatch = router
            .replace_authorization(
                &relay_hostname("tunnel.example.test"),
                &[
                    (
                        RelayTunnelConfig {
                            id: Some(TunnelId::parse("tunnel-4").unwrap()),
                            public_hostnames: vec![public_hostname("app.example.test").into()],
                            authorized_endpoint_identities: vec![
                                generate_test_endpoint_identity()?.endpoint_identity,
                            ],
                            http_redirect: true,
                            visitor_networks: None,
                        },
                        None,
                    ),
                    (
                        RelayTunnelConfig {
                            id: Some(TunnelId::parse("tunnel-5").unwrap()),
                            public_hostnames: vec![public_hostname("shared.example.test").into()],
                            authorized_endpoint_identities: vec![
                                second_identity.endpoint_identity.clone(),
                            ],
                            http_redirect: true,
                            visitor_networks: None,
                        },
                        None,
                    ),
                ],
            )
            .await?;
        assert_eq!(dispatch.streams_reset, 2);
        assert!(
            surviving_task
                .await
                .expect("surviving work task should join")
                .is_err()
        );
        assert!(
            revoked_task
                .await
                .expect("revoked work task should join")
                .is_err()
        );
        assert_eq!(router.tracked_visitor_stream_count(), 0);

        keep_running.store(false, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    #[tokio::test]
    async fn replace_authorization_resets_only_removed_hostname_streams() -> io::Result<()> {
        let identity = generate_test_endpoint_identity()?;
        let router = TunnelRouter::configured_managed(
            &relay_hostname("tunnel.example.test"),
            &[RelayTunnelConfig {
                id: Some(TunnelId::parse("tunnel-1").unwrap()),
                public_hostnames: vec![
                    public_hostname("app.example.test").into(),
                    public_hostname("api.example.test").into(),
                ],
                authorized_endpoint_identities: vec![identity.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?;

        let keep_running = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let app_keep = keep_running.clone();
        let api_keep = keep_running.clone();
        let app_task = router.spawn_active_visitor_work_for_test(
            public_hostname("app.example.test"),
            1,
            identity.endpoint_identity.clone(),
            async move {
                while app_keep.load(std::sync::atomic::Ordering::Relaxed) {
                    tokio::task::yield_now().await;
                }
            },
        );
        let api_task = router.spawn_active_visitor_work_for_test(
            public_hostname("api.example.test"),
            1,
            identity.endpoint_identity.clone(),
            async move {
                while api_keep.load(std::sync::atomic::Ordering::Relaxed) {
                    tokio::task::yield_now().await;
                }
            },
        );

        let dispatch = router
            .replace_authorization(
                &relay_hostname("tunnel.example.test"),
                &[(
                    RelayTunnelConfig {
                        id: Some(TunnelId::parse("tunnel-2").unwrap()),
                        public_hostnames: vec![public_hostname("app.example.test").into()],
                        authorized_endpoint_identities: vec![identity.endpoint_identity.clone()],
                        http_redirect: true,
                        visitor_networks: None,
                    },
                    None,
                )],
            )
            .await?;
        assert_eq!(dispatch.connections_closed, 0);
        assert_eq!(dispatch.streams_reset, 1);
        assert!(api_task.await.expect("api work task should join").is_err());
        assert_eq!(
            router.tracked_visitor_hostnames(),
            vec![public_hostname("app.example.test")]
        );
        assert!(
            router
                .authorization()
                .current()
                .authorizes_endpoint_identity(&identity.endpoint_identity)
        );

        keep_running.store(false, std::sync::atomic::Ordering::Relaxed);
        assert!(app_task.await.expect("app work task should join").is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn post_replace_prepare_failure_does_not_restore_revoked_authorization() -> io::Result<()>
    {
        let first = generate_test_endpoint_identity()?;
        let second = generate_test_endpoint_identity()?;
        let router = TunnelRouter::configured_managed(
            &relay_hostname("tunnel.example.test"),
            &[RelayTunnelConfig {
                id: Some(TunnelId::parse("tunnel-1").unwrap()),
                public_hostnames: vec![public_hostname("app.example.test").into()],
                authorized_endpoint_identities: vec![first.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?;

        let _ = router
            .replace_authorization(
                &relay_hostname("tunnel.example.test"),
                &[(
                    RelayTunnelConfig {
                        id: Some(TunnelId::parse("tunnel-2").unwrap()),
                        public_hostnames: vec![public_hostname("app.example.test").into()],
                        authorized_endpoint_identities: vec![second.endpoint_identity.clone()],
                        http_redirect: true,
                        visitor_networks: None,
                    },
                    None,
                )],
            )
            .await?;
        assert!(
            !router
                .authorization()
                .current()
                .authorizes_endpoint_identity(&first.endpoint_identity)
        );

        let invalid = router
            .replace_authorization(
                &relay_hostname("tunnel.example.test"),
                &[(
                    RelayTunnelConfig {
                        id: Some(TunnelId::parse("tunnel-3").unwrap()),
                        public_hostnames: vec![],
                        authorized_endpoint_identities: vec![first.endpoint_identity.clone()],
                        http_redirect: true,
                        visitor_networks: None,
                    },
                    None,
                )],
            )
            .await;
        assert!(
            invalid.is_err(),
            "invalid candidate must fail before commit"
        );
        assert!(
            !router
                .authorization()
                .current()
                .authorizes_endpoint_identity(&first.endpoint_identity),
            "failed prepare must never restore a revoked Endpoint identity"
        );
        assert!(
            router
                .authorization()
                .current()
                .authorizes_endpoint_identity(&second.endpoint_identity)
        );
        Ok(())
    }

    #[tokio::test]
    async fn replace_authorization_rejects_static_authorization() -> io::Result<()> {
        let identity = generate_test_endpoint_identity()?;
        let router = TunnelRouter::configured(
            &relay_hostname("tunnel.example.test"),
            &[RelayTunnelConfig {
                id: None,
                public_hostnames: vec![public_hostname("app.example.test").into()],
                authorized_endpoint_identities: vec![identity.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?;

        let error = router
            .replace_authorization(
                &relay_hostname("tunnel.example.test"),
                &[(
                    RelayTunnelConfig {
                        id: Some(TunnelId::parse("tunnel-a").unwrap()),
                        public_hostnames: vec![public_hostname("api.example.test").into()],
                        authorized_endpoint_identities: vec![identity.endpoint_identity.clone()],
                        http_redirect: true,
                        visitor_networks: None,
                    },
                    None,
                )],
            )
            .await
            .expect_err("static authorization must reject live replacement");

        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(
            error
                .to_string()
                .contains("static Relay authorization does not support Managed replacement")
        );
        assert!(
            router
                .authorization()
                .current()
                .authorizes_endpoint_identity(&identity.endpoint_identity)
        );
        Ok(())
    }

    #[tokio::test]
    async fn replace_authorization_opens_readiness_only_after_first_success() -> io::Result<()> {
        let identity = generate_test_endpoint_identity()?;
        let router = TunnelRouter::empty_managed();
        let gate = ReadinessGate::new(false);
        router.set_readiness(gate.clone());
        assert!(!gate.is_ready());

        let invalid = router
            .replace_authorization(
                &relay_hostname("tunnel.example.test"),
                &[(
                    RelayTunnelConfig {
                        id: Some(TunnelId::parse("tunnel-a").unwrap()),
                        public_hostnames: vec![],
                        authorized_endpoint_identities: vec![identity.endpoint_identity.clone()],
                        http_redirect: true,
                        visitor_networks: None,
                    },
                    None,
                )],
            )
            .await;
        assert!(invalid.is_err());
        assert!(
            !gate.is_ready(),
            "failed replace must leave readiness closed"
        );

        router
            .replace_authorization(
                &relay_hostname("tunnel.example.test"),
                &[(
                    RelayTunnelConfig {
                        id: Some(TunnelId::parse("tunnel-a").unwrap()),
                        public_hostnames: vec![public_hostname("app.example.test").into()],
                        authorized_endpoint_identities: vec![identity.endpoint_identity.clone()],
                        http_redirect: true,
                        visitor_networks: None,
                    },
                    None,
                )],
            )
            .await?;
        assert!(
            gate.is_ready(),
            "first successful replace must open readiness"
        );

        let gate_stays = gate.is_ready();
        router
            .replace_authorization(
                &relay_hostname("tunnel.example.test"),
                &[(
                    RelayTunnelConfig {
                        id: Some(TunnelId::parse("tunnel-a").unwrap()),
                        public_hostnames: vec![public_hostname("api.example.test").into()],
                        authorized_endpoint_identities: vec![identity.endpoint_identity.clone()],
                        http_redirect: true,
                        visitor_networks: None,
                    },
                    None,
                )],
            )
            .await?;
        assert_eq!(gate.is_ready(), gate_stays);
        assert!(
            router
                .authorization()
                .current()
                .tunnel_index_for_public_hostname(&public_hostname("api.example.test"))
                .is_some()
        );
        Ok(())
    }

    #[tokio::test]
    async fn replace_authorization_empty_candidate_opens_readiness() -> io::Result<()> {
        let router = TunnelRouter::empty_managed();
        let gate = ReadinessGate::new(false);
        router.set_readiness(gate.clone());

        router
            .replace_authorization(&relay_hostname("tunnel.example.test"), &[])
            .await?;
        assert!(
            gate.is_ready(),
            "valid empty authorization must open Relay readiness on first success"
        );
        assert_eq!(router.pool_count().await, 0);
        assert_eq!(router.authorization().current().tunnel_count(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn replace_authorization_readers_observe_old_or_new_not_mixed() -> io::Result<()> {
        let old_identity = generate_test_endpoint_identity()?;
        let new_identity = generate_test_endpoint_identity()?;
        let tunnel_id = TunnelId::parse("tunnel-a").unwrap();
        let router = Arc::new(TunnelRouter::configured_managed(
            &relay_hostname("tunnel.example.test"),
            &[RelayTunnelConfig {
                id: Some(tunnel_id.clone()),
                public_hostnames: vec![public_hostname("app.example.test").into()],
                authorized_endpoint_identities: vec![old_identity.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observations = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mixed_views = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let mut readers = Vec::new();
        for _ in 0..8 {
            let router = router.clone();
            let stop = stop.clone();
            let observations = observations.clone();
            let mixed_views = mixed_views.clone();
            let old_identity = old_identity.endpoint_identity.clone();
            let new_identity = new_identity.endpoint_identity.clone();
            readers.push(tokio::spawn(async move {
                while !stop.load(std::sync::atomic::Ordering::Acquire) {
                    let snapshot = router.authorization().current();
                    let sees_old = snapshot
                        .tunnel_index_for_public_hostname(&public_hostname("app.example.test"))
                        .is_some();
                    let sees_new = snapshot
                        .tunnel_index_for_public_hostname(&public_hostname("api.example.test"))
                        .is_some();
                    let authorizes_old = snapshot.authorizes_endpoint_identity(&old_identity);
                    let authorizes_new = snapshot.authorizes_endpoint_identity(&new_identity);
                    let coherent_old = sees_old && !sees_new && authorizes_old && !authorizes_new;
                    let coherent_new = !sees_old && sees_new && !authorizes_old && authorizes_new;
                    if !(coherent_old || coherent_new) {
                        mixed_views.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    observations.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    tokio::task::yield_now().await;
                }
            }));
        }

        while observations.load(std::sync::atomic::Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
        let before = observations.load(std::sync::atomic::Ordering::Relaxed);
        router
            .replace_authorization(
                &relay_hostname("tunnel.example.test"),
                &[(
                    RelayTunnelConfig {
                        id: Some(tunnel_id),
                        public_hostnames: vec![public_hostname("api.example.test").into()],
                        authorized_endpoint_identities: vec![
                            new_identity.endpoint_identity.clone(),
                        ],
                        http_redirect: true,
                        visitor_networks: None,
                    },
                    None,
                )],
            )
            .await?;
        while observations.load(std::sync::atomic::Ordering::Relaxed) <= before {
            tokio::task::yield_now().await;
        }
        stop.store(true, std::sync::atomic::Ordering::Release);
        for reader in readers {
            reader.await.expect("reader task must not panic");
        }
        assert!(observations.load(std::sync::atomic::Ordering::Relaxed) > 0);
        assert_eq!(mixed_views.load(std::sync::atomic::Ordering::Relaxed), 0);
        Ok(())
    }

    #[tokio::test]
    async fn reset_streams_for_member_aborts_only_matching_serving_connection() -> io::Result<()> {
        let router = TunnelRouter::single(vec![public_hostname("app.example.test")])?;
        let keep_running = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let first_keep = keep_running.clone();
        let second_keep = keep_running.clone();
        let identity = generate_test_endpoint_identity()?.endpoint_identity;
        let first_task = router.spawn_active_visitor_work_for_test(
            public_hostname("app.example.test"),
            7,
            identity.clone(),
            async move {
                while first_keep.load(std::sync::atomic::Ordering::Relaxed) {
                    tokio::task::yield_now().await;
                }
            },
        );
        let second_task = router.spawn_active_visitor_work_for_test(
            public_hostname("app.example.test"),
            8,
            identity,
            async move {
                while second_keep.load(std::sync::atomic::Ordering::Relaxed) {
                    tokio::task::yield_now().await;
                }
            },
        );

        assert_eq!(router.reset_streams_for_member(7), 1);
        assert!(
            first_task
                .await
                .expect("first work task should join")
                .is_err()
        );
        assert_eq!(router.tracked_visitor_stream_count(), 1);

        keep_running.store(false, std::sync::atomic::Ordering::Relaxed);
        assert!(
            second_task
                .await
                .expect("second work task should join")
                .is_ok()
        );
        Ok(())
    }

    pub(super) fn generate_test_endpoint_identity() -> io::Result<GeneratedEndpointIdentity> {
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

    pub(super) struct TunnelConnectionFixture {
        _relay_endpoint: Endpoint,
        _endpoint_quic: Endpoint,
        _endpoint_connection: EndpointPeer,
        pub(super) relay_connection: Arc<RelayTunnel>,
    }

    impl TunnelConnectionFixture {
        pub(super) async fn connect(
            endpoint_identity: &GeneratedEndpointIdentity,
        ) -> io::Result<Self> {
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
                endpoint_quic
                    .connect(relay_addr, "tunnel.example.test")
                    .map_err(io::Error::other)?
                    .await
                    .map_err(io::Error::other)
            };
            let (relay_connection, endpoint_connection) =
                tokio::try_join!(accept_connection, connect_endpoint)?;
            let (relay_connection, endpoint_connection) =
                establish_peers(relay_connection, endpoint_connection, 1024).await?;

            Ok(Self {
                _relay_endpoint: relay_endpoint,
                _endpoint_quic: endpoint_quic,
                _endpoint_connection: endpoint_connection,
                relay_connection,
            })
        }
    }

    #[tokio::test]
    async fn replace_authorization_live_narrows_visitor_networks_and_handles_reordering_and_widening()
    -> io::Result<()> {
        let id_a = generate_test_endpoint_identity()?;
        let id_b = generate_test_endpoint_identity()?;
        let router = TunnelRouter::configured_managed(
            &relay_hostname("tunnel.example.test"),
            &[
                RelayTunnelConfig {
                    id: Some(TunnelId::parse("tunnel-a").unwrap()),
                    public_hostnames: vec![public_hostname("a.example.test").into()],
                    authorized_endpoint_identities: vec![id_a.endpoint_identity.clone()],
                    http_redirect: true,
                    visitor_networks: None,
                },
                RelayTunnelConfig {
                    id: Some(TunnelId::parse("tunnel-b").unwrap()),
                    public_hostnames: vec![public_hostname("b.example.test").into()],
                    authorized_endpoint_identities: vec![id_b.endpoint_identity.clone()],
                    http_redirect: true,
                    visitor_networks: Some(vec!["192.0.2.0/24".parse().unwrap()]),
                },
            ],
        )?;
        let fixture_a = TunnelConnectionFixture::connect(&id_a).await?;
        let fixture_b = TunnelConnectionFixture::connect(&id_b).await?;
        router.register(fixture_a.relay_connection).await;
        router.register(fixture_b.relay_connection).await;

        let register_from = |hostname: &str, source: &str| {
            let router = router.clone();
            let hostname = public_hostname(hostname);
            let source: std::net::IpAddr = source.parse().unwrap();
            async move {
                let TunnelRouteOutcome::Connected(route) =
                    router.route_tunnel_connection(&hostname, source).await
                else {
                    panic!("expected route for {hostname} from {source}");
                };
                let permit = Arc::new(tokio::sync::Semaphore::new(1))
                    .try_acquire_owned()
                    .unwrap();
                router
                    .register_active_visitor_work(&hostname, source, route, permit)
                    .expect("register active work")
            }
        };

        let a_kept = tokio::spawn(
            register_from("a.example.test", "203.0.113.10")
                .await
                .run(std::future::pending::<()>()),
        );
        let a_removed = tokio::spawn(
            register_from("a.example.test", "198.51.100.10")
                .await
                .run(std::future::pending::<()>()),
        );
        let b_unrelated = tokio::spawn(
            register_from("b.example.test", "192.0.2.20")
                .await
                .run(std::future::pending::<()>()),
        );

        // Narrow tunnel-a to 203.0.113.0/24 and reorder tunnel-b (192.0.2.0/24) before tunnel-a.
        let dispatch = router
            .replace_authorization(
                &relay_hostname("tunnel.example.test"),
                &[
                    (
                        RelayTunnelConfig {
                            id: Some(TunnelId::parse("tunnel-b").unwrap()),
                            public_hostnames: vec![public_hostname("b.example.test").into()],
                            authorized_endpoint_identities: vec![id_b.endpoint_identity.clone()],
                            http_redirect: true,
                            visitor_networks: Some(vec!["192.0.2.0/24".parse().unwrap()]),
                        },
                        None,
                    ),
                    (
                        RelayTunnelConfig {
                            id: Some(TunnelId::parse("tunnel-a").unwrap()),
                            public_hostnames: vec![public_hostname("a.example.test").into()],
                            authorized_endpoint_identities: vec![id_a.endpoint_identity.clone()],
                            http_redirect: true,
                            visitor_networks: Some(vec!["203.0.113.0/24".parse().unwrap()]),
                        },
                        None,
                    ),
                ],
            )
            .await?;
        assert_eq!(dispatch.connections_closed, 0);
        assert_eq!(dispatch.streams_reset, 1);
        assert!(a_removed.await.unwrap().is_err());
        assert!(!a_kept.is_finished());
        assert!(!b_unrelated.is_finished());

        // Widen tunnel-a: leaves surviving streams alone.
        let dispatch = router
            .replace_authorization(
                &relay_hostname("tunnel.example.test"),
                &[
                    (
                        RelayTunnelConfig {
                            id: Some(TunnelId::parse("tunnel-b").unwrap()),
                            public_hostnames: vec![public_hostname("b.example.test").into()],
                            authorized_endpoint_identities: vec![id_b.endpoint_identity.clone()],
                            http_redirect: true,
                            visitor_networks: Some(vec!["192.0.2.0/24".parse().unwrap()]),
                        },
                        None,
                    ),
                    (
                        RelayTunnelConfig {
                            id: Some(TunnelId::parse("tunnel-a").unwrap()),
                            public_hostnames: vec![public_hostname("a.example.test").into()],
                            authorized_endpoint_identities: vec![id_a.endpoint_identity.clone()],
                            http_redirect: true,
                            visitor_networks: Some(vec![
                                "203.0.113.0/24".parse().unwrap(),
                                "198.51.100.0/24".parse().unwrap(),
                            ]),
                        },
                        None,
                    ),
                ],
            )
            .await?;
        assert_eq!(dispatch.connections_closed, 0);
        assert_eq!(dispatch.streams_reset, 0);
        assert!(!a_kept.is_finished());
        assert!(!b_unrelated.is_finished());

        // Narrow tunnel-a to empty []: resets a_kept, leaves b_unrelated alone.
        let dispatch = router
            .replace_authorization(
                &relay_hostname("tunnel.example.test"),
                &[
                    (
                        RelayTunnelConfig {
                            id: Some(TunnelId::parse("tunnel-b").unwrap()),
                            public_hostnames: vec![public_hostname("b.example.test").into()],
                            authorized_endpoint_identities: vec![id_b.endpoint_identity.clone()],
                            http_redirect: true,
                            visitor_networks: Some(vec!["192.0.2.0/24".parse().unwrap()]),
                        },
                        None,
                    ),
                    (
                        RelayTunnelConfig {
                            id: Some(TunnelId::parse("tunnel-a").unwrap()),
                            public_hostnames: vec![public_hostname("a.example.test").into()],
                            authorized_endpoint_identities: vec![id_a.endpoint_identity.clone()],
                            http_redirect: true,
                            visitor_networks: Some(vec![]),
                        },
                        None,
                    ),
                ],
            )
            .await?;
        assert_eq!(dispatch.connections_closed, 0);
        assert_eq!(dispatch.streams_reset, 1);
        assert!(a_kept.await.unwrap().is_err());
        assert!(!b_unrelated.is_finished());

        b_unrelated.abort();
        Ok(())
    }

    #[tokio::test]
    async fn replace_authorization_narrowing_rejects_stale_route_registration() -> io::Result<()> {
        let id = generate_test_endpoint_identity()?;
        let hostname = public_hostname("app.example.test");
        let source: std::net::IpAddr = "198.51.100.10".parse().unwrap();
        let router = TunnelRouter::configured_managed(
            &relay_hostname("tunnel.example.test"),
            &[RelayTunnelConfig {
                id: Some(TunnelId::parse("tunnel-1").unwrap()),
                public_hostnames: vec![hostname.clone().into()],
                authorized_endpoint_identities: vec![id.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?;
        let fixture = TunnelConnectionFixture::connect(&id).await?;
        router.register(fixture.relay_connection).await;
        let TunnelRouteOutcome::Connected(old_route) =
            router.route_tunnel_connection(&hostname, source).await
        else {
            panic!("route should succeed before narrowing");
        };

        let mut old_route = old_route;
        let router_for_replace = router.clone();
        let hostname_for_replace = hostname.clone();
        let id_for_replace = id.endpoint_identity.clone();
        let mut replace = tokio::spawn(async move {
            router_for_replace
                .replace_authorization(
                    &relay_hostname("tunnel.example.test"),
                    &[(
                        RelayTunnelConfig {
                            id: Some(TunnelId::parse("tunnel-1").unwrap()),
                            public_hostnames: vec![hostname_for_replace.into()],
                            authorized_endpoint_identities: vec![id_for_replace],
                            http_redirect: true,
                            visitor_networks: Some(vec!["203.0.113.0/24".parse().unwrap()]),
                        },
                        None,
                    )],
                )
                .await
        });

        // Narrowing cancels the queued placement immediately and waits for its release.
        assert!(
            timeout(
                Duration::from_secs(1),
                old_route.run_pending(std::future::pending::<()>()),
            )
            .await
            .expect("narrowing must cancel pending placement")
            .is_err()
        );
        assert!(
            timeout(Duration::from_millis(50), &mut replace)
                .await
                .is_err(),
            "narrowing must await release of cancelled pending placement"
        );

        let permit = Arc::new(tokio::sync::Semaphore::new(1))
            .try_acquire_owned()
            .unwrap();
        let (rejection, old_route) = router
            .register_active_visitor_work(&hostname, source, old_route, permit)
            .err()
            .expect("stale route registration must be rejected");
        assert_eq!(rejection, super::VisitorWorkRejection::Unauthorized);
        drop(old_route);

        let dispatch = timeout(Duration::from_secs(1), replace)
            .await
            .expect("narrowing must complete once rejected pending route drops")
            .expect("replace task")?;
        assert_eq!(dispatch.streams_reset, 0);
        Ok(())
    }

    #[tokio::test]
    async fn replace_authorization_awaits_cancelled_stream_release_without_blocking_unrelated_routes()
    -> io::Result<()> {
        let id = generate_test_endpoint_identity()?;
        let router = TunnelRouter::configured_managed(
            &relay_hostname("tunnel.example.test"),
            &[RelayTunnelConfig {
                id: Some(TunnelId::parse("tunnel-1").unwrap()),
                public_hostnames: vec![
                    public_hostname("revoked.example.test").into(),
                    public_hostname("keep.example.test").into(),
                ],
                authorized_endpoint_identities: vec![id.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?;
        let fixture = TunnelConnectionFixture::connect(&id).await?;
        router.register(fixture.relay_connection).await;
        let policy =
            super::super::admission::RelayAdmissionPolicy::new(RelayAdmissionLimits::for_test());

        let (revoked_work, _conn) =
            admitted_work(&router, &policy, &public_hostname("revoked.example.test")).await;
        let (keep_work, _conn) =
            admitted_work(&router, &policy, &public_hostname("keep.example.test")).await;
        let keep_task = tokio::spawn(keep_work.run(std::future::pending::<()>()));

        // Start withdrawal while `revoked_work` has not yet been dropped; it must not return early.
        let withdraw_router = router.clone();
        let withdraw_id = id.endpoint_identity.clone();
        let mut withdraw = tokio::spawn(async move {
            withdraw_router
                .replace_authorization(
                    &relay_hostname("tunnel.example.test"),
                    &[(
                        RelayTunnelConfig {
                            id: Some(TunnelId::parse("tunnel-1").unwrap()),
                            public_hostnames: vec![public_hostname("keep.example.test").into()],
                            authorized_endpoint_identities: vec![withdraw_id],
                            http_redirect: true,
                            visitor_networks: None,
                        },
                        None,
                    )],
                )
                .await
        });

        assert!(
            timeout(Duration::from_millis(50), &mut withdraw)
                .await
                .is_err(),
            "withdrawal must wait until cancelled active work is dropped"
        );

        // While withdrawal awaits cleanup, unrelated routing must not be blocked on pools lock.
        let keep_route = timeout(
            Duration::from_secs(1),
            router.route_tunnel_connection(
                &public_hostname("keep.example.test"),
                std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
            ),
        )
        .await
        .expect("unrelated routing must progress while withdrawal awaits cleanup");
        assert!(matches!(keep_route, TunnelRouteOutcome::Connected(_)));
        drop(keep_route);

        // Releasing the cancelled work completes withdrawal.
        drop(revoked_work);
        let dispatch = timeout(Duration::from_secs(1), withdraw)
            .await
            .expect("withdrawal must finish once cancelled work drops")
            .expect("withdrawal task")?;
        assert_eq!(dispatch.streams_reset, 1);
        assert_eq!(router.active_stream_count(), 1);
        assert!(!keep_task.is_finished());
        keep_task.abort();
        Ok(())
    }
}
