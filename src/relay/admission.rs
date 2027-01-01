use std::collections::{HashMap, HashSet};
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::{EndpointIdentity, runtime_log};

const ACCEPT_BACKOFF_INITIAL: Duration = Duration::from_millis(10);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);
const SATURATION_LOG_INTERVAL: Duration = Duration::from_secs(10);
/// Concurrent `acme-tls/1` challenge handshakes for the Relay hostname.
pub(crate) const MAX_ACTIVE_ACME_CHALLENGES: usize = 16;
/// Deadline for one challenge's TLS accept and TLS shutdown together.
pub(crate) const ACME_CHALLENGE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug)]
pub(crate) struct RelayAdmissionLimits {
    pub(crate) client_hello_timeout: Duration,
    pub(crate) stream_open_timeout: Duration,
    pub(crate) max_pending_visitors: usize,
    pub(crate) max_pending_visitors_per_source: usize,
    pub(crate) max_pending_handshakes: usize,
    pub(crate) max_pending_stream_opens: usize,
    pub(crate) max_active_routed_streams: usize,
    pub(crate) max_tunnel_connections: usize,
    pub(crate) max_tunnel_connections_per_tunnel: usize,
    pub(crate) max_tunnel_connections_per_identity: usize,
    pub(crate) max_active_acme_challenges: usize,
    pub(crate) acme_challenge_timeout: Duration,
    /// Links set up or live on this Relay at once.
    pub(crate) max_links: usize,
}

impl Default for RelayAdmissionLimits {
    fn default() -> Self {
        Self {
            client_hello_timeout: Duration::from_secs(5),
            stream_open_timeout: Duration::from_secs(5),
            max_pending_visitors: 4_096,
            max_pending_visitors_per_source: 256,
            max_pending_handshakes: 256,
            max_pending_stream_opens: 4_096,
            max_active_routed_streams: 65_536,
            max_tunnel_connections: 4_096,
            max_tunnel_connections_per_tunnel: 256,
            max_tunnel_connections_per_identity: 64,
            max_active_acme_challenges: MAX_ACTIVE_ACME_CHALLENGES,
            acme_challenge_timeout: ACME_CHALLENGE_TIMEOUT,
            max_links: 16_384,
        }
    }
}

impl RelayAdmissionLimits {
    /// Leave room for link setups and two other Visitors where possible.
    pub(super) fn shared_pending_limit(&self) -> Option<usize> {
        let n = self.max_pending_stream_opens;
        (n >= 2).then(|| n - (n - 1).min(max_pending_links(n) + 2))
    }

    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self {
            client_hello_timeout: Duration::from_millis(50),
            stream_open_timeout: Duration::from_millis(50),
            acme_challenge_timeout: Duration::from_millis(100),
            ..Self::default()
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum AdmissionLimit {
    VisitorsGlobal,
    VisitorSource,
    Handshakes,
    PendingStreamOpens,
    ActiveRoutedStreams,
    TunnelConnectionsGlobal,
    TunnelConnectionsPerTunnel,
    TunnelConnectionsPerIdentity,
    AcmeChallenges,
    /// Committed Endpoint links.
    Links,
    /// Link setups not yet answered.
    PendingLinks,
    PendingStreamOpensPerTunnel,
}

impl AdmissionLimit {
    pub(super) const ALL: [Self; 12] = [
        Self::VisitorsGlobal,
        Self::VisitorSource,
        Self::Handshakes,
        Self::PendingStreamOpens,
        Self::ActiveRoutedStreams,
        Self::TunnelConnectionsGlobal,
        Self::TunnelConnectionsPerTunnel,
        Self::TunnelConnectionsPerIdentity,
        Self::AcmeChallenges,
        Self::Links,
        Self::PendingLinks,
        Self::PendingStreamOpensPerTunnel,
    ];

    /// Stable `limit` label value for admission metrics.
    pub(crate) fn metric_label(self) -> &'static str {
        match self {
            Self::VisitorsGlobal => "visitor_global",
            Self::VisitorSource => "visitor_source",
            Self::Handshakes => "quic_handshake_global",
            Self::PendingStreamOpens => "pending_stream_open",
            Self::ActiveRoutedStreams => "active_routed_stream",
            Self::TunnelConnectionsGlobal => "tunnel_connection_global",
            Self::TunnelConnectionsPerTunnel => "tunnel_connection_per_tunnel",
            Self::TunnelConnectionsPerIdentity => "tunnel_connection_per_endpoint_identity",
            Self::AcmeChallenges => "acme_challenge",
            Self::Links => "link_global",
            Self::PendingLinks => "pending_link",
            Self::PendingStreamOpensPerTunnel => "pending_stream_open_per_tunnel",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::VisitorsGlobal => "visitor-global",
            Self::VisitorSource => "visitor-source",
            Self::Handshakes => "quic-handshake-global",
            Self::PendingStreamOpens => "pending-stream-open",
            Self::ActiveRoutedStreams => "active-routed-stream",
            Self::TunnelConnectionsGlobal => "tunnel-connection-global",
            Self::TunnelConnectionsPerTunnel => "tunnel-connection-per-tunnel",
            Self::TunnelConnectionsPerIdentity => "tunnel-connection-per-endpoint-identity",
            Self::AcmeChallenges => "acme-challenge",
            Self::Links => "link-global",
            Self::PendingLinks => "pending-link",
            Self::PendingStreamOpensPerTunnel => "pending-stream-open-per-tunnel",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AdmissionRejection {
    pub(crate) limit: AdmissionLimit,
    pub(crate) active_work: usize,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum AdmissionLogOutcome {
    Saturation(AdmissionLimit),
    PublicAcceptRetry,
    TunnelHandshakeFailure,
}

#[derive(Clone)]
pub(crate) struct RelayAdmissionPolicy {
    limits: RelayAdmissionLimits,
    pending_visitors: Arc<Semaphore>,
    pending_visitors_by_source: Arc<Mutex<HashMap<IpAddr, usize>>>,
    pending_handshakes: Arc<Semaphore>,
    pending_stream_opens: Arc<Semaphore>,
    pending_links: Arc<Semaphore>,
    links: Arc<Semaphore>,
    active_routed_streams: Arc<Semaphore>,
    active_acme_challenges: Arc<Semaphore>,
    tunnel_connections: TunnelConnectionAdmission,
    log_gate: AdmissionLogGate,
}

impl RelayAdmissionPolicy {
    pub(crate) fn new(limits: RelayAdmissionLimits) -> Self {
        Self {
            pending_visitors: Arc::new(Semaphore::new(limits.max_pending_visitors)),
            pending_visitors_by_source: Arc::new(Mutex::new(HashMap::new())),
            pending_handshakes: Arc::new(Semaphore::new(limits.max_pending_handshakes)),
            pending_stream_opens: Arc::new(Semaphore::new(limits.max_pending_stream_opens)),
            pending_links: Arc::new(Semaphore::new(max_pending_links(
                limits.max_pending_stream_opens,
            ))),
            links: Arc::new(Semaphore::new(limits.max_links)),
            active_routed_streams: Arc::new(Semaphore::new(limits.max_active_routed_streams)),
            active_acme_challenges: Arc::new(Semaphore::new(limits.max_active_acme_challenges)),
            tunnel_connections: TunnelConnectionAdmission::new(limits),
            log_gate: AdmissionLogGate::default(),
            limits,
        }
    }

    pub(crate) fn limits(&self) -> RelayAdmissionLimits {
        self.limits
    }

    #[cfg(test)]
    pub(crate) fn try_admit_visitor(
        &self,
        source: IpAddr,
    ) -> Result<VisitorAdmissionPermit, AdmissionRejection> {
        let mut permit = self.try_admit_visitor_global()?;
        permit.use_canonical_source(source, self.limits.max_pending_visitors_per_source)?;
        Ok(permit)
    }

    pub(crate) fn try_admit_visitor_global(
        &self,
    ) -> Result<VisitorAdmissionPermit, AdmissionRejection> {
        let global_permit = self
            .pending_visitors
            .clone()
            .try_acquire_owned()
            .map_err(|_| AdmissionRejection {
                limit: AdmissionLimit::VisitorsGlobal,
                active_work: self.limits.max_pending_visitors
                    - self.pending_visitors.available_permits(),
            })?;
        Ok(VisitorAdmissionPermit {
            _global_permit: global_permit,
            source: None,
            pending_visitors_by_source: self.pending_visitors_by_source.clone(),
        })
    }

    pub(crate) fn try_admit_handshake(&self) -> Result<OwnedSemaphorePermit, AdmissionRejection> {
        self.pending_handshakes
            .clone()
            .try_acquire_owned()
            .map_err(|_| AdmissionRejection {
                limit: AdmissionLimit::Handshakes,
                active_work: self.limits.max_pending_handshakes
                    - self.pending_handshakes.available_permits(),
            })
    }

    pub(crate) fn try_admit_pending_stream_open(
        &self,
    ) -> Result<OwnedSemaphorePermit, AdmissionRejection> {
        self.pending_stream_opens
            .clone()
            .try_acquire_owned()
            .map_err(|_| AdmissionRejection {
                limit: AdmissionLimit::PendingStreamOpens,
                active_work: self.limits.max_pending_stream_opens
                    - self.pending_stream_opens.available_permits(),
            })
    }

    /// Take everything one link needs before anything is allocated for it, or nothing at all.
    pub(super) fn try_admit_link(&self) -> Option<LinkPermits> {
        let take = |semaphore: &Arc<Semaphore>| semaphore.clone().try_acquire_owned().ok();
        Some(LinkPermits {
            link: take(&self.links)?,
            _setup: [
                take(&self.pending_links)?,
                take(&self.pending_stream_opens)?,
            ],
        })
    }

    /// Links committed or being set up, and setups still unanswered.
    #[cfg(test)]
    pub(crate) fn links_held(&self) -> (usize, usize) {
        (
            self.limits.max_links - self.links.available_permits(),
            max_pending_links(self.limits.max_pending_stream_opens)
                - self.pending_links.available_permits(),
        )
    }

    pub(crate) fn try_admit_active_routed_stream(
        &self,
    ) -> Result<OwnedSemaphorePermit, AdmissionRejection> {
        self.active_routed_streams
            .clone()
            .try_acquire_owned()
            .map_err(|_| AdmissionRejection {
                limit: AdmissionLimit::ActiveRoutedStreams,
                active_work: self.limits.max_active_routed_streams
                    - self.active_routed_streams.available_permits(),
            })
    }

    /// One `acme-tls/1` challenge handshake, held until the challenge ends however it ends.
    pub(crate) fn try_admit_acme_challenge(
        &self,
    ) -> Result<OwnedSemaphorePermit, AdmissionRejection> {
        self.active_acme_challenges
            .clone()
            .try_acquire_owned()
            .map_err(|_| AdmissionRejection {
                limit: AdmissionLimit::AcmeChallenges,
                active_work: self.limits.max_active_acme_challenges
                    - self.active_acme_challenges.available_permits(),
            })
    }

    pub(crate) fn tunnel_connections(&self) -> TunnelConnectionAdmission {
        self.tunnel_connections.clone()
    }

    pub(crate) fn should_log_saturation(&self, limit: AdmissionLimit) -> bool {
        self.log_gate
            .should_log(AdmissionLogOutcome::Saturation(limit), Instant::now())
    }

    pub(crate) fn take_recovered(&self, limit: AdmissionLimit) -> bool {
        self.log_gate
            .take_recovered(AdmissionLogOutcome::Saturation(limit))
    }

    pub(crate) fn report_saturation(&self, rejection: AdmissionRejection) {
        self.report_saturation_at(rejection, self.limit_value(rejection.limit));
    }

    pub(super) fn report_tunnel_pending_limit(&self, active_work: usize, limit: usize) {
        self.report_saturation_at(
            AdmissionRejection {
                limit: AdmissionLimit::PendingStreamOpensPerTunnel,
                active_work,
            },
            Some(limit),
        );
    }

    fn report_saturation_at(&self, rejection: AdmissionRejection, limit_value: Option<usize>) {
        #[cfg(test)]
        if let Some(counter) = AdmissionLimit::ALL
            .iter()
            .position(|limit| *limit == rejection.limit)
            .and_then(|index| crate::capacity_benchmark::ADMISSION_BY_LIMIT.get(index))
        {
            counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        #[cfg(test)]
        crate::capacity_benchmark::ADMISSION_REJECTIONS
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if let Some(limit_value) = limit_value
            && self.should_log_saturation(rejection.limit)
        {
            runtime_log::relay_admission_saturated(
                rejection.limit.name(),
                rejection.active_work,
                limit_value,
            );
        }
    }

    pub(crate) fn report_recovery(&self, limits: &[AdmissionLimit]) {
        for limit in limits {
            if self.take_recovered(*limit) {
                runtime_log::relay_admission_recovered(limit.name());
            }
        }
    }

    pub(crate) fn should_log_public_accept_retry(&self) -> bool {
        self.log_gate
            .should_log(AdmissionLogOutcome::PublicAcceptRetry, Instant::now())
    }

    pub(crate) fn should_log_tunnel_handshake_failure(&self) -> bool {
        self.log_gate
            .should_log(AdmissionLogOutcome::TunnelHandshakeFailure, Instant::now())
    }

    pub(crate) fn take_tunnel_handshake_failure_recovered(&self) -> bool {
        self.log_gate
            .take_recovered(AdmissionLogOutcome::TunnelHandshakeFailure)
    }

    /// Lock-free admission views for metrics. Only aggregate limits report in-use work.
    pub(crate) fn metrics_gauges(&self) -> crate::metrics::RelayAdmissionGauges {
        use crate::metrics::AdmissionInUse;

        let permits = |limit: AdmissionLimit, semaphore: &Arc<Semaphore>, maximum: usize| {
            (
                limit.metric_label(),
                AdmissionInUse::Permits {
                    semaphore: semaphore.clone(),
                    limit: maximum,
                },
            )
        };
        crate::metrics::RelayAdmissionGauges {
            limits: AdmissionLimit::ALL
                .iter()
                .filter_map(|limit| Some((limit.metric_label(), self.limit_value(*limit)?)))
                .collect(),
            in_use: vec![
                permits(
                    AdmissionLimit::VisitorsGlobal,
                    &self.pending_visitors,
                    self.limits.max_pending_visitors,
                ),
                permits(
                    AdmissionLimit::Handshakes,
                    &self.pending_handshakes,
                    self.limits.max_pending_handshakes,
                ),
                permits(
                    AdmissionLimit::PendingStreamOpens,
                    &self.pending_stream_opens,
                    self.limits.max_pending_stream_opens,
                ),
                permits(
                    AdmissionLimit::ActiveRoutedStreams,
                    &self.active_routed_streams,
                    self.limits.max_active_routed_streams,
                ),
                (
                    AdmissionLimit::TunnelConnectionsGlobal.metric_label(),
                    AdmissionInUse::Count(self.tunnel_connections.active.clone()),
                ),
                permits(
                    AdmissionLimit::AcmeChallenges,
                    &self.active_acme_challenges,
                    self.limits.max_active_acme_challenges,
                ),
                permits(AdmissionLimit::Links, &self.links, self.limits.max_links),
                permits(
                    AdmissionLimit::PendingLinks,
                    &self.pending_links,
                    max_pending_links(self.limits.max_pending_stream_opens),
                ),
            ],
        }
    }

    pub(crate) fn limit_value(&self, limit: AdmissionLimit) -> Option<usize> {
        match limit {
            AdmissionLimit::VisitorsGlobal => Some(self.limits.max_pending_visitors),
            AdmissionLimit::VisitorSource => Some(self.limits.max_pending_visitors_per_source),
            AdmissionLimit::Handshakes => Some(self.limits.max_pending_handshakes),
            AdmissionLimit::PendingStreamOpens => Some(self.limits.max_pending_stream_opens),
            AdmissionLimit::ActiveRoutedStreams => Some(self.limits.max_active_routed_streams),
            AdmissionLimit::TunnelConnectionsGlobal => Some(self.limits.max_tunnel_connections),
            AdmissionLimit::TunnelConnectionsPerTunnel => {
                Some(self.limits.max_tunnel_connections_per_tunnel)
            }
            AdmissionLimit::TunnelConnectionsPerIdentity => {
                Some(self.limits.max_tunnel_connections_per_identity)
            }
            AdmissionLimit::AcmeChallenges => Some(self.limits.max_active_acme_challenges),
            AdmissionLimit::Links => Some(self.limits.max_links),
            // Authorization can switch between shared and dedicated after startup.
            AdmissionLimit::PendingStreamOpensPerTunnel => None,
            AdmissionLimit::PendingLinks => {
                Some(max_pending_links(self.limits.max_pending_stream_opens))
            }
        }
    }
}

/// Link setups at once beside `pending_stream_opens` Visitor placements. Links share those
/// permits, so they get a small part and always leave a Visitor one.
fn max_pending_links(pending_stream_opens: usize) -> usize {
    pending_stream_opens
        .div_ceil(16)
        .min(pending_stream_opens.saturating_sub(1))
        .min(256)
}

/// What one admitted link holds.
pub(super) struct LinkPermits {
    /// Until the link ends.
    pub(super) link: OwnedSemaphorePermit,
    /// Until the link is committed or its setup fails.
    _setup: [OwnedSemaphorePermit; 2],
}

#[derive(Debug)]
pub(crate) struct VisitorAdmissionPermit {
    _global_permit: OwnedSemaphorePermit,
    source: Option<IpAddr>,
    pending_visitors_by_source: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl VisitorAdmissionPermit {
    /// A permit from a separate pool, such as HTTP redirect intake, with its own per-source map.
    pub(crate) fn try_acquire(
        global: &Arc<Semaphore>,
        by_source: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ) -> Option<Self> {
        Some(Self {
            _global_permit: global.clone().try_acquire_owned().ok()?,
            source: None,
            pending_visitors_by_source: by_source,
        })
    }

    pub(crate) fn use_canonical_source(
        &mut self,
        source: IpAddr,
        maximum: usize,
    ) -> Result<(), AdmissionRejection> {
        if Some(source) == self.source {
            return Ok(());
        }
        let mut sources = self
            .pending_visitors_by_source
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let active = sources.get(&source).copied().unwrap_or_default();
        if active >= maximum {
            return Err(AdmissionRejection {
                limit: AdmissionLimit::VisitorSource,
                active_work: active,
            });
        }
        if let Some(previous_source) = self.source
            && let Some(previous) = sources.get_mut(&previous_source)
        {
            *previous -= 1;
            if *previous == 0 {
                sources.remove(&previous_source);
            }
        }
        *sources.entry(source).or_default() += 1;
        self.source = Some(source);
        Ok(())
    }
}

impl Drop for VisitorAdmissionPermit {
    fn drop(&mut self) {
        let Some(source) = self.source else {
            return;
        };
        let mut sources = self
            .pending_visitors_by_source
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(active) = sources.get_mut(&source) else {
            return;
        };
        *active -= 1;
        if *active == 0 {
            sources.remove(&source);
        }
    }
}

#[derive(Clone)]
pub(crate) struct TunnelConnectionAdmission {
    limits: RelayAdmissionLimits,
    state: Arc<Mutex<TunnelConnectionAdmissionState>>,
    /// Mirror of `state.active`, written under the state lock, so metrics read it lock-free.
    active: Arc<std::sync::atomic::AtomicUsize>,
}

#[derive(Default)]
struct TunnelConnectionAdmissionState {
    active: usize,
    active_by_identity: HashMap<EndpointIdentity, usize>,
}

impl TunnelConnectionAdmission {
    pub(crate) fn new(limits: RelayAdmissionLimits) -> Self {
        Self {
            limits,
            state: Arc::new(Mutex::new(TunnelConnectionAdmissionState::default())),
            active: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    pub(crate) fn max_per_tunnel(&self) -> usize {
        self.limits.max_tunnel_connections_per_tunnel
    }

    pub(crate) fn try_acquire(
        &self,
        endpoint_identity: &EndpointIdentity,
    ) -> Result<TunnelConnectionPermit, AdmissionRejection> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.active >= self.limits.max_tunnel_connections {
            return Err(AdmissionRejection {
                limit: AdmissionLimit::TunnelConnectionsGlobal,
                active_work: state.active,
            });
        }
        let identity_active = state
            .active_by_identity
            .get(endpoint_identity)
            .copied()
            .unwrap_or(0);
        if identity_active >= self.limits.max_tunnel_connections_per_identity {
            return Err(AdmissionRejection {
                limit: AdmissionLimit::TunnelConnectionsPerIdentity,
                active_work: identity_active,
            });
        }
        state.active += 1;
        self.active
            .store(state.active, std::sync::atomic::Ordering::Relaxed);
        *state
            .active_by_identity
            .entry(endpoint_identity.clone())
            .or_default() += 1;
        drop(state);

        Ok(TunnelConnectionPermit {
            admission: self.clone(),
            endpoint_identity: endpoint_identity.clone(),
        })
    }
}

pub(crate) struct TunnelConnectionPermit {
    admission: TunnelConnectionAdmission,
    endpoint_identity: EndpointIdentity,
}

impl Drop for TunnelConnectionPermit {
    fn drop(&mut self) {
        let mut state = self
            .admission
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.active -= 1;
        self.admission
            .active
            .store(state.active, std::sync::atomic::Ordering::Relaxed);
        let Some(active) = state.active_by_identity.get_mut(&self.endpoint_identity) else {
            return;
        };
        *active -= 1;
        if *active == 0 {
            state.active_by_identity.remove(&self.endpoint_identity);
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct AdmissionLogGate {
    last_logged: Arc<Mutex<HashMap<AdmissionLogOutcome, Instant>>>,
    active: Arc<Mutex<HashSet<AdmissionLogOutcome>>>,
    any_active: Arc<std::sync::atomic::AtomicBool>,
}

impl AdmissionLogGate {
    fn should_log(&self, outcome: AdmissionLogOutcome, now: Instant) -> bool {
        // Another Tunnel's success cannot establish recovery for this aggregate warning.
        if outcome != AdmissionLogOutcome::Saturation(AdmissionLimit::PendingStreamOpensPerTunnel) {
            let mut active = self
                .active
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            active.insert(outcome);
            self.any_active
                .store(true, std::sync::atomic::Ordering::Release);
        }
        let mut last_logged = self
            .last_logged
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if last_logged
            .get(&outcome)
            .is_some_and(|last| now.saturating_duration_since(*last) < SATURATION_LOG_INTERVAL)
        {
            return false;
        }
        last_logged.insert(outcome, now);
        true
    }

    fn take_recovered(&self, outcome: AdmissionLogOutcome) -> bool {
        if !self.any_active.load(std::sync::atomic::Ordering::Acquire) {
            return false;
        }
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let removed = active.remove(&outcome);
        if active.is_empty() {
            self.any_active
                .store(false, std::sync::atomic::Ordering::Release);
        }
        removed
    }
}

pub(crate) struct AcceptBackoff {
    next_delay: Duration,
    recovering: bool,
}

impl Default for AcceptBackoff {
    fn default() -> Self {
        Self {
            next_delay: ACCEPT_BACKOFF_INITIAL,
            recovering: false,
        }
    }
}

impl AcceptBackoff {
    pub(crate) fn on_error(&mut self, error: &io::Error) -> Option<Duration> {
        if !is_transient_accept_error(error) {
            return None;
        }
        let delay = self.next_delay;
        self.next_delay = self.next_delay.saturating_mul(2).min(ACCEPT_BACKOFF_MAX);
        self.recovering = true;
        Some(delay)
    }

    pub(crate) fn on_success(&mut self) -> bool {
        let recovered = self.recovering;
        self.next_delay = ACCEPT_BACKOFF_INITIAL;
        self.recovering = false;
        recovered
    }
}

fn is_transient_accept_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::TimedOut
            | io::ErrorKind::OutOfMemory
    ) || matches!(error.raw_os_error(), Some(12 | 23 | 24 | 55 | 105))
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, Instant};

    use super::{
        AcceptBackoff, AdmissionLimit, AdmissionLogGate, AdmissionLogOutcome, RelayAdmissionLimits,
        RelayAdmissionPolicy,
    };

    #[test]
    fn admission_metrics_expose_every_limit_and_aggregate_in_use_work() {
        use crate::metrics::RelayMetrics;
        use crate::metrics::test_support::{label_values, sample};

        let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits::default());
        let metrics = RelayMetrics::new("generation", false, policy.metrics_gauges());
        let _handshake = policy.try_admit_handshake().expect("handshake permit");
        let identity = crate::generate_endpoint_identity()
            .expect("identity")
            .endpoint_identity;
        let _connection = policy
            .tunnel_connections()
            .try_acquire(&identity)
            .expect("connection permit");
        let _link = policy.try_admit_link().expect("link permits");
        let text = metrics.render();
        assert_eq!(
            label_values(&text, "runewarp_relay_admission_limit", "limit"),
            [
                "visitor_global",
                "visitor_source",
                "quic_handshake_global",
                "pending_stream_open",
                "active_routed_stream",
                "tunnel_connection_global",
                "tunnel_connection_per_tunnel",
                "tunnel_connection_per_endpoint_identity",
                "acme_challenge",
                "link_global",
                "pending_link",
            ]
        );
        assert_eq!(
            label_values(&text, "runewarp_relay_admission_in_use", "limit"),
            [
                "visitor_global",
                "quic_handshake_global",
                "pending_stream_open",
                "active_routed_stream",
                "tunnel_connection_global",
                "acme_challenge",
                "link_global",
                "pending_link",
            ]
        );
        let in_use = |limit: &str| {
            sample(
                &text,
                &format!(r#"runewarp_relay_admission_in_use{{limit="{limit}"}}"#),
            )
        };
        assert_eq!(in_use("quic_handshake_global"), Some(1.0));
        assert_eq!(in_use("tunnel_connection_global"), Some(1.0));
        assert_eq!(in_use("visitor_global"), Some(0.0));
        assert_eq!(in_use("link_global"), Some(1.0));
        assert_eq!(in_use("pending_link"), Some(1.0));
        assert_eq!(
            sample(
                &text,
                r#"runewarp_relay_admission_limit{limit="link_global"}"#
            ),
            Some(16_384.0)
        );
        assert_eq!(
            sample(
                &text,
                r#"runewarp_relay_admission_limit{limit="pending_link"}"#
            ),
            Some(256.0)
        );
        assert_eq!(
            sample(
                &text,
                r#"runewarp_relay_admission_limit{limit="active_routed_stream"}"#
            ),
            Some(65_536.0)
        );
    }

    #[test]
    fn production_limits_match_the_documented_policy() {
        let limits = RelayAdmissionLimits::default();

        assert_eq!(limits.client_hello_timeout, Duration::from_secs(5));
        assert_eq!(limits.stream_open_timeout, Duration::from_secs(5));
        assert_eq!(limits.max_pending_visitors, 4_096);
        assert_eq!(limits.max_pending_visitors_per_source, 256);
        assert_eq!(limits.max_pending_handshakes, 256);
        assert_eq!(limits.max_pending_stream_opens, 4_096);
        assert_eq!(limits.max_active_routed_streams, 65_536);
        assert_eq!(limits.max_tunnel_connections, 4_096);
        assert_eq!(limits.max_tunnel_connections_per_tunnel, 256);
        assert_eq!(limits.max_tunnel_connections_per_identity, 64);
        assert_eq!(limits.max_active_acme_challenges, 16);
        assert_eq!(limits.acme_challenge_timeout, Duration::from_secs(10));
    }

    #[test]
    fn acme_challenge_admission_releases_capacity_after_completion() {
        let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits {
            max_active_acme_challenges: 1,
            ..RelayAdmissionLimits::for_test()
        });

        let permit = policy
            .try_admit_acme_challenge()
            .expect("first challenge should fit");
        assert!(matches!(
            policy.try_admit_acme_challenge(),
            Err(super::AdmissionRejection {
                limit: AdmissionLimit::AcmeChallenges,
                active_work: 1,
            })
        ));
        drop(permit);
        assert!(policy.try_admit_acme_challenge().is_ok());
    }

    #[test]
    fn pending_stream_open_admission_releases_capacity_after_completion() {
        let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits {
            max_pending_stream_opens: 1,
            ..RelayAdmissionLimits::for_test()
        });

        let permit = policy
            .try_admit_pending_stream_open()
            .expect("first pending open should fit");
        assert_eq!(
            policy.try_admit_pending_stream_open().unwrap_err().limit,
            AdmissionLimit::PendingStreamOpens
        );
        drop(permit);
        assert!(policy.try_admit_pending_stream_open().is_ok());
    }

    #[test]
    fn active_routed_stream_admission_releases_capacity_after_completion() {
        let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits {
            max_active_routed_streams: 1,
            ..RelayAdmissionLimits::for_test()
        });

        let permit = policy
            .try_admit_active_routed_stream()
            .expect("first active stream should fit");
        assert_eq!(
            policy.try_admit_active_routed_stream().unwrap_err().limit,
            AdmissionLimit::ActiveRoutedStreams
        );
        drop(permit);
        assert!(policy.try_admit_active_routed_stream().is_ok());
    }

    #[test]
    fn visitor_admission_enforces_global_and_per_source_limits_then_recovers() {
        let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits {
            max_pending_visitors: 2,
            max_pending_visitors_per_source: 1,
            max_pending_handshakes: 1,
            max_tunnel_connections: 2,
            max_tunnel_connections_per_tunnel: 2,
            max_tunnel_connections_per_identity: 2,
            ..RelayAdmissionLimits::for_test()
        });
        let first_source = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let second_source = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));

        let first = policy
            .try_admit_visitor(first_source)
            .expect("first source should fit");
        assert_eq!(
            policy.try_admit_visitor(first_source).unwrap_err().limit,
            AdmissionLimit::VisitorSource
        );
        let second = policy
            .try_admit_visitor(second_source)
            .expect("second source should fit");
        assert_eq!(
            policy
                .try_admit_visitor(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3)))
                .unwrap_err()
                .limit,
            AdmissionLimit::VisitorsGlobal
        );

        drop(first);
        assert!(policy.try_admit_visitor(first_source).is_ok());
        drop(second);
    }

    #[test]
    fn canonical_sources_are_counted_after_global_admission() {
        let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits {
            max_pending_visitors: 2,
            max_pending_visitors_per_source: 1,
            ..RelayAdmissionLimits::for_test()
        });
        let mut first = policy.try_admit_visitor_global().unwrap();
        let mut second = policy.try_admit_visitor_global().unwrap();
        first
            .use_canonical_source(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 1)
            .unwrap();
        second
            .use_canonical_source(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 1)
            .unwrap();
    }

    #[test]
    fn handshake_admission_releases_capacity_after_completion() {
        let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits {
            max_pending_handshakes: 1,
            ..RelayAdmissionLimits::for_test()
        });

        let permit = policy
            .try_admit_handshake()
            .expect("first handshake should fit");
        assert_eq!(
            policy.try_admit_handshake().unwrap_err().limit,
            AdmissionLimit::Handshakes
        );
        drop(permit);
        assert!(policy.try_admit_handshake().is_ok());
    }

    #[test]
    fn tunnel_connection_admission_enforces_global_and_identity_limits_then_recovers() {
        let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits {
            max_tunnel_connections: 2,
            max_tunnel_connections_per_tunnel: 2,
            max_tunnel_connections_per_identity: 1,
            ..RelayAdmissionLimits::for_test()
        });
        let first_identity = crate::EndpointIdentity::from_subject_public_key_info(b"first");
        let second_identity = crate::EndpointIdentity::from_subject_public_key_info(b"second");
        let admission = policy.tunnel_connections();

        let first = admission
            .try_acquire(&first_identity)
            .expect("first identity should fit");
        assert!(matches!(
            admission.try_acquire(&first_identity),
            Err(super::AdmissionRejection {
                limit: AdmissionLimit::TunnelConnectionsPerIdentity,
                active_work: 1,
            })
        ));
        let second = admission
            .try_acquire(&second_identity)
            .expect("second identity should fit");
        let third_identity = crate::EndpointIdentity::from_subject_public_key_info(b"third");
        assert!(matches!(
            admission.try_acquire(&third_identity),
            Err(super::AdmissionRejection {
                limit: AdmissionLimit::TunnelConnectionsGlobal,
                active_work: 2,
            })
        ));

        drop(first);
        assert!(admission.try_acquire(&first_identity).is_ok());
        drop(second);
    }

    #[test]
    fn transient_accept_errors_back_off_and_success_resets_the_sequence() {
        let mut backoff = AcceptBackoff::default();

        let transient = io::Error::from(io::ErrorKind::Interrupted);
        for expected_millis in [10, 20, 40, 80, 160, 320, 640, 1_000, 1_000] {
            assert_eq!(
                backoff.on_error(&transient),
                Some(Duration::from_millis(expected_millis))
            );
        }
        assert!(backoff.on_success());
        assert_eq!(
            backoff.on_error(&io::Error::from(io::ErrorKind::WouldBlock)),
            Some(Duration::from_millis(10))
        );
        assert_eq!(
            backoff.on_error(&io::Error::from(io::ErrorKind::InvalidInput)),
            None
        );
    }

    #[test]
    fn one_tunnel_leaves_two_slots_beside_maximum_link_setups_where_possible() {
        let cap = |n| {
            RelayAdmissionLimits {
                max_pending_stream_opens: n,
                ..Default::default()
            }
            .shared_pending_limit()
        };
        assert_eq!(cap(0), None);
        assert_eq!(cap(1), None);
        for (n, expected) in [
            (2, 1),
            (3, 1),
            (4, 1),
            (8, 5),
            (9, 6),
            (16, 13),
            (17, 13),
            (24, 20),
            (25, 21),
            (32, 28),
            (4096, 3838),
        ] {
            assert_eq!(cap(n), Some(expected), "N={n}");
        }
        for n in 2..=4096 {
            let busy = cap(n).expect("shared cap");
            assert!(busy >= 1);
            let spare = n - busy - super::max_pending_links(n);
            assert_eq!(
                spare,
                match n {
                    2 => 0,
                    3 => 1,
                    _ => 2,
                },
                "N={n}"
            );
        }
    }

    #[test]
    fn pending_tunnel_warning_uses_the_decision_limit_without_arming_recovery() {
        let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits::default());
        let limit = AdmissionLimit::ALL[11];
        assert_eq!(limit.metric_label(), "pending_stream_open_per_tunnel");
        assert_eq!(AdmissionLimit::ALL[3], AdmissionLimit::PendingStreamOpens);
        assert_eq!(AdmissionLimit::ALL[4], AdmissionLimit::ActiveRoutedStreams);
        assert_eq!(AdmissionLimit::ALL[10], AdmissionLimit::PendingLinks);
        let logs = crate::quic::tests::capture_logs(|| {
            for _ in 0..2 {
                policy.report_tunnel_pending_limit(3839, 3838);
                policy.report_recovery(&AdmissionLimit::ALL);
            }
        });
        assert_eq!(logs.lines().count(), 1);
        assert!(
            logs.contains("scope=pending-stream-open-per-tunnel active-work=3839 limit=3838"),
            "{logs}"
        );
    }

    #[test]
    fn repeated_saturation_is_logged_at_most_once_per_ten_seconds() {
        let gate = AdmissionLogGate::default();
        let start = Instant::now();

        let visitor_saturation = AdmissionLogOutcome::Saturation(AdmissionLimit::VisitorsGlobal);
        assert!(gate.should_log(visitor_saturation, start));
        assert!(!gate.should_log(visitor_saturation, start + Duration::from_secs(9)));
        assert!(gate.should_log(visitor_saturation, start + Duration::from_secs(10)));
        assert!(gate.should_log(
            AdmissionLogOutcome::Saturation(AdmissionLimit::Handshakes),
            start + Duration::from_secs(1)
        ));
        assert!(gate.take_recovered(visitor_saturation));
        assert!(!gate.take_recovered(visitor_saturation));
        assert!(gate.should_log(AdmissionLogOutcome::TunnelHandshakeFailure, start));
        assert!(!gate.should_log(
            AdmissionLogOutcome::TunnelHandshakeFailure,
            start + Duration::from_secs(9)
        ));
    }

    #[test]
    fn admission_log_gate_recovers_all_active_outcomes_and_rearms() {
        let gate = AdmissionLogGate::default();
        let start = Instant::now();
        let visitors = AdmissionLogOutcome::Saturation(AdmissionLimit::VisitorsGlobal);
        let handshakes = AdmissionLogOutcome::Saturation(AdmissionLimit::Handshakes);

        assert!(!gate.take_recovered(visitors));
        assert!(gate.should_log(visitors, start));
        assert!(gate.should_log(handshakes, start));
        assert!(gate.take_recovered(visitors));
        assert!(gate.take_recovered(handshakes));
        assert!(!gate.take_recovered(visitors));
        assert!(!gate.take_recovered(handshakes));

        // Re-arming after the active set empties still reports recovery once.
        assert!(gate.should_log(visitors, start + Duration::from_secs(10)));
        assert!(gate.take_recovered(visitors));
        assert!(!gate.take_recovered(visitors));
    }
}
