//! Relay runtime metrics: `runewarp_relay_*`, ACME events, build and target info.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

use prometheus_client::collector::Collector;
use prometheus_client::encoding::DescriptorEncoder;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::Unit;
use tokio::sync::Semaphore;

use super::{
    AtomicHistogram, LabelValue, LabelledCounter, RuntimeIdentity, encode_counter, encode_gauge,
    encode_gauge_family, gauge_value, set_flag,
};
use crate::ManagedSessionEvent;

/// Tunnel connection lifetimes span seconds (flapping) to days (healthy).
const TUNNEL_CONNECTION_DURATION_BUCKETS: &[f64] = &[
    1.0, 10.0, 60.0, 300.0, 1_800.0, 3_600.0, 21_600.0, 86_400.0, 604_800.0,
];
/// Placed Visitors live from sub-second requests to day-long streams.
const VISITOR_DURATION_BUCKETS: &[f64] = &[
    0.01, 0.1, 1.0, 10.0, 60.0, 300.0, 1_800.0, 3_600.0, 21_600.0, 86_400.0,
];
/// Latency buckets from sub-millisecond loopback to the 5 s default open deadline.
pub(crate) const LATENCY_BUCKETS: &[f64] = &[
    0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
];
const UNKNOWN_EXPIRY: i64 = i64::MIN;

macro_rules! label_enum {
    ($name:ident, $key:literal, { $($(#[$doc:meta])* $variant:ident => $value:literal),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub(crate) enum $name { $($(#[$doc])* $variant),+ }

        impl LabelValue for $name {
            const KEY: &'static str = $key;
            const ALL: &'static [Self] = &[$(Self::$variant),+];
            fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $value),+ }
            }
            fn index(self) -> usize {
                self as usize
            }
        }
    };
}
pub(crate) use label_enum;

label_enum!(TunnelRejectReason, "reason", {
    Unauthorized => "unauthorized",
    HandshakeFailed => "handshake_failed",
    PoolFull => "pool_full",
    Shutdown => "shutdown",
});

label_enum!(TunnelCloseReason, "reason", {
    Closed => "closed",
    Dropped => "dropped",
    Replaced => "replaced",
    Shutdown => "shutdown",
});

label_enum!(VisitorRejectReason, "reason", {
    AdmissionVisitorGlobal => "admission_visitor_global",
    AdmissionVisitorSource => "admission_visitor_source",
    AdmissionPendingStreamOpen => "admission_pending_stream_open",
    AdmissionActiveRoutedStream => "admission_active_routed_stream",
    AdmissionAcmeChallenge => "admission_acme_challenge",
    IntakeTimeout => "intake_timeout",
    ParseFailed => "parse_failed",
    UnknownRelayHostname => "unknown_relay_hostname",
    UnauthorizedHostname => "unauthorized_hostname",
    ProtocolNotAllowed => "protocol_not_allowed",
    SourceNotAllowed => "source_not_allowed",
    NoTunnelConnection => "no_tunnel_connection",
    StreamOpenFailed => "stream_open_failed",
    CertificateNotServing => "certificate_not_serving",
    Shutdown => "shutdown",
});

label_enum!(VisitorAssociationState, "state", {
    Unconfirmed => "unconfirmed",
    Confirmed => "confirmed",
});

label_enum!(VisitorAssociationRetireReason, "reason", {
    /// The Visitor sent no short-header packet in time.
    Unconfirmed => "unconfirmed",
    Idle => "idle",
    /// No room for another confirmed association.
    AssociationLimit => "association_limit",
    /// The Endpoint has no Service that carries QUIC for the hostname.
    NoService => "no_service",
    /// The Endpoint could not take the association.
    Unavailable => "unavailable",
    /// The Endpoint closed it.
    EndpointClosed => "endpoint_closed",
    /// Its Tunnel connection ended.
    ConnectionLost => "connection_lost",
});

// Why a datagram on a shared Tunnel listener went nowhere. Steps are those of
// `relay::shared_socket`.
label_enum!(VisitorDatagramDropReason, "reason", {
    /// Step 1: a long header with a version other than QUIC v1 or v2, or a version other than v1
    /// on its way to Quinn.
    UnsupportedVersion => "unsupported_version",
    /// Too short to hold a QUIC header.
    Malformed => "malformed",
    /// Step 6: nothing routes it.
    Unroutable => "unroutable",
    /// A 0-RTT packet without an admitted Initial.
    ZeroRtt => "zero_rtt",
    /// A Visitor Initial, or a fresh one, in a datagram under 1,200 bytes.
    UndersizedInitial => "undersized_initial",
    /// A fresh Initial that does not decrypt, or whose frames are invalid.
    Undecryptable => "undecryptable",
    /// A complete ClientHello without a usable SNI.
    InvalidClientHello => "invalid_client_hello",
    /// Reassembly ran past its per-flow or global bounds.
    ReassemblyLimit => "reassembly_limit",
    /// Reassembly waited longer than a second.
    ReassemblyExpired => "reassembly_expired",
    /// Step 4: a ClientHello for another hostname on a live association's tuple.
    ServerNameChanged => "server_name_changed",
    /// No Tunnel authorizes the hostname.
    UnauthorizedHostname => "unauthorized_hostname",
    /// The Tunnel's `visitor-protocols` leaves QUIC out.
    ProtocolNotAllowed => "protocol_not_allowed",
    /// The source is outside the Tunnel's `visitor-networks`.
    SourceNotAllowed => "source_not_allowed",
    /// No Tunnel connection can carry the Visitor.
    NoTunnelConnection => "no_tunnel_connection",
    /// The association table is full, globally or for this source.
    AssociationLimit => "association_limit",
    /// A Visitor datagram over its Tunnel connection's datagram ceiling.
    Oversized => "oversized",
    /// A datagram toward a Visitor that the socket did not take.
    SendFailed => "send_failed",
});

label_enum!(HttpRedirectOutcome, "outcome", {
    Redirected => "redirected",
    UnauthorizedHostname => "unauthorized_hostname",
    SourceNotAllowed => "source_not_allowed",
    Disabled => "disabled",
    BadRequest => "bad_request",
    NotReady => "not_ready",
    AdmissionLimited => "admission_limited",
    Timeout => "timeout",
    ParseFailed => "parse_failed",
    IoError => "io_error",
});

label_enum!(VisitorCloseOutcome, "outcome", {
    Ok => "ok",
    Error => "error",
    Cancelled => "cancelled",
});

label_enum!(VisitorDirection, "direction", {
    FromVisitor => "from_visitor",
    ToVisitor => "to_visitor",
});

label_enum!(ManagedEventLabel, "event", {
    Snapshot => "snapshot",
    Applying => "applying",
    Applied => "applied",
    Rejected => "rejected",
    Superseded => "superseded",
    Reconnecting => "reconnecting",
});

label_enum!(AcmeMetricEvent, "event", {
    OwnershipAcquired => "ownership_acquired",
    CertificateInstalled => "certificate_installed",
    Failure => "failure",
    MaintenanceStarted => "maintenance_started",
    ChallengeHandled => "challenge_handled",
});

/// Lock-free views of Relay admission state. Per-source, per-Tunnel and per-identity limits
/// have no in-use series: their usage is per key, and keys are never labels.
#[derive(Debug, Default)]
pub(crate) struct RelayAdmissionGauges {
    /// Every limit, by label value, in a fixed order.
    pub(crate) limits: Vec<(&'static str, usize)>,
    pub(crate) in_use: Vec<(&'static str, AdmissionInUse)>,
}

#[derive(Debug)]
pub(crate) enum AdmissionInUse {
    /// `limit - available_permits`. Tokio reads available permits with one atomic load.
    Permits {
        semaphore: Arc<Semaphore>,
        limit: usize,
    },
    Count(Arc<AtomicUsize>),
}

impl AdmissionInUse {
    fn value(&self) -> usize {
        match self {
            Self::Permits { semaphore, limit } => {
                limit.saturating_sub(semaphore.available_permits())
            }
            Self::Count(count) => count.load(Ordering::Relaxed),
        }
    }
}

/// Shared handle for one Relay runtime; clones update the same series.
#[derive(Clone, Debug)]
pub(crate) struct RelayMetrics(Arc<Inner>);

#[derive(Debug)]
struct Inner {
    identity: RuntimeIdentity,
    managed: bool,
    admission: RelayAdmissionGauges,
    ready: Gauge,
    draining: Gauge,
    tunnel_connections: Gauge,
    tunnels_connected: Gauge,
    tunnel_connections_accepted: Counter,
    tunnel_connections_rejected: LabelledCounter<TunnelRejectReason>,
    tunnel_connections_closed: LabelledCounter<TunnelCloseReason>,
    tunnel_connection_duration: AtomicHistogram,
    visitors_accepted: Counter,
    visitors_rejected: LabelledCounter<VisitorRejectReason>,
    visitors_placed: Counter,
    visitors_closed: LabelledCounter<VisitorCloseOutcome>,
    visitors_active: Gauge,
    visitor_duration: AtomicHistogram,
    visitor_stream_open_duration: AtomicHistogram,
    visitor_bytes: LabelledCounter<VisitorDirection>,
    visitor_associations: [Gauge; VisitorAssociationState::ALL.len()],
    visitor_associations_opened: Counter,
    visitor_associations_retired: LabelledCounter<VisitorAssociationRetireReason>,
    visitor_datagrams_dropped: LabelledCounter<VisitorDatagramDropReason>,
    managed_session_connected: Gauge,
    managed_session_events: LabelledCounter<ManagedEventLabel>,
    http_redirects: LabelledCounter<HttpRedirectOutcome>,
    http_redirects_active: Gauge,
    config_reloads: LabelledCounter<crate::ConfigReloadOutcome>,
    certificate_expiry: AtomicI64,
    acme_events: LabelledCounter<AcmeMetricEvent>,
}

impl RelayMetrics {
    /// `generation` is the Relay runtime generation, exported as `service.instance.id`.
    pub(crate) fn new(
        generation: impl fmt::Display,
        managed: bool,
        admission: RelayAdmissionGauges,
    ) -> Self {
        Self(Arc::new(Inner {
            identity: RuntimeIdentity {
                role: "relay",
                mode: super::admission_mode(managed),
                service_name: "runewarp-relay",
                instance_id: generation.to_string(),
            },
            managed,
            admission,
            ready: Gauge::default(),
            draining: Gauge::default(),
            tunnel_connections: Gauge::default(),
            tunnels_connected: Gauge::default(),
            tunnel_connections_accepted: Counter::default(),
            tunnel_connections_rejected: LabelledCounter::default(),
            tunnel_connections_closed: LabelledCounter::default(),
            tunnel_connection_duration: AtomicHistogram::new(TUNNEL_CONNECTION_DURATION_BUCKETS),
            visitors_accepted: Counter::default(),
            visitors_rejected: LabelledCounter::default(),
            visitors_placed: Counter::default(),
            visitors_closed: LabelledCounter::default(),
            visitors_active: Gauge::default(),
            visitor_duration: AtomicHistogram::new(VISITOR_DURATION_BUCKETS),
            visitor_stream_open_duration: AtomicHistogram::new(LATENCY_BUCKETS),
            visitor_bytes: LabelledCounter::default(),
            visitor_associations: Default::default(),
            visitor_associations_opened: Counter::default(),
            visitor_associations_retired: LabelledCounter::default(),
            visitor_datagrams_dropped: LabelledCounter::default(),
            managed_session_connected: Gauge::default(),
            managed_session_events: LabelledCounter::default(),
            http_redirects: LabelledCounter::default(),
            http_redirects_active: Gauge::default(),
            config_reloads: LabelledCounter::default(),
            certificate_expiry: AtomicI64::new(UNKNOWN_EXPIRY),
            acme_events: LabelledCounter::default(),
        }))
    }

    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self::new("test-generation", false, RelayAdmissionGauges::default())
    }

    pub(crate) fn collector(&self) -> Arc<dyn Collector> {
        self.0.clone()
    }

    pub(crate) fn set_ready(&self, ready: bool) {
        set_flag(&self.0.ready, ready);
    }

    pub(crate) fn set_draining(&self) {
        set_flag(&self.0.draining, true);
    }

    pub(crate) fn tunnel_connection_accepted(&self) {
        self.0.tunnel_connections_accepted.inc();
        self.0.tunnel_connections.inc();
    }

    pub(crate) fn tunnel_connection_rejected(&self, reason: TunnelRejectReason) {
        self.0.tunnel_connections_rejected.inc(reason);
    }

    pub(crate) fn tunnel_connection_closed(&self, reason: TunnelCloseReason, lifetime: Duration) {
        self.0.tunnel_connections_closed.inc(reason);
        self.0.tunnel_connections.dec();
        self.0
            .tunnel_connection_duration
            .observe(lifetime.as_secs_f64());
    }

    /// A Tunnel pool's live member count moved from `before` to `after`.
    pub(crate) fn tunnel_pool_resized(&self, before: usize, after: usize) {
        match (before, after) {
            (0, 1..) => {
                self.0.tunnels_connected.inc();
            }
            (1.., 0) => {
                self.0.tunnels_connected.dec();
            }
            _ => {}
        }
    }

    /// Count an accepted Visitor connection and track it until it is placed or rejected.
    pub(crate) fn visitor_accepted(&self) -> VisitorTracker {
        self.0.visitors_accepted.inc();
        VisitorTracker {
            metrics: self.clone(),
            accepted_at: Instant::now(),
            stage: VisitorStage::Intake,
            #[cfg(test)]
            diagnostic_port: None,
        }
    }

    /// Counter for Visitor stream bytes accepted by the destination writer in `direction`.
    pub(crate) fn visitor_bytes(&self, direction: VisitorDirection) -> Counter {
        self.0.visitor_bytes.get(direction)
    }

    /// The gauge of live Visitor associations in `state`.
    pub(crate) fn visitor_associations(&self, state: VisitorAssociationState) -> Gauge {
        self.0.visitor_associations[state.index()].clone()
    }

    pub(crate) fn visitor_association_opened(&self) {
        self.0.visitor_associations_opened.inc();
    }

    pub(crate) fn visitor_association_retired(&self, reason: VisitorAssociationRetireReason) {
        self.0.visitor_associations_retired.inc(reason);
    }

    pub(crate) fn visitor_datagrams_dropped(&self, reason: VisitorDatagramDropReason, count: u64) {
        self.0.visitor_datagrams_dropped.add(reason, count);
    }

    #[cfg(test)]
    pub(crate) fn visitor_datagrams_dropped_for_test(
        &self,
        reason: VisitorDatagramDropReason,
    ) -> u64 {
        self.0.visitor_datagrams_dropped.get(reason).get()
    }

    pub(crate) fn managed_session_event(&self, event: &ManagedSessionEvent) {
        let label = match event {
            ManagedSessionEvent::Snapshot { .. } => ManagedEventLabel::Snapshot,
            ManagedSessionEvent::Applying { .. } => ManagedEventLabel::Applying,
            ManagedSessionEvent::Applied { .. } => ManagedEventLabel::Applied,
            ManagedSessionEvent::Rejected { .. } => ManagedEventLabel::Rejected,
            ManagedSessionEvent::Superseded { .. } => ManagedEventLabel::Superseded,
            ManagedSessionEvent::Reconnecting { .. } => ManagedEventLabel::Reconnecting,
        };
        self.0.managed_session_events.inc(label);
        // A validated snapshot proves an active downlink; reconnecting proves its loss.
        match label {
            ManagedEventLabel::Snapshot => set_flag(&self.0.managed_session_connected, true),
            ManagedEventLabel::Reconnecting => {
                set_flag(&self.0.managed_session_connected, false);
            }
            _ => {}
        }
    }

    /// One config reload finished with `outcome`.
    pub(crate) fn config_reload(&self, outcome: crate::ConfigReloadOutcome) {
        self.0.config_reloads.inc(outcome);
    }

    /// Count one admitted HTTP redirect connection as active until the guard drops.
    pub(crate) fn http_redirect_started(&self) -> HttpRedirectActive {
        self.0.http_redirects_active.inc();
        HttpRedirectActive(self.clone())
    }

    /// One HTTP redirect connection ended, or was refused before admission.
    pub(crate) fn http_redirect_finished(&self, outcome: HttpRedirectOutcome) {
        self.0.http_redirects.inc(outcome);
    }

    pub(crate) fn set_certificate_expiry(&self, expires_at: SystemTime) {
        let seconds = match expires_at.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(after) => i64::try_from(after.as_secs()).unwrap_or(i64::MAX),
            Err(before) => -i64::try_from(before.duration().as_secs()).unwrap_or(i64::MAX),
        };
        self.0.certificate_expiry.store(seconds, Ordering::Relaxed);
    }

    pub(crate) fn acme_event(&self, event: AcmeMetricEvent) {
        self.0.acme_events.inc(event);
    }

    #[cfg(test)]
    pub(crate) fn render(&self) -> String {
        super::render(self.collector())
    }
}

/// Holds `runewarp_relay_http_redirects_active` for one connection.
pub(crate) struct HttpRedirectActive(RelayMetrics);

impl Drop for HttpRedirectActive {
    fn drop(&mut self) {
        self.0.0.http_redirects_active.dec();
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum VisitorStage {
    Intake,
    Placed,
    Done,
}

/// One accepted Visitor's lifecycle. Each Visitor ends exactly once: rejected, closed after
/// placement, or handed to ACME challenge handling. Dropping a tracker without an outcome, as
/// when shutdown aborts the Visitor task, counts a `shutdown` rejection before placement and a
/// `cancelled` close after it.
pub(crate) struct VisitorTracker {
    metrics: RelayMetrics,
    accepted_at: Instant,
    stage: VisitorStage,
    /// Source port for the burst diagnostic (`crate::burst_diagnostic`).
    #[cfg(test)]
    diagnostic_port: Option<u16>,
}

impl VisitorTracker {
    #[cfg(test)]
    pub(crate) fn set_diagnostic_port(&mut self, port: u16) {
        self.diagnostic_port = Some(port);
    }

    #[cfg(test)]
    pub(crate) fn diagnostic_port(&self) -> Option<u16> {
        self.diagnostic_port
    }

    pub(crate) fn reject(mut self, reason: VisitorRejectReason) {
        self.finish_rejected(reason);
    }

    /// A TLS-ALPN-01 challenge for the Relay hostname, counted by `runewarp_acme_events_total`.
    pub(crate) fn acme_challenge(mut self) {
        self.stage = VisitorStage::Done;
    }

    /// Placement succeeded after a Tunnel stream opened in `stream_open`.
    pub(crate) fn placed(&mut self, stream_open: Duration) {
        debug_assert_eq!(self.stage, VisitorStage::Intake);
        #[cfg(test)]
        if let Some(port) = self.diagnostic_port {
            crate::burst_diagnostic::record(
                port,
                crate::burst_diagnostic::Step::RelayPlaced,
                crate::burst_diagnostic::Outcome::Ok,
            );
        }
        let inner = &self.metrics.0;
        inner.visitors_placed.inc();
        inner.visitors_active.inc();
        inner
            .visitor_stream_open_duration
            .observe(stream_open.as_secs_f64());
        self.stage = VisitorStage::Placed;
    }

    pub(crate) fn closed(mut self, outcome: VisitorCloseOutcome) {
        self.finish_closed(outcome);
    }

    fn finish_rejected(&mut self, reason: VisitorRejectReason) {
        debug_assert_eq!(self.stage, VisitorStage::Intake);
        #[cfg(test)]
        if let Some(port) = self.diagnostic_port {
            crate::burst_diagnostic::record_rejection(port, reason);
        }
        self.metrics.0.visitors_rejected.inc(reason);
        self.stage = VisitorStage::Done;
    }

    fn finish_closed(&mut self, outcome: VisitorCloseOutcome) {
        debug_assert_eq!(self.stage, VisitorStage::Placed);
        let inner = &self.metrics.0;
        inner.visitors_closed.inc(outcome);
        inner.visitors_active.dec();
        inner
            .visitor_duration
            .observe(self.accepted_at.elapsed().as_secs_f64());
        self.stage = VisitorStage::Done;
    }
}

impl Drop for VisitorTracker {
    fn drop(&mut self) {
        match self.stage {
            VisitorStage::Intake => self.finish_rejected(VisitorRejectReason::Shutdown),
            VisitorStage::Placed => self.finish_closed(VisitorCloseOutcome::Cancelled),
            VisitorStage::Done => {}
        }
    }
}

impl Collector for Inner {
    fn encode(&self, mut encoder: DescriptorEncoder) -> fmt::Result {
        let e = &mut encoder;
        self.identity.encode(e)?;
        encode_gauge(
            e,
            "runewarp_relay_ready",
            "1 while the Relay admits new ingress.",
            None,
            self.ready.get(),
        )?;
        encode_gauge(
            e,
            "runewarp_relay_draining",
            "1 once orderly shutdown or a Managed drain has started.",
            None,
            self.draining.get(),
        )?;
        encode_gauge(
            e,
            "runewarp_relay_tunnel_connections",
            "Live accepted Tunnel connections.",
            None,
            self.tunnel_connections.get(),
        )?;
        encode_gauge(
            e,
            "runewarp_relay_tunnels_connected",
            "Tunnels with at least one live Tunnel connection.",
            None,
            self.tunnels_connected.get(),
        )?;
        encode_counter(
            e,
            "runewarp_relay_tunnel_connections_accepted",
            "Tunnel connections registered in a Tunnel pool.",
            &self.tunnel_connections_accepted,
        )?;
        self.tunnel_connections_rejected.encode(
            e,
            "runewarp_relay_tunnel_connections_rejected",
            "Tunnel connections refused before registration, by reason.",
        )?;
        self.tunnel_connections_closed.encode(
            e,
            "runewarp_relay_tunnel_connections_closed",
            "Accepted Tunnel connections that ended, by reason.",
        )?;
        self.tunnel_connection_duration.encode(
            e,
            "runewarp_relay_tunnel_connection_duration",
            "Lifetime of accepted Tunnel connections.",
            &Unit::Seconds,
        )?;
        encode_counter(
            e,
            "runewarp_relay_visitors_accepted",
            "Visitor connections accepted from a Visitor listener.",
            &self.visitors_accepted,
        )?;
        self.visitors_rejected.encode(
            e,
            "runewarp_relay_visitors_rejected",
            "Visitors dropped before placement, by reason.",
        )?;
        encode_counter(
            e,
            "runewarp_relay_visitors_placed",
            "Visitors placed on a Tunnel stream.",
            &self.visitors_placed,
        )?;
        self.visitors_closed.encode(
            e,
            "runewarp_relay_visitors_closed",
            "Placed Visitors that ended, by outcome.",
        )?;
        encode_gauge(
            e,
            "runewarp_relay_visitors_active",
            "Placed Visitors that have not ended.",
            None,
            self.visitors_active.get(),
        )?;
        self.visitor_duration.encode(
            e,
            "runewarp_relay_visitor_duration",
            "Lifetime of placed Visitors, from accept to close.",
            &Unit::Seconds,
        )?;
        self.visitor_stream_open_duration.encode(
            e,
            "runewarp_relay_visitor_stream_open_duration",
            "Time to open the Tunnel stream for a placed Visitor.",
            &Unit::Seconds,
        )?;
        self.visitor_bytes.encode(
            e,
            "runewarp_relay_visitor_bytes",
            "Visitor stream bytes accepted by the destination writer, by direction.",
        )?;
        let associations: Vec<_> = VisitorAssociationState::ALL
            .iter()
            .map(|state| {
                (
                    state.as_str(),
                    self.visitor_associations[state.index()].get(),
                )
            })
            .collect();
        encode_gauge_family(
            e,
            "runewarp_relay_visitor_associations",
            "Live Visitor associations, by state.",
            VisitorAssociationState::KEY,
            &associations,
        )?;
        encode_counter(
            e,
            "runewarp_relay_visitor_associations_opened",
            "Visitor associations opened on a Tunnel connection.",
            &self.visitor_associations_opened,
        )?;
        self.visitor_associations_retired.encode(
            e,
            "runewarp_relay_visitor_associations_retired",
            "Visitor associations that ended, by reason.",
        )?;
        self.visitor_datagrams_dropped.encode(
            e,
            "runewarp_relay_visitor_datagrams_dropped",
            "UDP datagrams the Relay dropped on its way to or from a Visitor, by reason.",
        )?;
        self.http_redirects.encode(
            e,
            "runewarp_relay_http_redirects",
            "Plaintext HTTP redirect connections, by outcome.",
        )?;
        encode_gauge(
            e,
            "runewarp_relay_http_redirects_active",
            "Admitted plaintext HTTP redirect connections that have not ended.",
            None,
            self.http_redirects_active.get(),
        )?;
        let in_use: Vec<_> = self
            .admission
            .in_use
            .iter()
            .map(|(limit, source)| (*limit, gauge_value(source.value())))
            .collect();
        encode_gauge_family(
            e,
            "runewarp_relay_admission_in_use",
            "Work currently holding an aggregate admission limit.",
            "limit",
            &in_use,
        )?;
        let limits: Vec<_> = self
            .admission
            .limits
            .iter()
            .map(|(limit, value)| (*limit, gauge_value(*value)))
            .collect();
        encode_gauge_family(
            e,
            "runewarp_relay_admission_limit",
            "Effective admission limits.",
            "limit",
            &limits,
        )?;
        self.config_reloads.encode(
            e,
            "runewarp_relay_config_reloads",
            "Config reloads requested by SIGHUP, by outcome.",
        )?;
        if self.managed {
            encode_gauge(
                e,
                "runewarp_relay_managed_session_connected",
                "1 while the Managed session has an active downlink.",
                None,
                self.managed_session_connected.get(),
            )?;
            self.managed_session_events.encode(
                e,
                "runewarp_relay_managed_session_events",
                "Managed-session events, by event.",
            )?;
        }
        let expiry = self.certificate_expiry.load(Ordering::Relaxed);
        if expiry != UNKNOWN_EXPIRY {
            encode_gauge(
                e,
                "runewarp_relay_certificate_expiry_timestamp",
                "Expiry of the serving Relay certificate, as a Unix timestamp.",
                Some(&Unit::Seconds),
                expiry,
            )?;
        }
        self.acme_events.encode(
            e,
            "runewarp_acme_events",
            "Relay certificate ACME events, by event.",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{families, label_values, sample};
    use super::*;

    fn all<L: LabelValue>() -> Vec<String> {
        L::ALL
            .iter()
            .map(|label| label.as_str().to_owned())
            .collect()
    }

    #[test]
    fn labelled_series_expose_exactly_their_code_enumerated_values() {
        let metrics = RelayMetrics::new("generation", true, RelayAdmissionGauges::default());
        let text = metrics.render();
        assert_eq!(
            families(&text),
            [
                "runewarp_build",
                "target",
                "runewarp_relay_ready",
                "runewarp_relay_draining",
                "runewarp_relay_tunnel_connections",
                "runewarp_relay_tunnels_connected",
                "runewarp_relay_tunnel_connections_accepted",
                "runewarp_relay_tunnel_connections_rejected",
                "runewarp_relay_tunnel_connections_closed",
                "runewarp_relay_tunnel_connection_duration_seconds",
                "runewarp_relay_visitors_accepted",
                "runewarp_relay_visitors_rejected",
                "runewarp_relay_visitors_placed",
                "runewarp_relay_visitors_closed",
                "runewarp_relay_visitors_active",
                "runewarp_relay_visitor_duration_seconds",
                "runewarp_relay_visitor_stream_open_duration_seconds",
                "runewarp_relay_visitor_bytes",
                "runewarp_relay_visitor_associations",
                "runewarp_relay_visitor_associations_opened",
                "runewarp_relay_visitor_associations_retired",
                "runewarp_relay_visitor_datagrams_dropped",
                "runewarp_relay_http_redirects",
                "runewarp_relay_http_redirects_active",
                "runewarp_relay_admission_in_use",
                "runewarp_relay_admission_limit",
                "runewarp_relay_config_reloads",
                "runewarp_relay_managed_session_connected",
                "runewarp_relay_managed_session_events",
                "runewarp_acme_events",
            ]
        );
        assert!(
            text.contains("# HELP runewarp_acme_events Relay certificate ACME events, by event."),
            "{text}"
        );
        assert_eq!(
            label_values(
                &text,
                "runewarp_relay_tunnel_connections_rejected_total",
                "reason"
            ),
            ["unauthorized", "handshake_failed", "pool_full", "shutdown"]
        );
        assert_eq!(
            label_values(&text, "runewarp_relay_http_redirects_total", "outcome"),
            all::<HttpRedirectOutcome>()
        );
        assert_eq!(
            all::<HttpRedirectOutcome>(),
            [
                "redirected",
                "unauthorized_hostname",
                "source_not_allowed",
                "disabled",
                "bad_request",
                "not_ready",
                "admission_limited",
                "timeout",
                "parse_failed",
                "io_error"
            ]
        );
        assert_eq!(
            label_values(
                &text,
                "runewarp_relay_tunnel_connections_closed_total",
                "reason"
            ),
            ["closed", "dropped", "replaced", "shutdown"]
        );
        assert_eq!(
            label_values(
                &text,
                "runewarp_relay_managed_session_events_total",
                "event"
            ),
            [
                "snapshot",
                "applying",
                "applied",
                "rejected",
                "superseded",
                "reconnecting"
            ]
        );
        assert_eq!(
            label_values(&text, "runewarp_relay_config_reloads_total", "outcome"),
            ["applied", "unchanged", "rejected", "ignored"]
        );
        assert_eq!(
            label_values(&text, "runewarp_acme_events_total", "event"),
            [
                "ownership_acquired",
                "certificate_installed",
                "failure",
                "maintenance_started",
                "challenge_handled"
            ]
        );
        assert_eq!(all::<TunnelCloseReason>().len(), 4);
        assert_eq!(
            label_values(
                &text,
                "runewarp_relay_tunnel_connection_duration_seconds_bucket",
                "le"
            ),
            [
                "1.0", "10.0", "60.0", "300.0", "1800.0", "3600.0", "21600.0", "86400.0",
                "604800.0", "+Inf"
            ]
        );
    }

    #[test]
    fn visitor_series_expose_exactly_their_code_enumerated_values() {
        let text = RelayMetrics::for_test().render();
        assert_eq!(
            label_values(&text, "runewarp_relay_visitors_rejected_total", "reason"),
            [
                "admission_visitor_global",
                "admission_visitor_source",
                "admission_pending_stream_open",
                "admission_active_routed_stream",
                "admission_acme_challenge",
                "intake_timeout",
                "parse_failed",
                "unknown_relay_hostname",
                "unauthorized_hostname",
                "protocol_not_allowed",
                "source_not_allowed",
                "no_tunnel_connection",
                "stream_open_failed",
                "certificate_not_serving",
                "shutdown",
            ]
        );
        assert_eq!(
            label_values(&text, "runewarp_relay_visitors_closed_total", "outcome"),
            ["ok", "error", "cancelled"]
        );
        assert_eq!(
            label_values(&text, "runewarp_relay_visitor_bytes_total", "direction"),
            ["from_visitor", "to_visitor"]
        );
        assert_eq!(
            label_values(&text, "runewarp_relay_visitor_associations", "state"),
            ["unconfirmed", "confirmed"]
        );
        assert_eq!(
            label_values(
                &text,
                "runewarp_relay_visitor_associations_retired_total",
                "reason"
            ),
            [
                "unconfirmed",
                "idle",
                "association_limit",
                "no_service",
                "unavailable",
                "endpoint_closed",
                "connection_lost"
            ]
        );
        assert_eq!(
            label_values(
                &text,
                "runewarp_relay_visitor_datagrams_dropped_total",
                "reason"
            ),
            [
                "unsupported_version",
                "malformed",
                "unroutable",
                "zero_rtt",
                "undersized_initial",
                "undecryptable",
                "invalid_client_hello",
                "reassembly_limit",
                "reassembly_expired",
                "server_name_changed",
                "unauthorized_hostname",
                "protocol_not_allowed",
                "source_not_allowed",
                "no_tunnel_connection",
                "association_limit",
                "oversized",
                "send_failed"
            ]
        );
        assert_eq!(
            label_values(
                &text,
                "runewarp_relay_visitor_stream_open_duration_seconds_bucket",
                "le"
            ),
            [
                "0.0005", "0.001", "0.0025", "0.005", "0.01", "0.025", "0.05", "0.1", "0.25",
                "0.5", "1.0", "2.5", "5.0", "+Inf"
            ]
        );
        assert_eq!(
            label_values(
                &text,
                "runewarp_relay_visitor_duration_seconds_bucket",
                "le"
            ),
            [
                "0.01", "0.1", "1.0", "10.0", "60.0", "300.0", "1800.0", "3600.0", "21600.0",
                "86400.0", "+Inf"
            ]
        );
    }

    #[test]
    fn visitor_tracker_counts_each_stage_once() {
        let metrics = RelayMetrics::for_test();
        let rejected = metrics.visitor_accepted();
        rejected.reject(VisitorRejectReason::ParseFailed);
        let mut placed = metrics.visitor_accepted();
        placed.placed(Duration::from_millis(2));
        let text = metrics.render();
        assert_eq!(
            sample(&text, "runewarp_relay_visitors_accepted_total"),
            Some(2.0)
        );
        assert_eq!(
            sample(
                &text,
                r#"runewarp_relay_visitors_rejected_total{reason="parse_failed"}"#
            ),
            Some(1.0)
        );
        assert_eq!(
            sample(&text, "runewarp_relay_visitors_placed_total"),
            Some(1.0)
        );
        assert_eq!(sample(&text, "runewarp_relay_visitors_active"), Some(1.0));
        assert_eq!(
            sample(
                &text,
                r#"runewarp_relay_visitor_stream_open_duration_seconds_bucket{le="0.0025"}"#
            ),
            Some(1.0)
        );
        placed.closed(VisitorCloseOutcome::Error);
        let text = metrics.render();
        assert_eq!(sample(&text, "runewarp_relay_visitors_active"), Some(0.0));
        assert_eq!(
            sample(
                &text,
                r#"runewarp_relay_visitors_closed_total{outcome="error"}"#
            ),
            Some(1.0)
        );
        assert_eq!(
            sample(&text, "runewarp_relay_visitor_duration_seconds_count"),
            Some(1.0)
        );
    }

    #[test]
    fn dropped_visitor_tracker_counts_shutdown_or_cancellation() {
        let metrics = RelayMetrics::for_test();
        drop(metrics.visitor_accepted());
        let mut placed = metrics.visitor_accepted();
        placed.placed(Duration::ZERO);
        drop(placed);
        let challenge = metrics.visitor_accepted();
        challenge.acme_challenge();
        let text = metrics.render();
        assert_eq!(
            sample(
                &text,
                r#"runewarp_relay_visitors_rejected_total{reason="shutdown"}"#
            ),
            Some(1.0)
        );
        assert_eq!(
            sample(
                &text,
                r#"runewarp_relay_visitors_closed_total{outcome="cancelled"}"#
            ),
            Some(1.0)
        );
        assert_eq!(sample(&text, "runewarp_relay_visitors_active"), Some(0.0));
        assert_eq!(
            sample(&text, "runewarp_relay_visitors_accepted_total"),
            Some(3.0)
        );
    }

    #[test]
    fn visitor_byte_counters_feed_their_direction() {
        let metrics = RelayMetrics::for_test();
        metrics
            .visitor_bytes(VisitorDirection::ToVisitor)
            .inc_by(42);
        assert_eq!(
            sample(
                &metrics.render(),
                r#"runewarp_relay_visitor_bytes_total{direction="to_visitor"}"#
            ),
            Some(42.0)
        );
    }

    #[test]
    fn identity_series_carry_role_mode_and_generation() {
        let text = RelayMetrics::new("0193-gen", true, RelayAdmissionGauges::default()).render();
        let build = text
            .lines()
            .find(|line| line.starts_with("runewarp_build_info{"))
            .expect("build info");
        assert_eq!(
            build,
            format!(
                r#"runewarp_build_info{{version="{}",revision="{}",role="relay",mode="managed"}} 1"#,
                env!("CARGO_PKG_VERSION"),
                env!("RUNEWARP_BUILD_REVISION")
            )
        );
        assert!(build.contains(r#"role="relay""#), "{build}");
        assert!(build.contains(r#"mode="managed""#), "{build}");
        assert!(
            build.contains(&format!(r#"version="{}""#, env!("CARGO_PKG_VERSION"))),
            "{build}"
        );
        let target = text
            .lines()
            .find(|line| line.starts_with("target_info{"))
            .expect("target info");
        assert!(
            target.contains(r#"service_name="runewarp-relay""#),
            "{target}"
        );
        assert!(
            target.contains(r#"service_instance_id="0193-gen""#),
            "{target}"
        );
        assert!(
            target.contains(&format!(
                r#"service_version="{}""#,
                env!("RUNEWARP_CLI_VERSION")
            )),
            "{target}"
        );
    }

    #[test]
    fn managed_series_are_absent_in_static_mode() {
        let text = RelayMetrics::for_test().render();
        assert!(!text.contains("managed_session"), "{text}");
        assert!(text.contains(r#"mode="static""#), "{text}");
    }

    #[test]
    fn managed_session_connected_follows_snapshot_and_reconnect() {
        let metrics = RelayMetrics::new("generation", true, RelayAdmissionGauges::default());
        let connected = "runewarp_relay_managed_session_connected";
        assert_eq!(sample(&metrics.render(), connected), Some(0.0));
        metrics.managed_session_event(&ManagedSessionEvent::Snapshot {
            revision: "r1".to_owned(),
        });
        metrics.managed_session_event(&ManagedSessionEvent::Applied {
            revision: "r1".to_owned(),
        });
        let text = metrics.render();
        assert_eq!(sample(&text, connected), Some(1.0));
        assert_eq!(
            sample(
                &text,
                r#"runewarp_relay_managed_session_events_total{event="applied"}"#
            ),
            Some(1.0)
        );
        metrics.managed_session_event(&ManagedSessionEvent::Reconnecting {
            display_delay_secs: 1,
        });
        assert_eq!(sample(&metrics.render(), connected), Some(0.0));
    }

    #[test]
    fn tunnels_connected_counts_pools_with_live_members() {
        let metrics = RelayMetrics::for_test();
        let series = "runewarp_relay_tunnels_connected";
        metrics.tunnel_pool_resized(0, 1);
        metrics.tunnel_pool_resized(1, 2);
        metrics.tunnel_pool_resized(0, 1);
        assert_eq!(sample(&metrics.render(), series), Some(2.0));
        metrics.tunnel_pool_resized(2, 0);
        assert_eq!(sample(&metrics.render(), series), Some(1.0));
    }

    #[test]
    fn certificate_expiry_appears_once_known() {
        let metrics = RelayMetrics::for_test();
        let series = "runewarp_relay_certificate_expiry_timestamp_seconds";
        assert_eq!(sample(&metrics.render(), series), None);
        metrics.set_certificate_expiry(SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000));
        assert_eq!(sample(&metrics.render(), series), Some(1_800_000_000.0));
    }

    #[test]
    fn admission_gauges_read_permits_and_counts_at_scrape() {
        let semaphore = Arc::new(Semaphore::new(4));
        let count = Arc::new(AtomicUsize::new(0));
        let metrics = RelayMetrics::new(
            "generation",
            false,
            RelayAdmissionGauges {
                limits: vec![("pending", 4), ("connections", 9)],
                in_use: vec![
                    (
                        "pending",
                        AdmissionInUse::Permits {
                            semaphore: semaphore.clone(),
                            limit: 4,
                        },
                    ),
                    ("connections", AdmissionInUse::Count(count.clone())),
                ],
            },
        );
        let _held = semaphore
            .clone()
            .try_acquire_many_owned(3)
            .expect("permits");
        count.store(2, Ordering::Relaxed);
        let text = metrics.render();
        assert_eq!(
            sample(&text, r#"runewarp_relay_admission_in_use{limit="pending"}"#),
            Some(3.0)
        );
        assert_eq!(
            sample(
                &text,
                r#"runewarp_relay_admission_in_use{limit="connections"}"#
            ),
            Some(2.0)
        );
        assert_eq!(
            sample(
                &text,
                r#"runewarp_relay_admission_limit{limit="connections"}"#
            ),
            Some(9.0)
        );
    }
}
