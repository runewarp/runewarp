//! Fixed Managed-session input and reporting limits.
//!
//! Production defaults are safe powers-of-two aligned with Relay admission
//! scale. Tests inject smaller values through [`ManagedSessionLimits`]; there is
//! no operator configuration or wire-level negotiation.

use std::time::Duration;

use crate::opaque_control_token::OPAQUE_CONTROL_TOKEN_MAX_CHARS;
use crate::relay::authorization::{MAX_CALLERS_PER_RELAY, MAX_CALLERS_PER_TUNNEL};
use crate::relay_address::MAX_ENDPOINT_RELAY_ADDRESSES;
use crate::sse::{SseLimitKind, SseLimits};

/// Production and injectable budgets for one Managed session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManagedSessionLimits {
    /// Maximum unfinished SSE line length in bytes.
    pub max_sse_line_bytes: usize,
    /// Maximum SSE `event:` field value length in bytes.
    pub max_sse_event_type_bytes: usize,
    /// Maximum accumulated SSE `data:` payload bytes before dispatch.
    pub max_sse_event_data_bytes: usize,
    /// Maximum complete snapshot JSON bytes.
    pub max_snapshot_bytes: usize,
    /// Maximum opaque revision length in Unicode scalars.
    pub max_revision_chars: usize,
    /// Maximum tunnels in one Relay snapshot.
    pub max_tunnels: usize,
    /// Maximum Public hostnames across all tunnels.
    pub max_public_hostnames_total: usize,
    /// Maximum Public hostnames on one tunnel.
    pub max_public_hostnames_per_tunnel: usize,
    /// Maximum Endpoint identities across all tunnels.
    pub max_endpoint_identities_total: usize,
    /// Maximum Endpoint identities on one tunnel.
    pub max_endpoint_identities_per_tunnel: usize,
    /// Maximum Visitor networks across all tunnels.
    pub max_visitor_networks_total: usize,
    /// Maximum Visitor networks on one tunnel.
    pub max_visitor_networks_per_tunnel: usize,
    /// Maximum Relay addresses in one Endpoint snapshot.
    pub max_relay_addresses: usize,
    /// Maximum caller keys across all tunnels, each counted once per tunnel.
    pub max_allow_peers_total: usize,
    /// Maximum distinct caller keys on one tunnel.
    pub max_allow_peers_per_tunnel: usize,
    /// Maximum names in one Endpoint's directory.
    pub max_peers: usize,
    /// Deadline for an applied-state request through response headers.
    pub state_request_deadline: Duration,
    /// Deadline for classifying an applied-state response body.
    pub state_response_deadline: Duration,
    /// Maximum consecutive `409 Conflict` attempts for a hosting Endpoint session before exiting.
    pub max_hosting_conflict_attempts: usize,
    /// Periodic state reobservation interval on live hosting Endpoint sessions.
    pub hosting_state_refresh_interval: Duration,
}

impl Default for ManagedSessionLimits {
    fn default() -> Self {
        Self {
            max_sse_line_bytes: 4 * 1024,
            max_sse_event_type_bytes: 64,
            max_sse_event_data_bytes: 4 * 1024 * 1024,
            max_snapshot_bytes: 4 * 1024 * 1024,
            max_revision_chars: OPAQUE_CONTROL_TOKEN_MAX_CHARS,
            max_tunnels: 4_096,
            max_public_hostnames_total: 4_096,
            max_public_hostnames_per_tunnel: 256,
            max_endpoint_identities_total: 4_096,
            max_endpoint_identities_per_tunnel: 64,
            max_visitor_networks_total: 16_384,
            max_visitor_networks_per_tunnel: 64,
            max_relay_addresses: MAX_ENDPOINT_RELAY_ADDRESSES,
            max_allow_peers_total: MAX_CALLERS_PER_RELAY,
            max_allow_peers_per_tunnel: MAX_CALLERS_PER_TUNNEL,
            max_peers: 4_096,
            state_request_deadline: Duration::from_secs(5),
            state_response_deadline: Duration::from_secs(5),
            max_hosting_conflict_attempts: 5,
            hosting_state_refresh_interval: Duration::from_secs(30),
        }
    }
}

impl ManagedSessionLimits {
    /// SSE framing bounds for the Managed-session downlink.
    pub(crate) fn sse_limits(&self) -> SseLimits {
        SseLimits {
            max_line_bytes: self.max_sse_line_bytes,
            max_event_type_bytes: self.max_sse_event_type_bytes,
            max_event_data_bytes: self.max_sse_event_data_bytes,
        }
    }
}

/// Named limit for bounded rejection logs and errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagedSessionLimitKind {
    SseLineBytes,
    SseEventTypeBytes,
    SseEventDataBytes,
    SnapshotBytes,
    RevisionChars,
    Tunnels,
    PublicHostnamesTotal,
    PublicHostnamesPerTunnel,
    EndpointIdentitiesTotal,
    EndpointIdentitiesPerTunnel,
    VisitorNetworksTotal,
    VisitorNetworksPerTunnel,
    RelayAddresses,
    AllowPeersTotal,
    AllowPeersPerTunnel,
    Peers,
}

impl From<SseLimitKind> for ManagedSessionLimitKind {
    fn from(kind: SseLimitKind) -> Self {
        match kind {
            SseLimitKind::Line => Self::SseLineBytes,
            SseLimitKind::EventType => Self::SseEventTypeBytes,
            SseLimitKind::EventData => Self::SseEventDataBytes,
        }
    }
}

impl ManagedSessionLimitKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::SseLineBytes => "sse-line-bytes",
            Self::SseEventTypeBytes => "sse-event-type-bytes",
            Self::SseEventDataBytes => "sse-event-data-bytes",
            Self::SnapshotBytes => "snapshot-bytes",
            Self::RevisionChars => "revision-chars",
            Self::Tunnels => "tunnels",
            Self::PublicHostnamesTotal => "visitor-hostnames-total",
            Self::PublicHostnamesPerTunnel => "visitor-hostnames-per-tunnel",
            Self::EndpointIdentitiesTotal => "allow-hosts-total",
            Self::EndpointIdentitiesPerTunnel => "allow-hosts-per-tunnel",
            Self::VisitorNetworksTotal => "visitor-networks-total",
            Self::VisitorNetworksPerTunnel => "visitor-networks-per-tunnel",
            Self::RelayAddresses => "relay-addresses",
            Self::AllowPeersTotal => "allow-peers-total",
            Self::AllowPeersPerTunnel => "allow-peers-per-tunnel",
            Self::Peers => "peers",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ManagedSessionLimitKind;

    #[test]
    fn limit_kind_labels() {
        assert_eq!(
            ManagedSessionLimitKind::SseLineBytes.as_str(),
            "sse-line-bytes"
        );
        assert_eq!(
            ManagedSessionLimitKind::SseEventTypeBytes.as_str(),
            "sse-event-type-bytes"
        );
        assert_eq!(
            ManagedSessionLimitKind::SseEventDataBytes.as_str(),
            "sse-event-data-bytes"
        );
        assert_eq!(
            ManagedSessionLimitKind::SnapshotBytes.as_str(),
            "snapshot-bytes"
        );
        assert_eq!(
            ManagedSessionLimitKind::RevisionChars.as_str(),
            "revision-chars"
        );
        assert_eq!(ManagedSessionLimitKind::Tunnels.as_str(), "tunnels");
        assert_eq!(
            ManagedSessionLimitKind::PublicHostnamesTotal.as_str(),
            "visitor-hostnames-total"
        );
        assert_eq!(
            ManagedSessionLimitKind::PublicHostnamesPerTunnel.as_str(),
            "visitor-hostnames-per-tunnel"
        );
        assert_eq!(
            ManagedSessionLimitKind::EndpointIdentitiesTotal.as_str(),
            "allow-hosts-total"
        );
        assert_eq!(
            ManagedSessionLimitKind::EndpointIdentitiesPerTunnel.as_str(),
            "allow-hosts-per-tunnel"
        );
        assert_eq!(
            ManagedSessionLimitKind::VisitorNetworksTotal.as_str(),
            "visitor-networks-total"
        );
        assert_eq!(
            ManagedSessionLimitKind::VisitorNetworksPerTunnel.as_str(),
            "visitor-networks-per-tunnel"
        );
        assert_eq!(
            ManagedSessionLimitKind::RelayAddresses.as_str(),
            "relay-addresses"
        );
    }
}
