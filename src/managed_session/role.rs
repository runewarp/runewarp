//! Role-specific Managed-session paths.

use crate::RelayRuntimeGeneration;

/// Endpoint session role declared on `GET /v1/endpoint/events`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointSessionRole {
    /// Long-lived hosting daemon (`runewarp run`).
    Hosting,
    /// Independent caller session (`runewarp connect`).
    Caller,
}

impl EndpointSessionRole {
    /// Exact wire header value for `runewarp-endpoint-role`.
    pub const fn as_header_value(self) -> &'static str {
        match self {
            Self::Hosting => "hosting",
            Self::Caller => "caller",
        }
    }
}

/// Runtime role that selects the Control event and state paths.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagedSessionRole {
    /// Relay role carrying the running Relay instance's runtime generation.
    Relay(RelayRuntimeGeneration),
    /// Endpoint role declaring whether this session hosts or only calls.
    Endpoint(EndpointSessionRole),
}

/// Exact role-specific SSE downlink path. No role selector query is used.
pub(crate) fn events_path(role: ManagedSessionRole) -> &'static str {
    match role {
        ManagedSessionRole::Relay(_) => "/v1/relay/events",
        ManagedSessionRole::Endpoint(_) => "/v1/endpoint/events",
    }
}

/// Exact role-specific applied-state path on the same HTTP/2 connection.
pub(crate) fn state_path(role: ManagedSessionRole) -> &'static str {
    match role {
        ManagedSessionRole::Relay(_) => "/v1/relay/state",
        ManagedSessionRole::Endpoint(_) => "/v1/endpoint/state",
    }
}
