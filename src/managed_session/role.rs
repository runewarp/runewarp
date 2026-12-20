//! Role-specific Managed-session paths.

use crate::RelayRuntimeGeneration;

/// Runtime role that selects the Control event and state paths.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagedSessionRole {
    /// Relay role carrying the running Relay instance's runtime generation.
    Relay(RelayRuntimeGeneration),
    Endpoint,
}

/// Exact role-specific SSE downlink path. No role selector query is used.
pub(crate) fn events_path(role: ManagedSessionRole) -> &'static str {
    match role {
        ManagedSessionRole::Relay(_) => "/v1/relay/events",
        ManagedSessionRole::Endpoint => "/v1/endpoint/events",
    }
}

/// Exact role-specific applied-state path on the same HTTP/2 connection.
pub(crate) fn state_path(role: ManagedSessionRole) -> &'static str {
    match role {
        ManagedSessionRole::Relay(_) => "/v1/relay/state",
        ManagedSessionRole::Endpoint => "/v1/endpoint/state",
    }
}
