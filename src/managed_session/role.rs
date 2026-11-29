//! Role-specific Managed-session paths.

/// Runtime role that selects the Control event and state paths.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagedSessionRole {
    Relay,
    Endpoint,
}

/// Exact role-specific SSE downlink path. No role selector query is used.
pub(crate) fn events_path(role: ManagedSessionRole) -> &'static str {
    match role {
        ManagedSessionRole::Relay => "/v1/server/events",
        ManagedSessionRole::Endpoint => "/v1/client/events",
    }
}

/// Exact role-specific applied-state path on the same HTTP/2 connection.
pub(crate) fn state_path(role: ManagedSessionRole) -> &'static str {
    match role {
        ManagedSessionRole::Relay => "/v1/server/state",
        ManagedSessionRole::Endpoint => "/v1/client/state",
    }
}

#[cfg(test)]
mod tests {
    use super::{ManagedSessionRole, events_path, state_path};

    #[test]
    fn role_paths_are_exact_and_distinct() {
        assert_eq!(events_path(ManagedSessionRole::Relay), "/v1/server/events");
        assert_eq!(
            events_path(ManagedSessionRole::Endpoint),
            "/v1/client/events"
        );
        assert_eq!(state_path(ManagedSessionRole::Relay), "/v1/server/state");
        assert_eq!(state_path(ManagedSessionRole::Endpoint), "/v1/client/state");
    }
}
