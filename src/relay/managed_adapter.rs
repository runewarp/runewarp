//! Relay role adapter for Managed-session authorization applies.
//!
//! Supplies validated Relay input to one Authorization replacement operation
//! and observes success or failure. Prepare, commit, pool realignment,
//! selective revocation, and first-success readiness live behind that seam.
//! A successful apply then publishes the input's replacement hint to every
//! Tunnel control stream, and acknowledgments report this runtime's generation.

use serde_json::Value;

use std::sync::Arc;

use futures_util::future::BoxFuture;
use tokio::sync::Notify;

use crate::managed_session::{
    ApplyError, ManagedSessionLimits, RelayManagedInput, RoleAdapter, RoleState, StateFields,
    parse_relay_input,
};
use crate::tunnel::{RelayRuntimeGeneration, RelayTunnelEvents};
use crate::{RelayHostname, RelayTunnelConfig};

use super::drain::RelayDrain;
use super::tunnel_router::TunnelRouter;

/// Applies validated Relay Managed-session input onto live authorization state.
#[derive(Clone)]
pub struct RelayAuthorizationAdapter {
    relay_hostname: RelayHostname,
    router: TunnelRouter,
    tunnel_events: RelayTunnelEvents,
    drain: RelayDrain,
}

impl RelayAuthorizationAdapter {
    pub(crate) fn new(
        relay_hostname: RelayHostname,
        router: TunnelRouter,
        tunnel_events: RelayTunnelEvents,
        drain: RelayDrain,
    ) -> Self {
        Self {
            relay_hostname,
            router,
            tunnel_events,
            drain,
        }
    }

    /// Runtime generation this Relay reports in its state documents.
    pub fn relay_generation(&self) -> RelayRuntimeGeneration {
        self.tunnel_events.relay_generation()
    }

    async fn replace_authorization(&self, tunnels: &[RelayTunnelConfig]) -> Result<(), ApplyError> {
        self.router
            .replace_authorization(&self.relay_hostname, tunnels)
            .await
            .map(|_| ())
            .map_err(|error| ApplyError::new(error.to_string()))
    }

    /// Act on the rest of an input once its authorization is in place.
    fn announce(&self, replacement: Option<RelayRuntimeGeneration>, drain: bool) {
        self.tunnel_events.set_replacement_generation(replacement);
        if drain {
            // Seal new Tunnel connections and placement before `draining` becomes visible, so
            // a document reporting `draining` with zero Visitors means no Visitor can still land.
            self.router.stop_accepting_new_work();
            self.drain.begin();
        }
    }

    /// [`RoleAdapter::apply`] for Tunnels that may admit peers.
    #[cfg(test)]
    pub(super) async fn apply_shared(
        &self,
        tunnels: &[(RelayTunnelConfig, super::authorization::PeerPolicy)],
        replacement: Option<RelayRuntimeGeneration>,
        drain: bool,
    ) -> Result<(), ApplyError> {
        self.router
            .replace_shared_authorization(&self.relay_hostname, tunnels)
            .await
            .map_err(|error| ApplyError::new(error.to_string()))?;
        self.announce(replacement, drain);
        Ok(())
    }
}

impl RoleAdapter for RelayAuthorizationAdapter {
    type Input = RelayManagedInput;

    fn parse_input(
        input: &str,
        limits: &ManagedSessionLimits,
    ) -> Result<Self::Input, crate::managed_session::InputError> {
        parse_relay_input(input, limits)
    }

    /// Replace authorization, publish the hint, and start a requested drain before the revision
    /// is reported. The hint and drain flag were validated with the rest of the input, so a
    /// rejected input changes none of them. An input without `drain` never ends a drain.
    async fn apply(&mut self, input: Self::Input) -> Result<(), ApplyError> {
        self.replace_authorization(&input.tunnels).await?;
        self.announce(input.replacement_generation, input.drain);
        Ok(())
    }

    fn role_state(&self) -> Option<Arc<dyn RoleState>> {
        Some(Arc::new(RelayReportedState {
            generation: self.tunnel_events.relay_generation().to_string(),
            drain: self.drain.clone(),
            router: self.router.clone(),
            changed: self.router.reported_state_changed(),
        }))
    }
}

/// Facts a Managed Relay reports: its generation, whether it drains, open Tunnel connections per
/// Tunnel ID, and in-flight Visitors. Quiescence is `draining` with zero `visitors`.
struct RelayReportedState {
    generation: String,
    drain: RelayDrain,
    router: TunnelRouter,
    changed: Arc<Notify>,
}

impl RoleState for RelayReportedState {
    fn fields(&self) -> BoxFuture<'_, StateFields> {
        Box::pin(async move {
            let tunnels: serde_json::Map<String, Value> = self
                .router
                .reported_tunnel_connections()
                .await
                .into_iter()
                .map(|(id, count)| (id, Value::from(count)))
                .collect();
            vec![
                ("generation", Value::from(self.generation.as_str())),
                ("draining", Value::from(self.drain.is_draining())),
                ("tunnels", Value::Object(tunnels)),
                (
                    "visitors",
                    Value::from(self.router.in_flight_visitor_count()),
                ),
            ]
        })
    }

    fn changed(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.changed.notified())
    }
}

#[cfg(test)]
mod tests {
    use super::{RelayAuthorizationAdapter, RelayDrain, TunnelRouter};
    use crate::managed_session::{RelayManagedInput, RoleAdapter};
    use crate::tunnel::{RelayRuntimeGeneration, RelayTunnelEvents};
    use crate::{RelayHostname, RelayTunnelConfig};

    #[tokio::test]
    async fn a_reported_drain_has_already_sealed_new_placement() {
        let hostname = RelayHostname::try_from("tunnel.example.test").expect("hostname");
        let tunnels: Vec<RelayTunnelConfig> = Vec::new();
        let router = TunnelRouter::configured_managed(&hostname, &tunnels).expect("router");
        let drain = RelayDrain::new();
        let mut adapter = RelayAuthorizationAdapter::new(
            hostname,
            router.clone(),
            RelayTunnelEvents::new(RelayRuntimeGeneration::generate()),
            drain.clone(),
        );
        assert!(router.admits_new_visitor_work());

        adapter
            .apply(RelayManagedInput {
                tunnels,
                replacement_generation: None,
                drain: true,
            })
            .await
            .expect("drain applies");

        // `draining` with zero Visitors means quiescent only if no Visitor can still be placed.
        assert!(drain.is_draining());
        assert!(!router.admits_new_visitor_work());
    }

    #[tokio::test]
    async fn a_managed_tunnel_claiming_the_relay_hostname_is_rejected_by_position() {
        let hostname = RelayHostname::try_from("tunnel.example.test").expect("hostname");
        let router = TunnelRouter::configured_managed(&hostname, &[]).expect("router");
        let mut adapter = RelayAuthorizationAdapter::new(
            hostname,
            router,
            RelayTunnelEvents::new(RelayRuntimeGeneration::generate()),
            RelayDrain::new(),
        );
        let input = RelayAuthorizationAdapter::parse_input(
            r#"{"tunnels":[{"id":"t1","visitor_hostnames":["app.example.test","Tunnel.Example.Test."],"allow_hosts":["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]}]}"#,
            &crate::ManagedSessionLimits::default(),
        )
        .expect("valid input");

        // The session logs this error as it is, so it names the position, not the hostname.
        let error = adapter.apply(input).await.expect_err("Relay hostname");
        assert_eq!(
            error.to_string(),
            "tunnels[0].visitor_hostnames[1] must not be the Relay hostname"
        );
    }
}
