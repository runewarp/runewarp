//! Endpoint role adapter for Managed-session Relay-address assignment applies.
//!
//! Atomically replaces **Address controller** maintenance intent through a command
//! channel so the session can acknowledge a revision without waiting for
//! network convergence. Production obtains this adapter only from
//! [`crate::AddressController::for_managed`]; the apply channel is owned by the
//! controller's [`crate::AddressController::run`] loop, which dispatches each
//! command before answering the oneshot.

use crate::EndpointRouting;
use std::sync::{Arc, RwLock};

use tokio::sync::{mpsc, oneshot};

use super::forwarding::Forwarding;
use crate::RelayAddress;
use crate::managed_session::{
    ApplyError, EndpointManagedInput, InputError, ManagedSessionLimits, RoleAdapter, RoleState,
    parse_endpoint_input,
};

type Routing = Arc<RwLock<Option<EndpointRouting>>>;

/// One assignment apply dispatched to the Address-controller owner.
#[derive(Debug)]
pub(crate) struct EndpointAssignmentApply {
    pub(crate) routing: Option<(Routing, EndpointRouting)>,
    pub(crate) forwarding: Option<Arc<Forwarding>>,
    pub(crate) addresses: Vec<RelayAddress>,
    pub(crate) done: oneshot::Sender<Result<(), ApplyError>>,
}

/// Applies validated Endpoint Managed-session input onto Address-controller intent.
#[derive(Debug)]
pub struct EndpointAssignmentAdapter {
    routing: Option<Routing>,
    apply_tx: mpsc::UnboundedSender<EndpointAssignmentApply>,
    /// Applies each revision's Relay addresses and reports what every assigned address joined.
    forwarding: Option<Arc<Forwarding>>,
}

impl EndpointAssignmentAdapter {
    pub(crate) fn new(apply_tx: mpsc::UnboundedSender<EndpointAssignmentApply>) -> Self {
        Self {
            apply_tx,
            routing: None,
            forwarding: None,
        }
    }

    /// Publish Visitor routing and apply each revision's Relay addresses to `instance`'s Forwards and peer Services too, and
    /// report the connections it joined. Without it, a revision only moves the Address controller
    /// and the state document carries no `relays`.
    pub fn with_instance(mut self, instance: &crate::EndpointInstancePrep) -> Self {
        self.routing = Some(instance.live_services().routing);
        self.with_forwarding(instance.forwarding())
    }

    pub(crate) fn with_forwarding(mut self, forwarding: Arc<Forwarding>) -> Self {
        self.forwarding = Some(forwarding);
        self
    }
}

impl std::fmt::Debug for Forwarding {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Forwarding").finish_non_exhaustive()
    }
}

impl RoleAdapter for EndpointAssignmentAdapter {
    type Input = EndpointManagedInput;

    fn parse_input(input: &str, limits: &ManagedSessionLimits) -> Result<Self::Input, InputError> {
        parse_endpoint_input(input, limits)
    }

    async fn apply(&mut self, input: Self::Input) -> Result<(), ApplyError> {
        let (done_tx, done_rx) = oneshot::channel();
        self.apply_tx
            .send(EndpointAssignmentApply {
                addresses: input.relays,
                routing: self.routing.clone().map(|slot| (slot, input.routing)),
                forwarding: self.forwarding.clone(),
                done: done_tx,
            })
            .map_err(|_| ApplyError::new("address controller closed"))?;
        done_rx
            .await
            .map_err(|_| ApplyError::new("address controller dropped apply acknowledgment"))?
    }

    fn role_state(&self) -> Option<Arc<dyn RoleState>> {
        let forwarding = self.forwarding.as_ref()?;
        Some(forwarding.relays.clone())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::json;
    use tokio::sync::mpsc;
    use tokio::time::timeout;

    use super::{EndpointAssignmentAdapter, EndpointAssignmentApply};

    use crate::managed_session::{ApplyError, ManagedSessionLimits, RoleAdapter};

    #[tokio::test]
    async fn apply_dispatches_addresses_and_awaits_acknowledgment() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut adapter = EndpointAssignmentAdapter::new(tx);
        let apply = tokio::spawn(async move {
            adapter
                .apply(
                    EndpointAssignmentAdapter::parse_input(
                        &json!({
                            "routing":{"policy":"local"},"relays": ["a.example.test:443", "b.example.test"]
                        })
                        .to_string(),
                        &ManagedSessionLimits::default(),
                    )
                    .expect("input should parse"),
                )
                .await
        });

        let EndpointAssignmentApply {
            addresses, done, ..
        } = timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("apply should dispatch")
            .expect("channel open");
        assert_eq!(addresses.len(), 2);
        done.send(Ok(())).expect("apply still waiting");
        assert!(apply.await.expect("join").is_ok());
    }

    #[tokio::test]
    async fn apply_propagates_controller_failure() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut adapter = EndpointAssignmentAdapter::new(tx);
        let apply = tokio::spawn(async move {
            adapter
                .apply(
                    EndpointAssignmentAdapter::parse_input(
                        &json!({
                            "routing":{"policy":"local"},"relays": []
                        })
                        .to_string(),
                        &ManagedSessionLimits::default(),
                    )
                    .expect("empty input should parse"),
                )
                .await
        });

        let EndpointAssignmentApply {
            addresses, done, ..
        } = rx.recv().await.expect("dispatch");
        assert!(addresses.is_empty());
        done.send(Err(ApplyError::new("boom")))
            .expect("apply still waiting");
        let error = apply.await.expect("join").expect_err("should fail");
        assert_eq!(error.to_string(), "boom");
    }

    #[tokio::test]
    async fn apply_fails_when_controller_channel_is_closed() {
        let (tx, rx) = mpsc::unbounded_channel::<EndpointAssignmentApply>();
        drop(rx);
        let mut adapter = EndpointAssignmentAdapter::new(tx);
        let error = adapter
            .apply(
                EndpointAssignmentAdapter::parse_input(
                    &json!({
                        "routing":{"policy":"local"},"relays": ["a.example.test"]
                    })
                    .to_string(),
                    &ManagedSessionLimits::default(),
                )
                .expect("input should parse"),
            )
            .await
            .expect_err("closed controller must reject apply");
        assert_eq!(error.to_string(), "address controller closed");
    }
}
