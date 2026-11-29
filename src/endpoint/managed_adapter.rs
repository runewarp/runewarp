//! Client role adapter for Managed-session Server-address assignment applies.
//!
//! Atomically replaces **Address controller** maintenance intent through a command
//! channel so the session can acknowledge a revision without waiting for
//! network convergence. Production obtains this adapter only from
//! [`crate::AddressController::for_managed`]; the apply channel is owned by the
//! controller's [`crate::AddressController::run`] loop, which dispatches each
//! command before answering the oneshot.

use std::sync::Arc;

use futures_util::future::BoxFuture;
use serde_json::Value;
use tokio::sync::{Notify, mpsc, oneshot};

use super::assignment_convergence::EndpointAssignmentConvergenceTracker;
use crate::RelayAddress;
use crate::managed_session::{
    ApplyError, EndpointManagedInput, InputError, ManagedSessionLimits, RoleAdapter, RoleState,
    StateFields, parse_endpoint_input,
};

/// One assignment apply dispatched to the Address-controller owner.
#[derive(Debug)]
pub(crate) struct EndpointAssignmentApply {
    pub(crate) addresses: Vec<RelayAddress>,
    pub(crate) done: oneshot::Sender<Result<(), ApplyError>>,
}

/// Applies validated Client Managed-session input onto Address-controller intent.
#[derive(Debug)]
pub struct EndpointAssignmentAdapter {
    apply_tx: mpsc::UnboundedSender<EndpointAssignmentApply>,
    convergence: EndpointAssignmentConvergenceTracker,
}

impl EndpointAssignmentAdapter {
    pub(crate) fn new(
        apply_tx: mpsc::UnboundedSender<EndpointAssignmentApply>,
        convergence: EndpointAssignmentConvergenceTracker,
    ) -> Self {
        Self {
            apply_tx,
            convergence,
        }
    }
}

/// Facts a Managed Client reports: the generations of the connections carrying Visitor credit
/// for each assigned Server address.
struct EndpointReportedState {
    convergence: EndpointAssignmentConvergenceTracker,
    changed: Arc<Notify>,
}

impl RoleState for EndpointReportedState {
    fn fields(&self) -> BoxFuture<'_, StateFields> {
        let relays = self.convergence.reported_relays();
        Box::pin(async move {
            vec![(
                "servers",
                serde_json::to_value(relays).unwrap_or_else(|_| Value::Object(Default::default())),
            )]
        })
    }

    fn changed(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.changed.notified())
    }
}

impl RoleAdapter for EndpointAssignmentAdapter {
    type Input = EndpointManagedInput;

    fn parse_input(input: Value, limits: &ManagedSessionLimits) -> Result<Self::Input, InputError> {
        parse_endpoint_input(input, limits)
    }

    async fn apply(&mut self, input: Self::Input) -> Result<(), ApplyError> {
        let (done_tx, done_rx) = oneshot::channel();
        self.apply_tx
            .send(EndpointAssignmentApply {
                addresses: input.relay_addresses,
                done: done_tx,
            })
            .map_err(|_| ApplyError::new("address controller closed"))?;
        done_rx
            .await
            .map_err(|_| ApplyError::new("address controller dropped apply acknowledgment"))?
    }

    fn role_state(&self) -> Option<Arc<dyn RoleState>> {
        Some(Arc::new(EndpointReportedState {
            convergence: self.convergence.clone(),
            changed: self.convergence.reported_state_changed(),
        }))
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
        let mut adapter = EndpointAssignmentAdapter::new(
            tx,
            super::super::assignment_convergence::EndpointAssignmentConvergenceTracker::new(),
        );
        let apply = tokio::spawn(async move {
            adapter
                .apply(
                    EndpointAssignmentAdapter::parse_input(
                        json!({
                            "server_addresses": ["a.example.test:443", "b.example.test"]
                        }),
                        &ManagedSessionLimits::default(),
                    )
                    .expect("input should parse"),
                )
                .await
        });

        let EndpointAssignmentApply { addresses, done } =
            timeout(Duration::from_secs(1), rx.recv())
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
        let mut adapter = EndpointAssignmentAdapter::new(
            tx,
            super::super::assignment_convergence::EndpointAssignmentConvergenceTracker::new(),
        );
        let apply = tokio::spawn(async move {
            adapter
                .apply(
                    EndpointAssignmentAdapter::parse_input(
                        json!({
                            "server_addresses": []
                        }),
                        &ManagedSessionLimits::default(),
                    )
                    .expect("empty input should parse"),
                )
                .await
        });

        let EndpointAssignmentApply { addresses, done } = rx.recv().await.expect("dispatch");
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
        let mut adapter = EndpointAssignmentAdapter::new(
            tx,
            super::super::assignment_convergence::EndpointAssignmentConvergenceTracker::new(),
        );
        let error = adapter
            .apply(
                EndpointAssignmentAdapter::parse_input(
                    json!({
                        "server_addresses": ["a.example.test"]
                    }),
                    &ManagedSessionLimits::default(),
                )
                .expect("input should parse"),
            )
            .await
            .expect_err("closed controller must reject apply");
        assert_eq!(error.to_string(), "address controller closed");
    }
}
