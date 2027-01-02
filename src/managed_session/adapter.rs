//! Role-adapter seam for Managed-session reconciliation.
//!
//! The shared session owns reconnect and applied-revision memory. Each
//! connection lifecycle owns transport and state acknowledgment. Role-specific
//! apply behavior lives behind this trait so Relay and Endpoint do not duplicate
//! those concerns.

use std::fmt;
use std::future::Future;
use std::sync::Arc;

use super::input::InputError;
use super::limits::ManagedSessionLimits;
use super::state::RoleState;

/// Failure applying a validated role input. The session keeps the prior
/// successfully applied revision and does not acknowledge the rejected one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApplyError {
    message: String,
}

impl ApplyError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ApplyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for ApplyError {}

/// Role-specific reconciliation behind the Managed-session engine.
pub trait RoleAdapter: Send {
    type Input: Send;

    /// Validate role-specific snapshot `input`, given as the raw JSON text of that object.
    fn parse_input(input: &str, limits: &ManagedSessionLimits) -> Result<Self::Input, InputError>;

    /// Monotonic positive change sequence carried by a validated input, if present.
    ///
    /// Emitted on Relay state documents as `completed_change_seq` only after [`Self::apply`]
    /// finishes locally. Endpoint sessions ignore this and emit no completion sequence.
    fn input_change_seq(_input: &Self::Input) -> Option<u64> {
        None
    }

    /// Atomically apply a validated input. Returning `Err` rejects the
    /// candidate without acknowledging its revision.
    fn apply(&mut self, input: Self::Input) -> impl Future<Output = Result<(), ApplyError>> + Send;

    /// Facts this role reports after `revision` in every state document. Defaults to none,
    /// which reports `{"revision":"..."}` alone.
    fn role_state(&self) -> Option<Arc<dyn RoleState>> {
        None
    }

    /// Called when an authenticated Managed downlink is admitted, before snapshots are read.
    /// Dropping the returned guard notifies the role immediately when the connection ends or is
    /// cancelled, so automatic work gated on live session authority stops without delay.
    fn on_connection_admitted(&mut self) -> Option<Box<dyn Send>> {
        None
    }
}
