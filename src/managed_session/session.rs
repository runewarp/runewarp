//! Managed-session reconnect and applied-revision ownership.

use std::future::Future;

use rand::rngs::StdRng;

use super::adapter::RoleAdapter;
use super::connection::ConnectionError;
use super::lifecycle::{ConnectionLifecycle, ManagedSessionError};
use super::limits::ManagedSessionLimits;
use super::reconcile::AppliedRevision;
use super::role::ManagedSessionRole;
use super::tls::{ControlTlsMaterialError, SessionMaterial, load_control_tls_material};
use crate::reconnect_policy::ReconnectPolicy;
use crate::{ControlAddress, EndpointIdentity};

/// Events emitted by the Managed-session engine for local observability.
///
/// Relay reconciliation surfaces as Received (`Snapshot`), `Applying`,
/// `Applied`, `Rejected`, and `Superseded` without a separate status endpoint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ManagedSessionEvent {
    /// A validated snapshot envelope was received on the active downlink.
    Snapshot { revision: String },
    /// Role-adapter apply has started for this revision.
    Applying { revision: String },
    /// A revision was successfully applied through the role adapter.
    Applied { revision: String },
    /// Role input was rejected or invalid; prior applied revision is retained.
    Rejected { revision: String },
    /// A queued snapshot was discarded because a newer complete snapshot arrived.
    Superseded { revision: String },
    /// The session is waiting before replacing a failed connection.
    Reconnecting { display_delay_secs: u64 },
}

/// Terminal error returned when a Managed session stops retrying on its own.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ManagedSessionRunError {
    /// A hosting Endpoint session received consecutive `409 Conflict` responses up to its bound.
    HostingSlotOccupied { attempts: usize },
}

impl std::fmt::Display for ManagedSessionRunError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HostingSlotOccupied { attempts } => write!(
                formatter,
                "managed hosting session rejected with 409 Conflict after {attempts} consecutive attempts: another hosting Endpoint instance already occupies this identity's hosting slot; stop the existing hosting process or use a separate identity"
            ),
        }
    }
}

impl std::error::Error for ManagedSessionRunError {}

/// Role-neutral Managed-session engine.
pub struct ManagedSession {
    address: ControlAddress,
    role: ManagedSessionRole,
    material: SessionMaterial,
    process_identity: EndpointIdentity,
    limits: ManagedSessionLimits,
    reconnect: ReconnectPolicy<StdRng>,
    applied: AppliedRevision,
}

impl ManagedSession {
    pub fn new(
        address: ControlAddress,
        role: ManagedSessionRole,
        material: SessionMaterial,
    ) -> Result<Self, ControlTlsMaterialError> {
        Self::with_limits(address, role, material, ManagedSessionLimits::default())
    }

    pub fn with_limits(
        address: ControlAddress,
        role: ManagedSessionRole,
        material: SessionMaterial,
        limits: ManagedSessionLimits,
    ) -> Result<Self, ControlTlsMaterialError> {
        // Initial local material is a startup invariant, and its SPKI fingerprint
        // pins the process identity for the life of this Managed session. Later
        // connection attempts reload trust roots and rebuild the in-memory cert
        // while refusing any key whose fingerprint differs.
        let initial = load_control_tls_material(&material, None)?;
        Ok(Self {
            address,
            role,
            material,
            process_identity: initial.identity,
            limits,
            reconnect: ReconnectPolicy::new(),
            applied: AppliedRevision::new(),
        })
    }

    /// Process identity SPKI fingerprint pinned at startup.
    pub(crate) fn process_identity(&self) -> &EndpointIdentity {
        &self.process_identity
    }

    /// Runtime role for this Managed session.
    pub fn role(&self) -> ManagedSessionRole {
        self.role
    }

    /// Last successfully applied revision retained in this process only.
    pub fn applied_revision(&self) -> Option<&str> {
        self.applied.get()
    }

    /// Injected limits for this session (production defaults unless overridden).
    pub fn limits(&self) -> ManagedSessionLimits {
        self.limits
    }

    /// Run until `shutdown` completes or a terminal session error stops retries.
    pub async fn run<A, F, Fut, S, Shut>(
        &mut self,
        adapter: &mut A,
        mut on_event: F,
        shutdown: S,
    ) -> Result<Shut, ManagedSessionRunError>
    where
        A: RoleAdapter,
        F: FnMut(ManagedSessionEvent) -> Fut,
        Fut: Future<Output = ()>,
        S: Future<Output = Shut>,
    {
        tokio::pin!(shutdown);
        let max_hosting_conflicts = self.limits.max_hosting_conflict_attempts.max(1);
        let mut consecutive_hosting_conflicts = 0usize;
        loop {
            let outcome = tokio::select! {
                biased;
                shutdown_result = &mut shutdown => return Ok(shutdown_result),
                outcome = self.run_one_connection(adapter, &mut on_event) => outcome,
            };

            if outcome.admitted {
                consecutive_hosting_conflicts = 0;
            }

            if let Err(error) = outcome.result {
                if error.is_hosting_slot_occupied() {
                    consecutive_hosting_conflicts += 1;
                    tracing::warn!(
                        attempt = consecutive_hosting_conflicts,
                        max_attempts = max_hosting_conflicts,
                        error = %error,
                        "managed hosting session slot occupied"
                    );
                    if consecutive_hosting_conflicts >= max_hosting_conflicts {
                        return Err(ManagedSessionRunError::HostingSlotOccupied {
                            attempts: consecutive_hosting_conflicts,
                        });
                    }
                } else {
                    tracing::warn!(error = %error, "managed session failed");
                }
            }

            let retry = self.reconnect.next_retry();
            on_event(ManagedSessionEvent::Reconnecting {
                display_delay_secs: retry.display_delay_secs,
            })
            .await;

            tokio::select! {
                biased;
                shutdown_result = &mut shutdown => return Ok(shutdown_result),
                _ = tokio::time::sleep(retry.delay) => {}
            }
        }
    }

    async fn run_one_connection<A, F, Fut>(
        &mut self,
        adapter: &mut A,
        on_event: &mut F,
    ) -> ConnectionAttemptOutcome
    where
        A: RoleAdapter,
        F: FnMut(ManagedSessionEvent) -> Fut,
        Fut: Future<Output = ()>,
    {
        let tls = match load_control_tls_material(&self.material, Some(&self.process_identity)) {
            Ok(tls) => tls,
            Err(error) => {
                return ConnectionAttemptOutcome {
                    admitted: false,
                    result: Err(ManagedSessionAttemptError::TlsMaterial(error)),
                };
            }
        };
        let lifecycle = match ConnectionLifecycle::<A::Input>::connect(
            &self.address,
            &tls,
            self.role,
            self.limits,
        )
        .await
        {
            Ok(lifecycle) => lifecycle,
            Err(error) => {
                return ConnectionAttemptOutcome {
                    admitted: false,
                    result: Err(ManagedSessionAttemptError::Lifecycle(error)),
                };
            }
        };
        let outcome = lifecycle.run(adapter, &mut self.applied, on_event).await;
        if outcome.received_valid_snapshot {
            self.reconnect.reset();
        }
        ConnectionAttemptOutcome {
            admitted: true,
            result: outcome
                .result
                .map_err(ManagedSessionAttemptError::Lifecycle),
        }
    }
}

struct ConnectionAttemptOutcome {
    admitted: bool,
    result: Result<(), ManagedSessionAttemptError>,
}

#[derive(Debug)]
enum ManagedSessionAttemptError {
    TlsMaterial(ControlTlsMaterialError),
    Lifecycle(ManagedSessionError),
}

impl ManagedSessionAttemptError {
    fn is_hosting_slot_occupied(&self) -> bool {
        matches!(
            self,
            Self::Lifecycle(ManagedSessionError::Connection(
                ConnectionError::HostingSlotOccupied
            ))
        )
    }
}

impl std::fmt::Display for ManagedSessionAttemptError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TlsMaterial(error) => write!(formatter, "{error}"),
            Self::Lifecycle(error) => write!(formatter, "{error}"),
        }
    }
}
