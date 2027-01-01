//! Role-neutral Managed-session engine.
//!
//! Establishes one mutually authenticated HTTP/2 connection, opens the
//! role-specific SSE stream, validates role inputs, sequences reconciliation
//! through a role adapter, and acknowledges successfully applied revisions
//! on the same connection.
//!
//! The public surface is the domain seam used by production runtimes and
//! integration tests: [`ManagedSession`], [`RoleAdapter`], role input types,
//! and session material. Transport, SSE framing, snapshot parsing, reporting
//! queues, timers, and TLS loading stay crate-internal.

mod adapter;
mod connection;
pub(crate) mod contract;
pub(crate) mod input;
mod lifecycle;
mod limits;
mod reconcile;
mod role;
mod session;
mod snapshot;
mod state;
mod status;
mod timing;
mod tls;

pub use adapter::{ApplyError, RoleAdapter};
pub use input::{
    CertificateSource, EndpointManagedInput, EndpointRouting, HostnameAssignment, InputError,
    RelayManagedInput, parse_endpoint_input, parse_relay_input,
};
pub use limits::{ManagedSessionLimitKind, ManagedSessionLimits};
pub use role::{EndpointSessionRole, ManagedSessionRole};
pub use session::{ManagedSession, ManagedSessionEvent, ManagedSessionRunError};
pub use state::{
    HostedServiceInventoryLimitError, MAX_HOSTED_SERVICE_INVENTORY_BYTES, RoleState, StateFields,
    hosted_service_inventory_max_encoded_bytes, validate_hosted_service_inventory,
};
pub(crate) use timing::FIRST_SNAPSHOT_DEADLINE;
pub use tls::{
    ControlRoleIdentityMaterial, ControlTlsMaterialError, SessionMaterial, TrustLoadError,
};
