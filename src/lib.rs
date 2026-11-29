mod acme;
mod cert_file_ops;
mod client_hello;
pub mod config;
mod control_address;
mod endpoint;
mod endpoint_admission;
mod endpoint_runtime;
mod fd_capacity;
mod hostname;
mod identity;
pub mod managed_session;
mod metrics;
mod opaque_control_token;
mod paths;
mod proxy;
mod proxy_protocol;
mod quic;
pub mod reconnect_policy;
mod relay;
mod relay_address;
mod relay_admission;
mod relay_cert;
pub mod relay_certificate;
mod relay_connection_log;
mod relay_identity;
mod relay_runtime;
pub mod runtime_log;
mod service_cert;
mod shutdown;
mod sse;
mod startup;
mod tls_material;
mod trace_export;
mod trust;
pub mod tunnel;
mod tunnel_framing;
mod tunnel_id;

pub use client_hello::{
    CLIENT_HELLO_BUFFER_LIMIT, ClientHelloError, ParsedClientHello, read_client_hello,
};
pub use config::{
    ConfigFileError, ControlConfig, ControlTrust, EndpointConfig, EndpointTlsMode, LogFormat,
    LogLevel, MaterialDirectoryError, RelayCertHostnameError, RelayCertificateConfig, RelayConfig,
    RelayConfigResolutionError, RelayIdentityConfig, RelayRuntimeArgs, RelayTunnelConfig,
    SelectedTerminatingHostnames, ServiceCertConfig, ServiceConfig, is_managed_endpoint_config,
    is_managed_selected_endpoint_config, load_endpoint_config, load_relay_config,
    resolve_endpoint_identity_key_path, resolve_endpoint_identity_key_path_from_config,
    resolve_relay_cert_hostname, resolve_relay_cert_material_dir,
    resolve_relay_cert_material_dir_from_config, resolve_relay_config_from_cli,
    resolve_relay_hostname_from_config, resolve_relay_hostname_runtime_override,
    resolve_selected_terminating_hostnames, resolve_service_cert_material_dir,
    resolve_service_cert_material_dir_from_config, resolve_terminating_hostnames_from_config,
};
pub use control_address::{ControlAddress, ControlAddressError};
pub use endpoint::{
    AddressController, AddressControllerShutdown, AddressControllerView, AddressWorkerBackoff,
    AddressWorkerControl, AddressWorkerDial, AddressWorkerFactory, AddressWorkerHooks, Endpoint,
    EndpointAssignmentAdapter, EndpointAssignmentConvergence, EndpointConfigResolutionDefaults,
    EndpointConfigResolutionError, EndpointConnectConfig, EndpointConnectError,
    EndpointRuntimeArgs, EndpointTunnelAttempt, FixedBackoff, MaintenanceIntent,
    SelectedEndpointConfig, SilentAddressWorkerHooks, TunnelAttemptFailure, TunnelAttemptOutcome,
    TunnelConnectionEnd, TunnelConnectionRun, resolve_endpoint_config_from_cli,
    resolve_selected_endpoint_config, run_address_worker, select_endpoint_config,
};
pub use endpoint_admission::EndpointAdmission;
pub use service_cert::{
    SERVICE_CA_FILENAME, SERVICE_CA_LIFETIME_DAYS, SERVICE_CERT_FILENAME,
    SERVICE_CERT_LIFETIME_DAYS, SERVICE_KEY_FILENAME, ServiceCertError,
    initialize_manual_service_cert, renew_manual_service_cert,
    rotate_manual_service_cert_authority, service_cert_leaf_dir,
};
// Stable role-runtime seams used by the CLI/process adapters.
pub use endpoint_runtime::EndpointRuntime;
pub use hostname::{PublicHostname, PublicHostnameError, RelayHostname, RelayHostnameError};
pub use identity::{
    EndpointIdentity, IDENTITY_KEY_FILENAME, IdentityKey, IdentityKeyError, IdentityKeyFileError,
    IdentityKeyInit, IdentityRole, IdentityTlsCredentials, ParseEndpointIdentityError,
    PeerIdentityError, endpoint_identity_from_certificate_der,
    identity_key_is_group_or_world_readable, init_identity_key, rotate_identity_key,
};
#[cfg(test)]
pub(crate) use identity::{GeneratedEndpointIdentity, generate_endpoint_identity};
pub use managed_session::{
    ApplyError, ControlRoleIdentityMaterial, ControlTlsMaterialError, EndpointManagedInput,
    InputError, ManagedSession, ManagedSessionEvent, ManagedSessionLimitKind, ManagedSessionLimits,
    ManagedSessionRole, RelayManagedInput, RoleAdapter, RoleState, SessionMaterial, StateFields,
    TrustLoadError, parse_endpoint_input, parse_relay_input,
};
pub use opaque_control_token::OpaqueControlTokenError;
pub use paths::{
    XdgPathError, default_config_path, default_control_ca_path, default_endpoint_acme_state_dir,
    default_endpoint_identity_key_path, default_endpoint_relay_ca_path,
    default_relay_acme_state_dir, default_relay_cert_material_dir, default_relay_identity_key_path,
    default_service_cert_material_dir,
};
pub use proxy_protocol::{ProxyProtocolVersion, TrustedNetwork, VisitorTcpAddresses};
pub use quic::{
    EndpointIdentityAdmission, HANDSHAKE_TIMEOUT, IDLE_TIMEOUT, KEEPALIVE_INTERVAL, QuicConfigError,
};
pub use relay::{
    AuthorizationSnapshot, QUIC_CLOSE_FLUSH_DURATION, Relay, RelayAuthorization,
    RelayAuthorizationAdapter, RelayBindConfig,
};
pub use relay_address::{RelayAddress, RelayAddressError};
pub use relay_admission::RelayAdmission;
pub use relay_cert::{
    RELAY_CA_FILENAME, initialize_manual_relay_certificate, inspect_manual_relay_certificate,
    renew_manual_relay_certificate, rotate_manual_relay_certificate_authority,
};
pub use relay_certificate::CertificateOwner;
pub use relay_identity::{ParseRelayIdentityError, RelayIdentity, read_relay_identity};
// Stable role-runtime seam used by the CLI/process adapter.
pub use relay_runtime::RelayRuntime;
pub use shutdown::{OrderlyShutdown, ShutdownMode, ShutdownTransition};
pub use startup::{
    EndpointInstancePrep, EndpointStartupError, PreparedEndpoint, PreparedRelay, RelayStartupError,
};
pub use trace_export::{TraceExportConfig, TraceRole};
pub use trust::RelayTrust;
pub use tunnel::{
    ProtocolFailure, RelayRuntimeGeneration, ReplacementHint, UnconfirmedDrain, WithdrawalOutcome,
    make_endpoint_tunnel_h3_config, make_relay_tunnel_h3_config,
    make_relay_tunnel_h3_config_with_resolver,
};
pub use tunnel_id::TunnelId;

#[cfg(test)]
mod capacity_benchmark;

#[cfg(test)]
mod runtime_capacity_tests;
#[cfg(test)]
mod trace_runtime_tests;

mod visitor_capacity;
