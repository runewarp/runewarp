mod acme;
mod acme_cache;
mod cert_file_ops;
mod client_hello;
pub mod cloud;
pub mod config;
mod config_reload;
mod connect_runtime;
mod control_address;
mod crypto;
mod endpoint;
mod endpoint_admission;
mod endpoint_runtime;
mod fd_capacity;
mod hostname;
mod identity;
#[doc(hidden)]
pub mod latency_probes;
mod listener_socket;
pub mod managed_session;
mod metrics;
mod opaque_control_token;
mod paths;
mod private_permissions;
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
mod relay_transport_keys;
pub mod runtime_log;
mod shutdown;
mod sse;
mod startup;
mod tls_alert;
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
    ConfigEnvironment, ConfigFileError, ConfigFlags, ConfigOverrideReport, ConfigReloadRejection,
    ConfigRole, ControlConfig, ControlTrust, EndpointAcmeConfig, EndpointConfig,
    EndpointConfigSource, EndpointPeers, EndpointReloadCandidate, EndpointTlsMode, LogFormat,
    LogLevel, ManagedServiceConfig, MaterialDirectoryError, RelayCertHostnameError,
    RelayCertificateConfig, RelayConfig, RelayConfigResolutionError, RelayConfigSource,
    RelayIdentityConfig, RelayReloadCandidate, RelayRuntimeArgs, RelayTunnelConfig,
    SelectedRelayConfig, ServiceCertificateFiles, ServiceConfig,
    endpoint_identity_key_from_environment, is_managed_endpoint_config,
    is_managed_selected_endpoint_config, load_endpoint_config, load_relay_config,
    resolve_endpoint_identity_key_path, resolve_endpoint_identity_key_path_from_config,
    resolve_relay_cert_file, resolve_relay_cert_file_from_config, resolve_relay_cert_hostname,
    resolve_relay_config_from_cli, resolve_relay_hostname_from_config, resolve_relay_key_file,
    resolve_relay_key_file_from_config, resolve_selected_relay_config,
};
#[cfg(unix)]
pub use config_reload::forward_sighup;
pub use config_reload::{
    ConfigReloadOutcome, ConfigReloadRequests, ConfigReloadTrigger, config_reload_channel,
};
pub use control_address::{ControlAddress, ControlAddressError};
pub use endpoint::{
    AddressController, AddressControllerShutdown, AddressControllerView, AddressWorkerBackoff,
    AddressWorkerControl, AddressWorkerDial, AddressWorkerFactory, AddressWorkerHooks, Endpoint,
    EndpointAssignmentAdapter, EndpointAssignmentConvergence, EndpointConfigResolutionDefaults,
    EndpointConfigResolutionError, EndpointConnectConfig, EndpointConnectError,
    EndpointRuntimeArgs, EndpointTunnelAttempt, FixedBackoff, LocalCertificateSource,
    LocalCertificateStatus, MaintenanceIntent, SelectedEndpointConfig, SilentAddressWorkerHooks,
    TunnelAttemptFailure, TunnelAttemptOutcome, TunnelConnectionEnd, TunnelConnectionRun,
    resolve_endpoint_config_from_cli, resolve_selected_endpoint_config, run_address_worker,
    select_endpoint_config,
};
pub use endpoint_admission::EndpointAdmission;
// Stable role-runtime seams used by the CLI/process adapters.
pub use connect_runtime::{ConnectError, run_connect};
pub use endpoint_runtime::EndpointRuntime;
pub use hostname::{
    PublicHostname, PublicHostnameError, PublicHostnamePattern, RelayHostname, RelayHostnameError,
};
pub use identity::{
    EndpointIdentity, IDENTITY_KEY_FILENAME, IdentityKey, IdentityKeyError, IdentityKeyFileError,
    IdentityKeyInit, IdentityRole, IdentityTlsCredentials, ParseEndpointIdentityError,
    PeerIdentityError, RELAY_IDENTITY_KEY_FILENAME, endpoint_identity_from_certificate_der,
    init_identity_key, rotate_identity_key,
};
#[cfg(test)]
pub(crate) use identity::{GeneratedEndpointIdentity, generate_endpoint_identity};
pub use managed_session::{
    ApplyError, CertificateSource, ControlRoleIdentityMaterial, ControlTlsMaterialError,
    EndpointManagedInput, EndpointRouting, EndpointSessionRole, HostnameAssignment, InputError,
    ManagedSession, ManagedSessionEvent, ManagedSessionLimitKind, ManagedSessionLimits,
    ManagedSessionRole, ManagedSessionRunError, RelayManagedInput, RoleAdapter, RoleState,
    SessionMaterial, StateFields, TrustLoadError, parse_endpoint_input, parse_relay_input,
};
pub use opaque_control_token::OpaqueControlTokenError;
pub use paths::{
    XdgPathError, default_config_path, default_endpoint_acme_state_dir,
    default_endpoint_identity_key_path, default_installation_binding_dir,
    default_management_session_dir, default_relay_acme_state_dir, default_relay_cert_path,
    default_relay_config_path, default_relay_identity_key_path, default_relay_key_path,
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
    RELAY_CERT_FILENAME, RELAY_KEY_FILENAME, RelayCertError, generate_self_signed_relay_certificate,
};
pub use relay_certificate::CertificateOwner;
pub use relay_identity::{ParseRelayIdentityError, RelayIdentity, read_relay_identity};
// Stable role-runtime seam used by the CLI/process adapter.
pub use relay_runtime::RelayRuntime;
pub use relay_transport_keys::{RelayTransportKeyError, RelayTransportKeys};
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
mod burst_diagnostic;
#[cfg(test)]
mod trace_runtime_tests;

mod visitor_capacity;
mod visitor_network;

pub use visitor_network::{ParseVisitorNetworkError, VisitorNetwork};
