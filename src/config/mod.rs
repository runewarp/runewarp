use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde::de::DeserializeOwned;

mod compact_item;
pub mod endpoint;
pub mod environment;
pub mod keys;
mod overrides;
pub(crate) mod peers;
pub use peers::EndpointPeers;
mod preparation;
pub mod relay;
mod reload;
mod service_item;
mod service_target;
mod tunnel_item;

use self::preparation::endpoint::{PreparedEndpointConfig, PreparedEndpointServiceConfig};
use self::preparation::relay::{PreparedRelayConfig, PreparedRelayTunnelConfig};
use self::preparation::{PreparedAcmeConfig, PreparedDirectory};
use crate::control_address::ControlAddress;
use crate::hostname::PublicHostnameMap;
use crate::relay_address::{MAX_ENDPOINT_RELAY_ADDRESSES, RelayAddress};
use crate::relay_identity::RelayIdentity;
use crate::tls_material::{
    TlsMaterialError, validate_ca_bundle, validate_leaf_tls_material, validate_relay_tls_material,
};
use crate::{
    EndpointIdentity, IdentityKey, IdentityKeyFileError, ProxyProtocolVersion,
    PublicHostnamePattern, RelayHostname, TrustedNetwork, XdgPathError,
};

pub use self::environment::{ConfigEnvironment, UnknownVariable};
pub use self::keys::{
    ConfigKey, ConfigRole, ENDPOINT_KEYS, ItemOption, ItemOptionKind, ItemTable, KeyGroup, KeyKind,
    RELAY_KEYS,
};
pub use self::overrides::{
    ConfigFlags, ConfigOverrideReport, CreatedIdentityKey, EnvironmentKey, ReplacedList,
};
pub use self::preparation::material::MaterialDirectoryError;
pub use self::preparation::relay::{RelayCertHostnameError, RelayRuntimeArgs, SelectedRelayConfig};
pub use self::reload::{
    ConfigReloadRejection, EndpointConfigSource, EndpointReloadCandidate, RelayConfigSource,
    RelayReloadCandidate,
};

pub use crate::trust::ControlTrust;

/// Whether config errors keep raw setting names and values (startup) or omit private peer
/// details (runtime config reload).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ConfigErrorDetail {
    #[default]
    Detailed,
    Redacted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlConfig {
    pub address: ControlAddress,
    pub trust: ControlTrust,
    /// Pinned Endpoint identity required when Control comes from a persisted installation binding.
    pub expected_identity: Option<EndpointIdentity>,
    /// Explicit installation-binding file path when configured via `installation-binding`.
    pub installation_binding: Option<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayIdentityConfig {
    pub key_path: PathBuf,
    pub identity: RelayIdentity,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum LogLevel {
    Off,
    Error,
    Warn,
    #[default]
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::Off)
    }
}

/// Runtime stderr log line encoding. `Text` is the human-readable default; `Json` writes one
/// JSON object per line with the same timestamp, level and message as the text envelope.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayConfig {
    pub hostname: RelayHostname,
    pub log_level: LogLevel,
    pub log_format: LogFormat,
    /// Optional OTLP span export; unset exports nothing.
    pub trace_export: Option<crate::TraceExportConfig>,
    pub certificate: RelayCertificateConfig,
    pub visitor_bind_addresses: Vec<SocketAddr>,
    pub tunnel_connection_bind_addresses: Vec<SocketAddr>,
    /// Per-entry bind metadata recording whether each Visitor listener came from the default.
    pub(crate) visitor_listener_targets: Vec<crate::listener_socket::ListenerBindTarget>,
    /// Per-entry bind metadata recording whether each Tunnel listener came from the default.
    pub(crate) tunnel_listener_targets: Vec<crate::listener_socket::ListenerBindTarget>,
    /// Optional probe-only TCP readiness listeners; empty keeps readiness listeners off.
    pub readiness_bind_addresses: Vec<SocketAddr>,
    /// Optional Prometheus scrape listeners; empty keeps metrics off.
    pub metrics_bind_addresses: Vec<SocketAddr>,
    /// Optional plaintext HTTP listeners that only redirect to HTTPS; empty keeps them off.
    pub http_redirect_bind_addresses: Vec<SocketAddr>,
    /// External HTTPS port written into redirect `Location` values; `443` is omitted.
    pub http_redirect_https_port: u16,
    pub graceful_shutdown_duration: std::time::Duration,
    pub visitor_proxy_protocol: Option<ProxyProtocolVersion>,
    pub visitor_proxy_trusted_networks: Vec<TrustedNetwork>,
    pub tunnels: Vec<RelayTunnelConfig>,
    /// The callers each entry of `tunnels` admits.
    pub(crate) callers: Vec<crate::relay::authorization::PeerPolicy>,
    pub control: Option<ControlConfig>,
    pub identity: Option<RelayIdentityConfig>,
    /// Where this Relay instance keeps its QUIC transport keys. Always the default data path: no
    /// config key, flag or variable sets it.
    pub transport_key_file: PathBuf,
    /// Prepared once during config validation from Control address presence.
    /// Startup and Authorization construction consume this instead of
    /// re-deriving Managed vs static from `control`.
    pub admission: crate::RelayAdmission,
    /// What flags and the environment changed, and any identity key created; logged at startup.
    pub overrides: ConfigOverrideReport,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayTunnelConfig {
    /// Control-owned continuity key in Managed mode; always `None` in static mode.
    pub id: Option<crate::TunnelId>,
    pub public_hostnames: Vec<PublicHostnamePattern>,
    pub authorized_endpoint_identities: Vec<EndpointIdentity>,
    /// Whether this Tunnel's Public hostnames get `308` redirects on the HTTP redirect listener.
    /// `false` answers them with the same empty `421` as an unknown hostname.
    pub http_redirect: bool,
    /// Optional Visitor source CIDR allowlist. `None` allows every source; `Some(vec![])` refuses
    /// every Visitor.
    pub visitor_networks: Option<Vec<crate::VisitorNetwork>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayCertificateConfig {
    Manual {
        cert_file: PathBuf,
        key_file: PathBuf,
    },
    Acme {
        /// ACME account contact. `None` registers the account without a contact.
        email: Option<String>,
        /// ACME directory URL; Let's Encrypt production unless configured.
        directory: String,
        /// PEM bundle trusted for the directory's TLS and the issued chain; system roots if unset.
        directory_ca_file: Option<PathBuf>,
        state_directory: PathBuf,
        state_directory_was_defaulted: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointConfig {
    /// Aggregate idle-credit and active-Visitor capacity across this Endpoint instance.
    pub max_visitor_streams: usize,
    /// Endpoint-instance-wide deadline for withdrawing every Tunnel connection during graceful
    /// shutdown. Zero makes graceful shutdown behave as fast shutdown.
    pub graceful_shutdown_duration: std::time::Duration,
    /// Optional Prometheus scrape listeners; empty keeps metrics off.
    pub metrics_bind_addresses: Vec<SocketAddr>,
    pub relay_addresses: Vec<RelayAddress>,
    pub relay_hostname: RelayHostname,
    pub relay_port: u16,
    pub log_level: LogLevel,
    pub log_format: LogFormat,
    /// Optional OTLP span export; unset exports nothing.
    pub trace_export: Option<crate::TraceExportConfig>,
    pub relay_trust: crate::trust::RelayTrust,
    pub identity_key: PathBuf,
    /// Services opted into Managed hostname assignment, separate from local Visitor routes.
    pub managed_services: std::collections::BTreeMap<String, ManagedServiceConfig>,
    pub services: Vec<ServiceConfig>,
    /// What this Endpoint offers peers and reaches on them.
    pub peers: peers::EndpointPeers,
    /// Optional Endpoint ACME settings for Terminate-mode Services.
    pub acme: Option<EndpointAcmeConfig>,
    pub control: Option<ControlConfig>,
    /// Prepared static-vs-managed outcome for Address-controller wiring.
    pub admission: crate::EndpointAdmission,
    /// What flags and the environment changed, and any identity key created; logged at startup.
    pub overrides: ConfigOverrideReport,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointAcmeConfig {
    /// ACME account contact. `None` registers the account without a contact.
    pub email: Option<String>,
    /// ACME directory URL; Let's Encrypt production unless configured.
    pub directory: String,
    /// PEM bundle trusted for the directory's TLS; system roots if unset.
    pub directory_ca_file: Option<PathBuf>,
    pub state_directory: PathBuf,
    pub state_directory_was_defaulted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceCertificateFiles {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
}

pub(crate) const MAX_ENDPOINT_SERVICES: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedServiceConfig {
    pub backend_address: String,
    pub tls_mode: EndpointTlsMode,
    pub certificate: Option<ServiceCertificateFiles>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceConfig {
    pub name: String,
    pub public_hostnames: Option<Vec<PublicHostnamePattern>>,
    pub backend_address: String,
    pub tls_mode: EndpointTlsMode,
    pub proxy_protocol: Option<ProxyProtocolVersion>,
    pub certificate: Option<ServiceCertificateFiles>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum EndpointTlsMode {
    #[default]
    Passthrough,
    Terminate,
}

struct ValidatedRequiredPublicHostnames {
    values: Vec<PublicHostnamePattern>,
    is_valid: bool,
}

struct ValidatedOptionalPublicHostnames {
    values: Option<Vec<PublicHostnamePattern>>,
    valid_hostnames: Vec<PublicHostnamePattern>,
    is_valid: bool,
}

struct ValidatedRelayTunnel {
    settings: Option<RelayTunnelConfig>,
    public_hostnames: Vec<PublicHostnamePattern>,
    authorized_endpoint_identities: Vec<EndpointIdentity>,
    callers: crate::relay::authorization::PeerPolicy,
    item_label: Option<String>,
}

struct ValidatedEndpointService {
    settings: Option<ServiceConfig>,
    public_hostnames: Vec<PublicHostnamePattern>,
    item_label: Option<String>,
}

struct ValidatedAcmeStateDirectory {
    path: PathBuf,
    was_defaulted: bool,
}

#[derive(Debug)]
pub enum ConfigFileError {
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    Parse {
        path: PathBuf,
        section: &'static str,
        source: Box<toml::de::Error>,
    },
    Validation {
        path: PathBuf,
        section: &'static str,
        messages: Vec<String>,
    },
}

impl fmt::Display for ConfigFileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read { path, .. } => {
                write!(formatter, "failed to read {}", path.display())
            }
            Self::Parse { path, section, .. } => write!(
                formatter,
                "failed to parse {section} config in {}",
                path.display()
            ),
            Self::Validation {
                path,
                section,
                messages,
            } => {
                write!(formatter, "invalid {section} config in {}:", path.display())?;
                for message in messages {
                    write!(formatter, "\n- {message}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for ConfigFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Read { source, .. } => Some(source),
            Self::Parse { source, .. } => Some(source.as_ref()),
            Self::Validation { .. } => None,
        }
    }
}

#[derive(Debug)]
pub enum RelayConfigResolutionError {
    XdgPath(XdgPathError),
    ConfigFile(ConfigFileError),
    /// Invalid flags and environment with no `relay.toml` selected.
    Validation {
        messages: Vec<String>,
    },
}

impl RelayConfigResolutionError {
    pub fn selected_config_path(&self) -> Option<&Path> {
        match self {
            Self::ConfigFile(ConfigFileError::Read { path, .. })
            | Self::ConfigFile(ConfigFileError::Parse { path, .. })
            | Self::ConfigFile(ConfigFileError::Validation { path, .. }) => Some(path.as_path()),
            Self::XdgPath(_) | Self::Validation { .. } => None,
        }
    }

    pub fn config_file_error(&self) -> Option<&ConfigFileError> {
        match self {
            Self::ConfigFile(error) => Some(error),
            Self::XdgPath(_) | Self::Validation { .. } => None,
        }
    }

    /// Validation messages, with or without a selected file.
    pub fn validation_messages(&self) -> Option<&[String]> {
        match self {
            Self::ConfigFile(ConfigFileError::Validation { messages, .. })
            | Self::Validation { messages } => Some(messages),
            Self::XdgPath(_)
            | Self::ConfigFile(ConfigFileError::Read { .. } | ConfigFileError::Parse { .. }) => {
                None
            }
        }
    }
}

impl fmt::Display for RelayConfigResolutionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::XdgPath(error) => write!(formatter, "{error}"),
            Self::ConfigFile(error) => write!(formatter, "{error}"),
            Self::Validation { messages } => {
                formatter.write_str("invalid relay config:")?;
                for message in messages {
                    write!(formatter, "\n- {message}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for RelayConfigResolutionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::XdgPath(error) => Some(error),
            Self::ConfigFile(error) => Some(error),
            Self::Validation { .. } => None,
        }
    }
}

pub fn load_relay_config(path: &Path) -> Result<RelayConfig, ConfigFileError> {
    let prepared = preparation::relay::prepare_relay_config_from_path(path)?;
    validate_prepared_relay_config(path, prepared)
}

pub fn resolve_relay_config_from_cli(
    config: Option<PathBuf>,
    runtime: RelayRuntimeArgs,
) -> Result<RelayConfig, RelayConfigResolutionError> {
    RelayConfigSource::from_cli(config, runtime)?.resolve()
}

/// Resolves `runtime` over the selected `relay.toml`, or over nothing when none is selected.
pub fn resolve_selected_relay_config(
    selected: SelectedRelayConfig,
    runtime: RelayRuntimeArgs,
) -> Result<RelayConfig, RelayConfigResolutionError> {
    let path = selected.path();
    let prepared = preparation::relay::prepare_relay_config_from_cli(path, runtime)
        .map_err(RelayConfigResolutionError::ConfigFile)?;
    validate_prepared_relay_config(path.unwrap_or_else(|| Path::new(".")), prepared).map_err(
        |error| match (path, error) {
            (None, ConfigFileError::Validation { messages, .. }) => {
                RelayConfigResolutionError::Validation { messages }
            }
            (_, error) => RelayConfigResolutionError::ConfigFile(error),
        },
    )
}

pub fn load_endpoint_config(path: &Path) -> Result<EndpointConfig, ConfigFileError> {
    let prepared = preparation::endpoint::prepare_endpoint_config_from_path(path)?;
    validate_prepared_endpoint_config(path, prepared)
}

pub fn resolve_relay_cert_file_from_config(
    path: &Path,
) -> Result<Option<PathBuf>, ConfigFileError> {
    preparation::relay::project_relay_cert_file(path)
}

pub fn resolve_relay_key_file_from_config(path: &Path) -> Result<Option<PathBuf>, ConfigFileError> {
    preparation::relay::project_relay_key_file(path)
}

pub fn resolve_relay_hostname_from_config(
    path: &Path,
) -> Result<Option<RelayHostname>, ConfigFileError> {
    preparation::relay::project_relay_hostname(path)
}

pub fn resolve_relay_cert_file(
    config: Option<PathBuf>,
    cert_file: Option<PathBuf>,
    environment: &ConfigEnvironment,
) -> Result<PathBuf, MaterialDirectoryError> {
    preparation::relay::resolve_relay_cert_file(config, cert_file, environment)
}

pub fn resolve_relay_key_file(
    config: Option<PathBuf>,
    key_file: Option<PathBuf>,
    environment: &ConfigEnvironment,
) -> Result<PathBuf, MaterialDirectoryError> {
    preparation::relay::resolve_relay_key_file(config, key_file, environment)
}

pub fn resolve_relay_cert_hostname(
    config: Option<PathBuf>,
    hostname: Option<String>,
    environment: &ConfigEnvironment,
) -> Result<RelayHostname, RelayCertHostnameError> {
    preparation::relay::resolve_relay_cert_hostname(config, hostname, environment)
}

pub fn resolve_endpoint_identity_key_path_from_config(
    path: &Path,
) -> Result<Option<PathBuf>, ConfigFileError> {
    preparation::endpoint::project_endpoint_identity_key_path(path)
}

pub fn resolve_endpoint_identity_key_path(
    config: Option<PathBuf>,
    key: Option<PathBuf>,
    environment: &ConfigEnvironment,
) -> Result<PathBuf, MaterialDirectoryError> {
    preparation::endpoint::resolve_endpoint_identity_key_path(config, key, environment)
}

/// `RUNEWARP_IDENTITY_KEY`, resolved against the working directory.
pub fn endpoint_identity_key_from_environment(environment: &ConfigEnvironment) -> Option<PathBuf> {
    preparation::endpoint::environment_identity_key(environment)
}

pub fn is_managed_endpoint_config(path: &Path) -> Result<bool, ConfigFileError> {
    preparation::endpoint::is_managed_endpoint_config(path)
}

pub fn is_managed_selected_endpoint_config(
    config: Option<PathBuf>,
    environment: &ConfigEnvironment,
) -> Result<bool, crate::config::endpoint::EndpointConfigResolutionError> {
    preparation::endpoint::is_managed_selected_endpoint_config(config, environment)
}

pub(crate) fn parse_trace_export_config(
    endpoint: Option<&str>,
    sample_ratio: Option<f64>,
) -> Result<Option<crate::TraceExportConfig>, String> {
    match (endpoint, sample_ratio) {
        (Some(endpoint), ratio) => crate::TraceExportConfig::new(endpoint, ratio).map(Some),
        (None, Some(_)) => Err("trace-sample-ratio requires otlp-traces-endpoint".to_owned()),
        (None, None) => Ok(None),
    }
}

pub(crate) fn load_config_document(
    path: &Path,
    section: &'static str,
) -> Result<toml::Table, ConfigFileError> {
    let contents = fs::read_to_string(path).map_err(|source| ConfigFileError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    toml::from_str::<toml::Table>(&contents).map_err(|source| ConfigFileError::Parse {
        path: path.to_path_buf(),
        section,
        source: Box::new(source),
    })
}

pub(crate) fn deserialize_document<T>(
    path: &Path,
    section: &'static str,
    document: &toml::Table,
) -> Result<T, ConfigFileError>
where
    T: DeserializeOwned,
{
    toml::Value::Table(document.clone())
        .try_into::<T>()
        .map_err(|source| ConfigFileError::Parse {
            path: path.to_path_buf(),
            section,
            source: Box::new(source),
        })
}

fn validate_prepared_relay_config(
    path: &Path,
    prepared: PreparedRelayConfig,
) -> Result<RelayConfig, ConfigFileError> {
    let PreparedRelayConfig {
        role,
        hostname,
        log_level,
        log_format,
        trace_export,
        visitor_listeners,
        tunnel_listeners,
        readiness_listeners,
        metrics_listeners,
        http_redirect_listeners,
        http_redirect_https_port,
        graceful_shutdown_duration,
        visitor_proxy_protocol,
        visitor_proxy_trusted_networks,
        manual_cert_present,
        acme_present,
        manual_cert_file,
        manual_key_file,
        acme,
        tunnels,
        tunnels_from_items,
        without_file,
        unknown_field_messages,
        control,
        ca_file,
        identity_key,
        identity_key_defaulted,
        create_missing_identity_key,
        transport_key_file,
        check_manual_tls_material,
        extra_messages,
        mut overrides,
        override_sources,
    } = prepared;
    let mut messages = unknown_field_messages;
    messages.extend(extra_messages);

    let managed = control.is_some();

    let hostname = match hostname {
        Some(hostname) => validate_relay_hostname_field("hostname", hostname, &mut messages),
        None if without_file => {
            messages.push(
                "--hostname or RUNEWARP_RELAY_HOSTNAME is required when no relay config is selected"
                    .to_owned(),
            );
            None
        }
        None => {
            messages.push("hostname is required".to_owned());
            None
        }
    };

    if manual_cert_present && acme_present {
        messages.push("[acme] and cert-file/key-file are mutually exclusive".to_owned());
    }
    let manual = if !acme_present {
        let cert_file = manual_cert_file.and_then(|file| file.into_option(&mut messages));
        let key_file = manual_key_file.and_then(|file| file.into_option(&mut messages));
        match (cert_file, key_file) {
            (Some(cert_file), Some(key_file)) if !check_manual_tls_material => {
                Some((cert_file, key_file))
            }
            (Some(cert_file), Some(key_file)) => validate_prepared_relay_manual_cert_settings(
                cert_file,
                key_file,
                hostname.as_ref(),
                &mut messages,
            ),
            _ => None,
        }
    } else {
        None
    };
    let acme = if acme_present && !manual_cert_present {
        acme.and_then(|acme| validate_prepared_acme_settings(acme, &mut messages))
    } else {
        None
    };
    let certificate = match acme_present {
        false => manual.map(|(cert_file, key_file)| RelayCertificateConfig::Manual {
            cert_file,
            key_file,
        }),
        true => acme.map(|acme| RelayCertificateConfig::Acme {
            email: acme.email,
            directory: acme.directory,
            directory_ca_file: acme.directory_ca_file,
            state_directory: acme.state_directory.path,
            state_directory_was_defaulted: acme.state_directory.was_defaulted,
        }),
    };

    let (visitor_bind_addresses, visitor_listener_targets) =
        validate_prepared_listener_addresses_field(
            "visitor-listeners",
            visitor_listeners,
            &mut messages,
        );
    let (tunnel_connection_bind_addresses, tunnel_listener_targets) =
        validate_prepared_listener_addresses_field(
            "tunnel-listeners",
            tunnel_listeners,
            &mut messages,
        );
    let readiness_bind_addresses = match readiness_listeners {
        Some(listeners) => {
            validate_socket_addresses_field("readiness-listeners", listeners, &mut messages)
        }
        None => Vec::new(),
    };
    let metrics_bind_addresses = match metrics_listeners {
        Some(listeners) => {
            validate_socket_addresses_field("metrics-listeners", listeners, &mut messages)
        }
        None => Vec::new(),
    };
    let http_redirect_enabled = http_redirect_listeners.is_some();
    let http_redirect_bind_addresses = match http_redirect_listeners {
        Some(listeners) => {
            validate_socket_addresses_field("http-redirect-listeners", listeners, &mut messages)
        }
        None => Vec::new(),
    };
    let http_redirect_https_port = match http_redirect_https_port {
        None => 443,
        Some(port) => {
            if !http_redirect_enabled {
                messages
                    .push("http-redirect-https-port requires http-redirect-listeners".to_owned());
            }
            match u16::try_from(port) {
                Ok(port) if port != 0 => port,
                _ => {
                    messages
                        .push("http-redirect-https-port must be between 1 and 65535".to_owned());
                    443
                }
            }
        }
    };
    let graceful_shutdown_duration = validate_duration_field(
        "graceful-shutdown-duration",
        graceful_shutdown_duration.as_str(),
        &mut messages,
    );
    let (proxy_key, trusted_key) = role.visitor_proxy_keys();
    let visitor_proxy_protocol = match visitor_proxy_protocol.as_deref() {
        None => None,
        Some("v2") => Some(ProxyProtocolVersion::V2),
        Some(_) => {
            messages.push(format!("{proxy_key} must be \"v2\""));
            None
        }
    };
    let trusted_networks_were_configured = visitor_proxy_trusted_networks.is_some();
    let visitor_proxy_trusted_networks = visitor_proxy_trusted_networks
        .unwrap_or_default()
        .into_iter()
        .filter_map(|network| match network.parse::<TrustedNetwork>() {
            Ok(network) => Some(network),
            Err(error) => {
                messages.push(format!(
                    "{trusted_key} contains invalid CIDR `{network}`: {error}"
                ));
                None
            }
        })
        .collect::<Vec<_>>();
    if visitor_proxy_protocol.is_some() && visitor_proxy_trusted_networks.is_empty() {
        messages.push(format!(
            "{trusted_key} must be non-empty when {proxy_key} = \"v2\""
        ));
    }
    if visitor_proxy_protocol.is_none() && trusted_networks_were_configured {
        messages.push(format!("{trusted_key} requires {proxy_key} = \"v2\""));
    }

    let mut callers = Vec::new();
    let validated_tunnels = if managed {
        // Name each `--tunnel` or `RUNEWARP_RELAY_TUNNELS` item, since no file holds it.
        for tunnel in &tunnels {
            if let Some(label) = &tunnel.item_label {
                messages.push(format!(
                    "{label}: Tunnels may not be configured in managed mode"
                ));
            }
        }
        if tunnels.iter().any(|tunnel| tunnel.item_label.is_none()) {
            messages.push("[[tunnel]] may not be configured in managed mode".to_owned());
        }
        Vec::new()
    } else {
        // Malformed `--tunnel` or `RUNEWARP_RELAY_TUNNELS` items already reported their errors.
        if tunnels.is_empty() && !tunnels_from_items {
            messages.push(if without_file {
                "--tunnel or RUNEWARP_RELAY_TUNNELS is required when no relay config is selected"
                    .to_owned()
            } else {
                "at least one [[tunnel]] entry is required".to_owned()
            });
        }
        let validated = tunnels
            .into_iter()
            .map(|tunnel| peers::validate_tunnel(tunnel, http_redirect_enabled, &mut messages))
            .collect::<Vec<_>>();
        validate_unique_endpoint_identities(&validated, &mut messages);
        if let Some(hostname) = hostname.as_ref() {
            validate_unique_relay_hostnames(hostname, &validated, &mut messages);
        }
        peers::validate_caller_total(&validated, &mut messages);
        callers = validated
            .iter()
            .filter(|tunnel| tunnel.settings.is_some())
            .map(|tunnel| tunnel.callers.clone())
            .collect();
        validated
            .into_iter()
            .filter_map(|tunnel| tunnel.settings)
            .collect::<Vec<_>>()
    };

    let mut identity_key_to_create = None;
    let identity = if managed {
        identity_key
            .and_then(|path| path.into_option(&mut messages))
            .and_then(|path| {
                if identity_key_defaulted && create_missing_identity_key && is_missing(&path) {
                    identity_key_to_create = Some(path);
                    return None;
                }
                let key = validate_identity_key_file("identity-key", &path, &mut messages)?;
                Some(RelayIdentityConfig {
                    identity: key.relay_identity(),
                    key_path: path,
                })
            })
    } else {
        if identity_key.is_some() {
            messages.push("identity-key may be set only in managed mode".to_owned());
        }
        None
    };

    // Loader rule 5: always validate ca-file when set, even in Static mode.
    let validated_trust = match ca_file {
        Some(ca_file) => {
            validate_ca_file_field("ca-file", ca_file, &mut messages).map(ControlTrust::CaFile)
        }
        None => Some(ControlTrust::System),
    };

    let control = if managed {
        let address = control
            .and_then(|address| validate_control_address_field("control", address, &mut messages));
        match (address, validated_trust) {
            (Some(address), Some(trust)) => Some(ControlConfig {
                address,
                trust,
                expected_identity: None,
                installation_binding: None,
            }),
            _ => None,
        }
    } else {
        None
    };

    let mut identity = identity;
    if messages.is_empty()
        && let Some(path) = identity_key_to_create
    {
        let created = crate::init_identity_key(&path)
            .map(|init| matches!(init, crate::IdentityKeyInit::Created(_)));
        match created.and_then(|created| Ok((created, IdentityKey::read(&path)?))) {
            Ok((created, key)) => {
                let relay_identity = key.relay_identity();
                // Another process may have created the key after the missing-path check.
                if created {
                    overrides.created_identity_key = Some(CreatedIdentityKey {
                        path: path.clone(),
                        identity: relay_identity.to_string(),
                    });
                }
                identity = Some(RelayIdentityConfig {
                    identity: relay_identity,
                    key_path: path,
                });
            }
            Err(error) => messages.push(format!(
                "identity-key could not be created at {}: {error}",
                path.display()
            )),
        }
    }

    let transport_key_file = transport_key_file.into_option(&mut messages);

    if messages.is_empty() {
        let admission = if managed {
            crate::RelayAdmission::Managed
        } else {
            crate::RelayAdmission::Static
        };
        Ok(RelayConfig {
            hostname: hostname.expect("validated hostname"),
            log_level,
            log_format,
            trace_export,
            certificate: certificate.expect("validated relay certificate settings"),
            visitor_bind_addresses,
            tunnel_connection_bind_addresses,
            visitor_listener_targets,
            tunnel_listener_targets,
            readiness_bind_addresses,
            metrics_bind_addresses,
            http_redirect_bind_addresses,
            http_redirect_https_port,
            graceful_shutdown_duration: graceful_shutdown_duration
                .expect("validated graceful-shutdown-duration"),
            visitor_proxy_protocol,
            visitor_proxy_trusted_networks,
            tunnels: validated_tunnels,
            callers,
            control,
            identity,
            transport_key_file: transport_key_file.expect("validated transport key path"),
            admission,
            overrides,
        })
    } else {
        overrides::annotate_messages(&mut messages, &override_sources);
        Err(ConfigFileError::Validation {
            path: path.to_path_buf(),
            section: "relay",
            messages,
        })
    }
}

pub(crate) fn validate_prepared_endpoint_config(
    path: &Path,
    prepared: PreparedEndpointConfig,
) -> Result<EndpointConfig, ConfigFileError> {
    let PreparedEndpointConfig {
        role,
        peers: prepared_peers,
        max_visitor_streams,
        graceful_shutdown_duration,
        metrics_listeners,
        relays,
        log_level,
        log_format,
        trace_export,
        ca_file,
        identity_key,
        services,
        mut overrides,
        override_sources,
        identity_key_defaulted,
        create_missing_identity_key,
        check_service_tls_material,
        acme_present,
        acme,
        unknown_field_messages,
        control,
        installation_binding,
        installation_binding_path,
        extra_messages,
        error_detail,
        ..
    } = prepared;
    let mut messages = unknown_field_messages;
    messages.extend(extra_messages);

    use crate::visitor_capacity::{MAX_VISITOR_CAPACITY, MIN_VISITOR_CAPACITY};
    if !(MIN_VISITOR_CAPACITY..=MAX_VISITOR_CAPACITY).contains(&max_visitor_streams) {
        messages.push(format!(
            "max-visitor-streams must be between {MIN_VISITOR_CAPACITY} and {MAX_VISITOR_CAPACITY}"
        ));
    }
    let graceful_shutdown_duration = validate_duration_field(
        "graceful-shutdown-duration",
        graceful_shutdown_duration.as_str(),
        &mut messages,
    );
    let metrics_bind_addresses = match metrics_listeners {
        Some(listeners) => {
            validate_socket_addresses_field("metrics-listeners", listeners, &mut messages)
        }
        None => Vec::new(),
    };

    let managed = control.is_some();

    let mut validated_relay_addresses = Vec::new();
    if managed {
        if let Some(relays) = relays {
            messages.push("relays and control are mutually exclusive".to_owned());
            for (index, relay_address) in relays.into_iter().enumerate() {
                let field = format!("relays[{index}]");
                let _ = validate_relay_address_field(&field, relay_address, &mut messages);
            }
        }
    } else {
        match relays {
            Some(relays) => {
                if relays.is_empty() {
                    messages.push("relays must not be empty".to_owned());
                } else if relays.len() > MAX_ENDPOINT_RELAY_ADDRESSES {
                    messages.push(format!(
                        "relays must contain at most {MAX_ENDPOINT_RELAY_ADDRESSES} entries in static mode"
                    ));
                }
                for (index, relay_address) in relays.into_iter().enumerate() {
                    let field = format!("relays[{index}]");
                    if let Some(relay_address) =
                        validate_relay_address_field(&field, relay_address, &mut messages)
                    {
                        validated_relay_addresses.push(relay_address);
                    }
                }
                validate_unique_relay_addresses(&validated_relay_addresses, &mut messages);
            }
            None => {
                messages.push("relays or control is required".to_owned());
            }
        }
    }

    let relay_trust = match ca_file {
        Some(ca_file) => validate_ca_file_field("ca-file", ca_file, &mut messages)
            .map(crate::trust::RelayTrust::CaFile),
        None => Some(crate::trust::RelayTrust::System),
    };
    let mut identity_key_to_create = None;
    let mut loaded_identity = None;
    let identity_key = identity_key.into_option(&mut messages).filter(|path| {
        if identity_key_defaulted && create_missing_identity_key && is_missing(path) {
            identity_key_to_create = Some(path.clone());
            return true;
        }
        match validate_identity_key_file("identity-key", path, &mut messages) {
            Some(key) => {
                loaded_identity = Some(key.endpoint_identity());
                true
            }
            None => false,
        }
    });
    if let (Some(binding), Some(actual)) = (installation_binding.as_ref(), loaded_identity.as_ref())
        && actual != &binding.endpoint_identity
    {
        let message = match error_detail {
            ConfigErrorDetail::Detailed => format!(
                "selected identity-key fingerprint {actual} does not match enrolled installation binding {} for {} (installation {}); select the bound key or recover the installation binding",
                binding.endpoint_identity, binding.origin, binding.installation_id
            ),
            ConfigErrorDetail::Redacted => {
                "selected identity-key fingerprint does not match the enrolled installation binding"
                    .to_owned()
            }
        };
        messages.push(message);
    }

    let catch_all_services = services
        .iter()
        .filter(
            |service| matches!(service.visitor_hostnames.as_deref(), Some([only]) if only == "*"),
        )
        .map(|service| service.item_label.clone())
        .collect::<Vec<_>>();
    let mut managed_services = Default::default();
    let (services, peers) = match prepared_peers {
        Some(prepared) => peers::validate(
            prepared,
            services,
            peers::PeerValidationOptions {
                managed,
                acme_present,
                check_service_tls_material,
                error_detail,
            },
            &mut managed_services,
            &mut messages,
        ),
        None => peers::validate_visitor_services_only(services, error_detail, &mut messages),
    };
    if let Err(error) = crate::managed_session::validate_hosted_service_inventory(
        managed_services.keys().map(String::as_str),
    ) {
        messages.push(error.to_string());
    }
    let validated_services = services
        .into_iter()
        .map(|service| {
            validate_prepared_endpoint_service(
                role,
                service,
                acme_present,
                check_service_tls_material,
                error_detail,
                &mut messages,
            )
        })
        .collect::<Vec<_>>();
    validate_endpoint_service_shapes(&catch_all_services, &mut messages);
    validate_unique_endpoint_service_hostnames(&validated_services, &mut messages);

    let acme_config = if acme_present {
        acme.and_then(|acme| validate_prepared_acme_settings(acme, &mut messages))
            .map(|acme| EndpointAcmeConfig {
                email: acme.email,
                directory: acme.directory,
                directory_ca_file: acme.directory_ca_file,
                state_directory: acme.state_directory.path,
                state_directory_was_defaulted: acme.state_directory.was_defaulted,
            })
    } else {
        None
    };

    let services = validated_services
        .into_iter()
        .filter_map(|service| service.settings)
        .collect::<Vec<_>>();

    let control_config = if managed {
        let address = control
            .and_then(|address| validate_control_address_field("control", address, &mut messages));
        let expected_identity = installation_binding
            .as_ref()
            .map(|binding| binding.endpoint_identity.clone());
        match (address, relay_trust.clone()) {
            (Some(address), Some(trust)) => Some(ControlConfig {
                address,
                trust: trust.into(),
                expected_identity,
                installation_binding: installation_binding_path,
            }),
            _ => None,
        }
    } else {
        None
    };

    if messages.is_empty()
        && let Some(path) = identity_key_to_create
    {
        match crate::init_identity_key(&path) {
            Ok(crate::IdentityKeyInit::Created(identity)) => {
                overrides.created_identity_key = Some(CreatedIdentityKey {
                    path,
                    identity: identity.to_string(),
                });
            }
            Ok(crate::IdentityKeyInit::Existing(_)) => {}
            Err(error) => messages.push(format!(
                "identity-key could not be created at {}: {error}",
                path.display()
            )),
        }
    }

    if messages.is_empty() {
        let (relay_hostname, relay_port) = match validated_relay_addresses.first() {
            Some(first) => (first.hostname().clone(), first.port()),
            None => {
                // Managed mode starts with an empty Relay-address assignment. These
                // single-target fields stay unused until addresses are applied.
                (
                    RelayHostname::try_from("unassigned.invalid")
                        .expect("literal hostname is valid by construction"),
                    crate::relay_address::DEFAULT_RELAY_PORT,
                )
            }
        };
        Ok(EndpointConfig {
            max_visitor_streams,
            graceful_shutdown_duration: graceful_shutdown_duration
                .expect("validated graceful-shutdown-duration"),
            metrics_bind_addresses,
            relay_addresses: validated_relay_addresses,
            relay_hostname,
            relay_port,
            log_level,
            log_format,
            trace_export,
            relay_trust: relay_trust.expect("validated ca-file / trust"),
            identity_key: identity_key.expect("validated identity-key"),
            services,
            managed_services,
            peers,
            acme: acme_config,
            control: control_config,
            admission: if managed {
                crate::EndpointAdmission::Managed
            } else {
                crate::EndpointAdmission::Static
            },
            overrides,
        })
    } else {
        overrides::annotate_messages(&mut messages, &override_sources);
        Err(ConfigFileError::Validation {
            path: path.to_path_buf(),
            section: "endpoint",
            messages,
        })
    }
}

fn validate_prepared_relay_manual_cert_settings(
    cert_file: PathBuf,
    key_file: PathBuf,
    relay_hostname: Option<&RelayHostname>,
    messages: &mut Vec<String>,
) -> Option<(PathBuf, PathBuf)> {
    let cert_file = validate_existing_file("cert-file", cert_file, messages);
    let key_file = validate_existing_file("key-file", key_file, messages);
    let (Some(cert_file), Some(key_file)) = (cert_file, key_file) else {
        return None;
    };
    if let Some(relay_hostname) = relay_hostname
        && let Err(error) =
            validate_relay_tls_material(&cert_file, &key_file, relay_hostname.as_str())
    {
        messages.push(format!("Relay TLS material is invalid: {error}"));
        return None;
    }
    Some((cert_file, key_file))
}

/// Validated `[acme]` settings shared by the Endpoint and the Relay.
struct ValidatedAcmeSettings {
    email: Option<String>,
    directory: String,
    directory_ca_file: Option<PathBuf>,
    state_directory: ValidatedAcmeStateDirectory,
}

/// Every `[acme]` key is optional for both roles. An absent email registers the ACME account
/// without a contact; an explicit empty string is rejected so a blank template value is not
/// mistaken for an intentional contactless account.
fn validate_prepared_acme_settings(
    acme: PreparedAcmeConfig,
    messages: &mut Vec<String>,
) -> Option<ValidatedAcmeSettings> {
    let initial_message_count = messages.len();
    if acme.email.as_deref() == Some("") {
        messages.push(
            "acme.email must not be empty; omit it to register the ACME account without a contact"
                .to_owned(),
        );
    }
    let directory = acme
        .directory
        .unwrap_or_else(|| crate::acme::DEFAULT_ACME_DIRECTORY.to_owned());
    if let Err(error) = crate::acme::validate_directory_url(&directory) {
        messages.push(format!("acme.directory {error}"));
    }
    let directory_ca_file = acme
        .directory_ca_file
        .map(|path| validate_ca_file_field("acme.directory-ca-file", path, messages));
    let state_directory =
        validate_prepared_acme_state_directory("acme.state-dir", acme.state_directory, messages);
    if messages.len() != initial_message_count {
        return None;
    }
    Some(ValidatedAcmeSettings {
        email: acme.email,
        directory,
        directory_ca_file: directory_ca_file.flatten(),
        state_directory: state_directory?,
    })
}

fn validate_prepared_acme_state_directory(
    field_name: &str,
    directory: PreparedDirectory,
    messages: &mut Vec<String>,
) -> Option<ValidatedAcmeStateDirectory> {
    match directory {
        PreparedDirectory::Explicit(path) => {
            validate_existing_directory_path(field_name, path, messages).map(|path| {
                ValidatedAcmeStateDirectory {
                    path,
                    was_defaulted: false,
                }
            })
        }
        PreparedDirectory::Defaulted(path) => {
            path.into_option(messages)
                .map(|path| ValidatedAcmeStateDirectory {
                    path,
                    was_defaulted: true,
                })
        }
    }
}

fn validate_ca_file_field(
    field_name: &str,
    path: PathBuf,
    messages: &mut Vec<String>,
) -> Option<PathBuf> {
    if path.as_os_str().is_empty() {
        messages.push(format!("{field_name} must not be empty"));
        return None;
    }
    match validate_ca_bundle(&path) {
        Ok(_) => Some(path),
        Err(TlsMaterialError::ReadFile { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            messages.push(format!("{field_name} file not found: {}", path.display()));
            None
        }
        Err(error) => {
            messages.push(format!("{field_name} is invalid: {error}"));
            None
        }
    }
}

fn validate_existing_file(
    field_name: &str,
    path: PathBuf,
    messages: &mut Vec<String>,
) -> Option<PathBuf> {
    if path.as_os_str().is_empty() {
        messages.push(format!("{field_name} must not be empty"));
        return None;
    }
    if !path.is_file() {
        messages.push(format!("{field_name} file not found: {}", path.display()));
        return None;
    }
    Some(path)
}

fn validate_existing_directory_path(
    field_name: &str,
    path: PathBuf,
    messages: &mut Vec<String>,
) -> Option<PathBuf> {
    if !path.is_dir() {
        messages.push(format!(
            "{field_name} directory not found: {}",
            path.display()
        ));
        return None;
    }
    Some(path)
}

fn validate_prepared_relay_tunnel(
    raw: PreparedRelayTunnelConfig,
    hostnames_required: bool,
    http_redirect_enabled: bool,
    messages: &mut Vec<String>,
) -> ValidatedRelayTunnel {
    let PreparedRelayTunnelConfig {
        visitor_hostnames,
        allow_hosts,
        allow_peers: _,
        http_redirect,
        visitor_networks,
        item_label,
    } = raw;
    let fields = ItemFields {
        table: "tunnel",
        item_label: item_label.as_deref(),
    };
    if http_redirect.is_some() && !http_redirect_enabled {
        messages.push(format!(
            "{} requires http-redirect-listeners",
            fields.field("http-redirect")
        ));
    }
    // `*` is checked before the hostname parser, which would call it a malformed wildcard.
    let hostnames_field = fields.field("visitor-hostnames");
    let (visitor_hostnames, star_hostname) = take_star(
        &hostnames_field,
        visitor_hostnames,
        "`*` grants nothing on the Relay; list the hostnames this Tunnel serves",
        messages,
    );
    let hostname_messages_start = messages.len();
    let mut public_hostnames = match visitor_hostnames {
        Some(hostnames) if star_hostname && hostnames.is_empty() => {
            ValidatedRequiredPublicHostnames {
                values: Vec::new(),
                is_valid: false,
            }
        }
        None if !hostnames_required => ValidatedRequiredPublicHostnames {
            values: Vec::new(),
            is_valid: true,
        },
        hostnames => validate_required_public_hostnames(&hostnames_field, hostnames, messages),
    };
    public_hostnames.is_valid &= !star_hostname;
    fields.hint_quoting(&mut messages[hostname_messages_start..]);

    let identities_field = fields.field("allow-hosts");
    let (allow_hosts, star_identity) = take_star(
        &identities_field,
        allow_hosts,
        "hosting identities must be explicit",
        messages,
    );
    let authorized_endpoint_identities = match allow_hosts {
        Some(identities) if star_identity => {
            if !identities.is_empty() {
                validate_endpoint_identity_list(&identities_field, identities, messages);
            }
            Vec::new()
        }
        Some(identities) => {
            validate_endpoint_identity_list(&identities_field, identities, messages)
        }
        None => {
            messages.push(format!("{identities_field} is required"));
            Vec::new()
        }
    };

    let visitor_networks_field = fields.field("visitor-networks");
    let mut visitor_networks_valid = true;
    let visitor_networks = visitor_networks.map(|networks| {
        let mut parsed = Vec::with_capacity(networks.len());
        for network in networks {
            match network.parse::<crate::VisitorNetwork>() {
                Ok(network) => parsed.push(network),
                Err(error) => {
                    visitor_networks_valid = false;
                    messages.push(format!(
                        "{visitor_networks_field} contains invalid CIDR `{network}`: {error}"
                    ));
                }
            }
        }
        parsed
    });

    let settings = if public_hostnames.is_valid
        && !authorized_endpoint_identities.is_empty()
        && visitor_networks_valid
    {
        Some(RelayTunnelConfig {
            id: None,
            public_hostnames: public_hostnames.values.clone(),
            authorized_endpoint_identities: authorized_endpoint_identities.clone(),
            http_redirect: http_redirect.unwrap_or(true),
            visitor_networks,
        })
    } else {
        None
    };

    ValidatedRelayTunnel {
        settings,
        public_hostnames: public_hostnames.values,
        authorized_endpoint_identities,
        callers: None,
        item_label,
    }
}

/// Removes every `*` entry from a Relay Tunnel list and reports it once with `reason`. A
/// Tunnel grants only what it names, so `*` is never a valid entry there. Returns the rest of
/// the list and whether `*` was found, which keeps the Tunnel invalid.
fn take_star(
    field_name: &str,
    entries: Option<Vec<String>>,
    reason: &str,
    messages: &mut Vec<String>,
) -> (Option<Vec<String>>, bool) {
    let Some(mut entries) = entries else {
        return (None, false);
    };
    let before = entries.len();
    entries.retain(|entry| entry != "*");
    let found = entries.len() != before;
    if found {
        messages.push(format!("{field_name} must not contain `*`: {reason}"));
    }
    (Some(entries), found)
}

fn validate_endpoint_identity_list(
    field_name: &str,
    endpoint_identities: Vec<String>,
    messages: &mut Vec<String>,
) -> Vec<EndpointIdentity> {
    if endpoint_identities.is_empty() {
        messages.push(format!("{field_name} must not be empty"));
        return Vec::new();
    }

    let expected_len = endpoint_identities.len();
    let parsed: Vec<EndpointIdentity> = endpoint_identities
        .into_iter()
        .filter_map(
            |endpoint_identity| match endpoint_identity.parse::<EndpointIdentity>() {
                Ok(endpoint_identity) => Some(endpoint_identity),
                Err(error) => {
                    messages.push(format!(
                        "{field_name} contains invalid identity `{endpoint_identity}`: {error}"
                    ));
                    None
                }
            },
        )
        .collect();
    if parsed.len() == expected_len {
        parsed
    } else {
        Vec::new()
    }
}

/// How messages name one table-array item's fields: `service[].key` for a TOML table, or
/// `LABEL: key` for a compact item, where the label names the flag or variable and the item,
/// such as `--service "ITEM"` or `RUNEWARP_RELAY_TUNNELS item "ITEM"`.
struct ItemFields<'a> {
    table: &'static str,
    item_label: Option<&'a str>,
}

impl ItemFields<'_> {
    fn field(&self, key: &str) -> String {
        match self.item_label {
            Some(label) => format!("{label}: {key}"),
            None => format!("{}[].{key}", self.table),
        }
    }

    /// A field named after another in the same message: `service[].key` or `key`.
    fn sibling(&self, key: &str) -> String {
        match self.item_label {
            Some(_) => key.to_owned(),
            None => format!("{}[].{key}", self.table),
        }
    }

    /// A message about the whole item, from a reason that reads after it.
    fn item_message(&self, file_message: &str, reason: &str) -> String {
        match self.item_label {
            Some(label) => format!("{label}: {reason}"),
            None => file_message.to_owned(),
        }
    }

    /// Appends the shell-quoting hint to hostname messages from a compact item, since an
    /// unquoted wildcard can reach the shell's globbing before Runewarp sees it.
    fn hint_quoting(&self, messages: &mut [String]) {
        if self.item_label.is_some() {
            for message in messages {
                message.push_str("; quote wildcard hostnames in the shell, e.g. '*.example.com'");
            }
        }
    }
}

fn validate_prepared_endpoint_service(
    role: ConfigRole,
    raw: PreparedEndpointServiceConfig,
    acme_present: bool,
    check_tls_material: bool,
    error_detail: ConfigErrorDetail,
    messages: &mut Vec<String>,
) -> ValidatedEndpointService {
    let fields = ItemFields {
        table: "service",
        item_label: raw.item_label.as_deref(),
    };
    let hostname_messages_start = messages.len();
    let public_hostnames = validate_service_visitor_hostnames(
        &fields.field("visitor-hostnames"),
        raw.visitor_hostnames,
        messages,
    );
    fields.hint_quoting(&mut messages[hostname_messages_start..]);
    let is_catch_all = public_hostnames.is_valid && public_hostnames.values.is_none();

    let target = match raw.backend {
        Some(backend) => match backend.parse_one() {
            Ok(address) => Some(address),
            Err(error) => {
                let message = match error_detail {
                    ConfigErrorDetail::Detailed => format!("{} {error}", fields.field("backend")),
                    ConfigErrorDetail::Redacted => {
                        format!("{} is invalid", fields.field("backend"))
                    }
                };
                messages.push(message);
                None
            }
        },
        None => {
            messages.push(format!("{} is required", fields.field("backend")));
            None
        }
    };
    let tls_mode = match raw.visitor_tls.as_deref() {
        None | Some("passthrough") => Some(EndpointTlsMode::Passthrough),
        Some("terminate") => Some(EndpointTlsMode::Terminate),
        Some(_) => {
            messages.push(format!(
                "{} must be \"passthrough\" or \"terminate\"",
                fields.field("visitor-tls")
            ));
            None
        }
    };
    let proxy_protocol = match raw.proxy_protocol.as_deref() {
        None => Some(None),
        Some("v2") => Some(Some(ProxyProtocolVersion::V2)),
        Some(_) => {
            messages.push(format!(
                "{} must be \"v2\"",
                fields.field(role.service_proxy_key())
            ));
            None
        }
    };

    // Terminating needs a certificate for each hostname, which a Catch-all cannot name.
    if tls_mode == Some(EndpointTlsMode::Terminate) && is_catch_all {
        messages.push(format!(
            "{} = \"terminate\" needs named visitor-hostnames: the Catch-all Service `*` passes TLS through",
            fields.field("visitor-tls")
        ));
    }
    let mut cert_valid = true;
    let mut certificate = None;

    match (raw.cert_file, raw.key_file) {
        (Some(_), None) | (None, Some(_)) => {
            messages.push(format!(
                "{} and {} must both be set or both omitted",
                fields.field("cert-file"),
                fields.sibling("key-file")
            ));
            cert_valid = false;
        }
        (Some(cert_file), Some(key_file)) => {
            if tls_mode != Some(EndpointTlsMode::Terminate) {
                messages.push(format!(
                    "{} and {} are allowed only with visitor-tls = \"terminate\"",
                    fields.field("cert-file"),
                    fields.sibling("key-file")
                ));
                cert_valid = false;
            } else {
                let cert_file =
                    validate_existing_file(&fields.field("cert-file"), cert_file, messages);
                let key_file =
                    validate_existing_file(&fields.field("key-file"), key_file, messages);
                match (cert_file, key_file) {
                    (Some(cert_file), Some(key_file)) if !check_tls_material => {
                        certificate = Some(ServiceCertificateFiles {
                            cert_file,
                            key_file,
                        });
                    }
                    (Some(cert_file), Some(key_file)) => {
                        if let Err(error) = validate_leaf_tls_material(
                            &cert_file,
                            &key_file,
                            &public_hostnames.valid_hostnames,
                        ) {
                            messages.push(fields.item_message(
                                &format!("Service TLS material is invalid: {error}"),
                                &format!("Service TLS material is invalid: {error}"),
                            ));
                            cert_valid = false;
                        } else {
                            certificate = Some(ServiceCertificateFiles {
                                cert_file,
                                key_file,
                            });
                        }
                    }
                    _ => {
                        cert_valid = false;
                    }
                }
            }
        }
        (None, None) if tls_mode == Some(EndpointTlsMode::Terminate) => {
            // ACME issues exact hostnames only, so a wildcard always needs its own files.
            if public_hostnames
                .valid_hostnames
                .iter()
                .any(PublicHostnamePattern::is_wildcard)
            {
                messages.push(fields.item_message(
                    crate::endpoint::WILDCARD_ACME_MESSAGE,
                    crate::endpoint::WILDCARD_ACME_REASON,
                ));
                cert_valid = false;
            } else if !acme_present {
                messages.push(fields.item_message(
                    crate::endpoint::MISSING_SERVICE_CERTIFICATE_MESSAGE,
                    crate::endpoint::MISSING_SERVICE_CERTIFICATE_REASON,
                ));
                cert_valid = false;
            }
        }
        (None, None) => {}
    }

    let valid_name = raw
        .name
        .filter(|name| crate::endpoint::peer::valid_name(name));
    let settings = match (valid_name, target, tls_mode, proxy_protocol) {
        (Some(name), Some(backend_address), Some(tls_mode), Some(proxy_protocol))
            if public_hostnames.is_valid && cert_valid =>
        {
            Some(ServiceConfig {
                name,
                public_hostnames: public_hostnames.values.clone(),
                backend_address,
                tls_mode,
                proxy_protocol,
                certificate,
            })
        }
        _ => None,
    };

    ValidatedEndpointService {
        settings,
        public_hostnames: public_hostnames.valid_hostnames,
        item_label: raw.item_label,
    }
}

fn validate_control_address_field(
    field_name: &str,
    address: String,
    messages: &mut Vec<String>,
) -> Option<ControlAddress> {
    match ControlAddress::parse(&address) {
        Ok(address) => Some(address),
        Err(error) => {
            messages.push(format!("{field_name} is invalid: {error}"));
            None
        }
    }
}

/// Whether nothing, not even a dangling symlink, exists at `path`.
fn is_missing(path: &Path) -> bool {
    !path.as_os_str().is_empty()
        && fs::symlink_metadata(path)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

/// Validate that `path` holds a readable identity key that satisfies the key contract.
fn validate_identity_key_file(
    field_name: &str,
    path: &Path,
    messages: &mut Vec<String>,
) -> Option<IdentityKey> {
    if path.as_os_str().is_empty() {
        messages.push(format!("{field_name} must not be empty"));
        return None;
    }
    match IdentityKey::read(path) {
        Ok(key) => Some(key),
        Err(IdentityKeyFileError::Read { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            messages.push(format!("{field_name} file not found: {}", path.display()));
            None
        }
        Err(error) => {
            messages.push(format!("{field_name} is invalid: {error}"));
            None
        }
    }
}

fn validate_relay_hostname_field(
    field_name: &str,
    hostname: String,
    messages: &mut Vec<String>,
) -> Option<RelayHostname> {
    match RelayHostname::try_from(hostname.as_str()) {
        Ok(hostname) => Some(hostname),
        Err(error) => {
            messages.push(format!("{field_name} is invalid: {error}"));
            None
        }
    }
}

fn validate_relay_address_field(
    field_name: &str,
    relay_address: String,
    messages: &mut Vec<String>,
) -> Option<RelayAddress> {
    match RelayAddress::parse(&relay_address) {
        Ok(relay_address) => Some(relay_address),
        Err(error) => {
            messages.push(format!("{field_name} is invalid: {error}"));
            None
        }
    }
}

fn validate_unique_relay_addresses(relay_addresses: &[RelayAddress], messages: &mut Vec<String>) {
    let mut seen = HashSet::new();
    for relay_address in relay_addresses {
        let rendered = format!(
            "{}:{}",
            relay_address.hostname().as_str(),
            relay_address.port()
        );
        if !seen.insert(rendered.clone()) {
            messages.push(format!(
                "relays contains duplicate Relay address `{rendered}`"
            ));
        }
    }
}

fn validate_prepared_listener_addresses_field(
    field_name: &str,
    entries: Vec<preparation::PreparedListenerAddress>,
    messages: &mut Vec<String>,
) -> (
    Vec<SocketAddr>,
    Vec<crate::listener_socket::ListenerBindTarget>,
) {
    if !(1..=8).contains(&entries.len()) {
        messages.push(format!(
            "{field_name} must contain 1 to 8 distinct addresses"
        ));
    }
    let mut parsed = Vec::with_capacity(entries.len());
    let mut targets = Vec::with_capacity(entries.len());
    for entry in entries {
        if let Some(address) = validate_socket_address_field(field_name, entry.address, messages) {
            parsed.push(address);
            targets.push(crate::listener_socket::ListenerBindTarget {
                address,
                implicit_default: entry.implicit_default,
            });
        }
    }
    if let Err(message) = validate_bind_addresses(field_name, &parsed)
        && !messages.contains(&message)
    {
        messages.push(message);
    }
    (parsed, targets)
}

fn validate_socket_addresses_field(
    field_name: &str,
    addresses: Vec<String>,
    messages: &mut Vec<String>,
) -> Vec<SocketAddr> {
    if !(1..=8).contains(&addresses.len()) {
        messages.push(format!(
            "{field_name} must contain 1 to 8 distinct addresses"
        ));
    }
    let parsed: Vec<_> = addresses
        .into_iter()
        .filter_map(|address| validate_socket_address_field(field_name, address, messages))
        .collect();
    if let Err(message) = validate_bind_addresses(field_name, &parsed)
        && !messages.contains(&message)
    {
        messages.push(message);
    }
    parsed
}

pub(crate) fn validate_bind_addresses(
    field_name: &str,
    addresses: &[SocketAddr],
) -> Result<(), String> {
    if !(1..=8).contains(&addresses.len()) {
        return Err(format!(
            "{field_name} must contain 1 to 8 distinct addresses"
        ));
    }
    for (index, address) in addresses.iter().enumerate() {
        if addresses[..index].contains(address) {
            return Err(format!(
                "{field_name} contains duplicate address `{address}`"
            ));
        }
    }
    Ok(())
}

fn validate_socket_address_field(
    field_name: &str,
    socket_address: String,
    messages: &mut Vec<String>,
) -> Option<SocketAddr> {
    match socket_address.parse::<SocketAddr>() {
        Ok(socket_address) => Some(socket_address),
        Err(_) => {
            messages.push(format!(
                "{field_name} is invalid: must be a literal socket address"
            ));
            None
        }
    }
}

fn validate_required_public_hostnames(
    field_name: &str,
    raw_hostnames: Option<Vec<String>>,
    messages: &mut Vec<String>,
) -> ValidatedRequiredPublicHostnames {
    match raw_hostnames {
        Some(hostnames) => validate_public_hostnames(field_name, hostnames, messages),
        None => {
            messages.push(format!("{field_name} is required"));
            ValidatedRequiredPublicHostnames {
                values: Vec::new(),
                is_valid: false,
            }
        }
    }
}

/// A Service's `visitor-hostnames`: named hostnames, or `["*"]` for the Catch-all Service,
/// which comes back as `values: None`. `*` is checked before the hostname parser, which would
/// call it a malformed wildcard.
fn validate_service_visitor_hostnames(
    field_name: &str,
    raw_hostnames: Option<Vec<String>>,
    messages: &mut Vec<String>,
) -> ValidatedOptionalPublicHostnames {
    let invalid = ValidatedOptionalPublicHostnames {
        values: None,
        valid_hostnames: Vec::new(),
        is_valid: false,
    };
    let Some(hostnames) = raw_hostnames else {
        messages.push(format!("{field_name} is required"));
        return invalid;
    };
    if hostnames.iter().any(|hostname| hostname == "*") {
        if hostnames.len() == 1 {
            return ValidatedOptionalPublicHostnames {
                is_valid: true,
                ..invalid
            };
        }
        messages.push(format!(
            "{field_name}: `*` must be the only visitor hostname; the Catch-all Service receives every hostname no other Service lists"
        ));
        return invalid;
    }
    let validated = validate_public_hostnames(field_name, hostnames, messages);
    ValidatedOptionalPublicHostnames {
        values: validated.is_valid.then(|| validated.values.clone()),
        valid_hostnames: validated.values,
        is_valid: validated.is_valid,
    }
}

fn validate_public_hostnames(
    field_name: &str,
    hostnames: Vec<String>,
    messages: &mut Vec<String>,
) -> ValidatedRequiredPublicHostnames {
    if hostnames.is_empty() {
        messages.push(format!("{field_name} must not be empty"));
        return ValidatedRequiredPublicHostnames {
            values: Vec::new(),
            is_valid: false,
        };
    }

    let mut validated = Vec::with_capacity(hostnames.len());
    let hostnames_len = hostnames.len();
    for hostname in hostnames {
        match PublicHostnamePattern::try_from(hostname.as_str()) {
            Ok(hostname) => validated.push(hostname),
            Err(error) => messages.push(format!(
                "{field_name} contains invalid hostname `{hostname}`: {error}"
            )),
        }
    }

    ValidatedRequiredPublicHostnames {
        is_valid: validated.len() == hostnames_len,
        values: validated,
    }
}

fn validate_unique_endpoint_identities(
    tunnels: &[ValidatedRelayTunnel],
    messages: &mut Vec<String>,
) {
    let mut seen = HashSet::new();
    for tunnel in tunnels {
        for identity in &tunnel.authorized_endpoint_identities {
            let identity = identity.to_string();
            if !seen.insert(identity.clone()) {
                messages.push(match &tunnel.item_label {
                    Some(label) => format!(
                        "{label}: identity {identity} is already authorized by another Tunnel"
                    ),
                    None => format!(
                        "authorized Endpoint identities must be unique across all Relay Tunnels: {identity}"
                    ),
                });
            }
        }
    }
}

fn validate_unique_relay_hostnames(
    relay_hostname: &RelayHostname,
    tunnels: &[ValidatedRelayTunnel],
    messages: &mut Vec<String>,
) {
    let mut seen = PublicHostnameMap::default();
    for tunnel in tunnels {
        for hostname in &tunnel.public_hostnames {
            let fields = ItemFields {
                table: "tunnel",
                item_label: tunnel.item_label.as_deref(),
            };
            if hostname.is_exactly(relay_hostname.as_str()) {
                messages.push(format!(
                    "{} must not include hostname `{relay_hostname}`",
                    fields.field("visitor-hostnames")
                ));
            }
            if seen.insert(hostname.clone(), ()).is_err() {
                messages.push(match &tunnel.item_label {
                    Some(label) => {
                        format!("{label}: hostname {hostname} is already used by another Tunnel")
                    }
                    None => {
                        format!("tunnel[].visitor-hostnames must be unique after normalization: {hostname}")
                    }
                });
            }
        }
    }
}

/// At most one Service may be the Catch-all Service (`visitor-hostnames = ["*"]`), which receives
/// every admitted hostname no named Service matches. `catch_all_services` holds the item label
/// of each Catch-all, or `None` for a `[[service]]` table; only the extra ones are reported.
fn validate_endpoint_service_shapes(
    catch_all_services: &[Option<String>],
    messages: &mut Vec<String>,
) {
    let mut table_reported = false;
    for item_label in catch_all_services.iter().skip(1) {
        match item_label {
            Some(label) => messages.push(format!(
                "{label}: `*` makes a second Catch-all Service; only one Service may use `*`"
            )),
            None if !table_reported => {
                table_reported = true;
                messages.push(
                    "service[].visitor-hostnames = [\"*\"] may appear on at most one [[service]] entry, the Catch-all Service"
                        .to_owned(),
                );
            }
            None => {}
        }
    }
}

fn validate_unique_endpoint_service_hostnames(
    services: &[ValidatedEndpointService],
    messages: &mut Vec<String>,
) {
    let mut seen = PublicHostnameMap::default();
    for service in services {
        for hostname in &service.public_hostnames {
            if seen.insert(hostname.clone(), ()).is_err() {
                messages.push(match &service.item_label {
                    Some(label) => {
                        format!("{label}: hostname {hostname} is already used by another Service")
                    }
                    None => format!(
                        "service[].visitor-hostnames must be unique after normalization: {hostname}"
                    ),
                });
            }
        }
    }
}

fn validate_duration_field(
    field_name: &str,
    value: &str,
    messages: &mut Vec<String>,
) -> Option<std::time::Duration> {
    match parse_duration(value) {
        Ok(duration) => Some(duration),
        Err(error) => {
            messages.push(format!("{field_name} is invalid: {error}"));
            None
        }
    }
}

fn parse_duration(value: &str) -> Result<std::time::Duration, String> {
    let (numeric, unit) = if let Some(stripped) = value.strip_suffix("ms") {
        (stripped, "ms")
    } else if let Some(stripped) = value.strip_suffix('s') {
        (stripped, "s")
    } else if let Some(stripped) = value.strip_suffix('m') {
        (stripped, "m")
    } else if let Some(stripped) = value.strip_suffix('h') {
        (stripped, "h")
    } else {
        return Err(
            "expected a non-negative duration like \"60s\", \"5m\", \"1h\", or \"250ms\""
                .to_string(),
        );
    };

    let quantity = numeric
        .parse::<u64>()
        .map_err(|_| format!("expected a non-negative integer before `{unit}`"))?;
    match unit {
        "ms" => Ok(std::time::Duration::from_millis(quantity)),
        "s" => Ok(std::time::Duration::from_secs(quantity)),
        "m" => Ok(std::time::Duration::from_secs(quantity.saturating_mul(60))),
        "h" => Ok(std::time::Duration::from_secs(
            quantity.saturating_mul(60 * 60),
        )),
        _ => unreachable!("validated duration suffix"),
    }
}

pub(crate) fn collect_relay_unknown_field_messages(
    role: ConfigRole,
    relay: &toml::Table,
) -> Vec<String> {
    let mut messages = Vec::new();
    let (proxy_key, trusted_key) = role.visitor_proxy_keys();

    push_unknown_table_fields(
        relay,
        &[
            "log-level",
            "log-format",
            "otlp-traces-endpoint",
            "trace-sample-ratio",
            "control",
            "ca-file",
            "hostname",
            "cert-file",
            "key-file",
            "identity-key",
            "visitor-listeners",
            "tunnel-listeners",
            "readiness-listeners",
            "metrics-listeners",
            "http-redirect-listeners",
            "http-redirect-https-port",
            "graceful-shutdown-duration",
            proxy_key,
            trusted_key,
            "acme",
            "tunnel",
        ],
        &mut messages,
    );

    if let Some(acme) = relay.get("acme").and_then(toml::Value::as_table) {
        push_unknown_table_fields(acme, ACME_FIELDS, &mut messages);
    }

    if let Some(tunnels) = relay.get("tunnel").and_then(toml::Value::as_array) {
        for tunnel in tunnels {
            if let Some(tunnel) = tunnel.as_table() {
                push_unknown_table_fields(tunnel, role.items().fields, &mut messages);
            }
        }
    }

    messages
}

pub(crate) fn collect_endpoint_unknown_field_messages(
    role: ConfigRole,
    endpoint: &toml::Table,
    error_detail: ConfigErrorDetail,
) -> Vec<String> {
    let mut messages = Vec::new();
    let endpoint = &peers::known_tables(role, endpoint, error_detail, &mut messages);

    push_unknown_table_fields_in(
        "endpoint config",
        endpoint,
        &[
            "log-level",
            "log-format",
            "otlp-traces-endpoint",
            "trace-sample-ratio",
            "control",
            "relays",
            "ca-file",
            "identity-key",
            "installation-binding",
            "max-visitor-streams",
            "graceful-shutdown-duration",
            "metrics-listeners",
            "acme",
            "service",
        ],
        error_detail,
        &mut messages,
    );

    if let Some(acme) = endpoint.get("acme").and_then(toml::Value::as_table) {
        push_unknown_table_fields_in("[acme]", acme, ACME_FIELDS, error_detail, &mut messages);
    }

    if let Some(services) = endpoint.get("service").and_then(toml::Value::as_array) {
        for service in services {
            if let Some(service) = service.as_table() {
                push_unknown_table_fields_in(
                    "[[service]]",
                    service,
                    role.items().fields,
                    error_detail,
                    &mut messages,
                );
            }
        }
    }

    messages
}

/// `[acme]` keys, shared by `relay.toml` and `config.toml`.
const ACME_FIELDS: &[&str] = &["email", "directory", "directory-ca-file", "state-dir"];

fn push_unknown_table_fields(
    table: &toml::Table,
    known_fields: &[&str],
    messages: &mut Vec<String>,
) {
    push_unknown_table_fields_in(
        "config",
        table,
        known_fields,
        ConfigErrorDetail::Detailed,
        messages,
    );
}

fn push_unknown_table_fields_in(
    scope: &str,
    table: &toml::Table,
    known_fields: &[&str],
    error_detail: ConfigErrorDetail,
    messages: &mut Vec<String>,
) {
    for field in table.keys() {
        if !known_fields.contains(&field.as_str()) {
            let message = match error_detail {
                ConfigErrorDetail::Detailed => format!("unknown field `{field}`"),
                ConfigErrorDetail::Redacted => format!("unknown field in {scope}"),
            };
            if error_detail == ConfigErrorDetail::Detailed || !messages.contains(&message) {
                messages.push(message);
            }
        }
    }
}

#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct RawAcmeConfig {
    pub(crate) email: Option<String>,
    pub(crate) directory: Option<String>,
    pub(crate) directory_ca_file: Option<PathBuf>,
    pub(crate) state_dir: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct RawRelayConfig {
    pub(crate) log_level: Option<LogLevel>,
    pub(crate) log_format: Option<LogFormat>,
    pub(crate) otlp_traces_endpoint: Option<String>,
    pub(crate) trace_sample_ratio: Option<f64>,
    pub(crate) control: Option<String>,
    pub(crate) ca_file: Option<PathBuf>,
    pub(crate) hostname: Option<String>,
    pub(crate) cert_file: Option<PathBuf>,
    pub(crate) key_file: Option<PathBuf>,
    pub(crate) identity_key: Option<PathBuf>,
    pub(crate) acme: Option<RawAcmeConfig>,
    pub(crate) visitor_listeners: Option<Vec<String>>,
    pub(crate) tunnel_listeners: Option<Vec<String>>,
    pub(crate) readiness_listeners: Option<Vec<String>>,
    pub(crate) metrics_listeners: Option<Vec<String>>,
    pub(crate) http_redirect_listeners: Option<Vec<String>>,
    /// Wide enough to report `0`, negative and oversized values as validation messages.
    pub(crate) http_redirect_https_port: Option<i64>,
    pub(crate) graceful_shutdown_duration: Option<String>,
    #[serde(rename = "visitor-tcp-proxy-protocol")]
    pub(crate) visitor_proxy_protocol: Option<String>,
    #[serde(rename = "visitor-tcp-proxy-trusted-networks")]
    pub(crate) visitor_proxy_trusted_networks: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) tunnel: Vec<RawRelayTunnelConfig>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct RawRelayTunnelConfig {
    pub(crate) visitor_hostnames: Option<Vec<String>>,
    pub(crate) allow_hosts: Option<Vec<String>>,
    pub(crate) allow_peers: Option<Vec<String>>,
    pub(crate) http_redirect: Option<bool>,
    pub(crate) visitor_networks: Option<Vec<String>>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct RawEndpointConfig {
    pub(crate) log_level: Option<LogLevel>,
    pub(crate) log_format: Option<LogFormat>,
    pub(crate) otlp_traces_endpoint: Option<String>,
    pub(crate) trace_sample_ratio: Option<f64>,
    pub(crate) control: Option<String>,
    pub(crate) relays: Option<Vec<String>>,
    pub(crate) ca_file: Option<PathBuf>,
    pub(crate) identity_key: Option<PathBuf>,
    pub(crate) installation_binding: Option<PathBuf>,
    pub(crate) max_visitor_streams: Option<usize>,
    pub(crate) graceful_shutdown_duration: Option<String>,
    pub(crate) metrics_listeners: Option<Vec<String>>,
    pub(crate) acme: Option<RawAcmeConfig>,
    #[serde(default)]
    pub(crate) service: Vec<RawServiceConfig>,
    #[serde(default)]
    pub(crate) forward: Vec<peers::RawForwardConfig>,
    #[serde(default)]
    pub(crate) peers: std::collections::BTreeMap<String, String>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct RawServiceConfig {
    #[serde(default)]
    pub(crate) managed_hostnames: bool,
    pub(crate) visitor_hostnames: Option<Vec<String>>,
    pub(crate) backend: Option<RawUrls>,
    pub(crate) name: Option<String>,
    pub(crate) allow_peers: Option<Vec<String>>,
    pub(crate) visitor_tls: Option<String>,
    #[serde(rename = "visitor-tcp-proxy-protocol")]
    pub(crate) proxy_protocol: Option<String>,
    pub(crate) cert_file: Option<PathBuf>,
    pub(crate) key_file: Option<PathBuf>,
}

/// Backend or listen URLs as written: one or a list.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(untagged, expecting = "expected a URL or a list of URLs")]
pub(crate) enum RawUrls {
    One(String),
    Many(Vec<String>),
}

impl RawUrls {
    /// A lone `tcp://` target's `HOST:PORT`.
    fn parse_one(&self) -> Result<String, String> {
        match self {
            Self::One(url) => service_target::parse_service_target(url),
            Self::Many(_) => Err("must be one URL".to_owned()),
        }
    }

    pub(crate) fn all(&self) -> &[String] {
        match self {
            Self::One(url) => std::slice::from_ref(url),
            Self::Many(urls) => urls,
        }
    }
}

#[cfg(test)]
mod tests {

    use std::time::Duration;

    use super::parse_duration;

    #[test]
    fn parses_human_duration_strings() {
        assert_eq!(parse_duration("0s").unwrap(), Duration::from_secs(0));
        assert_eq!(parse_duration("60s").unwrap(), Duration::from_secs(60));
        assert_eq!(parse_duration("5m").unwrap(), Duration::from_secs(300));
        assert_eq!(parse_duration("250ms").unwrap(), Duration::from_millis(250));
    }

    #[test]
    fn rejects_invalid_duration_strings() {
        assert!(parse_duration("60").is_err());
        assert!(parse_duration("-1s").is_err());
        assert!(parse_duration("abc").is_err());
    }
}
