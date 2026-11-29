use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde::de::DeserializeOwned;

pub mod endpoint;
mod preparation;
pub mod relay;

use self::preparation::PreparedDirectory;
use self::preparation::control::PreparedControlTrust;
use self::preparation::endpoint::{
    PreparedEndpointAcmeConfig, PreparedEndpointConfig, PreparedEndpointServiceConfig,
    PreparedEndpointTlsMode, PreparedEndpointTrust,
};
use self::preparation::relay::{
    PreparedRelayAcmeConfig, PreparedRelayConfig, PreparedRelayTunnelConfig,
};
use crate::control_address::ControlAddress;
use crate::relay_address::{MAX_ENDPOINT_RELAY_ADDRESSES, RelayAddress};
use crate::relay_identity::RelayIdentity;
use crate::tls_material::{RELAY_CERT_FILENAME, RELAY_KEY_FILENAME, validate_relay_tls_material};
use crate::{
    EndpointIdentity, IdentityKey, IdentityKeyFileError, ProxyProtocolVersion, PublicHostname,
    RELAY_CA_FILENAME, RelayHostname, TrustedNetwork, XdgPathError,
};

pub use self::preparation::material::MaterialDirectoryError;
pub use self::preparation::relay::{RelayCertHostnameError, RelayRuntimeArgs};

pub const RELAY_HOSTNAME_ENV_VAR: &str = "RUNEWARP_SERVER_HOSTNAME";

pub use crate::trust::ControlTrust;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlConfig {
    pub address: ControlAddress,
    pub trust: ControlTrust,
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

/// Top-level logging and trace export keys shared by every role.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct GlobalLogConfig {
    pub(crate) level: LogLevel,
    pub(crate) format: LogFormat,
    pub(crate) trace_export: Option<crate::TraceExportConfig>,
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
    pub readiness_bind_address: Option<SocketAddr>,
    /// Optional Prometheus scrape listener; unset keeps metrics off.
    pub metrics_bind_address: Option<SocketAddr>,
    pub graceful_shutdown_duration: std::time::Duration,
    pub visitor_proxy_protocol: Option<ProxyProtocolVersion>,
    pub visitor_proxy_trusted_networks: Vec<TrustedNetwork>,
    pub tunnels: Vec<RelayTunnelConfig>,
    pub control: Option<ControlConfig>,
    pub identity: Option<RelayIdentityConfig>,
    /// Prepared once during config validation from Control address presence.
    /// Startup and Authorization construction consume this instead of
    /// re-deriving Managed vs static from `control`.
    pub admission: crate::RelayAdmission,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayTunnelConfig {
    /// Control-owned continuity key in Managed mode; always `None` in static mode.
    pub id: Option<crate::TunnelId>,
    pub public_hostnames: Vec<PublicHostname>,
    pub authorized_endpoint_identities: Vec<EndpointIdentity>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayCertificateConfig {
    Manual {
        directory: PathBuf,
    },
    Acme {
        email: String,
        state_directory: PathBuf,
        state_directory_was_defaulted: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointConfig {
    /// Aggregate idle-credit and active-Visitor capacity across this Client instance.
    pub max_visitor_streams: usize,
    /// Client-instance-wide deadline for withdrawing every Tunnel connection during graceful
    /// shutdown. Zero makes graceful shutdown behave as fast shutdown.
    pub graceful_shutdown_duration: std::time::Duration,
    /// Optional Prometheus scrape listener; unset keeps metrics off.
    pub metrics_bind_address: Option<SocketAddr>,
    pub relay_addresses: Vec<RelayAddress>,
    pub relay_hostname: RelayHostname,
    pub relay_port: u16,
    pub log_level: LogLevel,
    pub log_format: LogFormat,
    /// Optional OTLP span export; unset exports nothing.
    pub trace_export: Option<crate::TraceExportConfig>,
    pub relay_trust: crate::trust::RelayTrust,
    pub identity_key: PathBuf,
    pub services: Vec<ServiceConfig>,
    pub service_cert_config: Option<ServiceCertConfig>,
    pub control: Option<ControlConfig>,
    /// Prepared static-vs-managed outcome for Address-controller wiring.
    pub admission: crate::EndpointAdmission,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServiceCertConfig {
    Manual {
        directory: PathBuf,
    },
    Acme {
        email: String,
        state_directory: PathBuf,
        state_directory_was_defaulted: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceConfig {
    pub public_hostnames: Option<Vec<PublicHostname>>,
    pub backend_address: String,
    pub tls_mode: EndpointTlsMode,
    pub proxy_protocol: Option<ProxyProtocolVersion>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum EndpointTlsMode {
    #[default]
    Passthrough,
    Terminate,
}

struct ValidatedRequiredPublicHostnames {
    values: Vec<PublicHostname>,
    is_valid: bool,
}

struct ValidatedOptionalPublicHostnames {
    values: Option<Vec<PublicHostname>>,
    valid_hostnames: Vec<PublicHostname>,
    is_valid: bool,
}

struct ValidatedRelayTunnel {
    settings: Option<RelayTunnelConfig>,
    public_hostnames: Vec<PublicHostname>,
    authorized_endpoint_identities: Vec<EndpointIdentity>,
}

struct ValidatedEndpointService {
    settings: Option<ServiceConfig>,
    public_hostnames: Vec<PublicHostname>,
    parsed_tls_mode: Option<EndpointTlsMode>,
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
                "failed to parse [{section}] in {}",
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
}

impl RelayConfigResolutionError {
    pub fn selected_config_path(&self) -> Option<&Path> {
        match self {
            Self::ConfigFile(ConfigFileError::Read { path, .. })
            | Self::ConfigFile(ConfigFileError::Parse { path, .. })
            | Self::ConfigFile(ConfigFileError::Validation { path, .. }) => Some(path.as_path()),
            Self::XdgPath(_) => None,
        }
    }

    pub fn config_file_error(&self) -> Option<&ConfigFileError> {
        match self {
            Self::ConfigFile(error) => Some(error),
            Self::XdgPath(_) => None,
        }
    }
}

impl fmt::Display for RelayConfigResolutionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::XdgPath(error) => write!(formatter, "{error}"),
            Self::ConfigFile(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for RelayConfigResolutionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::XdgPath(error) => Some(error),
            Self::ConfigFile(error) => Some(error),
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
    let config_path = preparation::relay::select_relay_config_path(config)
        .map_err(RelayConfigResolutionError::XdgPath)?;
    let prepared = preparation::relay::prepare_relay_config_from_cli(&config_path, runtime)
        .map_err(RelayConfigResolutionError::ConfigFile)?;
    validate_prepared_relay_config(&config_path, prepared)
        .map_err(RelayConfigResolutionError::ConfigFile)
}

pub fn load_endpoint_config(path: &Path) -> Result<EndpointConfig, ConfigFileError> {
    let prepared = preparation::endpoint::prepare_endpoint_config_from_path(path)?;
    validate_prepared_endpoint_config(path, prepared)
}

pub fn resolve_relay_cert_material_dir_from_config(
    path: &Path,
) -> Result<Option<PathBuf>, ConfigFileError> {
    preparation::relay::project_relay_cert_material_dir(path)
}

pub fn resolve_relay_hostname_from_config(
    path: &Path,
) -> Result<Option<RelayHostname>, ConfigFileError> {
    preparation::relay::project_relay_hostname(path)
}

pub fn resolve_relay_hostname_runtime_override(hostname: Option<String>) -> Option<String> {
    preparation::relay::resolve_relay_hostname_runtime_override(hostname)
}

pub fn resolve_relay_cert_material_dir(
    config: Option<PathBuf>,
    directory: Option<PathBuf>,
) -> Result<PathBuf, MaterialDirectoryError> {
    preparation::relay::resolve_relay_cert_material_dir(config, directory)
}

pub fn resolve_relay_cert_hostname(
    config: Option<PathBuf>,
    hostname: Option<String>,
) -> Result<String, RelayCertHostnameError> {
    preparation::relay::resolve_relay_cert_hostname(config, hostname)
}

pub fn resolve_service_cert_material_dir_from_config(
    path: &Path,
) -> Result<Option<PathBuf>, ConfigFileError> {
    preparation::endpoint::project_service_cert_material_dir(path)
}

/// Returns the deduplicated, normalized list of `public-hostnames` from every
/// `[[client.services]]` entry whose `tls-mode` is `"terminate"`. Returns
/// `None` when no `[client]` section exists in the config file.
pub fn resolve_terminating_hostnames_from_config(
    path: &Path,
) -> Result<Option<Vec<PublicHostname>>, ConfigFileError> {
    preparation::endpoint::project_terminating_hostnames(path)
}

pub fn resolve_endpoint_identity_key_path_from_config(
    path: &Path,
) -> Result<Option<PathBuf>, ConfigFileError> {
    preparation::endpoint::project_endpoint_identity_key_path(path)
}

pub fn resolve_endpoint_identity_key_path(
    config: Option<PathBuf>,
    directory: Option<PathBuf>,
) -> Result<PathBuf, MaterialDirectoryError> {
    preparation::endpoint::resolve_endpoint_identity_key_path(config, directory)
}

pub fn resolve_service_cert_material_dir(
    config: Option<PathBuf>,
    directory: Option<PathBuf>,
) -> Result<PathBuf, MaterialDirectoryError> {
    preparation::endpoint::resolve_service_cert_material_dir(config, directory)
}

pub(crate) fn load_optional_selected_section_value(
    path: &Path,
    section: &'static str,
) -> Result<Option<toml::Value>, ConfigFileError> {
    let document = load_config_document(path, section)?;
    Ok(document.get(section).cloned())
}

pub(crate) fn load_global_log_config_from_path(
    path: &Path,
) -> Result<GlobalLogConfig, ConfigFileError> {
    let document = load_config_document(path, "config")?;
    let raw = document
        .try_into::<RawGlobalConfig>()
        .map_err(|source| ConfigFileError::Parse {
            path: path.to_path_buf(),
            section: "config",
            source: Box::new(source),
        })?;
    let trace_export = match (raw.otlp_traces_endpoint, raw.trace_sample_ratio) {
        (Some(endpoint), ratio) => Some(crate::TraceExportConfig::new(&endpoint, ratio)),
        (None, Some(_)) => Some(Err(
            "trace-sample-ratio requires otlp-traces-endpoint".to_owned()
        )),
        (None, None) => None,
    }
    .transpose()
    .map_err(|message| ConfigFileError::Validation {
        path: path.to_path_buf(),
        section: "top-level",
        messages: vec![message],
    })?;
    Ok(GlobalLogConfig {
        level: raw.log_level.unwrap_or_default(),
        format: raw.log_format.unwrap_or_default(),
        trace_export,
    })
}

fn load_config_document(
    path: &Path,
    section: &'static str,
) -> Result<toml::Value, ConfigFileError> {
    let contents = fs::read_to_string(path).map_err(|source| ConfigFileError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    let document =
        toml::from_str::<toml::Value>(&contents).map_err(|source| ConfigFileError::Parse {
            path: path.to_path_buf(),
            section,
            source: Box::new(source),
        })?;
    Ok(document)
}

pub(crate) fn deserialize_selected_section<T>(
    path: &Path,
    section: &'static str,
    section_value: &toml::Value,
) -> Result<T, ConfigFileError>
where
    T: DeserializeOwned,
{
    section_value
        .clone()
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
        hostname,
        log_level,
        log_format,
        trace_export,
        visitor_bind_address,
        visitor_bind_addresses,
        tunnel_bind_address,
        tunnel_bind_addresses,
        readiness_bind_address,
        metrics_bind_address,
        graceful_shutdown_duration,
        visitor_proxy_protocol,
        visitor_proxy_trusted_networks,
        manual_cert_present,
        acme_present,
        manual_certificate_directory,
        acme,
        tunnels,
        unknown_field_messages,
        control,
        identity_key,
    } = prepared;
    let mut messages = unknown_field_messages;
    messages.extend(control.unknown_field_messages);

    let managed = control.address.is_some();
    if control.section_present && control.address.is_none() {
        messages.push("control.address is required".to_owned());
    }

    let hostname = match hostname {
        Some(hostname) => validate_relay_hostname_field("server.hostname", hostname, &mut messages),
        None => {
            messages.push("server.hostname is required".to_owned());
            None
        }
    };

    if manual_cert_present && acme_present {
        messages.push("[server.acme] and server.cert-dir are mutually exclusive".to_owned());
    }
    let manual = if !acme_present {
        manual_certificate_directory
            .and_then(|directory| directory.into_option(&mut messages))
            .and_then(|directory| {
                validate_prepared_relay_manual_cert_settings(
                    directory,
                    hostname.as_ref(),
                    &mut messages,
                )
            })
    } else {
        None
    };
    let acme = if acme_present && !manual_cert_present {
        acme.and_then(|acme| validate_prepared_relay_acme_settings(acme, &mut messages))
    } else {
        None
    };
    let certificate = match acme_present {
        false => manual.map(|directory| RelayCertificateConfig::Manual { directory }),
        true => acme.map(|(email, state_directory)| RelayCertificateConfig::Acme {
            email,
            state_directory: state_directory.path,
            state_directory_was_defaulted: state_directory.was_defaulted,
        }),
    };

    let visitor_bind_addresses = validate_relay_bind_address_pair(
        "server.public-bind-address",
        visitor_bind_address,
        visitor_bind_addresses,
        &mut messages,
    );
    let tunnel_connection_bind_addresses = validate_relay_bind_address_pair(
        "server.tunnel-bind-address",
        tunnel_bind_address,
        tunnel_bind_addresses,
        &mut messages,
    );
    let readiness_bind_address = readiness_bind_address.and_then(|address| {
        validate_socket_address_field("server.readiness-bind-address", address, &mut messages)
    });
    let metrics_bind_address = metrics_bind_address.and_then(|address| {
        validate_socket_address_field("server.metrics-bind-address", address, &mut messages)
    });
    let graceful_shutdown_duration = validate_duration_field(
        "server.graceful-shutdown-duration",
        graceful_shutdown_duration.as_str(),
        &mut messages,
    );
    let visitor_proxy_protocol = match visitor_proxy_protocol.as_deref() {
        None => None,
        Some("v2") => Some(ProxyProtocolVersion::V2),
        Some(_) => {
            messages.push("server.visitor-proxy-protocol must be \"v2\"".to_owned());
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
                messages.push(format!("server.visitor-proxy-trusted-networks contains invalid CIDR `{network}`: {error}"));
                None
            }
        })
        .collect::<Vec<_>>();
    if visitor_proxy_protocol.is_some() && visitor_proxy_trusted_networks.is_empty() {
        messages.push("server.visitor-proxy-trusted-networks must be non-empty when visitor-proxy-protocol = \"v2\"".to_owned());
    }
    if visitor_proxy_protocol.is_none() && trusted_networks_were_configured {
        messages.push(
            "server.visitor-proxy-trusted-networks requires visitor-proxy-protocol = \"v2\""
                .to_owned(),
        );
    }

    let validated_tunnels = if managed {
        if !tunnels.is_empty() {
            messages.push("[[server.tunnels]] may not be configured in managed mode".to_owned());
        }
        Vec::new()
    } else {
        if tunnels.is_empty() {
            messages.push("at least one [[server.tunnels]] entry is required".to_owned());
        }
        let validated = tunnels
            .into_iter()
            .map(|tunnel| validate_prepared_relay_tunnel(tunnel, &mut messages))
            .collect::<Vec<_>>();
        validate_unique_endpoint_identities(&validated, &mut messages);
        if let Some(hostname) = hostname.as_ref() {
            validate_unique_relay_hostnames(hostname, &validated, &mut messages);
        }
        validated
            .into_iter()
            .filter_map(|tunnel| tunnel.settings)
            .collect::<Vec<_>>()
    };

    let identity = if managed {
        identity_key
            .and_then(|path| path.into_option(&mut messages))
            .and_then(|path| {
                let key = validate_identity_key_file("server.identity-key", &path, &mut messages)?;
                Some(RelayIdentityConfig {
                    identity: key.relay_identity(),
                    key_path: path,
                })
            })
    } else {
        if identity_key.is_some() {
            messages.push("server.identity-key may be set only in managed mode".to_owned());
        }
        None
    };

    let control = if managed {
        let address = control.address.and_then(|address| {
            validate_control_address_field("control.address", address, &mut messages)
        });
        let trust = validate_prepared_control_trust(control.trust, &mut messages);
        match (address, trust) {
            (Some(address), Some(trust)) => Some(ControlConfig { address, trust }),
            _ => None,
        }
    } else {
        None
    };

    if messages.is_empty() {
        let admission = if managed {
            crate::RelayAdmission::Managed
        } else {
            crate::RelayAdmission::Static
        };
        Ok(RelayConfig {
            hostname: hostname.expect("validated server.hostname"),
            log_level,
            log_format,
            trace_export,
            certificate: certificate.expect("validated server certificate settings"),
            visitor_bind_addresses,
            tunnel_connection_bind_addresses,
            readiness_bind_address,
            metrics_bind_address,
            graceful_shutdown_duration: graceful_shutdown_duration
                .expect("validated server.graceful-shutdown-duration"),
            visitor_proxy_protocol,
            visitor_proxy_trusted_networks,
            tunnels: validated_tunnels,
            control,
            identity,
            admission,
        })
    } else {
        Err(ConfigFileError::Validation {
            path: path.to_path_buf(),
            section: "server",
            messages,
        })
    }
}

pub(crate) fn validate_prepared_endpoint_config(
    path: &Path,
    prepared: PreparedEndpointConfig,
) -> Result<EndpointConfig, ConfigFileError> {
    let PreparedEndpointConfig {
        max_visitor_streams,
        graceful_shutdown_duration,
        metrics_bind_address,
        relay_address,
        relay_addresses,
        log_level,
        log_format,
        trace_export,
        trust,
        identity_key,
        services,
        manual_service_cert_present,
        manual_service_cert_directory,
        acme_present,
        acme,
        unknown_field_messages,
        control,
        ..
    } = prepared;
    let mut messages = unknown_field_messages;
    messages.extend(control.unknown_field_messages);

    use crate::visitor_capacity::{MAX_VISITOR_CAPACITY, MIN_VISITOR_CAPACITY};
    if !(MIN_VISITOR_CAPACITY..=MAX_VISITOR_CAPACITY).contains(&max_visitor_streams) {
        messages.push(format!("client.max-visitor-streams must be between {MIN_VISITOR_CAPACITY} and {MAX_VISITOR_CAPACITY}"));
    }
    let graceful_shutdown_duration = validate_duration_field(
        "client.graceful-shutdown-duration",
        graceful_shutdown_duration.as_str(),
        &mut messages,
    );
    let metrics_bind_address = metrics_bind_address.and_then(|address| {
        validate_socket_address_field("client.metrics-bind-address", address, &mut messages)
    });

    let managed = control.address.is_some();
    if control.section_present && control.address.is_none() {
        messages.push("control.address is required".to_owned());
    }

    if !managed
        && relay_addresses
            .as_ref()
            .is_some_and(|addresses| addresses.len() > MAX_ENDPOINT_RELAY_ADDRESSES)
    {
        messages.push(format!("client.server-addresses must contain at most {MAX_ENDPOINT_RELAY_ADDRESSES} entries in static mode"));
    }

    let mut validated_relay_addresses = Vec::new();
    if managed {
        if relay_address.is_some() || relay_addresses.is_some() {
            messages.push(
                "client.server-address and client.server-addresses may not be configured in managed mode"
                    .to_owned(),
            );
        }
        if let Some(relay_address) = relay_address {
            let _ =
                validate_relay_address_field("client.server-address", relay_address, &mut messages);
        }
        if let Some(relay_addresses) = relay_addresses {
            for (index, relay_address) in relay_addresses.into_iter().enumerate() {
                let field = format!("client.server-addresses[{index}]");
                let _ = validate_relay_address_field(&field, relay_address, &mut messages);
            }
        }
    } else if relay_address.is_some() && relay_addresses.is_some() {
        messages.push(
            "client.server-address and client.server-addresses are mutually exclusive".to_owned(),
        );
        if let (Some(relay_address), Some(relay_addresses)) = (relay_address, relay_addresses) {
            if let Some(relay_address) =
                validate_relay_address_field("client.server-address", relay_address, &mut messages)
            {
                validated_relay_addresses.push(relay_address);
            }
            for (index, relay_address) in relay_addresses.into_iter().enumerate() {
                let field = format!("client.server-addresses[{index}]");
                if let Some(relay_address) =
                    validate_relay_address_field(&field, relay_address, &mut messages)
                {
                    validated_relay_addresses.push(relay_address);
                }
            }
        }
    } else {
        match (relay_address, relay_addresses) {
            (Some(relay_address), None) => {
                if let Some(relay_address) = validate_relay_address_field(
                    "client.server-address",
                    relay_address,
                    &mut messages,
                ) {
                    validated_relay_addresses.push(relay_address);
                }
            }
            (None, Some(relay_addresses)) => {
                if relay_addresses.is_empty() {
                    messages
                        .push("client.server-addresses must contain at least one entry".to_owned());
                }
                for (index, relay_address) in relay_addresses.into_iter().enumerate() {
                    let field = format!("client.server-addresses[{index}]");
                    if let Some(relay_address) =
                        validate_relay_address_field(&field, relay_address, &mut messages)
                    {
                        validated_relay_addresses.push(relay_address);
                    }
                }
            }
            (None, None) => {
                messages.push(
                    "client.server-address or client.server-addresses is required".to_owned(),
                );
            }
            (Some(relay_address), Some(relay_addresses)) => {
                if let Some(relay_address) = validate_relay_address_field(
                    "client.server-address",
                    relay_address,
                    &mut messages,
                ) {
                    validated_relay_addresses.push(relay_address);
                }
                for (index, relay_address) in relay_addresses.into_iter().enumerate() {
                    let field = format!("client.server-addresses[{index}]");
                    if let Some(relay_address) =
                        validate_relay_address_field(&field, relay_address, &mut messages)
                    {
                        validated_relay_addresses.push(relay_address);
                    }
                }
            }
        }
        validate_unique_relay_addresses(&validated_relay_addresses, &mut messages);
    }

    let relay_trust = match trust {
        PreparedEndpointTrust::System => Some(crate::trust::RelayTrust::System),
        PreparedEndpointTrust::CaFile(relay_ca_file) => relay_ca_file
            .into_option(&mut messages)
            .and_then(|relay_ca_file| {
                validate_existing_file("client.server-ca-file", relay_ca_file, &mut messages)
            })
            .map(crate::trust::RelayTrust::CaFile),
        PreparedEndpointTrust::InvalidMode(value) => {
            messages.push(format!(
                "client.server-trust must be one of `system` or `ca-file`, got `{value}`"
            ));
            None
        }
        PreparedEndpointTrust::UnexpectedRelayCaFile => {
            messages.push(
                "client.server-ca-file may be set only when client.server-trust = \"ca-file\""
                    .to_owned(),
            );
            None
        }
    };
    let identity_key = identity_key.into_option(&mut messages).filter(|path| {
        validate_identity_key_file("client.identity-key", path, &mut messages).is_some()
    });

    if manual_service_cert_present && acme_present {
        messages.push("[client.acme] and client.public-cert-dir are mutually exclusive".to_owned());
    }
    let manual_cert_selected = manual_service_cert_directory.is_some() && !acme_present;
    let manual_cert = if !acme_present {
        manual_service_cert_directory.and_then(|directory| {
            directory.into_option(&mut messages).and_then(|directory| {
                validate_existing_directory_path("client.public-cert-dir", directory, &mut messages)
            })
        })
    } else {
        None
    };
    let acme = if acme_present && !manual_service_cert_present {
        acme.and_then(|acme| validate_prepared_endpoint_acme_settings(acme, &mut messages))
    } else {
        None
    };
    let service_cert_config = match acme_present {
        false => manual_cert.map(|directory| ServiceCertConfig::Manual { directory }),
        true => acme.map(|(email, state_directory)| ServiceCertConfig::Acme {
            email,
            state_directory: state_directory.path,
            state_directory_was_defaulted: state_directory.was_defaulted,
        }),
    };

    let service_count = services.len();
    let omitted_service_public_hostnames = services
        .iter()
        .filter(|service| service.public_hostnames.is_none())
        .count();
    if service_count == 0 {
        messages.push("at least one [[client.services]] entry is required".to_owned());
    }
    let validated_services = services
        .into_iter()
        .map(|service| validate_prepared_endpoint_service(service, &mut messages))
        .collect::<Vec<_>>();
    validate_endpoint_service_shapes(
        service_count,
        omitted_service_public_hostnames,
        &mut messages,
    );
    validate_unique_endpoint_service_hostnames(&validated_services, &mut messages);

    let has_terminating_service = validated_services
        .iter()
        .any(|s| s.parsed_tls_mode == Some(EndpointTlsMode::Terminate));
    if has_terminating_service && service_cert_config.is_none() && !manual_cert_selected {
        messages.push(
            "client.public-cert-dir or [client.acme] is required when any service uses tls-mode = \"terminate\""
                .to_owned(),
        );
    }
    if (manual_service_cert_present || acme_present) && !has_terminating_service {
        messages.push(
            "client.public-cert-dir and [client.acme] require at least one service with tls-mode = \"terminate\""
                .to_owned(),
        );
    }

    let services = validated_services
        .into_iter()
        .filter_map(|service| service.settings)
        .collect::<Vec<_>>();

    let control_config = if managed {
        let address = control.address.and_then(|address| {
            validate_control_address_field("control.address", address, &mut messages)
        });
        let trust = validate_prepared_control_trust(control.trust, &mut messages);
        match (address, trust) {
            (Some(address), Some(trust)) => Some(ControlConfig { address, trust }),
            _ => None,
        }
    } else {
        None
    };

    if messages.is_empty() {
        let (relay_hostname, relay_port) = match validated_relay_addresses.first() {
            Some(first) => (first.hostname().clone(), first.port()),
            None => {
                // Managed mode starts with an empty Server-address assignment. These
                // legacy single-target fields stay unused until addresses are applied.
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
                .expect("validated client.graceful-shutdown-duration"),
            metrics_bind_address,
            relay_addresses: validated_relay_addresses,
            relay_hostname,
            relay_port,
            log_level,
            log_format,
            trace_export,
            relay_trust: relay_trust.expect("validated client.server-trust"),
            identity_key: identity_key.expect("validated client.identity-key"),
            services,
            service_cert_config,
            control: control_config,
            admission: if managed {
                crate::EndpointAdmission::Managed
            } else {
                crate::EndpointAdmission::Static
            },
        })
    } else {
        Err(ConfigFileError::Validation {
            path: path.to_path_buf(),
            section: "client",
            messages,
        })
    }
}

fn validate_prepared_endpoint_acme_settings(
    raw: PreparedEndpointAcmeConfig,
    messages: &mut Vec<String>,
) -> Option<(String, ValidatedAcmeStateDirectory)> {
    let email = raw.email.unwrap_or_else(|| {
        messages.push("client.acme.email is required".to_owned());
        String::new()
    });
    let state_directory = validate_prepared_acme_state_directory(
        "client.acme.state-dir",
        raw.state_directory,
        messages,
    );

    if email.is_empty() || state_directory.is_none() {
        return None;
    }

    Some((email, state_directory.expect("validated state directory")))
}

fn validate_prepared_relay_manual_cert_settings(
    directory: PathBuf,
    relay_hostname: Option<&RelayHostname>,
    messages: &mut Vec<String>,
) -> Option<PathBuf> {
    let directory = validate_existing_directory_path("server.cert-dir", directory, messages)?;
    let cert_path =
        validate_directory_file("server.cert-dir", &directory, RELAY_CERT_FILENAME, messages);
    let key_path =
        validate_directory_file("server.cert-dir", &directory, RELAY_KEY_FILENAME, messages);
    let ca_path =
        validate_directory_file("server.cert-dir", &directory, RELAY_CA_FILENAME, messages);
    if let (Some(cert_path), Some(key_path), Some(ca_path)) = (
        cert_path.as_deref(),
        key_path.as_deref(),
        ca_path.as_deref(),
    ) && let Some(relay_hostname) = relay_hostname
        && let Err(error) =
            validate_relay_tls_material(cert_path, key_path, ca_path, relay_hostname.as_str())
    {
        messages.push(format!("server TLS material is invalid: {error}"));
        return None;
    }

    Some(directory)
}

fn validate_prepared_relay_acme_settings(
    raw: PreparedRelayAcmeConfig,
    messages: &mut Vec<String>,
) -> Option<(String, ValidatedAcmeStateDirectory)> {
    let email = raw.email.unwrap_or_else(|| {
        messages.push("server.acme.email is required".to_owned());
        String::new()
    });
    let state_directory = validate_prepared_acme_state_directory(
        "server.acme.state-dir",
        raw.state_directory,
        messages,
    );

    if email.is_empty() || state_directory.is_none() {
        return None;
    }

    Some((email, state_directory.expect("validated state directory")))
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

fn validate_existing_file(
    field_name: &str,
    path: PathBuf,
    messages: &mut Vec<String>,
) -> Option<PathBuf> {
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

fn validate_directory_file(
    field_name: &str,
    directory: &Path,
    filename: &str,
    messages: &mut Vec<String>,
) -> Option<PathBuf> {
    let path = directory.join(filename);
    if !path.is_file() {
        messages.push(format!("{field_name} file not found: {}", path.display()));
        return None;
    }
    Some(path)
}

fn validate_prepared_relay_tunnel(
    raw: PreparedRelayTunnelConfig,
    messages: &mut Vec<String>,
) -> ValidatedRelayTunnel {
    let PreparedRelayTunnelConfig {
        public_hostnames,
        endpoint_identity,
        endpoint_identities,
    } = raw;
    let public_hostnames = validate_required_public_hostnames(
        "server.tunnels[].public-hostnames",
        public_hostnames,
        messages,
    );

    let authorized_endpoint_identities = validate_relay_tunnel_authorized_endpoint_identities(
        endpoint_identity,
        endpoint_identities,
        messages,
    );

    let settings = if public_hostnames.is_valid {
        (!authorized_endpoint_identities.is_empty()).then(|| RelayTunnelConfig {
            id: None,
            public_hostnames: public_hostnames.values.clone(),
            authorized_endpoint_identities: authorized_endpoint_identities.clone(),
        })
    } else {
        None
    };

    ValidatedRelayTunnel {
        settings,
        public_hostnames: public_hostnames.values,
        authorized_endpoint_identities,
    }
}

fn validate_relay_tunnel_authorized_endpoint_identities(
    endpoint_identity: Option<String>,
    endpoint_identities: Option<Vec<String>>,
    messages: &mut Vec<String>,
) -> Vec<EndpointIdentity> {
    if endpoint_identity.is_some() && endpoint_identities.is_some() {
        messages.push(
            "server.tunnels[].client-identity and server.tunnels[].client-identities are mutually exclusive"
                .to_owned(),
        );
        return Vec::new();
    }

    if let Some(endpoint_identities) = endpoint_identities {
        return validate_endpoint_identity_list(
            "server.tunnels[].client-identities",
            endpoint_identities,
            messages,
        );
    }

    match endpoint_identity {
        Some(endpoint_identity) => match endpoint_identity.parse::<EndpointIdentity>() {
            Ok(endpoint_identity) => vec![endpoint_identity],
            Err(error) => {
                messages.push(format!(
                    "server.tunnels[].client-identity is invalid: {error}"
                ));
                Vec::new()
            }
        },
        None => {
            messages.push(
                "one of server.tunnels[].client-identity or server.tunnels[].client-identities is required"
                    .to_owned(),
            );
            Vec::new()
        }
    }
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

    endpoint_identities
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
        .collect()
}

fn validate_prepared_endpoint_service(
    raw: PreparedEndpointServiceConfig,
    messages: &mut Vec<String>,
) -> ValidatedEndpointService {
    let public_hostnames = validate_optional_public_hostnames(
        "client.services[].public-hostnames",
        raw.public_hostnames,
        messages,
    );

    let backend_address = match raw.backend_address {
        Some(backend_address) => {
            if !is_valid_backend_address(&backend_address) {
                messages.push(
                    "client.services[].backend-address must be a TCP address or host:port pair"
                        .to_owned(),
                );
                None
            } else {
                Some(backend_address)
            }
        }
        None => {
            messages.push("client.services[].backend-address is required".to_owned());
            None
        }
    };

    let parsed_tls_mode = match raw.tls_mode {
        PreparedEndpointTlsMode::Passthrough => Some(EndpointTlsMode::Passthrough),
        PreparedEndpointTlsMode::Terminate => Some(EndpointTlsMode::Terminate),
        PreparedEndpointTlsMode::Invalid(_) => {
            messages.push(
                "client.services[].tls-mode must be \"passthrough\" or \"terminate\"".to_owned(),
            );
            None
        }
    };
    let proxy_protocol = match raw.proxy_protocol.as_deref() {
        None => Some(None),
        Some("v2") => Some(Some(ProxyProtocolVersion::V2)),
        Some(_) => {
            messages.push("client.services[].proxy-protocol must be \"v2\"".to_owned());
            None
        }
    };

    if parsed_tls_mode == Some(EndpointTlsMode::Terminate) && public_hostnames.values.is_none() {
        messages.push(
            "client.services[].tls-mode = \"terminate\" requires explicit public-hostnames"
                .to_owned(),
        );
    }

    let settings =
        if public_hostnames.is_valid && parsed_tls_mode.is_some() && proxy_protocol.is_some() {
            backend_address.map(|backend_address| ServiceConfig {
                public_hostnames: public_hostnames.values.clone(),
                backend_address,
                tls_mode: parsed_tls_mode.clone().expect("validated tls mode"),
                proxy_protocol: proxy_protocol.expect("validated proxy protocol"),
            })
        } else {
            None
        };

    ValidatedEndpointService {
        settings,
        public_hostnames: public_hostnames.valid_hostnames,
        parsed_tls_mode,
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

fn validate_prepared_control_trust(
    trust: PreparedControlTrust,
    messages: &mut Vec<String>,
) -> Option<ControlTrust> {
    match trust {
        PreparedControlTrust::System => Some(ControlTrust::System),
        PreparedControlTrust::CaFile(ca_file) => ca_file
            .into_option(messages)
            .and_then(|ca_file| validate_existing_file("control.ca-file", ca_file, messages))
            .map(ControlTrust::CaFile),
        PreparedControlTrust::InvalidMode(value) => {
            messages.push(format!(
                "control.trust must be one of `system` or `ca-file`, got `{value}`"
            ));
            None
        }
        PreparedControlTrust::UnexpectedCaFile => {
            messages.push(
                "control.ca-file may be set only when control.trust = \"ca-file\"".to_owned(),
            );
            None
        }
    }
}

/// Validate that `path` holds a readable identity key that satisfies the key contract.
fn validate_identity_key_file(
    field_name: &str,
    path: &Path,
    messages: &mut Vec<String>,
) -> Option<IdentityKey> {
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
                "client.server-addresses contains duplicate Server address `{rendered}`"
            ));
        }
    }
}

fn validate_relay_bind_address_pair(
    singular_field: &str,
    address: Option<String>,
    addresses: Option<Vec<String>>,
    messages: &mut Vec<String>,
) -> Vec<SocketAddr> {
    match (address, addresses) {
        (Some(_), Some(_)) => {
            messages.push(format!(
                "{singular_field} and {singular_field}es are mutually exclusive"
            ));
            Vec::new()
        }
        (Some(address), None) => validate_socket_address_field(singular_field, address, messages)
            .into_iter()
            .collect(),
        (None, Some(addresses)) => {
            validate_socket_addresses_field(&format!("{singular_field}es"), addresses, messages)
        }
        (None, None) => unreachable!("config preparation supplies the default bind address"),
    }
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

fn validate_optional_public_hostnames(
    field_name: &str,
    raw_hostnames: Option<Vec<String>>,
    messages: &mut Vec<String>,
) -> ValidatedOptionalPublicHostnames {
    match raw_hostnames {
        Some(hostnames) => {
            let validated = validate_public_hostnames(field_name, hostnames, messages);
            ValidatedOptionalPublicHostnames {
                values: validated.is_valid.then(|| validated.values.clone()),
                valid_hostnames: validated.values,
                is_valid: validated.is_valid,
            }
        }
        None => ValidatedOptionalPublicHostnames {
            values: None,
            valid_hostnames: Vec::new(),
            is_valid: true,
        },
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
        match PublicHostname::try_from(hostname.as_str()) {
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
                messages.push(format!(
                    "authorized Client identities must be unique across all Server Tunnels: {identity}"
                ));
            }
        }
    }
}

fn validate_unique_relay_hostnames(
    relay_hostname: &RelayHostname,
    tunnels: &[ValidatedRelayTunnel],
    messages: &mut Vec<String>,
) {
    let mut seen = HashSet::new();
    for tunnel in tunnels {
        for hostname in &tunnel.public_hostnames {
            if hostname.as_str() == relay_hostname.as_str() {
                messages.push(format!(
                    "server.tunnels[].public-hostnames must not include server.hostname `{relay_hostname}`"
                ));
            }
            if !seen.insert(hostname.clone()) {
                messages.push(format!(
                    "server.tunnels[].public-hostnames must be unique after normalization: {hostname}"
                ));
            }
        }
    }
}

fn validate_endpoint_service_shapes(
    service_count: usize,
    omitted_service_public_hostnames: usize,
    messages: &mut Vec<String>,
) {
    if service_count > 1 && omitted_service_public_hostnames > 0 {
        messages.push(
            "client.services[].public-hostnames may be omitted only when there is exactly one service"
                .to_owned(),
        );
    }
}

fn validate_unique_endpoint_service_hostnames(
    services: &[ValidatedEndpointService],
    messages: &mut Vec<String>,
) {
    let mut seen = HashSet::new();
    for service in services {
        for hostname in &service.public_hostnames {
            if !seen.insert(hostname.clone()) {
                messages.push(format!(
                    "client.services[].public-hostnames must be unique after normalization: {hostname}"
                ));
            }
        }
    }
}

pub(crate) fn is_valid_backend_address(backend_address: &str) -> bool {
    backend_address.parse::<std::net::SocketAddr>().is_ok()
        || backend_address
            .rsplit_once(':')
            .is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok())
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

pub(crate) fn collect_relay_unknown_field_messages(section_value: &toml::Value) -> Vec<String> {
    let mut messages = Vec::new();
    let Some(relay) = section_value.as_table() else {
        return messages;
    };

    push_unknown_table_fields(
        relay,
        &[
            "hostname",
            "cert-dir",
            "acme",
            "public-bind-address",
            "public-bind-addresses",
            "tunnel-bind-address",
            "tunnel-bind-addresses",
            "readiness-bind-address",
            "metrics-bind-address",
            "graceful-shutdown-duration",
            "visitor-proxy-protocol",
            "visitor-proxy-trusted-networks",
            "identity-key",
            "tunnels",
        ],
        &mut messages,
    );

    if let Some(acme) = relay.get("acme").and_then(toml::Value::as_table) {
        push_unknown_table_fields(acme, &["email", "state-dir"], &mut messages);
    }

    if let Some(tunnels) = relay.get("tunnels").and_then(toml::Value::as_array) {
        for tunnel in tunnels {
            if let Some(tunnel) = tunnel.as_table() {
                push_unknown_table_fields(
                    tunnel,
                    &["public-hostnames", "client-identity", "client-identities"],
                    &mut messages,
                );
            }
        }
    }

    messages
}

pub(crate) fn collect_control_unknown_field_messages(section_value: &toml::Value) -> Vec<String> {
    let mut messages = Vec::new();
    let Some(control) = section_value.as_table() else {
        return messages;
    };

    push_unknown_table_fields(control, &["address", "trust", "ca-file"], &mut messages);

    messages
}

pub fn is_managed_endpoint_config(path: &Path) -> Result<bool, ConfigFileError> {
    preparation::endpoint::is_managed_endpoint_config(path)
}

pub fn is_managed_selected_endpoint_config(
    config: Option<PathBuf>,
) -> Result<bool, crate::config::endpoint::EndpointConfigResolutionError> {
    preparation::endpoint::is_managed_selected_endpoint_config(config)
}

pub use preparation::endpoint::SelectedTerminatingHostnames;

pub fn resolve_selected_terminating_hostnames(
    config: Option<PathBuf>,
) -> Result<
    Option<SelectedTerminatingHostnames>,
    crate::config::endpoint::EndpointConfigResolutionError,
> {
    preparation::endpoint::resolve_selected_terminating_hostnames(config)
}

pub(crate) fn collect_endpoint_unknown_field_messages(section_value: &toml::Value) -> Vec<String> {
    let mut messages = Vec::new();
    let Some(endpoint) = section_value.as_table() else {
        return messages;
    };

    push_unknown_table_fields(
        endpoint,
        &[
            "max-visitor-streams",
            "graceful-shutdown-duration",
            "metrics-bind-address",
            "server-address",
            "server-addresses",
            "server-trust",
            "server-ca-file",
            "identity-key",
            "public-cert-dir",
            "acme",
            "services",
        ],
        &mut messages,
    );

    if let Some(acme) = endpoint.get("acme").and_then(toml::Value::as_table) {
        push_unknown_table_fields(acme, &["email", "state-dir"], &mut messages);
    }

    if let Some(services) = endpoint.get("services").and_then(toml::Value::as_array) {
        for service in services {
            if let Some(service) = service.as_table() {
                push_unknown_table_fields(
                    service,
                    &[
                        "public-hostnames",
                        "backend-address",
                        "tls-mode",
                        "proxy-protocol",
                    ],
                    &mut messages,
                );
            }
        }
    }

    messages
}

fn push_unknown_table_fields(
    table: &toml::Table,
    known_fields: &[&str],
    messages: &mut Vec<String>,
) {
    for field in table.keys() {
        if !known_fields.contains(&field.as_str()) {
            messages.push(format!("unknown field `{field}`"));
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct RawControlConfig {
    pub(crate) address: Option<String>,
    pub(crate) trust: Option<String>,
    pub(crate) ca_file: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct RawRelayConfig {
    pub(crate) hostname: Option<String>,
    pub(crate) cert_dir: Option<PathBuf>,
    pub(crate) identity_key: Option<PathBuf>,
    pub(crate) acme: Option<RawRelayAcmeConfig>,
    #[serde(rename = "public-bind-address")]
    pub(crate) visitor_bind_address: Option<String>,
    #[serde(rename = "public-bind-addresses")]
    pub(crate) visitor_bind_addresses: Option<Vec<String>>,
    pub(crate) tunnel_bind_address: Option<String>,
    pub(crate) tunnel_bind_addresses: Option<Vec<String>>,
    pub(crate) readiness_bind_address: Option<String>,
    pub(crate) metrics_bind_address: Option<String>,
    pub(crate) graceful_shutdown_duration: Option<String>,
    pub(crate) visitor_proxy_protocol: Option<String>,
    pub(crate) visitor_proxy_trusted_networks: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) tunnels: Vec<RawRelayTunnelConfig>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct RawRelayAcmeConfig {
    pub(crate) email: Option<String>,
    pub(crate) state_dir: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct RawRelayTunnelConfig {
    pub(crate) public_hostnames: Option<Vec<String>>,
    #[serde(rename = "client-identity")]
    pub(crate) endpoint_identity: Option<String>,
    #[serde(rename = "client-identities")]
    pub(crate) endpoint_identities: Option<Vec<String>>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct RawEndpointConfig {
    pub(crate) max_visitor_streams: Option<usize>,
    pub(crate) graceful_shutdown_duration: Option<String>,
    pub(crate) metrics_bind_address: Option<String>,
    #[serde(rename = "server-address")]
    pub(crate) relay_address: Option<String>,
    #[serde(rename = "server-addresses")]
    pub(crate) relay_addresses: Option<Vec<String>>,
    #[serde(rename = "server-trust")]
    pub(crate) relay_trust: Option<String>,
    #[serde(rename = "server-ca-file")]
    pub(crate) relay_ca_file: Option<PathBuf>,
    pub(crate) identity_key: Option<PathBuf>,
    #[serde(rename = "public-cert-dir")]
    pub(crate) service_cert_dir: Option<PathBuf>,
    pub(crate) acme: Option<RawEndpointAcmeConfig>,
    #[serde(default)]
    pub(crate) services: Vec<RawEndpointServiceConfig>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct RawEndpointAcmeConfig {
    pub(crate) email: Option<String>,
    pub(crate) state_dir: Option<PathBuf>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct RawEndpointServiceConfig {
    pub(crate) public_hostnames: Option<Vec<String>>,
    pub(crate) backend_address: Option<String>,
    pub(crate) tls_mode: Option<String>,
    pub(crate) proxy_protocol: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct RawGlobalConfig {
    log_level: Option<LogLevel>,
    log_format: Option<LogFormat>,
    otlp_traces_endpoint: Option<String>,
    trace_sample_ratio: Option<f64>,
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::PathBuf;
    use std::time::Duration;

    use super::{ConfigFileError, is_valid_backend_address, parse_duration};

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

    #[test]
    fn accepts_host_port_local_backend_pairs() {
        assert!(is_valid_backend_address("localhost:8443"));
        assert!(is_valid_backend_address("127.0.0.1:443"));
        assert!(!is_valid_backend_address("caddy.local"));
    }

    #[test]
    fn config_file_error_display_omits_nested_io_detail() {
        assert_eq!(
            ConfigFileError::Read {
                path: PathBuf::from("/tmp/runewarp/config.toml"),
                source: io::Error::other("no such file or directory"),
            }
            .to_string(),
            "failed to read /tmp/runewarp/config.toml"
        );
    }
}
