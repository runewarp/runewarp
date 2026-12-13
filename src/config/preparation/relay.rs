use std::fmt;
use std::path::{Path, PathBuf};

use crate::config::keys::ConfigRole;
use crate::config::overrides::{
    ConfigOverrideReport, LabeledItem, OverrideSource, apply_overrides, take_items_override,
};
use crate::config::preparation::material::environment_path;
use crate::config::preparation::material::{
    candidate_config_path_with_default, resolve_material_path,
};
use crate::config::preparation::{
    MaterialDirectoryError, PreparedAcmeConfig, PreparedValue, prepare_acme_config,
    resolve_default_path, resolve_path, resolve_path_with_default,
};
use crate::config::tunnel_item::parse_tunnel_item;
use crate::config::{
    ConfigEnvironment, ConfigFileError, ConfigFlags, LogFormat, LogLevel, RawRelayConfig,
    RawRelayTunnelConfig, collect_relay_unknown_field_messages, deserialize_document,
    load_config_document, parse_trace_export_config,
};
use crate::{
    RelayHostname, XdgPathError, default_relay_acme_state_dir, default_relay_cert_path,
    default_relay_config_path, default_relay_identity_key_path, default_relay_key_path,
};

/// What `runewarp relay` adds on top of `relay.toml`: key flags, `--tunnel` items and the
/// environment. Precedence per key is flag > environment > file > default.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayRuntimeArgs {
    /// Key flags by TOML key; see [`crate::config::RELAY_KEYS`].
    pub flags: ConfigFlags,
    /// `--tunnel` items in the compact grammar. When any are given they replace
    /// `RUNEWARP_RELAY_TUNNELS` and the selected config's `[[tunnel]]` list.
    pub tunnels: Vec<String>,
    /// The `RUNEWARP_*` environment. Only `RUNEWARP_RELAY_*` variables are read.
    pub environment: ConfigEnvironment,
    /// Selects the contract with peers.
    #[cfg(test)]
    pub(crate) shared: bool,
}

/// Which `relay.toml` `runewarp relay` reads, if any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelectedRelayConfig {
    /// From `--config` or `RUNEWARP_RELAY_CONFIG`; it must exist.
    Explicit(PathBuf),
    /// The default path, which exists.
    Discovered(PathBuf),
    /// No file: flags and the environment alone.
    None,
}

impl SelectedRelayConfig {
    pub fn path(&self) -> Option<&Path> {
        match self {
            Self::Explicit(path) | Self::Discovered(path) => Some(path),
            Self::None => None,
        }
    }
}

impl RelayRuntimeArgs {
    pub(crate) fn role(&self) -> ConfigRole {
        #[cfg(test)]
        if self.shared {
            return ConfigRole::SharedRelay;
        }
        ConfigRole::Relay
    }

    /// Sets the flag for `key` (a TOML key such as `hostname` or `acme.email`).
    pub fn flag(mut self, key: &'static str, value: impl Into<String>) -> Self {
        self.flags.insert(key, value.into());
        self
    }

    /// Adds one `--tunnel` item.
    pub fn tunnel(mut self, item: impl Into<String>) -> Self {
        self.tunnels.push(item.into());
        self
    }

    /// Sets one environment variable.
    pub fn env(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.environment = self.environment.with(name, value);
        self
    }
}

/// One prepared Relay listener entry before socket-address validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedListenerAddress {
    pub(crate) address: String,
    pub(crate) implicit_default: bool,
}

impl PreparedListenerAddress {
    pub(crate) fn explicit(address: String) -> Self {
        Self {
            address,
            implicit_default: false,
        }
    }

    pub(crate) fn implicit_default(address: &str) -> Self {
        Self {
            address: address.to_owned(),
            implicit_default: true,
        }
    }
}

fn prepare_defaulted_listeners(raw: Option<Vec<String>>) -> Vec<PreparedListenerAddress> {
    match raw {
        Some(values) => values
            .into_iter()
            .map(PreparedListenerAddress::explicit)
            .collect(),
        None => vec![
            PreparedListenerAddress::implicit_default("0.0.0.0:443"),
            PreparedListenerAddress::implicit_default("[::]:443"),
        ],
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedRelayConfig {
    /// Which contract the config follows.
    pub(crate) role: ConfigRole,
    pub(crate) hostname: Option<String>,
    pub(crate) log_level: LogLevel,
    pub(crate) log_format: LogFormat,
    pub(crate) trace_export: Option<crate::TraceExportConfig>,
    pub(crate) visitor_listeners: Vec<PreparedListenerAddress>,
    pub(crate) tunnel_listeners: Vec<PreparedListenerAddress>,
    pub(crate) readiness_listeners: Option<Vec<String>>,
    pub(crate) metrics_listeners: Option<Vec<String>>,
    pub(crate) http_redirect_listeners: Option<Vec<String>>,
    pub(crate) http_redirect_https_port: Option<i64>,
    pub(crate) graceful_shutdown_duration: String,
    pub(crate) visitor_proxy_protocol: Option<String>,
    pub(crate) visitor_proxy_trusted_networks: Option<Vec<String>>,
    pub(crate) manual_cert_present: bool,
    pub(crate) acme_present: bool,
    pub(crate) manual_cert_file: Option<PreparedValue<PathBuf>>,
    pub(crate) manual_key_file: Option<PreparedValue<PathBuf>>,
    pub(crate) acme: Option<PreparedAcmeConfig>,
    pub(crate) tunnels: Vec<PreparedRelayTunnelConfig>,
    /// Whether `tunnels` came from `--tunnel` or `RUNEWARP_RELAY_TUNNELS` items rather than the
    /// config file.
    pub(crate) tunnels_from_items: bool,
    /// Whether no `relay.toml` was selected, so missing keys are reported as flags.
    pub(crate) without_file: bool,
    pub(crate) unknown_field_messages: Vec<String>,
    pub(crate) control: Option<String>,
    pub(crate) ca_file: Option<PathBuf>,
    pub(crate) identity_key: Option<PreparedValue<PathBuf>>,
    /// Whether `identity_key` is the default path rather than one set by any source.
    pub(crate) identity_key_defaulted: bool,
    /// Whether validation may create a missing identity key at the default path.
    pub(crate) create_missing_identity_key: bool,
    /// Whether validation reads and checks the manual `cert-file` and `key-file`. A reload
    /// candidate skips this and loads them once itself, so the files it checks are the ones it
    /// serves.
    pub(crate) check_manual_tls_material: bool,
    pub(crate) extra_messages: Vec<String>,
    /// What flags and the environment changed, for startup logs.
    pub(crate) overrides: ConfigOverrideReport,
    /// Overridden keys and how to name their source in validation errors.
    pub(crate) override_sources: Vec<OverrideSource>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedRelayTunnelConfig {
    pub(crate) visitor_hostnames: Option<Vec<String>>,
    pub(crate) allow_hosts: Option<Vec<String>>,
    #[cfg(test)]
    pub(crate) allow_peers: Option<Vec<String>>,
    /// `None` defaults to `true` during validation.
    pub(crate) http_redirect: Option<bool>,
    /// `None` allows every Visitor source; `Some(vec![])` refuses every Visitor.
    pub(crate) visitor_networks: Option<Vec<String>>,
    /// How to name the `--tunnel` or `RUNEWARP_RELAY_TUNNELS` item this Tunnel came from, such
    /// as `--tunnel "ITEM"`; `None` for a `[[tunnel]]` table.
    pub(crate) item_label: Option<String>,
}

pub(crate) fn select_relay_config(
    config: Option<PathBuf>,
) -> Result<SelectedRelayConfig, XdgPathError> {
    select_relay_config_with_default(config, default_relay_config_path)
}

pub(crate) fn prepare_relay_config_from_path(
    path: &Path,
) -> Result<PreparedRelayConfig, ConfigFileError> {
    let document = load_config_document(path, "relay")?;
    let unknown_field_messages = collect_relay_unknown_field_messages(ConfigRole::Relay, &document);
    let raw = deserialize_document::<RawRelayConfig>(path, "relay", &document)?;
    Ok(prepare_raw_relay_config(path, raw, unknown_field_messages))
}

/// Layers `runtime` onto `relay.toml` at `path`, or onto an empty document without one.
pub(crate) fn prepare_relay_config_from_cli(
    path: Option<&Path>,
    runtime: RelayRuntimeArgs,
) -> Result<PreparedRelayConfig, ConfigFileError> {
    let mut document = match path {
        Some(path) => load_config_document(path, "relay")?,
        None => toml::Table::new(),
    };
    // `--tunnel` or `RUNEWARP_RELAY_TUNNELS` replaces the file's Tunnels before any check, so
    // the shadowed list is never validated, even when it would not deserialize.
    let role = runtime.role();
    let tunnels = take_items_override(
        role,
        role.items(),
        &mut document,
        &runtime.tunnels,
        &runtime.environment,
    );
    let unknown_field_messages = collect_relay_unknown_field_messages(role, &document);
    let applied = apply_overrides(role, &mut document, &runtime.flags, &runtime.environment);
    let parse_path = path.unwrap_or_else(|| Path::new("."));
    let raw = deserialize_document::<RawRelayConfig>(parse_path, "relay", &document)?;
    let mut prepared = prepare_raw_relay_config(parse_path, raw, unknown_field_messages);
    prepared.extra_messages.extend(applied.messages);
    prepared.overrides = applied.report;
    prepared.override_sources = applied.sources;
    if let Some(tunnels) = tunnels {
        tunnels.record(&mut prepared.overrides);
        apply_tunnel_items(role, &mut prepared, tunnels.items);
    }
    prepared.role = role;
    #[cfg(test)]
    if role == ConfigRole::SharedRelay {
        crate::config::peers::reject_retired_variables(
            &runtime.environment,
            &mut prepared.extra_messages,
        );
    }
    prepared.without_file = path.is_none();
    prepared.create_missing_identity_key = true;
    Ok(prepared)
}

/// Replaces the prepared Tunnels with `--tunnel` or `RUNEWARP_RELAY_TUNNELS` items. A malformed
/// item reports its error and contributes no Tunnel.
fn apply_tunnel_items(
    role: ConfigRole,
    prepared: &mut PreparedRelayConfig,
    items: Vec<LabeledItem>,
) {
    prepared.tunnels_from_items = true;
    prepared.tunnels = items
        .into_iter()
        .filter_map(
            |LabeledItem { item, label }| match parse_tunnel_item(role, &item) {
                Ok(tunnel) => Some(PreparedRelayTunnelConfig {
                    visitor_hostnames: tunnel.visitor_hostnames,
                    allow_hosts: Some(tunnel.allow_hosts),
                    #[cfg(test)]
                    allow_peers: tunnel.allow_peers,
                    http_redirect: tunnel.http_redirect,
                    visitor_networks: tunnel.visitor_networks,
                    item_label: Some(label),
                }),
                Err(error) => {
                    prepared.extra_messages.push(format!("{label}: {error}"));
                    None
                }
            },
        )
        .collect();
}

struct RelayPreparationDefaults<'a> {
    default_relay_cert_file: &'a dyn Fn() -> Result<PathBuf, XdgPathError>,
    default_relay_key_file: &'a dyn Fn() -> Result<PathBuf, XdgPathError>,
    default_relay_acme_state_dir: &'a dyn Fn() -> Result<PathBuf, XdgPathError>,
    default_relay_identity_key: &'a dyn Fn() -> Result<PathBuf, XdgPathError>,
}

fn prepare_raw_relay_config(
    path: &Path,
    raw: RawRelayConfig,
    unknown_field_messages: Vec<String>,
) -> PreparedRelayConfig {
    prepare_raw_relay_config_with_defaults(
        path,
        raw,
        unknown_field_messages,
        &RelayPreparationDefaults {
            default_relay_cert_file: &default_relay_cert_path,
            default_relay_key_file: &default_relay_key_path,
            default_relay_acme_state_dir: &default_relay_acme_state_dir,
            default_relay_identity_key: &default_relay_identity_key_path,
        },
    )
}

fn prepare_raw_relay_config_with_defaults(
    path: &Path,
    raw: RawRelayConfig,
    unknown_field_messages: Vec<String>,
    defaults: &RelayPreparationDefaults<'_>,
) -> PreparedRelayConfig {
    #[cfg(test)]
    let raw = RawRelayConfig {
        visitor_proxy_protocol: raw
            .visitor_proxy_protocol
            .or(raw.visitor_tcp_proxy_protocol.clone()),
        visitor_proxy_trusted_networks: raw
            .visitor_proxy_trusted_networks
            .or(raw.visitor_tcp_proxy_trusted_networks.clone()),
        ..raw
    };
    let config_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let manual_cert_present = raw.cert_file.is_some() || raw.key_file.is_some();
    let acme_present = raw.acme.is_some();
    let managed = raw.control.is_some();

    let mut extra_messages = Vec::new();
    let trace_export = match parse_trace_export_config(
        raw.otlp_traces_endpoint.as_deref(),
        raw.trace_sample_ratio,
    ) {
        Ok(config) => config,
        Err(message) => {
            extra_messages.push(message);
            None
        }
    };

    let ca_file = raw.ca_file.map(|path| {
        if path.as_os_str().is_empty() {
            path
        } else {
            resolve_path(config_dir, &path)
        }
    });
    let identity_key_defaulted = raw.identity_key.is_none();

    PreparedRelayConfig {
        role: ConfigRole::Relay,
        hostname: raw.hostname,
        log_level: raw.log_level.unwrap_or_default(),
        log_format: raw.log_format.unwrap_or_default(),
        trace_export,
        visitor_listeners: prepare_defaulted_listeners(raw.visitor_listeners),
        tunnel_listeners: prepare_defaulted_listeners(raw.tunnel_listeners),
        readiness_listeners: raw.readiness_listeners,
        metrics_listeners: raw.metrics_listeners,
        http_redirect_listeners: raw.http_redirect_listeners,
        http_redirect_https_port: raw.http_redirect_https_port,
        graceful_shutdown_duration: raw
            .graceful_shutdown_duration
            .unwrap_or_else(|| "60s".to_owned()),
        visitor_proxy_protocol: raw.visitor_proxy_protocol,
        visitor_proxy_trusted_networks: raw.visitor_proxy_trusted_networks,
        manual_cert_present,
        acme_present,
        manual_cert_file: if !acme_present {
            Some(resolve_path_with_default(
                raw.cert_file,
                config_dir,
                defaults.default_relay_cert_file,
            ))
        } else {
            None
        },
        manual_key_file: if !acme_present {
            Some(resolve_path_with_default(
                raw.key_file,
                config_dir,
                defaults.default_relay_key_file,
            ))
        } else {
            None
        },
        acme: if acme_present && !manual_cert_present {
            raw.acme.map(|acme| {
                prepare_acme_config(acme, config_dir, defaults.default_relay_acme_state_dir)
            })
        } else {
            None
        },
        tunnels: raw.tunnel.into_iter().map(prepare_relay_tunnel).collect(),
        tunnels_from_items: false,
        without_file: false,
        unknown_field_messages,
        control: raw.control,
        ca_file,
        identity_key: prepare_relay_identity_key(
            raw.identity_key,
            config_dir,
            managed,
            defaults.default_relay_identity_key,
        ),
        identity_key_defaulted,
        create_missing_identity_key: false,
        check_manual_tls_material: true,
        extra_messages,
        overrides: ConfigOverrideReport::default(),
        override_sources: Vec::new(),
    }
}

fn prepare_relay_identity_key(
    identity_key: Option<PathBuf>,
    config_dir: &Path,
    managed: bool,
    default_relay_identity_key: &dyn Fn() -> Result<PathBuf, XdgPathError>,
) -> Option<PreparedValue<PathBuf>> {
    match identity_key {
        Some(path) if path.as_os_str().is_empty() => Some(PreparedValue::Ready(path)),
        Some(path) => Some(PreparedValue::Ready(resolve_path(config_dir, &path))),
        None if managed => Some(resolve_default_path(default_relay_identity_key)),
        None => None,
    }
}

fn prepare_relay_tunnel(raw: RawRelayTunnelConfig) -> PreparedRelayTunnelConfig {
    PreparedRelayTunnelConfig {
        visitor_hostnames: raw.visitor_hostnames,
        allow_hosts: raw.allow_hosts,
        #[cfg(test)]
        allow_peers: raw.allow_peers,
        http_redirect: raw.http_redirect,
        visitor_networks: raw.visitor_networks,
        item_label: None,
    }
}

fn select_relay_config_with_default(
    config: Option<PathBuf>,
    default_config_path: impl FnOnce() -> Result<PathBuf, XdgPathError>,
) -> Result<SelectedRelayConfig, XdgPathError> {
    match config {
        Some(path) => Ok(SelectedRelayConfig::Explicit(path)),
        None => {
            let path = default_config_path()?;
            // Only a missing file means "no file". Anything else there, or an unreadable
            // path, is selected so reading it reports the problem.
            match std::fs::symlink_metadata(&path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    Ok(SelectedRelayConfig::None)
                }
                _ => Ok(SelectedRelayConfig::Discovered(path)),
            }
        }
    }
}

/// Projects an explicit root `cert-file` from `relay.toml` without applying XDG defaults.
pub(crate) fn project_relay_cert_file(path: &Path) -> Result<Option<PathBuf>, ConfigFileError> {
    let raw = load_raw_relay_document(path)?;
    let config_dir = path.parent().unwrap_or_else(|| Path::new("."));
    Ok(raw.cert_file.map(|path| resolve_path(config_dir, &path)))
}

/// Projects an explicit root `key-file` from `relay.toml` without applying XDG defaults.
pub(crate) fn project_relay_key_file(path: &Path) -> Result<Option<PathBuf>, ConfigFileError> {
    let raw = load_raw_relay_document(path)?;
    let config_dir = path.parent().unwrap_or_else(|| Path::new("."));
    Ok(raw.key_file.map(|path| resolve_path(config_dir, &path)))
}

/// Projects and validates an explicit root `hostname` from `relay.toml`.
pub(crate) fn project_relay_hostname(
    path: &Path,
) -> Result<Option<RelayHostname>, ConfigFileError> {
    let raw = load_raw_relay_document(path)?;
    let mut messages = Vec::new();
    let hostname =
        raw.hostname.and_then(
            |hostname| match RelayHostname::try_from(hostname.as_str()) {
                Ok(hostname) => Some(hostname),
                Err(error) => {
                    messages.push(format!("hostname is invalid: {error}"));
                    None
                }
            },
        );
    if messages.is_empty() {
        Ok(hostname)
    } else {
        Err(ConfigFileError::Validation {
            path: path.to_path_buf(),
            section: "relay",
            messages,
        })
    }
}

/// Resolves the Relay certificate output path for `runewarp relay cert`: `--cert-file`, then
/// `RUNEWARP_RELAY_CERT_FILE`, then `cert-file` in `relay.toml`, then the default.
pub(crate) fn resolve_relay_cert_file(
    config: Option<PathBuf>,
    cert_file: Option<PathBuf>,
    environment: &ConfigEnvironment,
) -> Result<PathBuf, MaterialDirectoryError> {
    resolve_material_path(
        config.or_else(|| environment.config_path(ConfigRole::Relay)),
        cert_file.or_else(|| environment_path(ConfigRole::Relay, "cert-file", environment)),
        default_relay_config_path,
        project_relay_cert_file,
        default_relay_cert_path,
    )
}

/// Resolves the Relay private key output path for `runewarp relay cert`: `--key-file`, then
/// `RUNEWARP_RELAY_KEY_FILE`, then `key-file` in `relay.toml`, then the default.
pub(crate) fn resolve_relay_key_file(
    config: Option<PathBuf>,
    key_file: Option<PathBuf>,
    environment: &ConfigEnvironment,
) -> Result<PathBuf, MaterialDirectoryError> {
    resolve_material_path(
        config.or_else(|| environment.config_path(ConfigRole::Relay)),
        key_file.or_else(|| environment_path(ConfigRole::Relay, "key-file", environment)),
        default_relay_config_path,
        project_relay_key_file,
        default_relay_key_path,
    )
}

/// Resolves the Relay hostname for `runewarp relay cert`.
///
/// Precedence: `--hostname`, then `RUNEWARP_RELAY_HOSTNAME`, then root `hostname` in the selected
/// `relay.toml`. Performs no mismatch check against `relay.toml`.
pub(crate) fn resolve_relay_cert_hostname(
    config: Option<PathBuf>,
    hostname: Option<String>,
    environment: &ConfigEnvironment,
) -> Result<RelayHostname, RelayCertHostnameError> {
    let variable = || {
        ConfigRole::Relay
            .key("hostname")
            .map(|key| key.env_var(ConfigRole::Relay))
            .unwrap_or_default()
    };
    let given = match hostname {
        Some(hostname) => Some((format!("--hostname {hostname:?}"), hostname)),
        None => environment
            .get(&variable())
            .map(|hostname| (format!("{}={hostname:?}", variable()), hostname.to_owned())),
    };
    if let Some((label, hostname)) = given {
        return RelayHostname::try_from(hostname.as_str()).map_err(|error| {
            RelayCertHostnameError::Invalid {
                message: format!("hostname is invalid: {error} (from {label})"),
            }
        });
    }

    let config = config.or_else(|| environment.config_path(ConfigRole::Relay));
    let configured_hostname = if let Some(config_path) =
        candidate_config_path_with_default(config, default_relay_config_path)
    {
        project_relay_hostname(&config_path).map_err(RelayCertHostnameError::ConfigFile)?
    } else {
        None
    };

    configured_hostname.ok_or(RelayCertHostnameError::Missing)
}

fn load_raw_relay_document(path: &Path) -> Result<RawRelayConfig, ConfigFileError> {
    let document = load_config_document(path, "relay")?;
    let unknown_field_messages = collect_relay_unknown_field_messages(ConfigRole::Relay, &document);
    if !unknown_field_messages.is_empty() {
        return Err(ConfigFileError::Validation {
            path: path.to_path_buf(),
            section: "relay",
            messages: unknown_field_messages,
        });
    }
    deserialize_document::<RawRelayConfig>(path, "relay", &document)
}

#[derive(Debug)]
pub enum RelayCertHostnameError {
    ConfigFile(ConfigFileError),
    Missing,
    Invalid { message: String },
}

impl fmt::Display for RelayCertHostnameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConfigFile(error) => write!(formatter, "{error}"),
            Self::Missing => formatter.write_str(
                "Relay hostname is required via --hostname, RUNEWARP_RELAY_HOSTNAME, or hostname in relay.toml",
            ),
            Self::Invalid { message } => formatter.write_str(message),
        }
    }
}

impl std::error::Error for RelayCertHostnameError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ConfigFile(error) => Some(error),
            Self::Missing | Self::Invalid { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::config::preparation::PreparedDirectory;
    use std::fs;
    use std::path::PathBuf;

    use tempfile::tempdir;

    use super::{
        PreparedValue, RelayRuntimeArgs, SelectedRelayConfig, prepare_relay_config_from_cli,
        prepare_relay_config_from_path,
    };
    use crate::config::{LogFormat, LogLevel, RawAcmeConfig, RawRelayConfig, RawRelayTunnelConfig};
    use crate::{RelayHostname, generate_self_signed_relay_certificate};

    #[test]
    fn relay_config_selection_prefers_the_explicit_path() -> Result<(), Box<dyn std::error::Error>>
    {
        let explicit = PathBuf::from("/tmp/explicit-relay.toml");

        let selected = super::select_relay_config_with_default(Some(explicit.clone()), || {
            Ok(PathBuf::from("/tmp/default-relay.toml"))
        })?;

        assert_eq!(selected, SelectedRelayConfig::Explicit(explicit));
        Ok(())
    }

    #[test]
    fn relay_config_selection_uses_the_default_path_only_when_it_exists()
    -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempdir()?;
        let default = tempdir.path().join("relay.toml");
        let selected = super::select_relay_config_with_default(None, || Ok(default.clone()))?;
        assert_eq!(selected, SelectedRelayConfig::None);

        fs::write(&default, "hostname = \"relay.example.test\"\n")?;
        let selected = super::select_relay_config_with_default(None, || Ok(default.clone()))?;
        assert_eq!(selected, SelectedRelayConfig::Discovered(default));

        // Anything at the default path is selected, so reading it reports the problem
        // instead of silently starting from flags alone.
        let directory = tempdir.path().join("relay.toml.d");
        fs::create_dir(&directory)?;
        let selected = super::select_relay_config_with_default(None, || Ok(directory.clone()))?;
        assert_eq!(selected, SelectedRelayConfig::Discovered(directory));
        Ok(())
    }

    #[test]
    fn relay_preparation_defaults_listeners_and_resolves_manual_files()
    -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempdir()?;
        fs::write(
            tempdir.path().join("relay.toml"),
            r#"
hostname = "relay.example.test"
cert-file = "certs/relay.crt"
key-file = "certs/relay.key"

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
"#,
        )?;

        let prepared = prepare_relay_config_from_path(&tempdir.path().join("relay.toml"))?;

        assert_eq!(prepared.hostname, Some("relay.example.test".to_owned()));
        assert_eq!(prepared.log_level, LogLevel::Info);
        assert_eq!(
            prepared.visitor_listeners,
            vec![
                super::PreparedListenerAddress::implicit_default("0.0.0.0:443"),
                super::PreparedListenerAddress::implicit_default("[::]:443"),
            ]
        );
        assert_eq!(
            prepared.tunnel_listeners,
            vec![
                super::PreparedListenerAddress::implicit_default("0.0.0.0:443"),
                super::PreparedListenerAddress::implicit_default("[::]:443"),
            ]
        );
        assert_eq!(prepared.readiness_listeners, None);
        assert_eq!(prepared.metrics_listeners, None);
        assert_eq!(prepared.graceful_shutdown_duration, "60s");
        assert!(prepared.manual_cert_present);
        assert!(!prepared.acme_present);
        assert_eq!(
            prepared.manual_cert_file,
            Some(PreparedValue::Ready(tempdir.path().join("certs/relay.crt")))
        );
        assert_eq!(
            prepared.manual_key_file,
            Some(PreparedValue::Ready(tempdir.path().join("certs/relay.key")))
        );
        assert_eq!(
            prepared.tunnels[0].visitor_hostnames,
            Some(vec!["app.example.test".to_owned()])
        );
        Ok(())
    }

    #[test]
    fn relay_preparation_overrides_hostname_and_ca_file_from_runtime()
    -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempdir()?;
        fs::write(
            tempdir.path().join("relay.toml"),
            r#"
hostname = "configured.example.test"
ca-file = "config-ca.crt"

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
"#,
        )?;

        let prepared = prepare_relay_config_from_cli(
            Some(&tempdir.path().join("relay.toml")),
            RelayRuntimeArgs::default()
                .flag("ca-file", "cli-ca.crt")
                .env("RUNEWARP_RELAY_HOSTNAME", "env.example.test")
                .flag("hostname", "overridden.example.test"),
        )?;

        assert_eq!(
            prepared.hostname,
            Some("overridden.example.test".to_owned())
        );
        assert_eq!(prepared.ca_file, Some(std::path::absolute("cli-ca.crt")?));
        Ok(())
    }

    #[test]
    fn relay_preparation_resolves_log_format_from_config_and_runtime()
    -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempdir()?;
        let path = tempdir.path().join("relay.toml");
        let body = r#"
hostname = "relay.example.test"

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
"#;
        let runtime = |log_format: Option<LogFormat>| match log_format {
            None => RelayRuntimeArgs::default(),
            Some(LogFormat::Text) => RelayRuntimeArgs::default().flag("log-format", "text"),
            Some(LogFormat::Json) => RelayRuntimeArgs::default().flag("log-format", "json"),
        };

        fs::write(&path, body)?;
        assert_eq!(
            prepare_relay_config_from_cli(Some(&path), runtime(None))?.log_format,
            LogFormat::Text
        );

        fs::write(&path, format!("log-format = \"json\"\n{body}"))?;
        assert_eq!(
            prepare_relay_config_from_cli(Some(&path), runtime(None))?.log_format,
            LogFormat::Json
        );
        assert_eq!(
            prepare_relay_config_from_cli(Some(&path), runtime(Some(LogFormat::Text)))?.log_format,
            LogFormat::Text
        );
        Ok(())
    }

    #[test]
    fn relay_config_reads_optional_trace_export_keys() -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempdir()?;
        let path = tempdir.path().join("relay.toml");
        let hostname =
            RelayHostname::try_from("relay.example.test").map_err(|error| error.to_string())?;
        generate_self_signed_relay_certificate(
            &tempdir.path().join("relay.crt"),
            &tempdir.path().join("relay.key"),
            &hostname,
        )?;
        let body = r#"
hostname = "relay.example.test"
cert-file = "relay.crt"
key-file = "relay.key"

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
"#;
        fs::write(&path, body)?;
        assert_eq!(crate::load_relay_config(&path)?.trace_export, None);

        fs::write(
            &path,
            format!(
                "otlp-traces-endpoint = \"http://127.0.0.1:4318\"\ntrace-sample-ratio = 0.5\n{body}"
            ),
        )?;
        let trace_export = crate::load_relay_config(&path)?
            .trace_export
            .ok_or("trace export configured")?;
        assert_eq!(
            trace_export.endpoint().to_string(),
            "http://127.0.0.1:4318/v1/traces"
        );
        assert_eq!(trace_export.sample_ratio(), 0.5);

        fs::write(
            &path,
            format!(
                "otlp-traces-endpoint = \"http://127.0.0.1:4318\"\ntrace-sample-ratio = 1\n{body}"
            ),
        )?;
        assert_eq!(
            crate::load_relay_config(&path)?
                .trace_export
                .map(|config| config.sample_ratio()),
            Some(1.0)
        );

        for (keys, expected) in [
            (
                "otlp-traces-endpoint = \"ftp://collector\"\n",
                "scheme must be http or https",
            ),
            (
                "otlp-traces-endpoint = \"http://127.0.0.1:4318\"\ntrace-sample-ratio = 2.0\n",
                "trace-sample-ratio must be between 0 and 1",
            ),
            (
                "trace-sample-ratio = 0.5\n",
                "trace-sample-ratio requires otlp-traces-endpoint",
            ),
        ] {
            fs::write(&path, format!("{keys}{body}"))?;
            let error = crate::load_relay_config(&path)
                .expect_err("invalid trace export config")
                .to_string();
            assert!(error.contains(expected), "{error}");
        }
        Ok(())
    }

    #[test]
    fn relay_preparation_uses_injected_xdg_defaults_for_manual_material_and_acme_state()
    -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempdir()?;
        let config_path = tempdir.path().join("relay.toml");
        let default_cert_file = tempdir.path().join("xdg-data/runewarp/relay.crt");
        let default_key_file = tempdir.path().join("xdg-data/runewarp/relay.key");
        let default_acme_state_dir = tempdir.path().join("xdg-state/runewarp/acme");

        let manual = super::prepare_raw_relay_config_with_defaults(
            &config_path,
            RawRelayConfig {
                log_level: Some(LogLevel::Info),
                log_format: Some(LogFormat::Text),
                otlp_traces_endpoint: None,
                trace_sample_ratio: None,
                control: None,
                ca_file: None,
                hostname: Some("relay.example.test".to_owned()),
                cert_file: None,
                key_file: None,
                identity_key: None,
                acme: None,
                visitor_listeners: None,
                tunnel_listeners: None,
                readiness_listeners: None,
                metrics_listeners: None,
                http_redirect_listeners: None,
                http_redirect_https_port: None,
                graceful_shutdown_duration: None,
                visitor_proxy_protocol: None,
                visitor_proxy_trusted_networks: None,
                visitor_tcp_proxy_protocol: None,
                visitor_tcp_proxy_trusted_networks: None,
                tunnel: vec![RawRelayTunnelConfig {
                    visitor_hostnames: Some(vec!["app.example.test".to_owned()]),
                    allow_peers: None,
                    allow_hosts: Some(vec![
                        "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md".to_owned(),
                    ]),
                    http_redirect: None,
                    visitor_networks: None,
                }],
            },
            Vec::new(),
            &super::RelayPreparationDefaults {
                default_relay_cert_file: &|| Ok(default_cert_file.clone()),
                default_relay_key_file: &|| Ok(default_key_file.clone()),
                default_relay_acme_state_dir: &|| Ok(default_acme_state_dir.clone()),
                default_relay_identity_key: &|| Ok(tempdir.path().join("unused-identity-key")),
            },
        );

        assert_eq!(
            manual.manual_cert_file,
            Some(PreparedValue::Ready(default_cert_file))
        );
        assert_eq!(
            manual.manual_key_file,
            Some(PreparedValue::Ready(default_key_file))
        );
        assert_eq!(
            manual.visitor_listeners,
            vec![
                super::PreparedListenerAddress::implicit_default("0.0.0.0:443"),
                super::PreparedListenerAddress::implicit_default("[::]:443"),
            ]
        );
        assert_eq!(
            manual.tunnel_listeners,
            vec![
                super::PreparedListenerAddress::implicit_default("0.0.0.0:443"),
                super::PreparedListenerAddress::implicit_default("[::]:443"),
            ]
        );
        assert_eq!(manual.readiness_listeners, None);
        assert_eq!(manual.graceful_shutdown_duration, "60s");

        let acme = super::prepare_raw_relay_config_with_defaults(
            &config_path,
            RawRelayConfig {
                log_level: Some(LogLevel::Off),
                log_format: Some(LogFormat::Text),
                otlp_traces_endpoint: None,
                trace_sample_ratio: None,
                control: None,
                ca_file: None,
                hostname: Some("relay.example.test".to_owned()),
                cert_file: None,
                key_file: None,
                identity_key: None,
                acme: Some(RawAcmeConfig {
                    email: Some("admin@example.test".to_owned()),
                    directory: None,
                    directory_ca_file: None,
                    state_dir: None,
                }),
                visitor_listeners: None,
                tunnel_listeners: None,
                readiness_listeners: None,
                metrics_listeners: None,
                http_redirect_listeners: None,
                http_redirect_https_port: None,
                graceful_shutdown_duration: None,
                visitor_proxy_protocol: None,
                visitor_proxy_trusted_networks: None,
                visitor_tcp_proxy_protocol: None,
                visitor_tcp_proxy_trusted_networks: None,
                tunnel: vec![RawRelayTunnelConfig {
                    visitor_hostnames: Some(vec!["app.example.test".to_owned()]),
                    allow_peers: None,
                    allow_hosts: Some(vec![
                        "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md".to_owned(),
                    ]),
                    http_redirect: None,
                    visitor_networks: None,
                }],
            },
            Vec::new(),
            &super::RelayPreparationDefaults {
                default_relay_cert_file: &|| Ok(tempdir.path().join("unused.crt")),
                default_relay_key_file: &|| Ok(tempdir.path().join("unused.key")),
                default_relay_acme_state_dir: &|| Ok(default_acme_state_dir.clone()),
                default_relay_identity_key: &|| Ok(tempdir.path().join("unused-identity-key")),
            },
        );

        assert_eq!(acme.log_level, LogLevel::Off);
        let prepared_acme = acme.acme.expect("expected prepared relay acme config");
        assert_eq!(
            prepared_acme.state_directory,
            PreparedDirectory::Defaulted(PreparedValue::Ready(default_acme_state_dir))
        );
        Ok(())
    }

    #[test]
    fn relay_preparation_resolves_relative_acme_state_dir_from_the_config_directory()
    -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempdir()?;
        let config_path = tempdir.path().join("nested").join("relay.toml");

        let prepared = super::prepare_raw_relay_config_with_defaults(
            &config_path,
            RawRelayConfig {
                log_level: Some(LogLevel::Off),
                log_format: Some(LogFormat::Text),
                otlp_traces_endpoint: None,
                trace_sample_ratio: None,
                control: None,
                ca_file: None,
                hostname: Some("relay.example.test".to_owned()),
                cert_file: None,
                key_file: None,
                identity_key: None,
                acme: Some(RawAcmeConfig {
                    email: Some("admin@example.test".to_owned()),
                    directory: None,
                    directory_ca_file: None,
                    state_dir: Some(PathBuf::from("acme-state")),
                }),
                visitor_listeners: Some(vec!["127.0.0.1:8443".to_owned()]),
                tunnel_listeners: Some(vec!["127.0.0.1:9443".to_owned()]),
                readiness_listeners: Some(vec!["127.0.0.1:9000".to_owned()]),
                metrics_listeners: None,
                http_redirect_listeners: None,
                http_redirect_https_port: None,
                graceful_shutdown_duration: Some("45s".to_owned()),
                visitor_proxy_protocol: None,
                visitor_proxy_trusted_networks: None,
                visitor_tcp_proxy_protocol: None,
                visitor_tcp_proxy_trusted_networks: None,
                tunnel: vec![RawRelayTunnelConfig {
                    visitor_hostnames: Some(vec!["app.example.test".to_owned()]),
                    allow_peers: None,
                    allow_hosts: Some(vec![
                        "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md".to_owned(),
                    ]),
                    http_redirect: None,
                    visitor_networks: None,
                }],
            },
            Vec::new(),
            &super::RelayPreparationDefaults {
                default_relay_cert_file: &|| Ok(tempdir.path().join("unused.crt")),
                default_relay_key_file: &|| Ok(tempdir.path().join("unused.key")),
                default_relay_acme_state_dir: &|| Ok(tempdir.path().join("unused-acme")),
                default_relay_identity_key: &|| Ok(tempdir.path().join("unused-identity-key")),
            },
        );

        assert_eq!(
            prepared.visitor_listeners,
            vec![super::PreparedListenerAddress::explicit(
                "127.0.0.1:8443".to_owned()
            )]
        );
        assert_eq!(
            prepared.tunnel_listeners,
            vec![super::PreparedListenerAddress::explicit(
                "127.0.0.1:9443".to_owned()
            )]
        );
        assert_eq!(
            prepared.readiness_listeners,
            Some(vec!["127.0.0.1:9000".to_owned()])
        );
        assert_eq!(prepared.graceful_shutdown_duration, "45s");
        assert_eq!(
            prepared.acme.expect("acme").state_directory,
            PreparedDirectory::Explicit(tempdir.path().join("nested").join("acme-state"))
        );
        Ok(())
    }

    #[test]
    fn explicit_default_addresses_are_not_marked_implicit() -> Result<(), Box<dyn std::error::Error>>
    {
        let tempdir = tempfile::tempdir()?;
        let path = tempdir.path().join("relay.toml");
        fs::write(
            &path,
            r#"
hostname = "relay.example.test"
visitor-listeners = ["0.0.0.0:443", "[::]:443"]
tunnel-listeners = ["0.0.0.0:443", "[::]:443"]
"#,
        )?;
        let prepared = prepare_relay_config_from_path(&path)?;
        assert_eq!(
            prepared.visitor_listeners,
            vec![
                super::PreparedListenerAddress::explicit("0.0.0.0:443".to_owned()),
                super::PreparedListenerAddress::explicit("[::]:443".to_owned()),
            ]
        );
        assert_eq!(
            prepared.tunnel_listeners,
            vec![
                super::PreparedListenerAddress::explicit("0.0.0.0:443".to_owned()),
                super::PreparedListenerAddress::explicit("[::]:443".to_owned()),
            ]
        );
        Ok(())
    }
}
