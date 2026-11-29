use std::fmt;
use std::path::{Path, PathBuf};

use crate::config::preparation::control::prepare_control_section;
use crate::config::preparation::material::{candidate_config_path, resolve_material_directory};
use crate::config::preparation::{
    MaterialDirectoryError, PreparedDirectory, PreparedValue, resolve_default_path, resolve_path,
    resolve_path_with_default,
};
use crate::config::{
    ConfigFileError, GlobalLogConfig, LogFormat, LogLevel, RELAY_HOSTNAME_ENV_VAR,
    RawRelayAcmeConfig, RawRelayConfig, RawRelayTunnelConfig, collect_relay_unknown_field_messages,
    deserialize_selected_section, load_global_log_config_from_path,
    load_optional_selected_section_value,
};
use crate::{
    RelayHostname, XdgPathError, default_config_path, default_relay_acme_state_dir,
    default_relay_cert_material_dir, default_relay_identity_key_path,
};
use std::env;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayRuntimeArgs {
    pub hostname: Option<String>,
    pub control_address: Option<String>,
    /// Overrides the top-level `log-format` config key.
    pub log_format: Option<LogFormat>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedRelayConfig {
    pub(crate) hostname: Option<String>,
    pub(crate) log_level: LogLevel,
    pub(crate) log_format: LogFormat,
    pub(crate) trace_export: Option<crate::TraceExportConfig>,
    pub(crate) visitor_bind_address: Option<String>,
    pub(crate) visitor_bind_addresses: Option<Vec<String>>,
    pub(crate) tunnel_bind_address: Option<String>,
    pub(crate) tunnel_bind_addresses: Option<Vec<String>>,
    pub(crate) readiness_bind_address: Option<String>,
    pub(crate) metrics_bind_address: Option<String>,
    pub(crate) graceful_shutdown_duration: String,
    pub(crate) visitor_proxy_protocol: Option<String>,
    pub(crate) visitor_proxy_trusted_networks: Option<Vec<String>>,
    pub(crate) manual_cert_present: bool,
    pub(crate) acme_present: bool,
    pub(crate) manual_certificate_directory: Option<PreparedValue<PathBuf>>,
    pub(crate) acme: Option<PreparedRelayAcmeConfig>,
    pub(crate) tunnels: Vec<PreparedRelayTunnelConfig>,
    pub(crate) unknown_field_messages: Vec<String>,
    pub(crate) control: crate::config::preparation::control::PreparedControlSection,
    pub(crate) identity_key: Option<PreparedValue<PathBuf>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedRelayAcmeConfig {
    pub(crate) email: Option<String>,
    pub(crate) state_directory: PreparedDirectory,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedRelayTunnelConfig {
    pub(crate) public_hostnames: Option<Vec<String>>,
    pub(crate) endpoint_identity: Option<String>,
    pub(crate) endpoint_identities: Option<Vec<String>>,
}

pub(crate) fn select_relay_config_path(config: Option<PathBuf>) -> Result<PathBuf, XdgPathError> {
    select_relay_config_path_with_default(config, default_config_path)
}

pub(crate) fn prepare_relay_config_from_path(
    path: &Path,
) -> Result<PreparedRelayConfig, ConfigFileError> {
    prepare_relay_config_from_cli(path, RelayRuntimeArgs::default())
}

pub(crate) fn prepare_relay_config_from_cli(
    path: &Path,
    runtime: RelayRuntimeArgs,
) -> Result<PreparedRelayConfig, ConfigFileError> {
    let Some(section_value) = load_optional_selected_section_value(path, "server")? else {
        return Err(ConfigFileError::Validation {
            path: path.to_path_buf(),
            section: "server",
            messages: vec!["missing [server] section".to_owned()],
        });
    };
    // Check key presence before typed deserialization so malformed values cannot
    // hide the singular/plural conflict behind an unrelated shape error.
    let mut conflicts = Vec::new();
    for singular in ["public-bind-address", "tunnel-bind-address"] {
        let plural = format!("{singular}es");
        if section_value.get(singular).is_some() && section_value.get(plural.as_str()).is_some() {
            conflicts.push(format!(
                "server.{singular} and server.{plural} are mutually exclusive"
            ));
        }
    }
    if !conflicts.is_empty() {
        return Err(ConfigFileError::Validation {
            path: path.to_path_buf(),
            section: "server",
            messages: conflicts,
        });
    }
    let unknown_field_messages = collect_relay_unknown_field_messages(&section_value);
    let mut raw = deserialize_selected_section::<RawRelayConfig>(path, "server", &section_value)?;
    if let Some(hostname) = resolve_relay_hostname_runtime_override(runtime.hostname) {
        raw.hostname = Some(hostname);
    }
    let mut log = load_global_log_config_from_path(path)?;
    if let Some(format) = runtime.log_format {
        log.format = format;
    }
    let control = prepare_control_section(path, runtime.control_address)?;
    Ok(prepare_raw_relay_config(
        path,
        log,
        raw,
        unknown_field_messages,
        control,
    ))
}

struct RelayPreparationDefaults<'a> {
    default_relay_cert_directory: &'a dyn Fn() -> Result<PathBuf, XdgPathError>,
    default_relay_acme_state_dir: &'a dyn Fn() -> Result<PathBuf, XdgPathError>,
    default_relay_identity_key: &'a dyn Fn() -> Result<PathBuf, XdgPathError>,
}

fn prepare_raw_relay_config(
    path: &Path,
    log: GlobalLogConfig,
    raw: RawRelayConfig,
    unknown_field_messages: Vec<String>,
    control: crate::config::preparation::control::PreparedControlSection,
) -> PreparedRelayConfig {
    prepare_raw_relay_config_with_defaults(
        path,
        log,
        raw,
        unknown_field_messages,
        control,
        &RelayPreparationDefaults {
            default_relay_cert_directory: &default_relay_cert_material_dir,
            default_relay_acme_state_dir: &default_relay_acme_state_dir,
            default_relay_identity_key: &default_relay_identity_key_path,
        },
    )
}

fn prepare_raw_relay_config_with_defaults(
    path: &Path,
    log: GlobalLogConfig,
    raw: RawRelayConfig,
    unknown_field_messages: Vec<String>,
    control: crate::config::preparation::control::PreparedControlSection,
    defaults: &RelayPreparationDefaults<'_>,
) -> PreparedRelayConfig {
    let config_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let manual_cert_present = raw.cert_dir.is_some();
    let acme_present = raw.acme.is_some();
    let managed = control.address.is_some();

    PreparedRelayConfig {
        hostname: raw.hostname,
        log_level: log.level,
        log_format: log.format,
        trace_export: log.trace_export,
        visitor_bind_address: raw.visitor_bind_address.or_else(|| {
            raw.visitor_bind_addresses
                .is_none()
                .then(|| "0.0.0.0:443".to_owned())
        }),
        visitor_bind_addresses: raw.visitor_bind_addresses,
        tunnel_bind_address: raw.tunnel_bind_address.or_else(|| {
            raw.tunnel_bind_addresses
                .is_none()
                .then(|| "0.0.0.0:443".to_owned())
        }),
        tunnel_bind_addresses: raw.tunnel_bind_addresses,
        readiness_bind_address: raw.readiness_bind_address,
        metrics_bind_address: raw.metrics_bind_address,
        graceful_shutdown_duration: raw
            .graceful_shutdown_duration
            .unwrap_or_else(|| "60s".to_owned()),
        visitor_proxy_protocol: raw.visitor_proxy_protocol,
        visitor_proxy_trusted_networks: raw.visitor_proxy_trusted_networks,
        manual_cert_present,
        acme_present,
        manual_certificate_directory: if !acme_present {
            Some(resolve_path_with_default(
                raw.cert_dir,
                config_dir,
                defaults.default_relay_cert_directory,
            ))
        } else {
            None
        },
        acme: if acme_present && !manual_cert_present {
            raw.acme.map(|acme| {
                prepare_relay_acme_config(acme, config_dir, defaults.default_relay_acme_state_dir)
            })
        } else {
            None
        },
        tunnels: raw.tunnels.into_iter().map(prepare_relay_tunnel).collect(),
        unknown_field_messages,
        control,
        identity_key: prepare_relay_identity_key(
            raw.identity_key,
            config_dir,
            managed,
            defaults.default_relay_identity_key,
        ),
    }
}

fn prepare_relay_identity_key(
    identity_key: Option<PathBuf>,
    config_dir: &Path,
    managed: bool,
    default_relay_identity_key: &dyn Fn() -> Result<PathBuf, XdgPathError>,
) -> Option<PreparedValue<PathBuf>> {
    match identity_key {
        Some(directory) => Some(PreparedValue::Ready(resolve_path(config_dir, &directory))),
        None if managed => Some(resolve_default_path(default_relay_identity_key)),
        None => None,
    }
}

fn prepare_relay_acme_config(
    raw: RawRelayAcmeConfig,
    config_dir: &Path,
    default_relay_acme_state_dir: &dyn Fn() -> Result<PathBuf, XdgPathError>,
) -> PreparedRelayAcmeConfig {
    PreparedRelayAcmeConfig {
        email: raw.email,
        state_directory: match raw.state_dir {
            Some(state_directory) => {
                PreparedDirectory::Explicit(resolve_path(config_dir, &state_directory))
            }
            None => {
                PreparedDirectory::Defaulted(resolve_default_path(default_relay_acme_state_dir))
            }
        },
    }
}

fn prepare_relay_tunnel(raw: RawRelayTunnelConfig) -> PreparedRelayTunnelConfig {
    PreparedRelayTunnelConfig {
        public_hostnames: raw.public_hostnames,
        endpoint_identity: raw.endpoint_identity,
        endpoint_identities: raw.endpoint_identities,
    }
}

fn select_relay_config_path_with_default(
    config: Option<PathBuf>,
    default_config_path: impl FnOnce() -> Result<PathBuf, XdgPathError>,
) -> Result<PathBuf, XdgPathError> {
    match config {
        Some(path) => Ok(path),
        None => default_config_path(),
    }
}

pub(crate) fn resolve_relay_hostname_runtime_override(hostname: Option<String>) -> Option<String> {
    hostname.or_else(|| env::var(RELAY_HOSTNAME_ENV_VAR).ok())
}

/// Projects an explicit `server.cert-dir` from config without applying XDG defaults.
pub(crate) fn project_relay_cert_material_dir(
    path: &Path,
) -> Result<Option<PathBuf>, ConfigFileError> {
    let Some(raw) = load_optional_raw_relay_section(path)? else {
        return Ok(None);
    };
    let config_dir = path.parent().unwrap_or_else(|| Path::new("."));
    Ok(raw.cert_dir.map(|path| resolve_path(config_dir, &path)))
}

/// Projects and validates an explicit `server.hostname` from config.
pub(crate) fn project_relay_hostname(
    path: &Path,
) -> Result<Option<RelayHostname>, ConfigFileError> {
    let Some(raw) = load_optional_raw_relay_section(path)? else {
        return Ok(None);
    };
    let mut messages = Vec::new();
    let hostname =
        raw.hostname.and_then(
            |hostname| match RelayHostname::try_from(hostname.as_str()) {
                Ok(hostname) => Some(hostname),
                Err(error) => {
                    messages.push(format!("server.hostname is invalid: {error}"));
                    None
                }
            },
        );
    if messages.is_empty() {
        Ok(hostname)
    } else {
        Err(ConfigFileError::Validation {
            path: path.to_path_buf(),
            section: "server",
            messages,
        })
    }
}

/// Resolves the Server certificate material directory for material-management commands.
pub(crate) fn resolve_relay_cert_material_dir(
    config: Option<PathBuf>,
    directory: Option<PathBuf>,
) -> Result<PathBuf, MaterialDirectoryError> {
    resolve_material_directory(
        config,
        directory,
        project_relay_cert_material_dir,
        default_relay_cert_material_dir,
    )
}

/// Resolves the Server hostname for certificate material commands.
pub(crate) fn resolve_relay_cert_hostname(
    config: Option<PathBuf>,
    hostname: Option<String>,
) -> Result<String, RelayCertHostnameError> {
    let cli_hostname = hostname;
    let runtime_hostname = resolve_relay_hostname_runtime_override(cli_hostname.clone());
    let configured_hostname = if let Some(config_path) = candidate_config_path(config) {
        project_relay_hostname(&config_path).map_err(RelayCertHostnameError::ConfigFile)?
    } else {
        None
    };

    let hostname = match (cli_hostname, runtime_hostname, configured_hostname) {
        (Some(hostname), _, Some(configured_hostname)) => {
            let parsed = RelayHostname::try_from(hostname.as_str()).map_err(|error| {
                RelayCertHostnameError::Invalid {
                    message: format!("server.hostname is invalid: {error}"),
                }
            })?;
            if parsed != configured_hostname {
                return Err(RelayCertHostnameError::Mismatch {
                    cli_hostname: hostname,
                    configured_hostname: configured_hostname.to_string(),
                });
            }
            hostname
        }
        (Some(hostname), _, None) => hostname,
        (None, Some(hostname), _) => hostname,
        (None, None, Some(configured_hostname)) => configured_hostname.to_string(),
        (None, None, None) => return Err(RelayCertHostnameError::Missing),
    };

    RelayHostname::try_from(hostname.as_str()).map_err(|error| {
        RelayCertHostnameError::Invalid {
            message: format!("server.hostname is invalid: {error}"),
        }
    })?;
    Ok(hostname)
}

fn load_optional_raw_relay_section(path: &Path) -> Result<Option<RawRelayConfig>, ConfigFileError> {
    let Some(section_value) = load_optional_selected_section_value(path, "server")? else {
        return Ok(None);
    };
    let unknown_field_messages = collect_relay_unknown_field_messages(&section_value);
    if !unknown_field_messages.is_empty() {
        return Err(ConfigFileError::Validation {
            path: path.to_path_buf(),
            section: "server",
            messages: unknown_field_messages,
        });
    }
    Ok(Some(deserialize_selected_section::<RawRelayConfig>(
        path,
        "server",
        &section_value,
    )?))
}

#[derive(Debug)]
pub enum RelayCertHostnameError {
    ConfigFile(ConfigFileError),
    Missing,
    Mismatch {
        cli_hostname: String,
        configured_hostname: String,
    },
    Invalid {
        message: String,
    },
}

impl fmt::Display for RelayCertHostnameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConfigFile(error) => write!(formatter, "{error}"),
            Self::Missing => formatter.write_str(
                "server hostname is required via --hostname, RUNEWARP_SERVER_HOSTNAME, or server.hostname in config",
            ),
            Self::Mismatch {
                cli_hostname,
                configured_hostname,
            } => write!(
                formatter,
                "--hostname `{cli_hostname}` does not match configured server.hostname `{configured_hostname}`"
            ),
            Self::Invalid { message } => formatter.write_str(message),
        }
    }
}

impl std::error::Error for RelayCertHostnameError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ConfigFile(error) => Some(error),
            Self::Missing | Self::Mismatch { .. } | Self::Invalid { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use tempfile::tempdir;

    use super::{
        PreparedDirectory, PreparedValue, RelayRuntimeArgs, prepare_relay_config_from_cli,
        prepare_relay_config_from_path,
    };
    use crate::config::preparation::control::prepare_control_section_without_config;
    use crate::config::{
        GlobalLogConfig, LogFormat, LogLevel, RawRelayAcmeConfig, RawRelayConfig,
        RawRelayTunnelConfig,
    };

    #[test]
    fn relay_config_selection_prefers_the_explicit_path() -> Result<(), Box<dyn std::error::Error>>
    {
        let explicit = PathBuf::from("/tmp/explicit-server.toml");

        let selected =
            super::select_relay_config_path_with_default(Some(explicit.clone()), || {
                Ok(PathBuf::from("/tmp/default-server.toml"))
            })?;

        assert_eq!(selected, explicit);
        Ok(())
    }

    #[test]
    fn relay_config_selection_uses_the_default_path_when_omitted()
    -> Result<(), Box<dyn std::error::Error>> {
        let selected = super::select_relay_config_path_with_default(None, || {
            Ok(PathBuf::from("/tmp/default-server.toml"))
        })?;

        assert_eq!(selected, PathBuf::from("/tmp/default-server.toml"));
        Ok(())
    }

    #[test]
    fn relay_preparation_defaults_bind_addresses_and_resolves_manual_dir()
    -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempdir()?;
        fs::write(
            tempdir.path().join("config.toml"),
            r#"
[server]
hostname = "tunnel.example.test"
cert-dir = "server-cert"

[[server.tunnels]]
public-hostnames = ["app.example.test"]
client-identity = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
"#,
        )?;

        let prepared = prepare_relay_config_from_path(&tempdir.path().join("config.toml"))?;

        assert_eq!(prepared.hostname, Some("tunnel.example.test".to_owned()));
        assert_eq!(prepared.log_level, LogLevel::Info);
        assert_eq!(
            prepared.visitor_bind_address,
            Some("0.0.0.0:443".to_owned())
        );
        assert_eq!(prepared.tunnel_bind_address, Some("0.0.0.0:443".to_owned()));
        assert_eq!(prepared.readiness_bind_address, None);
        assert_eq!(prepared.graceful_shutdown_duration, "60s");
        assert!(prepared.manual_cert_present);
        assert!(!prepared.acme_present);
        assert_eq!(
            prepared.manual_certificate_directory,
            Some(PreparedValue::Ready(tempdir.path().join("server-cert")))
        );
        assert_eq!(
            prepared.tunnels[0].public_hostnames,
            Some(vec!["app.example.test".to_owned()])
        );
        Ok(())
    }

    #[test]
    fn relay_preparation_overrides_hostname_from_runtime() -> Result<(), Box<dyn std::error::Error>>
    {
        let tempdir = tempdir()?;
        fs::write(
            tempdir.path().join("config.toml"),
            r#"
[server]
hostname = "configured.example.test"

[[server.tunnels]]
public-hostnames = ["app.example.test"]
client-identity = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
"#,
        )?;

        let prepared = prepare_relay_config_from_cli(
            &tempdir.path().join("config.toml"),
            RelayRuntimeArgs {
                hostname: Some("overridden.example.test".to_owned()),
                control_address: None,
                log_format: None,
            },
        )?;

        assert_eq!(
            prepared.hostname,
            Some("overridden.example.test".to_owned())
        );
        Ok(())
    }

    #[test]
    fn relay_preparation_resolves_log_format_from_config_and_runtime()
    -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempdir()?;
        let path = tempdir.path().join("config.toml");
        let body = r#"
[server]
hostname = "tunnel.example.test"

[[server.tunnels]]
public-hostnames = ["app.example.test"]
client-identity = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
"#;
        let runtime = |log_format| RelayRuntimeArgs {
            hostname: None,
            control_address: None,
            log_format,
        };

        fs::write(&path, body)?;
        assert_eq!(
            prepare_relay_config_from_cli(&path, runtime(None))?.log_format,
            LogFormat::Text
        );

        fs::write(&path, format!("log-format = \"json\"\n{body}"))?;
        assert_eq!(
            prepare_relay_config_from_cli(&path, runtime(None))?.log_format,
            LogFormat::Json
        );
        assert_eq!(
            prepare_relay_config_from_cli(&path, runtime(Some(LogFormat::Text)))?.log_format,
            LogFormat::Text
        );
        Ok(())
    }

    #[test]
    fn relay_config_reads_optional_trace_export_keys() -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempdir()?;
        let path = tempdir.path().join("config.toml");
        crate::initialize_manual_relay_certificate(
            &tempdir.path().join("cert"),
            "tunnel.example.test",
        )?;
        let body = r#"
[server]
hostname = "tunnel.example.test"
cert-dir = "cert"

[[server.tunnels]]
public-hostnames = ["app.example.test"]
client-identity = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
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
        let config_path = tempdir.path().join("config.toml");
        let default_cert_dir = tempdir.path().join("xdg-data/server/cert");
        let default_acme_state_dir = tempdir.path().join("xdg-state/server/acme");

        let control = prepare_control_section_without_config(None);

        let manual = super::prepare_raw_relay_config_with_defaults(
            &config_path,
            GlobalLogConfig {
                level: LogLevel::Info,
                format: LogFormat::Text,
                trace_export: None,
            },
            RawRelayConfig {
                hostname: Some("tunnel.example.test".to_owned()),
                cert_dir: None,
                identity_key: None,
                acme: None,
                visitor_bind_address: None,
                visitor_bind_addresses: None,
                tunnel_bind_address: None,
                tunnel_bind_addresses: None,
                readiness_bind_address: None,
                metrics_bind_address: None,
                graceful_shutdown_duration: None,
                visitor_proxy_protocol: None,
                visitor_proxy_trusted_networks: None,
                tunnels: vec![RawRelayTunnelConfig {
                    public_hostnames: Some(vec!["app.example.test".to_owned()]),
                    endpoint_identity: Some(
                        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
                            .to_owned(),
                    ),
                    endpoint_identities: None,
                }],
            },
            Vec::new(),
            control.clone(),
            &super::RelayPreparationDefaults {
                default_relay_cert_directory: &|| Ok(default_cert_dir.clone()),
                default_relay_acme_state_dir: &|| Ok(default_acme_state_dir.clone()),
                default_relay_identity_key: &|| Ok(tempdir.path().join("unused-identity-key")),
            },
        );

        assert_eq!(
            manual.manual_certificate_directory,
            Some(PreparedValue::Ready(default_cert_dir))
        );
        assert_eq!(manual.visitor_bind_address, Some("0.0.0.0:443".to_owned()));
        assert_eq!(manual.tunnel_bind_address, Some("0.0.0.0:443".to_owned()));
        assert_eq!(manual.readiness_bind_address, None);
        assert_eq!(manual.graceful_shutdown_duration, "60s");

        let acme = super::prepare_raw_relay_config_with_defaults(
            &config_path,
            GlobalLogConfig {
                level: LogLevel::Off,
                format: LogFormat::Text,
                trace_export: None,
            },
            RawRelayConfig {
                hostname: Some("tunnel.example.test".to_owned()),
                cert_dir: None,
                identity_key: None,
                acme: Some(RawRelayAcmeConfig {
                    email: Some("admin@example.test".to_owned()),
                    state_dir: None,
                }),
                visitor_bind_address: None,
                visitor_bind_addresses: None,
                tunnel_bind_address: None,
                tunnel_bind_addresses: None,
                readiness_bind_address: None,
                metrics_bind_address: None,
                graceful_shutdown_duration: None,
                visitor_proxy_protocol: None,
                visitor_proxy_trusted_networks: None,
                tunnels: vec![RawRelayTunnelConfig {
                    public_hostnames: Some(vec!["app.example.test".to_owned()]),
                    endpoint_identity: Some(
                        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
                            .to_owned(),
                    ),
                    endpoint_identities: None,
                }],
            },
            Vec::new(),
            control,
            &super::RelayPreparationDefaults {
                default_relay_cert_directory: &|| Ok(tempdir.path().join("unused-cert-dir")),
                default_relay_acme_state_dir: &|| Ok(default_acme_state_dir.clone()),
                default_relay_identity_key: &|| Ok(tempdir.path().join("unused-identity-key")),
            },
        );

        assert_eq!(acme.log_level, LogLevel::Off);
        let prepared_acme = match acme.acme {
            Some(prepared_acme) => prepared_acme,
            None => panic!("expected prepared server acme config"),
        };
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
        let config_path = tempdir.path().join("nested").join("server.toml");

        let prepared = super::prepare_raw_relay_config_with_defaults(
            &config_path,
            GlobalLogConfig {
                level: LogLevel::Off,
                format: LogFormat::Text,
                trace_export: None,
            },
            RawRelayConfig {
                hostname: Some("tunnel.example.test".to_owned()),
                cert_dir: None,
                identity_key: None,
                acme: Some(RawRelayAcmeConfig {
                    email: Some("admin@example.test".to_owned()),
                    state_dir: Some(PathBuf::from("acme-state")),
                }),
                visitor_bind_address: Some("127.0.0.1:8443".to_owned()),
                visitor_bind_addresses: None,
                tunnel_bind_address: Some("127.0.0.1:9443".to_owned()),
                tunnel_bind_addresses: None,
                readiness_bind_address: Some("127.0.0.1:9000".to_owned()),
                metrics_bind_address: None,
                graceful_shutdown_duration: Some("45s".to_owned()),
                visitor_proxy_protocol: None,
                visitor_proxy_trusted_networks: None,
                tunnels: vec![RawRelayTunnelConfig {
                    public_hostnames: Some(vec!["app.example.test".to_owned()]),
                    endpoint_identity: Some(
                        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
                            .to_owned(),
                    ),
                    endpoint_identities: None,
                }],
            },
            Vec::new(),
            prepare_control_section_without_config(None),
            &super::RelayPreparationDefaults {
                default_relay_cert_directory: &|| Ok(tempdir.path().join("unused-cert-dir")),
                default_relay_acme_state_dir: &|| Ok(tempdir.path().join("unused-acme-state")),
                default_relay_identity_key: &|| Ok(tempdir.path().join("unused-identity-key")),
            },
        );

        assert_eq!(prepared.log_level, LogLevel::Off);
        assert_eq!(
            prepared.visitor_bind_address,
            Some("127.0.0.1:8443".to_owned())
        );
        assert_eq!(
            prepared.tunnel_bind_address,
            Some("127.0.0.1:9443".to_owned())
        );
        assert_eq!(
            prepared.readiness_bind_address,
            Some("127.0.0.1:9000".to_owned())
        );
        assert_eq!(prepared.graceful_shutdown_duration, "45s");
        let prepared_acme = match prepared.acme {
            Some(prepared_acme) => prepared_acme,
            None => panic!("expected prepared server acme config"),
        };
        assert_eq!(
            prepared_acme.state_directory,
            PreparedDirectory::Explicit(tempdir.path().join("nested/acme-state"))
        );
        Ok(())
    }

    #[test]
    fn relay_preparation_defaults_managed_identity_key() -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempdir()?;
        let config_path = tempdir.path().join("config.toml");
        let default_identity_dir = tempdir.path().join("xdg-data/server/identity.key");

        let prepared = super::prepare_raw_relay_config_with_defaults(
            &config_path,
            GlobalLogConfig {
                level: LogLevel::Info,
                format: LogFormat::Text,
                trace_export: None,
            },
            RawRelayConfig {
                hostname: Some("tunnel.example.test".to_owned()),
                cert_dir: Some(PathBuf::from("server-cert")),
                identity_key: None,
                acme: None,
                visitor_bind_address: None,
                visitor_bind_addresses: None,
                tunnel_bind_address: None,
                tunnel_bind_addresses: None,
                readiness_bind_address: None,
                metrics_bind_address: None,
                graceful_shutdown_duration: None,
                visitor_proxy_protocol: None,
                visitor_proxy_trusted_networks: None,
                tunnels: Vec::new(),
            },
            Vec::new(),
            prepare_control_section_without_config(Some("https://control.example.test".to_owned())),
            &super::RelayPreparationDefaults {
                default_relay_cert_directory: &|| Ok(tempdir.path().join("unused-cert-dir")),
                default_relay_acme_state_dir: &|| Ok(tempdir.path().join("unused-acme-state")),
                default_relay_identity_key: &|| Ok(default_identity_dir.clone()),
            },
        );

        assert_eq!(
            prepared.identity_key,
            Some(PreparedValue::Ready(default_identity_dir))
        );
        Ok(())
    }

    #[test]
    fn relay_preparation_leaves_static_identity_key_unset_when_omitted()
    -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempdir()?;
        let config_path = tempdir.path().join("config.toml");

        let prepared = super::prepare_raw_relay_config_with_defaults(
            &config_path,
            GlobalLogConfig {
                level: LogLevel::Info,
                format: LogFormat::Text,
                trace_export: None,
            },
            RawRelayConfig {
                hostname: Some("tunnel.example.test".to_owned()),
                cert_dir: Some(PathBuf::from("server-cert")),
                identity_key: None,
                acme: None,
                visitor_bind_address: None,
                visitor_bind_addresses: None,
                tunnel_bind_address: None,
                tunnel_bind_addresses: None,
                readiness_bind_address: None,
                metrics_bind_address: None,
                graceful_shutdown_duration: None,
                visitor_proxy_protocol: None,
                visitor_proxy_trusted_networks: None,
                tunnels: vec![RawRelayTunnelConfig {
                    public_hostnames: Some(vec!["app.example.test".to_owned()]),
                    endpoint_identity: Some(
                        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
                            .to_owned(),
                    ),
                    endpoint_identities: None,
                }],
            },
            Vec::new(),
            prepare_control_section_without_config(None),
            &super::RelayPreparationDefaults {
                default_relay_cert_directory: &|| Ok(tempdir.path().join("unused-cert-dir")),
                default_relay_acme_state_dir: &|| Ok(tempdir.path().join("unused-acme-state")),
                default_relay_identity_key: &|| {
                    panic!("static mode should not consult identity defaults")
                },
            },
        );

        assert_eq!(prepared.identity_key, None);
        Ok(())
    }
}
