use crate::config::endpoint::{
    EndpointConfigResolutionError, EndpointRuntimeArgs, SelectedEndpointConfig,
};
use crate::config::preparation::control::{
    PreparedControlSection, prepare_control_section, prepare_control_section_without_config,
};
use crate::config::preparation::{
    PreparedDirectory, PreparedValue, resolve_default_path, resolve_path, resolve_path_with_default,
};
use crate::config::{
    ConfigFileError, GlobalLogConfig, LogLevel, RawEndpointAcmeConfig, RawEndpointConfig,
    RawEndpointServiceConfig, collect_endpoint_unknown_field_messages,
    deserialize_selected_section, load_global_log_config_from_path,
    load_optional_selected_section_value,
};
use crate::trust::{RelayTrust, ResolveRelayTrustError, resolve_relay_trust_with_default};
use crate::{
    XdgPathError, default_config_path, default_endpoint_acme_state_dir,
    default_endpoint_relay_ca_path,
};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedEndpointConfig {
    pub(crate) max_visitor_streams: usize,
    pub(crate) graceful_shutdown_duration: String,
    pub(crate) metrics_bind_address: Option<String>,
    pub(crate) selected_path: Option<PathBuf>,
    pub(crate) relay_address: Option<String>,
    pub(crate) relay_addresses: Option<Vec<String>>,
    pub(crate) log_level: LogLevel,
    pub(crate) log_format: crate::LogFormat,
    pub(crate) trace_export: Option<crate::TraceExportConfig>,
    pub(crate) trust: PreparedEndpointTrust,
    pub(crate) identity_key: PreparedValue<PathBuf>,
    pub(crate) services: Vec<PreparedEndpointServiceConfig>,
    pub(crate) manual_service_cert_present: bool,
    pub(crate) manual_service_cert_directory: Option<PreparedValue<PathBuf>>,
    pub(crate) acme_present: bool,
    pub(crate) acme: Option<PreparedEndpointAcmeConfig>,
    pub(crate) unknown_field_messages: Vec<String>,
    pub(crate) control: PreparedControlSection,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PreparedEndpointTrust {
    System,
    CaFile(PreparedValue<PathBuf>),
    InvalidMode(String),
    UnexpectedRelayCaFile,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedEndpointAcmeConfig {
    pub(crate) email: Option<String>,
    pub(crate) state_directory: PreparedDirectory,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedEndpointServiceConfig {
    pub(crate) public_hostnames: Option<Vec<String>>,
    pub(crate) backend_address: Option<String>,
    pub(crate) tls_mode: PreparedEndpointTlsMode,
    pub(crate) proxy_protocol: Option<String>,
}

struct EndpointPreparationDefaults<'a> {
    default_identity_key: &'a dyn Fn() -> Result<PathBuf, XdgPathError>,
    default_service_cert_directory: &'a dyn Fn() -> Result<PathBuf, XdgPathError>,
    default_relay_ca_path: &'a dyn Fn() -> Result<PathBuf, XdgPathError>,
    default_endpoint_acme_state_dir: &'a dyn Fn() -> Result<PathBuf, XdgPathError>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PreparedEndpointTlsMode {
    Passthrough,
    Terminate,
    Invalid(String),
}

pub(crate) fn prepare_endpoint_config_from_cli(
    config: Option<PathBuf>,
    runtime: EndpointRuntimeArgs,
) -> Result<PreparedEndpointConfig, EndpointConfigResolutionError> {
    let selected_config = select_endpoint_config_with_default(config, default_config_path)
        .map_err(EndpointConfigResolutionError::XdgPath)?;
    prepare_selected_endpoint_config(
        selected_config,
        &runtime,
        &default_identity_key_path,
        &default_service_cert_dir,
    )
}

pub(crate) fn select_endpoint_config(
    config: Option<PathBuf>,
) -> Result<SelectedEndpointConfig, XdgPathError> {
    select_endpoint_config_with_default(config, default_config_path)
}

pub(crate) fn prepare_endpoint_config_from_path(
    path: &Path,
) -> Result<PreparedEndpointConfig, ConfigFileError> {
    let Some(prepared) = prepare_optional_endpoint_config_from_path(path)? else {
        return Err(ConfigFileError::Validation {
            path: path.to_path_buf(),
            section: "client",
            messages: vec!["missing [client] section".to_owned()],
        });
    };
    Ok(prepared)
}

pub(crate) fn prepare_optional_endpoint_config_from_path(
    path: &Path,
) -> Result<Option<PreparedEndpointConfig>, ConfigFileError> {
    let Some(section_value) = load_optional_selected_section_value(path, "client")? else {
        return Ok(None);
    };
    let unknown_field_messages = collect_endpoint_unknown_field_messages(&section_value);
    let raw = deserialize_selected_section::<RawEndpointConfig>(path, "client", &section_value)?;
    let log = load_global_log_config_from_path(path)?;
    let control = prepare_control_section(path, None)?;
    Ok(Some(prepare_raw_endpoint_config(
        Some(path.to_path_buf()),
        log,
        raw,
        unknown_field_messages,
        control,
        &default_identity_key_path,
        &default_service_cert_dir,
    )))
}

pub(crate) fn prepare_selected_endpoint_config(
    selected_config: SelectedEndpointConfig,
    runtime: &EndpointRuntimeArgs,
    default_identity_key: &dyn Fn() -> Result<PathBuf, XdgPathError>,
    default_service_cert_directory: &dyn Fn() -> Result<PathBuf, XdgPathError>,
) -> Result<PreparedEndpointConfig, EndpointConfigResolutionError> {
    match selected_config {
        SelectedEndpointConfig::None => prepare_cli_only_endpoint_config(
            None,
            runtime_log_config(GlobalLogConfig::default(), runtime),
            runtime,
            default_identity_key,
            default_service_cert_directory,
        ),
        SelectedEndpointConfig::Explicit(path) | SelectedEndpointConfig::Discovered(path) => {
            prepare_selected_config_endpoint_config(
                path,
                runtime,
                default_identity_key,
                default_service_cert_directory,
            )
        }
    }
}

fn runtime_log_config(mut log: GlobalLogConfig, runtime: &EndpointRuntimeArgs) -> GlobalLogConfig {
    if let Some(format) = runtime.log_format {
        log.format = format;
    }
    log
}

fn prepare_selected_config_endpoint_config(
    path: PathBuf,
    runtime: &EndpointRuntimeArgs,
    default_identity_key: &dyn Fn() -> Result<PathBuf, XdgPathError>,
    default_service_cert_directory: &dyn Fn() -> Result<PathBuf, XdgPathError>,
) -> Result<PreparedEndpointConfig, EndpointConfigResolutionError> {
    let section_value = load_optional_selected_section_value(&path, "client")
        .map_err(EndpointConfigResolutionError::ConfigFile)?;
    let log = runtime_log_config(
        load_global_log_config_from_path(&path)
            .map_err(EndpointConfigResolutionError::ConfigFile)?,
        runtime,
    );
    let Some(section_value) = section_value else {
        return prepare_cli_only_endpoint_config(
            Some(&path),
            log,
            runtime,
            default_identity_key,
            default_service_cert_directory,
        );
    };

    let service_block_count = selected_service_block_count(&section_value);
    let mut messages = collect_endpoint_unknown_field_messages(&section_value);
    let mut raw =
        deserialize_selected_section::<RawEndpointConfig>(&path, "client", &section_value)
            .map_err(EndpointConfigResolutionError::ConfigFile)?;

    let control = prepare_control_section(&path, runtime.control_address.clone())
        .map_err(EndpointConfigResolutionError::ConfigFile)?;
    let managed = control.address.is_some();

    if managed && !runtime.relay_addresses.is_empty() {
        messages.push("--server-address may not be used with --control-address".to_owned());
    } else {
        match runtime.relay_addresses.as_slice() {
            [] => {}
            [relay_address] => {
                raw.relay_address = Some(relay_address.clone());
                raw.relay_addresses = None;
            }
            _ => {
                raw.relay_address = None;
                raw.relay_addresses = Some(runtime.relay_addresses.clone());
            }
        }
    }

    if let Some(backend_address) = &runtime.backend_address {
        if service_block_count > 0 {
            messages.push(
                "--backend-address may be used only when the selected config contributes no [[client.services]] blocks"
                    .to_owned(),
            );
        } else {
            raw.services = vec![RawEndpointServiceConfig {
                public_hostnames: None,
                backend_address: Some(backend_address.clone()),
                tls_mode: None,
                proxy_protocol: None,
            }];
        }
    }

    Ok(prepare_raw_endpoint_config(
        Some(path),
        log,
        raw,
        messages,
        control,
        default_identity_key,
        default_service_cert_directory,
    ))
}

fn prepare_cli_only_endpoint_config(
    selected_path: Option<&Path>,
    log: GlobalLogConfig,
    runtime: &EndpointRuntimeArgs,
    default_identity_key: &dyn Fn() -> Result<PathBuf, XdgPathError>,
    default_service_cert_directory: &dyn Fn() -> Result<PathBuf, XdgPathError>,
) -> Result<PreparedEndpointConfig, EndpointConfigResolutionError> {
    let mut messages = Vec::new();
    let missing_context = match selected_path {
        Some(_) => "the selected config has no [client] section",
        None => "no selected client config is available",
    };
    let control = match selected_path {
        Some(path) => prepare_control_section(path, runtime.control_address.clone())
            .map_err(EndpointConfigResolutionError::ConfigFile)?,
        None => prepare_control_section_without_config(runtime.control_address.clone()),
    };
    let managed = control.address.is_some();
    if managed {
        if !runtime.relay_addresses.is_empty() {
            messages.push("--server-address may not be used with --control-address".to_owned());
        }
        if runtime.backend_address.is_none() {
            messages.push(format!(
                "--backend-address is required when {missing_context}"
            ));
        }
    } else {
        if runtime.relay_addresses.is_empty() {
            messages.push(format!(
                "--server-address is required when {missing_context}"
            ));
        }
        if runtime.backend_address.is_none() {
            messages.push(format!(
                "--backend-address is required when {missing_context}"
            ));
        }
    }
    if !messages.is_empty() {
        return Err(EndpointConfigResolutionError::Validation {
            path: selected_path.map(Path::to_path_buf),
            messages,
        });
    }

    Ok(prepare_raw_endpoint_config(
        selected_path.map(Path::to_path_buf),
        log,
        RawEndpointConfig {
            max_visitor_streams: None,
            graceful_shutdown_duration: None,
            metrics_bind_address: None,
            relay_address: if !managed && runtime.relay_addresses.len() == 1 {
                Some(runtime.relay_addresses[0].clone())
            } else {
                None
            },
            relay_addresses: if !managed && runtime.relay_addresses.len() > 1 {
                Some(runtime.relay_addresses.clone())
            } else {
                None
            },
            relay_trust: None,
            relay_ca_file: None,
            identity_key: None,
            service_cert_dir: None,
            acme: None,
            services: vec![RawEndpointServiceConfig {
                public_hostnames: None,
                backend_address: runtime.backend_address.clone(),
                tls_mode: None,
                proxy_protocol: None,
            }],
        },
        Vec::new(),
        control,
        default_identity_key,
        default_service_cert_directory,
    ))
}

pub(crate) fn prepare_raw_endpoint_config(
    selected_path: Option<PathBuf>,
    log: GlobalLogConfig,
    raw: RawEndpointConfig,
    unknown_field_messages: Vec<String>,
    control: PreparedControlSection,
    default_identity_key: &dyn Fn() -> Result<PathBuf, XdgPathError>,
    default_service_cert_directory: &dyn Fn() -> Result<PathBuf, XdgPathError>,
) -> PreparedEndpointConfig {
    prepare_raw_endpoint_config_with_defaults(
        selected_path,
        log,
        raw,
        unknown_field_messages,
        control,
        &EndpointPreparationDefaults {
            default_identity_key,
            default_service_cert_directory,
            default_relay_ca_path: &default_endpoint_relay_ca_path,
            default_endpoint_acme_state_dir: &default_endpoint_acme_state_dir,
        },
    )
}

fn prepare_raw_endpoint_config_with_defaults(
    selected_path: Option<PathBuf>,
    log: GlobalLogConfig,
    raw: RawEndpointConfig,
    unknown_field_messages: Vec<String>,
    control: PreparedControlSection,
    defaults: &EndpointPreparationDefaults<'_>,
) -> PreparedEndpointConfig {
    let config_dir = selected_path
        .as_deref()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let manual_service_cert_present = raw.service_cert_dir.is_some();
    let acme_present = raw.acme.is_some();
    let has_terminating_service = raw
        .services
        .iter()
        .any(|service| service.tls_mode.as_deref() == Some("terminate"));

    PreparedEndpointConfig {
        max_visitor_streams: raw
            .max_visitor_streams
            .unwrap_or(crate::visitor_capacity::DEFAULT_VISITOR_CAPACITY),
        graceful_shutdown_duration: raw
            .graceful_shutdown_duration
            .unwrap_or_else(|| "60s".to_owned()),
        metrics_bind_address: raw.metrics_bind_address,
        selected_path,
        relay_address: raw.relay_address,
        relay_addresses: raw.relay_addresses,
        log_level: log.level,
        log_format: log.format,
        trace_export: log.trace_export,
        trust: prepare_endpoint_trust(
            raw.relay_trust.as_deref(),
            raw.relay_ca_file,
            &config_dir,
            defaults.default_relay_ca_path,
        ),
        identity_key: resolve_path_with_default(
            raw.identity_key,
            &config_dir,
            defaults.default_identity_key,
        ),
        services: raw
            .services
            .into_iter()
            .map(prepare_endpoint_service)
            .collect(),
        manual_service_cert_present,
        manual_service_cert_directory: match raw.service_cert_dir {
            Some(directory) => Some(PreparedValue::Ready(resolve_path(&config_dir, &directory))),
            None if !acme_present && has_terminating_service => Some(resolve_default_path(
                defaults.default_service_cert_directory,
            )),
            None => None,
        },
        acme_present,
        acme: if acme_present && !manual_service_cert_present {
            raw.acme.map(|acme| {
                prepare_endpoint_acme_config(
                    acme,
                    &config_dir,
                    defaults.default_endpoint_acme_state_dir,
                )
            })
        } else {
            None
        },
        unknown_field_messages,
        control,
    }
}

fn prepare_endpoint_trust(
    trust_mode: Option<&str>,
    relay_ca_file: Option<PathBuf>,
    config_dir: &Path,
    default_relay_ca_path: &dyn Fn() -> Result<PathBuf, XdgPathError>,
) -> PreparedEndpointTrust {
    match resolve_relay_trust_with_default(
        trust_mode,
        relay_ca_file,
        config_dir,
        default_relay_ca_path,
    ) {
        Ok(RelayTrust::System) => PreparedEndpointTrust::System,
        Ok(RelayTrust::CaFile(relay_ca_file)) => {
            PreparedEndpointTrust::CaFile(PreparedValue::Ready(relay_ca_file))
        }
        Err(ResolveRelayTrustError::InvalidMode { value }) => {
            PreparedEndpointTrust::InvalidMode(value)
        }
        Err(ResolveRelayTrustError::UnexpectedRelayCaFile) => {
            PreparedEndpointTrust::UnexpectedRelayCaFile
        }
        Err(ResolveRelayTrustError::DefaultCaPath(error)) => {
            PreparedEndpointTrust::CaFile(PreparedValue::Error(error.to_string()))
        }
    }
}

fn prepare_endpoint_acme_config(
    raw: RawEndpointAcmeConfig,
    config_dir: &Path,
    default_endpoint_acme_state_dir: &dyn Fn() -> Result<PathBuf, XdgPathError>,
) -> PreparedEndpointAcmeConfig {
    PreparedEndpointAcmeConfig {
        email: raw.email,
        state_directory: match raw.state_dir {
            Some(state_directory) => {
                PreparedDirectory::Explicit(resolve_path(config_dir, &state_directory))
            }
            None => {
                PreparedDirectory::Defaulted(resolve_default_path(default_endpoint_acme_state_dir))
            }
        },
    }
}

fn prepare_endpoint_service(raw: RawEndpointServiceConfig) -> PreparedEndpointServiceConfig {
    PreparedEndpointServiceConfig {
        public_hostnames: raw.public_hostnames,
        backend_address: raw.backend_address,
        tls_mode: match raw.tls_mode.as_deref() {
            None | Some("passthrough") => PreparedEndpointTlsMode::Passthrough,
            Some("terminate") => PreparedEndpointTlsMode::Terminate,
            Some(value) => PreparedEndpointTlsMode::Invalid(value.to_owned()),
        },
        proxy_protocol: raw.proxy_protocol,
    }
}

fn selected_service_block_count(section_value: &toml::Value) -> usize {
    section_value
        .as_table()
        .and_then(|endpoint| endpoint.get("services"))
        .and_then(toml::Value::as_array)
        .map_or(0, Vec::len)
}

fn select_endpoint_config_with_default(
    config: Option<PathBuf>,
    default_config_path: impl FnOnce() -> Result<PathBuf, XdgPathError>,
) -> Result<SelectedEndpointConfig, XdgPathError> {
    match config {
        Some(path) => Ok(SelectedEndpointConfig::Explicit(path)),
        None => {
            let path = default_config_path()?;
            if path.is_file() {
                Ok(SelectedEndpointConfig::Discovered(path))
            } else {
                Ok(SelectedEndpointConfig::None)
            }
        }
    }
}

fn default_identity_key_path() -> Result<PathBuf, XdgPathError> {
    crate::default_endpoint_identity_key_path()
}

fn default_service_cert_dir() -> Result<PathBuf, XdgPathError> {
    crate::default_service_cert_material_dir()
}

fn load_optional_raw_endpoint_section(
    path: &Path,
) -> Result<Option<RawEndpointConfig>, ConfigFileError> {
    let Some(section_value) = load_optional_selected_section_value(path, "client")? else {
        return Ok(None);
    };
    let unknown_field_messages = collect_endpoint_unknown_field_messages(&section_value);
    if !unknown_field_messages.is_empty() {
        return Err(ConfigFileError::Validation {
            path: path.to_path_buf(),
            section: "client",
            messages: unknown_field_messages,
        });
    }
    Ok(Some(deserialize_selected_section::<RawEndpointConfig>(
        path,
        "client",
        &section_value,
    )?))
}

fn project_optional_endpoint_path(
    path: &Path,
    select: impl FnOnce(&RawEndpointConfig) -> Option<PathBuf>,
) -> Result<Option<PathBuf>, ConfigFileError> {
    let Some(raw) = load_optional_raw_endpoint_section(path)? else {
        return Ok(None);
    };
    let config_dir = path.parent().unwrap_or_else(|| Path::new("."));
    Ok(select(&raw).map(|path| resolve_path(config_dir, &path)))
}

/// Projects an explicit `client.identity-key` without applying XDG defaults.
pub(crate) fn project_endpoint_identity_key_path(
    path: &Path,
) -> Result<Option<PathBuf>, ConfigFileError> {
    project_optional_endpoint_path(path, |raw| raw.identity_key.clone())
}

/// Projects an explicit `client.public-cert-dir` without applying XDG defaults.
pub(crate) fn project_service_cert_material_dir(
    path: &Path,
) -> Result<Option<PathBuf>, ConfigFileError> {
    project_optional_endpoint_path(path, |raw| raw.service_cert_dir.clone())
}

/// Returns the deduplicated, normalized list of `public-hostnames` from every
/// `[[client.services]]` entry whose `tls-mode` is `"terminate"`. Returns
/// `None` when no `[client]` section exists in the config file.
pub(crate) fn project_terminating_hostnames(
    path: &Path,
) -> Result<Option<Vec<crate::PublicHostname>>, ConfigFileError> {
    let Some(raw) = load_optional_raw_endpoint_section(path)? else {
        return Ok(None);
    };
    let mut messages = Vec::new();
    let mut hostnames = Vec::new();
    for hostname in raw
        .services
        .into_iter()
        .filter(|service| service.tls_mode.as_deref() == Some("terminate"))
        .flat_map(|service| service.public_hostnames.unwrap_or_default())
    {
        match crate::PublicHostname::try_from(hostname.as_str()) {
            Ok(hostname) => hostnames.push(hostname),
            Err(error) => messages.push(format!(
                "client.services[].public-hostnames contains invalid hostname `{hostname}`: {error}"
            )),
        }
    }
    hostnames.sort_by(|left, right| left.as_str().cmp(right.as_str()));
    hostnames.dedup();
    if messages.is_empty() {
        Ok(Some(hostnames))
    } else {
        Err(ConfigFileError::Validation {
            path: path.to_path_buf(),
            section: "client",
            messages,
        })
    }
}

pub(crate) fn resolve_endpoint_identity_key_path(
    config: Option<PathBuf>,
    directory: Option<PathBuf>,
) -> Result<PathBuf, crate::config::preparation::MaterialDirectoryError> {
    crate::config::preparation::resolve_material_directory(
        config,
        directory,
        project_endpoint_identity_key_path,
        default_identity_key_path,
    )
}

pub(crate) fn resolve_service_cert_material_dir(
    config: Option<PathBuf>,
    directory: Option<PathBuf>,
) -> Result<PathBuf, crate::config::preparation::MaterialDirectoryError> {
    crate::config::preparation::resolve_material_directory(
        config,
        directory,
        project_service_cert_material_dir,
        default_service_cert_dir,
    )
}

pub(crate) fn is_managed_endpoint_config(path: &Path) -> Result<bool, ConfigFileError> {
    let control = prepare_control_section(path, None)?;
    Ok(control.address.is_some())
}

/// Selected-config outcome for terminating Public hostname projection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedTerminatingHostnames {
    pub path: PathBuf,
    /// `None` when the selected file has no `[client]` section.
    pub hostnames: Option<Vec<crate::PublicHostname>>,
}

/// Returns whether a selected material config is managed. Missing selection is not managed.
pub(crate) fn is_managed_selected_endpoint_config(
    config: Option<PathBuf>,
) -> Result<bool, EndpointConfigResolutionError> {
    match select_endpoint_config(config).map_err(EndpointConfigResolutionError::XdgPath)? {
        SelectedEndpointConfig::Explicit(path) | SelectedEndpointConfig::Discovered(path) => {
            is_managed_endpoint_config(&path).map_err(EndpointConfigResolutionError::ConfigFile)
        }
        SelectedEndpointConfig::None => Ok(false),
    }
}

/// Selects client config and projects terminating Public hostnames.
///
/// Returns `Ok(None)` when no config is selected.
pub(crate) fn resolve_selected_terminating_hostnames(
    config: Option<PathBuf>,
) -> Result<Option<SelectedTerminatingHostnames>, EndpointConfigResolutionError> {
    let selected =
        select_endpoint_config(config).map_err(EndpointConfigResolutionError::XdgPath)?;
    let path = match selected {
        SelectedEndpointConfig::Explicit(path) | SelectedEndpointConfig::Discovered(path) => path,
        SelectedEndpointConfig::None => return Ok(None),
    };
    let hostnames =
        project_terminating_hostnames(&path).map_err(EndpointConfigResolutionError::ConfigFile)?;
    Ok(Some(SelectedTerminatingHostnames { path, hostnames }))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use tempfile::tempdir;

    use super::{
        EndpointPreparationDefaults, PreparedDirectory, PreparedEndpointTlsMode,
        PreparedEndpointTrust, PreparedValue, prepare_selected_endpoint_config,
    };
    use crate::config::endpoint::{EndpointRuntimeArgs, SelectedEndpointConfig};
    use crate::config::preparation::control::prepare_control_section_without_config;
    use crate::config::{
        GlobalLogConfig, LogFormat, LogLevel, RawEndpointAcmeConfig, RawEndpointConfig,
        RawEndpointServiceConfig,
    };

    #[test]
    fn endpoint_config_selection_discovers_the_default_config_path()
    -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempdir()?;
        let discovered_path = tempdir.path().join("config.toml");
        fs::write(
            &discovered_path,
            "[client]\nserver-address = \"tunnel.example.test\"\n",
        )?;

        let selected =
            super::select_endpoint_config_with_default(None, || Ok(discovered_path.clone()))?;

        assert_eq!(
            selected,
            SelectedEndpointConfig::Discovered(discovered_path)
        );
        Ok(())
    }

    #[test]
    fn cli_only_preparation_builds_a_catch_all_service_when_no_config_is_selected()
    -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempdir()?;
        let identity_key = tempdir.path().join("client-identity");

        let prepared = prepare_selected_endpoint_config(
            SelectedEndpointConfig::None,
            &EndpointRuntimeArgs {
                relay_addresses: vec!["tunnel.example.test".to_owned()],
                backend_address: Some("backend.internal:443".to_owned()),
                control_address: None,
                log_format: None,
            },
            &|| Ok(identity_key.clone()),
            &|| Ok(tempdir.path().join("unused-public-cert")),
        )?;

        assert_eq!(prepared.selected_path, None);
        assert_eq!(
            prepared.relay_address,
            Some("tunnel.example.test".to_owned())
        );
        assert_eq!(prepared.relay_addresses, None);
        assert_eq!(prepared.log_level, LogLevel::Info);
        assert_eq!(prepared.trust, PreparedEndpointTrust::System);
        assert_eq!(prepared.identity_key, PreparedValue::Ready(identity_key));
        assert_eq!(prepared.services.len(), 1);
        assert_eq!(prepared.services[0].public_hostnames, None);
        assert_eq!(
            prepared.services[0].backend_address,
            Some("backend.internal:443".to_owned())
        );
        assert_eq!(
            prepared.services[0].tls_mode,
            PreparedEndpointTlsMode::Passthrough
        );
        Ok(())
    }

    #[test]
    fn selected_config_without_an_endpoint_section_still_supports_runtime_only_startup()
    -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempdir()?;
        let config_path = tempdir.path().join("config.toml");
        let identity_key = tempdir.path().join("client-identity");
        fs::write(
            &config_path,
            r#"
[server]
hostname = "tunnel.example.test"
"#,
        )?;

        let prepared = prepare_selected_endpoint_config(
            SelectedEndpointConfig::Explicit(config_path.clone()),
            &EndpointRuntimeArgs {
                relay_addresses: vec!["tunnel.example.test".to_owned()],
                backend_address: Some("backend.internal:443".to_owned()),
                control_address: None,
                log_format: None,
            },
            &|| Ok(identity_key.clone()),
            &|| Ok(tempdir.path().join("unused-public-cert")),
        )?;

        assert_eq!(prepared.selected_path, Some(config_path));
        assert_eq!(prepared.identity_key, PreparedValue::Ready(identity_key));
        assert_eq!(prepared.services.len(), 1);
        assert_eq!(prepared.services[0].public_hostnames, None);
        assert_eq!(
            prepared.services[0].backend_address,
            Some("backend.internal:443".to_owned())
        );
        Ok(())
    }

    #[test]
    fn preparation_uses_injected_xdg_defaults_for_trust_identity_and_acme()
    -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempdir()?;
        let config_path = tempdir.path().join("config.toml");
        let identity_key = tempdir.path().join("xdg-data/client/identity.key");
        let relay_ca_path = tempdir.path().join("xdg-data/client/server-ca.crt");
        let service_cert_directory = tempdir.path().join("xdg-data/client/public-cert");
        let acme_state_dir = tempdir.path().join("xdg-state/client/acme");

        let prepared = super::prepare_raw_endpoint_config_with_defaults(
            Some(config_path),
            GlobalLogConfig {
                level: LogLevel::Info,
                format: LogFormat::Text,
                trace_export: None,
            },
            RawEndpointConfig {
                max_visitor_streams: None,
                graceful_shutdown_duration: None,
                metrics_bind_address: None,
                relay_address: Some("tunnel.example.test".to_owned()),
                relay_addresses: None,
                relay_trust: Some("ca-file".to_owned()),
                relay_ca_file: None,
                identity_key: None,
                service_cert_dir: None,
                acme: Some(RawEndpointAcmeConfig {
                    email: Some("admin@example.test".to_owned()),
                    state_dir: None,
                }),
                services: vec![RawEndpointServiceConfig {
                    public_hostnames: Some(vec!["app.example.test".to_owned()]),
                    backend_address: Some("127.0.0.1:443".to_owned()),
                    tls_mode: Some("terminate".to_owned()),
                    proxy_protocol: None,
                }],
            },
            Vec::new(),
            prepare_control_section_without_config(None),
            &EndpointPreparationDefaults {
                default_identity_key: &|| Ok(identity_key.clone()),
                default_service_cert_directory: &|| Ok(service_cert_directory.clone()),
                default_relay_ca_path: &|| Ok(relay_ca_path.clone()),
                default_endpoint_acme_state_dir: &|| Ok(acme_state_dir.clone()),
            },
        );

        assert_eq!(prepared.log_level, LogLevel::Info);
        assert_eq!(prepared.identity_key, PreparedValue::Ready(identity_key));
        assert_eq!(
            prepared.trust,
            PreparedEndpointTrust::CaFile(PreparedValue::Ready(relay_ca_path))
        );
        let prepared_acme = match prepared.acme {
            Some(prepared_acme) => prepared_acme,
            None => panic!("expected prepared client acme config"),
        };
        assert_eq!(
            prepared_acme.state_directory,
            PreparedDirectory::Defaulted(PreparedValue::Ready(acme_state_dir))
        );
        Ok(())
    }

    #[test]
    fn preparation_resolves_relative_paths_from_the_selected_config_directory()
    -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempdir()?;
        let config_path = tempdir.path().join("nested").join("config.toml");
        let default_identity_key = tempdir.path().join("unused-identity");
        let default_relay_ca_path = tempdir.path().join("unused-server-ca.crt");
        let default_service_cert_directory = tempdir.path().join("unused-public-cert");
        let default_acme_state_dir = tempdir.path().join("unused-acme-state");

        let prepared = super::prepare_raw_endpoint_config_with_defaults(
            Some(config_path.clone()),
            GlobalLogConfig {
                level: LogLevel::Off,
                format: LogFormat::Text,
                trace_export: None,
            },
            RawEndpointConfig {
                max_visitor_streams: None,
                graceful_shutdown_duration: None,
                metrics_bind_address: None,
                relay_address: Some("tunnel.example.test".to_owned()),
                relay_addresses: None,
                relay_trust: Some("ca-file".to_owned()),
                relay_ca_file: Some(PathBuf::from("trust/server-ca.pem")),
                identity_key: Some(PathBuf::from("identity")),
                service_cert_dir: Some(PathBuf::from("public-cert")),
                acme: None,
                services: vec![RawEndpointServiceConfig {
                    public_hostnames: None,
                    backend_address: Some("127.0.0.1:443".to_owned()),
                    tls_mode: None,
                    proxy_protocol: None,
                }],
            },
            Vec::new(),
            prepare_control_section_without_config(None),
            &EndpointPreparationDefaults {
                default_identity_key: &|| Ok(default_identity_key.clone()),
                default_service_cert_directory: &|| Ok(default_service_cert_directory.clone()),
                default_relay_ca_path: &|| Ok(default_relay_ca_path.clone()),
                default_endpoint_acme_state_dir: &|| Ok(default_acme_state_dir.clone()),
            },
        );

        assert_eq!(prepared.log_level, LogLevel::Off);
        assert_eq!(
            prepared.identity_key,
            PreparedValue::Ready(tempdir.path().join("nested/identity"))
        );
        assert_eq!(
            prepared.trust,
            PreparedEndpointTrust::CaFile(PreparedValue::Ready(
                tempdir.path().join("nested/trust/server-ca.pem")
            ))
        );
        assert_eq!(
            prepared.manual_service_cert_directory,
            Some(PreparedValue::Ready(
                tempdir.path().join("nested/public-cert")
            ))
        );
        Ok(())
    }

    #[test]
    fn cli_only_preparation_uses_the_runtime_log_format() -> Result<(), Box<dyn std::error::Error>>
    {
        let tempdir = tempdir()?;
        let runtime = |log_format| EndpointRuntimeArgs {
            relay_addresses: vec!["tunnel.example.test".to_owned()],
            backend_address: Some("backend.internal:443".to_owned()),
            control_address: None,
            log_format,
        };
        let prepare = |runtime: &EndpointRuntimeArgs| {
            prepare_selected_endpoint_config(
                SelectedEndpointConfig::None,
                runtime,
                &|| Ok(tempdir.path().join("client-identity")),
                &|| Ok(tempdir.path().join("unused-public-cert")),
            )
        };

        assert_eq!(prepare(&runtime(None))?.log_format, LogFormat::Text);
        assert_eq!(
            prepare(&runtime(Some(LogFormat::Json)))?.log_format,
            LogFormat::Json
        );
        Ok(())
    }

    #[test]
    fn endpoint_preparation_reads_trace_export_from_the_config_file()
    -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempdir()?;
        let path = tempdir.path().join("config.toml");
        fs::write(
            &path,
            "otlp-traces-endpoint = \"https://otel.example.test/v1/traces\"\ntrace-sample-ratio = 0.1\n\n[client]\n",
        )?;

        let prepared = super::prepare_endpoint_config_from_path(&path)?;
        let trace_export = prepared.trace_export.ok_or("trace export configured")?;
        assert_eq!(
            trace_export.endpoint().to_string(),
            "https://otel.example.test/v1/traces"
        );
        assert_eq!(trace_export.sample_ratio(), 0.1);
        Ok(())
    }

    #[test]
    fn selected_config_preparation_applies_runtime_overrides_before_validation()
    -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempdir()?;
        let identity_key = tempdir.path().join("client-identity");
        fs::create_dir(&identity_key)?;
        fs::write(
            tempdir.path().join("config.toml"),
            r#"
log-level = "off"

[client]
"#,
        )?;

        let prepared = prepare_selected_endpoint_config(
            SelectedEndpointConfig::Explicit(tempdir.path().join("config.toml")),
            &EndpointRuntimeArgs {
                relay_addresses: vec!["Tunnel.Example.Test.".to_owned()],
                backend_address: Some("backend.internal:443".to_owned()),
                control_address: None,
                log_format: None,
            },
            &|| Ok(identity_key.clone()),
            &|| Ok(tempdir.path().join("unused-public-cert")),
        )?;

        assert_eq!(
            prepared.selected_path,
            Some(tempdir.path().join("config.toml"))
        );
        assert_eq!(
            prepared.relay_address,
            Some("Tunnel.Example.Test.".to_owned())
        );
        assert_eq!(prepared.relay_addresses, None);
        assert_eq!(prepared.log_level, LogLevel::Off);
        assert_eq!(prepared.services.len(), 1);
        assert_eq!(prepared.services[0].public_hostnames, None);
        assert_eq!(
            prepared.services[0].backend_address,
            Some("backend.internal:443".to_owned())
        );
        assert_eq!(
            prepared.services[0].tls_mode,
            PreparedEndpointTlsMode::Passthrough
        );
        assert_eq!(
            prepared.identity_key,
            super::PreparedValue::Ready(identity_key)
        );
        assert_eq!(prepared.trust, PreparedEndpointTrust::System);
        Ok(())
    }
}
