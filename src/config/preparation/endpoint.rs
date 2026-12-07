use std::path::{Path, PathBuf};

use crate::config::endpoint::{
    EndpointConfigResolutionError, EndpointRuntimeArgs, SelectedEndpointConfig,
};
use crate::config::preparation::{
    PreparedAcmeConfig, PreparedValue, prepare_acme_config, resolve_path, resolve_path_with_default,
};
use crate::config::service_item::parse_service_item;
use crate::config::{
    ConfigFileError, LogFormat, LogLevel, RawAcmeConfig, RawEndpointConfig, RawServiceConfig,
    collect_endpoint_unknown_field_messages, deserialize_document, load_config_document,
    parse_trace_export_config,
};
use crate::{
    XdgPathError, default_config_path, default_endpoint_acme_state_dir,
    default_endpoint_identity_key_path,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedEndpointConfig {
    pub(crate) max_visitor_streams: usize,
    pub(crate) graceful_shutdown_duration: String,
    pub(crate) metrics_listeners: Option<Vec<String>>,
    pub(crate) selected_path: Option<PathBuf>,
    pub(crate) relays: Option<Vec<String>>,
    pub(crate) log_level: LogLevel,
    pub(crate) log_format: LogFormat,
    pub(crate) trace_export: Option<crate::TraceExportConfig>,
    pub(crate) ca_file: Option<PathBuf>,
    pub(crate) identity_key: PreparedValue<PathBuf>,
    pub(crate) services: Vec<PreparedEndpointServiceConfig>,
    /// Whether `services` came from `--service` flags rather than the config file.
    pub(crate) services_from_flags: bool,
    /// File list keys that a flag replaced, such as `service`.
    pub(crate) replaced_file_lists: Vec<&'static str>,
    pub(crate) acme_present: bool,
    pub(crate) acme: Option<PreparedAcmeConfig>,
    pub(crate) unknown_field_messages: Vec<String>,
    pub(crate) control: Option<String>,
    pub(crate) extra_messages: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedEndpointServiceConfig {
    pub(crate) hostnames: Option<Vec<String>>,
    pub(crate) backend: Option<String>,
    /// A removed `tls-mode` value, kept only to report its migration hint.
    pub(crate) removed_tls_mode: Option<String>,
    pub(crate) proxy_protocol: Option<String>,
    pub(crate) cert_file: Option<PathBuf>,
    pub(crate) key_file: Option<PathBuf>,
    /// The `--service` item this Service came from; `None` for a `[[service]]` table.
    pub(crate) flag_item: Option<String>,
}

struct EndpointPreparationDefaults<'a> {
    default_identity_key: &'a dyn Fn() -> Result<PathBuf, XdgPathError>,
    default_endpoint_acme_state_dir: &'a dyn Fn() -> Result<PathBuf, XdgPathError>,
}

pub(crate) fn prepare_endpoint_config_from_cli(
    config: Option<PathBuf>,
    runtime: EndpointRuntimeArgs,
) -> Result<PreparedEndpointConfig, EndpointConfigResolutionError> {
    let selected_config = select_endpoint_config_with_default(config, default_config_path)
        .map_err(EndpointConfigResolutionError::XdgPath)?;
    prepare_selected_endpoint_config(selected_config, &runtime, &default_identity_key_path)
}

pub(crate) fn select_endpoint_config(
    config: Option<PathBuf>,
) -> Result<SelectedEndpointConfig, XdgPathError> {
    select_endpoint_config_with_default(config, default_config_path)
}

pub(crate) fn prepare_endpoint_config_from_path(
    path: &Path,
) -> Result<PreparedEndpointConfig, ConfigFileError> {
    let document = load_config_document(path, "endpoint")?;
    let unknown_field_messages = collect_endpoint_unknown_field_messages(&document);
    let raw = deserialize_document::<RawEndpointConfig>(path, "endpoint", &document)?;
    Ok(prepare_raw_endpoint_config(
        Some(path.to_path_buf()),
        raw,
        None,
        unknown_field_messages,
        Vec::new(),
        &default_identity_key_path,
    ))
}

pub(crate) fn prepare_selected_endpoint_config(
    selected_config: SelectedEndpointConfig,
    runtime: &EndpointRuntimeArgs,
    default_identity_key: &dyn Fn() -> Result<PathBuf, XdgPathError>,
) -> Result<PreparedEndpointConfig, EndpointConfigResolutionError> {
    match selected_config {
        SelectedEndpointConfig::None => {
            prepare_cli_only_endpoint_config(runtime, default_identity_key)
        }
        SelectedEndpointConfig::Explicit(path) | SelectedEndpointConfig::Discovered(path) => {
            prepare_selected_config_endpoint_config(path, runtime, default_identity_key)
        }
    }
}

fn prepare_selected_config_endpoint_config(
    path: PathBuf,
    runtime: &EndpointRuntimeArgs,
    default_identity_key: &dyn Fn() -> Result<PathBuf, XdgPathError>,
) -> Result<PreparedEndpointConfig, EndpointConfigResolutionError> {
    let mut document = load_config_document(&path, "endpoint")
        .map_err(EndpointConfigResolutionError::ConfigFile)?;
    let mut replaced_file_lists = Vec::new();
    // `--service` replaces the file's Services before any check, so the shadowed list is
    // never validated, even when it would not deserialize.
    if !runtime.services.is_empty()
        && let Some(table) = document.as_table_mut()
        && table.remove("service").is_some()
    {
        replaced_file_lists.push("service");
    }
    let unknown_field_messages = collect_endpoint_unknown_field_messages(&document);
    let mut raw = deserialize_document::<RawEndpointConfig>(&path, "endpoint", &document)
        .map_err(EndpointConfigResolutionError::ConfigFile)?;

    if let Some(format) = runtime.log_format {
        raw.log_format = Some(format);
    }
    if runtime.acme && raw.acme.is_none() {
        raw.acme = Some(RawAcmeConfig::default());
    }

    let mut extra_messages = Vec::new();
    if !runtime.relay_addresses.is_empty() && runtime.control_address.is_some() {
        extra_messages.push("--relays may not be used with --control".to_owned());
    }

    if let Some(control) = runtime.control_address.clone() {
        raw.control = Some(control);
    }
    let managed = raw.control.is_some();

    if managed {
        if !runtime.relay_addresses.is_empty() && runtime.control_address.is_none() {
            extra_messages.push("--relays may not be used in managed mode".to_owned());
        }
    } else if !runtime.relay_addresses.is_empty()
        && raw
            .relays
            .replace(runtime.relay_addresses.clone())
            .is_some()
    {
        replaced_file_lists.insert(0, "relays");
    }

    let mut prepared = prepare_raw_endpoint_config(
        Some(path),
        raw,
        runtime.ca_file.clone(),
        unknown_field_messages,
        extra_messages,
        default_identity_key,
    );
    apply_service_flags(&mut prepared, &runtime.services);
    prepared.replaced_file_lists = replaced_file_lists;
    Ok(prepared)
}

/// Replaces the prepared Services with `--service` items. A malformed item reports its error
/// and contributes no Service. Paths stay relative to the working directory.
fn apply_service_flags(prepared: &mut PreparedEndpointConfig, items: &[String]) {
    if items.is_empty() {
        return;
    }
    prepared.services_from_flags = true;
    prepared.services = items
        .iter()
        .filter_map(|item| match parse_service_item(item) {
            Ok(service) => Some(PreparedEndpointServiceConfig {
                hostnames: service.hostnames,
                backend: Some(service.backend),
                removed_tls_mode: None,
                proxy_protocol: service.proxy_protocol,
                cert_file: service.cert_file,
                key_file: service.key_file,
                flag_item: Some(item.clone()),
            }),
            Err(error) => {
                prepared
                    .extra_messages
                    .push(format!("--service \"{item}\": {error}"));
                None
            }
        })
        .collect();
}

fn prepare_cli_only_endpoint_config(
    runtime: &EndpointRuntimeArgs,
    default_identity_key: &dyn Fn() -> Result<PathBuf, XdgPathError>,
) -> Result<PreparedEndpointConfig, EndpointConfigResolutionError> {
    let mut messages = Vec::new();
    let managed = runtime.control_address.is_some();
    if managed {
        if !runtime.relay_addresses.is_empty() {
            messages.push("--relays may not be used with --control".to_owned());
        }
    } else if runtime.relay_addresses.is_empty() {
        messages.push(
            "--relays or --control is required when no endpoint config is selected".to_owned(),
        );
    }
    if runtime.services.is_empty() {
        messages.push("--service is required when no endpoint config is selected".to_owned());
    }
    if !messages.is_empty() {
        return Err(EndpointConfigResolutionError::Validation {
            path: None,
            messages,
        });
    }

    let mut prepared = prepare_raw_endpoint_config(
        None,
        RawEndpointConfig {
            log_level: None,
            log_format: runtime.log_format,
            otlp_traces_endpoint: None,
            trace_sample_ratio: None,
            control: runtime.control_address.clone(),
            relays: (!managed).then(|| runtime.relay_addresses.clone()),
            ca_file: None,
            identity_key: None,
            max_visitor_streams: None,
            graceful_shutdown_duration: None,
            metrics_listeners: None,
            acme: runtime.acme.then(RawAcmeConfig::default),
            service: Vec::new(),
        },
        runtime.ca_file.clone(),
        Vec::new(),
        Vec::new(),
        default_identity_key,
    );
    apply_service_flags(&mut prepared, &runtime.services);
    Ok(prepared)
}

pub(crate) fn prepare_raw_endpoint_config(
    selected_path: Option<PathBuf>,
    raw: RawEndpointConfig,
    cli_ca_file: Option<PathBuf>,
    unknown_field_messages: Vec<String>,
    extra_messages: Vec<String>,
    default_identity_key: &dyn Fn() -> Result<PathBuf, XdgPathError>,
) -> PreparedEndpointConfig {
    prepare_raw_endpoint_config_with_defaults(
        selected_path,
        raw,
        cli_ca_file,
        unknown_field_messages,
        extra_messages,
        &EndpointPreparationDefaults {
            default_identity_key,
            default_endpoint_acme_state_dir: &default_endpoint_acme_state_dir,
        },
    )
}

fn prepare_raw_endpoint_config_with_defaults(
    selected_path: Option<PathBuf>,
    raw: RawEndpointConfig,
    cli_ca_file: Option<PathBuf>,
    unknown_field_messages: Vec<String>,
    mut extra_messages: Vec<String>,
    defaults: &EndpointPreparationDefaults<'_>,
) -> PreparedEndpointConfig {
    let config_dir = selected_path
        .as_deref()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let acme_present = raw.acme.is_some();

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

    let ca_file = match cli_ca_file {
        Some(path) => Some(path),
        None => raw.ca_file.map(|path| {
            if path.as_os_str().is_empty() {
                path
            } else {
                resolve_path(&config_dir, &path)
            }
        }),
    };

    PreparedEndpointConfig {
        max_visitor_streams: raw
            .max_visitor_streams
            .unwrap_or(crate::visitor_capacity::DEFAULT_VISITOR_CAPACITY),
        graceful_shutdown_duration: raw
            .graceful_shutdown_duration
            .unwrap_or_else(|| "60s".to_owned()),
        metrics_listeners: raw.metrics_listeners,
        selected_path,
        relays: raw.relays,
        log_level: raw.log_level.unwrap_or_default(),
        log_format: raw.log_format.unwrap_or_default(),
        trace_export,
        ca_file,
        identity_key: resolve_path_with_default(
            raw.identity_key,
            &config_dir,
            defaults.default_identity_key,
        ),
        services: raw
            .service
            .into_iter()
            .map(|service| prepare_endpoint_service(service, &config_dir))
            .collect(),
        services_from_flags: false,
        replaced_file_lists: Vec::new(),
        acme_present,
        acme: raw.acme.map(|acme| {
            prepare_acme_config(acme, &config_dir, defaults.default_endpoint_acme_state_dir)
        }),
        unknown_field_messages,
        control: raw.control,
        extra_messages,
    }
}

fn prepare_endpoint_service(
    raw: RawServiceConfig,
    config_dir: &Path,
) -> PreparedEndpointServiceConfig {
    PreparedEndpointServiceConfig {
        hostnames: raw.hostnames,
        backend: raw.backend,
        removed_tls_mode: raw.tls_mode.map(|value| match value {
            toml::Value::String(value) => value,
            value => value.to_string(),
        }),
        flag_item: None,
        proxy_protocol: raw.proxy_protocol,
        cert_file: raw.cert_file.map(|path| {
            if path.as_os_str().is_empty() {
                path
            } else {
                resolve_path(config_dir, &path)
            }
        }),
        key_file: raw.key_file.map(|path| {
            if path.as_os_str().is_empty() {
                path
            } else {
                resolve_path(config_dir, &path)
            }
        }),
    }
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
    default_endpoint_identity_key_path()
}

fn load_raw_endpoint_document(path: &Path) -> Result<RawEndpointConfig, ConfigFileError> {
    let document = load_config_document(path, "endpoint")?;
    let unknown_field_messages = collect_endpoint_unknown_field_messages(&document);
    if !unknown_field_messages.is_empty() {
        return Err(ConfigFileError::Validation {
            path: path.to_path_buf(),
            section: "endpoint",
            messages: unknown_field_messages,
        });
    }
    deserialize_document::<RawEndpointConfig>(path, "endpoint", &document)
}

/// Projects an explicit root `identity-key` from `config.toml` without applying XDG defaults.
pub(crate) fn project_endpoint_identity_key_path(
    path: &Path,
) -> Result<Option<PathBuf>, ConfigFileError> {
    let raw = load_raw_endpoint_document(path)?;
    let config_dir = path.parent().unwrap_or_else(|| Path::new("."));
    Ok(raw.identity_key.map(|path| resolve_path(config_dir, &path)))
}

pub(crate) fn resolve_endpoint_identity_key_path(
    config: Option<PathBuf>,
    key: Option<PathBuf>,
) -> Result<PathBuf, crate::config::preparation::MaterialDirectoryError> {
    crate::config::preparation::resolve_material_path(
        config,
        key,
        default_config_path,
        project_endpoint_identity_key_path,
        default_identity_key_path,
    )
}

pub(crate) fn is_managed_endpoint_config(path: &Path) -> Result<bool, ConfigFileError> {
    let raw = load_raw_endpoint_document(path)?;
    Ok(raw.control.is_some())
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

#[cfg(test)]
mod tests {
    use crate::config::preparation::PreparedDirectory;
    use std::fs;
    use std::path::PathBuf;
    use tempfile::tempdir;

    use super::{EndpointPreparationDefaults, PreparedValue, prepare_selected_endpoint_config};
    use crate::config::endpoint::{EndpointRuntimeArgs, SelectedEndpointConfig};
    use crate::config::{LogFormat, LogLevel, RawAcmeConfig, RawEndpointConfig, RawServiceConfig};

    #[test]
    fn endpoint_config_selection_discovers_the_default_config_path()
    -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempdir()?;
        let discovered_path = tempdir.path().join("config.toml");
        fs::write(&discovered_path, "relays = [\"relay.example.test\"]\n")?;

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
        let identity_key = tempdir.path().join("endpoint-identity.key");

        let prepared = prepare_selected_endpoint_config(
            SelectedEndpointConfig::None,
            &EndpointRuntimeArgs {
                relay_addresses: vec!["relay.example.test".to_owned()],
                services: vec!["tls://backend.internal:443".to_owned()],
                control_address: None,
                ca_file: Some(PathBuf::from("relay.crt")),
                log_format: None,
                acme: false,
            },
            &|| Ok(identity_key.clone()),
        )?;

        assert_eq!(prepared.selected_path, None);
        assert_eq!(prepared.relays, Some(vec!["relay.example.test".to_owned()]));
        assert_eq!(prepared.log_level, LogLevel::Info);
        assert_eq!(prepared.ca_file, Some(PathBuf::from("relay.crt")));
        assert_eq!(prepared.identity_key, PreparedValue::Ready(identity_key));
        assert_eq!(prepared.services.len(), 1);
        assert_eq!(prepared.services[0].hostnames, None);
        assert_eq!(
            prepared.services[0].backend,
            Some("tls://backend.internal:443".to_owned())
        );
        Ok(())
    }

    #[test]
    fn preparation_uses_injected_xdg_defaults_for_identity_and_acme()
    -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempdir()?;
        let config_path = tempdir.path().join("config.toml");
        let identity_key = tempdir.path().join("xdg-data/runewarp/identity.key");
        let acme_state_dir = tempdir.path().join("xdg-state/runewarp/acme");

        let prepared = super::prepare_raw_endpoint_config_with_defaults(
            Some(config_path),
            RawEndpointConfig {
                log_level: Some(LogLevel::Info),
                log_format: Some(LogFormat::Text),
                otlp_traces_endpoint: None,
                trace_sample_ratio: None,
                control: None,
                relays: Some(vec!["relay.example.test".to_owned()]),
                ca_file: Some(PathBuf::from("relay.crt")),
                identity_key: None,
                max_visitor_streams: None,
                graceful_shutdown_duration: None,
                metrics_listeners: None,
                acme: Some(RawAcmeConfig {
                    email: Some("ops@example.test".to_owned()),
                    directory: None,
                    directory_ca_file: None,
                    state_dir: None,
                }),
                service: vec![RawServiceConfig {
                    hostnames: Some(vec!["app.example.test".to_owned()]),
                    backend: Some("tcp://127.0.0.1:8080".to_owned()),
                    tls_mode: None,
                    proxy_protocol: None,
                    cert_file: None,
                    key_file: None,
                }],
            },
            None,
            Vec::new(),
            Vec::new(),
            &EndpointPreparationDefaults {
                default_identity_key: &|| Ok(identity_key.clone()),
                default_endpoint_acme_state_dir: &|| Ok(acme_state_dir.clone()),
            },
        );

        assert_eq!(prepared.ca_file, Some(tempdir.path().join("relay.crt")));
        assert_eq!(prepared.identity_key, PreparedValue::Ready(identity_key));
        assert_eq!(
            prepared.acme.expect("acme").state_directory,
            PreparedDirectory::Defaulted(PreparedValue::Ready(acme_state_dir))
        );
        Ok(())
    }
}
