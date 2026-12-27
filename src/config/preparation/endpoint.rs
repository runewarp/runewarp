use std::path::{Path, PathBuf};

use crate::cloud::{InstallationBinding, InstallationStore, InstallationStoreError};
use crate::config::endpoint::{
    EndpointConfigResolutionError, EndpointRuntimeArgs, SelectedEndpointConfig,
};
use crate::config::keys::ConfigRole;
use crate::config::overrides::{
    ConfigOverrideReport, EnvironmentKey, LabeledItem, OverrideSource, apply_overrides,
    take_items_override,
};
use crate::config::preparation::{
    PreparedAcmeConfig, PreparedValue, prepare_acme_config, resolve_path, resolve_path_with_default,
};
use crate::config::service_item::parse_service_item;
use crate::config::{
    ConfigEnvironment, ConfigErrorDetail, ConfigFileError, LogFormat, LogLevel, RawEndpointConfig,
    RawServiceConfig, RawUrls, collect_endpoint_unknown_field_messages, deserialize_document,
    load_config_document, parse_trace_export_config,
};
use crate::{
    XdgPathError, default_config_path, default_endpoint_acme_state_dir,
    default_endpoint_identity_key_path,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedEndpointConfig {
    /// Which contract the config follows.
    pub(crate) role: ConfigRole,
    /// Pins and Forwards, before validation. `None` only for a config read without its
    /// command line, which never resolves.
    pub(crate) peers: Option<crate::config::peers::PreparedPeers>,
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
    /// Whether `identity_key` is the default path rather than one set by any source.
    pub(crate) identity_key_defaulted: bool,
    /// Whether validation may create a missing identity key at the default path.
    pub(crate) create_missing_identity_key: bool,
    /// Whether validation reads each Service's `cert-file`/`key-file`. A reload skips it and loads
    /// them once afterwards, so the files it checks are the files it serves.
    pub(crate) check_service_tls_material: bool,
    pub(crate) services: Vec<PreparedEndpointServiceConfig>,
    /// What flags and the environment changed, for startup logs.
    pub(crate) overrides: ConfigOverrideReport,
    /// Overridden keys and how to name their source in validation errors.
    pub(crate) override_sources: Vec<OverrideSource>,
    pub(crate) acme_present: bool,
    pub(crate) acme: Option<PreparedAcmeConfig>,
    pub(crate) unknown_field_messages: Vec<String>,
    pub(crate) control: Option<String>,
    pub(crate) installation_binding: Option<InstallationBinding>,
    pub(crate) installation_binding_path: Option<PathBuf>,
    pub(crate) extra_messages: Vec<String>,
    pub(crate) error_detail: ConfigErrorDetail,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedEndpointServiceConfig {
    pub(crate) managed_hostnames: bool,
    pub(crate) visitor_hostnames: Option<Vec<String>>,
    pub(crate) backend: Option<RawUrls>,
    pub(crate) name: Option<String>,
    pub(crate) allow_peers: Option<Vec<String>>,
    pub(crate) visitor_tls: Option<String>,
    pub(crate) proxy_protocol: Option<String>,
    pub(crate) cert_file: Option<PathBuf>,
    pub(crate) key_file: Option<PathBuf>,
    /// How to name the `--service` or `RUNEWARP_SERVICES` item this Service came from, such as
    /// `--service "ITEM"`; `None` for a `[[service]]` table.
    pub(crate) item_label: Option<String>,
}

struct EndpointPreparationDefaults<'a> {
    default_identity_key: &'a dyn Fn() -> Result<PathBuf, XdgPathError>,
    default_endpoint_acme_state_dir: &'a dyn Fn() -> Result<PathBuf, XdgPathError>,
}

/// Select `config.toml` for `runewarp run`: `config`, else `RUNEWARP_CONFIG`, else the default
/// path. Also returns whether the environment chose it.
pub(crate) fn select_endpoint_config_from_cli(
    config: Option<PathBuf>,
    environment: &ConfigEnvironment,
) -> Result<(SelectedEndpointConfig, bool), XdgPathError> {
    let config_from_environment =
        config.is_none() && environment.config_path(ConfigRole::Endpoint).is_some();
    let config = config.or_else(|| environment.config_path(ConfigRole::Endpoint));
    let selected = select_endpoint_config_with_default(config, default_config_path)?;
    Ok((selected, config_from_environment))
}

/// Prepare the selected `config.toml` with `runtime`, as `runewarp run` and `runewarp connect` do.
pub(crate) fn prepare_endpoint_config_from_cli(
    selected_config: SelectedEndpointConfig,
    config_from_environment: bool,
    runtime: &EndpointRuntimeArgs,
    error_detail: ConfigErrorDetail,
) -> Result<PreparedEndpointConfig, EndpointConfigResolutionError> {
    let mut prepared = prepare_selected_endpoint_config(
        selected_config,
        runtime,
        &default_identity_key_path,
        &load_default_installation_binding,
        error_detail,
    )?;
    if config_from_environment {
        prepared.overrides.environment_keys.insert(
            0,
            EnvironmentKey {
                key: "config",
                variable: ConfigRole::Endpoint.config_env_var().to_owned(),
                shadows_file: false,
            },
        );
    }
    Ok(prepared)
}

fn load_default_installation_binding() -> Result<Option<InstallationBinding>, InstallationStoreError>
{
    InstallationStore::open_default()?.load()
}

pub(crate) fn select_endpoint_config(
    config: Option<PathBuf>,
) -> Result<SelectedEndpointConfig, XdgPathError> {
    select_endpoint_config_with_default(config, default_config_path)
}

pub(crate) fn prepare_endpoint_config_from_path(
    path: &Path,
) -> Result<PreparedEndpointConfig, ConfigFileError> {
    let mut document = load_config_document(path, "endpoint")?;
    let (_, layer) = crate::config::peers::Layer::take(
        &mut document,
        &EndpointRuntimeArgs::default(),
        ConfigErrorDetail::Detailed,
    );
    let unknown_field_messages = collect_endpoint_unknown_field_messages(
        ConfigRole::Endpoint,
        &document,
        ConfigErrorDetail::Detailed,
    );
    let mut raw = deserialize_document::<RawEndpointConfig>(path, "endpoint", &document)?;
    let pins = std::mem::take(&mut raw.peers);
    let forwards = std::mem::take(&mut raw.forward);
    let mut prepared = prepare_raw_endpoint_config(
        Some(path.to_path_buf()),
        raw,
        unknown_field_messages,
        Vec::new(),
        &default_identity_key_path,
    );
    // Services without local Visitor routes need the same audience checks as run.
    if prepared
        .services
        .iter()
        .any(|s| s.managed_hostnames || s.allow_peers.is_some())
    {
        layer.apply(&mut prepared, pins, forwards);
    }
    Ok(prepared)
}

/// Layers `runtime` onto the selected file, or onto an empty document when none is selected.
pub(crate) fn prepare_selected_endpoint_config(
    selected_config: SelectedEndpointConfig,
    runtime: &EndpointRuntimeArgs,
    default_identity_key: &dyn Fn() -> Result<PathBuf, XdgPathError>,
    load_installation_binding: &dyn Fn() -> Result<
        Option<InstallationBinding>,
        InstallationStoreError,
    >,
    error_detail: ConfigErrorDetail,
) -> Result<PreparedEndpointConfig, EndpointConfigResolutionError> {
    let (path, mut document) = match selected_config {
        SelectedEndpointConfig::None => (None, toml::Table::new()),
        SelectedEndpointConfig::Explicit(path) | SelectedEndpointConfig::Discovered(path) => {
            let document = load_config_document(&path, "endpoint")
                .map_err(EndpointConfigResolutionError::ConfigFile)?;
            (Some(path), document)
        }
    };
    let role = runtime.role();
    let (runtime, layer) = crate::config::peers::Layer::take(&mut document, runtime, error_detail);
    let runtime = &runtime;
    // `--service` or `RUNEWARP_SERVICES` replaces the file's Services before any check, so the
    // shadowed list is never validated, even when it would not deserialize.
    let services = take_items_override(
        role,
        role.items(),
        &mut document,
        &runtime.services,
        &runtime.environment,
        error_detail,
    );
    let unknown_field_messages =
        collect_endpoint_unknown_field_messages(role, &document, error_detail);
    let applied = apply_overrides(role, &mut document, &runtime.flags, &runtime.environment);
    let parse_path = path.clone().unwrap_or_else(|| PathBuf::from("."));
    let mut raw = deserialize_document::<RawEndpointConfig>(&parse_path, "endpoint", &document)
        .map_err(EndpointConfigResolutionError::ConfigFile)?;
    raw.log_level
        .get_or_insert_with(|| layer.default_log_level());
    let (pins, forwards) = (raw.peers.clone(), raw.forward.clone());

    // When `installation-binding` is explicitly configured, enforce mutual exclusion with
    // `relays`/`control` and load the explicit protected binding file fail-closed without
    // creating any lock sidecar. Otherwise, when neither `relays` nor `control` is configured,
    // consult the default persisted installation binding directly without management origin
    // rediscovery or a human bearer.
    let mut installation_binding = None;
    let mut installation_binding_path = None;
    if let Some(explicit_binding) = raw.installation_binding.take() {
        let mut messages = applied.messages;
        if explicit_binding.as_os_str().is_empty() {
            messages.push("installation-binding must not be empty".to_owned());
            return Err(EndpointConfigResolutionError::Validation { path, messages });
        }
        if raw.relays.is_some() || raw.control.is_some() {
            messages
                .push("installation-binding cannot be combined with relays or control".to_owned());
            return Err(EndpointConfigResolutionError::Validation { path, messages });
        }
        let config_dir = path
            .as_deref()
            .and_then(Path::parent)
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let resolved_path = resolve_path(&config_dir, &explicit_binding);
        match InstallationStore::load_file(&resolved_path) {
            Ok(binding) => {
                raw.control = Some(binding.control.to_string());
                installation_binding = Some(binding);
                installation_binding_path = Some(resolved_path);
            }
            Err(error) => {
                let message = match error_detail {
                    ConfigErrorDetail::Detailed => {
                        format!("installation-binding could not be loaded: {error}")
                    }
                    ConfigErrorDetail::Redacted => {
                        "installation-binding could not be loaded".to_owned()
                    }
                };
                messages.push(message);
                return Err(EndpointConfigResolutionError::Validation { path, messages });
            }
        }
        let mut prepared = prepare_raw_endpoint_config(
            path,
            raw,
            unknown_field_messages,
            messages,
            default_identity_key,
        );
        prepared.installation_binding = installation_binding;
        prepared.installation_binding_path = installation_binding_path;
        prepared.overrides = applied.report;
        prepared.override_sources = applied.sources;
        prepared.error_detail = error_detail;
        if let Some(services) = services {
            services.record(&mut prepared.overrides);
            apply_service_items(role, &mut prepared, services.items, error_detail);
        }
        layer.apply(&mut prepared, pins, forwards);
        // Never auto-create a missing identity key for enrolled operation.
        prepared.create_missing_identity_key = false;
        return Ok(prepared);
    }

    if raw.relays.is_none() && raw.control.is_none() {
        match load_installation_binding() {
            Ok(Some(binding)) => {
                raw.control = Some(binding.control.to_string());
                installation_binding = Some(binding);
            }
            Ok(None) => {}
            Err(error) => {
                let mut messages = applied.messages;
                let message = match error_detail {
                    ConfigErrorDetail::Detailed => {
                        format!("installation binding could not be loaded: {error}")
                    }
                    ConfigErrorDetail::Redacted => {
                        "installation binding could not be loaded".to_owned()
                    }
                };
                messages.push(message);
                return Err(EndpointConfigResolutionError::Validation { path, messages });
            }
        }
    }

    // Without a file, report what is missing before anything else, with any bad values.
    let missing_dialing = raw.relays.is_none() && raw.control.is_none();
    if path.is_none() && missing_dialing {
        let mut messages = applied.messages;
        messages.push(
            "--relays or --control (or RUNEWARP_RELAYS or RUNEWARP_CONTROL) is required when no endpoint config is selected"
                .to_owned(),
        );
        return Err(EndpointConfigResolutionError::Validation {
            path: None,
            messages,
        });
    }

    let has_installation_binding = installation_binding.is_some();
    let mut prepared = prepare_raw_endpoint_config(
        path,
        raw,
        unknown_field_messages,
        applied.messages,
        default_identity_key,
    );
    prepared.installation_binding = installation_binding;
    prepared.installation_binding_path = installation_binding_path;
    prepared.overrides = applied.report;
    prepared.override_sources = applied.sources;
    prepared.error_detail = error_detail;
    if let Some(services) = services {
        services.record(&mut prepared.overrides);
        apply_service_items(role, &mut prepared, services.items, error_detail);
    }
    layer.apply(&mut prepared, pins, forwards);
    // Never auto-create a missing identity key for enrolled operation.
    prepared.create_missing_identity_key = !has_installation_binding;
    Ok(prepared)
}

/// Replaces the prepared Services with `--service` or `RUNEWARP_SERVICES` items. A malformed
/// item reports its error and contributes no Service. Paths stay relative to the working
/// directory.
fn apply_service_items(
    role: ConfigRole,
    prepared: &mut PreparedEndpointConfig,
    items: Vec<LabeledItem>,
    error_detail: ConfigErrorDetail,
) {
    prepared.services = items
        .into_iter()
        .filter_map(
            |LabeledItem { item, label }| match parse_service_item(role, &item) {
                Ok(service) => Some(PreparedEndpointServiceConfig {
                    managed_hostnames: service.managed_hostnames,
                    visitor_hostnames: service.visitor_hostnames,
                    backend: Some(service.backend),
                    name: service.name,
                    allow_peers: service.allow_peers,
                    visitor_tls: service.visitor_tls,
                    proxy_protocol: service.proxy_protocol,
                    cert_file: service.cert_file,
                    key_file: service.key_file,
                    item_label: Some(label),
                }),
                Err(error) => {
                    let message = match error_detail {
                        ConfigErrorDetail::Detailed => format!("{label}: {error}"),
                        ConfigErrorDetail::Redacted => format!("{label}: invalid service entry"),
                    };
                    prepared.extra_messages.push(message);
                    None
                }
            },
        )
        .collect();
}

pub(crate) fn prepare_raw_endpoint_config(
    selected_path: Option<PathBuf>,
    raw: RawEndpointConfig,
    unknown_field_messages: Vec<String>,
    extra_messages: Vec<String>,
    default_identity_key: &dyn Fn() -> Result<PathBuf, XdgPathError>,
) -> PreparedEndpointConfig {
    prepare_raw_endpoint_config_with_defaults(
        selected_path,
        raw,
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

    let ca_file = raw.ca_file.map(|path| {
        if path.as_os_str().is_empty() {
            path
        } else {
            resolve_path(&config_dir, &path)
        }
    });
    let identity_key_defaulted = raw.identity_key.is_none();

    PreparedEndpointConfig {
        role: ConfigRole::Endpoint,
        peers: None,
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
        identity_key_defaulted,
        create_missing_identity_key: false,
        check_service_tls_material: true,
        services: raw
            .service
            .into_iter()
            .map(|service| prepare_endpoint_service(service, &config_dir))
            .collect(),
        overrides: ConfigOverrideReport::default(),
        override_sources: Vec::new(),
        acme_present,
        acme: raw.acme.map(|acme| {
            prepare_acme_config(acme, &config_dir, defaults.default_endpoint_acme_state_dir)
        }),
        unknown_field_messages,
        control: raw.control,
        installation_binding: None,
        installation_binding_path: None,
        extra_messages,
        error_detail: ConfigErrorDetail::Detailed,
    }
}

fn prepare_endpoint_service(
    raw: RawServiceConfig,
    config_dir: &Path,
) -> PreparedEndpointServiceConfig {
    PreparedEndpointServiceConfig {
        managed_hostnames: raw.managed_hostnames,
        visitor_hostnames: raw.visitor_hostnames,
        backend: raw.backend,
        name: raw.name,
        allow_peers: raw.allow_peers,
        visitor_tls: raw.visitor_tls,
        item_label: None,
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
    let unknown_field_messages = collect_endpoint_unknown_field_messages(
        ConfigRole::Endpoint,
        &document,
        ConfigErrorDetail::Detailed,
    );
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

/// Resolves the Endpoint identity key for `runewarp identity`: `--identity-key`, then
/// `RUNEWARP_IDENTITY_KEY`, then `identity-key` in `config.toml`, then the default.
pub(crate) fn resolve_endpoint_identity_key_path(
    config: Option<PathBuf>,
    key: Option<PathBuf>,
    environment: &ConfigEnvironment,
) -> Result<PathBuf, crate::config::preparation::MaterialDirectoryError> {
    crate::config::preparation::resolve_material_path(
        config.or_else(|| environment.config_path(ConfigRole::Endpoint)),
        key.or_else(|| environment_identity_key(environment)),
        default_config_path,
        project_endpoint_identity_key_path,
        default_identity_key_path,
    )
}

/// `RUNEWARP_IDENTITY_KEY`, resolved against the working directory.
pub(crate) fn environment_identity_key(environment: &ConfigEnvironment) -> Option<PathBuf> {
    crate::config::preparation::material::environment_path(
        ConfigRole::Endpoint,
        "identity-key",
        environment,
    )
}

pub(crate) fn is_managed_endpoint_config(path: &Path) -> Result<bool, ConfigFileError> {
    let raw = load_raw_endpoint_document(path)?;
    Ok(raw.control.is_some() || raw.installation_binding.is_some())
}

/// Returns whether Managed mode is selected: `RUNEWARP_CONTROL`, `RUNEWARP_INSTALLATION_BINDING`,
/// or `control` / `installation-binding` in the selected config. Missing selection is not managed.
pub(crate) fn is_managed_selected_endpoint_config(
    config: Option<PathBuf>,
    environment: &ConfigEnvironment,
) -> Result<bool, EndpointConfigResolutionError> {
    for key_name in ["control", "installation-binding"] {
        let variable = ConfigRole::Endpoint
            .key(key_name)
            .map(|key| key.env_var(ConfigRole::Endpoint));
        if variable.is_some_and(|var| environment.get(&var).is_some()) {
            return Ok(true);
        }
    }
    let config = config.or_else(|| environment.config_path(ConfigRole::Endpoint));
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
    use crate::config::{
        LogFormat, LogLevel, RawAcmeConfig, RawEndpointConfig, RawServiceConfig, RawUrls,
    };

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
            &EndpointRuntimeArgs::default()
                .flag("relays", "relay.example.test")
                .flag("ca-file", "relay.crt")
                .service("*=tcp://backend.internal:443"),
            &|| Ok(identity_key.clone()),
            &|| Ok(None),
            super::ConfigErrorDetail::Detailed,
        )?;

        assert_eq!(prepared.selected_path, None);
        assert_eq!(prepared.relays, Some(vec!["relay.example.test".to_owned()]));
        assert_eq!(prepared.log_level, LogLevel::Info);
        assert_eq!(prepared.ca_file, Some(std::path::absolute("relay.crt")?));
        assert_eq!(prepared.identity_key, PreparedValue::Ready(identity_key));
        assert_eq!(prepared.services.len(), 1);
        assert_eq!(
            prepared.services[0].visitor_hostnames,
            Some(vec!["*".to_owned()])
        );
        assert_eq!(
            prepared.services[0].backend,
            Some(RawUrls::Many(vec!["tcp://backend.internal:443".to_owned()]))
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
                installation_binding: None,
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
                    managed_hostnames: false,
                    visitor_hostnames: Some(vec!["app.example.test".to_owned()]),
                    backend: Some(RawUrls::One("tcp://127.0.0.1:8080".to_owned())),
                    name: None,
                    allow_peers: None,
                    visitor_tls: Some("terminate".to_owned()),
                    proxy_protocol: None,
                    cert_file: None,
                    key_file: None,
                }],
                forward: Vec::new(),
                peers: std::collections::BTreeMap::new(),
            },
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

    #[tokio::test]
    async fn enrolled_binding_propagates_expected_identity_and_rejects_post_resolution_key_swap()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::net::{Ipv4Addr, SocketAddr};

        use crate::cloud::{INSTALLATION_SCHEMA_VERSION, InstallationBinding, InstallationStore};
        use crate::config::endpoint::validate_resolved_endpoint_config;

        let tempdir = tempdir()?;
        let bound_key = tempdir.path().join("bound-identity.key");
        let other_key = tempdir.path().join("other-identity.key");
        crate::init_identity_key(&bound_key)?;
        crate::init_identity_key(&other_key)?;
        let bound_identity = crate::IdentityKey::read(&bound_key)?.endpoint_identity();

        let store = InstallationStore::new(tempdir.path().join("installation"));
        let binding = InstallationBinding {
            version: INSTALLATION_SCHEMA_VERSION,
            origin: "cloud.example.test:8443".to_owned(),
            issuer: "https://cloud.example.test:8443".to_owned(),
            control: crate::ControlAddress::parse("control.example.test:8443")?,
            installation_id: "inst_prop_01".to_owned(),
            endpoint_identity: bound_identity.clone(),
        };
        store.save_if_unchanged(None, &binding)?;

        let load_binding = || store.load();
        let run_prepared = prepare_selected_endpoint_config(
            SelectedEndpointConfig::None,
            &EndpointRuntimeArgs::default(),
            &|| Ok(bound_key.clone()),
            &load_binding,
            super::ConfigErrorDetail::Detailed,
        )?;
        let run_config = validate_resolved_endpoint_config(run_prepared)?;
        assert_eq!(
            run_config
                .control
                .as_ref()
                .and_then(|c| c.expected_identity.as_ref()),
            Some(&bound_identity)
        );

        let connect_prepared = prepare_selected_endpoint_config(
            SelectedEndpointConfig::None,
            &EndpointRuntimeArgs::connect("peer/ssh"),
            &|| Ok(bound_key.clone()),
            &load_binding,
            super::ConfigErrorDetail::Detailed,
        )?;
        let connect_config = validate_resolved_endpoint_config(connect_prepared)?;
        assert_eq!(
            connect_config
                .control
                .as_ref()
                .and_then(|c| c.expected_identity.as_ref()),
            Some(&bound_identity)
        );

        // Swap the key file on disk AFTER config resolution.
        fs::copy(&other_key, &bound_key)?;

        let run_err = crate::EndpointRuntime::prepare(
            &run_config,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        )
        .await
        .err()
        .expect("EndpointRuntime::prepare must reject key swapped after binding resolution");
        assert!(
            run_err.to_string().contains("identity fingerprint changed"),
            "unexpected prepare error: {run_err}"
        );

        let connect_err = crate::run_connect(&connect_config, std::future::pending::<()>())
            .await
            .expect_err("run_connect must reject key swapped after binding resolution");
        assert!(
            connect_err
                .to_string()
                .contains("identity fingerprint changed"),
            "unexpected connect error: {connect_err}"
        );

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn explicit_installation_binding_loads_readonly_credential_and_enforces_exclusivity()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;

        use crate::cloud::{INSTALLATION_SCHEMA_VERSION, InstallationBinding, InstallationStore};
        use crate::config::endpoint::validate_resolved_endpoint_config;

        let tempdir = tempdir()?;
        let bound_key = tempdir.path().join("bound-identity.key");
        let other_key = tempdir.path().join("other-identity.key");
        crate::init_identity_key(&bound_key)?;
        crate::init_identity_key(&other_key)?;
        let bound_identity = crate::IdentityKey::read(&bound_key)?.endpoint_identity();

        let staging = InstallationStore::new(tempdir.path().join("staging"));
        let binding = InstallationBinding {
            version: INSTALLATION_SCHEMA_VERSION,
            origin: "cloud.example.test:8443".to_owned(),
            issuer: "https://cloud.example.test:8443".to_owned(),
            control: crate::ControlAddress::parse("control.example.test:8443")?,
            installation_id: "inst_explicit_01".to_owned(),
            endpoint_identity: bound_identity.clone(),
        };
        staging.save_if_unchanged(None, &binding)?;

        let cred_dir = tempdir.path().join("credentials");
        fs::create_dir(&cred_dir)?;
        let cred_binding = cred_dir.join("binding.json");
        fs::copy(staging.binding_path(), &cred_binding)?;
        fs::set_permissions(&cred_binding, fs::Permissions::from_mode(0o400))?;
        fs::set_permissions(&cred_dir, fs::Permissions::from_mode(0o500))?;

        let config_path = tempdir.path().join("config.toml");
        fs::write(
            &config_path,
            format!(
                "identity-key = \"{}\"\ninstallation-binding = \"{}\"\n",
                bound_key.display(),
                cred_binding.display()
            ),
        )?;

        let prepared = prepare_selected_endpoint_config(
            SelectedEndpointConfig::Explicit(config_path.clone()),
            &EndpointRuntimeArgs::default(),
            &|| Ok(tempdir.path().join("unused.key")),
            &|| Ok(None),
            super::ConfigErrorDetail::Detailed,
        )?;
        let config = validate_resolved_endpoint_config(prepared)?;
        let control = config.control.as_ref().expect("managed control config");
        assert_eq!(control.address.to_string(), "control.example.test:8443");
        assert_eq!(control.expected_identity.as_ref(), Some(&bound_identity));
        assert_eq!(
            control.installation_binding.as_deref(),
            Some(cred_binding.as_path())
        );
        assert!(super::is_managed_endpoint_config(&config_path)?);

        // Mutually exclusive with relays and control.
        for (flag, value) in [
            ("relays", "relay.example.test"),
            ("control", "other.example.test"),
        ] {
            let err = prepare_selected_endpoint_config(
                SelectedEndpointConfig::Explicit(config_path.clone()),
                &EndpointRuntimeArgs::default().flag(flag, value),
                &|| Ok(tempdir.path().join("unused.key")),
                &|| Ok(None),
                super::ConfigErrorDetail::Detailed,
            )
            .expect_err("installation-binding must be mutually exclusive with relays/control");
            assert!(
                err.to_string().contains("installation-binding"),
                "unexpected error for {flag}: {err}"
            );
        }

        // Missing explicit binding file fails closed.
        let missing_err = prepare_selected_endpoint_config(
            SelectedEndpointConfig::None,
            &EndpointRuntimeArgs::default()
                .flag("identity-key", bound_key.to_string_lossy())
                .flag(
                    "installation-binding",
                    cred_dir.join("missing.json").to_string_lossy(),
                ),
            &|| Ok(tempdir.path().join("unused.key")),
            &|| Ok(None),
            super::ConfigErrorDetail::Detailed,
        )
        .expect_err("missing explicit installation-binding must fail closed");
        assert!(
            missing_err.to_string().contains("installation-binding"),
            "unexpected missing error: {missing_err}"
        );

        // Mismatched key fails validation without creating a key.
        let mismatch_prepared = prepare_selected_endpoint_config(
            SelectedEndpointConfig::Explicit(config_path),
            &EndpointRuntimeArgs::default().flag("identity-key", other_key.to_string_lossy()),
            &|| Ok(tempdir.path().join("unused.key")),
            &|| Ok(None),
            super::ConfigErrorDetail::Detailed,
        )?;
        let mismatch_err = validate_resolved_endpoint_config(mismatch_prepared)
            .expect_err("mismatched key must fail validation");
        assert!(
            mismatch_err
                .to_string()
                .contains("does not match enrolled installation binding"),
            "unexpected mismatch error: {mismatch_err}"
        );

        Ok(())
    }
}
