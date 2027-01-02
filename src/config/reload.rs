//! Config reload candidates: re-resolve the config from the inputs pinned at startup, validate
//! it as a whole, and reject it when a restart-only key's effective value changed.
//!
//! Each role builds its candidate here and compares effective values, so an edit masked by a
//! startup flag or environment variable changes nothing, as a restart with the same command
//! would not.

use std::fmt;
use std::path::{Path, PathBuf};

use super::endpoint::{
    EndpointConfigResolutionError, EndpointRuntimeArgs, SelectedEndpointConfig,
    validate_resolved_endpoint_config,
};
use super::preparation::endpoint::{
    PreparedEndpointConfig, prepare_endpoint_config_from_cli, select_endpoint_config_from_cli,
};
use super::preparation::relay::{
    PreparedRelayConfig, prepare_relay_config_from_cli, select_relay_config,
};
use super::{
    ConfigErrorDetail, ConfigFileError, ConfigRole, EndpointConfig, EnvironmentKey,
    RelayCertificateConfig, RelayConfig, RelayConfigResolutionError, RelayRuntimeArgs,
    SelectedRelayConfig, resolve_selected_relay_config, validate_prepared_relay_config,
};
use crate::tls_material::{LeafTlsMaterial, TlsMaterialError};

/// Why a config reload was rejected. The running config keeps serving either way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigReloadRejection {
    /// The file could not be read, parsed or validated. One line, for the outcome log.
    Invalid(String),
    /// These restart-only keys' effective values changed.
    RestartRequired(Vec<&'static str>),
}

impl fmt::Display for ConfigReloadRejection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(message) => formatter.write_str(message),
            Self::RestartRequired(keys) => {
                write!(formatter, "restart required to change {}", keys.join(", "))
            }
        }
    }
}

impl std::error::Error for ConfigReloadRejection {}

impl ConfigReloadRejection {
    fn invalid(error: &ConfigFileError) -> Self {
        let mut message = error.to_string().replace("\n- ", " ").replace('\n', " ");
        match error {
            ConfigFileError::Read { source, .. } => message.push_str(&format!(": {source}")),
            // Parse errors can quote raw TOML lines (peer keys, names, addresses).
            ConfigFileError::Parse { .. } | ConfigFileError::Validation { .. } => {}
        }
        Self::Invalid(message)
    }
}

impl From<TlsMaterialError> for ConfigReloadRejection {
    fn from(error: TlsMaterialError) -> Self {
        Self::tls_material("Relay", &error)
    }
}

impl ConfigReloadRejection {
    /// `subject` names whose files failed to load, such as `Relay` or `service[0]`.
    fn tls_material(subject: &str, error: &TlsMaterialError) -> Self {
        let mut message = format!("{subject} TLS material is invalid: {error}");
        if let Some(source) = std::error::Error::source(error) {
            message.push_str(&format!(": {}", one_line(&source.to_string())));
        }
        Self::Invalid(message)
    }

    fn endpoint_resolution(error: EndpointConfigResolutionError) -> Self {
        match error {
            EndpointConfigResolutionError::ConfigFile(error) => Self::invalid(&error),
            error => Self::Invalid(error.to_string().replace("\n- ", " ").replace('\n', " ")),
        }
    }
}

fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Collects the restart-only keys whose effective values differ, in check order.
#[derive(Default)]
pub(crate) struct RestartOnlyKeys(Vec<&'static str>);

impl RestartOnlyKeys {
    pub(crate) fn check<T: PartialEq + ?Sized>(
        &mut self,
        key: &'static str,
        running: &T,
        candidate: &T,
    ) {
        if running != candidate {
            self.0.push(key);
        }
    }

    pub(crate) fn into_result(self) -> Result<(), ConfigReloadRejection> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(ConfigReloadRejection::RestartRequired(self.0))
        }
    }
}

/// A validated Relay reload candidate: the config, and the manual certificate it names, read
/// fresh from disk. Apply both or neither.
#[derive(Clone, Debug)]
pub struct RelayReloadCandidate {
    pub config: RelayConfig,
    /// The `cert-file`/`key-file` material; `None` under `[acme]`.
    pub(crate) certificate: Option<LeafTlsMaterial>,
}

impl RelayReloadCandidate {
    /// The leaf fingerprint of the candidate's manual certificate, if it has one.
    pub fn certificate_fingerprint(&self) -> Option<&str> {
        self.certificate.as_ref().map(LeafTlsMaterial::fingerprint)
    }
}

/// The inputs `runewarp relay` resolved its config from, pinned at startup: the selected
/// `relay.toml` path and the flags, `--tunnel` items and environment given then.
#[derive(Clone, Debug)]
pub struct RelayConfigSource {
    selected: SelectedRelayConfig,
    runtime: RelayRuntimeArgs,
    config_from_environment: bool,
}

impl RelayConfigSource {
    /// Select `relay.toml` once: `config`, else `RUNEWARP_RELAY_CONFIG`, else the default path.
    pub fn from_cli(
        config: Option<PathBuf>,
        runtime: RelayRuntimeArgs,
    ) -> Result<Self, RelayConfigResolutionError> {
        let config_from_environment =
            config.is_none() && runtime.environment.config_path(ConfigRole::Relay).is_some();
        let config = config.or_else(|| runtime.environment.config_path(ConfigRole::Relay));
        let selected = select_relay_config(config).map_err(RelayConfigResolutionError::XdgPath)?;
        Ok(Self {
            selected,
            runtime,
            config_from_environment,
        })
    }

    /// The pinned `relay.toml`, if one was selected.
    pub fn path(&self) -> Option<&Path> {
        self.selected.path()
    }

    /// Resolve and fully validate the startup config.
    pub fn resolve(&self) -> Result<RelayConfig, RelayConfigResolutionError> {
        let mut config =
            resolve_selected_relay_config(self.selected.clone(), self.runtime.clone())?;
        if self.config_from_environment {
            config.overrides.environment_keys.insert(
                0,
                EnvironmentKey {
                    key: "config",
                    variable: ConfigRole::Relay.config_env_var().to_owned(),
                    shadows_file: false,
                },
            );
        }
        Ok(config)
    }

    /// Re-read the pinned `relay.toml` with the startup flags and environment, validate it,
    /// and compare it with `running`. Blocking: call it off the async worker.
    ///
    /// The manual `cert-file`/`key-file` are read once, after the config validates, and must
    /// match the Relay `hostname`. A missing default identity key is never created.
    pub fn reload_candidate(
        &self,
        running: &RelayConfig,
    ) -> Result<RelayReloadCandidate, ConfigReloadRejection> {
        let path = self.selected.path();
        let mut prepared: PreparedRelayConfig =
            prepare_relay_config_from_cli(path, self.runtime.clone())
                .map_err(|error| ConfigReloadRejection::invalid(&error))?;
        prepared.create_missing_identity_key = false;
        prepared.check_manual_tls_material = false;
        let candidate =
            validate_prepared_relay_config(path.unwrap_or_else(|| Path::new(".")), prepared)
                .map_err(|error| ConfigReloadRejection::invalid(&error))?;
        relay_restart_only_keys(self.runtime.role(), running, &candidate).into_result()?;
        let certificate = match &candidate.certificate {
            RelayCertificateConfig::Manual {
                cert_file,
                key_file,
            } => Some(LeafTlsMaterial::load(
                cert_file,
                key_file,
                &[candidate.hostname.as_str()],
            )?),
            RelayCertificateConfig::Acme { .. } => None,
        };
        Ok(RelayReloadCandidate {
            config: candidate,
            certificate,
        })
    }
}

/// Every Relay key except `[[tunnel]]` and the manual `cert-file`/`key-file` needs a restart. Keys are named as in `relay.toml`.
fn relay_restart_only_keys(
    role: ConfigRole,
    running: &RelayConfig,
    candidate: &RelayConfig,
) -> RestartOnlyKeys {
    let mut keys = RestartOnlyKeys::default();
    keys.check(
        "control",
        &running.control.is_some(),
        &candidate.control.is_some(),
    );
    keys.check("hostname", &running.hostname, &candidate.hostname);
    keys.check("log-level", &running.log_level, &candidate.log_level);
    keys.check("log-format", &running.log_format, &candidate.log_format);
    let endpoint =
        |config: &RelayConfig| config.trace_export.as_ref().map(|t| t.endpoint().clone());
    let ratio = |config: &RelayConfig| config.trace_export.as_ref().map(|t| t.sample_ratio());
    keys.check(
        "otlp-traces-endpoint",
        &endpoint(running),
        &endpoint(candidate),
    );
    keys.check("trace-sample-ratio", &ratio(running), &ratio(candidate));
    check_certificate(&mut keys, &running.certificate, &candidate.certificate);
    keys.check(
        "visitor-listeners",
        &running.visitor_listener_targets,
        &candidate.visitor_listener_targets,
    );
    keys.check(
        "tunnel-listeners",
        &running.tunnel_listener_targets,
        &candidate.tunnel_listener_targets,
    );
    keys.check(
        "readiness-listeners",
        &running.readiness_bind_addresses,
        &candidate.readiness_bind_addresses,
    );
    keys.check(
        "metrics-listeners",
        &running.metrics_bind_addresses,
        &candidate.metrics_bind_addresses,
    );
    keys.check(
        "http-redirect-listeners",
        &running.http_redirect_bind_addresses,
        &candidate.http_redirect_bind_addresses,
    );
    keys.check(
        "http-redirect-https-port",
        &running.http_redirect_https_port,
        &candidate.http_redirect_https_port,
    );
    keys.check(
        "graceful-shutdown-duration",
        &running.graceful_shutdown_duration,
        &candidate.graceful_shutdown_duration,
    );
    let (proxy_key, trusted_key) = role.visitor_proxy_keys();
    keys.check(
        proxy_key,
        &running.visitor_proxy_protocol,
        &candidate.visitor_proxy_protocol,
    );
    keys.check(
        trusted_key,
        &running.visitor_proxy_trusted_networks,
        &candidate.visitor_proxy_trusted_networks,
    );
    if let (Some(running), Some(candidate)) = (&running.control, &candidate.control) {
        keys.check("control", &running.address, &candidate.address);
        keys.check("ca-file", &running.trust, &candidate.trust);
    }
    keys.check(
        "identity-key",
        &running.identity.as_ref().map(|identity| &identity.key_path),
        &candidate
            .identity
            .as_ref()
            .map(|identity| &identity.key_path),
    );
    keys
}

fn check_certificate(
    keys: &mut RestartOnlyKeys,
    running: &RelayCertificateConfig,
    candidate: &RelayCertificateConfig,
) {
    use RelayCertificateConfig::{Acme, Manual};
    match (running, candidate) {
        // Manual certificate paths and contents reload.
        (Manual { .. }, Manual { .. }) => {}
        (
            Acme {
                email,
                directory,
                directory_ca_file,
                state_directory,
                state_directory_was_defaulted: _,
            },
            Acme {
                email: next_email,
                directory: next_directory,
                directory_ca_file: next_directory_ca_file,
                state_directory: next_state_directory,
                state_directory_was_defaulted: _,
            },
        ) => {
            keys.check("acme.email", email, next_email);
            keys.check("acme.directory", directory, next_directory);
            keys.check(
                "acme.directory-ca-file",
                directory_ca_file,
                next_directory_ca_file,
            );
            keys.check("acme.state-dir", state_directory, next_state_directory);
        }
        // Switching between manual certificates and ACME moves the ACME ownership lock.
        _ => keys.check("acme", &true, &false),
    }
}

/// A validated Endpoint reload candidate: the config, and the `cert-file`/`key-file` pair of
/// each Service that names one, read fresh from disk. Apply all of it or none.
#[derive(Clone, Debug)]
pub struct EndpointReloadCandidate {
    pub config: EndpointConfig,
    /// One entry per `config.services` item, `Some` for each Terminate-mode Service with its own
    /// certificate files.
    pub(crate) certificates: Vec<Option<LeafTlsMaterial>>,
    /// Supplied certificates for `managed-hostnames = true` Terminate-mode Services.
    pub(crate) managed_certificates: std::collections::BTreeMap<String, LeafTlsMaterial>,
}

impl EndpointReloadCandidate {
    /// Leaf fingerprints of the Services' manual certificates, in Service order.
    pub fn certificate_fingerprints(&self) -> impl Iterator<Item = &str> {
        self.certificates
            .iter()
            .flatten()
            .map(LeafTlsMaterial::fingerprint)
    }
}

/// The inputs `runewarp run` resolved its config from, pinned at startup: the selected
/// `config.toml` path and the flags, `--service` items and environment given then.
#[derive(Clone, Debug)]
pub struct EndpointConfigSource {
    selected: SelectedEndpointConfig,
    config_from_environment: bool,
    runtime: EndpointRuntimeArgs,
}

impl EndpointConfigSource {
    /// Select `config.toml` once: `config`, else `RUNEWARP_CONFIG`, else the default path.
    pub fn from_cli(
        config: Option<PathBuf>,
        runtime: EndpointRuntimeArgs,
    ) -> Result<Self, EndpointConfigResolutionError> {
        let (selected, config_from_environment) =
            select_endpoint_config_from_cli(config, &runtime.environment)
                .map_err(EndpointConfigResolutionError::XdgPath)?;
        Ok(Self {
            selected,
            config_from_environment,
            runtime,
        })
    }

    /// Resolve and fully validate the startup config.
    pub fn resolve(&self) -> Result<EndpointConfig, EndpointConfigResolutionError> {
        validate_resolved_endpoint_config(self.prepare(ConfigErrorDetail::Detailed)?)
    }

    fn prepare(
        &self,
        error_detail: ConfigErrorDetail,
    ) -> Result<PreparedEndpointConfig, EndpointConfigResolutionError> {
        prepare_endpoint_config_from_cli(
            self.selected.clone(),
            self.config_from_environment,
            &self.runtime,
            error_detail,
        )
    }

    /// Re-read the pinned `config.toml` with the startup flags and environment, validate it,
    /// and compare it with `running`. Blocking: call it off the async worker.
    ///
    /// Each Service's `cert-file`/`key-file` is read once, after the config validates, and must
    /// cover that Service's hostnames. A missing default identity key is never created.
    pub fn reload_candidate(
        &self,
        running: &EndpointConfig,
    ) -> Result<EndpointReloadCandidate, ConfigReloadRejection> {
        let mut prepared = self
            .prepare(ConfigErrorDetail::Redacted)
            .map_err(ConfigReloadRejection::endpoint_resolution)?;
        prepared.create_missing_identity_key = false;
        prepared.check_service_tls_material = false;
        let candidate = validate_resolved_endpoint_config(prepared)
            .map_err(ConfigReloadRejection::endpoint_resolution)?;
        endpoint_restart_only_keys(running, &candidate).into_result()?;
        let certificates = candidate
            .services
            .iter()
            .enumerate()
            .map(|(index, service)| {
                crate::endpoint::load_service_certificate(service).map_err(|error| {
                    ConfigReloadRejection::tls_material(&format!("service[{index}]"), &error)
                })
            })
            .collect::<Result<_, _>>()?;
        let mut managed_certificates = std::collections::BTreeMap::new();
        for (name, service) in &candidate.managed_services {
            if let Some(cert) = crate::endpoint::load_managed_service_certificate(service)
                .map_err(|error| ConfigReloadRejection::tls_material("service", &error))?
            {
                managed_certificates.insert(name.clone(), cert);
            }
        }
        Ok(EndpointReloadCandidate {
            config: candidate,
            certificates,
            managed_certificates,
        })
    }
}

/// Every Endpoint key except `service[]` and Static `relays` needs a restart. Endpoint ACME
/// hostnames follow the Terminate-mode Services, while `[acme]` settings need a restart. A
/// Managed Endpoint's `relays` come from Control, and the file may not set them. Keys are named
/// as in `config.toml`.
fn endpoint_restart_only_keys(
    running: &EndpointConfig,
    candidate: &EndpointConfig,
) -> RestartOnlyKeys {
    let mut keys = RestartOnlyKeys::default();
    let control = |config: &EndpointConfig| {
        config
            .control
            .as_ref()
            .map(|c| (c.address.clone(), c.expected_identity.clone()))
    };
    let binding_path = |config: &EndpointConfig| {
        config
            .control
            .as_ref()
            .and_then(|c| c.installation_binding.clone())
    };
    keys.check("control", &control(running), &control(candidate));
    keys.check(
        "installation-binding",
        &binding_path(running),
        &binding_path(candidate),
    );
    keys.check("ca-file", &running.relay_trust, &candidate.relay_trust);
    keys.check(
        "identity-key",
        &running.identity_key,
        &candidate.identity_key,
    );
    keys.check(
        "max-visitor-streams",
        &running.max_visitor_streams,
        &candidate.max_visitor_streams,
    );
    keys.check(
        "graceful-shutdown-duration",
        &running.graceful_shutdown_duration,
        &candidate.graceful_shutdown_duration,
    );
    keys.check(
        "metrics-listeners",
        &running.metrics_bind_addresses,
        &candidate.metrics_bind_addresses,
    );
    keys.check("log-level", &running.log_level, &candidate.log_level);
    keys.check("log-format", &running.log_format, &candidate.log_format);
    let endpoint =
        |config: &EndpointConfig| config.trace_export.as_ref().map(|t| t.endpoint().clone());
    let ratio = |config: &EndpointConfig| config.trace_export.as_ref().map(|t| t.sample_ratio());
    keys.check(
        "otlp-traces-endpoint",
        &endpoint(running),
        &endpoint(candidate),
    );
    keys.check("trace-sample-ratio", &ratio(running), &ratio(candidate));
    match (&running.acme, &candidate.acme) {
        (Some(acme), Some(next)) => {
            keys.check("acme.email", &acme.email, &next.email);
            keys.check("acme.directory", &acme.directory, &next.directory);
            keys.check(
                "acme.directory-ca-file",
                &acme.directory_ca_file,
                &next.directory_ca_file,
            );
            keys.check(
                "acme.state-dir",
                &acme.state_directory,
                &next.state_directory,
            );
        }
        (None, None) => {}
        _ => keys.check("acme", &true, &false),
    }
    keys.check(
        "forward",
        &running.peers.forwards,
        &candidate.peers.forwards,
    );
    keys
}
