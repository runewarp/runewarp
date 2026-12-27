use std::fmt;
use std::path::{Path, PathBuf};

use super::keys::ConfigRole;
use super::preparation::endpoint::{PreparedEndpointConfig, prepare_selected_endpoint_config};
pub use super::{
    ConfigEnvironment, ConfigFileError, ConfigFlags, EndpointAcmeConfig, EndpointConfig,
    EndpointTlsMode, ServiceCertificateFiles, ServiceConfig, load_endpoint_config,
    resolve_endpoint_identity_key_path, resolve_endpoint_identity_key_path_from_config,
};
use crate::{XdgPathError, default_endpoint_identity_key_path};

/// What `runewarp run` adds on top of `config.toml`: key flags, `--service` items and the
/// environment. Precedence per key is flag > environment > file > default.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EndpointRuntimeArgs {
    /// Key flags by TOML key; see [`super::ENDPOINT_KEYS`].
    pub flags: ConfigFlags,
    /// `--service` items in the compact grammar. When any are given they replace the
    /// selected config's `[[service]]` list.
    pub services: Vec<String>,
    /// The `RUNEWARP_*` environment. Only Endpoint variables are read.
    pub environment: ConfigEnvironment,
    /// `--forward` items. When any are given they replace `RUNEWARP_FORWARDS` and the selected
    /// config's `[[forward]]` list.
    pub forwards: Vec<String>,
    /// `--peer` items, merged by name over `RUNEWARP_PEERS` and the file's `[peers]`.
    pub peers: Vec<String>,
    /// The `PEER/SERVICE` of `runewarp connect`, or `None` for `runewarp run`.
    pub call: Option<String>,
}

impl EndpointRuntimeArgs {
    pub(crate) fn role(&self) -> ConfigRole {
        ConfigRole::Endpoint
    }

    /// The arguments of `runewarp connect PEER/SERVICE`.
    pub fn connect(target: impl Into<String>) -> Self {
        Self {
            call: Some(target.into()),
            ..Self::default()
        }
    }

    /// Adds one `--forward` item.
    pub fn forward(mut self, item: impl Into<String>) -> Self {
        self.forwards.push(item.into());
        self
    }

    /// Adds one `--peer` item.
    pub fn peer(mut self, item: impl Into<String>) -> Self {
        self.peers.push(item.into());
        self
    }

    /// Sets the flag for `key` (a TOML key such as `relays` or `acme.email`).
    pub fn flag(mut self, key: &'static str, value: impl Into<String>) -> Self {
        self.flags.insert(key, value.into());
        self
    }

    /// Adds one `--service` item.
    pub fn service(mut self, item: impl Into<String>) -> Self {
        self.services.push(item.into());
        self
    }

    /// Sets one environment variable.
    pub fn env(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.environment = self.environment.with(name, value);
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointConfigResolutionDefaults {
    pub identity_key: PathBuf,
}

impl EndpointConfigResolutionDefaults {
    pub fn from_xdg() -> Result<Self, XdgPathError> {
        Ok(Self {
            identity_key: default_endpoint_identity_key_path()?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelectedEndpointConfig {
    Explicit(PathBuf),
    Discovered(PathBuf),
    None,
}

#[derive(Debug)]
pub enum EndpointConfigResolutionError {
    XdgPath(XdgPathError),
    ConfigFile(ConfigFileError),
    Validation {
        path: Option<PathBuf>,
        messages: Vec<String>,
    },
}

impl EndpointConfigResolutionError {
    pub fn validation_messages(&self) -> Option<&[String]> {
        match self {
            Self::ConfigFile(ConfigFileError::Validation { messages, .. }) => Some(messages),
            Self::Validation { messages, .. } => Some(messages),
            Self::XdgPath(_)
            | Self::ConfigFile(ConfigFileError::Read { .. } | ConfigFileError::Parse { .. }) => {
                None
            }
        }
    }

    pub fn selected_config_path(&self) -> Option<&Path> {
        match self {
            Self::ConfigFile(ConfigFileError::Read { path, .. })
            | Self::ConfigFile(ConfigFileError::Parse { path, .. })
            | Self::ConfigFile(ConfigFileError::Validation { path, .. }) => Some(path.as_path()),
            Self::Validation {
                path: Some(path), ..
            } => Some(path.as_path()),
            Self::XdgPath(_) | Self::Validation { path: None, .. } => None,
        }
    }
}

impl fmt::Display for EndpointConfigResolutionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::XdgPath(error) => write!(formatter, "{error}"),
            Self::ConfigFile(error) => write!(formatter, "{error}"),
            Self::Validation {
                path: Some(path),
                messages,
            } => {
                write!(formatter, "invalid endpoint config in {}:", path.display())?;
                for message in messages {
                    write!(formatter, "\n- {message}")?;
                }
                Ok(())
            }
            Self::Validation {
                path: None,
                messages,
            } => {
                formatter.write_str("invalid endpoint config:")?;
                for message in messages {
                    write!(formatter, "\n- {message}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for EndpointConfigResolutionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::XdgPath(error) => Some(error),
            Self::ConfigFile(error) => Some(error),
            Self::Validation { .. } => None,
        }
    }
}

pub fn select_endpoint_config(
    config: Option<PathBuf>,
) -> Result<SelectedEndpointConfig, XdgPathError> {
    super::preparation::endpoint::select_endpoint_config(config)
}

pub fn resolve_endpoint_config_from_cli(
    config: Option<PathBuf>,
    runtime: EndpointRuntimeArgs,
) -> Result<EndpointConfig, EndpointConfigResolutionError> {
    super::EndpointConfigSource::from_cli(config, runtime)?.resolve()
}

pub fn resolve_selected_endpoint_config(
    selected_config: SelectedEndpointConfig,
    runtime: &EndpointRuntimeArgs,
    defaults: &EndpointConfigResolutionDefaults,
) -> Result<EndpointConfig, EndpointConfigResolutionError> {
    let default_identity_key = || Ok(defaults.identity_key.clone());
    let prepared = prepare_selected_endpoint_config(
        selected_config,
        runtime,
        &default_identity_key,
        &|| Ok(None),
        super::ConfigErrorDetail::Detailed,
    )?;
    validate_resolved_endpoint_config(prepared)
}

pub(super) fn validate_resolved_endpoint_config(
    prepared: PreparedEndpointConfig,
) -> Result<EndpointConfig, EndpointConfigResolutionError> {
    let selected_path = prepared.selected_path.clone();
    let validation_path = selected_path.as_deref().unwrap_or_else(|| Path::new("."));
    super::validate_prepared_endpoint_config(validation_path, prepared).map_err(|error| {
        match (selected_path.as_deref(), error) {
            (
                None,
                ConfigFileError::Validation {
                    messages,
                    section: _,
                    path: _,
                },
            ) => EndpointConfigResolutionError::Validation {
                path: None,
                messages,
            },
            (_, error) => EndpointConfigResolutionError::ConfigFile(error),
        }
    })
}
