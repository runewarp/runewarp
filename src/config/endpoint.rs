use std::fmt;
use std::path::{Path, PathBuf};

use super::preparation::endpoint::{
    PreparedEndpointConfig, prepare_endpoint_config_from_cli, prepare_selected_endpoint_config,
};
pub use super::{
    ConfigFileError, EndpointConfig, EndpointTlsMode, ServiceCertConfig, ServiceConfig,
    load_endpoint_config, resolve_endpoint_identity_key_path,
    resolve_endpoint_identity_key_path_from_config, resolve_service_cert_material_dir,
    resolve_service_cert_material_dir_from_config, resolve_terminating_hostnames_from_config,
};
use crate::XdgPathError;
use crate::{default_endpoint_identity_key_path, default_service_cert_material_dir};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EndpointRuntimeArgs {
    pub relay_addresses: Vec<String>,
    pub backend_address: Option<String>,
    pub control_address: Option<String>,
    /// Overrides the top-level `log-format` config key.
    pub log_format: Option<crate::LogFormat>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointConfigResolutionDefaults {
    pub identity_key: PathBuf,
    pub service_cert_directory: PathBuf,
}

impl EndpointConfigResolutionDefaults {
    pub fn from_xdg() -> Result<Self, XdgPathError> {
        Ok(Self {
            identity_key: default_endpoint_identity_key_path()?,
            service_cert_directory: default_service_cert_material_dir()?,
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
                write!(formatter, "invalid client config in {}:", path.display())?;
                for message in messages {
                    write!(formatter, "\n- {message}")?;
                }
                Ok(())
            }
            Self::Validation {
                path: None,
                messages,
            } => {
                formatter.write_str("invalid client config:")?;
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
    let prepared = prepare_endpoint_config_from_cli(config, runtime)?;
    validate_resolved_endpoint_config(prepared)
}

pub fn resolve_selected_endpoint_config(
    selected_config: SelectedEndpointConfig,
    runtime: &EndpointRuntimeArgs,
    defaults: &EndpointConfigResolutionDefaults,
) -> Result<EndpointConfig, EndpointConfigResolutionError> {
    let default_identity_key = || Ok(defaults.identity_key.clone());
    let default_service_cert_directory = || Ok(defaults.service_cert_directory.clone());
    let prepared = prepare_selected_endpoint_config(
        selected_config,
        runtime,
        &default_identity_key,
        &default_service_cert_directory,
    )?;
    validate_resolved_endpoint_config(prepared)
}

fn validate_resolved_endpoint_config(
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
