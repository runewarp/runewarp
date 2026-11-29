use std::fmt;
use std::path::{Path, PathBuf};

use crate::XdgPathError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayTrust {
    System,
    CaFile(PathBuf),
}

/// Trust roots used when authenticating the Control endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlTrust {
    System,
    CaFile(PathBuf),
}

#[derive(Debug)]
pub enum ResolveRelayTrustError {
    InvalidMode { value: String },
    UnexpectedRelayCaFile,
    DefaultCaPath(XdgPathError),
}

impl fmt::Display for ResolveRelayTrustError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMode { value } => write!(
                formatter,
                "client.server-trust must be one of `system` or `ca-file`, got `{value}`"
            ),
            Self::UnexpectedRelayCaFile => formatter.write_str(
                "client.server-ca-file may be set only when client.server-trust = \"ca-file\"",
            ),
            Self::DefaultCaPath(source) => write!(formatter, "{source}"),
        }
    }
}

impl std::error::Error for ResolveRelayTrustError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::DefaultCaPath(source) => Some(source),
            Self::InvalidMode { .. } | Self::UnexpectedRelayCaFile => None,
        }
    }
}

#[derive(Debug)]
pub enum ResolveControlTrustError {
    InvalidMode { value: String },
    UnexpectedCaFile,
    DefaultCaPath(XdgPathError),
}

impl fmt::Display for ResolveControlTrustError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMode { value } => write!(
                formatter,
                "control.trust must be one of `system` or `ca-file`, got `{value}`"
            ),
            Self::UnexpectedCaFile => formatter
                .write_str("control.ca-file may be set only when control.trust = \"ca-file\""),
            Self::DefaultCaPath(source) => write!(formatter, "{source}"),
        }
    }
}

impl std::error::Error for ResolveControlTrustError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::DefaultCaPath(source) => Some(source),
            Self::InvalidMode { .. } | Self::UnexpectedCaFile => None,
        }
    }
}

pub(crate) fn resolve_relay_trust_with_default(
    trust_mode: Option<&str>,
    relay_ca_file: Option<PathBuf>,
    config_dir: &Path,
    default_ca_path: impl FnOnce() -> Result<PathBuf, XdgPathError>,
) -> Result<RelayTrust, ResolveRelayTrustError> {
    let trust_mode = match trust_mode.unwrap_or("system") {
        "system" => TrustMode::System,
        "ca-file" => TrustMode::CaFile,
        value => {
            return Err(ResolveRelayTrustError::InvalidMode {
                value: value.to_owned(),
            });
        }
    };

    match trust_mode {
        TrustMode::System => {
            if relay_ca_file.is_some() {
                return Err(ResolveRelayTrustError::UnexpectedRelayCaFile);
            }
            Ok(RelayTrust::System)
        }
        TrustMode::CaFile => Ok(RelayTrust::CaFile(match relay_ca_file {
            Some(relay_ca_file) => resolve_path(config_dir, &relay_ca_file),
            None => default_ca_path().map_err(ResolveRelayTrustError::DefaultCaPath)?,
        })),
    }
}

pub(crate) fn resolve_control_trust_with_default(
    trust_mode: Option<&str>,
    ca_file: Option<PathBuf>,
    config_dir: &Path,
    default_ca_path: impl FnOnce() -> Result<PathBuf, XdgPathError>,
) -> Result<ControlTrust, ResolveControlTrustError> {
    let trust_mode = match trust_mode.unwrap_or("system") {
        "system" => TrustMode::System,
        "ca-file" => TrustMode::CaFile,
        value => {
            return Err(ResolveControlTrustError::InvalidMode {
                value: value.to_owned(),
            });
        }
    };

    match trust_mode {
        TrustMode::System => {
            if ca_file.is_some() {
                return Err(ResolveControlTrustError::UnexpectedCaFile);
            }
            Ok(ControlTrust::System)
        }
        TrustMode::CaFile => Ok(ControlTrust::CaFile(match ca_file {
            Some(ca_file) => resolve_path(config_dir, &ca_file),
            None => default_ca_path().map_err(ResolveControlTrustError::DefaultCaPath)?,
        })),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TrustMode {
    System,
    CaFile,
}

fn resolve_path(config_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        config_dir.join(path)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{
        ControlTrust, RelayTrust, ResolveControlTrustError, ResolveRelayTrustError,
        resolve_control_trust_with_default, resolve_relay_trust_with_default,
    };

    #[test]
    fn defaults_to_system_trust() {
        let trust = resolve_relay_trust_with_default(
            None,
            None,
            PathBuf::from("/tmp/runewarp").as_path(),
            || Ok(PathBuf::from("/unused/server-ca.crt")),
        )
        .unwrap();

        assert_eq!(trust, RelayTrust::System);
    }

    #[test]
    fn ca_file_trust_uses_the_default_ca_path_when_no_explicit_file_is_set() {
        let trust = resolve_relay_trust_with_default(
            Some("ca-file"),
            None,
            PathBuf::from("/tmp/runewarp").as_path(),
            || Ok(PathBuf::from("/xdg-data/runewarp/client/server-ca.crt")),
        )
        .unwrap();

        assert_eq!(
            trust,
            RelayTrust::CaFile(PathBuf::from("/xdg-data/runewarp/client/server-ca.crt"))
        );
    }

    #[test]
    fn ca_file_trust_resolves_relative_paths_from_the_config_directory() {
        let trust = resolve_relay_trust_with_default(
            Some("ca-file"),
            Some(PathBuf::from("server-ca.pem")),
            PathBuf::from("/tmp/runewarp").as_path(),
            || Ok(PathBuf::from("/unused/server-ca.crt")),
        )
        .unwrap();

        assert_eq!(
            trust,
            RelayTrust::CaFile(PathBuf::from("/tmp/runewarp/server-ca.pem"))
        );
    }

    #[test]
    fn system_trust_rejects_relay_ca_files() {
        let error = resolve_relay_trust_with_default(
            Some("system"),
            Some(PathBuf::from("server-ca.pem")),
            PathBuf::from("/tmp/runewarp").as_path(),
            || Ok(PathBuf::from("/unused/server-ca.crt")),
        )
        .unwrap_err();

        assert!(matches!(
            error,
            ResolveRelayTrustError::UnexpectedRelayCaFile
        ));
    }

    #[test]
    fn rejects_unknown_trust_modes() {
        let error = resolve_relay_trust_with_default(
            Some("hybrid"),
            None,
            PathBuf::from("/tmp/runewarp").as_path(),
            || Ok(PathBuf::from("/unused/server-ca.crt")),
        )
        .unwrap_err();

        assert!(matches!(
            error,
            ResolveRelayTrustError::InvalidMode { value } if value == "hybrid"
        ));
    }

    #[test]
    fn control_defaults_to_system_trust() {
        let trust = resolve_control_trust_with_default(
            None,
            None,
            PathBuf::from("/tmp/runewarp").as_path(),
            || Ok(PathBuf::from("/unused/control-ca.crt")),
        )
        .unwrap();

        assert_eq!(trust, ControlTrust::System);
    }

    #[test]
    fn control_ca_file_trust_uses_the_default_path_when_omitted() {
        let trust = resolve_control_trust_with_default(
            Some("ca-file"),
            None,
            PathBuf::from("/tmp/runewarp").as_path(),
            || Ok(PathBuf::from("/xdg-data/runewarp/control/ca.crt")),
        )
        .unwrap();

        assert_eq!(
            trust,
            ControlTrust::CaFile(PathBuf::from("/xdg-data/runewarp/control/ca.crt"))
        );
    }

    #[test]
    fn control_system_trust_rejects_ca_file() {
        let error = resolve_control_trust_with_default(
            Some("system"),
            Some(PathBuf::from("control-ca.pem")),
            PathBuf::from("/tmp/runewarp").as_path(),
            || Ok(PathBuf::from("/unused/control-ca.crt")),
        )
        .unwrap_err();

        assert!(matches!(error, ResolveControlTrustError::UnexpectedCaFile));
    }
}
