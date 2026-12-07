use std::fmt;
use std::path::{Path, PathBuf};

use crate::XdgPathError;
use crate::config::ConfigFileError;

/// Shared material-path resolution for certificate and identity commands.
///
/// Precedence: explicit CLI path, then an explicit configured path from a
/// selected role config file, then the XDG default.
pub(crate) fn resolve_material_path(
    config: Option<PathBuf>,
    cli_path: Option<PathBuf>,
    default_config_path: impl FnOnce() -> Result<PathBuf, XdgPathError>,
    configured_path: impl FnOnce(&Path) -> Result<Option<PathBuf>, ConfigFileError>,
    default_path: impl FnOnce() -> Result<PathBuf, XdgPathError>,
) -> Result<PathBuf, MaterialDirectoryError> {
    resolve_material_path_with_candidate(
        config,
        cli_path,
        |config| candidate_config_path_with_default(config, default_config_path),
        configured_path,
        default_path,
    )
}

pub(crate) fn resolve_material_path_with_candidate(
    config: Option<PathBuf>,
    cli_path: Option<PathBuf>,
    candidate_path: impl FnOnce(Option<PathBuf>) -> Option<PathBuf>,
    configured_path: impl FnOnce(&Path) -> Result<Option<PathBuf>, ConfigFileError>,
    default_path: impl FnOnce() -> Result<PathBuf, XdgPathError>,
) -> Result<PathBuf, MaterialDirectoryError> {
    if let Some(cli_path) = cli_path {
        return Ok(cli_path);
    }

    if let Some(config_path) = candidate_path(config)
        && let Some(configured_path) = configured_path(&config_path)?
    {
        return Ok(configured_path);
    }

    default_path().map_err(MaterialDirectoryError::XdgPath)
}

/// A path key's environment value for `role`, resolved against the working directory.
pub(crate) fn environment_path(
    role: crate::config::keys::ConfigRole,
    key: &str,
    environment: &crate::config::ConfigEnvironment,
) -> Option<PathBuf> {
    let key = role.key(key)?;
    let value = environment.get(&key.env_var(role))?;
    Some(std::path::absolute(value).unwrap_or_else(|_| PathBuf::from(value)))
}

/// Selects an optional role config path for material commands: explicit `--config`,
/// otherwise the role's default config path when that file already exists.
pub(crate) fn candidate_config_path_with_default(
    config: Option<PathBuf>,
    default_config_path: impl FnOnce() -> Result<PathBuf, XdgPathError>,
) -> Option<PathBuf> {
    match config {
        Some(config) => Some(config),
        None => default_config_path()
            .ok()
            .filter(|default_config_path| default_config_path.is_file()),
    }
}

#[derive(Debug)]
pub enum MaterialDirectoryError {
    ConfigFile(ConfigFileError),
    XdgPath(XdgPathError),
}

impl fmt::Display for MaterialDirectoryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConfigFile(error) => write!(formatter, "{error}"),
            Self::XdgPath(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for MaterialDirectoryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ConfigFile(error) => Some(error),
            Self::XdgPath(error) => Some(error),
        }
    }
}

impl From<ConfigFileError> for MaterialDirectoryError {
    fn from(error: ConfigFileError) -> Self {
        Self::ConfigFile(error)
    }
}

impl From<XdgPathError> for MaterialDirectoryError {
    fn from(error: XdgPathError) -> Self {
        Self::XdgPath(error)
    }
}

#[cfg(test)]
mod tests {
    use super::{candidate_config_path_with_default, resolve_material_path};
    use crate::config::ConfigFileError;
    use std::path::PathBuf;

    #[test]
    fn material_path_prefers_explicit_cli_path() {
        let resolved = resolve_material_path(
            Some(PathBuf::from("/tmp/config.toml")),
            Some(PathBuf::from("/tmp/cli-path")),
            || panic!("default config should not be consulted"),
            |_| panic!("configured path should not be consulted"),
            || panic!("default path should not be consulted"),
        )
        .expect("cli path");

        assert_eq!(resolved, PathBuf::from("/tmp/cli-path"));
    }

    #[test]
    fn material_path_uses_configured_path_when_present() {
        let config_path = PathBuf::from("/tmp/config.toml");
        let configured = PathBuf::from("/tmp/configured-path");
        let resolved = resolve_material_path(
            Some(config_path.clone()),
            None,
            || panic!("default config should not be consulted"),
            |path| {
                assert_eq!(path, config_path);
                Ok(Some(configured.clone()))
            },
            || panic!("default path should not be consulted"),
        )
        .expect("configured path");

        assert_eq!(resolved, configured);
    }

    #[test]
    fn material_path_falls_back_to_xdg_when_config_omits_key() {
        let default_path = PathBuf::from("/tmp/xdg-path");
        let resolved = resolve_material_path(
            Some(PathBuf::from("/tmp/config.toml")),
            None,
            || panic!("default config should not be consulted"),
            |_| Ok(None),
            || Ok(default_path.clone()),
        )
        .expect("xdg path");

        assert_eq!(resolved, default_path);
    }

    #[test]
    fn material_path_falls_back_to_xdg_when_no_candidate_config() {
        let default_path = PathBuf::from("/tmp/xdg-path");
        let resolved = super::resolve_material_path_with_candidate(
            None,
            None,
            |_| None,
            |_| panic!("configured path should not be consulted without a candidate"),
            || Ok(default_path.clone()),
        )
        .expect("xdg path");

        assert_eq!(resolved, default_path);
    }

    #[test]
    fn material_path_surfaces_config_projection_errors() {
        let error = resolve_material_path(
            Some(PathBuf::from("/tmp/relay.toml")),
            None,
            || panic!("default config should not be consulted"),
            |_| {
                Err(ConfigFileError::Validation {
                    path: PathBuf::from("/tmp/relay.toml"),
                    section: "relay",
                    messages: vec!["unknown field `bad`".to_owned()],
                })
            },
            || panic!("default path should not be consulted"),
        )
        .expect_err("projection error");

        assert!(error.to_string().contains("unknown field `bad`"));
    }

    #[test]
    fn candidate_config_path_prefers_explicit_path() {
        let explicit = PathBuf::from("/tmp/explicit.toml");
        assert_eq!(
            candidate_config_path_with_default(Some(explicit.clone()), || {
                panic!("default should not be consulted")
            }),
            Some(explicit)
        );
    }
}
