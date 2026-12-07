use std::path::{Path, PathBuf};

use crate::XdgPathError;

pub(crate) mod endpoint;
pub(crate) mod material;
pub(crate) mod relay;

pub(crate) use material::{MaterialDirectoryError, resolve_material_path};
pub(crate) use relay::PreparedListenerAddress;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PreparedValue<T> {
    Ready(T),
    Error(String),
}

impl<T> PreparedValue<T> {
    pub(crate) fn into_option(self, messages: &mut Vec<String>) -> Option<T> {
        match self {
            Self::Ready(value) => Some(value),
            Self::Error(message) => {
                messages.push(message);
                None
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PreparedDirectory {
    Explicit(PathBuf),
    Defaulted(PreparedValue<PathBuf>),
}

/// `[acme]` settings for either role, with paths resolved against the config directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedAcmeConfig {
    pub(crate) email: Option<String>,
    pub(crate) directory: Option<String>,
    pub(crate) directory_ca_file: Option<PathBuf>,
    pub(crate) state_directory: PreparedDirectory,
}

/// Prepares `[acme]` for either role. Only the default state directory differs by role.
pub(crate) fn prepare_acme_config(
    raw: crate::config::RawAcmeConfig,
    config_dir: &Path,
    default_state_dir: &dyn Fn() -> Result<PathBuf, XdgPathError>,
) -> PreparedAcmeConfig {
    PreparedAcmeConfig {
        email: raw.email,
        directory: raw.directory,
        // An empty path is kept as given so validation reports it as empty.
        directory_ca_file: raw.directory_ca_file.map(|path| {
            if path.as_os_str().is_empty() {
                path
            } else {
                resolve_path(config_dir, &path)
            }
        }),
        state_directory: match raw.state_dir {
            Some(state_directory) => {
                PreparedDirectory::Explicit(resolve_path(config_dir, &state_directory))
            }
            None => PreparedDirectory::Defaulted(resolve_default_path(default_state_dir)),
        },
    }
}

pub(crate) fn resolve_path(config_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        config_dir.join(path)
    }
}

pub(crate) fn resolve_default_path(
    default_path: impl FnOnce() -> Result<PathBuf, XdgPathError>,
) -> PreparedValue<PathBuf> {
    match default_path() {
        Ok(path) => PreparedValue::Ready(path),
        Err(error) => PreparedValue::Error(error.to_string()),
    }
}

pub(crate) fn resolve_path_with_default(
    raw_path: Option<PathBuf>,
    config_dir: &Path,
    default_path: impl FnOnce() -> Result<PathBuf, XdgPathError>,
) -> PreparedValue<PathBuf> {
    match raw_path {
        Some(path) if path.as_os_str().is_empty() => PreparedValue::Ready(path),
        Some(path) => PreparedValue::Ready(resolve_path(config_dir, &path)),
        None => resolve_default_path(default_path),
    }
}

#[cfg(test)]
mod resolve_path_tests {
    use super::resolve_path;
    use std::path::PathBuf;

    #[test]
    fn resolves_relative_paths_against_the_config_directory() {
        assert_eq!(
            resolve_path(
                PathBuf::from("/tmp/runewarp").as_path(),
                PathBuf::from("relay.crt").as_path()
            ),
            PathBuf::from("/tmp/runewarp/relay.crt")
        );
    }

    #[test]
    fn preserves_absolute_paths() {
        assert_eq!(
            resolve_path(
                PathBuf::from("/tmp/runewarp").as_path(),
                PathBuf::from("/abs/relay.crt").as_path()
            ),
            PathBuf::from("/abs/relay.crt")
        );
    }
}
