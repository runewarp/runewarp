use std::env;
use std::fmt;
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum XdgDirectory {
    Config,
    Data,
    State,
}

impl XdgDirectory {
    fn env_var(self) -> &'static str {
        match self {
            Self::Config => "XDG_CONFIG_HOME",
            Self::Data => "XDG_DATA_HOME",
            Self::State => "XDG_STATE_HOME",
        }
    }

    fn fallback_suffix(self) -> &'static str {
        match self {
            Self::Config => ".config",
            Self::Data => ".local/share",
            Self::State => ".local/state",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Data => "data",
            Self::State => "state",
        }
    }
}

#[derive(Debug)]
pub struct XdgPathError {
    directory: XdgDirectory,
}

impl fmt::Display for XdgPathError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "unable to resolve the XDG {} base directory: set {} or HOME",
            self.directory.label(),
            self.directory.env_var()
        )
    }
}

impl std::error::Error for XdgPathError {}

pub fn default_config_path() -> Result<PathBuf, XdgPathError> {
    default_config_path_with(|var| env::var_os(var))
}

pub fn default_relay_config_path() -> Result<PathBuf, XdgPathError> {
    default_relay_config_path_with(|var| env::var_os(var))
}

/// Default Endpoint identity key.
pub fn default_endpoint_identity_key_path() -> Result<PathBuf, XdgPathError> {
    default_endpoint_identity_key_path_with(|var| env::var_os(var))
}

pub fn default_relay_cert_path() -> Result<PathBuf, XdgPathError> {
    default_relay_cert_path_with(|var| env::var_os(var))
}

pub fn default_relay_key_path() -> Result<PathBuf, XdgPathError> {
    default_relay_key_path_with(|var| env::var_os(var))
}

/// Default managed Relay identity key.
pub fn default_relay_identity_key_path() -> Result<PathBuf, XdgPathError> {
    default_relay_identity_key_path_with(|var| env::var_os(var))
}

/// The Relay's saved QUIC keys. No setting changes this path.
pub(crate) fn default_relay_transport_key_path() -> Result<PathBuf, XdgPathError> {
    default_relay_transport_key_path_with(|var| env::var_os(var))
}

pub fn default_relay_acme_state_dir() -> Result<PathBuf, XdgPathError> {
    default_relay_acme_state_dir_with(|var| env::var_os(var))
}

pub fn default_endpoint_acme_state_dir() -> Result<PathBuf, XdgPathError> {
    default_endpoint_acme_state_dir_with(|var| env::var_os(var))
}

/// Default owner-only directory for per-origin management sessions (`runewarp cloud`).
///
/// Kept strictly separate from Endpoint identity keys (`XDG_DATA_HOME/runewarp/`) and
/// service configuration files (`XDG_CONFIG_HOME/runewarp/`).
pub fn default_management_session_dir() -> Result<PathBuf, XdgPathError> {
    default_management_session_dir_with(|var| env::var_os(var))
}

/// Default owner-only directory for the verified Endpoint installation binding
/// (`runewarp cloud enroll` / `runewarp cloud login --enroll`).
///
/// Kept strictly separate from human management sessions (`XDG_STATE_HOME/runewarp/management/`),
/// Endpoint identity keys (`XDG_DATA_HOME/runewarp/`), and service configuration files
/// (`XDG_CONFIG_HOME/runewarp/`).
pub fn default_installation_binding_dir() -> Result<PathBuf, XdgPathError> {
    default_installation_binding_dir_with(|var| env::var_os(var))
}

fn default_config_path_with(
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<PathBuf, XdgPathError> {
    Ok(runewarp_dir_with(XdgDirectory::Config, lookup)?.join("config.toml"))
}

fn default_relay_config_path_with(
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<PathBuf, XdgPathError> {
    Ok(runewarp_dir_with(XdgDirectory::Config, lookup)?.join("relay.toml"))
}

fn default_endpoint_identity_key_path_with(
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<PathBuf, XdgPathError> {
    Ok(runewarp_dir_with(XdgDirectory::Data, lookup)?.join(crate::IDENTITY_KEY_FILENAME))
}

fn default_relay_cert_path_with(
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<PathBuf, XdgPathError> {
    Ok(runewarp_dir_with(XdgDirectory::Data, lookup)?
        .join(crate::tls_material::RELAY_CERT_FILENAME))
}

fn default_relay_key_path_with(
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<PathBuf, XdgPathError> {
    Ok(
        runewarp_dir_with(XdgDirectory::Data, lookup)?
            .join(crate::tls_material::RELAY_KEY_FILENAME),
    )
}

fn default_relay_identity_key_path_with(
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<PathBuf, XdgPathError> {
    Ok(runewarp_dir_with(XdgDirectory::Data, lookup)?.join(crate::RELAY_IDENTITY_KEY_FILENAME))
}

fn default_relay_transport_key_path_with(
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<PathBuf, XdgPathError> {
    Ok(runewarp_dir_with(XdgDirectory::Data, lookup)?
        .join(crate::relay_transport_keys::RELAY_TRANSPORT_KEY_FILENAME))
}

fn default_relay_acme_state_dir_with(
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<PathBuf, XdgPathError> {
    default_acme_state_dir_with(lookup)
}

fn default_endpoint_acme_state_dir_with(
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<PathBuf, XdgPathError> {
    default_acme_state_dir_with(lookup)
}

/// Both roles share one ACME state directory and keep their own files in it.
fn default_acme_state_dir_with(
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<PathBuf, XdgPathError> {
    Ok(runewarp_dir_with(XdgDirectory::State, lookup)?.join("acme"))
}

fn default_management_session_dir_with(
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<PathBuf, XdgPathError> {
    Ok(runewarp_dir_with(XdgDirectory::State, lookup)?.join("management"))
}

fn default_installation_binding_dir_with(
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<PathBuf, XdgPathError> {
    Ok(runewarp_dir_with(XdgDirectory::State, lookup)?.join("installation"))
}

fn runewarp_dir_with(
    directory: XdgDirectory,
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<PathBuf, XdgPathError> {
    Ok(xdg_base_dir_with(directory, lookup)?.join("runewarp"))
}

fn xdg_base_dir_with(
    directory: XdgDirectory,
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<PathBuf, XdgPathError> {
    if let Some(path) = lookup(directory.env_var()).filter(|value| !value.is_empty()) {
        return Ok(PathBuf::from(path));
    }

    let Some(home) = lookup("HOME").filter(|value| !value.is_empty()) else {
        return Err(XdgPathError { directory });
    };

    Ok(PathBuf::from(home).join(directory.fallback_suffix()))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::PathBuf;

    use super::*;

    fn lookup_from<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        move |key| {
            pairs
                .iter()
                .find_map(|(k, v)| (*k == key).then(|| OsString::from(v)))
        }
    }

    #[test]
    fn xdg_paths_use_flat_v03_layout() {
        let env = lookup_from(&[
            ("XDG_CONFIG_HOME", "/xdg/config"),
            ("XDG_DATA_HOME", "/xdg/data"),
            ("XDG_STATE_HOME", "/xdg/state"),
        ]);

        assert_eq!(
            default_config_path_with(&env).unwrap(),
            PathBuf::from("/xdg/config/runewarp/config.toml")
        );
        assert_eq!(
            default_relay_config_path_with(&env).unwrap(),
            PathBuf::from("/xdg/config/runewarp/relay.toml")
        );
        assert_eq!(
            default_endpoint_identity_key_path_with(&env).unwrap(),
            PathBuf::from("/xdg/data/runewarp/identity.key")
        );
        assert_eq!(
            default_endpoint_acme_state_dir_with(&env).unwrap(),
            PathBuf::from("/xdg/state/runewarp/acme")
        );
        assert_eq!(
            default_relay_cert_path_with(&env).unwrap(),
            PathBuf::from("/xdg/data/runewarp/relay.crt")
        );
        assert_eq!(
            default_relay_key_path_with(&env).unwrap(),
            PathBuf::from("/xdg/data/runewarp/relay.key")
        );
        assert_eq!(
            default_relay_identity_key_path_with(&env).unwrap(),
            PathBuf::from("/xdg/data/runewarp/relay-identity.key")
        );
        assert_eq!(
            default_relay_transport_key_path_with(&env).unwrap(),
            PathBuf::from("/xdg/data/runewarp/relay-transport.key")
        );
        assert_eq!(
            default_relay_acme_state_dir_with(&env).unwrap(),
            PathBuf::from("/xdg/state/runewarp/acme")
        );
        assert_eq!(
            default_management_session_dir_with(&env).unwrap(),
            PathBuf::from("/xdg/state/runewarp/management")
        );
        assert_eq!(
            default_installation_binding_dir_with(&env).unwrap(),
            PathBuf::from("/xdg/state/runewarp/installation")
        );
    }

    #[test]
    fn xdg_paths_fall_back_to_home() {
        let env = lookup_from(&[("HOME", "/home/alice")]);

        assert_eq!(
            default_config_path_with(&env).unwrap(),
            PathBuf::from("/home/alice/.config/runewarp/config.toml")
        );
        assert_eq!(
            default_relay_config_path_with(&env).unwrap(),
            PathBuf::from("/home/alice/.config/runewarp/relay.toml")
        );
        assert_eq!(
            default_relay_cert_path_with(&env).unwrap(),
            PathBuf::from("/home/alice/.local/share/runewarp/relay.crt")
        );
        assert_eq!(
            default_endpoint_acme_state_dir_with(&env).unwrap(),
            PathBuf::from("/home/alice/.local/state/runewarp/acme")
        );
        assert_eq!(
            default_endpoint_identity_key_path_with(&env).unwrap(),
            PathBuf::from("/home/alice/.local/share/runewarp/identity.key")
        );
        assert_eq!(
            default_relay_identity_key_path_with(&env).unwrap(),
            PathBuf::from("/home/alice/.local/share/runewarp/relay-identity.key")
        );
        assert_eq!(
            default_relay_transport_key_path_with(&env).unwrap(),
            PathBuf::from("/home/alice/.local/share/runewarp/relay-transport.key")
        );
        assert_eq!(
            default_relay_acme_state_dir_with(&env).unwrap(),
            PathBuf::from("/home/alice/.local/state/runewarp/acme")
        );
        assert_eq!(
            default_management_session_dir_with(&env).unwrap(),
            PathBuf::from("/home/alice/.local/state/runewarp/management")
        );
        assert_eq!(
            default_installation_binding_dir_with(&env).unwrap(),
            PathBuf::from("/home/alice/.local/state/runewarp/installation")
        );
    }
}
