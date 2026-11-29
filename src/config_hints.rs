use std::error::Error;
use std::io;
use std::path::Path;

use runewarp::{
    ConfigFileError, EndpointConfigResolutionError, RelayConfigResolutionError, default_config_path,
};

pub(crate) fn wrap_relay_config_resolution_error(
    error: RelayConfigResolutionError,
) -> Box<dyn Error> {
    if error
        .config_file_error()
        .is_some_and(relay_material_missing)
    {
        return Box::new(io::Error::other(format!(
            "{error}\nHint: {}",
            error.selected_config_path().map_or_else(
                || "runewarp server cert init".to_owned(),
                relay_cert_init_hint,
            )
        )));
    }
    Box::new(error)
}

pub(crate) fn wrap_endpoint_config_resolution_error(
    error: EndpointConfigResolutionError,
) -> Box<dyn Error> {
    if error
        .validation_messages()
        .is_some_and(endpoint_identity_messages_missing)
    {
        return Box::new(io::Error::other(format!(
            "{error}\nHint: {}",
            endpoint_identity_init_hint_from_optional_path(error.selected_config_path()),
        )));
    }
    Box::new(error)
}

fn relay_material_missing(error: &ConfigFileError) -> bool {
    any_message_starts_with(
        config_messages(error),
        &[
            "server.cert-dir directory not found:",
            "server.cert-dir file not found:",
        ],
    )
}

fn config_messages(error: &ConfigFileError) -> &[String] {
    match error {
        ConfigFileError::Validation { messages, .. } => messages,
        ConfigFileError::Read { .. } | ConfigFileError::Parse { .. } => &[],
    }
}

fn relay_cert_init_hint(config_path: &Path) -> String {
    hint_command("runewarp server cert init", config_path)
}

fn endpoint_identity_init_hint(config_path: &Path) -> String {
    hint_command("runewarp client identity init", config_path)
}

fn endpoint_identity_init_hint_from_optional_path(config_path: Option<&Path>) -> String {
    config_path.map_or_else(
        || "runewarp client identity init".to_owned(),
        endpoint_identity_init_hint,
    )
}

fn hint_command(base: &str, config_path: &Path) -> String {
    let default_config_path = default_config_path().ok();
    if is_nondefault_config_path(config_path, default_config_path.as_deref()) {
        format!("{base} --config {}", config_path.display())
    } else {
        base.to_owned()
    }
}

fn is_nondefault_config_path(config_path: &Path, default_config_path: Option<&Path>) -> bool {
    match default_config_path {
        Some(default_config_path) => default_config_path != config_path,
        None => true,
    }
}

fn endpoint_identity_messages_missing(messages: &[String]) -> bool {
    any_message_starts_with(messages, &["client.identity-key file not found:"])
}

fn any_message_starts_with(messages: &[String], prefixes: &[&str]) -> bool {
    messages
        .iter()
        .any(|message| prefixes.iter().any(|prefix| message.starts_with(prefix)))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use runewarp::{ConfigFileError, EndpointConfigResolutionError, RelayConfigResolutionError};

    #[test]
    fn relay_wrapper_adds_hint_for_missing_relay_material() {
        let wrapped = super::wrap_relay_config_resolution_error(
            RelayConfigResolutionError::ConfigFile(ConfigFileError::Validation {
                path: PathBuf::from("custom.toml"),
                section: "server",
                messages: vec!["server.cert-dir directory not found: custom-certs".to_owned()],
            }),
        );

        assert_eq!(
            wrapped.to_string(),
            "invalid server config in custom.toml:\n- server.cert-dir directory not found: custom-certs\nHint: runewarp server cert init --config custom.toml"
        );
    }

    #[test]
    fn endpoint_wrapper_adds_hint_for_missing_endpoint_identity_material() {
        let wrapped = super::wrap_endpoint_config_resolution_error(
            EndpointConfigResolutionError::Validation {
                path: Some(PathBuf::from("custom.toml")),
                messages: vec!["client.identity-key file not found: client.key".to_owned()],
            },
        );

        assert_eq!(
            wrapped.to_string(),
            "invalid client config in custom.toml:\n- client.identity-key file not found: client.key\nHint: runewarp client identity init --config custom.toml"
        );
    }
}
