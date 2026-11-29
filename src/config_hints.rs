use std::error::Error;
use std::io;
use std::path::Path;

use runewarp::{
    ConfigFileError, EndpointConfigResolutionError, RelayConfigResolutionError,
    default_config_path, default_relay_config_path,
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
            error
                .selected_config_path()
                .map_or_else(|| "runewarp relay cert".to_owned(), relay_cert_hint)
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
        &["cert-file file not found:", "key-file file not found:"],
    )
}

fn config_messages(error: &ConfigFileError) -> &[String] {
    match error {
        ConfigFileError::Validation { messages, .. } => messages,
        ConfigFileError::Read { .. } | ConfigFileError::Parse { .. } => &[],
    }
}

fn relay_cert_hint(config_path: &Path) -> String {
    hint_command(
        "runewarp relay cert",
        config_path,
        default_relay_config_path().ok().as_deref(),
    )
}

fn endpoint_identity_init_hint(config_path: &Path) -> String {
    hint_command(
        "runewarp identity init",
        config_path,
        default_config_path().ok().as_deref(),
    )
}

fn endpoint_identity_init_hint_from_optional_path(config_path: Option<&Path>) -> String {
    config_path.map_or_else(
        || "runewarp identity init".to_owned(),
        endpoint_identity_init_hint,
    )
}

fn hint_command(base: &str, config_path: &Path, default_path: Option<&Path>) -> String {
    if is_nondefault_config_path(config_path, default_path) {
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
    any_message_starts_with(messages, &["identity-key file not found:"])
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
                path: PathBuf::from("custom-relay.toml"),
                section: "relay",
                messages: vec!["cert-file file not found: custom/relay.crt".to_owned()],
            }),
        );

        assert_eq!(
            wrapped.to_string(),
            "invalid relay config in custom-relay.toml:\n- cert-file file not found: custom/relay.crt\nHint: runewarp relay cert --config custom-relay.toml"
        );
    }

    #[test]
    fn endpoint_wrapper_adds_hint_for_missing_endpoint_identity_material() {
        let wrapped = super::wrap_endpoint_config_resolution_error(
            EndpointConfigResolutionError::Validation {
                path: Some(PathBuf::from("custom.toml")),
                messages: vec!["identity-key file not found: identity.key".to_owned()],
            },
        );

        assert_eq!(
            wrapped.to_string(),
            "invalid endpoint config in custom.toml:\n- identity-key file not found: identity.key\nHint: runewarp identity init --config custom.toml"
        );
    }

    #[test]
    fn endpoint_wrapper_omits_hint_for_missing_service_cert_files() {
        let wrapped = super::wrap_endpoint_config_resolution_error(
            EndpointConfigResolutionError::Validation {
                path: Some(PathBuf::from("custom.toml")),
                messages: vec!["service[].cert-file file not found: app.crt".to_owned()],
            },
        );

        assert_eq!(
            wrapped.to_string(),
            "invalid endpoint config in custom.toml:\n- service[].cert-file file not found: app.crt"
        );
    }
}
