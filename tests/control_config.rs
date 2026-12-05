use std::fs;
use std::path::Path;

use runewarp::{
    ControlTrust, LogLevel, RelayAdmission, RelayCertificateConfig, RelayHostname,
    RelayRuntimeArgs, generate_self_signed_relay_certificate, load_relay_config,
    resolve_relay_config_from_cli,
};
use tempfile::tempdir;

mod common;

fn write_managed_relay_material(
    base: &Path,
    cert_file: &str,
    key_file: &str,
    identity_file: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let hostname = RelayHostname::try_from("tunnel.example.test").map_err(|e| e.to_string())?;
    generate_self_signed_relay_certificate(&base.join(cert_file), &base.join(key_file), &hostname)?;
    common::write_relay_identity_key(&base.join(identity_file));
    Ok(())
}

#[test]
fn relay_loads_managed_config_with_control_identity_and_empty_tunnels() {
    let tempdir = tempdir().unwrap();
    write_managed_relay_material(
        tempdir.path(),
        "relay.crt",
        "relay.key",
        "relay-identity/identity.key",
    )
    .unwrap();
    fs::write(
        tempdir.path().join("relay.toml"),
        r#"
control = "control.example.test"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"
identity-key = "relay-identity/identity.key"
"#,
    )
    .unwrap();

    let settings = load_relay_config(&tempdir.path().join("relay.toml")).unwrap();

    assert_eq!(settings.log_level, LogLevel::Info);
    assert_eq!(settings.admission, RelayAdmission::Managed);
    assert!(settings.tunnels.is_empty());
    let control = settings.control.expect("managed relay control config");
    assert_eq!(control.address.to_string(), "control.example.test");
    assert_eq!(control.trust, ControlTrust::System);
    let identity = settings.identity.expect("managed relay identity config");
    assert_eq!(
        identity.key_path,
        tempdir.path().join("relay-identity/identity.key")
    );
    assert_eq!(
        identity.identity,
        runewarp::read_relay_identity(&identity.key_path).unwrap()
    );
    assert_eq!(
        settings.certificate,
        RelayCertificateConfig::Manual {
            cert_file: tempdir.path().join("relay.crt"),
            key_file: tempdir.path().join("relay.key"),
        }
    );
}

#[test]
fn legacy_control_table_and_unknown_keys_are_rejected() {
    let tempdir = tempdir().unwrap();
    write_managed_relay_material(
        tempdir.path(),
        "relay.crt",
        "relay.key",
        "relay-identity/identity.key",
    )
    .unwrap();
    fs::write(
        tempdir.path().join("relay.toml"),
        r#"
[control]
address = "control.example.test"

hostname = "tunnel.example.test"
"#,
    )
    .unwrap();

    let error = load_relay_config(&tempdir.path().join("relay.toml")).unwrap_err();
    let message = error.to_string();
    assert!(
        message.contains("failed to parse") || message.contains("invalid type"),
        "{message}"
    );
}

#[test]
fn invalid_control_addresses_are_rejected() {
    let cases = [
        ("https://control.example.test", "scheme"),
        ("control.example.test/v1", "path"),
        ("127.0.0.1", "IP"),
    ];

    for (address, label) in cases {
        let tempdir = tempdir().unwrap();
        write_managed_relay_material(
            tempdir.path(),
            "relay.crt",
            "relay.key",
            "relay-identity/identity.key",
        )
        .unwrap();
        fs::write(
            tempdir.path().join("relay.toml"),
            format!(
                r#"
control = "{address}"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"
identity-key = "relay-identity/identity.key"
"#
            ),
        )
        .unwrap();

        let error = load_relay_config(&tempdir.path().join("relay.toml")).unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("control is invalid"),
            "expected invalid control address for {label}, got: {message}"
        );
    }
}

#[test]
fn managed_relay_rejects_tunnels() {
    let tempdir = tempdir().unwrap();
    write_managed_relay_material(
        tempdir.path(),
        "relay.crt",
        "relay.key",
        "relay-identity/identity.key",
    )
    .unwrap();
    fs::write(
        tempdir.path().join("relay.toml"),
        r#"
control = "control.example.test"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"
identity-key = "relay-identity/identity.key"

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["rwid_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"]
"#,
    )
    .unwrap();

    let error = load_relay_config(&tempdir.path().join("relay.toml")).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("[[tunnel]] may not be configured in managed mode"),
        "{error}"
    );
}

#[test]
fn static_relay_rejects_identity_key() {
    let tempdir = tempdir().unwrap();
    let hostname = RelayHostname::try_from("tunnel.example.test").unwrap();
    generate_self_signed_relay_certificate(
        &tempdir.path().join("relay.crt"),
        &tempdir.path().join("relay.key"),
        &hostname,
    )
    .unwrap();
    fs::write(
        tempdir.path().join("relay.toml"),
        r#"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"
identity-key = "relay-identity/identity.key"

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["rwid_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"]
"#,
    )
    .unwrap();

    let error = load_relay_config(&tempdir.path().join("relay.toml")).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("identity-key may be set only in managed mode"),
        "{error}"
    );
}

#[test]
fn relay_identity_dir_is_rejected_as_unknown() {
    let tempdir = tempdir().unwrap();
    write_managed_relay_material(
        tempdir.path(),
        "relay.crt",
        "relay.key",
        "relay-identity/identity.key",
    )
    .unwrap();
    fs::write(
        tempdir.path().join("relay.toml"),
        r#"
control = "control.example.test"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"
identity-dir = "relay-identity"
"#,
    )
    .unwrap();

    let message = load_relay_config(&tempdir.path().join("relay.toml"))
        .unwrap_err()
        .to_string();
    assert!(
        message.contains("unknown field `identity-dir`"),
        "{message}"
    );
}

#[test]
fn managed_relay_rejects_missing_or_invalid_identity_keys() {
    let tempdir = tempdir().unwrap();
    let hostname = RelayHostname::try_from("tunnel.example.test").unwrap();
    generate_self_signed_relay_certificate(
        &tempdir.path().join("relay.crt"),
        &tempdir.path().join("relay.key"),
        &hostname,
    )
    .unwrap();
    let config = tempdir.path().join("relay.toml");
    fs::write(
        &config,
        r#"
control = "control.example.test"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"
identity-key = "relay-identity/identity.key"
"#,
    )
    .unwrap();

    let missing = load_relay_config(&config).unwrap_err().to_string();
    assert!(missing.contains("identity-key file not found"), "{missing}");

    fs::create_dir_all(tempdir.path().join("relay-identity")).unwrap();
    fs::write(
        tempdir.path().join("relay-identity/identity.key"),
        "not a key",
    )
    .unwrap();
    let invalid = load_relay_config(&config).unwrap_err().to_string();
    assert!(invalid.contains("identity-key is invalid"), "{invalid}");
}

#[test]
fn ca_file_resolves_relative_paths_and_fails_closed_on_invalid_bundles() {
    let tempdir = tempdir().unwrap();
    write_managed_relay_material(
        tempdir.path(),
        "relay.crt",
        "relay.key",
        "relay-identity/identity.key",
    )
    .unwrap();
    let material = common::generate_control_mtls_material("relay");
    fs::create_dir_all(tempdir.path().join("trust")).unwrap();
    fs::write(
        tempdir.path().join("trust/control-ca.pem"),
        &material.ca_cert_pem,
    )
    .unwrap();
    let config_path = tempdir.path().join("relay.toml");
    fs::write(
        &config_path,
        r#"
control = "control.example.test"
ca-file = "trust/control-ca.pem"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"
identity-key = "relay-identity/identity.key"
"#,
    )
    .unwrap();

    let settings = load_relay_config(&config_path).unwrap();
    let control = settings.control.expect("control config");
    assert_eq!(
        control.trust,
        ControlTrust::CaFile(tempdir.path().join("trust/control-ca.pem"))
    );

    // Invalid bundle fails closed.
    fs::write(tempdir.path().join("trust/control-ca.pem"), "not a pem").unwrap();
    let err = load_relay_config(&config_path).unwrap_err().to_string();
    assert!(err.contains("ca-file"), "{err}");
}

#[test]
fn cli_control_and_ca_file_enable_managed_mode_and_override_config() {
    let tempdir = tempdir().unwrap();
    write_managed_relay_material(
        tempdir.path(),
        "relay.crt",
        "relay.key",
        "relay-identity/identity.key",
    )
    .unwrap();
    let material = common::generate_control_mtls_material("relay");
    let cli_ca = tempdir.path().join("cli-ca.pem");
    fs::write(&cli_ca, &material.ca_cert_pem).unwrap();
    fs::write(
        tempdir.path().join("relay.toml"),
        r#"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"
identity-key = "relay-identity/identity.key"
"#,
    )
    .unwrap();

    let settings = resolve_relay_config_from_cli(
        Some(tempdir.path().join("relay.toml")),
        RelayRuntimeArgs {
            control_address: Some("control.example.test".to_owned()),
            ca_file: Some(cli_ca.clone()),
            ..RelayRuntimeArgs::default()
        },
    )
    .expect("CLI control and ca-file should enable managed config");
    let control = settings.control.expect("control config");
    assert_eq!(control.address.to_string(), "control.example.test");
    assert_eq!(control.trust, ControlTrust::CaFile(cli_ca));
}
