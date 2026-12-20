//! Characterization tests for Config preparation material projections.
//!
//! These assert operator-visible outcomes through the public preparation seam
//! used by material-management commands: explicit config keys, path resolution,
//! CLI/XDG precedence, hostname precedence, and managed detection.

use std::error::Error;
use std::fs;

use runewarp::{
    ConfigEnvironment, is_managed_endpoint_config, resolve_endpoint_identity_key_path,
    resolve_endpoint_identity_key_path_from_config, resolve_relay_cert_file,
    resolve_relay_cert_file_from_config, resolve_relay_cert_hostname,
    resolve_relay_hostname_from_config, resolve_relay_key_file, resolve_relay_key_file_from_config,
};
use tempfile::tempdir;

#[test]
fn relay_cert_and_key_files_project_relative_configured_paths() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let config_path = tempdir.path().join("relay.toml");
    fs::write(
        &config_path,
        r#"
hostname = "tunnel.example.test"
cert-file = "configured/relay.crt"
key-file = "configured/relay.key"
"#,
    )?;

    assert_eq!(
        resolve_relay_cert_file_from_config(&config_path)?,
        Some(tempdir.path().join("configured/relay.crt"))
    );
    assert_eq!(
        resolve_relay_key_file_from_config(&config_path)?,
        Some(tempdir.path().join("configured/relay.key"))
    );
    assert_eq!(
        resolve_relay_cert_file(
            Some(config_path.clone()),
            None,
            &ConfigEnvironment::default()
        )?,
        tempdir.path().join("configured/relay.crt")
    );
    assert_eq!(
        resolve_relay_key_file(Some(config_path), None, &ConfigEnvironment::default())?,
        tempdir.path().join("configured/relay.key")
    );
    Ok(())
}

#[test]
fn relay_cert_and_key_files_prefer_cli_paths_over_config() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let config_path = tempdir.path().join("relay.toml");
    fs::write(
        &config_path,
        r#"
hostname = "tunnel.example.test"
cert-file = "configured/relay.crt"
key-file = "configured/relay.key"
"#,
    )?;
    let cli_cert = tempdir.path().join("cli/relay.crt");
    let cli_key = tempdir.path().join("cli/relay.key");

    assert_eq!(
        resolve_relay_cert_file(
            Some(config_path.clone()),
            Some(cli_cert.clone()),
            &ConfigEnvironment::default()
        )?,
        cli_cert
    );
    assert_eq!(
        resolve_relay_key_file(
            Some(config_path),
            Some(cli_key.clone()),
            &ConfigEnvironment::default()
        )?,
        cli_key
    );
    Ok(())
}

#[test]
fn relay_hostname_projection_reads_configured_hostname() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let config_path = tempdir.path().join("relay.toml");
    fs::write(
        &config_path,
        r#"
hostname = "Tunnel.Example.Test."
"#,
    )?;

    let hostname = resolve_relay_hostname_from_config(&config_path)?.expect("hostname");
    assert_eq!(hostname.as_str(), "tunnel.example.test");

    let resolved =
        resolve_relay_cert_hostname(Some(config_path), None, &ConfigEnvironment::default())?;
    assert_eq!(resolved.as_str(), "tunnel.example.test");
    Ok(())
}

#[test]
fn relay_cert_hostname_cli_overrides_configured_hostname_without_mismatch_error()
-> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let config_path = tempdir.path().join("relay.toml");
    fs::write(
        &config_path,
        r#"
hostname = "configured.example.test"
"#,
    )?;

    let resolved = resolve_relay_cert_hostname(
        Some(config_path),
        Some("Other.Example.Test.".to_owned()),
        &ConfigEnvironment::default(),
    )?;
    assert_eq!(resolved.as_str(), "other.example.test");
    Ok(())
}

#[test]
fn endpoint_identity_key_projects_relative_path() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let config_path = tempdir.path().join("config.toml");
    fs::write(
        &config_path,
        r#"
relays = ["tunnel.example.test"]
identity-key = "configured/identity/endpoint.key"

[[service]]
name = "app"
visitor-hostnames = ["app.example.test"]
backend = "tcp://localhost:8443"
"#,
    )?;

    assert_eq!(
        resolve_endpoint_identity_key_path_from_config(&config_path)?,
        Some(tempdir.path().join("configured/identity/endpoint.key"))
    );
    assert_eq!(
        resolve_endpoint_identity_key_path(Some(config_path), None, &ConfigEnvironment::default())?,
        tempdir.path().join("configured/identity/endpoint.key")
    );
    Ok(())
}

#[test]
fn managed_endpoint_detection_follows_control_presence() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let static_path = tempdir.path().join("static.toml");
    fs::write(
        &static_path,
        r#"
relays = ["tunnel.example.test"]
"#,
    )?;
    let managed_path = tempdir.path().join("managed.toml");
    fs::write(
        &managed_path,
        r#"
control = "control.example.test"
"#,
    )?;

    assert!(!is_managed_endpoint_config(&static_path)?);
    assert!(is_managed_endpoint_config(&managed_path)?);
    Ok(())
}

#[test]
fn omitted_material_keys_project_as_none_without_requiring_full_runtime_validity()
-> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let config_path = tempdir.path().join("relay.toml");
    fs::write(
        &config_path,
        r#"
hostname = "tunnel.example.test"
"#,
    )?;

    assert_eq!(resolve_relay_cert_file_from_config(&config_path)?, None);
    assert_eq!(resolve_relay_key_file_from_config(&config_path)?, None);
    Ok(())
}
