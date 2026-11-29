use std::fs;

use assert_cmd::Command;
use tempfile::tempdir;

#[test]
fn endpoint_help_prints_usage_and_subcommands() {
    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .args(["client", "--help"])
        .assert()
        .success();

    let stdout = String::from_utf8(assert.get_output().stdout.clone()).unwrap();

    assert!(stdout.contains("Usage:"));
    assert!(stdout.contains("runewarp client"));
    assert!(stdout.contains("identity"));
    assert!(stdout.contains("--config"));
}

#[test]
fn endpoint_help_shows_the_config_shorthand() -> Result<(), Box<dyn std::error::Error>> {
    let assert = Command::cargo_bin("runewarp")?
        .args(["client", "--help"])
        .assert()
        .success();

    let stdout = String::from_utf8(assert.get_output().stdout.clone())?;

    assert!(stdout.contains("-c, --config <PATH>"));
    Ok(())
}

#[test]
fn endpoint_help_includes_examples_without_a_config_defaults_footer()
-> Result<(), Box<dyn std::error::Error>> {
    let assert = Command::cargo_bin("runewarp")?
        .args(["client", "--help"])
        .assert()
        .success();

    let stdout = String::from_utf8(assert.get_output().stdout.clone())?;

    assert!(stdout.contains("Examples:"));
    assert!(stdout.contains("runewarp client"));
    assert!(!stdout.contains("Config defaults:"));
    Ok(())
}

#[test]
fn endpoint_help_keeps_a_runewarp_branded_header() -> Result<(), Box<dyn std::error::Error>> {
    let assert = Command::cargo_bin("runewarp")?
        .args(["client", "--help"])
        .assert()
        .success();

    let stdout = String::from_utf8(assert.get_output().stdout.clone())?;

    assert!(stdout.starts_with("Runewarp Client"));
    Ok(())
}

#[test]
fn endpoint_help_subcommand_prints_endpoint_help() -> Result<(), Box<dyn std::error::Error>> {
    let assert = Command::cargo_bin("runewarp")?
        .args(["client", "help"])
        .assert()
        .success();

    let stdout = String::from_utf8(assert.get_output().stdout.clone())?;

    assert!(stdout.contains("Usage: runewarp client [OPTIONS] [COMMAND]"));
    assert!(stdout.contains("Examples:"));
    Ok(())
}

#[test]
fn endpoint_help_lists_runtime_only_routing_flags() -> Result<(), Box<dyn std::error::Error>> {
    let assert = Command::cargo_bin("runewarp")?
        .args(["client", "--help"])
        .assert()
        .success();

    let stdout = String::from_utf8(assert.get_output().stdout.clone())?;

    assert!(stdout.contains("--server-address"));
    assert!(stdout.contains("--backend-address"));
    Ok(())
}

#[test]
fn endpoint_runtime_accepts_repeated_relay_address_flags() -> Result<(), Box<dyn std::error::Error>>
{
    let tempdir = tempdir()?;
    let xdg_config_home = tempdir.path().join("xdg-config");
    let xdg_data_home = tempdir.path().join("xdg-data");
    let assert = Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .env("HOME", tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env("XDG_DATA_HOME", &xdg_data_home)
        .args([
            "client",
            "--server-address",
            "tunnel.example.test",
            "--server-address",
            "backup.example.test:9443",
            "--backend-address",
            "127.0.0.1:443",
        ])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone())?;
    assert!(!stderr.contains("unexpected argument '--server-address'"));
    assert!(stderr.contains("client identity"));
    Ok(())
}

#[test]
fn endpoint_uses_the_xdg_default_config_path_and_ignores_relay_side_errors() {
    let tempdir = tempdir().unwrap();
    let current_dir = tempdir.path().join("cwd");
    let xdg_config_home = tempdir.path().join("xdg-config");
    let xdg_runewarp_dir = xdg_config_home.join("runewarp");
    fs::create_dir(&current_dir).unwrap();
    fs::create_dir_all(&xdg_runewarp_dir).unwrap();
    fs::write(
        current_dir.join("config.toml"),
        r#"
[server]
acme = {}

[client]
server-address = "tunnel.example.test"
identity-key = "cwd-ignored/client.key"

[[client.services]]
backend-address = "127.0.0.1:443"
"#,
    )
    .unwrap();
    fs::write(
        xdg_runewarp_dir.join("config.toml"),
        r#"
[server]
acme = {}

[client]
server-address = "tunnel.example.test"
identity-key = "missing-client/client.key"

[[client.services]]
backend-address = "127.0.0.1:443"
"#,
    )
    .unwrap();

    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(&current_dir)
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .arg("client")
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert!(stderr.contains("missing-client"));
    assert!(stderr.contains("runewarp client identity init"));
    assert!(!stderr.contains("cwd-ignored"));
    assert!(!stderr.contains("acme"));
    assert!(!stderr.contains("--config"));
}

#[test]
fn endpoint_uses_a_custom_config_path_when_requested() {
    let tempdir = tempdir().unwrap();
    fs::write(
        tempdir.path().join("custom.toml"),
        r#"
[client]
server-address = "tunnel.example.test"
identity-key = "missing-client/client.key"

[[client.services]]
backend-address = "127.0.0.1:443"
"#,
    )
    .unwrap();

    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .args(["client", "--config", "custom.toml"])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert!(stderr.contains("missing-client"));
    assert!(stderr.contains("runewarp client identity init --config custom.toml"));
}

#[test]
fn endpoint_reports_missing_identity_files_with_a_recovery_hint() {
    let tempdir = tempdir().unwrap();
    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("custom.toml"),
        r#"
[client]
server-address = "tunnel.example.test"
identity-key = "client-identity/client.key"

[[client.services]]
backend-address = "127.0.0.1:443"
"#,
    )
    .unwrap();

    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .args(["client", "--config", "custom.toml"])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert!(stderr.contains("client-identity/client.key"));
    assert!(stderr.contains("runewarp client identity init --config custom.toml"));
}

#[test]
fn endpoint_uses_the_default_identity_material_dir_when_config_omits_it() {
    let tempdir = tempdir().unwrap();
    let xdg_config_home = tempdir.path().join("xdg-config");
    let xdg_data_home = tempdir.path().join("xdg-data");
    fs::create_dir_all(xdg_config_home.join("runewarp")).unwrap();

    Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env("XDG_DATA_HOME", &xdg_data_home)
        .args(["client", "identity", "init"])
        .assert()
        .success();

    fs::write(
        tempdir.path().join("client.toml"),
        r#"
[client]
server-address = "tunnel.example.test"
"#,
    )
    .unwrap();

    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env("XDG_DATA_HOME", &xdg_data_home)
        .args(["client", "--config", "client.toml"])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();

    assert!(stderr.contains("at least one [[client.services]] entry is required"));
    assert!(!stderr.contains("identity-key"));
}

#[test]
fn endpoint_can_use_runtime_flags_without_a_discovered_config()
-> Result<(), Box<dyn std::error::Error>> {
    let tempdir = tempdir()?;
    let xdg_config_home = tempdir.path().join("xdg-config");
    let xdg_data_home = tempdir.path().join("xdg-data");
    fs::create_dir_all(xdg_config_home.join("runewarp"))?;

    let assert = Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env("XDG_DATA_HOME", &xdg_data_home)
        .args([
            "client",
            "--server-address",
            "tunnel.example.test",
            "--backend-address",
            "127.0.0.1:443",
        ])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone())?;

    assert!(stderr.contains("client.identity-key file not found"));
    assert!(stderr.contains("runewarp client identity init"));
    assert!(!stderr.contains("failed to read"));
    Ok(())
}

#[test]
fn discovered_config_remains_authoritative_when_runtime_flags_are_present()
-> Result<(), Box<dyn std::error::Error>> {
    let tempdir = tempdir()?;
    let xdg_config_home = tempdir.path().join("xdg-config");
    let xdg_data_home = tempdir.path().join("xdg-data");
    let xdg_runewarp_dir = xdg_config_home.join("runewarp");
    fs::create_dir_all(&xdg_runewarp_dir)?;
    fs::write(
        xdg_runewarp_dir.join("config.toml"),
        r#"
[client]
identity-key = "missing-client/client.key"
"#,
    )?;

    let assert = Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env("XDG_DATA_HOME", &xdg_data_home)
        .args([
            "client",
            "--server-address",
            "tunnel.example.test",
            "--backend-address",
            "127.0.0.1:443",
        ])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone())?;

    assert!(stderr.contains("missing-client"));
    assert!(stderr.contains("runewarp client identity init"));
    assert!(!stderr.contains("failed to read"));
    Ok(())
}

#[test]
fn explicit_missing_config_path_remains_a_hard_error_even_with_runtime_flags()
-> Result<(), Box<dyn std::error::Error>> {
    let tempdir = tempdir()?;

    let assert = Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .args([
            "client",
            "--config",
            "missing.toml",
            "--server-address",
            "tunnel.example.test",
            "--backend-address",
            "127.0.0.1:443",
        ])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone())?;

    assert!(stderr.contains("failed to read missing.toml"));
    assert!(!stderr.contains("runewarp client identity init"));
    Ok(())
}

#[test]
fn explicit_missing_config_path_still_wins_when_xdg_data_is_unavailable()
-> Result<(), Box<dyn std::error::Error>> {
    let tempdir = tempdir()?;

    let assert = Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .env_remove("HOME")
        .env_remove("XDG_DATA_HOME")
        .args([
            "client",
            "--config",
            "missing.toml",
            "--server-address",
            "tunnel.example.test",
            "--backend-address",
            "127.0.0.1:443",
        ])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone())?;

    assert!(stderr.contains("failed to read missing.toml"));
    assert!(!stderr.contains("unable to resolve the XDG data base directory"));
    Ok(())
}

#[test]
fn configured_identity_dir_still_wins_when_xdg_data_is_unavailable()
-> Result<(), Box<dyn std::error::Error>> {
    let tempdir = tempdir()?;
    fs::write(
        tempdir.path().join("client.toml"),
        r#"
[client]
server-address = "tunnel.example.test"
identity-key = "missing-client/client.key"

[[client.services]]
backend-address = "127.0.0.1:443"
"#,
    )?;

    let assert = Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .env_remove("HOME")
        .env_remove("XDG_DATA_HOME")
        .args(["client", "--config", "client.toml"])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone())?;

    assert!(stderr.contains("missing-client"));
    assert!(!stderr.contains("unable to resolve the XDG data base directory"));
    Ok(())
}

#[test]
fn endpoint_auto_creates_the_default_acme_state_dir_after_validation_succeeds()
-> Result<(), Box<dyn std::error::Error>> {
    let tempdir = tempdir()?;
    let xdg_state_home = tempdir.path().join("xdg-state");
    let default_state_dir = xdg_state_home.join("runewarp/client/acme");

    Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .args([
            "client",
            "identity",
            "init",
            "--key",
            "client-identity/client.key",
        ])
        .assert()
        .success();
    fs::write(tempdir.path().join("server-ca.pem"), "not a certificate")?;

    fs::write(
        tempdir.path().join("client.toml"),
        r#"
[client]
server-address = "localhost"
server-trust = "ca-file"
server-ca-file = "server-ca.pem"
identity-key = "client-identity/client.key"

[client.acme]
email = "admin@example.test"

[[client.services]]
public-hostnames = ["app.example.test"]
backend-address = "127.0.0.1:443"
tls-mode = "terminate"
"#,
    )?;

    let assert = Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .env("XDG_STATE_HOME", &xdg_state_home)
        .args(["client", "--config", "client.toml"])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone())?;

    assert!(!stderr.contains("client.acme.state-dir"));
    assert!(default_state_dir.is_dir());
    Ok(())
}

#[test]
fn endpoint_terminate_mode_surfaces_xdg_data_errors_without_claiming_public_cert_dir_is_required()
-> Result<(), Box<dyn std::error::Error>> {
    let tempdir = tempdir()?;

    Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .args([
            "client",
            "identity",
            "init",
            "--key",
            "client-identity/client.key",
        ])
        .assert()
        .success();

    fs::write(
        tempdir.path().join("client.toml"),
        r#"
[client]
server-address = "tunnel.example.test"
identity-key = "client-identity/client.key"

[[client.services]]
public-hostnames = ["app.example.test"]
backend-address = "127.0.0.1:443"
tls-mode = "terminate"
"#,
    )?;

    let assert = Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .env_remove("HOME")
        .env_remove("XDG_DATA_HOME")
        .args(["client", "--config", "client.toml"])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone())?;

    assert!(stderr.contains("unable to resolve the XDG data base directory"));
    assert!(!stderr.contains("client.public-cert-dir or [client.acme] is required"));
    Ok(())
}

#[test]
fn endpoint_runtime_control_address_is_rejected_for_identity_subcommands() {
    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .args([
            "client",
            "--control-address",
            "control.example.test",
            "identity",
            "show",
        ])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert!(stderr.contains("--control-address may be used only with `runewarp client`"));
}

#[test]
fn endpoint_runtime_control_address_is_rejected_for_public_cert_subcommands() {
    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .args([
            "client",
            "--control-address",
            "control.example.test",
            "public-cert",
            "rotate-ca",
        ])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert!(stderr.contains("--control-address may be used only with `runewarp client`"));
}

#[test]
fn endpoint_cli_only_managed_shape_accepts_control_and_backend_without_relay_address()
-> Result<(), Box<dyn std::error::Error>> {
    let tempdir = tempdir()?;
    let xdg_config = tempdir.path().join("xdg-config");
    let xdg_data = tempdir.path().join("xdg-data");
    fs::create_dir_all(xdg_config.join("runewarp")).unwrap();
    fs::create_dir_all(&xdg_data).unwrap();

    let assert = Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_DATA_HOME", &xdg_data)
        .args([
            "client",
            "--control-address",
            "control.example.test",
            "--backend-address",
            "127.0.0.1:443",
        ])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone())?;
    assert!(!stderr.contains("--server-address is required"));
    assert!(!stderr.contains("--server-address may not be used with --control-address"));
    assert!(
        stderr.contains("client.identity-key file not found"),
        "expected managed CLI-only startup to reach identity material validation, got: {stderr}"
    );
    Ok(())
}

#[test]
fn endpoint_managed_runtime_rejects_relay_address_flags() -> Result<(), Box<dyn std::error::Error>>
{
    let tempdir = tempdir()?;
    let xdg_config = tempdir.path().join("xdg-config");
    let xdg_data = tempdir.path().join("xdg-data");
    fs::create_dir_all(xdg_config.join("runewarp")).unwrap();
    fs::create_dir_all(&xdg_data).unwrap();

    let assert = Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_DATA_HOME", &xdg_data)
        .args([
            "client",
            "--control-address",
            "control.example.test",
            "--server-address",
            "tunnel.example.test",
            "--backend-address",
            "127.0.0.1:443",
        ])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone())?;
    assert!(stderr.contains("--server-address may not be used with --control-address"));
    Ok(())
}
