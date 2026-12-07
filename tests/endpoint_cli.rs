use std::fs;

use assert_cmd::Command;
use tempfile::tempdir;

#[test]
fn serve_help_prints_usage_and_runtime_flags() {
    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .args(["serve", "--help"])
        .assert()
        .success();

    let stdout = String::from_utf8(assert.get_output().stdout.clone()).unwrap();

    assert!(stdout.starts_with("Runewarp Endpoint"));
    assert!(stdout.contains("Usage: runewarp serve"));
    assert!(stdout.contains("-c, --config <PATH>"));
    assert!(stdout.contains("--relay <HOSTNAME[:PORT]>"));
    assert!(stdout.contains("--backend <ADDRESS>"));
    assert!(stdout.contains("--control <HOSTNAME[:PORT]>"));
    assert!(stdout.contains("--ca-file <PATH>"));
    assert!(stdout.contains("--log-format <FORMAT>"));
    assert!(stdout.contains("--acme"));
    assert!(stdout.contains("Examples:"));
    assert!(!stdout.contains("Config defaults:"));
    assert!(!stdout.contains("--server-address"));
    assert!(!stdout.contains("--backend-address"));
    assert!(!stdout.contains("--control-address"));
}

#[test]
fn serve_rejects_removed_v02_flags_without_aliases() {
    for legacy in ["--server-address", "--backend-address", "--control-address"] {
        let assert = Command::cargo_bin("runewarp")
            .unwrap()
            .args(["serve", legacy, "value"])
            .assert()
            .failure();
        let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
        assert!(
            stderr.contains(&format!("unexpected argument '{legacy}'")),
            "{stderr}"
        );
    }
}

#[test]
fn serve_runtime_accepts_repeated_relay_flags() -> Result<(), Box<dyn std::error::Error>> {
    let tempdir = tempdir()?;
    let xdg_config_home = tempdir.path().join("xdg-config");
    let xdg_data_home = tempdir.path().join("xdg-data");
    let assert = Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .env("HOME", tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env("XDG_DATA_HOME", &xdg_data_home)
        .args([
            "serve",
            "--relay",
            "tunnel.example.test",
            "--relay",
            "backup.example.test:9443",
            "--backend",
            "127.0.0.1:443",
        ])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone())?;
    assert!(!stderr.contains("unexpected argument '--relay'"));
    assert!(stderr.contains("identity-key file not found"), "{stderr}");
    assert!(stderr.contains("Hint: runewarp identity init"), "{stderr}");
    Ok(())
}

#[test]
fn serve_uses_xdg_default_config_toml_and_rejects_legacy_tables() {
    let tempdir = tempdir().unwrap();
    let current_dir = tempdir.path().join("cwd");
    let xdg_config_home = tempdir.path().join("xdg-config");
    let xdg_runewarp_dir = xdg_config_home.join("runewarp");
    fs::create_dir(&current_dir).unwrap();
    fs::create_dir_all(&xdg_runewarp_dir).unwrap();
    fs::write(
        current_dir.join("config.toml"),
        "relays = [\"cwd-ignored.example.test\"]\nidentity-key = \"cwd-ignored.key\"\n\n[[service]]\nbackend = \"127.0.0.1:443\"\n",
    )
    .unwrap();
    fs::write(
        xdg_runewarp_dir.join("config.toml"),
        r#"
relays = ["tunnel.example.test"]
identity-key = "missing-key-dir/identity.key"

[[service]]
backend = "127.0.0.1:443"
"#,
    )
    .unwrap();

    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(&current_dir)
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .arg("serve")
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert!(stderr.contains("missing-key-dir"), "{stderr}");
    assert!(stderr.contains("Hint: runewarp identity init"), "{stderr}");
    assert!(!stderr.contains("cwd-ignored"));
    assert!(!stderr.contains("--config"));

    // Legacy [client] / [server] tables fail unknown-field validation.
    fs::write(
        xdg_runewarp_dir.join("config.toml"),
        "[client]\nserver-address = \"tunnel.example.test\"\n",
    )
    .unwrap();
    let legacy = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(&current_dir)
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .arg("serve")
        .assert()
        .failure();
    let legacy_stderr = String::from_utf8(legacy.get_output().stderr.clone()).unwrap();
    assert!(
        legacy_stderr.contains("unknown field `client`"),
        "{legacy_stderr}"
    );
}

#[test]
fn serve_uses_a_custom_config_path_and_includes_config_in_hint() {
    let tempdir = tempdir().unwrap();
    fs::write(
        tempdir.path().join("custom.toml"),
        r#"
relays = ["tunnel.example.test"]
identity-key = "missing-key-dir/identity.key"

[[service]]
backend = "127.0.0.1:443"
"#,
    )
    .unwrap();

    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .args(["serve", "--config", "custom.toml"])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert!(stderr.contains("missing-key-dir"), "{stderr}");
    assert!(
        stderr.contains("Hint: runewarp identity init --config custom.toml"),
        "{stderr}"
    );
}

#[test]
fn serve_uses_the_default_identity_key_path_when_config_omits_it() {
    let tempdir = tempdir().unwrap();
    let xdg_config_home = tempdir.path().join("xdg-config");
    let xdg_data_home = tempdir.path().join("xdg-data");
    fs::create_dir_all(xdg_config_home.join("runewarp")).unwrap();

    Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env("XDG_DATA_HOME", &xdg_data_home)
        .args(["identity", "init"])
        .assert()
        .success();

    fs::write(
        tempdir.path().join("config.toml"),
        "relays = [\"tunnel.example.test\"]\n",
    )
    .unwrap();

    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env("XDG_DATA_HOME", &xdg_data_home)
        .args(["serve", "--config", "config.toml"])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert!(
        stderr.contains("at least one [[service]] entry is required"),
        "{stderr}"
    );
    assert!(!stderr.contains("identity-key"));
}

#[test]
fn serve_can_use_runtime_flags_without_a_discovered_config()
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
            "serve",
            "--relay",
            "tunnel.example.test",
            "--backend",
            "127.0.0.1:443",
        ])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone())?;

    assert!(stderr.contains("identity-key file not found"), "{stderr}");
    assert!(stderr.contains("Hint: runewarp identity init"), "{stderr}");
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
        "identity-key = \"missing-key-dir/identity.key\"\n",
    )?;

    let assert = Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env("XDG_DATA_HOME", &xdg_data_home)
        .args([
            "serve",
            "--relay",
            "tunnel.example.test",
            "--backend",
            "127.0.0.1:443",
        ])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone())?;

    assert!(stderr.contains("missing-key-dir"), "{stderr}");
    assert!(stderr.contains("Hint: runewarp identity init"), "{stderr}");
    assert!(!stderr.contains("failed to read"));
    Ok(())
}

#[test]
fn explicit_missing_config_path_remains_a_hard_error_even_with_runtime_flags()
-> Result<(), Box<dyn std::error::Error>> {
    let tempdir = tempdir()?;

    let assert = Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .env_remove("HOME")
        .env_remove("XDG_DATA_HOME")
        .args([
            "serve",
            "--config",
            "missing.toml",
            "--relay",
            "tunnel.example.test",
            "--backend",
            "127.0.0.1:443",
        ])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone())?;

    assert!(stderr.contains("failed to read missing.toml"), "{stderr}");
    assert!(!stderr.contains("runewarp identity init"));
    assert!(!stderr.contains("unable to resolve the XDG data base directory"));
    Ok(())
}

#[test]
fn serve_terminate_mode_missing_cert_files_fails_with_path_and_no_hint()
-> Result<(), Box<dyn std::error::Error>> {
    let tempdir = tempdir()?;
    Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .args(["identity", "init", "--key", "identity.key"])
        .assert()
        .success();

    fs::write(
        tempdir.path().join("config.toml"),
        r#"
relays = ["tunnel.example.test"]
identity-key = "identity.key"

[[service]]
hostnames = ["app.example.test"]
backend = "127.0.0.1:8080"
tls-mode = "terminate"
cert-file = "missing-app.crt"
key-file = "missing-app.key"
"#,
    )?;

    let assert = Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .args(["serve", "--config", "config.toml"])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone())?;
    assert!(stderr.contains("missing-app.crt"), "{stderr}");
    assert!(stderr.contains("missing-app.key"), "{stderr}");
    assert!(!stderr.contains("Hint:"), "{stderr}");
    Ok(())
}

#[test]
fn serve_ca_file_flag_fails_closed_on_missing_or_invalid_bundle()
-> Result<(), Box<dyn std::error::Error>> {
    let tempdir = tempdir()?;
    Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .args(["identity", "init", "--key", "identity.key"])
        .assert()
        .success();
    fs::write(tempdir.path().join("bad-ca.pem"), "not a certificate")?;

    let missing = Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", tempdir.path().join("xdg-config"))
        .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
        .args([
            "serve",
            "--relay",
            "tunnel.example.test",
            "--backend",
            "127.0.0.1:443",
            "--ca-file",
            "does-not-exist.pem",
        ])
        .assert()
        .failure();
    let missing_stderr = String::from_utf8(missing.get_output().stderr.clone())?;
    assert!(missing_stderr.contains("ca-file"), "{missing_stderr}");

    let bad = Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", tempdir.path().join("xdg-config"))
        .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
        .args([
            "serve",
            "--relay",
            "tunnel.example.test",
            "--backend",
            "127.0.0.1:443",
            "--ca-file",
            "bad-ca.pem",
        ])
        .assert()
        .failure();
    let bad_stderr = String::from_utf8(bad.get_output().stderr.clone())?;
    assert!(bad_stderr.contains("ca-file"), "{bad_stderr}");
    Ok(())
}

#[test]
fn serve_cli_only_managed_shape_accepts_control_and_backend_without_relay()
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
            "serve",
            "--control",
            "control.example.test",
            "--backend",
            "127.0.0.1:443",
        ])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone())?;
    assert!(!stderr.contains("--relay is required"));
    assert!(!stderr.contains("--relay may not be used with --control"));
    assert!(
        stderr.contains("identity-key file not found"),
        "expected managed CLI-only startup to reach identity material validation, got: {stderr}"
    );
    Ok(())
}

#[test]
fn serve_managed_runtime_rejects_relay_flags() -> Result<(), Box<dyn std::error::Error>> {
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
            "serve",
            "--control",
            "control.example.test",
            "--relay",
            "tunnel.example.test",
            "--backend",
            "127.0.0.1:443",
        ])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone())?;
    assert!(
        stderr.contains("--relay may not be used with --control"),
        "{stderr}"
    );
    Ok(())
}
