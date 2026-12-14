use std::fs;

use assert_cmd::Command;
use runewarp::{RelayHostname, generate_self_signed_relay_certificate};
use tempfile::tempdir;

mod common;

#[test]
fn relay_acme_switch_is_rejected_for_relay_cert() {
    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .args(["relay", "--acme", "cert"])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert!(
        stderr.contains("--acme is only supported for `runewarp relay`, not `runewarp relay cert`"),
        "{stderr}"
    );
}

#[test]
fn relay_uses_only_xdg_relay_toml_and_never_reads_config_toml() {
    let tempdir = tempdir().unwrap();
    let current_dir = tempdir.path().join("cwd");
    let xdg_config_home = tempdir.path().join("xdg-config");
    let xdg_runewarp_dir = xdg_config_home.join("runewarp");
    fs::create_dir(&current_dir).unwrap();
    fs::create_dir_all(&xdg_runewarp_dir).unwrap();
    // Endpoint config.toml at XDG default must never be read by `relay`.
    fs::write(
        xdg_runewarp_dir.join("config.toml"),
        "relays = [\"endpoint-ignored.example.test\"]\n",
    )
    .unwrap();
    fs::write(
        current_dir.join("relay.toml"),
        "hostname = \"cwd-ignored.example.test\"\ncert-file = \"cwd-ignored.crt\"\nkey-file = \"cwd-ignored.key\"\n",
    )
    .unwrap();
    fs::write(
        xdg_runewarp_dir.join("relay.toml"),
        r#"
hostname = "tunnel.example.test"
cert-file = "missing-relay.crt"
key-file = "missing-relay.key"

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
"#,
    )
    .unwrap();

    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(&current_dir)
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .arg("relay")
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert!(stderr.contains("missing-relay.crt"), "{stderr}");
    assert!(stderr.contains("Hint: runewarp relay cert"), "{stderr}");
    assert!(!stderr.contains("cwd-ignored"));
    assert!(!stderr.contains("endpoint-ignored"));
    assert!(!stderr.contains("--config"));
}

#[test]
fn relay_uses_a_custom_config_path_when_requested() {
    let tempdir = tempdir().unwrap();
    fs::write(
        tempdir.path().join("custom-relay.toml"),
        r#"
hostname = "tunnel.example.test"
cert-file = "missing-relay.crt"
key-file = "missing-relay.key"

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
"#,
    )
    .unwrap();

    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .args(["relay", "--config", "custom-relay.toml"])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert!(stderr.contains("missing-relay.crt"), "{stderr}");
    assert!(
        stderr.contains("Hint: runewarp relay cert --config custom-relay.toml"),
        "{stderr}"
    );
}

#[test]
fn relay_runtime_hostname_override_wins_over_env_and_config() {
    let tempdir = tempdir().unwrap();
    fs::write(
        tempdir.path().join("custom.toml"),
        r#"
cert-file = "missing-hostname-check.crt"
key-file = "missing-hostname-check.key"

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
"#,
    )
    .unwrap();

    let missing = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env_remove("RUNEWARP_RELAY_HOSTNAME")
        .args(["relay", "--config", "custom.toml"])
        .assert()
        .failure();
    let missing_stderr = String::from_utf8(missing.get_output().stderr.clone()).unwrap();
    assert!(
        missing_stderr.contains("hostname is required"),
        "{missing_stderr}"
    );

    let env_overridden = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("RUNEWARP_RELAY_HOSTNAME", "env.example.test")
        .args(["relay", "--config", "custom.toml"])
        .assert()
        .failure();
    let env_stderr = String::from_utf8(env_overridden.get_output().stderr.clone()).unwrap();
    assert!(
        env_stderr.contains("missing-hostname-check.crt"),
        "{env_stderr}"
    );
    assert!(!env_stderr.contains("hostname is required"));

    let cli_overridden = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("RUNEWARP_RELAY_HOSTNAME", "bad_env_hostname.test")
        .args([
            "relay",
            "--config",
            "custom.toml",
            "--hostname",
            "cli.example.test",
        ])
        .assert()
        .failure();
    let cli_stderr = String::from_utf8(cli_overridden.get_output().stderr.clone()).unwrap();
    assert!(
        cli_stderr.contains("missing-hostname-check.crt"),
        "{cli_stderr}"
    );
    assert!(!cli_stderr.contains("hostname is invalid"));
}

#[test]
fn relay_runtime_hostname_validation_rejects_invalid_env_or_cli_values() {
    let tempdir = tempdir().unwrap();
    fs::write(
        tempdir.path().join("custom.toml"),
        r#"
cert-file = "missing.crt"
key-file = "missing.key"

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
"#,
    )
    .unwrap();

    let env_assert = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("RUNEWARP_RELAY_HOSTNAME", "bad_hostname.test")
        .args(["relay", "--config", "custom.toml"])
        .assert()
        .failure();
    let env_stderr = String::from_utf8(env_assert.get_output().stderr.clone()).unwrap();
    assert!(
        env_stderr.contains("hostname is invalid: hostname must contain only lowercase ASCII letters, digits, dots, and hyphens"),
        "{env_stderr}"
    );

    let cli_assert = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .args([
            "relay",
            "--config",
            "custom.toml",
            "--hostname",
            "bad_hostname.test",
        ])
        .assert()
        .failure();
    let cli_stderr = String::from_utf8(cli_assert.get_output().stderr.clone()).unwrap();
    assert!(
        cli_stderr.contains("hostname is invalid: hostname must contain only lowercase ASCII letters, digits, dots, and hyphens"),
        "{cli_stderr}"
    );
}

#[test]
fn relay_runtime_flags_before_cert_subcommand_are_rejected() {
    for (flag, value) in [
        ("--hostname", "runtime.example.test"),
        ("--control", "control.example.test"),
        ("--ca-file", "ca.pem"),
        ("--log-format", "json"),
        ("--visitor-listeners", "127.0.0.1:443"),
        ("--acme-email", "ops@example.test"),
        ("--tunnel", "app.example.test=rw1qq"),
    ] {
        let assert = Command::cargo_bin("runewarp")
            .unwrap()
            .args(["relay", flag, value, "cert"])
            .assert()
            .failure();
        let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
        assert!(
            stderr.contains(flag) && stderr.contains("runewarp relay"),
            "expected clear rejection for `{flag}` before `cert`, got: {stderr}"
        );
    }
}

#[test]
fn relay_uses_default_cert_and_key_paths_when_omitted() {
    let tempdir = tempdir().unwrap();
    let xdg_config_home = tempdir.path().join("xdg-config");
    let xdg_data_home = tempdir.path().join("xdg-data");
    fs::create_dir_all(xdg_config_home.join("runewarp")).unwrap();

    Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env("XDG_DATA_HOME", &xdg_data_home)
        .args(["relay", "cert", "--hostname", "tunnel.example.test"])
        .assert()
        .success();

    fs::write(
        tempdir.path().join("relay.toml"),
        r#"
hostname = "tunnel.example.test"

[[tunnel]]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
"#,
    )
    .unwrap();

    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env("XDG_DATA_HOME", &xdg_data_home)
        .args(["relay", "--config", "relay.toml"])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert!(
        stderr.contains("tunnel[] needs visitor-hostnames, allow-peers or both"),
        "{stderr}"
    );
    assert!(!stderr.contains("cert-file"));
    assert!(!stderr.contains("key-file"));
}

#[test]
fn relay_does_not_create_default_acme_state_dir_when_validation_fails() {
    let tempdir = tempdir().unwrap();
    let xdg_state_home = tempdir.path().join("xdg-state");
    let default_state_dir = xdg_state_home.join("runewarp/acme");

    fs::write(
        tempdir.path().join("relay.toml"),
        r#"
hostname = "tunnel.example.test"

[acme]
email = "admin@example.test"

[[tunnel]]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
"#,
    )
    .unwrap();

    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("XDG_STATE_HOME", &xdg_state_home)
        .args(["relay", "--config", "relay.toml"])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert!(
        stderr.contains("tunnel[] needs visitor-hostnames, allow-peers or both"),
        "{stderr}"
    );
    assert!(!stderr.contains("acme.state-dir"));
    assert!(!default_state_dir.exists());
}

#[test]
fn relay_rejects_dual_mode_acme_and_manual_cert_files() {
    let tempdir = tempdir().unwrap();
    let xdg_state_home = tempdir.path().join("xdg-state");
    let default_state_dir = xdg_state_home.join("runewarp/acme");

    Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .args([
            "relay",
            "cert",
            "--hostname",
            "tunnel.example.test",
            "--cert-file",
            "relay.crt",
            "--key-file",
            "relay.key",
        ])
        .assert()
        .success();

    fs::write(
        tempdir.path().join("relay.toml"),
        r#"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"

[acme]
email = "admin@example.test"

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
"#,
    )
    .unwrap();

    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("XDG_STATE_HOME", &xdg_state_home)
        .args(["relay", "--config", "relay.toml"])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert!(
        stderr.contains("[acme] and cert-file/key-file are mutually exclusive"),
        "{stderr}"
    );
    assert!(!default_state_dir.exists());

    // `--acme` counts as `[acme]`, so it is just as exclusive with the files.
    fs::write(
        tempdir.path().join("relay.toml"),
        r#"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
"#,
    )
    .unwrap();
    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("XDG_STATE_HOME", &xdg_state_home)
        .args(["relay", "--config", "relay.toml", "--acme"])
        .assert()
        .failure();
    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert!(
        stderr.contains("[acme] and cert-file/key-file are mutually exclusive"),
        "{stderr}"
    );
    assert!(!default_state_dir.exists());
}

#[test]
fn relay_runtime_bind_failures_are_logged_as_runtime_errors()
-> Result<(), Box<dyn std::error::Error>> {
    let tempdir = tempdir()?;
    let occupied_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let visitor_bind_address = occupied_listener.local_addr()?;

    Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .args([
            "relay",
            "cert",
            "--hostname",
            "tunnel.example.test",
            "--cert-file",
            "relay.crt",
            "--key-file",
            "relay.key",
        ])
        .assert()
        .success();

    fs::write(
        tempdir.path().join("relay.toml"),
        format!(
            r#"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"
visitor-listeners = ["{visitor_bind_address}"]
tunnel-listeners = ["127.0.0.1:0"]

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
"#
        ),
    )?;

    let assert = Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
        .args(["relay", "--config", "relay.toml"])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone())?;

    assert!(stderr.contains("ERROR"));
    assert!(
        stderr.contains("failed to bind visitor-listeners"),
        "{stderr}"
    );
    Ok(())
}

#[test]
fn relay_ca_file_fails_closed_even_in_static_mode() {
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

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
"#,
    )
    .unwrap();

    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .args([
            "relay",
            "--config",
            "relay.toml",
            "--ca-file",
            "missing-ca.pem",
        ])
        .assert()
        .failure();
    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert!(stderr.contains("ca-file"), "{stderr}");
}

#[test]
fn relay_runtime_cli_control_overrides_config() -> Result<(), Box<dyn std::error::Error>> {
    let tempdir = tempdir()?;
    let hostname = RelayHostname::try_from("tunnel.example.test").map_err(|e| e.to_string())?;
    generate_self_signed_relay_certificate(
        &tempdir.path().join("relay.crt"),
        &tempdir.path().join("relay.key"),
        &hostname,
    )?;
    common::write_relay_identity_key(&tempdir.path().join("relay-identity/identity.key"));
    fs::write(
        tempdir.path().join("relay.toml"),
        r#"
control = "configured.example.test"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"
identity-key = "relay-identity/identity.key"
visitor-listeners = ["127.0.0.1:0"]
tunnel-listeners = ["127.0.0.1:0"]
"#,
    )?;

    let assert = Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
        .args([
            "relay",
            "--config",
            "relay.toml",
            "--control",
            "override.example.test",
        ])
        .timeout(std::time::Duration::from_secs(2))
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone())?;
    assert!(
        stderr.contains("relay visitor listener ready")
            || stderr.contains("relay tunnel listener ready"),
        "managed Relay should bind before Control reconnect loops: {stderr}"
    );
    assert!(!stderr.contains("configured.example.test"));
    Ok(())
}

#[test]
fn relay_rejects_endpoint_credentials_without_printing_them() {
    let tempdir = tempdir().unwrap();
    fs::write(
        tempdir.path().join("custom.toml"),
        r#"
otlp-traces-endpoint = "http://collector:hunter2-marker@otel.example.test/v1/traces?token=query-marker"
hostname = "tunnel.example.test"
cert-file = "missing.crt"
key-file = "missing.key"

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
"#,
    )
    .unwrap();

    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .args(["relay", "--config", "custom.toml"])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert!(stderr.contains("otlp-traces-endpoint"), "{stderr}");
    assert!(stderr.contains("credentials are not allowed"), "{stderr}");
    assert!(!stderr.contains("hunter2-marker"), "{stderr}");
    assert!(!stderr.contains("query-marker"), "{stderr}");
}

#[test]
fn managed_relay_reads_its_identity_key_from_xdg_relay_default_path() {
    let tempdir = tempdir().unwrap();
    let xdg_config_home = tempdir.path().join("xdg-config");
    let xdg_data_home = tempdir.path().join("xdg-data");
    fs::create_dir_all(xdg_config_home.join("runewarp")).unwrap();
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
control = "control.example.test"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
"#,
    )
    .unwrap();
    let run = || {
        let assert = Command::cargo_bin("runewarp")
            .unwrap()
            .current_dir(tempdir.path())
            .env("XDG_CONFIG_HOME", &xdg_config_home)
            .env("XDG_DATA_HOME", &xdg_data_home)
            .args(["relay", "--config", "relay.toml"])
            .assert()
            .failure();
        String::from_utf8(assert.get_output().stderr.clone()).unwrap()
    };

    // An invalid config never creates the default key.
    let invalid = run();
    assert!(
        !xdg_data_home.join("runewarp/relay-identity.key").exists(),
        "{invalid}"
    );
    common::write_relay_identity_key(&xdg_data_home.join("runewarp/relay-identity.key"));
    let current = run();

    assert!(!current.contains("identity-key"), "{current}");
    assert!(
        current.contains("may not be configured in managed mode"),
        "{current}"
    );
}

#[test]
fn managed_relay_creates_its_missing_default_keys_and_reads_flags_and_environment() {
    let tempdir = tempdir().unwrap();
    let xdg_config_home = tempdir.path().join("xdg-config");
    let xdg_data_home = tempdir.path().join("xdg-data");
    fs::create_dir_all(xdg_config_home.join("runewarp")).unwrap();
    let hostname = RelayHostname::try_from("tunnel.example.test").unwrap();
    generate_self_signed_relay_certificate(
        &tempdir.path().join("relay.crt"),
        &tempdir.path().join("relay.key"),
        &hostname,
    )
    .unwrap();
    fs::write(
        tempdir.path().join("relay.toml"),
        "control = \"control.invalid\"\ncert-file = \"relay.crt\"\nkey-file = \"relay.key\"\nvisitor-listeners = [\"0.0.0.0:443\"]\n",
    )
    .unwrap();

    // The Relay keeps trying to reach Control, so stop it once startup has logged.
    let output = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env("XDG_DATA_HOME", &xdg_data_home)
        .env("RUNEWARP_RELAY_CONFIG", "relay.toml")
        .env("RUNEWARP_RELAY_HOSTNAME", "tunnel.example.test")
        .env("RUNEWARP_RELAY_LOG_LEVLE", "debug")
        .env("RUNEWARP_LOG_LEVEL", "off")
        .args([
            "relay",
            "--visitor-listeners",
            "127.0.0.1:0",
            "--tunnel-listeners",
            "127.0.0.1:0",
        ])
        .timeout(std::time::Duration::from_secs(3))
        .output()
        .unwrap();

    let stderr = String::from_utf8(output.stderr).unwrap();
    let key_path = xdg_data_home.join("runewarp/relay-identity.key");
    let identity = runewarp::IdentityKey::read(&key_path)
        .unwrap()
        .relay_identity();
    assert!(
        xdg_data_home.join("runewarp/relay-transport.key").is_file(),
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!(
            "relay identity key created at {}: {identity}",
            key_path.display()
        )),
        "{stderr}"
    );
    assert!(
        stderr.contains(
            "relay config: from environment: config (RUNEWARP_RELAY_CONFIG), hostname (RUNEWARP_RELAY_HOSTNAME)"
        ),
        "{stderr}"
    );
    assert!(
        stderr.contains(
            "relay config: --visitor-listeners replaces the config file's visitor-listeners list"
        ),
        "{stderr}"
    );
    assert!(
        stderr.contains(
            "relay config warning: ignoring unknown environment variable RUNEWARP_RELAY_LOG_LEVLE; did you mean RUNEWARP_RELAY_LOG_LEVEL?"
        ),
        "{stderr}"
    );
    assert!(
        !stderr.contains("tunnel.example.test"),
        "values are never logged: {stderr}"
    );
}

#[test]
fn a_static_relay_starts_from_flags_and_the_environment_without_relay_toml() {
    let tempdir = tempdir().unwrap();
    let xdg_config_home = tempdir.path().join("xdg-config");
    fs::create_dir_all(xdg_config_home.join("runewarp")).unwrap();
    let hostname = RelayHostname::try_from("tunnel.example.test").unwrap();
    generate_self_signed_relay_certificate(
        &tempdir.path().join("relay.crt"),
        &tempdir.path().join("relay.key"),
        &hostname,
    )
    .unwrap();

    // The Relay serves until stopped, so stop it once startup has logged.
    let output = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
        .env(
            "RUNEWARP_RELAY_TUNNELS",
            "api.example.test=rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md\n",
        )
        .args([
            "relay",
            "--hostname",
            "tunnel.example.test",
            "--cert-file",
            "relay.crt",
            "--key-file",
            "relay.key",
            "--visitor-listeners",
            "127.0.0.1:0",
            "--tunnel-listeners",
            "127.0.0.1:0",
            "--tunnel",
            "app.example.test,www.example.test=rw1hwamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwas85eqv0",
        ])
        .timeout(std::time::Duration::from_secs(3))
        .output()
        .unwrap();

    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("relay runtime started"), "{stderr}");
    assert!(
        !stderr.contains("relay config: from environment"),
        "{stderr}"
    );

    // Without --tunnel, the process environment supplies the Tunnels.
    let output = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
        .env("RUNEWARP_RELAY_HOSTNAME", "tunnel.example.test")
        .env("RUNEWARP_RELAY_CERT_FILE", "relay.crt")
        .env("RUNEWARP_RELAY_KEY_FILE", "relay.key")
        .env("RUNEWARP_RELAY_VISITOR_LISTENERS", "127.0.0.1:0")
        .env("RUNEWARP_RELAY_TUNNEL_LISTENERS", "127.0.0.1:0")
        .env(
            "RUNEWARP_RELAY_TUNNELS",
            "api.example.test=rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md",
        )
        .arg("relay")
        .timeout(std::time::Duration::from_secs(3))
        .output()
        .unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("relay runtime started"), "{stderr}");
    assert!(
        stderr.contains("tunnel (RUNEWARP_RELAY_TUNNELS)"),
        "{stderr}"
    );
}

#[test]
fn a_relay_without_relay_toml_names_the_missing_flags() {
    let tempdir = tempdir().unwrap();
    let xdg_config_home = tempdir.path().join("xdg-config");
    fs::create_dir_all(xdg_config_home.join("runewarp")).unwrap();

    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
        .arg("relay")
        .assert()
        .failure();
    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert!(stderr.contains("invalid relay config:"), "{stderr}");
    assert!(
        stderr.contains(
            "--hostname or RUNEWARP_RELAY_HOSTNAME is required when no relay config is selected"
        ),
        "{stderr}"
    );
    assert!(
        stderr.contains(
            "--tunnel or RUNEWARP_RELAY_TUNNELS is required when no relay config is selected"
        ),
        "{stderr}"
    );
    assert!(stderr.contains("Hint: runewarp relay cert"), "{stderr}");
}

#[test]
fn tunnel_items_replace_the_relay_toml_tunnels_and_log_the_source() {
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
visitor-listeners = ["127.0.0.1:0"]
tunnel-listeners = ["127.0.0.1:0"]

[[tunnel]]
visitor-hostnames = ["file.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
"#,
    )
    .unwrap();
    let item = "app.example.test=rw1hwamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwas85eqv0";

    for (flag, environment, source) in [
        (true, None, "--tunnel"),
        (false, Some(item), "RUNEWARP_RELAY_TUNNELS"),
    ] {
        let mut command = Command::cargo_bin("runewarp").unwrap();
        command
            .current_dir(tempdir.path())
            .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
            .args(["relay", "--config", "relay.toml"]);
        if flag {
            command.args(["--tunnel", item]);
        }
        if let Some(value) = environment {
            command.env("RUNEWARP_RELAY_TUNNELS", value);
        }
        // The Relay serves until stopped, so stop it once startup has logged.
        let output = command
            .timeout(std::time::Duration::from_secs(3))
            .output()
            .unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("relay runtime started"), "{stderr}");
        assert!(
            stderr.contains(&format!(
                "relay config: {source} replaces the config file's tunnel list"
            )),
            "{stderr}"
        );
    }
}

/// The earlier Visitor PROXY trust names stop a Relay instead of being ignored: dropping one
/// silently could leave it trusting, or not trusting, senders against the operator's intent.
#[test]
fn retired_visitor_proxy_names_stop_the_relay() {
    let tempdir = tempdir().unwrap();
    let xdg_config_home = tempdir.path().join("xdg-config");
    fs::create_dir_all(xdg_config_home.join("runewarp")).unwrap();
    let relay = |args: &[&str], env: &[(&str, &str)]| {
        let assert = Command::cargo_bin("runewarp")
            .unwrap()
            .current_dir(tempdir.path())
            .env("XDG_CONFIG_HOME", &xdg_config_home)
            .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
            .args(["relay", "--hostname", "relay.example.test"])
            .args([
                "--tunnel",
                "app.example.test=rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md",
            ])
            .args(args)
            .envs(env.iter().copied())
            .assert()
            .failure();
        String::from_utf8(assert.get_output().stderr.clone()).unwrap()
    };
    for (old, new) in [
        (
            "RUNEWARP_RELAY_VISITOR_PROXY_PROTOCOL",
            "RUNEWARP_RELAY_VISITOR_TCP_PROXY_PROTOCOL",
        ),
        (
            "RUNEWARP_RELAY_VISITOR_PROXY_TRUSTED_NETWORKS",
            "RUNEWARP_RELAY_VISITOR_TCP_PROXY_TRUSTED_NETWORKS",
        ),
    ] {
        let stderr = relay(&[], &[(old, "v2")]);
        assert!(
            stderr.contains(&format!("{old} is no longer read; use {new}")),
            "{stderr}"
        );
    }
    let stderr = relay(&["--visitor-proxy-protocol", "v2"], &[]);
    assert!(stderr.contains("--visitor-proxy-protocol"), "{stderr}");
    fs::write(
        tempdir.path().join("relay.toml"),
        "visitor-proxy-protocol = \"v2\"\n",
    )
    .unwrap();
    let stderr = relay(&["--config", "relay.toml"], &[]);
    assert!(
        stderr.contains("unknown field `visitor-proxy-protocol`"),
        "{stderr}"
    );
}
