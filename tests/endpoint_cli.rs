use std::fs;

use assert_cmd::Command;
use tempfile::tempdir;

#[test]
fn run_help_prints_usage_and_runtime_flags() {
    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .args(["run", "--help"])
        .assert()
        .success();

    let stdout = String::from_utf8(assert.get_output().stdout.clone()).unwrap();

    assert!(stdout.starts_with("Runewarp Endpoint"));
    assert!(stdout.contains("Usage: runewarp run"));
    assert!(stdout.contains("-c, --config <PATH>"));
    assert!(stdout.contains("--relays <HOSTNAME[:PORT][,...]>"));
    assert!(stdout.contains("--service <[HOST[,HOST...]=]TARGET[,key=value...]>"));
    assert!(stdout.contains("tcp://HOST:PORT"));
    assert!(!stdout.contains("--backend"));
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
fn run_rejects_removed_v02_flags_without_aliases() {
    for legacy in ["--server-address", "--backend-address", "--control-address"] {
        let assert = Command::cargo_bin("runewarp")
            .unwrap()
            .args(["run", legacy, "value"])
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
fn run_uses_xdg_default_config_toml_and_rejects_legacy_tables() {
    let tempdir = tempdir().unwrap();
    let current_dir = tempdir.path().join("cwd");
    let xdg_config_home = tempdir.path().join("xdg-config");
    let xdg_runewarp_dir = xdg_config_home.join("runewarp");
    fs::create_dir(&current_dir).unwrap();
    fs::create_dir_all(&xdg_runewarp_dir).unwrap();
    fs::write(
        current_dir.join("config.toml"),
        "relays = [\"cwd-ignored.example.test\"]\nidentity-key = \"cwd-ignored.key\"\n\n[[service]]\nbackend = \"tls://127.0.0.1:443\"\n",
    )
    .unwrap();
    fs::write(
        xdg_runewarp_dir.join("config.toml"),
        r#"
relays = ["tunnel.example.test"]
identity-key = "missing-key-dir/identity.key"

[[service]]
backend = "tls://127.0.0.1:443"
"#,
    )
    .unwrap();

    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(&current_dir)
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .arg("run")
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
        .arg("run")
        .assert()
        .failure();
    let legacy_stderr = String::from_utf8(legacy.get_output().stderr.clone()).unwrap();
    assert!(
        legacy_stderr.contains("unknown field `client`"),
        "{legacy_stderr}"
    );
}

#[test]
fn run_uses_a_custom_config_path_and_includes_config_in_hint() {
    let tempdir = tempdir().unwrap();
    fs::write(
        tempdir.path().join("custom.toml"),
        r#"
relays = ["tunnel.example.test"]
identity-key = "missing-key-dir/identity.key"

[[service]]
backend = "tls://127.0.0.1:443"
"#,
    )
    .unwrap();

    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .args(["run", "--config", "custom.toml"])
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
fn run_uses_the_default_identity_key_path_when_config_omits_it() {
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
        .args(["run", "--config", "config.toml"])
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
fn run_creates_a_missing_identity_key_at_the_default_path_and_logs_its_fingerprint()
-> Result<(), Box<dyn std::error::Error>> {
    let tempdir = tempdir()?;
    let xdg_config_home = tempdir.path().join("xdg-config");
    let xdg_data_home = tempdir.path().join("xdg-data");
    fs::create_dir_all(xdg_config_home.join("runewarp"))?;

    // The runtime keeps dialing the unresolvable Relay, so stop it once startup has logged.
    let output = Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env("XDG_DATA_HOME", &xdg_data_home)
        .args([
            "run",
            "--relays",
            "tunnel.invalid",
            "--service",
            "tls://127.0.0.1:443",
        ])
        .timeout(std::time::Duration::from_secs(3))
        .output()?;

    let stderr = String::from_utf8(output.stderr)?;
    let key_path = xdg_data_home.join("runewarp/identity.key");
    let identity = runewarp::IdentityKey::read(&key_path)?.endpoint_identity();
    assert!(
        stderr.contains(&format!(
            "endpoint identity key created at {}: {identity}",
            key_path.display()
        )),
        "{stderr}"
    );
    assert!(!stderr.contains("identity-key file not found"), "{stderr}");
    Ok(())
}

#[test]
fn run_keeps_an_explicit_missing_identity_key_an_error() -> Result<(), Box<dyn std::error::Error>> {
    let tempdir = tempdir()?;
    let xdg_config_home = tempdir.path().join("xdg-config");
    let xdg_data_home = tempdir.path().join("xdg-data");
    fs::create_dir_all(xdg_config_home.join("runewarp"))?;

    for (flag_or_env, args) in [
        (None, vec!["--identity-key", "typo.key"]),
        (Some("typo.key"), Vec::new()),
    ] {
        let mut command = Command::cargo_bin("runewarp")?;
        command
            .current_dir(tempdir.path())
            .env("XDG_CONFIG_HOME", &xdg_config_home)
            .env("XDG_DATA_HOME", &xdg_data_home)
            .args([
                "run",
                "--relays",
                "tunnel.invalid",
                "--service",
                "tls://127.0.0.1:443",
            ])
            .args(&args);
        if let Some(path) = flag_or_env {
            command.env("RUNEWARP_IDENTITY_KEY", path);
        }
        let assert = command.assert().failure();
        let stderr = String::from_utf8(assert.get_output().stderr.clone())?;
        assert!(stderr.contains("identity-key file not found"), "{stderr}");
        assert!(stderr.contains("typo.key"), "{stderr}");
        assert!(stderr.contains("Hint: runewarp identity init"), "{stderr}");
    }
    assert!(!tempdir.path().join("typo.key").exists());
    assert!(!xdg_data_home.join("runewarp/identity.key").exists());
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
            "run",
            "--relays",
            "tunnel.example.test",
            "--service",
            "tls://127.0.0.1:443",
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
            "run",
            "--config",
            "missing.toml",
            "--relays",
            "tunnel.example.test",
            "--service",
            "tls://127.0.0.1:443",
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
fn run_terminate_mode_missing_cert_files_fails_with_path_and_no_hint()
-> Result<(), Box<dyn std::error::Error>> {
    let tempdir = tempdir()?;
    Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .args(["identity", "init", "--identity-key", "identity.key"])
        .assert()
        .success();

    fs::write(
        tempdir.path().join("config.toml"),
        r#"
relays = ["tunnel.example.test"]
identity-key = "identity.key"

[[service]]
hostnames = ["app.example.test"]
backend = "tcp://127.0.0.1:8080"
cert-file = "missing-app.crt"
key-file = "missing-app.key"
"#,
    )?;

    let assert = Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .args(["run", "--config", "config.toml"])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone())?;
    assert!(stderr.contains("missing-app.crt"), "{stderr}");
    assert!(stderr.contains("missing-app.key"), "{stderr}");
    assert!(!stderr.contains("Hint:"), "{stderr}");
    Ok(())
}

#[test]
fn run_ca_file_flag_fails_closed_on_missing_or_invalid_bundle()
-> Result<(), Box<dyn std::error::Error>> {
    let tempdir = tempdir()?;
    Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .args(["identity", "init", "--identity-key", "identity.key"])
        .assert()
        .success();
    fs::write(tempdir.path().join("bad-ca.pem"), "not a certificate")?;

    let missing = Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", tempdir.path().join("xdg-config"))
        .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
        .args([
            "run",
            "--relays",
            "tunnel.example.test",
            "--service",
            "tls://127.0.0.1:443",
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
            "run",
            "--relays",
            "tunnel.example.test",
            "--service",
            "tls://127.0.0.1:443",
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
fn run_cli_only_managed_shape_accepts_control_and_backend_without_relay()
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
            "run",
            "--control",
            "control.example.test",
            "--service",
            "tls://127.0.0.1:443",
            "--identity-key",
            "missing.key",
        ])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone())?;
    assert!(!stderr.contains("--relays or --control"));
    assert!(!stderr.contains("mutually exclusive"));
    assert!(
        stderr.contains("identity-key file not found"),
        "expected managed CLI-only startup to reach identity material validation, got: {stderr}"
    );
    Ok(())
}

#[test]
fn run_managed_runtime_rejects_relay_flags() -> Result<(), Box<dyn std::error::Error>> {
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
            "run",
            "--control",
            "control.example.test",
            "--relays",
            "tunnel.example.test",
            "--service",
            "tls://127.0.0.1:443",
        ])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone())?;
    assert!(
        stderr.contains(
            "relays and control are mutually exclusive (from --relays \"tunnel.example.test\", --control \"control.example.test\")"
        ),
        "{stderr}"
    );
    Ok(())
}

#[test]
fn serve_and_backend_are_removed_without_aliases() {
    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .args(["serve"])
        .assert()
        .failure();
    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert!(
        stderr.contains("unrecognized subcommand 'serve'"),
        "{stderr}"
    );

    let tempdir = tempdir().unwrap();
    for removed in ["--backend", "--relay"] {
        let assert = Command::cargo_bin("runewarp")
            .unwrap()
            .current_dir(tempdir.path())
            .env("XDG_CONFIG_HOME", tempdir.path().join("xdg-config"))
            .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
            .args(["run", removed, "127.0.0.1:443"])
            .assert()
            .failure();
        let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
        assert!(
            stderr.contains(&format!("unexpected argument '{removed}'")),
            "{stderr}"
        );
    }
}

#[test]
fn relays_takes_one_comma_separated_value_and_rejects_repeats() {
    let tempdir = tempdir().unwrap();
    let run = |args: &[&str]| {
        let assert = Command::cargo_bin("runewarp")
            .unwrap()
            .current_dir(tempdir.path())
            .env("XDG_CONFIG_HOME", tempdir.path().join("xdg-config"))
            .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
            .arg("run")
            .args(args)
            .args(["--service", "tls://127.0.0.1:443"])
            .assert()
            .failure();
        String::from_utf8(assert.get_output().stderr.clone()).unwrap()
    };

    let stderr = run(&[
        "--relays",
        "tunnel.example.test,backup.example.test:9443",
        "--identity-key",
        "missing.key",
    ]);
    assert!(stderr.contains("identity-key file not found"), "{stderr}");

    let stderr = run(&["--relays", "a.example.test", "--relays", "b.example.test"]);
    assert!(
        stderr.contains("'--relays <HOSTNAME[:PORT][,...]>' cannot be used multiple times"),
        "{stderr}"
    );

    let stderr = run(&["--relays", "a.example.test,,b.example.test"]);
    assert!(
        stderr.contains("--relays \"a.example.test,,b.example.test\": empty item between commas"),
        "{stderr}"
    );
}

#[test]
fn run_reports_service_errors_with_the_flag_and_value() {
    let tempdir = tempdir().unwrap();
    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", tempdir.path().join("xdg-config"))
        .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
        .args([
            "run",
            "--relays",
            "tunnel.example.test",
            "--service",
            "app.example.test=tcp://127.0.0.1:8096",
            "--service",
            "api.example.test=https://127.0.0.1:8443",
        ])
        .assert()
        .failure();
    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert!(
        stderr.contains("--service \"app.example.test=tcp://127.0.0.1:8096\": needs a certificate")
            && stderr.contains("--acme"),
        "{stderr}"
    );
    assert!(
        stderr.contains("--service \"api.example.test=https://127.0.0.1:8443\": backend `https://127.0.0.1:8443`"),
        "{stderr}"
    );
}

#[test]
fn run_reads_the_process_environment_for_keys_and_the_config_path() {
    let tempdir = tempdir().unwrap();
    fs::write(
        tempdir.path().join("env-config.toml"),
        "relays = [\"tunnel.example.test\"]\nidentity-key = \"missing.key\"\n\n[[service]]\nbackend = \"tls://127.0.0.1:443\"\n",
    )
    .unwrap();

    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", tempdir.path().join("xdg-config"))
        .env("RUNEWARP_CONFIG", "env-config.toml")
        .env("RUNEWARP_MAX_VISITOR_STREAMS", "many")
        .env("RUNEWARP_RELAY_LOG_LEVEL", "loud")
        .arg("run")
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert!(stderr.contains("env-config.toml"), "{stderr}");
    assert!(
        stderr.contains("RUNEWARP_MAX_VISITOR_STREAMS=\"many\": expected a non-negative integer"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("loud"),
        "the Relay namespace is ignored: {stderr}"
    );
}

#[test]
fn run_reads_services_from_the_process_environment() -> Result<(), Box<dyn std::error::Error>> {
    let tempdir = tempdir()?;
    let xdg_config_home = tempdir.path().join("xdg-config");
    fs::create_dir_all(xdg_config_home.join("runewarp"))?;

    // The runtime keeps dialing the unresolvable Relay, so stop it once startup has logged.
    let output = Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
        .env("RUNEWARP_RELAYS", "tunnel.invalid")
        .env(
            "RUNEWARP_SERVICES",
            "app.example.test=tls://127.0.0.1:443\n  api.example.test=tls://127.0.0.1:444\n",
        )
        .arg("run")
        .timeout(std::time::Duration::from_secs(3))
        .output()?;

    let stderr = String::from_utf8(output.stderr)?;
    assert!(
        stderr.contains("endpoint config: from environment: relays (RUNEWARP_RELAYS), service (RUNEWARP_SERVICES)"),
        "{stderr}"
    );
    assert!(!stderr.contains("invalid endpoint config"), "{stderr}");
    assert!(
        stderr.contains("endpoint Service: app.example.test -> tls://127.0.0.1:443"),
        "{stderr}"
    );
    assert!(
        stderr.contains("endpoint Service: api.example.test -> tls://127.0.0.1:444"),
        "{stderr}"
    );
    Ok(())
}

#[test]
fn run_logs_a_catch_all_service_as_one() -> Result<(), Box<dyn std::error::Error>> {
    let tempdir = tempdir()?;
    let xdg_config_home = tempdir.path().join("xdg-config");
    fs::create_dir_all(xdg_config_home.join("runewarp"))?;

    // The runtime keeps dialing the unresolvable Relay, so stop it once startup has logged.
    let output = Command::cargo_bin("runewarp")?
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
        .args([
            "run",
            "--relays",
            "tunnel.invalid",
            "--service",
            "tls://127.0.0.1:443",
        ])
        .timeout(std::time::Duration::from_secs(3))
        .output()?;

    let stderr = String::from_utf8(output.stderr)?;
    assert!(
        stderr.contains("endpoint Service: Catch-all -> tls://127.0.0.1:443"),
        "{stderr}"
    );
    Ok(())
}
