use std::fs;
use std::path::Path;
use std::process::Command as ProcessCommand;

use assert_cmd::Command;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tempfile::tempdir;
use x509_parser::extensions::GeneralName;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

fn assert_exists(path: &Path) {
    assert!(path.is_file(), "expected file at {}", path.display());
}

fn parse_cert_sans_and_expiry(cert_path: &Path) -> (Vec<String>, bool, i64) {
    let pem = fs::read(cert_path).unwrap();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(certs.len(), 1, "expected exactly one leaf certificate");
    let (_, parsed) = x509_parser::parse_x509_certificate(certs[0].as_ref()).unwrap();
    let sans = parsed
        .subject_alternative_name()
        .unwrap()
        .map(|ext| {
            ext.value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::DNSName(dns) => Some((*dns).to_owned()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    let is_ca = parsed
        .basic_constraints()
        .unwrap()
        .is_some_and(|bc| bc.value.ca);
    let not_after = parsed.validity().not_after.to_datetime().unix_timestamp();
    (sans, is_ca, not_after)
}

#[test]
fn relay_cert_writes_self_signed_leaf_and_key_with_expected_profile() {
    let tempdir = tempdir().unwrap();

    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .args([
            "relay",
            "cert",
            "--hostname",
            "Tunnel.Example.Test.",
            "--cert-file",
            "certs/relay.crt",
            "--key-file",
            "certs/relay.key",
        ])
        .assert()
        .success();

    let stdout = String::from_utf8(assert.get_output().stdout.clone()).unwrap();
    assert!(stdout.contains("Relay certificate generated"), "{stdout}");
    assert!(stdout.contains("tunnel.example.test"), "{stdout}");

    let cert_path = tempdir.path().join("certs/relay.crt");
    let key_path = tempdir.path().join("certs/relay.key");
    assert_exists(&cert_path);
    assert_exists(&key_path);

    // No CA or state files exist in v0.3.
    let mut entries = fs::read_dir(tempdir.path().join("certs"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect::<Vec<_>>();
    entries.sort();
    assert_eq!(entries, ["relay.crt", "relay.key"]);

    let relay_cert = fs::read_to_string(&cert_path).unwrap();
    let relay_key = fs::read_to_string(&key_path).unwrap();
    assert!(relay_cert.starts_with("-----BEGIN CERTIFICATE-----"));
    assert!(relay_key.starts_with("-----BEGIN PRIVATE KEY-----"));

    let (sans, is_ca, not_after) = parse_cert_sans_and_expiry(&cert_path);
    assert_eq!(sans, vec!["tunnel.example.test"]);
    assert!(!is_ca, "Relay cert must not carry CA basicConstraints");
    assert_eq!(
        not_after, 253_402_300_799,
        "notAfter must be 9999-12-31T23:59:59Z"
    );

    #[cfg(unix)]
    {
        assert_eq!(
            fs::metadata(&cert_path).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(
            fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn relay_cert_help_shows_leaf_flags_and_no_subcommands() {
    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .args(["relay", "cert", "--help"])
        .assert()
        .success();

    let stdout = String::from_utf8(assert.get_output().stdout.clone()).unwrap();

    assert!(stdout.starts_with("Runewarp Relay Certificate"));
    assert!(stdout.contains("runewarp relay cert"));
    assert!(stdout.contains("--hostname <HOSTNAME>"));
    assert!(stdout.contains("--cert-file <PATH>"));
    assert!(stdout.contains("--key-file <PATH>"));
    assert!(stdout.contains("--config <PATH>"));
    assert!(!stdout.contains("rotate-ca"));
    assert!(!stdout.contains("renew"));
    assert!(!stdout.contains("Config defaults:"));
}

#[test]
fn relay_cert_rejects_removed_v02_subcommands_and_dir_flag() {
    for legacy in ["init", "renew", "rotate-ca"] {
        let assert = Command::cargo_bin("runewarp")
            .unwrap()
            .args(["relay", "cert", legacy])
            .assert()
            .failure();
        let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
        assert!(
            stderr.contains(legacy),
            "expected error for `{legacy}`: {stderr}"
        );
    }

    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .args([
            "relay",
            "cert",
            "--dir",
            "certs",
            "--hostname",
            "relay.example.test",
        ])
        .assert()
        .failure();
    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert!(stderr.contains("unexpected argument '--dir'"), "{stderr}");
}

#[test]
fn relay_cert_uses_xdg_defaults_when_paths_omitted_and_ignores_endpoint_config_toml() {
    let tempdir = tempdir().unwrap();
    let xdg_config_home = tempdir.path().join("xdg-config");
    let xdg_data_home = tempdir.path().join("xdg-data");
    fs::create_dir_all(xdg_config_home.join("runewarp")).unwrap();
    // Endpoint config.toml must be ignored by `relay cert`.
    fs::write(
        xdg_config_home.join("runewarp/config.toml"),
        "hostname = \"wrong.example.test\"\n",
    )
    .unwrap();

    Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env("XDG_DATA_HOME", &xdg_data_home)
        .env_remove("RUNEWARP_RELAY_HOSTNAME")
        .args(["relay", "cert", "--hostname", "tunnel.example.test"])
        .assert()
        .success();

    let cert_path = xdg_data_home.join("runewarp/relay/relay.crt");
    let key_path = xdg_data_home.join("runewarp/relay/relay.key");
    assert_exists(&cert_path);
    assert_exists(&key_path);
    let (sans, _, _) = parse_cert_sans_and_expiry(&cert_path);
    assert_eq!(sans, vec!["tunnel.example.test"]);
}

#[test]
fn relay_cert_reads_hostname_and_paths_from_selected_relay_toml() {
    let tempdir = tempdir().unwrap();
    fs::write(
        tempdir.path().join("relay.toml"),
        r#"
hostname = "Tunnel.Example.Test."
cert-file = "configured/custom.crt"
key-file = "configured/custom.key"
"#,
    )
    .unwrap();

    Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env_remove("RUNEWARP_RELAY_HOSTNAME")
        .args(["relay", "cert", "--config", "relay.toml"])
        .assert()
        .success();

    let cert_path = tempdir.path().join("configured/custom.crt");
    let key_path = tempdir.path().join("configured/custom.key");
    assert_exists(&cert_path);
    assert_exists(&key_path);
    let (sans, _, _) = parse_cert_sans_and_expiry(&cert_path);
    assert_eq!(sans, vec!["tunnel.example.test"]);
}

#[test]
fn relay_cert_hostname_precedence_cli_beats_env_beats_config_without_mismatch_error() {
    let tempdir = tempdir().unwrap();
    fs::write(
        tempdir.path().join("relay.toml"),
        r#"
hostname = "config.example.test"
"#,
    )
    .unwrap();

    // Env beats config.
    Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("RUNEWARP_RELAY_HOSTNAME", "env.example.test")
        .args([
            "relay",
            "cert",
            "--config",
            "relay.toml",
            "--cert-file",
            "env.crt",
            "--key-file",
            "env.key",
        ])
        .assert()
        .success();
    assert_eq!(
        parse_cert_sans_and_expiry(&tempdir.path().join("env.crt")).0,
        vec!["env.example.test"]
    );

    // CLI beats env and config without any mismatch error.
    Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("RUNEWARP_RELAY_HOSTNAME", "env.example.test")
        .args([
            "relay",
            "cert",
            "--config",
            "relay.toml",
            "--hostname",
            "cli.example.test",
            "--cert-file",
            "cli.crt",
            "--key-file",
            "cli.key",
        ])
        .assert()
        .success();
    assert_eq!(
        parse_cert_sans_and_expiry(&tempdir.path().join("cli.crt")).0,
        vec!["cli.example.test"]
    );
}

#[test]
fn relay_cert_refuses_to_overwrite_existing_cert_or_key_and_writes_nothing() {
    let tempdir = tempdir().unwrap();
    let cert_path = tempdir.path().join("relay.crt");
    let key_path = tempdir.path().join("relay.key");
    fs::write(&cert_path, "existing-cert").unwrap();

    let assert = Command::cargo_bin("runewarp")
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
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert!(
        stderr.contains("refusing to overwrite existing file"),
        "{stderr}"
    );
    assert_eq!(fs::read_to_string(&cert_path).unwrap(), "existing-cert");
    assert!(!key_path.exists());
}

#[test]
fn relay_cert_fails_when_no_hostname_is_provided() {
    let tempdir = tempdir().unwrap();
    let xdg_config_home = tempdir.path().join("xdg-config");
    fs::create_dir_all(xdg_config_home.join("runewarp")).unwrap();

    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env_remove("RUNEWARP_RELAY_HOSTNAME")
        .args([
            "relay",
            "cert",
            "--cert-file",
            "relay.crt",
            "--key-file",
            "relay.key",
        ])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert!(stderr.contains("RUNEWARP_RELAY_HOSTNAME"), "{stderr}");
    assert!(!tempdir.path().join("relay.crt").exists());
    assert!(!tempdir.path().join("relay.key").exists());
}

#[cfg(unix)]
#[test]
fn relay_cert_applies_file_modes_under_a_restrictive_umask() {
    let tempdir = tempdir().unwrap();
    let binary = assert_cmd::cargo::cargo_bin("runewarp");
    let status = ProcessCommand::new("sh")
        .current_dir(tempdir.path())
        .arg("-c")
        .arg("umask 0777 && exec \"$0\" relay cert --hostname tunnel.example.test --cert-file relay.crt --key-file relay.key")
        .arg(&binary)
        .status()
        .unwrap();

    assert!(status.success(), "relay cert must succeed under umask 0777");
    assert_eq!(
        fs::metadata(tempdir.path().join("relay.crt"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    assert_eq!(
        fs::metadata(tempdir.path().join("relay.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}
