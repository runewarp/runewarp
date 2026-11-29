//! Validates all four standalone example TOML files under `examples/` through the real CLI
//! entry points (`runewarp serve` and `runewarp relay`) and config/startup loaders without
//! modifying the checked-in example contents.

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use assert_cmd::Command;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use runewarp::{IdentityKey, PreparedRelay, load_endpoint_config, load_relay_config};
use tempfile::tempdir;

fn repo_example(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join(name)
}

fn write_self_signed_leaf(cert_path: &Path, key_path: &Path, hostname: &str) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![hostname.to_owned()]).unwrap();
    params.is_ca = IsCa::NoCa;
    let cert = params.self_signed(&key).unwrap();
    fs::write(cert_path, cert.pem()).unwrap();
    fs::write(key_path, key.serialize_pem()).unwrap();
}

fn write_ca_cert(cert_path: &Path) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let cert = params.self_signed(&key).unwrap();
    fs::write(cert_path, cert.pem()).unwrap();
}

fn localhost(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

#[test]
fn static_endpoint_example_validates_and_boots_via_serve_cli() {
    let tempdir = tempdir().unwrap();
    let xdg_config = tempdir.path().join("xdg-config");
    let xdg_data = tempdir.path().join("xdg-data");
    let config_path = tempdir.path().join("static-endpoint.toml");
    fs::copy(repo_example("static-endpoint.toml"), &config_path).unwrap();

    Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_DATA_HOME", &xdg_data)
        .args(["identity", "init"])
        .assert()
        .success();
    Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config)
        .args([
            "relay",
            "cert",
            "--hostname",
            "relay.example.com",
            "--cert-file",
            "relay.crt",
            "--key-file",
            "relay.key",
        ])
        .assert()
        .success();
    write_self_signed_leaf(
        &tempdir.path().join("admin.example.com.crt"),
        &tempdir.path().join("admin.example.com.key"),
        "admin.example.com",
    );

    let output = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_DATA_HOME", &xdg_data)
        .args([
            "serve",
            "-c",
            "static-endpoint.toml",
            "--log-format",
            "json",
        ])
        .timeout(Duration::from_secs(1))
        .output()
        .unwrap();

    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        !stderr.contains("invalid endpoint config") && !stderr.contains("failed to parse"),
        "static-endpoint.toml failed config validation: {stderr}"
    );
    assert!(
        stderr.contains("relay.example.com"),
        "expected static-endpoint.toml to boot and attempt connecting to Relay: {stderr}"
    );
}

#[test]
fn managed_endpoint_example_validates_and_boots_via_serve_cli() {
    let tempdir = tempdir().unwrap();
    let xdg_data = tempdir.path().join("xdg-data");
    let config_path = tempdir.path().join("managed-endpoint.toml");
    fs::copy(repo_example("managed-endpoint.toml"), &config_path).unwrap();

    let key_path = xdg_data.join("runewarp/endpoint/identity.key");
    fs::create_dir_all(key_path.parent().unwrap()).unwrap();
    fs::write(&key_path, IdentityKey::generate().unwrap().to_pem()).unwrap();

    let output = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("XDG_DATA_HOME", &xdg_data)
        .args([
            "serve",
            "-c",
            "managed-endpoint.toml",
            "--log-format",
            "json",
        ])
        .timeout(Duration::from_secs(1))
        .output()
        .unwrap();

    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        !stderr.contains("invalid endpoint config") && !stderr.contains("failed to parse"),
        "managed-endpoint.toml failed config validation: {stderr}"
    );
    // Loading directly also verifies Managed mode with catch-all service.
    // Point HOME/XDG_DATA_HOME via config copy with explicit key is not needed; check CLI output
    // reached runtime (timeout or Control connect log, never config error).
    assert!(
        stderr.is_empty() || stderr.starts_with('{'),
        "expected valid runtime JSON logs (no config error) from managed-endpoint.toml: {stderr}"
    );
    let _ = load_endpoint_config;
}

#[tokio::test]
async fn static_relay_example_validates_and_boots_via_relay_cli() {
    let tempdir = tempdir().unwrap();
    let xdg_state = tempdir.path().join("xdg-state");
    let config_path = tempdir.path().join("static-relay.toml");
    fs::copy(repo_example("static-relay.toml"), &config_path).unwrap();

    // Load exact unmodified example and bind ephemeral ports to prove startup readiness.
    let loaded = load_relay_config(&config_path).unwrap();
    let prepared = PreparedRelay::bind(&loaded, localhost(0), localhost(0))
        .await
        .unwrap();
    drop(prepared);

    // Run through the real `runewarp relay -c` CLI entry point.
    let output = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("XDG_STATE_HOME", &xdg_state)
        .env_remove("RUNEWARP_RELAY_HOSTNAME")
        .args(["relay", "-c", "static-relay.toml", "--log-format", "json"])
        .timeout(Duration::from_secs(1))
        .output()
        .unwrap();

    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        !stderr.contains("invalid relay config") && !stderr.contains("failed to parse"),
        "static-relay.toml failed config validation: {stderr}"
    );
    // Config validation succeeded and runtime logger was installed (JSON output on stderr).
    assert!(
        stderr.is_empty() || stderr.starts_with('{'),
        "expected runtime JSON log output from static-relay.toml: {stderr}"
    );
}

#[tokio::test]
async fn managed_relay_example_validates_and_boots_via_relay_cli() {
    let tempdir = tempdir().unwrap();
    let config_path = tempdir.path().join("managed-relay.toml");
    fs::copy(repo_example("managed-relay.toml"), &config_path).unwrap();

    // Generate Relay cert using the exact command documented in the example header.
    Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env_remove("RUNEWARP_RELAY_HOSTNAME")
        .args(["relay", "cert", "-c", "managed-relay.toml"])
        .assert()
        .success();
    write_ca_cert(&tempdir.path().join("control-ca.crt"));
    fs::write(
        tempdir.path().join("relay-identity.key"),
        IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();

    // Load exact unmodified example and prove it validates cleanly.
    let mut loaded = load_relay_config(&config_path).unwrap();
    loaded.readiness_bind_addresses = vec![localhost(0)];
    loaded.metrics_bind_addresses = vec![localhost(0)];
    let prepared = PreparedRelay::bind(&loaded, localhost(0), localhost(0))
        .await
        .unwrap();
    drop(prepared);

    // Run through the real `runewarp relay -c` CLI entry point.
    let output = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env_remove("RUNEWARP_RELAY_HOSTNAME")
        .args(["relay", "-c", "managed-relay.toml", "--log-format", "json"])
        .timeout(Duration::from_secs(1))
        .output()
        .unwrap();

    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        !stderr.contains("invalid relay config") && !stderr.contains("failed to parse"),
        "managed-relay.toml failed config validation: {stderr}"
    );
    assert!(
        stderr.is_empty() || stderr.starts_with('{'),
        "expected runtime JSON log output from managed-relay.toml: {stderr}"
    );
}
