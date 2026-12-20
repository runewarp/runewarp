//! Validates all four standalone example TOML files under `examples/` without touching public DNS,
//! Let's Encrypt production, privileged ports, or fixed loopback ports.
//!
//! Each test validates the unmodified checked-in example through the public CLI/config resolution
//! seam and also boots the real `runewarp` CLI binary offline on loopback ephemeral ports,
//! asserting that the process stays running and emits its startup JSON log events with no bind or
//! config errors.

use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use assert_cmd::Command;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
#[path = "common/relay_config.rs"]
mod relay_config;
use relay_config::load_relay_config;
use runewarp::{
    EndpointConfigResolutionDefaults, EndpointRuntimeArgs, EndpointTlsMode, IdentityKey,
    PreparedRelay, RelayCertificateConfig, RelayRuntimeArgs, RelayTrust, SelectedEndpointConfig,
    resolve_relay_config_from_cli, resolve_selected_endpoint_config,
};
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

fn unused_local_port() -> u16 {
    let listener = TcpListener::bind(localhost(0)).unwrap();
    listener.local_addr().unwrap().port()
}

/// Spawns `runewarp` with the given arguments and environment, waits until every string in
/// `required_markers` appears in stderr, verifies the process is still running (did not exit
/// early) and emitted no config or listener bind errors, then terminates and reaps the child.
fn assert_cli_boots_offline(
    cwd: &Path,
    envs: &[(&str, &Path)],
    args: &[&str],
    required_markers: &[&str],
) {
    let mut cmd = ProcessCommand::new(env!("CARGO_BIN_EXE_runewarp"));
    cmd.current_dir(cwd)
        .env_remove("RUNEWARP_RELAY_HOSTNAME")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    for (key, value) in envs {
        cmd.env(key, value);
    }

    let mut child = cmd.spawn().expect("failed to spawn runewarp binary");
    let stderr = child.stderr.take().expect("stderr was piped");
    let (tx, rx) = mpsc::channel::<String>();
    let reader_handle = thread::spawn(move || {
        let reader = BufReader::new(stderr);
        for line in reader.lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut lines = Vec::new();
    let mut matched = false;
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(remaining.min(Duration::from_millis(100))) {
            Ok(line) => {
                lines.push(line);
                if required_markers
                    .iter()
                    .all(|marker| lines.iter().any(|line| line.contains(marker)))
                {
                    matched = true;
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Some(status) = child.try_wait().unwrap() {
                    panic!(
                        "runewarp exited early with {status} before emitting {required_markers:?}:\n{}",
                        lines.join("\n")
                    );
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    let still_running = child.try_wait().unwrap().is_none();
    let _ = child.kill();
    let _ = child.wait();
    let _ = reader_handle.join();

    let combined = lines.join("\n");
    assert!(
        matched,
        "timed out waiting for {required_markers:?}; stderr:\n{combined}"
    );
    assert!(
        still_running,
        "expected runewarp to stay running after startup; stderr:\n{combined}"
    );
    assert!(
        lines.iter().all(|line| line.starts_with('{')),
        "expected JSON runtime logs only (no pre-logger plain-text error); stderr:\n{combined}"
    );
    assert!(
        !combined.contains("failed to bind")
            && !combined.contains("invalid relay config")
            && !combined.contains("invalid endpoint config")
            && !combined.contains("failed to parse"),
        "unexpected startup or bind error in stderr:\n{combined}"
    );
}

#[test]
fn static_endpoint_example_validates_and_boots_via_run_cli() {
    let tempdir = tempdir().unwrap();
    let xdg_config = tempdir.path().join("xdg-config");
    let xdg_data = tempdir.path().join("xdg-data");
    let xdg_state = tempdir.path().join("xdg-state");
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
    write_self_signed_leaf(
        &tempdir.path().join("admin.example.com.crt"),
        &tempdir.path().join("admin.example.com.key"),
        "admin.example.com",
    );

    // Validate the unmodified example through the CLI config resolution seam.
    let defaults = EndpointConfigResolutionDefaults {
        identity_key: xdg_data.join("runewarp/identity.key"),
    };
    let resolved = resolve_selected_endpoint_config(
        SelectedEndpointConfig::Explicit(config_path),
        &EndpointRuntimeArgs::default(),
        &defaults,
    )
    .expect("unmodified static-endpoint.toml must resolve cleanly");
    assert!(resolved.control.is_none());
    assert_eq!(resolved.relay_addresses.len(), 1);
    assert_eq!(
        resolved.relay_addresses[0].hostname().as_str(),
        "relay.example.com"
    );
    assert_eq!(resolved.relay_trust, RelayTrust::System);
    assert_eq!(resolved.services.len(), 2);
    assert_eq!(resolved.services[0].tls_mode, EndpointTlsMode::Passthrough);
    assert_eq!(resolved.services[1].tls_mode, EndpointTlsMode::Terminate);
    assert!(resolved.services[1].certificate.is_some());

    // Boot the unmodified example through `runewarp run`, overriding `--relays` to loopback so no
    // public DNS lookup or external network traffic occurs.
    let local_relay = format!("localhost:{}", unused_local_port());
    assert_cli_boots_offline(
        tempdir.path(),
        &[
            ("XDG_CONFIG_HOME", &xdg_config),
            ("XDG_DATA_HOME", &xdg_data),
            ("XDG_STATE_HOME", &xdg_state),
        ],
        &[
            "run",
            "-c",
            "static-endpoint.toml",
            "--relays",
            &local_relay,
            "--log-format",
            "json",
        ],
        &["endpoint Visitor capacity", "localhost:"],
    );
}

#[test]
fn managed_endpoint_example_validates_and_boots_via_run_cli() {
    let tempdir = tempdir().unwrap();
    let xdg_config = tempdir.path().join("xdg-config");
    let xdg_data = tempdir.path().join("xdg-data");
    let xdg_state = tempdir.path().join("xdg-state");
    let config_path = tempdir.path().join("managed-endpoint.toml");
    fs::copy(repo_example("managed-endpoint.toml"), &config_path).unwrap();

    let key_path = xdg_data.join("runewarp/identity.key");
    fs::create_dir_all(key_path.parent().unwrap()).unwrap();
    fs::write(&key_path, IdentityKey::generate().unwrap().to_pem()).unwrap();

    // Validate the unmodified example through the CLI config resolution seam.
    let defaults = EndpointConfigResolutionDefaults {
        identity_key: key_path,
    };
    let resolved = resolve_selected_endpoint_config(
        SelectedEndpointConfig::Explicit(config_path),
        &EndpointRuntimeArgs::default(),
        &defaults,
    )
    .expect("unmodified managed-endpoint.toml must resolve cleanly");
    assert_eq!(
        resolved
            .control
            .as_ref()
            .expect("managed-endpoint.toml must enable Managed mode")
            .address
            .hostname()
            .as_str(),
        "control.example.com"
    );
    assert!(resolved.relay_addresses.is_empty());
    assert_eq!(resolved.services.len(), 1);
    assert!(resolved.services[0].public_hostnames.is_none());

    // Boot the unmodified example through `runewarp run`, overriding `--control` to loopback so
    // no public DNS lookup or external network traffic occurs.
    let local_control = format!("localhost:{}", unused_local_port());
    assert_cli_boots_offline(
        tempdir.path(),
        &[
            ("XDG_CONFIG_HOME", &xdg_config),
            ("XDG_DATA_HOME", &xdg_data),
            ("XDG_STATE_HOME", &xdg_state),
        ],
        &[
            "run",
            "-c",
            "managed-endpoint.toml",
            "--control",
            &local_control,
            "--log-format",
            "json",
        ],
        &["endpoint Visitor capacity"],
    );
}

#[tokio::test]
async fn static_relay_example_validates_and_boots_offline_via_relay_cli() {
    let tempdir = tempdir().unwrap();
    let xdg_config = tempdir.path().join("xdg-config");
    let xdg_data = tempdir.path().join("xdg-data");
    let xdg_state = tempdir.path().join("xdg-state");
    let config_path = tempdir.path().join("static-relay.toml");
    fs::copy(repo_example("static-relay.toml"), &config_path).unwrap();

    // Validate the exact unmodified example (with `[acme]`) via CLI config resolution and bind on
    // ephemeral loopback ports without starting ACME against Let's Encrypt production.
    let resolved =
        resolve_relay_config_from_cli(Some(config_path.clone()), RelayRuntimeArgs::default())
            .expect("unmodified static-relay.toml must resolve cleanly");
    assert!(resolved.control.is_none());
    assert!(matches!(
        resolved.certificate,
        RelayCertificateConfig::Acme { .. }
    ));
    assert_eq!(resolved.hostname.as_str(), "relay.example.com");
    assert_eq!(resolved.tunnels.len(), 1);
    assert_eq!(resolved.tunnels[0].public_hostnames.len(), 3);

    let loaded = load_relay_config(&config_path).unwrap();
    let prepared = PreparedRelay::bind(&loaded, localhost(0), localhost(0))
        .await
        .unwrap();
    drop(prepared);

    // For offline subprocess boot via `runewarp relay`, derive a copy with loopback port-0
    // listeners and a local `runewarp relay cert` leaf instead of `[acme]` so the test never
    // binds privileged port 443 or contacts Let's Encrypt production.
    let boot_config_path = tempdir.path().join("static-relay-boot.toml");
    let original = fs::read_to_string(&config_path).unwrap();
    let offline_body = original
        .replace(
            "[acme]\nemail = \"admin@example.com\"\n",
            "visitor-listeners = [\"127.0.0.1:0\"]\ntunnel-listeners = [\"127.0.0.1:0\"]\ncert-file = \"relay.crt\"\nkey-file = \"relay.key\"\n",
        );
    assert_ne!(
        offline_body, original,
        "expected static-relay.toml to contain [acme] block"
    );
    fs::write(&boot_config_path, offline_body).unwrap();

    Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_DATA_HOME", &xdg_data)
        .env_remove("RUNEWARP_RELAY_HOSTNAME")
        .args(["relay", "cert", "-c", "static-relay-boot.toml"])
        .assert()
        .success();

    assert_cli_boots_offline(
        tempdir.path(),
        &[
            ("XDG_CONFIG_HOME", &xdg_config),
            ("XDG_DATA_HOME", &xdg_data),
            ("XDG_STATE_HOME", &xdg_state),
        ],
        &[
            "relay",
            "-c",
            "static-relay-boot.toml",
            "--log-format",
            "json",
        ],
        &[
            "relay runtime started",
            "relay visitor listener ready",
            "relay tunnel listener ready",
        ],
    );
}

#[tokio::test]
async fn managed_relay_example_validates_and_boots_offline_via_relay_cli() {
    let tempdir = tempdir().unwrap();
    let xdg_config = tempdir.path().join("xdg-config");
    let xdg_data = tempdir.path().join("xdg-data");
    let xdg_state = tempdir.path().join("xdg-state");
    let config_path = tempdir.path().join("managed-relay.toml");
    fs::copy(repo_example("managed-relay.toml"), &config_path).unwrap();

    // Generate the Relay cert using the exact command documented in the example header.
    Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config)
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

    // Validate the exact unmodified example via CLI config resolution and bind on ephemeral ports.
    let resolved =
        resolve_relay_config_from_cli(Some(config_path.clone()), RelayRuntimeArgs::default())
            .expect("unmodified managed-relay.toml must resolve cleanly");
    assert_eq!(
        resolved
            .control
            .as_ref()
            .expect("managed-relay.toml must enable Managed mode")
            .address
            .hostname()
            .as_str(),
        "control.example.com"
    );
    assert!(resolved.tunnels.is_empty());
    assert!(resolved.identity.is_some());
    assert!(matches!(
        resolved.certificate,
        RelayCertificateConfig::Manual { .. }
    ));

    let mut loaded = load_relay_config(&config_path).unwrap();
    loaded.readiness_bind_addresses = vec![localhost(0)];
    loaded.metrics_bind_addresses = vec![localhost(0)];
    let prepared = PreparedRelay::bind(&loaded, localhost(0), localhost(0))
        .await
        .unwrap();
    drop(prepared);

    // Boot a copy with ephemeral loopback listeners and `--control localhost:<port>` so the CLI
    // process never binds privileged port 443, collides on fixed ports 9000/9100, or does public
    // DNS lookups.
    let boot_config_path = tempdir.path().join("managed-relay-boot.toml");
    let original = fs::read_to_string(&config_path).unwrap();
    let offline_body = format!(
        "visitor-listeners = [\"127.0.0.1:0\"]\ntunnel-listeners = [\"127.0.0.1:0\"]\n{}",
        original
            .replace(
                "readiness-listeners = [\"127.0.0.1:9000\"]",
                "readiness-listeners = [\"127.0.0.1:0\"]",
            )
            .replace(
                "metrics-listeners = [\"127.0.0.1:9100\"]",
                "metrics-listeners = [\"127.0.0.1:0\"]",
            )
    );
    fs::write(&boot_config_path, offline_body).unwrap();

    let local_control = format!("localhost:{}", unused_local_port());
    assert_cli_boots_offline(
        tempdir.path(),
        &[
            ("XDG_CONFIG_HOME", &xdg_config),
            ("XDG_DATA_HOME", &xdg_data),
            ("XDG_STATE_HOME", &xdg_state),
        ],
        &[
            "relay",
            "-c",
            "managed-relay-boot.toml",
            "--control",
            &local_control,
            "--log-format",
            "json",
        ],
        &[
            "relay runtime started",
            "relay visitor listener ready",
            "relay tunnel listener ready",
            "relay readiness listener enabled",
            "relay metrics listener enabled",
        ],
    );
}

#[test]
fn service_flags_replace_the_example_services_and_log_the_key() {
    let tempdir = tempdir().unwrap();
    let xdg_config = tempdir.path().join("xdg-config");
    let xdg_data = tempdir.path().join("xdg-data");
    let xdg_state = tempdir.path().join("xdg-state");
    fs::copy(
        repo_example("static-endpoint.toml"),
        tempdir.path().join("static-endpoint.toml"),
    )
    .unwrap();
    Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_DATA_HOME", &xdg_data)
        .args(["identity", "init"])
        .assert()
        .success();

    // The example's admin Service needs certificate files that are absent here; --service
    // replaces it, so startup succeeds without them.
    let local_relay = format!("localhost:{}", unused_local_port());
    assert_cli_boots_offline(
        tempdir.path(),
        &[
            ("XDG_CONFIG_HOME", &xdg_config),
            ("XDG_DATA_HOME", &xdg_data),
            ("XDG_STATE_HOME", &xdg_state),
        ],
        &[
            "run",
            "-c",
            "static-endpoint.toml",
            "--relays",
            &local_relay,
            "--service",
            "app.example.com=tcp://127.0.0.1:8443,name=app",
            "--log-format",
            "json",
        ],
        &["endpoint config: --service replaces the config file's service list"],
    );
}

#[test]
fn services_variable_replaces_the_example_services_and_logs_the_key() {
    let tempdir = tempdir().unwrap();
    let xdg_config = tempdir.path().join("xdg-config");
    let xdg_data = tempdir.path().join("xdg-data");
    let xdg_state = tempdir.path().join("xdg-state");
    fs::copy(
        repo_example("static-endpoint.toml"),
        tempdir.path().join("static-endpoint.toml"),
    )
    .unwrap();
    Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_DATA_HOME", &xdg_data)
        .args(["identity", "init"])
        .assert()
        .success();

    let local_relay = format!("localhost:{}", unused_local_port());
    let services = Path::new(
        "app.example.com=tcp://127.0.0.1:8443,name=app\napi.example.com=tcp://127.0.0.1:8444,name=api\n",
    );
    assert_cli_boots_offline(
        tempdir.path(),
        &[
            ("XDG_CONFIG_HOME", &xdg_config),
            ("XDG_DATA_HOME", &xdg_data),
            ("XDG_STATE_HOME", &xdg_state),
            ("RUNEWARP_SERVICES", services),
        ],
        &[
            "run",
            "-c",
            "static-endpoint.toml",
            "--relays",
            &local_relay,
            "--log-format",
            "json",
        ],
        &["endpoint config: RUNEWARP_SERVICES replaces the config file's service list"],
    );
}
