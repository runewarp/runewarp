//! Relay certificate activation failures reach the runtime log with their cause.
// Relay ACME storage requires Unix permissions.
#![cfg(unix)]
use runewarp::relay_certificate::{CertificateValidation, RelayAcmeOptions, TcpChallengeRoute};
use runewarp::{RelayRuntime, load_relay_config};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::time::timeout;
#[allow(dead_code)]
#[path = "certificate_support/ca.rs"]
mod ca;
#[path = "common/log_capture.rs"]
mod log_capture;
use log_capture::Logs;

/// Each test owns a Relay hostname, so tests running in parallel read only their own lines.
fn logs() -> &'static Logs {
    static LOGS: OnceLock<Logs> = OnceLock::new();
    LOGS.get_or_init(|| {
        let logs = Logs::default();
        tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_writer(logs.clone())
                .with_ansi(false)
                .without_time()
                .with_target(false)
                .with_max_level(tracing::Level::INFO)
                .finish(),
        )
        .unwrap();
        logs
    })
}

fn failures(hostname: &str) -> Vec<String> {
    let prefix = format!("relay acme failed: relay-hostname={hostname}: ");
    logs()
        .read()
        .lines()
        .filter_map(|line| line.split_once(&prefix).map(|(_, cause)| cause.to_owned()))
        .collect()
}

async fn wait_for_failures(hostname: &str, count: usize) -> Vec<String> {
    timeout(Duration::from_secs(5), async {
        loop {
            let lines = failures(hostname);
            if lines.len() >= count {
                return lines;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("expected {count} activation failure lines for {hostname}"))
}

struct Relay {
    controller: runewarp::relay_certificate::RelayCertificateController,
    task: tokio::task::JoinHandle<Result<(), Box<dyn std::error::Error + Send + Sync>>>,
}
impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Binds a Relay that owns ACME under `path/state`, proving its route through `ingress`.
async fn relay(
    path: &Path,
    hostname: &str,
    root_pem: &str,
    directory: &str,
    ingress: &ca::Ingress,
) -> Relay {
    fs::create_dir(path.join("state")).unwrap();
    fs::set_permissions(path.join("state"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(
        path.join("relay.toml"),
        format!(
            r#"
hostname = "{hostname}"

[acme]
email = "admin@example.test"
state-dir = "state"

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"]
"#
        ),
    )
    .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(root_pem.as_bytes()) {
        roots.add(certificate.unwrap()).unwrap();
    }
    let roots = Arc::new(roots);
    let policy = CertificateValidation::new(
        hostname.try_into().unwrap(),
        roots.clone(),
        Duration::from_secs(3600),
        Duration::from_secs(60),
    )
    .unwrap();
    let client = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let route = TcpChallengeRoute::at(ingress.address, "consumed-local-ingress-v1").unwrap();
    let mut options = RelayAcmeOptions::new(policy, directory, client, Arc::new(route)).unwrap();
    options.recovery_timeout = Duration::from_secs(30);
    options.retry_interval = Duration::from_millis(20);
    let runtime = RelayRuntime::prepare_listeners_with_acme(
        &load_relay_config(&path.join("relay.toml")).unwrap(),
        vec!["127.0.0.1:0".parse().unwrap()],
        vec!["127.0.0.1:0".parse().unwrap()],
        options,
        runewarp::RelayRuntimeGeneration::generate(),
    )
    .await
    .unwrap();
    *ingress.target.lock().unwrap() = Some(runtime.visitor_addr().unwrap());
    let controller = runtime.certificate_controller().unwrap();
    let task = tokio::spawn(async move {
        runtime
            .run()
            .await
            .map_err(|error| error.to_string().into())
    });
    Relay { controller, task }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn symlinked_state_directory_then_ca_failure_each_log_their_cause_once() {
    let hostname = "storage.example.test";
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path();
    let authority = ca::Authority::new();
    let ingress = ca::Ingress::new().await;
    let root_pem = authority.pem.clone();
    let fake = ca::FakeCa::new(authority, ingress.address).await;
    fake.fail_orders(true);
    let relay = relay(path, hostname, &root_pem, &fake.directory, &ingress).await;
    // A symlink could redirect writes, so storage refuses it.
    std::os::unix::fs::symlink(path.join("relay.toml"), path.join("state/committed")).unwrap();
    relay.controller.request_ownership();

    let lines = wait_for_failures(hostname, 1).await;
    assert_eq!(
        lines[0],
        "certificate storage unavailable: certificate directory is not a directory"
    );
    // Retries every 20ms hit the same cause and stay quiet.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(failures(hostname).len(), 1, "{:?}", failures(hostname));
    assert_eq!(
        relay.controller.status().failure,
        Some("certificate storage unavailable")
    );

    fs::remove_file(path.join("state/committed")).unwrap();
    let lines = wait_for_failures(hostname, 2).await;
    assert!(
        lines[1].starts_with("ACME acquisition or persistence failed: order: ")
            && lines[1].contains("503")
            && lines[1].contains("controlled order failure"),
        "{}",
        lines[1]
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(fake.orders() > 1, "the CA failure is retried");
    assert_eq!(failures(hostname).len(), 2, "{:?}", failures(hostname));
    assert!(!logs().read().contains("PRIVATE KEY"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unreachable_ca_logs_the_network_cause() {
    let hostname = "network.example.test";
    let temporary = tempfile::tempdir().unwrap();
    let authority = ca::Authority::new();
    let ingress = ca::Ingress::new().await;
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let directory = format!(
        "https://localhost:{}/directory",
        closed.local_addr().unwrap().port()
    );
    drop(closed);
    let relay = relay(
        temporary.path(),
        hostname,
        &authority.pem,
        &directory,
        &ingress,
    )
    .await;
    relay.controller.request_ownership();

    let lines = wait_for_failures(hostname, 1).await;
    assert!(
        lines[0].starts_with("ACME acquisition or persistence failed: ")
            && lines[0].to_lowercase().contains("connection refused"),
        "{}",
        lines[0]
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(failures(hostname).len(), 1, "{:?}", failures(hostname));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unwritable_state_directory_logs_the_permission_cause() {
    let hostname = "unwritable.example.test";
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path();
    let authority = ca::Authority::new();
    let ingress = ca::Ingress::new().await;
    let relay = relay(
        path,
        hostname,
        &authority.pem,
        "https://localhost:1/directory",
        &ingress,
    )
    .await;
    fs::set_permissions(path.join("state"), fs::Permissions::from_mode(0o500)).unwrap();
    if fs::write(path.join("state/probe"), b"").is_ok() {
        // Root ignores directory modes, so this case cannot occur.
        return;
    }
    relay.controller.request_ownership();

    let lines = wait_for_failures(hostname, 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let repeated = failures(hostname).len();
    let status = relay.controller.status().failure;
    // Restore the mode before asserting, so a failure still lets the tempdir clean up.
    fs::set_permissions(path.join("state"), fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        lines[0].starts_with("certificate ownership unavailable: Permission denied"),
        "{}",
        lines[0]
    );
    assert_eq!(repeated, 1, "{:?}", failures(hostname));
    assert_eq!(status, Some("certificate ownership unavailable"));
}

/// Replaces the committed directory with a symlink to it, which storage refuses.
fn break_storage(path: &Path) {
    fs::rename(
        path.join("state/committed"),
        path.join("state/committed-real"),
    )
    .unwrap();
    std::os::unix::fs::symlink("committed-real", path.join("state/committed")).unwrap();
}

fn repair_storage(path: &Path) {
    fs::remove_file(path.join("state/committed")).unwrap();
    fs::rename(
        path.join("state/committed-real"),
        path.join("state/committed"),
    )
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repeated_cause_logs_again_after_a_certificate_is_stored() {
    // The fake CA only issues for this hostname, and stalls its first order, so a failing
    // order consumes that first order.
    let hostname = "edge.example.test";
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path();
    let authority = ca::Authority::new();
    let ingress = ca::Ingress::new().await;
    let root_pem = authority.pem.clone();
    let fake = ca::FakeCa::new(authority, ingress.address).await;
    fake.fail_orders(true);
    let relay = relay(path, hostname, &root_pem, &fake.directory, &ingress).await;
    relay.controller.request_ownership();
    wait_for_failures(hostname, 1).await;

    break_storage(path);
    wait_for_failures(hostname, 2).await;
    repair_storage(path);
    fake.fail_orders(false);
    timeout(Duration::from_secs(10), async {
        while !relay.controller.status().serving {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the Relay issues a certificate once storage recovers");

    // The same storage cause after a stored certificate starts a new episode and logs again.
    break_storage(path);
    relay.controller.challenge_route_lost();
    let lines = wait_for_failures(hostname, 3).await;
    assert_eq!(lines[1], lines[2]);
    assert_eq!(
        lines[2],
        "certificate storage unavailable: certificate directory is not a directory"
    );
}
