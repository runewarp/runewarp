//! Relay certificate activation failures reach the runtime log with their cause.
// Relay ACME storage requires Unix permissions.
#![cfg(unix)]
use runewarp::relay_certificate::{CertificateValidation, RelayAcmeOptions, TcpChallengeRoute};
use runewarp::{RelayRuntime, load_relay_config};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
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
    metrics: SocketAddr,
    task: tokio::task::JoinHandle<Result<(), Box<dyn std::error::Error + Send + Sync>>>,
}
impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Relay {
    /// Failed activation attempts so far, from `runewarp_acme_events_total`. Every attempt
    /// counts here, whether or not its cause is logged. Only called after a failure was
    /// logged, so the series must exist.
    async fn attempts_failed(&self) -> u64 {
        let mut stream = TcpStream::connect(self.metrics)
            .await
            .expect("metrics listener accepts");
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: metrics\r\n\r\n")
            .await
            .expect("metrics request is sent");
        let mut response = String::new();
        stream
            .read_to_string(&mut response)
            .await
            .expect("metrics response is read");
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        let count = response
            .lines()
            .find_map(|line| line.strip_prefix(r#"runewarp_acme_events_total{event="failure"} "#))
            .unwrap_or_else(|| panic!("no ACME failure count in {response}"));
        count.parse().expect("the ACME failure count is an integer")
    }

    /// Waits until the Relay has retried twice more after the failures seen so far. An
    /// attempt counts its failure before deciding whether to log it, so waiting for three
    /// more counted failures means at least two retries have finished that decision.
    async fn wait_for_retries(&self) {
        timeout(Duration::from_secs(10), async {
            let target = self.attempts_failed().await + 3;
            while self.attempts_failed().await < target {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the Relay retries its failed activation");
    }
}

/// Binds a Relay that owns ACME under `path/state`, proving its route through `ingress`. A
/// test may create `state` first, for example as a symlink it can swap.
async fn relay(
    path: &Path,
    hostname: &str,
    root_pem: &str,
    directory: &str,
    ingress: &ca::Ingress,
) -> Relay {
    // Install the subscriber before any Relay runs: a warning emitted earlier is lost, and
    // identical retries never log it again.
    logs();
    if fs::symlink_metadata(path.join("state")).is_err() {
        fs::create_dir(path.join("state")).unwrap();
        fs::set_permissions(path.join("state"), fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::write(
        path.join("relay.toml"),
        format!(
            r#"
hostname = "{hostname}"
metrics-listeners = ["127.0.0.1:0"]

[acme]
email = "admin@example.test"
state-dir = "state"

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["rwid_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"]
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
    let metrics = runtime.metrics_addr().unwrap();
    let task = tokio::spawn(async move {
        runtime
            .run()
            .await
            .map_err(|error| error.to_string().into())
    });
    Relay {
        controller,
        metrics,
        task,
    }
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
    // A symlinked `committed` could redirect writes, so storage refuses it.
    swappable_storage(path);
    break_storage(path);
    let relay = relay(path, hostname, &root_pem, &fake.directory, &ingress).await;
    relay.controller.request_ownership();

    let lines = wait_for_failures(hostname, 1).await;
    assert_eq!(
        lines[0],
        "certificate storage unavailable: certificate directory is not a directory"
    );
    // Retries hit the same cause and stay quiet.
    relay.wait_for_retries().await;
    assert_eq!(failures(hostname).len(), 1, "{:?}", failures(hostname));
    assert_eq!(
        relay.controller.status().failure,
        Some("certificate storage unavailable")
    );

    repair_storage(path);
    let lines = wait_for_failures(hostname, 2).await;
    assert!(
        lines[1].starts_with("ACME acquisition or persistence failed: order: ")
            && lines[1].contains("503")
            && lines[1].contains("controlled order failure"),
        "{}",
        lines[1]
    );
    relay.wait_for_retries().await;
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
    relay.wait_for_retries().await;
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
    relay.wait_for_retries().await;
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

/// Makes `state` a symlink to `state-working`. Beside it, `state-broken` holds `committed` as
/// a symlink to the working `committed`, which storage refuses when it opens, even while that
/// target does not exist yet. Swapping `state` between them is one `rename`, so a retrying
/// Relay sees either layout and never a step between them, such as a missing `committed` it
/// would log or recreate. An attempt that opened storage just before the swap reads and syncs
/// the same working files through the link, so it still reaches the CA and fails as before.
fn swappable_storage(path: &Path) {
    for directory in ["state-working", "state-broken"] {
        fs::create_dir(path.join(directory)).unwrap();
        fs::set_permissions(path.join(directory), fs::Permissions::from_mode(0o700)).unwrap();
    }
    // One `owner.lock` inode in both layouts, as storage requires a stable lock.
    let lock = path.join("state-working/owner.lock");
    fs::write(&lock, "").unwrap();
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
    fs::hard_link(&lock, path.join("state-broken/owner.lock")).unwrap();
    std::os::unix::fs::symlink(
        "../state-working/committed",
        path.join("state-broken/committed"),
    )
    .unwrap();
    point_state_at(path, "state-working");
}

fn break_storage(path: &Path) {
    point_state_at(path, "state-broken");
}

fn repair_storage(path: &Path) {
    point_state_at(path, "state-working");
}

fn point_state_at(path: &Path, directory: &str) {
    std::os::unix::fs::symlink(directory, path.join("state-next")).unwrap();
    fs::rename(path.join("state-next"), path.join("state")).unwrap();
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
    swappable_storage(path);
    let relay = relay(path, hostname, &root_pem, &fake.directory, &ingress).await;
    relay.controller.request_ownership();
    wait_for_failures(hostname, 1).await;

    break_storage(path);
    wait_for_failures(hostname, 2).await;
    // Retries stop short of the CA while storage is broken, so let orders succeed first and
    // no retry logs a CA failure after the repair.
    fake.fail_orders(false);
    repair_storage(path);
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
