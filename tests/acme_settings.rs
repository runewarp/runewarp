//! `[acme]` settings reach each role's ACME client: the directory, its TLS trust, and the
//! optional account contact. A local fixture CA stands in for a real ACME directory.
// Relay ACME storage requires Unix permissions.
#![cfg(unix)]
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

#[path = "common/relay_config.rs"]
mod relay_config;
use relay_config::load_relay_config;
use runewarp::relay_certificate::{RelayAcmeOptions, TcpChallengeRoute};
use runewarp::{EndpointInstancePrep, RelayRuntime, load_endpoint_config};
use serde_json::{Value, json};
use tokio::time::timeout;

#[allow(dead_code)]
#[path = "certificate_support/ca.rs"]
mod ca;
#[path = "common/log_capture.rs"]
mod log_capture;

fn logs() -> &'static log_capture::Logs {
    static LOGS: std::sync::OnceLock<log_capture::Logs> = std::sync::OnceLock::new();
    LOGS.get_or_init(|| {
        let logs = log_capture::Logs::default();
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

const HOSTNAME: &str = "edge.example.test";

fn private_state_directory(path: &Path) {
    fs::create_dir(path.join("state")).unwrap();
    fs::set_permissions(path.join("state"), fs::Permissions::from_mode(0o700)).unwrap();
}

async fn first_account_payload(fake: &ca::FakeCa) -> Value {
    timeout(Duration::from_secs(10), async {
        loop {
            if let Some(payload) = fake.account_payloads().into_iter().next() {
                return payload;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the ACME client registers an account with the configured directory")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_acme_uses_the_configured_directory_and_trust_and_registers_without_a_contact() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path();
    let authority = ca::Authority::new();
    fs::write(path.join("acme-ca.pem"), &authority.pem).unwrap();
    let ingress = ca::Ingress::new().await;
    let fake = ca::FakeCa::new(authority, ingress.address).await;
    fake.stall_first_order(false);
    private_state_directory(path);
    fs::write(
        path.join("relay.toml"),
        format!(
            r#"
hostname = "{HOSTNAME}"

[acme]
directory = "{}"
directory-ca-file = "acme-ca.pem"
state-dir = "state"

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
"#,
            fake.directory
        ),
    )
    .unwrap();
    let config = load_relay_config(&path.join("relay.toml")).unwrap();

    // Only the challenge route is replaced: the public route dials the Relay hostname on 443.
    let mut options = RelayAcmeOptions::from_config(&config).unwrap();
    options.route_observer =
        Arc::new(TcpChallengeRoute::at(ingress.address, "consumed-local-ingress-v1").unwrap());
    options.retry_interval = Duration::from_millis(20);
    let runtime = RelayRuntime::prepare_listeners_with_acme(
        &config,
        vec!["127.0.0.1:0".parse().unwrap()],
        vec!["127.0.0.1:0".parse().unwrap()],
        options,
        runewarp::RelayRuntimeGeneration::generate(),
    )
    .await
    .unwrap();
    *ingress.target.lock().unwrap() = Some(runtime.visitor_addr().unwrap());
    let controller = runtime.certificate_controller().unwrap();
    let task = tokio::spawn(runtime.run());

    let payload = first_account_payload(&fake).await;
    assert_eq!(payload["contact"], json!([]));
    assert_eq!(payload["termsOfServiceAgreed"], json!(true));
    // The issued chain validates against `directory-ca-file`, so the Relay serves it.
    timeout(Duration::from_secs(10), async {
        while !controller.status().serving {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the Relay serves the certificate issued by the configured CA");
    task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn endpoint_acme_uses_the_configured_directory_and_trust_and_registers_without_a_contact() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path();
    let authority = ca::Authority::new();
    fs::write(path.join("acme-ca.pem"), &authority.pem).unwrap();
    let ingress = ca::Ingress::new().await;
    let fake = ca::FakeCa::new(authority, ingress.address).await;
    // Orders fail fast; this test only needs the account registration.
    fake.fail_orders(true);
    private_state_directory(path);
    fs::write(
        path.join("identity.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    fs::write(
        path.join("config.toml"),
        format!(
            r#"
relays = ["tunnel.example.test"]
identity-key = "identity.key"

[acme]
directory = "{}"
directory-ca-file = "acme-ca.pem"
state-dir = "state"

[[service]]
name = "svc-1"
visitor-hostnames = ["{HOSTNAME}"]
backend = "tcp://127.0.0.1:8080"
visitor-tls = "terminate"
"#,
            fake.directory
        ),
    )
    .unwrap();
    let config = load_endpoint_config(&path.join("config.toml")).unwrap();

    let instance = EndpointInstancePrep::prepare(&config).await.unwrap();
    assert_eq!(instance.acme_manager_count(), 1);
    instance.start_acme_once();

    let payload = first_account_payload(&fake).await;
    assert_eq!(payload["contact"], json!([]));
    assert_eq!(payload["termsOfServiceAgreed"], json!(true));
    instance.stop_acme().await;
}

#[tokio::test]
async fn endpoint_warns_about_acme_that_no_service_uses() {
    let unused_acme_warning = "endpoint warning: [acme] is set but no Terminate-mode Service uses it; every such Service has its own cert-file and key-file";
    logs();
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path();
    let certified = rcgen::generate_simple_self_signed(vec![HOSTNAME.to_owned()]).unwrap();
    fs::write(path.join("service.crt"), certified.cert.pem()).unwrap();
    fs::write(
        path.join("service.key"),
        certified.signing_key.serialize_pem(),
    )
    .unwrap();
    fs::set_permissions(path.join("service.key"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(
        path.join("identity.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    fs::write(
        path.join("config.toml"),
        format!(
            r#"
relays = ["tunnel.example.test"]
identity-key = "identity.key"

[acme]
state-dir = "state"

[[service]]
name = "svc-2"
visitor-hostnames = ["{HOSTNAME}"]
backend = "tcp://127.0.0.1:8080"
visitor-tls = "terminate"
cert-file = "service.crt"
key-file = "service.key"

[[service]]
name = "svc-3"
visitor-hostnames = ["passthrough.example.test"]
backend = "tcp://127.0.0.1:8443"
"#
        ),
    )
    .unwrap();
    fs::create_dir(path.join("state")).unwrap();
    let config = load_endpoint_config(&path.join("config.toml")).unwrap();
    assert!(!logs().read().contains(unused_acme_warning));

    let instance = EndpointInstancePrep::prepare(&config).await.unwrap();

    assert_eq!(instance.acme_manager_count(), 0);
    assert!(
        logs().read().contains(unused_acme_warning),
        "{}",
        logs().read()
    );
}

#[tokio::test]
async fn endpoint_runs_acme_only_for_terminate_services_without_their_own_files() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path();
    let certified =
        rcgen::generate_simple_self_signed(vec!["own.example.test".to_owned()]).unwrap();
    fs::write(path.join("own.crt"), certified.cert.pem()).unwrap();
    fs::write(path.join("own.key"), certified.signing_key.serialize_pem()).unwrap();
    fs::set_permissions(path.join("own.key"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(
        path.join("identity.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    private_state_directory(path);
    fs::write(
        path.join("config.toml"),
        r#"
relays = ["tunnel.example.test"]
identity-key = "identity.key"

[acme]
state-dir = "state"

[[service]]
name = "svc-4"
visitor-hostnames = ["own.example.test"]
backend = "tcp://127.0.0.1:8080"
visitor-tls = "terminate"
cert-file = "own.crt"
key-file = "own.key"

[[service]]
name = "svc-5"
visitor-hostnames = ["issued-a.example.test", "issued-b.example.test"]
backend = "tcp://127.0.0.1:8081"
visitor-tls = "terminate"
"#,
    )
    .unwrap();
    let config = load_endpoint_config(&path.join("config.toml")).unwrap();

    let instance = EndpointInstancePrep::prepare(&config).await.unwrap();

    // One ACME manager per hostname of the Service without files; none for the other.
    assert_eq!(instance.acme_manager_count(), 2);
}

/// Manual check against a real ACME server: a local [Pebble] started with
/// `PEBBLE_VA_ALWAYS_VALID=1`, so challenges need no public route. Set
/// `RUNEWARP_TEST_ACME_DIRECTORY` to its directory URL and `RUNEWARP_TEST_ACME_CA_FILE` to a
/// bundle holding Pebble's TLS certificate and its issuing root (from `/roots/0` on the
/// management port), then run with `--ignored`. Both roles register contactless accounts with
/// that directory and obtain certificates; the Relay also validates its chain against the bundle.
///
/// [Pebble]: https://github.com/letsencrypt/pebble
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs a local Pebble; see the doc comment"]
async fn pebble_issues_certificates_to_contactless_accounts_for_both_roles() {
    let directory = std::env::var("RUNEWARP_TEST_ACME_DIRECTORY").unwrap();
    let ca_file = std::env::var("RUNEWARP_TEST_ACME_CA_FILE").unwrap();
    let acme = format!(
        r#"
[acme]
directory = "{directory}"
directory-ca-file = "{ca_file}"
state-dir = "state"
"#
    );

    // Endpoint: a cached certificate appears once Pebble issues it.
    let endpoint = tempfile::tempdir().unwrap();
    private_state_directory(endpoint.path());
    fs::write(
        endpoint.path().join("identity.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    fs::write(
        endpoint.path().join("config.toml"),
        format!(
            r#"
relays = ["tunnel.example.test"]
identity-key = "identity.key"
{acme}
[[service]]
name = "svc-6"
visitor-hostnames = ["endpoint.pebble.test"]
backend = "tcp://127.0.0.1:8080"
visitor-tls = "terminate"
"#
        ),
    )
    .unwrap();
    let config = load_endpoint_config(&endpoint.path().join("config.toml")).unwrap();
    let instance = EndpointInstancePrep::prepare(&config).await.unwrap();
    instance.start_acme_once();
    timeout(Duration::from_secs(60), async {
        loop {
            let issued = fs::read_dir(endpoint.path().join("state"))
                .unwrap()
                .any(|entry| {
                    entry
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .starts_with("cached_cert_")
                });
            if issued {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("Pebble issues the Endpoint's Service certificate");
    instance.stop_acme().await;

    // Relay: the issued chain validates against the bundle, so the Relay serves it.
    let relay = tempfile::tempdir().unwrap();
    private_state_directory(relay.path());
    fs::write(
        relay.path().join("relay.toml"),
        format!(
            r#"
hostname = "relay.pebble.test"
{acme}
[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
"#
        ),
    )
    .unwrap();
    let config = load_relay_config(&relay.path().join("relay.toml")).unwrap();
    let ingress = ca::Ingress::new().await;
    let mut options = RelayAcmeOptions::from_config(&config).unwrap();
    options.route_observer =
        Arc::new(TcpChallengeRoute::at(ingress.address, "consumed-local-ingress-v1").unwrap());
    let runtime = RelayRuntime::prepare_listeners_with_acme(
        &config,
        vec!["127.0.0.1:0".parse().unwrap()],
        vec!["127.0.0.1:0".parse().unwrap()],
        options,
        runewarp::RelayRuntimeGeneration::generate(),
    )
    .await
    .unwrap();
    *ingress.target.lock().unwrap() = Some(runtime.visitor_addr().unwrap());
    let controller = runtime.certificate_controller().unwrap();
    let task = tokio::spawn(runtime.run());
    timeout(Duration::from_secs(60), async {
        while !controller.status().serving {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the Relay serves the certificate Pebble issued");
    println!(
        "pebble check passed: relay certificate {:?}",
        controller.status().fingerprint
    );
    task.abort();
}
