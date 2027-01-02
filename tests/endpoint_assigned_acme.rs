//! End-to-end regression tests for authority-gated automatic Endpoint ACME on exact assigned
//! Terminate-mode hostnames, using local in-process Relay, Managed Endpoint, FakeControl, and
//! controlled CA fixtures with real TLS SNI (ordinary Visitor TLS and `acme-tls/1` challenges).
//!
//! Fixture results here verify Core's boundary against local in-process peers and a controlled CA;
//! live verification against public TCP 443, a real ACME CA, and a deployed Control server is
//! separate from these fixture runs.
#![cfg(unix)]

use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use rcgen::generate_simple_self_signed;
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use runewarp::{
    EndpointConfigSource, EndpointIdentity, EndpointRuntime, EndpointRuntimeArgs, IdentityKey,
    LocalCertificateSource, Relay, RelayAdmission, RelayAuthorization, RelayBindConfig,
    RelayHostname, RelayTunnelConfig, ShutdownMode, config_reload_channel, load_endpoint_config,
    make_relay_tunnel_h3_config,
};

#[allow(dead_code)]
#[path = "certificate_support/ca.rs"]
mod ca;

#[allow(dead_code)]
#[path = "common/mod.rs"]
mod common;

use ca::{Authority, CertPolicy, FakeCa, observe_acme_challenge_for};
use common::fake_control::FakeControl;
use common::generate_control_mtls_material;

const STEP: Duration = Duration::from_secs(10);

struct RunningRelay {
    visitor_addr: SocketAddr,
    tunnel_addr: SocketAddr,
    cert_pem: String,
    task: tokio::task::JoinHandle<io::Result<()>>,
}

impl Drop for RunningRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_relay(identity: &EndpointIdentity, patterns: &[&str]) -> RunningRelay {
    let certified = generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert_pem = certified.cert.pem();
    let cert_der = CertificateDer::from(certified.cert);
    let key_der = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let authorization = RelayAuthorization::from_static_tunnels(
        &RelayHostname::try_from("localhost").unwrap(),
        &[RelayTunnelConfig {
            id: None,
            public_hostnames: patterns.iter().map(|p| p.parse().unwrap()).collect(),
            authorized_endpoint_identities: vec![identity.clone()],
            http_redirect: true,
            visitor_networks: None,
        }],
    )
    .unwrap();
    let quic_server_config =
        make_relay_tunnel_h3_config(vec![cert_der], key_der, Arc::new(authorization.clone()))
            .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
        tunnel_connection_bind_addrs: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
        readiness_bind_addrs: Vec::new(),
        metrics_bind_addrs: Vec::new(),
        relay_hostname: RelayHostname::try_from("localhost").unwrap(),
        authorization,
        visitor_tls_config: None,
        quic_server_config,
        admission: RelayAdmission::Static,
        transport_keys: runewarp::RelayTransportKeys::generate(),
    })
    .await
    .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let task = tokio::spawn(relay.run());
    RunningRelay {
        visitor_addr,
        tunnel_addr,
        cert_pem,
        task,
    }
}

struct RunningEndpoint {
    reload_trigger: runewarp::ConfigReloadTrigger,
    shutdown_tx: Option<oneshot::Sender<io::Result<ShutdownMode>>>,
    done_rx: Option<oneshot::Receiver<Result<(), String>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl RunningEndpoint {
    async fn start(config_path: &std::path::Path) -> Self {
        let config_path = config_path.to_path_buf();
        let (trigger, requests) = config_reload_channel();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let (ready_tx, ready_rx) = oneshot::channel();
        let (done_tx, done_rx) = oneshot::channel();
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let source = EndpointConfigSource::from_cli(
                    Some(config_path),
                    EndpointRuntimeArgs::default(),
                )
                .unwrap();
                let settings = source.resolve().unwrap();
                let runtime =
                    EndpointRuntime::prepare(&settings, SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                        .await
                        .unwrap()
                        .with_config_reloads(requests, source);
                let _ = ready_tx.send(());
                let res = runtime
                    .run(async move { shutdown_rx.await.unwrap_or(Ok(ShutdownMode::Fast)) })
                    .await
                    .map_err(|error| error.to_string());
                let _ = done_tx.send(res);
            });
        });
        timeout(STEP, ready_rx)
            .await
            .expect("endpoint runtime preparation timed out")
            .expect("endpoint thread exited before ready");
        Self {
            reload_trigger: trigger,
            shutdown_tx: Some(shutdown_tx),
            done_rx: Some(done_rx),
            thread: Some(thread),
        }
    }

    async fn stop(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(Ok(ShutdownMode::Fast));
        }
        if let Some(rx) = self.done_rx.take() {
            let _ = timeout(STEP, rx).await;
        }
        if let Some(handle) = self.thread.take() {
            let _ = tokio::task::spawn_blocking(move || handle.join()).await;
        }
    }
}

impl Drop for RunningEndpoint {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(Ok(ShutdownMode::Fast));
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn roots_from_pem(pem: &str) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    roots
}

async fn try_tls_visit(
    visitor_addr: SocketAddr,
    sni: &str,
    ca_pem: &str,
    backend: &TcpListener,
) -> io::Result<(
    tokio_rustls::client::TlsStream<TcpStream>,
    TcpStream,
    Vec<u8>,
)> {
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots_from_pem(ca_pem))
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect(visitor_addr).await?;
    let server_name = ServerName::try_from(sni.to_owned()).unwrap();
    let tls_fut = timeout(Duration::from_secs(3), connector.connect(server_name, tcp));
    let accept_fut = backend.accept();
    tokio::pin!(tls_fut);
    tokio::pin!(accept_fut);
    let mut tls_stream = None;
    let mut backend_stream = None;
    while tls_stream.is_none() || backend_stream.is_none() {
        tokio::select! {
            res = &mut tls_fut, if tls_stream.is_none() => {
                let stream = res.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS timed out"))??;
                tls_stream = Some(stream);
            }
            res = &mut accept_fut, if backend_stream.is_none() => {
                let (stream, _) = res?;
                backend_stream = Some(stream);
            }
        }
    }
    let mut visitor = tls_stream.unwrap();
    let mut backend_conn = backend_stream.unwrap();
    let leaf_der = visitor
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .ok_or_else(|| io::Error::other("server presented no certificate"))?
        .as_ref()
        .to_vec();
    visitor.write_all(b"ping").await?;
    let mut buf = [0u8; 4];
    timeout(Duration::from_secs(2), backend_conn.read_exact(&mut buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "backend read timed out"))??;
    assert_eq!(&buf, b"ping");
    backend_conn.write_all(b"pong").await?;
    let mut reply = [0u8; 4];
    timeout(Duration::from_secs(2), visitor.read_exact(&mut reply))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "visitor read timed out"))??;
    assert_eq!(&reply, b"pong");
    Ok((visitor, backend_conn, leaf_der))
}

async fn wait_for_tls_visit(
    visitor_addr: SocketAddr,
    sni: &str,
    ca_pem: &str,
    backend: &TcpListener,
) -> (
    tokio_rustls::client::TlsStream<TcpStream>,
    TcpStream,
    Vec<u8>,
) {
    timeout(STEP, async {
        loop {
            match try_tls_visit(visitor_addr, sni, ca_pem, backend).await {
                Ok(res) => return res,
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("TLS visit for {sni} never succeeded"))
}

async fn assert_tls_fails(visitor_addr: SocketAddr, sni: &str, ca_pem: &str) {
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots_from_pem(ca_pem))
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect(visitor_addr).await.unwrap();
    let server_name = ServerName::try_from(sni.to_owned()).unwrap();
    let result = timeout(Duration::from_secs(2), connector.connect(server_name, tcp)).await;
    assert!(
        matches!(result, Ok(Err(_))),
        "expected TLS handshake for {sni} to fail, got {result:?}"
    );
}

async fn await_revision(control: &FakeControl, revision: &str) {
    timeout(STEP, async {
        loop {
            if control
                .reports()
                .iter()
                .any(|report| report.state["revision"].as_str() == Some(revision))
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("revision {revision} was not acknowledged"));
}

async fn await_converged(control: &FakeControl, revision: &str) {
    timeout(STEP, async {
        loop {
            if control.reports().iter().any(|report| {
                report.state["revision"].as_str() == Some(revision)
                    && report.state["relays"].as_object().is_some_and(|relays| {
                        !relays.is_empty()
                            && relays
                                .values()
                                .all(|r| r["visitor"].as_array().is_some_and(|g| !g.is_empty()))
                    })
            }) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "Endpoint never joined Relay for revision {revision}; reports: {:?}",
            control.reports()
        )
    });
}

fn write_supplied_cert(dir: &std::path::Path, prefix: &str, sans: &[&str]) -> (String, Vec<u8>) {
    let certified =
        generate_simple_self_signed(sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
            .unwrap();
    let cert_pem = certified.cert.pem();
    let der = certified.cert.der().as_ref().to_vec();
    fs::write(dir.join(format!("{prefix}.crt")), &cert_pem).unwrap();
    let key_path = dir.join(format!("{prefix}.key"));
    fs::write(&key_path, certified.signing_key.serialize_pem()).unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    (cert_pem, der)
}

fn write_private_dir(path: &std::path::Path) {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exact_assigned_acme_terminates_over_real_sni_and_never_substitutes_other_sources() {
    let dir = tempfile::tempdir().unwrap();
    let identity_key = IdentityKey::generate().unwrap();
    let identity = identity_key.endpoint_identity();
    let key_path = dir.path().join("identity.key");
    fs::write(&key_path, identity_key.to_pem()).unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

    let relay = start_relay(&identity, &["*.example.test", "*.preview.example.test"]).await;
    let authority = Authority::new();
    let ca_pem = authority.pem.clone();
    fs::write(dir.path().join("acme-ca.pem"), &ca_pem).unwrap();
    let fake_ca = FakeCa::new(authority, relay.visitor_addr).await;
    fake_ca.stall_first_order(false);

    let web_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let supplied_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pass_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (supplied_pem, supplied_der) =
        write_supplied_cert(dir.path(), "supplied", &["supplied.example.test"]);

    let material = generate_control_mtls_material("assigned-acme-basic");
    let input = json!({
        "relays": [format!("localhost:{}", relay.tunnel_addr.port())],
        "routing": {
            "policy": "assignment_only",
            "assignments": [
                {"hostname": "acme.example.test", "service": "web", "certificate_source": "acme"},
                {"hostname": "supplied.example.test", "service": "supplied-svc", "certificate_source": "supplied"},
                {"hostname": "missing-supplied.example.test", "service": "web", "certificate_source": "supplied"},
                {"hostname": "prov.example.test", "service": "web", "certificate_source": "provider", "provider_wildcard": "*.example.test"},
                {"hostname": "pass-acme.example.test", "service": "pass-svc", "certificate_source": "acme"},
                {"hostname": "*.preview.example.test", "service": "web", "certificate_source": "supplied"}
            ]
        }
    });
    let control = FakeControl::start(&material, &[(&identity_key.to_pem(), input)]).await;

    fs::write(
        dir.path().join("relay-control-ca.pem"),
        format!("{}{}", relay.cert_pem, material.ca_cert_pem),
    )
    .unwrap();
    write_private_dir(&dir.path().join("acme-state"));

    let config_path = dir.path().join("config.toml");
    fs::write(
        &config_path,
        format!(
            r#"control = "localhost:{}"
ca-file = "relay-control-ca.pem"
identity-key = "identity.key"

[acme]
directory = "{}"
directory-ca-file = "acme-ca.pem"
state-dir = "acme-state"

[[service]]
name = "web"
managed-hostnames = true
backend = "tcp://{}"
visitor-tls = "terminate"

[[service]]
name = "supplied-svc"
managed-hostnames = true
backend = "tcp://{}"
visitor-tls = "terminate"
cert-file = "supplied.crt"
key-file = "supplied.key"

[[service]]
name = "pass-svc"
managed-hostnames = true
backend = "tcp://{}"
"#,
            control.port,
            fake_ca.directory,
            web_backend.local_addr().unwrap(),
            supplied_backend.local_addr().unwrap(),
            pass_backend.local_addr().unwrap(),
        ),
    )
    .unwrap();

    let endpoint = RunningEndpoint::start(&config_path).await;
    await_converged(&control, "rev-1").await;

    // 1. Assigned exact ACME hostname completes TLS-ALPN-01 through Relay Visitor TCP SNI and serves plaintext to web backend.
    let (_v, _b, acme_der) = wait_for_tls_visit(
        relay.visitor_addr,
        "acme.example.test",
        &ca_pem,
        &web_backend,
    )
    .await;
    assert!(!acme_der.is_empty());
    assert!(fake_ca.challenges() >= 1);

    // 2. Assigned supplied hostname serves its supplied certificate and never triggers ACME.
    let (_sv, _sb, got_supplied_der) = wait_for_tls_visit(
        relay.visitor_addr,
        "supplied.example.test",
        &supplied_pem,
        &supplied_backend,
    )
    .await;
    assert_eq!(got_supplied_der, supplied_der);

    // 3. Non-ACME / Passthrough / wildcard / provider rows are refused without triggering ACME or touching backends.
    for refused in [
        "missing-supplied.example.test",
        "prov.example.test",
        "pass-acme.example.test",
        "one.preview.example.test",
    ] {
        assert_tls_fails(relay.visitor_addr, refused, &ca_pem).await;
    }
    assert!(
        timeout(Duration::from_millis(100), pass_backend.accept())
            .await
            .is_err(),
        "passthrough backend must not receive traffic for an acme assignment"
    );
    let unique_ordered: std::collections::BTreeSet<String> =
        fake_ca.order_hostnames().into_iter().collect();
    assert_eq!(
        unique_ordered,
        std::collections::BTreeSet::from(["acme.example.test".to_owned()]),
        "only the exact assigned ACME hostname on a Terminate Service may drive ACME"
    );

    endpoint.stop().await;
    let orders_before_no_acme = fake_ca.orders();

    // 4. Without [acme], an acme assignment on a Terminate Service that HAS cert-file/key-file
    // must be refused and must NEVER substitute cert-file/key-file.
    let no_acme_config = dir.path().join("no-acme.toml");
    fs::write(
        &no_acme_config,
        format!(
            r#"control = "localhost:{}"
ca-file = "relay-control-ca.pem"
identity-key = "identity.key"

[[service]]
name = "web"
managed-hostnames = true
backend = "tcp://{}"
visitor-tls = "terminate"
cert-file = "supplied.crt"
key-file = "supplied.key"
"#,
            control.port,
            web_backend.local_addr().unwrap(),
        ),
    )
    .unwrap();
    let (acme_named_pem, _) = write_supplied_cert(dir.path(), "supplied", &["acme.example.test"]);
    let no_acme_endpoint = RunningEndpoint::start(&no_acme_config).await;
    await_converged(&control, "rev-1").await;
    assert_tls_fails(relay.visitor_addr, "acme.example.test", &acme_named_pem).await;
    assert_eq!(
        fake_ca.orders(),
        orders_before_no_acme,
        "no ACME order when [acme] is absent"
    );
    no_acme_endpoint.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocked_validation_expiry_renewal_atomic_replacement_and_unaffected_names() {
    let dir = tempfile::tempdir().unwrap();
    let identity_key = IdentityKey::generate().unwrap();
    let identity = identity_key.endpoint_identity();
    let key_path = dir.path().join("identity.key");
    fs::write(&key_path, identity_key.to_pem()).unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

    let relay = start_relay(&identity, &["*.example.test"]).await;
    let authority = Authority::new();
    let ca_pem = authority.pem.clone();
    fs::write(dir.path().join("acme-ca.pem"), &ca_pem).unwrap();
    let fake_ca = FakeCa::new(authority, relay.visitor_addr).await;
    fake_ca.stall_first_order(false);

    // Block validation for `blocked.example.test` and issue a short-lived cert (3s remaining,
    // immediately renewal-due) for `short.example.test`; `steady.example.test` gets a normal 90d cert.
    fake_ca.set_host_blocked("blocked.example.test", true);
    fake_ca.set_host_cert_policy(
        "short.example.test",
        Some(CertPolicy::ValidityOffset {
            not_before_secs: -15,
            not_after_secs: 3,
        }),
    );

    let web_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let material = generate_control_mtls_material("assigned-acme-expiry");
    let input = json!({
        "relays": [format!("localhost:{}", relay.tunnel_addr.port())],
        "routing": {
            "policy": "assignment_only",
            "assignments": [
                {"hostname": "steady.example.test", "service": "web", "certificate_source": "acme"},
                {"hostname": "blocked.example.test", "service": "web", "certificate_source": "acme"},
                {"hostname": "short.example.test", "service": "web", "certificate_source": "acme"}
            ]
        }
    });
    let control = FakeControl::start(&material, &[(&identity_key.to_pem(), input)]).await;
    fs::write(
        dir.path().join("relay-control-ca.pem"),
        format!("{}{}", relay.cert_pem, material.ca_cert_pem),
    )
    .unwrap();
    write_private_dir(&dir.path().join("acme-state"));

    let config_path = dir.path().join("config.toml");
    fs::write(
        &config_path,
        format!(
            r#"control = "localhost:{}"
ca-file = "relay-control-ca.pem"
identity-key = "identity.key"

[acme]
directory = "{}"
directory-ca-file = "acme-ca.pem"
state-dir = "acme-state"

[[service]]
name = "web"
managed-hostnames = true
backend = "tcp://{}"
visitor-tls = "terminate"
"#,
            control.port,
            fake_ca.directory,
            web_backend.local_addr().unwrap(),
        ),
    )
    .unwrap();

    let endpoint = RunningEndpoint::start(&config_path).await;
    await_converged(&control, "rev-1").await;

    // 1. Both `steady.example.test` and `short.example.test` (v1) become ready; `blocked.example.test` stays unready.
    let (_sv, _sb, steady_der) = wait_for_tls_visit(
        relay.visitor_addr,
        "steady.example.test",
        &ca_pem,
        &web_backend,
    )
    .await;
    let (_v1, _b1, short_v1_der) = wait_for_tls_visit(
        relay.visitor_addr,
        "short.example.test",
        &ca_pem,
        &web_backend,
    )
    .await;

    // Immediately block renewal for `short.example.test` so v1 expires before replacement.
    fake_ca.set_host_blocked("short.example.test", true);

    timeout(STEP, async {
        while fake_ca.challenge_failures() == 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("blocked validation failure should be observed");
    assert_tls_fails(relay.visitor_addr, "blocked.example.test", &ca_pem).await;

    // 2. Wait until `short.example.test` v1 expires (> 3s): expired name must stay UNREADY,
    // while unaffected `steady.example.test` continues serving normally!
    timeout(Duration::from_secs(8), async {
        loop {
            if try_tls_visit(
                relay.visitor_addr,
                "short.example.test",
                &ca_pem,
                &web_backend,
            )
            .await
            .is_err()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("expired certificate must stop being served and stay unready");

    let (_sv2, _sb2, steady_der_2) = wait_for_tls_visit(
        relay.visitor_addr,
        "steady.example.test",
        &ca_pem,
        &web_backend,
    )
    .await;
    assert_eq!(steady_der_2, steady_der);

    // 3. Unblock `short.example.test` with a normal 90-day policy: renewal atomically installs v2.
    fake_ca.set_host_cert_policy("short.example.test", Some(CertPolicy::Normal));
    fake_ca.set_host_blocked("short.example.test", false);

    let (_v2, _b2, short_v2_der) = wait_for_tls_visit(
        relay.visitor_addr,
        "short.example.test",
        &ca_pem,
        &web_backend,
    )
    .await;
    assert_ne!(
        short_v2_der, short_v1_der,
        "renewal must install a fresh certificate"
    );

    endpoint.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_ca_replacements_are_rejected_and_preserve_last_valid_material() {
    let dir = tempfile::tempdir().unwrap();
    let identity_key = IdentityKey::generate().unwrap();
    let identity = identity_key.endpoint_identity();
    let key_path = dir.path().join("identity.key");
    fs::write(&key_path, identity_key.to_pem()).unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

    let relay = start_relay(&identity, &["*.example.test"]).await;
    let authority = Authority::new();
    let ca_pem = authority.pem.clone();
    fs::write(dir.path().join("acme-ca.pem"), &ca_pem).unwrap();
    let fake_ca = FakeCa::new(authority, relay.visitor_addr).await;
    fake_ca.stall_first_order(false);

    // First certificate per host is valid for 60s and immediately renewal-due; the second and all
    // subsequent orders for each host deterministically return that host's invalid replacement
    // policy right from `/finalize/` (no valid renewal race before switching policies).
    let v1_policy = CertPolicy::ValidityOffset {
        not_before_secs: -180,
        not_after_secs: 60,
    };

    let cases: [(&str, CertPolicy); 8] = [
        ("wrong-key.example.test", CertPolicy::WrongKey),
        ("injected-key.example.test", CertPolicy::InjectedPrivateKey),
        (
            "extra-san.example.test",
            CertPolicy::ExtraSan("extra.example.test".to_owned()),
        ),
        (
            "wildcard-san.example.test",
            CertPolicy::WildcardSan("*.example.test".to_owned()),
        ),
        (
            "expired-repl.example.test",
            CertPolicy::ValidityOffset {
                not_before_secs: -3600,
                not_after_secs: -60,
            },
        ),
        ("ca-leaf.example.test", CertPolicy::CaLeaf),
        ("client-eku.example.test", CertPolicy::ClientOnlyEku),
        ("untrusted.example.test", CertPolicy::UntrustedIssuer),
    ];
    for (host, bad_policy) in &cases {
        fake_ca.set_host_cert_policy_sequence(host, vec![v1_policy.clone(), bad_policy.clone()]);
    }

    let web_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let material = generate_control_mtls_material("assigned-acme-validation");
    let empty_input = json!({
        "relays": [format!("localhost:{}", relay.tunnel_addr.port())],
        "routing": {
            "policy": "assignment_only",
            "assignments": []
        }
    });
    let assignments: Vec<_> = cases
        .iter()
        .map(|(host, _)| json!({"hostname": host, "service": "web", "certificate_source": "acme"}))
        .collect();
    let granted_input = json!({
        "relays": [format!("localhost:{}", relay.tunnel_addr.port())],
        "routing": {
            "policy": "assignment_only",
            "assignments": assignments
        }
    });
    let control = FakeControl::start(&material, &[(&identity_key.to_pem(), empty_input)]).await;
    fs::write(
        dir.path().join("relay-control-ca.pem"),
        format!("{}{}", relay.cert_pem, material.ca_cert_pem),
    )
    .unwrap();
    write_private_dir(&dir.path().join("acme-state"));

    let config_path = dir.path().join("config.toml");
    fs::write(
        &config_path,
        format!(
            r#"control = "localhost:{}"
ca-file = "relay-control-ca.pem"
identity-key = "identity.key"

[acme]
directory = "{}"
directory-ca-file = "acme-ca.pem"
state-dir = "acme-state"

[[service]]
name = "web"
managed-hostnames = true
backend = "tcp://{}"
visitor-tls = "terminate"
"#,
            control.port,
            fake_ca.directory,
            web_backend.local_addr().unwrap(),
        ),
    )
    .unwrap();

    // Drive through EndpointInstancePrep so we can synchronize deterministically on
    // `certificate_statuses()` reporting each rejected replacement error after store_cert runs.
    let settings = load_endpoint_config(&config_path).unwrap();
    let instance = runewarp::EndpointInstancePrep::prepare(&settings)
        .await
        .unwrap();
    let settings_arc = Arc::new(settings.clone());
    let inst_for_factory = Arc::clone(&instance);
    let factory: runewarp::AddressWorkerFactory = Arc::new(move |relay_address, control| {
        let dial = Arc::new(runewarp::EndpointTunnelAttempt::new(
            Arc::clone(&settings_arc),
            Arc::clone(&inst_for_factory),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        ));
        Box::pin(async move {
            runewarp::run_address_worker(
                relay_address,
                control,
                dial,
                Arc::new(runewarp::SilentAddressWorkerHooks),
                runewarp::FixedBackoff(Duration::from_millis(50)),
            )
            .await
        })
    });
    let (mut controller, adapter) = runewarp::AddressController::for_managed(factory);
    let mut adapter = adapter.with_instance(&instance);
    let shutdown = controller.shutdown_handle();
    let ctrl_task = tokio::spawn(async move { controller.run().await });

    let control_cfg = settings.control.as_ref().unwrap();
    let mut session = runewarp::ManagedSession::new(
        control_cfg.address.clone(),
        runewarp::ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        runewarp::SessionMaterial {
            control_hostname: control_cfg.address.hostname().as_str().to_owned(),
            trust: control_cfg.trust.clone(),
            identity: runewarp::ControlRoleIdentityMaterial::endpoint(
                settings.identity_key.clone(),
            ),
        },
    )
    .unwrap();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let sess_task = tokio::spawn(async move {
        let _ = session
            .run(&mut adapter, |_| async {}, async move {
                let _ = stop_rx.await;
            })
            .await;
    });

    await_converged(&control, "rev-1").await;
    control.update_input(&identity, "rev-2", granted_input);
    await_revision(&control, "rev-2").await;

    // Confirm valid v1 cert is active on every hostname (only one valid cert can ever be issued
    // per host because the policy queue switches to the bad policy immediately after order 1).
    let mut v1_ders = std::collections::HashMap::new();
    for (host, _) in &cases {
        let (_v1, _b1, der) =
            wait_for_tls_visit(relay.visitor_addr, host, &ca_pem, &web_backend).await;
        v1_ders.insert((*host).to_owned(), der);
    }

    // Wait deterministically until EVERY hostname has downloaded its bad replacement AND
    // `GatedEndpointAcmeCache::store_cert` has finished rejecting it (recording `last_error`)
    // while keeping v1 ready!
    timeout(STEP, async {
        loop {
            let statuses = instance.certificate_statuses();
            let all_rejected = cases.iter().all(|(host, _)| {
                fake_ca.cert_downloads_for(host) >= 2
                    && statuses.iter().any(|s| {
                        s.public_hostname.to_string() == *host && s.ready && s.last_error.is_some()
                    })
            });
            if all_rejected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("every invalid-replacement hostname should reject its bad replacement in store_cert");

    // Verify every single invalid replacement class preserved its exact v1 cert over real SNI.
    for (host, bad_policy) in &cases {
        let (_v, _b, served_der) =
            wait_for_tls_visit(relay.visitor_addr, host, &ca_pem, &web_backend).await;
        assert_eq!(
            served_der, v1_ders[*host],
            "invalid replacement {bad_policy:?} on {host} must be rejected and preserve v1"
        );
    }

    // Restore valid normal 90-day issuance on one hostname -> atomic replacement swaps in v2
    // and clears `last_error`!
    let target = "wrong-key.example.test";
    fake_ca.set_host_cert_policy(target, Some(CertPolicy::Normal));
    let v2_der = timeout(STEP, async {
        loop {
            if let Ok((_v, _b, der)) =
                try_tls_visit(relay.visitor_addr, target, &ca_pem, &web_backend).await
                && der != v1_ders[target]
            {
                return der;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("valid replacement must atomically replace v1");
    assert_ne!(v2_der, v1_ders[target]);
    let target_status = instance
        .certificate_statuses()
        .into_iter()
        .find(|s| s.public_hostname.to_string() == target)
        .expect("target status should exist");
    assert!(target_status.ready);
    assert_eq!(target_status.last_error, None);

    let _ = stop_tx.send(());
    shutdown.request();
    let _ = timeout(STEP, sess_task).await;
    let _ = timeout(STEP, ctrl_task).await;
    instance.stop_acme().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renewal_failure_on_renewal_due_cached_cert_preserves_backoff_and_last_error() {
    let dir = tempfile::tempdir().unwrap();
    let identity_key = IdentityKey::generate().unwrap();
    let identity = identity_key.endpoint_identity();
    let key_path = dir.path().join("identity.key");
    fs::write(&key_path, identity_key.to_pem()).unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

    let relay = start_relay(&identity, &["*.example.test"]).await;
    let authority = Authority::new();
    let ca_pem = authority.pem.clone();
    fs::write(dir.path().join("acme-ca.pem"), &ca_pem).unwrap();
    let fake_ca = FakeCa::new(authority, relay.visitor_addr).await;
    fake_ca.stall_first_order(false);
    // Valid for 60s and immediately renewal-due (not_before = -180s).
    fake_ca.set_cert_policy(CertPolicy::ValidityOffset {
        not_before_secs: -180,
        not_after_secs: 60,
    });

    let web_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let material = generate_control_mtls_material("assigned-acme-backoff");
    let relay_addr = format!("localhost:{}", relay.tunnel_addr.port());
    let empty_input = json!({
        "relays": [relay_addr],
        "routing": {
            "policy": "assignment_only",
            "assignments": []
        }
    });
    let granted_input = json!({
        "relays": [format!("localhost:{}", relay.tunnel_addr.port())],
        "routing": {
            "policy": "assignment_only",
            "assignments": [
                {"hostname": "backoff.example.test", "service": "web", "certificate_source": "acme"}
            ]
        }
    });
    let control = FakeControl::start(&material, &[(&identity_key.to_pem(), empty_input)]).await;
    fs::write(
        dir.path().join("relay-control-ca.pem"),
        format!("{}{}", relay.cert_pem, material.ca_cert_pem),
    )
    .unwrap();
    write_private_dir(&dir.path().join("acme-state"));

    let config_path = dir.path().join("config.toml");
    fs::write(
        &config_path,
        format!(
            r#"control = "localhost:{}"
ca-file = "relay-control-ca.pem"
identity-key = "identity.key"

[acme]
directory = "{}"
directory-ca-file = "acme-ca.pem"
state-dir = "acme-state"

[[service]]
name = "web"
managed-hostnames = true
backend = "tcp://{}"
visitor-tls = "terminate"
"#,
            control.port,
            fake_ca.directory,
            web_backend.local_addr().unwrap(),
        ),
    )
    .unwrap();

    let settings = load_endpoint_config(&config_path).unwrap();
    let instance = runewarp::EndpointInstancePrep::prepare(&settings)
        .await
        .unwrap();
    let settings_arc = Arc::new(settings.clone());
    let inst_for_factory = Arc::clone(&instance);
    let factory: runewarp::AddressWorkerFactory = Arc::new(move |relay_address, control| {
        let dial = Arc::new(runewarp::EndpointTunnelAttempt::new(
            Arc::clone(&settings_arc),
            Arc::clone(&inst_for_factory),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        ));
        Box::pin(async move {
            runewarp::run_address_worker(
                relay_address,
                control,
                dial,
                Arc::new(runewarp::SilentAddressWorkerHooks),
                runewarp::FixedBackoff(Duration::from_millis(50)),
            )
            .await
        })
    });
    let (mut controller, adapter) = runewarp::AddressController::for_managed(factory);
    let mut adapter = adapter.with_instance(&instance);
    let shutdown = controller.shutdown_handle();
    let ctrl_task = tokio::spawn(async move { controller.run().await });

    let control_cfg = settings.control.as_ref().unwrap();
    let mut session = runewarp::ManagedSession::new(
        control_cfg.address.clone(),
        runewarp::ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        runewarp::SessionMaterial {
            control_hostname: control_cfg.address.hostname().as_str().to_owned(),
            trust: control_cfg.trust.clone(),
            identity: runewarp::ControlRoleIdentityMaterial::endpoint(
                settings.identity_key.clone(),
            ),
        },
    )
    .unwrap();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let sess_task = tokio::spawn(async move {
        let _ = session
            .run(&mut adapter, |_| async {}, async move {
                let _ = stop_rx.await;
            })
            .await;
    });

    await_converged(&control, "rev-1").await;
    control.update_input(&identity, "rev-2", granted_input);
    await_revision(&control, "rev-2").await;

    // Wait for v1 to install, then block renewals on this host.
    let _ = wait_for_tls_visit(
        relay.visitor_addr,
        "backoff.example.test",
        &ca_pem,
        &web_backend,
    )
    .await;
    fake_ca.set_host_blocked("backoff.example.test", true);

    // Wait until the Endpoint observes and records the first renewal failure error, then snapshot
    // the active valid certificate DER (which must remain preserved across all failed retries).
    let first_failure_orders = timeout(STEP, async {
        loop {
            if let Some(status) = instance
                .certificate_statuses()
                .into_iter()
                .find(|s| s.public_hostname.to_string() == "backoff.example.test")
                && status.last_error.is_some()
            {
                return fake_ca.orders();
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("first renewal failure should be recorded in local certificate diagnostics");
    let (_v_before, _b_before, preserved_der) = wait_for_tls_visit(
        relay.visitor_addr,
        "backoff.example.test",
        &ca_pem,
        &web_backend,
    )
    .await;

    // Measure the exact interval between retry order N+1 and retry order N+2 while asserting
    // `last_error` never clears across same-cert cache reloads. Each blocked order spends 1s in
    // `rustls-acme::authorize` before failing, so retry N+1 -> retry N+2 is ~2.0s if backoff resets
    // to 1s on `DeployedCachedCert` vs ~3.0s (1s auth poll + 2s doubled backoff) with the fix.
    let mut retry1_started: Option<std::time::Instant> = None;
    let retry2_started = timeout(STEP, async {
        loop {
            let orders = fake_ca.orders();
            if retry1_started.is_none() && orders > first_failure_orders {
                retry1_started = Some(std::time::Instant::now());
            }
            if orders >= first_failure_orders + 2 {
                return std::time::Instant::now();
            }
            let status = instance
                .certificate_statuses()
                .into_iter()
                .find(|s| s.public_hostname.to_string() == "backoff.example.test")
                .expect("backoff.example.test status must exist");
            assert!(
                status.ready,
                "valid cert must remain ready during renewal failure"
            );
            assert!(
                status.last_error.is_some(),
                "last_error must remain populated across same-cert cache reloads during renewal failure"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("two consecutive renewal retries should occur");
    let retry_gap = retry2_started.duration_since(retry1_started.expect("retry 1 started"));
    assert!(
        retry_gap >= Duration::from_millis(2500),
        "exponential backoff (1s authorize poll + 2s doubled sleep = ~3s) must not reset to 1s (~2s); retry_gap={retry_gap:?}"
    );

    // Last valid cert still serves uninterrupted.
    let (_v2, _b2, still_valid) = wait_for_tls_visit(
        relay.visitor_addr,
        "backoff.example.test",
        &ca_pem,
        &web_backend,
    )
    .await;
    assert_eq!(still_valid, preserved_der);

    let _ = stop_tx.send(());
    shutdown.request();
    let _ = timeout(STEP, sess_task).await;
    let _ = timeout(STEP, ctrl_task).await;
    instance.stop_acme().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authority_loss_removes_challenge_immediately_and_fences_in_flight_work() {
    let dir = tempfile::tempdir().unwrap();
    let identity_key = IdentityKey::generate().unwrap();
    let identity = identity_key.endpoint_identity();
    let key_path = dir.path().join("identity.key");
    fs::write(&key_path, identity_key.to_pem()).unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

    let relay = start_relay(&identity, &["*.example.test"]).await;
    let authority = Authority::new();
    let ca_pem = authority.pem.clone();
    fs::write(dir.path().join("acme-ca.pem"), &ca_pem).unwrap();
    let fake_ca = FakeCa::new(authority, relay.visitor_addr).await;
    fake_ca.stall_first_order(false);

    let web_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web2_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let material = generate_control_mtls_material("assigned-acme-authority");
    let relay_addr = format!("localhost:{}", relay.tunnel_addr.port());
    let initial_input = json!({
        "relays": [relay_addr],
        "routing": {
            "policy": "assignment_only",
            "assignments": [
                {"hostname": "steady.example.test", "service": "web", "certificate_source": "acme"}
            ]
        }
    });
    let control = FakeControl::start(&material, &[(&identity_key.to_pem(), initial_input)]).await;
    fs::write(
        dir.path().join("relay-control-ca.pem"),
        format!("{}{}", relay.cert_pem, material.ca_cert_pem),
    )
    .unwrap();
    write_private_dir(&dir.path().join("acme-state"));

    let config_path = dir.path().join("config.toml");
    let base_config = format!(
        r#"control = "localhost:{}"
ca-file = "relay-control-ca.pem"
identity-key = "identity.key"

[acme]
directory = "{}"
directory-ca-file = "acme-ca.pem"
state-dir = "acme-state"
"#,
        control.port, fake_ca.directory
    );
    let services_config = format!(
        r#"{base_config}
[[service]]
name = "web"
managed-hostnames = true
backend = "tcp://{}"
visitor-tls = "terminate"

[[service]]
name = "web2"
managed-hostnames = true
backend = "tcp://{}"
visitor-tls = "terminate"
"#,
        web_backend.local_addr().unwrap(),
        web2_backend.local_addr().unwrap(),
    );
    fs::write(&config_path, &services_config).unwrap();

    let endpoint = RunningEndpoint::start(&config_path).await;
    await_converged(&control, "rev-1").await;

    // 1. Issue valid cert for `steady.example.test` first.
    let (_sv, _sb, steady_der) = wait_for_tls_visit(
        relay.visitor_addr,
        "steady.example.test",
        &ca_pem,
        &web_backend,
    )
    .await;

    // 2. Live TLS-ALPN-01 challenge removal + mid-finalize fencing on hosting session disconnect:
    // 2a. Pause `chal-disc.example.test` inside `/challenge/` while live challenge_data is active,
    // observe `acme-tls/1` succeeding BEFORE disconnect, then disconnect Control -> challenge stops
    // immediately while already-installed `steady.example.test` keeps serving ordinary TLS!
    let (chal_disc_arrived, chal_disc_release) =
        fake_ca.arm_challenge_barrier_for("chal-disc.example.test");
    let (fin_disc_arrived, fin_disc_release) =
        fake_ca.arm_finalize_barrier_for("pending.example.test");
    control.update_input(
        &identity,
        "rev-2",
        json!({
            "relays": [format!("localhost:{}", relay.tunnel_addr.port())],
            "routing": {
                "policy": "assignment_only",
                "assignments": [
                    {"hostname": "steady.example.test", "service": "web", "certificate_source": "acme"},
                    {"hostname": "chal-disc.example.test", "service": "web", "certificate_source": "acme"},
                    {"hostname": "pending.example.test", "service": "web", "certificate_source": "acme"}
                ]
            }
        }),
    );
    assert_eq!(
        timeout(STEP, chal_disc_arrived).await.unwrap().unwrap(),
        "chal-disc.example.test"
    );
    assert_eq!(
        timeout(STEP, fin_disc_arrived).await.unwrap().unwrap(),
        "pending.example.test"
    );
    assert!(
        observe_acme_challenge_for(relay.visitor_addr, "chal-disc.example.test")
            .await
            .is_ok(),
        "live TLS-ALPN-01 challenge must be active before hosting session disconnect"
    );

    // Drop hosting session and keep Control refusing reconnects.
    control.set_reject_connects(true);
    control.disconnect_all();
    timeout(STEP, async {
        while control.has_live_hosting_session(&identity) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("hosting session must disconnect");
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Temporary TLS-ALPN-01 challenge handling must be removed immediately on disconnect.
    assert!(
        observe_acme_challenge_for(relay.visitor_addr, "chal-disc.example.test")
            .await
            .is_err(),
        "live TLS-ALPN-01 challenge handling must stop immediately on hosting session disconnect"
    );
    let _ = chal_disc_release.send(());

    // Release the paused finalize response -> must be fenced and never install!
    let _ = fin_disc_release.send(());
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_tls_fails(relay.visitor_addr, "pending.example.test", &ca_pem).await;

    // Already-installed valid `steady.example.test` still serves ordinary Visitor TLS during Control loss.
    let (_sv2, _sb2, steady_der_2) = wait_for_tls_visit(
        relay.visitor_addr,
        "steady.example.test",
        &ca_pem,
        &web_backend,
    )
    .await;
    assert_eq!(steady_der_2, steady_der);

    // Re-allow Control reconnect -> `pending.example.test` completes cleanly under the new session!
    control.set_reject_connects(false);
    let (_pv, _pb, _) = wait_for_tls_visit(
        relay.visitor_addr,
        "pending.example.test",
        &ca_pem,
        &web_backend,
    )
    .await;

    // 3. Withdrawal (live challenge removal + mid-finalize fencing) + identical regrant fencing:
    let (chal_wd_arrived, chal_wd_release) =
        fake_ca.arm_challenge_barrier_for("chal-withdraw.example.test");
    let (regrant_arrived, regrant_release) =
        fake_ca.arm_finalize_barrier_for("regrant.example.test");
    control.update_input(
        &identity,
        "rev-3",
        json!({
            "relays": [format!("localhost:{}", relay.tunnel_addr.port())],
            "routing": {
                "policy": "assignment_only",
                "assignments": [
                    {"hostname": "steady.example.test", "service": "web", "certificate_source": "acme"},
                    {"hostname": "chal-withdraw.example.test", "service": "web", "certificate_source": "acme"},
                    {"hostname": "regrant.example.test", "service": "web", "certificate_source": "acme"}
                ]
            }
        }),
    );
    assert_eq!(
        timeout(STEP, chal_wd_arrived).await.unwrap().unwrap(),
        "chal-withdraw.example.test"
    );
    assert_eq!(
        timeout(STEP, regrant_arrived).await.unwrap().unwrap(),
        "regrant.example.test"
    );
    assert!(
        observe_acme_challenge_for(relay.visitor_addr, "chal-withdraw.example.test")
            .await
            .is_ok(),
        "live TLS-ALPN-01 challenge must be active before hostname withdrawal"
    );

    // Withdraw `chal-withdraw.example.test` and `regrant.example.test`.
    control.update_input(
        &identity,
        "rev-4",
        json!({
            "relays": [format!("localhost:{}", relay.tunnel_addr.port())],
            "routing": {
                "policy": "assignment_only",
                "assignments": [
                    {"hostname": "steady.example.test", "service": "web", "certificate_source": "acme"}
                ]
            }
        }),
    );
    await_revision(&control, "rev-4").await;
    assert!(
        observe_acme_challenge_for(relay.visitor_addr, "chal-withdraw.example.test")
            .await
            .is_err(),
        "live challenge handling must stop immediately on hostname withdrawal"
    );
    let _ = chal_wd_release.send(());
    let _ = regrant_release.send(());
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_tls_fails(relay.visitor_addr, "regrant.example.test", &ca_pem).await;

    // Identical regrant succeeds cleanly.
    control.update_input(
        &identity,
        "rev-5",
        json!({
            "relays": [format!("localhost:{}", relay.tunnel_addr.port())],
            "routing": {
                "policy": "assignment_only",
                "assignments": [
                    {"hostname": "steady.example.test", "service": "web", "certificate_source": "acme"},
                    {"hostname": "regrant.example.test", "service": "web", "certificate_source": "acme"}
                ]
            }
        }),
    );
    let (_rv, _rb, _) = wait_for_tls_visit(
        relay.visitor_addr,
        "regrant.example.test",
        &ca_pem,
        &web_backend,
    )
    .await;

    // 4. In-flight target-change fencing: pause fresh uncached `move-fence.example.test` on `web`
    // at `/finalize`, move it to `web2`, release old finalize (fenced), and verify fresh grant
    // issues and routes cleanly to `web2` (never `web`).
    let (move_arrived, move_release) = fake_ca.arm_finalize_barrier_for("move-fence.example.test");
    control.update_input(
        &identity,
        "rev-6",
        json!({
            "relays": [format!("localhost:{}", relay.tunnel_addr.port())],
            "routing": {
                "policy": "assignment_only",
                "assignments": [
                    {"hostname": "steady.example.test", "service": "web", "certificate_source": "acme"},
                    {"hostname": "regrant.example.test", "service": "web2", "certificate_source": "acme"},
                    {"hostname": "move-fence.example.test", "service": "web", "certificate_source": "acme"}
                ]
            }
        }),
    );
    assert_eq!(
        timeout(STEP, move_arrived).await.unwrap().unwrap(),
        "move-fence.example.test"
    );
    control.update_input(
        &identity,
        "rev-7",
        json!({
            "relays": [format!("localhost:{}", relay.tunnel_addr.port())],
            "routing": {
                "policy": "assignment_only",
                "assignments": [
                    {"hostname": "steady.example.test", "service": "web", "certificate_source": "acme"},
                    {"hostname": "regrant.example.test", "service": "web2", "certificate_source": "acme"},
                    {"hostname": "move-fence.example.test", "service": "web2", "certificate_source": "acme"}
                ]
            }
        }),
    );
    await_revision(&control, "rev-7").await;
    let _ = move_release.send(());
    let (_mv, _mb, _) = wait_for_tls_visit(
        relay.visitor_addr,
        "move-fence.example.test",
        &ca_pem,
        &web2_backend,
    )
    .await;
    let (_rv2, _rb2, _) = wait_for_tls_visit(
        relay.visitor_addr,
        "regrant.example.test",
        &ca_pem,
        &web2_backend,
    )
    .await;

    // 5. Service removal via SIGHUP: hold a LIVE challenge on `web` (`chal-remove.example.test`),
    // observe it succeeding, remove `web` (keep `web2`) -> active `steady.example.test` stream
    // closes immediately, live challenge stops immediately, while `regrant.example.test` on `web2`
    // continues uninterrupted!
    let (chal_rm_arrived, chal_rm_release) =
        fake_ca.arm_challenge_barrier_for("chal-remove.example.test");
    control.update_input(
        &identity,
        "rev-8",
        json!({
            "relays": [format!("localhost:{}", relay.tunnel_addr.port())],
            "routing": {
                "policy": "assignment_only",
                "assignments": [
                    {"hostname": "steady.example.test", "service": "web", "certificate_source": "acme"},
                    {"hostname": "chal-remove.example.test", "service": "web", "certificate_source": "acme"},
                    {"hostname": "regrant.example.test", "service": "web2", "certificate_source": "acme"}
                ]
            }
        }),
    );
    assert_eq!(
        timeout(STEP, chal_rm_arrived).await.unwrap().unwrap(),
        "chal-remove.example.test"
    );
    assert!(
        observe_acme_challenge_for(relay.visitor_addr, "chal-remove.example.test")
            .await
            .is_ok(),
        "live TLS-ALPN-01 challenge must be active before Service removal"
    );

    let (_steady_v, mut steady_b, _) = wait_for_tls_visit(
        relay.visitor_addr,
        "steady.example.test",
        &ca_pem,
        &web_backend,
    )
    .await;
    fs::write(
        &config_path,
        format!(
            r#"{base_config}
[[service]]
name = "web2"
managed-hostnames = true
backend = "tcp://{}"
visitor-tls = "terminate"
"#,
            web2_backend.local_addr().unwrap(),
        ),
    )
    .unwrap();
    endpoint.reload_trigger.request();
    let err = timeout(STEP, steady_b.read_u8())
        .await
        .expect("active terminated stream must close on Service removal")
        .unwrap_err();
    assert!(
        matches!(
            err.kind(),
            io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
        ),
        "{err}"
    );
    assert_tls_fails(relay.visitor_addr, "steady.example.test", &ca_pem).await;
    assert!(
        observe_acme_challenge_for(relay.visitor_addr, "chal-remove.example.test")
            .await
            .is_err(),
        "live challenge handling must stop immediately on Service removal"
    );
    let _ = chal_rm_release.send(());

    // Unaffected `regrant.example.test` on `web2` keeps working!
    let (_regrant_v, mut regrant_b, _) = wait_for_tls_visit(
        relay.visitor_addr,
        "regrant.example.test",
        &ca_pem,
        &web2_backend,
    )
    .await;

    // 6. Service opt-out via SIGHUP switching `web2` from Terminate -> Passthrough:
    // hold a LIVE challenge on `web2` (`chal-optout.example.test`), observe it succeeding,
    // switch `web2` to passthrough -> active terminated stream closes immediately and live
    // TLS-ALPN-01 challenge handling stops immediately.
    let (chal_opt_arrived, chal_opt_release) =
        fake_ca.arm_challenge_barrier_for("chal-optout.example.test");
    control.update_input(
        &identity,
        "rev-9",
        json!({
            "relays": [format!("localhost:{}", relay.tunnel_addr.port())],
            "routing": {
                "policy": "assignment_only",
                "assignments": [
                    {"hostname": "regrant.example.test", "service": "web2", "certificate_source": "acme"},
                    {"hostname": "chal-optout.example.test", "service": "web2", "certificate_source": "acme"}
                ]
            }
        }),
    );
    assert_eq!(
        timeout(STEP, chal_opt_arrived).await.unwrap().unwrap(),
        "chal-optout.example.test"
    );
    assert!(
        observe_acme_challenge_for(relay.visitor_addr, "chal-optout.example.test")
            .await
            .is_ok(),
        "live TLS-ALPN-01 challenge must be active before Terminate -> Passthrough opt-out"
    );

    fs::write(
        &config_path,
        format!(
            r#"{base_config}
[[service]]
name = "web2"
managed-hostnames = true
backend = "tcp://{}"
"#,
            web2_backend.local_addr().unwrap(),
        ),
    )
    .unwrap();
    endpoint.reload_trigger.request();
    let err = timeout(STEP, regrant_b.read_u8())
        .await
        .expect("active terminated stream must close on Terminate -> Passthrough opt-out")
        .unwrap_err();
    assert!(
        matches!(
            err.kind(),
            io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
        ),
        "{err}"
    );
    assert!(
        observe_acme_challenge_for(relay.visitor_addr, "chal-optout.example.test")
            .await
            .is_err(),
        "live challenge handling must stop immediately on Terminate -> Passthrough opt-out"
    );
    let _ = chal_opt_release.send(());

    endpoint.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn in_flight_acme_attempt_is_fenced_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let identity_key = IdentityKey::generate().unwrap();
    let identity = identity_key.endpoint_identity();
    let key_path = dir.path().join("identity.key");
    fs::write(&key_path, identity_key.to_pem()).unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

    let relay = start_relay(&identity, &["*.example.test"]).await;
    let authority = Authority::new();
    let ca_pem = authority.pem.clone();
    fs::write(dir.path().join("acme-ca.pem"), &ca_pem).unwrap();
    let fake_ca = FakeCa::new(authority, relay.visitor_addr).await;
    fake_ca.stall_first_order(false);

    let web_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let material = generate_control_mtls_material("assigned-acme-restart-fence");
    let relay_addr = format!("localhost:{}", relay.tunnel_addr.port());
    let empty_input = json!({
        "relays": [relay_addr],
        "routing": {
            "policy": "assignment_only",
            "assignments": []
        }
    });
    let granted_input = json!({
        "relays": [format!("localhost:{}", relay.tunnel_addr.port())],
        "routing": {
            "policy": "assignment_only",
            "assignments": [
                {"hostname": "restart-fence.example.test", "service": "web", "certificate_source": "acme"}
            ]
        }
    });
    let control =
        FakeControl::start(&material, &[(&identity_key.to_pem(), empty_input.clone())]).await;
    fs::write(
        dir.path().join("relay-control-ca.pem"),
        format!("{}{}", relay.cert_pem, material.ca_cert_pem),
    )
    .unwrap();
    let cache_dir = dir.path().join("acme-state");
    write_private_dir(&cache_dir);

    let config_path = dir.path().join("config.toml");
    fs::write(
        &config_path,
        format!(
            r#"control = "localhost:{}"
ca-file = "relay-control-ca.pem"
identity-key = "identity.key"

[acme]
directory = "{}"
directory-ca-file = "acme-ca.pem"
state-dir = "acme-state"

[[service]]
name = "web"
managed-hostnames = true
backend = "tcp://{}"
visitor-tls = "terminate"
"#,
            control.port,
            fake_ca.directory,
            web_backend.local_addr().unwrap(),
        ),
    )
    .unwrap();

    // Pause `restart-fence.example.test` at `/finalize` on process 1.
    let endpoint_1 = RunningEndpoint::start(&config_path).await;
    await_converged(&control, "rev-1").await;
    let (arrived_rx, release_tx) = fake_ca.arm_finalize_barrier_for("restart-fence.example.test");
    control.update_input(&identity, "rev-2", granted_input.clone());
    assert_eq!(
        timeout(STEP, arrived_rx).await.unwrap().unwrap(),
        "restart-fence.example.test"
    );

    // Stop process 1 while `/finalize` is in flight, withdraw the name on Control, and release
    // the stale `/finalize` response.
    endpoint_1.stop().await;
    control.update_input(&identity, "rev-3", empty_input);
    let _ = release_tx.send(());
    tokio::time::sleep(Duration::from_millis(200)).await;

    // The fenced attempt must NOT have persisted a cached certificate file to `acme-state`.
    let cached_certs: Vec<_> = fs::read_dir(&cache_dir)
        .unwrap()
        .filter_map(|entry| {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            name.starts_with("cached_cert_").then_some(name)
        })
        .collect();
    assert!(
        cached_certs.is_empty(),
        "fenced pre-restart ACME attempt must not persist cached_cert files: {cached_certs:?}"
    );

    // Restart as process 2 with the name withdrawn -> stays refused.
    timeout(STEP, async {
        while control.has_live_hosting_session(&identity) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("old hosting session should clear before restart");

    let endpoint_2 = RunningEndpoint::start(&config_path).await;
    await_converged(&control, "rev-3").await;
    assert_tls_fails(relay.visitor_addr, "restart-fence.example.test", &ca_pem).await;

    // Regranting on process 2 issues cleanly and serves traffic.
    control.update_input(&identity, "rev-4", granted_input);
    let (_v, _b, _) = wait_for_tls_visit(
        relay.visitor_addr,
        "restart-fence.example.test",
        &ca_pem,
        &web_backend,
    )
    .await;

    endpoint_2.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reuses_valid_authorized_cached_material_across_regrant_and_restart() {
    let dir = tempfile::tempdir().unwrap();
    let identity_key = IdentityKey::generate().unwrap();
    let identity = identity_key.endpoint_identity();
    let key_path = dir.path().join("identity.key");
    fs::write(&key_path, identity_key.to_pem()).unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

    let relay = start_relay(&identity, &["*.example.test"]).await;
    let authority = Authority::new();
    let ca_pem = authority.pem.clone();
    fs::write(dir.path().join("acme-ca.pem"), &ca_pem).unwrap();
    let fake_ca = FakeCa::new(authority, relay.visitor_addr).await;
    fake_ca.stall_first_order(false);

    let web_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let material = generate_control_mtls_material("assigned-acme-reuse");
    let granted_input = json!({
        "relays": [format!("localhost:{}", relay.tunnel_addr.port())],
        "routing": {
            "policy": "assignment_only",
            "assignments": [
                {"hostname": "cached.example.test", "service": "web", "certificate_source": "acme"}
            ]
        }
    });
    let withdrawn_input = json!({
        "relays": [format!("localhost:{}", relay.tunnel_addr.port())],
        "routing": {
            "policy": "assignment_only",
            "assignments": []
        }
    });
    let control = FakeControl::start(
        &material,
        &[(&identity_key.to_pem(), withdrawn_input.clone())],
    )
    .await;
    fs::write(
        dir.path().join("relay-control-ca.pem"),
        format!("{}{}", relay.cert_pem, material.ca_cert_pem),
    )
    .unwrap();
    write_private_dir(&dir.path().join("acme-state"));

    let config_path = dir.path().join("config.toml");
    fs::write(
        &config_path,
        format!(
            r#"control = "localhost:{}"
ca-file = "relay-control-ca.pem"
identity-key = "identity.key"

[acme]
directory = "{}"
directory-ca-file = "acme-ca.pem"
state-dir = "acme-state"

[[service]]
name = "web"
managed-hostnames = true
backend = "tcp://{}"
visitor-tls = "terminate"
"#,
            control.port,
            fake_ca.directory,
            web_backend.local_addr().unwrap(),
        ),
    )
    .unwrap();

    // 1. Converge Relay link first, then grant `cached.example.test` -> first issuance places strictly one order.
    let endpoint_1 = RunningEndpoint::start(&config_path).await;
    await_converged(&control, "rev-1").await;
    control.update_input(&identity, "rev-2", granted_input.clone());
    await_revision(&control, "rev-2").await;
    let (_v1, _b1, first_der) = wait_for_tls_visit(
        relay.visitor_addr,
        "cached.example.test",
        &ca_pem,
        &web_backend,
    )
    .await;
    assert_eq!(fake_ca.orders(), 1, "first issuance should place one order");

    // 2. Identical regrant reuses the valid cached certificate without re-issuing.
    control.update_input(&identity, "rev-3", withdrawn_input);
    await_revision(&control, "rev-3").await;
    assert_tls_fails(relay.visitor_addr, "cached.example.test", &ca_pem).await;

    control.update_input(&identity, "rev-4", granted_input);
    await_revision(&control, "rev-4").await;
    let (_v2, _b2, regrant_der) = wait_for_tls_visit(
        relay.visitor_addr,
        "cached.example.test",
        &ca_pem,
        &web_backend,
    )
    .await;
    assert_eq!(regrant_der, first_der, "regrant must reuse cached cert");
    assert_eq!(
        fake_ca.orders(),
        1,
        "regrant must reuse valid cached cert without unnecessary re-issuance"
    );

    // 3. Process restart reuses the valid cached certificate without re-issuing.
    endpoint_1.stop().await;
    timeout(STEP, async {
        while control.has_live_hosting_session(&identity) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("old hosting session should clear before restart");

    let endpoint_2 = RunningEndpoint::start(&config_path).await;
    let (_v3, _b3, restart_der) = wait_for_tls_visit(
        relay.visitor_addr,
        "cached.example.test",
        &ca_pem,
        &web_backend,
    )
    .await;
    assert_eq!(restart_der, first_der, "restart must reuse cached cert");
    assert_eq!(
        fake_ca.orders(),
        1,
        "restart must reuse valid cached cert without unnecessary re-issuance"
    );

    // 4. Expired cached material on restart stays unready while CA is blocked, then is replaced once unblocked.
    endpoint_2.stop().await;
    timeout(STEP, async {
        while control.has_live_hosting_session(&identity) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("hosting session should clear before expired-cache restart");

    // Overwrite cached cert with an expired cert signed by the same test CA.
    let expired_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut expired_params = rcgen::CertificateParams::default();
    expired_params.distinguished_name = rcgen::DistinguishedName::new();
    expired_params.subject_alt_names = vec![rcgen::SanType::DnsName(
        "cached.example.test".try_into().unwrap(),
    )];
    expired_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    expired_params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(10);
    expired_params.not_after = time::OffsetDateTime::now_utc() - time::Duration::minutes(5);
    let expired_pem = format!(
        "{}\n{}",
        expired_key.serialize_pem(),
        fake_ca.sign_leaf(&expired_key, expired_params)
    );
    let cache_dir = dir.path().join("acme-state");
    let mut replaced_cache_files = 0usize;
    for entry in fs::read_dir(&cache_dir).unwrap() {
        let path = entry.unwrap().path();
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("cached_cert_"))
        {
            fs::write(&path, &expired_pem).unwrap();
            replaced_cache_files += 1;
        }
    }
    assert_eq!(
        replaced_cache_files, 1,
        "expected exactly one cached cert file in acme-state"
    );

    fake_ca.set_host_blocked("cached.example.test", true);
    let endpoint_3 = RunningEndpoint::start(&config_path).await;
    await_converged(&control, "rev-4").await;
    assert_tls_fails(relay.visitor_addr, "cached.example.test", &ca_pem).await;

    fake_ca.set_host_blocked("cached.example.test", false);
    let (_v4, _b4, refreshed_der) = wait_for_tls_visit(
        relay.visitor_addr,
        "cached.example.test",
        &ca_pem,
        &web_backend,
    )
    .await;
    assert_ne!(refreshed_der, first_der);
    assert!(fake_ca.orders() >= 2);

    endpoint_3.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_diagnostics_report_source_expiry_and_errors_separately_from_routing() {
    let dir = tempfile::tempdir().unwrap();
    let identity_key = IdentityKey::generate().unwrap();
    let identity = identity_key.endpoint_identity();
    let key_path = dir.path().join("identity.key");
    fs::write(&key_path, identity_key.to_pem()).unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

    let relay = start_relay(&identity, &["*.example.test"]).await;
    let authority = Authority::new();
    let ca_pem = authority.pem.clone();
    fs::write(dir.path().join("acme-ca.pem"), &ca_pem).unwrap();
    let fake_ca = FakeCa::new(authority, relay.visitor_addr).await;
    fake_ca.stall_first_order(false);
    fake_ca.set_host_blocked("blocked.example.test", true);

    let web_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (supplied_pem, _) = write_supplied_cert(dir.path(), "sup", &["sup.example.test"]);
    let _ = supplied_pem;

    let material = generate_control_mtls_material("assigned-acme-diag");
    let input = json!({
        "relays": [format!("localhost:{}", relay.tunnel_addr.port())],
        "routing": {
            "policy": "assignment_only",
            "assignments": [
                {"hostname": "good.example.test", "service": "web", "certificate_source": "acme"},
                {"hostname": "blocked.example.test", "service": "web", "certificate_source": "acme"},
                {"hostname": "sup.example.test", "service": "sup-svc", "certificate_source": "supplied"}
            ]
        }
    });
    let control = FakeControl::start(&material, &[(&identity_key.to_pem(), input)]).await;
    fs::write(
        dir.path().join("relay-control-ca.pem"),
        format!("{}{}", relay.cert_pem, material.ca_cert_pem),
    )
    .unwrap();
    write_private_dir(&dir.path().join("acme-state"));

    let config_path = dir.path().join("config.toml");
    fs::write(
        &config_path,
        format!(
            r#"control = "localhost:{}"
ca-file = "relay-control-ca.pem"
identity-key = "identity.key"

[acme]
directory = "{}"
directory-ca-file = "acme-ca.pem"
state-dir = "acme-state"

[[service]]
name = "web"
managed-hostnames = true
backend = "tcp://{}"
visitor-tls = "terminate"

[[service]]
name = "sup-svc"
managed-hostnames = true
backend = "tcp://{}"
visitor-tls = "terminate"
cert-file = "sup.crt"
key-file = "sup.key"
"#,
            control.port,
            fake_ca.directory,
            web_backend.local_addr().unwrap(),
            web_backend.local_addr().unwrap(),
        ),
    )
    .unwrap();

    // Drive through EndpointInstancePrep + AddressController + ManagedSession so we can inspect
    // `instance.certificate_statuses()` directly alongside live traffic and Managed state reports.
    let settings = load_endpoint_config(&config_path).unwrap();
    let instance = runewarp::EndpointInstancePrep::prepare(&settings)
        .await
        .unwrap();
    let settings_arc = Arc::new(settings.clone());
    let inst_for_factory = Arc::clone(&instance);
    let factory: runewarp::AddressWorkerFactory = Arc::new(move |relay_address, control| {
        let dial = Arc::new(runewarp::EndpointTunnelAttempt::new(
            Arc::clone(&settings_arc),
            Arc::clone(&inst_for_factory),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        ));
        Box::pin(async move {
            runewarp::run_address_worker(
                relay_address,
                control,
                dial,
                Arc::new(runewarp::SilentAddressWorkerHooks),
                runewarp::FixedBackoff(Duration::from_millis(50)),
            )
            .await
        })
    });
    let (mut controller, adapter) = runewarp::AddressController::for_managed(factory);
    let mut adapter = adapter.with_instance(&instance);
    let shutdown = controller.shutdown_handle();
    let ctrl_task = tokio::spawn(async move { controller.run().await });

    let control_cfg = settings.control.as_ref().unwrap();
    let mut session = runewarp::ManagedSession::new(
        control_cfg.address.clone(),
        runewarp::ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        runewarp::SessionMaterial {
            control_hostname: control_cfg.address.hostname().as_str().to_owned(),
            trust: control_cfg.trust.clone(),
            identity: runewarp::ControlRoleIdentityMaterial::endpoint(
                settings.identity_key.clone(),
            ),
        },
    )
    .unwrap();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let sess_task = tokio::spawn(async move {
        let _ = session
            .run(&mut adapter, |_| async {}, async move {
                let _ = stop_rx.await;
            })
            .await;
    });

    await_converged(&control, "rev-1").await;
    let _ = wait_for_tls_visit(
        relay.visitor_addr,
        "good.example.test",
        &ca_pem,
        &web_backend,
    )
    .await;

    // Wait until blocked.example.test records a local certificate error.
    let statuses = timeout(STEP, async {
        loop {
            let statuses = instance.certificate_statuses();
            if statuses.iter().any(|s| {
                s.public_hostname.to_string() == "blocked.example.test" && s.last_error.is_some()
            }) {
                return statuses;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("blocked hostname must report local certificate error");

    let by_name = |name: &str| {
        statuses
            .iter()
            .find(|s| s.public_hostname.to_string() == name)
            .cloned()
            .unwrap_or_else(|| panic!("missing status for {name}: {statuses:?}"))
    };
    let good = by_name("good.example.test");
    assert_eq!(good.source, LocalCertificateSource::Acme);
    assert!(good.ready);
    assert!(good.expires_at.is_some());
    assert!(!good.expired);
    assert!(good.last_error.is_none());

    let blocked = by_name("blocked.example.test");
    assert_eq!(blocked.source, LocalCertificateSource::Acme);
    assert!(!blocked.ready);
    assert!(blocked.expires_at.is_none());
    assert!(blocked.last_error.is_some());

    let sup = by_name("sup.example.test");
    assert_eq!(sup.source, LocalCertificateSource::Supplied);
    assert!(sup.ready);
    assert!(sup.expires_at.is_some());
    assert!(sup.last_error.is_none());

    // Managed state documents sent to Control remain routing/inventory only (no certificate status
    // or external reachability claims leaked into the Managed state wire format).
    for report in control.reports() {
        assert!(report.state.get("certificates").is_none());
    }

    let _ = stop_tx.send(());
    shutdown.request();
    let _ = timeout(STEP, sess_task).await;
    let _ = timeout(STEP, ctrl_task).await;
    instance.stop_acme().await;
}
