//! Black-box integration tests for running an enrolled Endpoint with explicit protected
//! credentials (`installation-binding` + `identity-key`), offline boot waiting, journal state
//! differentiation, restart preservation, fail-closed key handling, concurrent callers, and
//! independent Static operation without a human credential.

#![cfg(unix)]

use std::error::Error;
use std::fs;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType};
use runewarp::cloud::{
    INSTALLATION_LOCK_FILENAME, INSTALLATION_SCHEMA_VERSION, InstallationBinding, InstallationStore,
};
use runewarp::{
    ControlAddress, EndpointIdentity, IdentityKey, PreparedRelay, RelayHostname, RelayRuntimeArgs,
    generate_self_signed_relay_certificate, init_identity_key, resolve_relay_config_from_cli,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::TlsAcceptor;

fn hybrid_provider() -> rustls::crypto::CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    provider
}

fn build_control_tls_materials(
    control_host: &str,
) -> Result<(String, Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), Box<dyn Error>> {
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Runewarp Service Test CA");
    let ca_key = KeyPair::generate()?;
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

    let mut leaf_params = CertificateParams::new(Vec::<String>::new())?;
    leaf_params
        .subject_alt_names
        .push(SanType::DnsName(control_host.try_into()?));
    let leaf_key = KeyPair::generate()?;
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_issuer)?;

    Ok((
        ca_cert.pem(),
        vec![leaf_cert.der().clone(), ca_cert.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    ))
}

#[derive(Debug, Clone, Default)]
struct ControlObservation {
    roles_seen: Vec<String>,
    identities_seen: Vec<String>,
    events_opens: usize,
    state_puts: usize,
    saw_authorization_header: bool,
    active_hosting_sessions: usize,
    active_caller_sessions: usize,
    max_concurrent_caller_sessions: usize,
}

struct ChannelSseStream {
    rx: mpsc::UnboundedReceiver<String>,
    obs: Arc<Mutex<ControlObservation>>,
    role: Option<String>,
}

impl Drop for ChannelSseStream {
    fn drop(&mut self) {
        let mut guard = self.obs.lock().unwrap();
        match self.role.as_deref() {
            Some("hosting") => {
                guard.active_hosting_sessions = guard.active_hosting_sessions.saturating_sub(1);
            }
            Some("caller") => {
                guard.active_caller_sessions = guard.active_caller_sessions.saturating_sub(1);
            }
            _ => {}
        }
    }
}

impl futures_util::Stream for ChannelSseStream {
    type Item = Result<Frame<Bytes>, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => Poll::Ready(Some(Ok(Frame::data(Bytes::from(chunk))))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

fn format_endpoint_snapshot(revision: &str, relays: &[String]) -> String {
    let payload = serde_json::json!({
        "revision": revision,
        "input": {
            "routing":{"policy":"local"},"relays": relays,
        }
    });
    format!("event: snapshot\ndata: {payload}\n\n")
}

struct TestControlServer {
    port: u16,
    ca_pem: String,
    obs: Arc<Mutex<ControlObservation>>,
    current_snapshot: Arc<Mutex<String>>,
    subscribers: Arc<Mutex<Vec<mpsc::UnboundedSender<String>>>>,
    hold_caller_snapshots: Arc<std::sync::atomic::AtomicBool>,
    held_callers: Arc<Mutex<Vec<mpsc::UnboundedSender<String>>>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl TestControlServer {
    async fn start_on_port(
        control_host: &str,
        port: u16,
        initial_revision: &str,
        initial_relays: &[String],
    ) -> Result<Self, Box<dyn Error>> {
        let (ca_pem, cert_chain, private_key) = build_control_tls_materials(control_host)?;

        #[derive(Debug)]
        struct AcceptAnyClientCert;

        impl rustls::server::danger::ClientCertVerifier for AcceptAnyClientCert {
            fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
                &[]
            }
            fn verify_client_cert(
                &self,
                _end_entity: &CertificateDer<'_>,
                _intermediates: &[CertificateDer<'_>],
                _now: rustls::pki_types::UnixTime,
            ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
                Ok(rustls::server::danger::ClientCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Err(rustls::Error::General("TLS 1.3 only".to_owned()))
            }
            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                rustls::crypto::verify_tls13_signature(
                    message,
                    cert,
                    dss,
                    &hybrid_provider().signature_verification_algorithms,
                )
            }
            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                vec![rustls::SignatureScheme::ECDSA_NISTP256_SHA256]
            }
            fn client_auth_mandatory(&self) -> bool {
                true
            }
        }

        let mut tls_config =
            rustls::ServerConfig::builder_with_provider(Arc::new(hybrid_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_client_cert_verifier(Arc::new(AcceptAnyClientCert))
                .with_single_cert(cert_chain, private_key)?;
        tls_config.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls_config));

        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).await?;
        let bound_port = listener.local_addr()?.port();
        let obs = Arc::new(Mutex::new(ControlObservation::default()));
        let current_snapshot = Arc::new(Mutex::new(format_endpoint_snapshot(
            initial_revision,
            initial_relays,
        )));
        let subscribers: Arc<Mutex<Vec<mpsc::UnboundedSender<String>>>> =
            Arc::new(Mutex::new(Vec::new()));
        let hold_caller_snapshots = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let held_callers: Arc<Mutex<Vec<mpsc::UnboundedSender<String>>>> =
            Arc::new(Mutex::new(Vec::new()));
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let obs_clone = Arc::clone(&obs);
        let snap_clone = Arc::clone(&current_snapshot);
        let subs_clone = Arc::clone(&subscribers);
        let hold_clone = Arc::clone(&hold_caller_snapshots);
        let held_clone = Arc::clone(&held_callers);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        let acceptor = acceptor.clone();
                        let obs = Arc::clone(&obs_clone);
                        let snap = Arc::clone(&snap_clone);
                        let subs = Arc::clone(&subs_clone);
                        let hold = Arc::clone(&hold_clone);
                        let held = Arc::clone(&held_clone);
                        tokio::spawn(async move {
                            let Ok(tls) = acceptor.accept(stream).await else { return };
                            let client_identity = tls
                                .get_ref()
                                .1
                                .peer_certificates()
                                .and_then(|certs| certs.first())
                                .and_then(|cert| {
                                    runewarp::endpoint_identity_from_certificate_der(cert.as_ref()).ok()
                                })
                                .map(|id| id.to_string())
                                .unwrap_or_default();
                            let io = TokioIo::new(tls);
                            let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                            builder.keep_alive_interval(None);
                            let _ = builder
                                .serve_connection(
                                    io,
                                    service_fn(move |req: Request<Incoming>| {
                                        let obs = Arc::clone(&obs);
                                        let snap = Arc::clone(&snap);
                                        let subs = Arc::clone(&subs);
                                        let hold = Arc::clone(&hold);
                                        let held = Arc::clone(&held);
                                        let client_identity = client_identity.clone();
                                        async move {
                                            let has_auth = req.headers().contains_key(header::AUTHORIZATION);
                                            let role = req
                                                .headers()
                                                .get("runewarp-endpoint-role")
                                                .and_then(|v| v.to_str().ok())
                                                .map(str::to_owned);
                                            {
                                                let mut guard = obs.lock().unwrap();
                                                if has_auth {
                                                    guard.saw_authorization_header = true;
                                                }
                                                if !client_identity.is_empty() {
                                                    guard.identities_seen.push(client_identity);
                                                }
                                            }
                                            match (req.method().as_str(), req.uri().path()) {
                                                ("GET", "/v1/endpoint/events") => {
                                                    let is_caller = role.as_deref() == Some("caller");
                                                    {
                                                        let mut guard = obs.lock().unwrap();
                                                        guard.events_opens += 1;
                                                        if let Some(ref role_str) = role {
                                                            guard.roles_seen.push(role_str.clone());
                                                            if role_str == "hosting" {
                                                                guard.active_hosting_sessions += 1;
                                                            } else if role_str == "caller" {
                                                                guard.active_caller_sessions += 1;
                                                                guard.max_concurrent_caller_sessions = guard
                                                                    .max_concurrent_caller_sessions
                                                                    .max(guard.active_caller_sessions);
                                                            }
                                                        }
                                                    }
                                                    let session_id = uuid::Uuid::now_v7().hyphenated().to_string();
                                                    let (tx, rx) = mpsc::unbounded_channel();
                                                    if is_caller && hold.load(std::sync::atomic::Ordering::SeqCst) {
                                                        held.lock().unwrap().push(tx);
                                                    } else {
                                                        let initial = snap.lock().unwrap().clone();
                                                        let _ = tx.send(initial);
                                                        subs.lock().unwrap().push(tx);
                                                    }
                                                    let body = StreamBody::new(ChannelSseStream {
                                                        rx,
                                                        obs: Arc::clone(&obs),
                                                        role,
                                                    })
                                                    .boxed();
                                                    Ok::<_, hyper::Error>(
                                                        Response::builder()
                                                            .status(StatusCode::OK)
                                                            .header(header::CONTENT_TYPE, "text/event-stream")
                                                            .header("runewarp-contract", "2")
                                                            .header("runewarp-session-id", session_id)
                                                            .body(body)
                                                            .unwrap(),
                                                    )
                                                }
                                                ("PUT", "/v1/endpoint/state") => {
                                                    let _ = req.into_body().collect().await;
                                                    obs.lock().unwrap().state_puts += 1;
                                                    let body = http_body_util::Empty::<Bytes>::new()
                                                        .map_err(|never| match never {})
                                                        .boxed();
                                                    Ok(Response::builder()
                                                        .status(StatusCode::NO_CONTENT)
                                                        .body(body)
                                                        .unwrap())
                                                }
                                                _ => {
                                                    let body = http_body_util::Empty::<Bytes>::new()
                                                        .map_err(|never| match never {})
                                                        .boxed();
                                                    Ok(Response::builder()
                                                        .status(StatusCode::NOT_FOUND)
                                                        .body(body)
                                                        .unwrap())
                                                }
                                            }
                                        }
                                    }),
                                )
                                .await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            port: bound_port,
            ca_pem,
            obs,
            current_snapshot,
            subscribers,
            hold_caller_snapshots,
            held_callers,
            shutdown_tx: Some(shutdown_tx),
            task,
        })
    }

    fn set_hold_caller_snapshots(&self, hold: bool) {
        self.hold_caller_snapshots
            .store(hold, std::sync::atomic::Ordering::SeqCst);
    }

    fn release_held_callers(&self) {
        self.hold_caller_snapshots
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let frame = self.current_snapshot.lock().unwrap().clone();
        let callers = std::mem::take(&mut *self.held_callers.lock().unwrap());
        let mut subs = self.subscribers.lock().unwrap();
        for tx in callers {
            if tx.send(frame.clone()).is_ok() {
                subs.push(tx);
            }
        }
    }

    fn publish_snapshot(&self, revision: &str, relays: &[String]) {
        let frame = format_endpoint_snapshot(revision, relays);
        *self.current_snapshot.lock().unwrap() = frame.clone();
        let mut subs = self.subscribers.lock().unwrap();
        subs.retain(|tx| tx.send(frame.clone()).is_ok());
    }

    fn observation(&self) -> ControlObservation {
        self.obs.lock().unwrap().clone()
    }

    async fn stop(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.subscribers.lock().unwrap().clear();
        let _ = self.task.await;
    }
}

fn spawn_stderr_collector(child: &mut Child) -> Arc<Mutex<String>> {
    spawn_stderr_collector_with_handle(child).0
}

fn spawn_stderr_collector_with_handle(
    child: &mut Child,
) -> (Arc<Mutex<String>>, std::thread::JoinHandle<()>) {
    let mut stderr = child.stderr.take().expect("piped stderr");
    let buf = Arc::new(Mutex::new(String::new()));
    let buf_clone = Arc::clone(&buf);
    let handle = std::thread::spawn(move || {
        let mut chunk = [0u8; 4096];
        loop {
            match stderr.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    buf_clone
                        .lock()
                        .unwrap()
                        .push_str(&String::from_utf8_lossy(&chunk[..n]));
                }
            }
        }
    });
    (buf, handle)
}

async fn wait_for_log(logs: &Arc<Mutex<String>>, needle: &str, timeout: Duration) -> bool {
    wait_for_log_since(logs, 0, needle, timeout).await
}

async fn wait_for_log_since(
    logs: &Arc<Mutex<String>>,
    offset: usize,
    needle: &str,
    timeout: Duration,
) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if logs.lock().unwrap()[offset..].contains(needle) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    logs.lock().unwrap()[offset..].contains(needle)
}

fn send_signal(child: &Child, signal: rustix::process::Signal) {
    if let Some(pid) = rustix::process::Pid::from_raw(child.id() as i32) {
        let _ = rustix::process::kill_process(pid, signal);
    }
}

fn reap_child(child: &mut Child) {
    if child.try_wait().ok().flatten().is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn write_protected_binding(
    dir: &Path,
    filename: &str,
    control_authority: &str,
    identity: &EndpointIdentity,
) -> Result<PathBuf, Box<dyn Error>> {
    let staging = InstallationStore::new(dir.join("staging-store"));
    let port_suffix = control_authority
        .rsplit_once(':')
        .map(|(_, port)| port)
        .filter(|port| *port != "443")
        .map(|port| format!(":{port}"))
        .unwrap_or_default();
    let binding = InstallationBinding {
        version: INSTALLATION_SCHEMA_VERSION,
        origin: format!("cloud.example.test{port_suffix}"),
        issuer: format!("https://cloud.example.test{port_suffix}"),
        control: ControlAddress::parse(control_authority)?,
        installation_id: "inst_svc_01".to_owned(),
        endpoint_identity: identity.clone(),
    };
    staging.save_if_unchanged(None, &binding)?;
    let target = dir.join(filename);
    fs::copy(staging.binding_path(), &target)?;
    fs::remove_dir_all(dir.join("staging-store"))?;
    Ok(target)
}

fn write_service_cert(dir: &Path, hostname: &str) -> Result<(PathBuf, PathBuf), Box<dyn Error>> {
    let mut params = CertificateParams::new(vec![hostname.to_owned()])?;
    params.distinguished_name.push(DnType::CommonName, hostname);
    let key = KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    let cert_path = dir.join("service.crt");
    let key_path = dir.join("service.key");
    fs::write(&cert_path, cert.pem())?;
    fs::write(&key_path, key.serialize_pem())?;
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))?;
    Ok((cert_path, key_path))
}

async fn start_local_static_relay(
    dir: &Path,
    hostname: &str,
    identity: &EndpointIdentity,
) -> Result<
    (
        u16,
        PathBuf,
        oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ),
    Box<dyn Error>,
> {
    let relay_hostname = RelayHostname::try_from("localhost").unwrap();
    let relay_cert = dir.join("relay.crt");
    let relay_key = dir.join("relay.key");
    generate_self_signed_relay_certificate(&relay_cert, &relay_key, &relay_hostname)?;
    let relay_toml = dir.join("relay.toml");
    fs::write(
        &relay_toml,
        format!(
            r#"hostname = "localhost"
cert-file = "{}"
key-file = "{}"
log-level = "warn"
graceful-shutdown-duration = "2s"

[[tunnel]]
visitor-hostnames = ["{hostname}"]
allow-hosts = ["{identity}"]
"#,
            relay_cert.display(),
            relay_key.display(),
        ),
    )?;
    let relay_config =
        resolve_relay_config_from_cli(Some(relay_toml), RelayRuntimeArgs::default())?;
    let prepared_relay = PreparedRelay::bind(
        &relay_config,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
    )
    .await?;
    let relay_port = prepared_relay.tunnel_addr()?.port();
    let (relay_stop_tx, relay_stop_rx) = oneshot::channel();
    let relay_task = tokio::spawn(async move {
        let _ = prepared_relay
            .run_until_shutdown(async move {
                let _ = relay_stop_rx.await;
                runewarp::ShutdownMode::Fast
            })
            .await;
    });
    Ok((relay_port, relay_cert, relay_stop_tx, relay_task))
}

#[tokio::test]
async fn explicit_protected_credentials_boot_offline_wait_admitted_idle_converge_reload_reject_and_restart_preserve()
-> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let cred_dir = tempdir.path().join("credentials");
    let state_dir = tempdir.path().join("private-state");
    fs::create_dir(&cred_dir)?;
    fs::create_dir(&state_dir)?;
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700))?;

    // Reserve an unused loopback port so Control starts offline, then binds the exact same port.
    let reserved = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
    let control_port = reserved.local_addr()?.port();
    drop(reserved);

    // Prepare selected identity key + verified binding in a read-only 0500/0400 credentials dir.
    let key_path = cred_dir.join("identity.key");
    init_identity_key(&key_path)?;
    let identity = IdentityKey::read(&key_path)?.endpoint_identity();
    let control_authority = format!("control.example.test:{control_port}");
    let binding_path =
        write_protected_binding(&cred_dir, "binding.json", &control_authority, &identity)?;

    // Start a local Static Relay so we can verify real Tunnel convergence after admitted idle.
    let relay_dir = tempdir.path().join("relay");
    fs::create_dir(&relay_dir)?;
    let (relay_port, relay_cert, relay_stop_tx, relay_task) =
        start_local_static_relay(&relay_dir, "app.example.test", &identity).await?;

    // Generate Control CA ahead of time by starting Control briefly? No: start Control AFTER
    // offline boot, but we need Control's CA in ca-file beforehand so the Endpoint trusts it!
    // Use build_control_tls_materials? Better: TestControlServer generates its own CA, so let's
    // test offline boot by starting Endpoint with a combined CA bundle once Control's CA is known,
    // OR even cleaner: write Relay cert + pre-built Control CA to ca-bundle, and pass that CA to
    // TestControlServer? Even simpler: bind a dummy closed port first, wait for offline boot, then
    // update ca-file? Yes! Endpoint reloads ca-file on every Managed session reconnect!
    let ca_bundle_path = tempdir.path().join("ca-bundle.pem");
    let relay_ca_pem = fs::read_to_string(&relay_cert)?;
    fs::write(&ca_bundle_path, &relay_ca_pem)?;

    let (svc_cert, svc_key) = write_service_cert(tempdir.path(), "app.example.test")?;

    // Lock down credentials dir to 0500 / 0400 (simulating systemd LoadCredential).
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o400))?;
    fs::set_permissions(&binding_path, fs::Permissions::from_mode(0o400))?;
    fs::set_permissions(&cred_dir, fs::Permissions::from_mode(0o500))?;

    let config_path = tempdir.path().join("config.toml");
    let config_body = format!(
        r#"identity-key = "{}"
installation-binding = "{}"
ca-file = "{}"
graceful-shutdown-duration = "2s"

[[service]]
name = "web"
visitor-hostnames = ["app.example.test"]
backend = "tcp://127.0.0.1:8080"
visitor-tls = "terminate"
cert-file = "{}"
key-file = "{}"
"#,
        key_path.display(),
        binding_path.display(),
        ca_bundle_path.display(),
        svc_cert.display(),
        svc_key.display(),
    );
    fs::write(&config_path, &config_body)?;

    // Boot Endpoint offline with nonexistent HOME and empty private XDG state/data dirs.
    let mut child = Command::new(assert_cmd::cargo::cargo_bin!("runewarp"))
        .env("HOME", tempdir.path().join("nonexistent-home"))
        .env("XDG_CONFIG_HOME", tempdir.path().join("empty-config"))
        .env("XDG_STATE_HOME", &state_dir)
        .env("XDG_DATA_HOME", &state_dir)
        .env("RUNEWARP_TEST_CONTROL_CONNECT_IP", "127.0.0.1")
        .args(["run", "-c", &config_path.to_string_lossy()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let logs = spawn_stderr_collector(&mut child);

    // 1. Local TLS readiness (Terminate-mode Service) + waiting + offline backoff visible in journal.
    assert!(
        wait_for_log(
            &logs,
            "endpoint Service: app.example.test",
            Duration::from_secs(5)
        )
        .await,
        "expected Terminate-mode Service readiness log:\n{}",
        logs.lock().unwrap()
    );
    assert!(
        logs.lock().unwrap().contains("(terminate)"),
        "expected terminate TLS mode log:\n{}",
        logs.lock().unwrap()
    );
    assert!(
        wait_for_log(
            &logs,
            "managed session waiting: role=endpoint",
            Duration::from_secs(5)
        )
        .await,
        "expected waiting log:\n{}",
        logs.lock().unwrap()
    );
    assert!(
        wait_for_log(
            &logs,
            "managed session reconnecting: role=endpoint next-retry-delay=",
            Duration::from_secs(5)
        )
        .await,
        "expected offline backoff log:\n{}",
        logs.lock().unwrap()
    );
    assert!(
        !logs
            .lock()
            .unwrap()
            .contains("managed session revision applied"),
        "must not apply any snapshot while offline"
    );
    assert!(
        !cred_dir.join(INSTALLATION_LOCK_FILENAME).exists(),
        "must not create lock sidecar in read-only credentials directory"
    );

    // 2. Bring Control online with an empty Relay assignment -> admitted idle.
    let control =
        TestControlServer::start_on_port("control.example.test", control_port, "rev-idle-1", &[])
            .await?;
    fs::write(
        &ca_bundle_path,
        format!("{}\n{}", control.ca_pem, relay_ca_pem),
    )?;

    assert!(
        wait_for_log(
            &logs,
            "endpoint assignment idle: assigned-relays=0",
            Duration::from_secs(10)
        )
        .await,
        "expected admitted idle log:\n{}",
        logs.lock().unwrap()
    );
    assert!(
        logs.lock()
            .unwrap()
            .contains("managed session revision applied: role=endpoint"),
        "expected revision applied log:\n{}",
        logs.lock().unwrap()
    );

    // 3. Publish Relay assignment -> Tunnel convergence (check only logs emitted after publish).
    let after_idle_offset = logs.lock().unwrap().len();
    control.publish_snapshot("rev-relay-2", &[format!("localhost:{relay_port}")]);
    assert!(
        wait_for_log_since(
            &logs,
            after_idle_offset,
            "endpoint tunnel connection connected:",
            Duration::from_secs(10)
        )
        .await,
        "expected Tunnel connection connected after nonempty assignment:\n{}",
        &logs.lock().unwrap()[after_idle_offset..]
    );
    assert!(
        wait_for_log_since(
            &logs,
            after_idle_offset,
            "endpoint assignment convergence: status=converged",
            Duration::from_secs(5)
        )
        .await,
        "expected Tunnel convergence log after nonempty assignment:\n{}",
        &logs.lock().unwrap()[after_idle_offset..]
    );

    // 4. SIGHUP reload with a restart-only change (installation-binding) -> reload rejection.
    let alt_binding_dir = tempdir.path().join("alt-creds");
    fs::create_dir(&alt_binding_dir)?;
    let alt_binding = write_protected_binding(
        &alt_binding_dir,
        "binding.json",
        &control_authority,
        &identity,
    )?;
    fs::set_permissions(&alt_binding, fs::Permissions::from_mode(0o400))?;
    fs::set_permissions(&alt_binding_dir, fs::Permissions::from_mode(0o500))?;
    let mutated_config = config_body.replace(
        &binding_path.display().to_string(),
        &alt_binding.display().to_string(),
    );
    fs::write(&config_path, &mutated_config)?;
    send_signal(&child, rustix::process::Signal::HUP);
    assert!(
        wait_for_log(
            &logs,
            "endpoint config reload: outcome=rejected: restart required to change installation-binding",
            Duration::from_secs(5)
        )
        .await,
        "expected reload rejection for installation-binding:\n{}",
        logs.lock().unwrap()
    );
    // Restore original config and verify the process is still running.
    fs::write(&config_path, &config_body)?;
    assert!(
        child.try_wait()?.is_none(),
        "reload rejection must keep Endpoint running"
    );

    // 5. Stop cleanly (SIGTERM) and restart: requires fresh authorization and preserves identity + binding.
    let opens_before_restart = control.observation().events_opens;
    send_signal(&child, rustix::process::Signal::TERM);
    let exit = tokio::task::spawn_blocking(move || child.wait()).await??;
    assert!(exit.success(), "expected clean SIGTERM exit, got {exit}");

    let mut restarted = Command::new(assert_cmd::cargo::cargo_bin!("runewarp"))
        .env("HOME", tempdir.path().join("nonexistent-home"))
        .env("XDG_CONFIG_HOME", tempdir.path().join("empty-config"))
        .env("XDG_STATE_HOME", &state_dir)
        .env("XDG_DATA_HOME", &state_dir)
        .env("RUNEWARP_TEST_CONTROL_CONNECT_IP", "127.0.0.1")
        .args(["run", "-c", &config_path.to_string_lossy()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let restart_logs = spawn_stderr_collector(&mut restarted);
    let converged = wait_for_log(
        &restart_logs,
        "endpoint tunnel connection connected:",
        Duration::from_secs(10),
    )
    .await;
    send_signal(&restarted, rustix::process::Signal::TERM);
    reap_child(&mut restarted);
    assert!(
        converged,
        "restarted Endpoint must require fresh Control auth and converge:\n{}",
        restart_logs.lock().unwrap()
    );

    let obs = control.observation();
    assert!(
        obs.events_opens > opens_before_restart,
        "restart must open a fresh Control session"
    );
    assert!(
        !obs.saw_authorization_header,
        "must never send human bearer token"
    );
    assert!(
        obs.identities_seen
            .iter()
            .all(|id| id == &identity.to_string()),
        "every Control session must present the exact bound identity: {:?}",
        obs.identities_seen
    );
    assert!(!cred_dir.join(INSTALLATION_LOCK_FILENAME).exists());
    assert!(
        !state_dir.join("runewarp/installation").exists(),
        "explicit credential binding must not pre-create or write XDG installation state"
    );

    control.stop().await;
    let _ = relay_stop_tx.send(());
    let _ = relay_task.await;
    Ok(())
}

#[test]
fn explicit_protected_credentials_refuse_missing_changed_or_unsafe_key_without_generating()
-> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::symlink;

    let tempdir = tempdir()?;
    let cred_dir = tempdir.path().join("credentials");
    let state_dir = tempdir.path().join("state");
    fs::create_dir(&cred_dir)?;
    fs::create_dir(&state_dir)?;
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700))?;

    let bound_key = cred_dir.join("bound.key");
    let other_key = cred_dir.join("other.key");
    init_identity_key(&bound_key)?;
    init_identity_key(&other_key)?;
    let bound_identity = IdentityKey::read(&bound_key)?.endpoint_identity();
    let binding_path = write_protected_binding(
        &cred_dir,
        "binding.json",
        "control.example.test:443",
        &bound_identity,
    )?;
    fs::set_permissions(&binding_path, fs::Permissions::from_mode(0o400))?;
    fs::set_permissions(&cred_dir, fs::Permissions::from_mode(0o700))?;

    // 1. Missing identity key with explicit binding -> refuses without creating any key.
    let missing_key = cred_dir.join("missing.key");
    let empty_config = tempdir.path().join("empty-config");
    let out = Command::new(assert_cmd::cargo::cargo_bin!("runewarp"))
        .env("HOME", tempdir.path().join("nonexistent-home"))
        .env("XDG_CONFIG_HOME", &empty_config)
        .env("XDG_STATE_HOME", &state_dir)
        .env("XDG_DATA_HOME", &state_dir)
        .args([
            "run",
            "--identity-key",
            &missing_key.to_string_lossy(),
            "--installation-binding",
            &binding_path.to_string_lossy(),
        ])
        .output()?;
    assert!(!out.status.success());
    assert!(
        !missing_key.exists(),
        "must not generate missing explicit key"
    );
    assert!(
        !state_dir.join("runewarp/identity.key").exists(),
        "must not generate default XDG key"
    );

    // 2. Changed identity key -> fails closed before dialing Control.
    let out = Command::new(assert_cmd::cargo::cargo_bin!("runewarp"))
        .env("HOME", tempdir.path().join("nonexistent-home"))
        .env("XDG_CONFIG_HOME", &empty_config)
        .env("XDG_STATE_HOME", &state_dir)
        .env("XDG_DATA_HOME", &state_dir)
        .args([
            "run",
            "--identity-key",
            &other_key.to_string_lossy(),
            "--installation-binding",
            &binding_path.to_string_lossy(),
        ])
        .output()?;
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("does not match enrolled installation binding"),
        "unexpected mismatch stderr: {stderr}"
    );

    // 3. Loose binding permissions (0444) -> refused without auto-chmodding.
    fs::set_permissions(&binding_path, fs::Permissions::from_mode(0o444))?;
    let out = Command::new(assert_cmd::cargo::cargo_bin!("runewarp"))
        .env("HOME", tempdir.path().join("nonexistent-home"))
        .env("XDG_CONFIG_HOME", &empty_config)
        .env("XDG_STATE_HOME", &state_dir)
        .env("XDG_DATA_HOME", &state_dir)
        .args([
            "run",
            "--identity-key",
            &bound_key.to_string_lossy(),
            "--installation-binding",
            &binding_path.to_string_lossy(),
        ])
        .output()?;
    assert!(!out.status.success());
    assert_eq!(
        fs::metadata(&binding_path)?.permissions().mode() & 0o777,
        0o444
    );
    fs::set_permissions(&binding_path, fs::Permissions::from_mode(0o400))?;

    // 4. Symlinked binding -> refused.
    let link_path = cred_dir.join("binding-link.json");
    symlink(&binding_path, &link_path)?;
    let out = Command::new(assert_cmd::cargo::cargo_bin!("runewarp"))
        .env("HOME", tempdir.path().join("nonexistent-home"))
        .env("XDG_CONFIG_HOME", &empty_config)
        .env("XDG_STATE_HOME", &state_dir)
        .env("XDG_DATA_HOME", &state_dir)
        .args([
            "run",
            "--identity-key",
            &bound_key.to_string_lossy(),
            "--installation-binding",
            &link_path.to_string_lossy(),
        ])
        .output()?;
    assert!(!out.status.success());

    Ok(())
}

#[tokio::test]
async fn enrolled_service_credentials_support_concurrent_callers_and_independent_static_without_human_credential()
-> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let cred_dir = tempdir.path().join("credentials");
    let state_dir = tempdir.path().join("state");
    fs::create_dir(&cred_dir)?;
    fs::create_dir(&state_dir)?;
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700))?;

    let control = TestControlServer::start_on_port("control.example.test", 0, "rev-1", &[]).await?;
    let ca_path = tempdir.path().join("control-ca.pem");
    fs::write(&ca_path, &control.ca_pem)?;

    let key_path = cred_dir.join("identity.key");
    init_identity_key(&key_path)?;
    let identity = IdentityKey::read(&key_path)?.endpoint_identity();
    let binding_path = write_protected_binding(
        &cred_dir,
        "binding.json",
        &format!("control.example.test:{}", control.port),
        &identity,
    )?;
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o400))?;
    fs::set_permissions(&binding_path, fs::Permissions::from_mode(0o400))?;
    fs::set_permissions(&cred_dir, fs::Permissions::from_mode(0o500))?;

    // 1. Start enrolled hosting daemon without any human session.
    let empty_config = tempdir.path().join("empty-config");
    let mut host = Command::new(assert_cmd::cargo::cargo_bin!("runewarp"))
        .env("HOME", tempdir.path().join("nonexistent-home"))
        .env("XDG_CONFIG_HOME", &empty_config)
        .env("XDG_STATE_HOME", &state_dir)
        .env("XDG_DATA_HOME", &state_dir)
        .env("RUNEWARP_TEST_CONTROL_CONNECT_IP", "127.0.0.1")
        .args([
            "run",
            "--identity-key",
            &key_path.to_string_lossy(),
            "--installation-binding",
            &binding_path.to_string_lossy(),
            "--ca-file",
            &ca_path.to_string_lossy(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let host_logs = spawn_stderr_collector(&mut host);
    assert!(
        wait_for_log(
            &host_logs,
            "endpoint assignment idle: assigned-relays=0",
            Duration::from_secs(10)
        )
        .await,
        "hosting daemon did not become admitted idle:\n{}",
        host_logs.lock().unwrap()
    );

    // 2. Launch two concurrent `runewarp connect` callers using the same explicit credentials
    //    and hold their snapshots at the Control fixture until both sessions overlap beside the
    //    live hosting session.
    control.set_hold_caller_snapshots(true);
    let spawn_caller = || {
        Command::new(assert_cmd::cargo::cargo_bin!("runewarp"))
            .env("HOME", tempdir.path().join("nonexistent-home"))
            .env("XDG_CONFIG_HOME", &empty_config)
            .env("XDG_STATE_HOME", &state_dir)
            .env("XDG_DATA_HOME", &state_dir)
            .env("RUNEWARP_TEST_CONTROL_CONNECT_IP", "127.0.0.1")
            .args([
                "connect",
                "--identity-key",
                &key_path.to_string_lossy(),
                "--installation-binding",
                &binding_path.to_string_lossy(),
                "--ca-file",
                &ca_path.to_string_lossy(),
                "peer/ssh",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
    };
    let mut caller_a = spawn_caller()?;
    let mut caller_b = spawn_caller()?;
    let (caller_a_logs, caller_a_reader) = spawn_stderr_collector_with_handle(&mut caller_a);
    let (caller_b_logs, caller_b_reader) = spawn_stderr_collector_with_handle(&mut caller_b);

    let overlap_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < overlap_deadline {
        let obs = control.observation();
        if obs.active_caller_sessions >= 2 && obs.active_hosting_sessions >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let overlap_obs = control.observation();
    assert!(
        overlap_obs.active_caller_sessions >= 2 && overlap_obs.active_hosting_sessions >= 1,
        "expected overlapping hosting + 2 caller sessions, observed: {overlap_obs:?}"
    );
    assert!(
        host.try_wait()?.is_none(),
        "overlapping callers must not displace hosting daemon"
    );

    control.release_held_callers();

    let wait_caller = |mut child: Child, reader: std::thread::JoinHandle<()>| async move {
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(status) = child.try_wait().expect("caller try_wait succeeded") {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let _ = tokio::task::spawn_blocking(move || reader.join()).await;
                panic!("caller did not exit within bounded timeout");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        tokio::task::spawn_blocking(move || reader.join())
            .await
            .expect("stderr collector join task succeeded")
            .expect("stderr collector thread did not panic");
        status
    };
    let (status_a, status_b) = tokio::join!(
        wait_caller(caller_a, caller_a_reader),
        wait_caller(caller_b, caller_b_reader)
    );
    assert!(
        !status_a.success(),
        "caller A should exit nonzero for unresolved peer"
    );
    assert!(
        !status_b.success(),
        "caller B should exit nonzero for unresolved peer"
    );
    assert!(
        caller_a_logs
            .lock()
            .unwrap()
            .contains("connect failed: no pin or directory entry names the peer"),
        "unexpected caller A stderr:\n{}",
        caller_a_logs.lock().unwrap()
    );
    assert!(
        caller_b_logs
            .lock()
            .unwrap()
            .contains("connect failed: no pin or directory entry names the peer"),
        "unexpected caller B stderr:\n{}",
        caller_b_logs.lock().unwrap()
    );

    // Hosting daemon must remain alive and unaffected after concurrent callers finish.
    assert!(
        host.try_wait()?.is_none(),
        "concurrent callers must not displace hosting daemon"
    );

    let obs = control.observation();
    assert!(obs.roles_seen.iter().any(|r| r == "hosting"));
    assert!(
        obs.max_concurrent_caller_sessions >= 2,
        "expected >= 2 overlapping caller sessions, got {:?}",
        obs
    );
    assert_eq!(
        obs.roles_seen
            .iter()
            .filter(|r| r.as_str() == "caller")
            .count(),
        2,
        "expected both concurrent callers to authenticate as caller: {:?}",
        obs.roles_seen
    );
    assert!(!obs.saw_authorization_header);

    // 3. Independent Static Endpoint runs alongside without any human credential or binding.
    let static_dir = tempdir.path().join("static");
    fs::create_dir(&static_dir)?;
    let static_key = static_dir.join("static-identity.key");
    init_identity_key(&static_key)?;
    let static_identity = IdentityKey::read(&static_key)?.endpoint_identity();
    let (relay_port, relay_cert, relay_stop_tx, relay_task) =
        start_local_static_relay(&static_dir, "static.example.test", &static_identity).await?;

    let mut static_ep = Command::new(assert_cmd::cargo::cargo_bin!("runewarp"))
        .env("HOME", tempdir.path().join("nonexistent-home"))
        .env("XDG_CONFIG_HOME", &empty_config)
        .env("XDG_STATE_HOME", &state_dir)
        .env("XDG_DATA_HOME", &state_dir)
        .args([
            "run",
            "--relays",
            &format!("localhost:{relay_port}"),
            "--identity-key",
            &static_key.to_string_lossy(),
            "--ca-file",
            &relay_cert.to_string_lossy(),
            "--service",
            "*=tcp://127.0.0.1:8443,name=default",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let static_logs = spawn_stderr_collector(&mut static_ep);
    let static_ready = wait_for_log(&static_logs, "endpoint ready:", Duration::from_secs(10)).await;
    send_signal(&static_ep, rustix::process::Signal::TERM);
    reap_child(&mut static_ep);
    send_signal(&host, rustix::process::Signal::TERM);
    reap_child(&mut host);

    control.stop().await;
    let _ = relay_stop_tx.send(());
    let _ = relay_task.await;

    assert!(
        static_ready,
        "independent Static Endpoint must reach ready without human credential:\n{}",
        static_logs.lock().unwrap()
    );
    Ok(())
}
