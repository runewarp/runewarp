//! Black-box integration tests for managed Relay authorization apply (#155)
//! and revocation/drain semantics (#156).

mod common;
#[path = "common/log_capture.rs"]
mod log_capture;

use std::convert::Infallible;
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream::Stream;
use http::header::CONTENT_TYPE;
use http::{Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::{BodyExt, Empty, StreamBody, combinators::BoxBody as HttpBoxBody};
use hyper::body::Incoming;
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rcgen::generate_simple_self_signed;
#[path = "common/relay_config.rs"]
mod relay_config;
use relay_config::load_relay_config;
use runewarp::{
    ControlAddress, ControlRoleIdentityMaterial, ControlTrust, ManagedSession, ManagedSessionEvent,
    ManagedSessionRole, OrderlyShutdown, PreparedEndpoint, PreparedRelay,
    QUIC_CLOSE_FLUSH_DURATION, RelayHostname, SessionMaterial, ShutdownMode,
    generate_self_signed_relay_certificate, load_endpoint_config, make_endpoint_tunnel_h3_config,
    tunnel::EndpointTunnel,
};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ServerConfig, ServerConfig as RustlsServerConfig};
use serde_json::{Value, json};
use std::sync::Mutex;
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use common::{
    CONTROL_ALPN_H2, ControlMtlsMaterial, GeneratedEndpointIdentity, PinnedSpkiAdmission,
    RELAY_EVENTS_PATH, RELAY_STATE_PATH, generate_control_mtls_material,
    generate_endpoint_identity, write_control_ca_and_certs,
    write_control_endpoint_as_relay_identity,
};

const RELAY_HOSTNAME: &str = "tunnel.example.test";
const APP_HOSTNAME: &str = "app.example.test";
const API_HOSTNAME: &str = "api.example.test";

#[derive(Debug)]
struct FixtureMetrics {
    tls_accepts: AtomicUsize,
    state_bodies: Mutex<Vec<Value>>,
    state_raw_bodies: Mutex<Vec<Bytes>>,
    state_statuses: Mutex<Vec<u16>>,
    concurrent_streams: AtomicUsize,
    max_concurrent_streams: AtomicUsize,
    response_contract_markers: Mutex<Vec<String>>,
    request_contract_headers: Mutex<Vec<Vec<String>>>,
    request_relay_generation_headers: Mutex<Vec<Vec<String>>>,
    admitted_session_ids: Mutex<Vec<String>>,
    state_session_ids: Mutex<Vec<String>>,
}

impl FixtureMetrics {
    fn with_contract_markers(markers: Vec<String>) -> Self {
        Self {
            tls_accepts: AtomicUsize::new(0),
            state_bodies: Mutex::new(Vec::new()),
            state_raw_bodies: Mutex::new(Vec::new()),
            state_statuses: Mutex::new(Vec::new()),
            concurrent_streams: AtomicUsize::new(0),
            max_concurrent_streams: AtomicUsize::new(0),
            response_contract_markers: Mutex::new(markers),
            request_contract_headers: Mutex::new(Vec::new()),
            request_relay_generation_headers: Mutex::new(Vec::new()),
            admitted_session_ids: Mutex::new(Vec::new()),
            state_session_ids: Mutex::new(Vec::new()),
        }
    }

    fn begin_stream(&self) {
        let current = self.concurrent_streams.fetch_add(1, Ordering::SeqCst) + 1;
        let mut max = self.max_concurrent_streams.load(Ordering::SeqCst);
        while current > max {
            match self.max_concurrent_streams.compare_exchange_weak(
                max,
                current,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(observed) => max = observed,
            }
        }
    }

    fn end_stream(&self) {
        self.concurrent_streams.fetch_sub(1, Ordering::SeqCst);
    }
}

struct ControlFixture {
    port: u16,
    admission: PinnedSpkiAdmission,
    metrics: Arc<FixtureMetrics>,
    snapshot_tx: mpsc::UnboundedSender<String>,
    shutdown: Arc<tokio::sync::Notify>,
    task: JoinHandle<()>,
}

impl ControlFixture {
    async fn start_with_contract_markers(
        material: &ControlMtlsMaterial,
        contract_markers: Vec<String>,
    ) -> Self {
        let listener = TcpListener::bind(localhost(0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let admission = PinnedSpkiAdmission::for_keys(&[material.endpoint_key_pem.as_str()]);
        let acceptor = build_control_acceptor(material, &admission);
        let metrics = Arc::new(FixtureMetrics::with_contract_markers(contract_markers));
        let (snapshot_tx, snapshot_rx) = mpsc::unbounded_channel();
        let snapshot_rx = Arc::new(AsyncMutex::new(snapshot_rx));
        let shutdown = Arc::new(tokio::sync::Notify::new());
        let shutdown_wait = shutdown.clone();
        let metrics_task = metrics.clone();
        let snapshots_task = snapshot_rx.clone();

        let task = tokio::spawn(async move {
            loop {
                let accept = tokio::select! {
                    _ = shutdown_wait.notified() => break,
                    accept = listener.accept() => accept,
                };
                let Ok((tcp, _)) = accept else {
                    break;
                };
                let acceptor = acceptor.clone();
                let metrics = metrics_task.clone();
                let snapshots = snapshots_task.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    metrics.tls_accepts.fetch_add(1, Ordering::SeqCst);
                    let connection_session_id = Arc::new(Mutex::new(None::<String>));
                    let service = service_fn({
                        let metrics = metrics.clone();
                        let snapshots = snapshots.clone();
                        let connection_session_id = connection_session_id.clone();
                        move |request: Request<Incoming>| {
                            let metrics = metrics.clone();
                            let snapshots = snapshots.clone();
                            let connection_session_id = connection_session_id.clone();
                            async move {
                                handle_request(request, metrics, snapshots, connection_session_id)
                                    .await
                            }
                        }
                    });
                    let io = TokioIo::new(tls);
                    let _ = http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, service)
                        .await;
                });
            }
        });

        Self {
            port,
            admission,
            metrics,
            snapshot_tx,
            shutdown,
            task,
        }
    }

    fn push_snapshot(&self, sse: String) {
        self.snapshot_tx.send(sse).unwrap();
    }

    async fn shutdown(self) {
        self.shutdown.notify_waiters();
        let _ = self.task.await;
    }
}

struct ManagedRelayHarness {
    _tempdir: TempDir,
    control: ControlFixture,
    visitor_addr: SocketAddr,
    tunnel_addr: SocketAddr,
    readiness_addr: SocketAddr,
    http_redirect_addr: SocketAddr,
    app_backend_key: Vec<u8>,
    api_backend_key: Vec<u8>,
    app_backend_cert: CertificateDer<'static>,
    api_backend_cert: CertificateDer<'static>,
    trusted_endpoint: GeneratedEndpointIdentity,
    second_endpoint: GeneratedEndpointIdentity,
    event_rx: mpsc::UnboundedReceiver<ManagedSessionEvent>,
    stop_tx: Option<oneshot::Sender<()>>,
    shutdown: Option<OrderlyShutdown>,
    relay_task: Option<JoinHandle<io::Result<()>>>,
    session_task: JoinHandle<()>,
    endpoint_tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl ManagedRelayHarness {
    async fn start() -> Self {
        Self::start_inner(None, vec!["2".to_owned()]).await
    }

    async fn start_with_contract_markers(contract_markers: Vec<String>) -> Self {
        Self::start_inner(None, contract_markers).await
    }

    async fn start_with_graceful_drain(graceful: Duration) -> Self {
        Self::start_inner(
            Some(OrderlyShutdown::new(graceful, QUIC_CLOSE_FLUSH_DURATION)),
            vec!["2".to_owned()],
        )
        .await
    }

    fn begin_graceful(&self) {
        self.shutdown
            .as_ref()
            .expect("graceful drain harness required")
            .begin_graceful();
    }

    fn begin_fast(&self) {
        self.shutdown
            .as_ref()
            .expect("fast shutdown harness required")
            .begin_fast();
    }

    async fn start_inner(shutdown: Option<OrderlyShutdown>, contract_markers: Vec<String>) -> Self {
        Self::start_with_hostname(RELAY_HOSTNAME, shutdown, contract_markers).await
    }

    async fn start_localhost() -> Self {
        Self::start_with_hostname("localhost", None, vec!["2".to_owned()]).await
    }

    async fn start_with_hostname(
        relay_host: &str,
        shutdown: Option<OrderlyShutdown>,
        contract_markers: Vec<String>,
    ) -> Self {
        let tempdir = tempfile::tempdir().unwrap();
        let material = generate_control_mtls_material("runewarp-relay-a");
        let control =
            ControlFixture::start_with_contract_markers(&material, contract_markers).await;

        let relay_hostname = RelayHostname::try_from(relay_host).unwrap();
        generate_self_signed_relay_certificate(
            &tempdir.path().join("relay-cert/relay.crt"),
            &tempdir.path().join("relay-cert/relay.key"),
            &relay_hostname,
        )
        .unwrap();
        let control_paths =
            write_control_ca_and_certs(tempdir.path().join("control").as_path(), &material);
        write_control_endpoint_as_relay_identity(
            &tempdir.path().join("relay-identity/identity.key"),
            &material,
        );

        fs::write(
            tempdir.path().join("relay.toml"),
            format!(
                r#"
control = "localhost:{}"
ca-file = "control/ca.crt"
hostname = "{relay_host}"
cert-file = "relay-cert/relay.crt"
key-file = "relay-cert/relay.key"
identity-key = "relay-identity/identity.key"
readiness-listeners = ["127.0.0.1:0"]
visitor-listeners = ["127.0.0.1:0"]
tunnel-listeners = ["127.0.0.1:0"]
http-redirect-listeners = ["127.0.0.1:0"]
"#,
                control.port
            ),
        )
        .unwrap();

        let settings = load_relay_config(&tempdir.path().join("relay.toml")).unwrap();
        assert!(settings.tunnels.is_empty());

        let relay = PreparedRelay::bind_listeners(
            &settings,
            settings.visitor_bind_addresses.clone(),
            settings.tunnel_connection_bind_addresses.clone(),
        )
        .await
        .expect("managed Relay must bind with empty authorization");

        let visitor_addr = relay.visitor_addr().unwrap();
        let tunnel_addr = relay.tunnel_addr().unwrap();
        let readiness_addr = relay
            .readiness_addr()
            .expect("managed Relay must expose readiness");
        let http_redirect_addr = relay.http_redirect_addrs()[0];

        let trusted_endpoint = generate_endpoint_identity().unwrap();
        let second_endpoint = generate_endpoint_identity().unwrap();
        write_endpoint_identity_material(&tempdir.path().join("endpoint-one"), &trusted_endpoint);
        write_endpoint_identity_material(&tempdir.path().join("endpoint-two"), &second_endpoint);

        let (app_backend_cert, app_backend_key) = make_self_signed_cert(APP_HOSTNAME);
        let (api_backend_cert, api_backend_key) = make_self_signed_cert(API_HOSTNAME);

        let session_material = SessionMaterial {
            control_hostname: "localhost".to_owned(),
            trust: ControlTrust::CaFile(control_paths.ca_cert),
            identity: ControlRoleIdentityMaterial::relay(
                tempdir.path().join("relay-identity").join("identity.key"),
            ),
        };
        let mut adapter = relay
            .authorization_adapter()
            .expect("managed Relay exposes authorization adapter");
        let mut session = ManagedSession::new(
            ControlAddress::parse(&format!("localhost:{}", control.port)).unwrap(),
            ManagedSessionRole::Relay(adapter.relay_generation()),
            session_material,
        )
        .unwrap();
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        // Match production: keep the Managed session through graceful drain, but
        // close it immediately on Fast shutdown (or escalation to Fast).
        let shutdown_for_session = shutdown.clone();
        let session_task = tokio::spawn(async move {
            let _ = session
                .run(
                    &mut adapter,
                    move |event| {
                        let event_tx = event_tx.clone();
                        async move {
                            let _ = event_tx.send(event);
                        }
                    },
                    async {
                        if let Some(shutdown) = shutdown_for_session {
                            tokio::select! {
                                biased;
                                _ = stop_rx => {}
                                _ = async {
                                    match shutdown.wait_started().await {
                                        ShutdownMode::Fast => {}
                                        ShutdownMode::Graceful => {
                                            shutdown.wait_for_fast().await;
                                        }
                                    }
                                } => {}
                            }
                        } else {
                            let _ = stop_rx.await;
                        }
                    },
                )
                .await;
        });
        let relay_task = if let Some(ref shutdown) = shutdown {
            let shutdown = shutdown.clone();
            tokio::spawn(async move { relay.run_with_shutdown(&shutdown).await })
        } else {
            tokio::spawn(async move { relay.run().await })
        };

        Self {
            _tempdir: tempdir,
            control,
            visitor_addr,
            tunnel_addr,
            readiness_addr,
            http_redirect_addr,
            app_backend_key,
            api_backend_key,
            app_backend_cert,
            api_backend_cert,
            trusted_endpoint,
            second_endpoint,
            event_rx,
            stop_tx: Some(stop_tx),
            shutdown,
            relay_task: Some(relay_task),
            session_task,
            endpoint_tasks: Mutex::new(Vec::new()),
        }
    }

    async fn spawn_endpoint(
        &self,
        identity_dir: &str,
        backend_addr: SocketAddr,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let handle = connect_running_endpoint(self, identity_dir, backend_addr).await?;
        self.endpoint_tasks.lock().unwrap().push(handle);
        Ok(())
    }

    async fn spawn_dual_hostname_endpoint(
        &self,
        identity_dir: &str,
        app_backend_addr: SocketAddr,
        api_backend_addr: SocketAddr,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let handle = connect_running_dual_hostname_endpoint(
            self,
            identity_dir,
            app_backend_addr,
            api_backend_addr,
        )
        .await?;
        self.endpoint_tasks.lock().unwrap().push(handle);
        Ok(())
    }

    async fn stop_endpoints(&self) {
        let tasks = {
            let mut guard = self.endpoint_tasks.lock().unwrap();
            std::mem::take(&mut *guard)
        };
        for task in tasks {
            task.abort();
            let _ = task.await;
        }
        sleep(Duration::from_millis(50)).await;
    }

    fn push_authorization(&self, revision: &str, input: &str) {
        self.control.push_snapshot(snapshot_sse(revision, input));
    }

    async fn shutdown(mut self) {
        self.stop_endpoints().await;
        if let Some(stop_tx) = self.stop_tx.take() {
            let _ = stop_tx.send(());
        }
        let _ = self.session_task.await;
        if let Some(relay_task) = self.relay_task.take() {
            relay_task.abort();
            let _ = relay_task.await;
        }
        self.control.shutdown().await;
    }
}

#[tokio::test]
async fn managed_relay_authorization_apply_controls_traffic_and_readiness() {
    let mut harness = ManagedRelayHarness::start().await;
    let app_backend = spawn_tls_backend(
        &harness.app_backend_cert,
        &harness.app_backend_key,
        *b"pong",
    )
    .await;
    let api_backend = spawn_tls_backend(
        &harness.api_backend_cert,
        &harness.api_backend_key,
        *b"pong",
    )
    .await;

    // 1. Before first apply: readiness Unready, no successful Visitor traffic.
    if let Ok(Ok(_)) = timeout(
        Duration::from_millis(100),
        TcpStream::connect(harness.readiness_addr),
    )
    .await
    {
        panic!("readiness must stay Unready before the first successful apply");
    }
    wait_for_tls_failure(
        harness.visitor_addr,
        &harness.app_backend_cert,
        APP_HOSTNAME,
    )
    .await
    .expect("visitor traffic must not succeed before authorization apply");

    // 2. First valid apply: readiness opens, state acknowledges revision, traffic succeeds.
    let first_identity = harness.trusted_endpoint.endpoint_identity.to_string();
    harness.push_authorization(
        "rev-1",
        &format!(
            r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":["{APP_HOSTNAME}"],"allow_hosts":["{first_identity}"],"http_redirect":true}}]}}"#
        ),
    );
    wait_for_applied(&mut harness.event_rx, "rev-1").await;
    wait_for_readiness_open(harness.readiness_addr).await;
    wait_for_state_revision(&harness.control.metrics, "rev-1").await;

    harness
        .spawn_endpoint("endpoint-one", app_backend.0)
        .await
        .expect("authorized Endpoint must connect after first apply");
    sleep(Duration::from_millis(50)).await;

    let response = visitor_ping(
        harness.visitor_addr,
        &harness.app_backend_cert,
        APP_HOSTNAME,
    )
    .await
    .expect("authorized visitor traffic must succeed after first apply");
    assert_eq!(response, *b"pong");
    wait_for_unrecognized_name(harness.visitor_addr, "unknown.example.test")
        .await
        .expect("never-authorized public hostname must receive unrecognized_name");
    harness.stop_endpoints().await;

    // 3. Replacement apply: new authorization works; prior identity is denied.
    let second_identity = harness.second_endpoint.endpoint_identity.to_string();
    harness.push_authorization(
        "rev-2",
        &format!(
            r#"{{"tunnels":[{{"id":"t2","visitor_hostnames":["{API_HOSTNAME}"],"allow_hosts":["{second_identity}"],"http_redirect":true}}]}}"#
        ),
    );
    wait_for_applied(&mut harness.event_rx, "rev-2").await;
    wait_for_state_revision(&harness.control.metrics, "rev-2").await;

    harness
        .spawn_endpoint("endpoint-two", api_backend.0)
        .await
        .expect("replacement authorization must admit the new Endpoint identity");
    sleep(Duration::from_millis(50)).await;

    let api_response = visitor_ping(
        harness.visitor_addr,
        &harness.api_backend_cert,
        API_HOSTNAME,
    )
    .await
    .expect("replacement authorization must route visitor traffic");
    assert_eq!(api_response, *b"pong");
    harness.stop_endpoints().await;
    wait_for_unrecognized_name(harness.visitor_addr, APP_HOSTNAME)
        .await
        .expect("revoked public hostname must receive unrecognized_name after replacement");

    // 4. Empty tunnels apply: readiness stays ready; visitor and tunnel are unauthorized.
    harness.push_authorization("rev-empty", r#"{"tunnels":[]}"#);
    wait_for_applied(&mut harness.event_rx, "rev-empty").await;
    harness.stop_endpoints().await;
    wait_for_readiness_open(harness.readiness_addr).await;
    wait_for_unrecognized_name(harness.visitor_addr, API_HOSTNAME)
        .await
        .expect("empty authorization must answer unrecognized_name");
    if harness
        .spawn_endpoint("endpoint-two", api_backend.0)
        .await
        .is_ok()
    {
        wait_for_tls_failure(
            harness.visitor_addr,
            &harness.api_backend_cert,
            API_HOSTNAME,
        )
        .await
        .expect("empty authorization must keep visitor traffic unauthorized");
        harness.stop_endpoints().await;
    }

    // 5. Invalid candidate: rejected, prior authorization retained, prior revision reported.
    harness.push_authorization(
        "rev-bad",
        &format!(
            r#"{{"tunnels":[{{"id":"bad-tunnel","visitor_hostnames":["{RELAY_HOSTNAME}"],"allow_hosts":["{second_identity}"],"http_redirect":true}}]}}"#
        ),
    );
    wait_for_rejected(&mut harness.event_rx, "rev-bad").await;
    harness.push_authorization("rev-empty", r#"{"tunnels":[]}"#);
    wait_for_state_revision(&harness.control.metrics, "rev-empty").await;
    {
        let bodies = harness.control.metrics.state_bodies.lock().unwrap();
        assert!(
            bodies
                .iter()
                .all(|body| body.get("revision").and_then(Value::as_str) != Some("rev-bad")),
            "rejected revision must not be acknowledged to Control"
        );
    }
    wait_for_tls_failure(
        harness.visitor_addr,
        &harness.api_backend_cert,
        API_HOSTNAME,
    )
    .await
    .expect("invalid apply must retain the prior empty authorization");

    // 6. Rollback to an earlier revision applies again.
    harness.push_authorization(
        "rev-1",
        &format!(
            r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":["{APP_HOSTNAME}"],"allow_hosts":["{first_identity}"],"http_redirect":true}}]}}"#
        ),
    );
    wait_for_applied(&mut harness.event_rx, "rev-1").await;
    harness
        .spawn_endpoint("endpoint-one", app_backend.0)
        .await
        .expect("rollback must restore tunnel admission");
    sleep(Duration::from_millis(50)).await;
    let rollback_response = visitor_ping(
        harness.visitor_addr,
        &harness.app_backend_cert,
        APP_HOSTNAME,
    )
    .await
    .expect("rollback must restore visitor routing");
    assert_eq!(rollback_response, *b"pong");

    // 7. Control session survives: another snapshot applies on the same connection.
    let tls_before = harness.control.metrics.tls_accepts.load(Ordering::SeqCst);
    harness.push_authorization("rev-alive", r#"{"tunnels":[]}"#);
    wait_for_applied(&mut harness.event_rx, "rev-alive").await;
    wait_for_state_revision(&harness.control.metrics, "rev-alive").await;
    assert_eq!(
        harness.control.metrics.tls_accepts.load(Ordering::SeqCst),
        tls_before,
        "managed session should keep the existing Control connection alive"
    );
    assert!(
        harness
            .control
            .metrics
            .max_concurrent_streams
            .load(Ordering::SeqCst)
            >= 2,
        "events and state streams should remain open on one Control connection"
    );

    app_backend.1.abort();
    api_backend.1.abort();
    let _ = app_backend.1.await;
    let _ = api_backend.1.await;
    harness.shutdown().await;
}

/// Open a Tunnel connection as `identity` and follow its control-stream snapshots.
async fn connect_event_follower(
    harness: &ManagedRelayHarness,
    identity: &GeneratedEndpointIdentity,
) -> EndpointTunnel {
    let mut roots = RootCertStore::empty();
    for certificate in
        CertificateDer::pem_file_iter(harness._tempdir.path().join("relay-cert/relay.crt")).unwrap()
    {
        roots.add(certificate.unwrap()).unwrap();
    }
    let chain = CertificateDer::pem_slice_iter(identity.certificate_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(identity.private_key_pem.as_bytes()).unwrap();
    let mut endpoint = quinn::Endpoint::client(localhost(0)).unwrap();
    endpoint.set_default_client_config(make_endpoint_tunnel_h3_config(roots, chain, key).unwrap());
    let connection = endpoint
        .connect(harness.tunnel_addr, RELAY_HOSTNAME)
        .unwrap()
        .await
        .unwrap();
    EndpointTunnel::establish(
        connection,
        &RelayHostname::try_from(RELAY_HOSTNAME).unwrap(),
        Arc::new(tokio::sync::Semaphore::new(1)),
    )
    .await
    .unwrap()
}

async fn wait_for_hint(endpoint: &EndpointTunnel, expected: Option<&str>) {
    let mut state = endpoint.event_state();
    timeout(
        Duration::from_secs(5),
        state.wait_for(|state| {
            state
                .replacement_generation
                .map(|value| value.to_string())
                .as_deref()
                == expected
        }),
    )
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for replacement hint {expected:?}"))
    .unwrap();
}

#[tokio::test]
async fn managed_relay_advertises_replacement_hints_and_reports_its_generation() {
    const REPLACEMENT: &str = "01928f3e-9c1d-7fed-9cba-9876543210fe";
    let mut harness = ManagedRelayHarness::start().await;
    let identity = harness.trusted_endpoint.endpoint_identity.to_string();
    let tunnels = format!(
        r#"[{{"id":"t1","visitor_hostnames":["{APP_HOSTNAME}"],"allow_hosts":["{identity}"],"http_redirect":true}}]"#
    );

    harness.push_authorization("rev-1", &format!(r#"{{"tunnels":{tunnels}}}"#));
    wait_for_applied(&mut harness.event_rx, "rev-1").await;
    let generation = wait_for_state_revision(&harness.control.metrics, "rev-1").await;
    let endpoint = connect_event_follower(&harness, &harness.trusted_endpoint).await;
    assert_eq!(endpoint.relay_generation().to_string(), generation);
    wait_for_hint(&endpoint, None).await;

    // A hint naming another runtime is advertised as a new full snapshot.
    harness.push_authorization(
        "rev-2",
        &format!(r#"{{"tunnels":{tunnels},"replacement_generation":"{REPLACEMENT}"}}"#),
    );
    wait_for_applied(&mut harness.event_rx, "rev-2").await;
    assert_eq!(
        wait_for_state_revision(&harness.control.metrics, "rev-2").await,
        generation
    );
    wait_for_hint(&endpoint, Some(REPLACEMENT)).await;

    // A hint naming this runtime is suppressed, which clears the advertised hint.
    harness.push_authorization(
        "rev-self",
        &format!(r#"{{"tunnels":{tunnels},"replacement_generation":"{generation}"}}"#),
    );
    wait_for_applied(&mut harness.event_rx, "rev-self").await;
    wait_for_hint(&endpoint, None).await;

    harness.push_authorization(
        "rev-3",
        &format!(r#"{{"tunnels":{tunnels},"replacement_generation":"{REPLACEMENT}"}}"#),
    );
    wait_for_applied(&mut harness.event_rx, "rev-3").await;
    wait_for_hint(&endpoint, Some(REPLACEMENT)).await;

    // An invalid hint, here the retired 32-hex form, rejects the whole input: authorization and
    // the advertised hint stay.
    let mut state = endpoint.event_state();
    state.mark_unchanged();
    harness.push_authorization(
        "rev-bad",
        r#"{"tunnels":[],"replacement_generation":"fedcba9876543210fedcba9876543210"}"#,
    );
    wait_for_rejected(&mut harness.event_rx, "rev-bad").await;
    sleep(Duration::from_millis(200)).await;
    assert!(
        !state.has_changed().unwrap(),
        "rejected input must not publish"
    );
    assert!(
        timeout(Duration::from_millis(100), endpoint.closed())
            .await
            .is_err(),
        "rejected input must keep the prior authorization"
    );
    assert!(
        harness
            .control
            .metrics
            .state_bodies
            .lock()
            .unwrap()
            .iter()
            .all(|body| body.get("revision") != Some(&json!("rev-bad"))),
        "rejected revision must not be acknowledged"
    );

    drop(endpoint);
    harness.shutdown().await;
}

#[tokio::test]
async fn managed_relay_state_document_reports_tunnel_connections_and_visitors() {
    let mut harness = ManagedRelayHarness::start().await;
    let identity = harness.trusted_endpoint.endpoint_identity.to_string();
    let second = harness.second_endpoint.endpoint_identity.to_string();
    harness.push_authorization(
        "rev-1",
        &format!(
            r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":["{APP_HOSTNAME}"],"allow_hosts":["{identity}"],"http_redirect":true}},{{"id":"t2","visitor_hostnames":["{API_HOSTNAME}"],"allow_hosts":["{second}"],"http_redirect":true}}]}}"#
        ),
    );
    wait_for_applied(&mut harness.event_rx, "rev-1").await;
    let generation = wait_for_state_revision(&harness.control.metrics, "rev-1").await;

    let endpoint = connect_event_follower(&harness, &harness.trusted_endpoint).await;
    wait_for_managed_state_document(&harness.control.metrics, "t1 connected", |body| {
        body["tunnels"]["t1"] == json!(1)
    })
    .await;
    let expected = format!(
        r#"{{"revision":"rev-1","generation":"{generation}","draining":false,"tunnels":{{"t1":1,"t2":0}},"visitors":0}}"#
    );
    assert!(
        harness
            .control
            .metrics
            .state_raw_bodies
            .lock()
            .unwrap()
            .iter()
            .any(|body| body == expected.as_bytes()),
        "exact Relay state document {expected}"
    );

    // Moving the identity to t2 rehomes its connection: one document counts it exactly once.
    let before_move = state_document_count(&harness.control.metrics);
    harness.push_authorization(
        "rev-2",
        &format!(
            r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":["{APP_HOSTNAME}"],"allow_hosts":["{second}"],"http_redirect":true}},{{"id":"t2","visitor_hostnames":["{API_HOSTNAME}"],"allow_hosts":["{identity}"],"http_redirect":true}}]}}"#
        ),
    );
    wait_for_applied(&mut harness.event_rx, "rev-2").await;
    let moved = wait_for_managed_state_document_after(
        &harness.control.metrics,
        before_move,
        "rev-2",
        |body| body["revision"] == json!("rev-2"),
    )
    .await;
    assert_eq!(moved["tunnels"], json!({"t1": 0, "t2": 1}), "{moved}");

    // Closing the connection is a fact change: a new document reports it without a snapshot.
    let before_close = state_document_count(&harness.control.metrics);
    drop(endpoint);
    wait_for_managed_state_document_after(
        &harness.control.metrics,
        before_close,
        "t2 disconnected",
        |body| body["tunnels"]["t2"] == json!(0) && body["revision"] == json!("rev-2"),
    )
    .await;
    harness.shutdown().await;
}

#[tokio::test]
async fn managed_relay_drain_finishes_visitors_and_keeps_reporting_without_resuming() {
    assert_relay_drain_finishes_at_visitor_completion(true).await;
}

#[tokio::test]
async fn graceful_relay_shutdown_finishes_promptly_after_visitor_completion() {
    assert_relay_drain_finishes_at_visitor_completion(false).await;
}

async fn assert_relay_drain_finishes_at_visitor_completion(managed_drain: bool) {
    let mut harness = ManagedRelayHarness::start_with_graceful_drain(Duration::from_secs(30)).await;
    let (backend_addr, backend_started, backend_release, backend_task) = spawn_staged_tls_backend(
        &harness.app_backend_cert,
        &harness.app_backend_key,
        *b"on",
        *b"e!",
    )
    .await;
    let identity = harness.trusted_endpoint.endpoint_identity.to_string();
    let tunnels = format!(
        r#"[{{"id":"t1","visitor_hostnames":["{APP_HOSTNAME}"],"allow_hosts":["{identity}"],"http_redirect":true}}]"#
    );
    harness.push_authorization("rev-live", &format!(r#"{{"tunnels":{tunnels}}}"#));
    wait_for_applied(&mut harness.event_rx, "rev-live").await;
    wait_for_readiness_open(harness.readiness_addr).await;
    harness
        .spawn_endpoint("endpoint-one", backend_addr)
        .await
        .expect("authorized Endpoint must connect");

    // One Visitor stays in flight until the backend is released.
    let connector = TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(root_store_with(&harness.app_backend_cert))
            .with_no_client_auth(),
    ));
    let mut tls_stream = timeout(Duration::from_secs(2), async {
        loop {
            let tcp_stream = TcpStream::connect(harness.visitor_addr).await.unwrap();
            if let Ok(stream) = connector
                .connect(
                    ServerName::try_from(APP_HOSTNAME.to_owned()).unwrap(),
                    tcp_stream,
                )
                .await
            {
                break stream;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Visitor reaches the backend");
    tls_stream.write_all(b"ping").await.unwrap();
    timeout(Duration::from_secs(1), backend_started)
        .await
        .expect("backend starts responding")
        .expect("staged backend signals");
    let mut initial = [0_u8; 2];
    tls_stream.read_exact(&mut initial).await.unwrap();
    assert_eq!(&initial, b"on");
    wait_for_managed_state_document(&harness.control.metrics, "one Visitor", |body| {
        body["visitors"] == json!(1) && body["tunnels"]["t1"] == json!(1)
    })
    .await;

    if managed_drain {
        harness.push_authorization(
            "rev-drain",
            &format!(r#"{{"tunnels":{tunnels},"drain":true}}"#),
        );
        wait_for_applied(&mut harness.event_rx, "rev-drain").await;
        wait_for_managed_state_document(
            &harness.control.metrics,
            "draining with a Visitor",
            |body| {
                body["revision"] == json!("rev-drain")
                    && body["draining"] == json!(true)
                    && body["visitors"] == json!(1)
            },
        )
        .await;
    } else {
        harness.begin_graceful();
    }
    wait_for_readiness_closed(harness.readiness_addr).await;
    let mut relay_task = harness
        .relay_task
        .take()
        .expect("harness owns the Relay task");
    assert!(
        timeout(Duration::from_millis(100), &mut relay_task)
            .await
            .is_err(),
        "drain waits for the in-flight Visitor"
    );
    wait_for_tls_failure(
        harness.visitor_addr,
        &harness.app_backend_cert,
        APP_HOSTNAME,
    )
    .await
    .expect("a draining Relay places no new Visitors");
    assert!(
        !matches!(
            timeout(
                Duration::from_secs(1),
                harness.spawn_endpoint("endpoint-one", backend_addr)
            )
            .await,
            Ok(Ok(()))
        ),
        "a draining Relay refuses new Tunnel connections"
    );

    // Finishing the backend response alone leaves the Visitor's TCP write direction open.
    backend_release.notify_one();
    let mut rest = [0_u8; 2];
    tls_stream.read_exact(&mut rest).await.unwrap();
    assert_eq!(&rest, b"e!");
    timeout(Duration::from_secs(2), backend_task)
        .await
        .expect("backend finishes its response")
        .expect("backend task");
    assert!(
        timeout(Duration::from_millis(100), &mut relay_task)
            .await
            .is_err(),
        "an open Visitor write direction is still in flight after the response finishes"
    );
    tls_stream
        .shutdown()
        .await
        .expect("Visitor closes its write direction");
    let mut tail = Vec::new();
    timeout(Duration::from_secs(2), tls_stream.read_to_end(&mut tail))
        .await
        .expect("Visitor reaches EOF")
        .expect("Visitor tail survives drain");
    assert!(tail.is_empty());
    // Leave a wide gap from the 30 s safety deadline: quiescence should end the drain.
    timeout(Duration::from_secs(3), &mut relay_task)
        .await
        .expect("drain completes at quiescence without waiting for the deadline")
        .expect("Relay task")
        .expect("drain is not a failure");
    if managed_drain {
        wait_for_managed_state_document(&harness.control.metrics, "quiescent", |body| {
            body["draining"] == json!(true)
                && body["visitors"] == json!(0)
                && body["tunnels"]["t1"] == json!(0)
        })
        .await;

        // A later input without drain applies and reports, but serving never resumes.
        harness.push_authorization("rev-after", &format!(r#"{{"tunnels":{tunnels}}}"#));
        wait_for_applied(&mut harness.event_rx, "rev-after").await;
        wait_for_managed_state_document(&harness.control.metrics, "still draining", |body| {
            body["revision"] == json!("rev-after") && body["draining"] == json!(true)
        })
        .await;
        assert!(TcpStream::connect(harness.readiness_addr).await.is_err());
        assert!(TcpStream::connect(harness.visitor_addr).await.is_err());
    }

    harness.shutdown().await;
}

#[tokio::test]
async fn managed_relay_identity_revocation_closes_live_work_and_denies_new_handshakes() {
    let mut harness = ManagedRelayHarness::start().await;
    let app_backend = spawn_tls_backend(
        &harness.app_backend_cert,
        &harness.app_backend_key,
        *b"pong",
    )
    .await;

    let first_identity = harness.trusted_endpoint.endpoint_identity.to_string();
    let second_identity = harness.second_endpoint.endpoint_identity.to_string();
    harness.push_authorization(
        "rev-1",
        &format!(
            r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":["{APP_HOSTNAME}"],"allow_hosts":["{first_identity}"],"http_redirect":true}}]}}"#
        ),
    );
    wait_for_applied(&mut harness.event_rx, "rev-1").await;
    wait_for_readiness_open(harness.readiness_addr).await;

    harness
        .spawn_endpoint("endpoint-one", app_backend.0)
        .await
        .expect("authorized Endpoint must connect");
    sleep(Duration::from_millis(50)).await;
    let response = visitor_ping(
        harness.visitor_addr,
        &harness.app_backend_cert,
        APP_HOSTNAME,
    )
    .await
    .expect("authorized visitor traffic must succeed");
    assert_eq!(response, *b"pong");

    // Replace authorization while endpoint-one is still connected.
    harness.push_authorization(
        "rev-2",
        &format!(
            r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":["{APP_HOSTNAME}"],"allow_hosts":["{second_identity}"],"http_redirect":true}}]}}"#
        ),
    );
    wait_for_applied(&mut harness.event_rx, "rev-2").await;
    wait_for_state_revision(&harness.control.metrics, "rev-2").await;
    wait_for_readiness_open(harness.readiness_addr).await;

    wait_for_tls_failure(
        harness.visitor_addr,
        &harness.app_backend_cert,
        APP_HOSTNAME,
    )
    .await
    .expect("revoked identity live visitor traffic must fail");
    match connect_running_endpoint(&harness, "endpoint-one", app_backend.0).await {
        Err(_) => {}
        Ok(handle) => {
            // QUIC may surface ApplicationVerificationFailure after connect returns.
            sleep(Duration::from_millis(50)).await;
            wait_for_tls_failure(
                harness.visitor_addr,
                &harness.app_backend_cert,
                APP_HOSTNAME,
            )
            .await
            .expect("revoked identity must not serve after a new handshake attempt");
            handle.abort();
            let _ = handle.await;
        }
    }

    harness
        .spawn_endpoint("endpoint-two", app_backend.0)
        .await
        .expect("replacement identity must connect");
    sleep(Duration::from_millis(50)).await;
    let replacement = visitor_ping(
        harness.visitor_addr,
        &harness.app_backend_cert,
        APP_HOSTNAME,
    )
    .await
    .expect("replacement identity must serve visitor traffic");
    assert_eq!(replacement, *b"pong");
    wait_for_readiness_open(harness.readiness_addr).await;

    app_backend.1.abort();
    let _ = app_backend.1.await;
    harness.shutdown().await;
}

#[tokio::test]
async fn managed_relay_hostname_only_revocation_resets_only_affected_streams() {
    let mut harness = ManagedRelayHarness::start().await;
    let app_backend = spawn_tls_backend(
        &harness.app_backend_cert,
        &harness.app_backend_key,
        *b"pong",
    )
    .await;
    let (api_backend_addr, api_backend_started, api_backend_release, api_backend_task) =
        spawn_staged_tls_backend(
            &harness.api_backend_cert,
            &harness.api_backend_key,
            *b"po",
            *b"ng",
        )
        .await;

    let identity = harness.trusted_endpoint.endpoint_identity.to_string();
    harness.push_authorization(
        "rev-both",
        &format!(
            r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":["{APP_HOSTNAME}","{API_HOSTNAME}"],"allow_hosts":["{identity}"],"http_redirect":true}}]}}"#
        ),
    );
    wait_for_applied(&mut harness.event_rx, "rev-both").await;
    wait_for_readiness_open(harness.readiness_addr).await;

    harness
        .spawn_dual_hostname_endpoint("endpoint-one", app_backend.0, api_backend_addr)
        .await
        .expect("dual-hostname Endpoint must connect");
    sleep(Duration::from_millis(50)).await;

    let app_response = visitor_ping(
        harness.visitor_addr,
        &harness.app_backend_cert,
        APP_HOSTNAME,
    )
    .await
    .expect("APP hostname must work before hostname-only revocation");
    assert_eq!(app_response, *b"pong");
    // Hold one placed API Visitor session open across the revocation.
    let (mut api_session, api_wire) = connect_recorded_tls(
        harness.visitor_addr,
        &harness.api_backend_cert,
        API_HOSTNAME,
    )
    .await
    .expect("API hostname must work before hostname-only revocation");
    api_session.write_all(b"ping").await.unwrap();
    let mut first_chunk = [0_u8; 2];
    api_session.read_exact(&mut first_chunk).await.unwrap();
    assert_eq!(&first_chunk, b"po");
    timeout(Duration::from_secs(2), api_backend_started)
        .await
        .expect("staged backend must signal")
        .expect("staged backend signals");
    let wire_before_revocation = api_wire.lock().unwrap().len();

    harness.push_authorization(
        "rev-app-only",
        &format!(
            r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":["{APP_HOSTNAME}"],"allow_hosts":["{identity}"],"http_redirect":true}}]}}"#
        ),
    );
    wait_for_applied(&mut harness.event_rx, "rev-app-only").await;
    wait_for_state_revision(&harness.control.metrics, "rev-app-only").await;

    // The placed session is closed, never handed plaintext alert bytes mid-stream: no
    // wire bytes at all arrive after revocation.
    let mut rest = Vec::new();
    let _ = timeout(Duration::from_secs(2), api_session.read_to_end(&mut rest))
        .await
        .expect("revoked placed Visitor must close");
    assert!(
        rest.is_empty(),
        "revoked placed Visitor must receive no more bytes"
    );
    let after_revocation = api_wire.lock().unwrap()[wire_before_revocation..].to_vec();
    assert!(
        after_revocation.is_empty(),
        "revoked placed Visitor must receive no wire bytes after revocation: {after_revocation:02x?}"
    );
    api_backend_release.notify_one();

    wait_for_unrecognized_name(harness.visitor_addr, API_HOSTNAME)
        .await
        .expect("revoked hostname must receive unrecognized_name");
    let still_app = visitor_ping(
        harness.visitor_addr,
        &harness.app_backend_cert,
        APP_HOSTNAME,
    )
    .await
    .expect("retained hostname must keep working on the same connected Endpoint");
    assert_eq!(still_app, *b"pong");

    app_backend.1.abort();
    api_backend_task.abort();
    let _ = app_backend.1.await;
    let _ = api_backend_task.await;
    harness.shutdown().await;
}

#[tokio::test]
async fn managed_relay_http_redirect_flip_keeps_placed_visitors_and_https_routing() {
    let mut harness = ManagedRelayHarness::start().await;
    let app_backend = spawn_tls_backend(
        &harness.app_backend_cert,
        &harness.app_backend_key,
        *b"pong",
    )
    .await;
    let (api_backend_addr, api_backend_started, api_backend_release, api_backend_task) =
        spawn_staged_tls_backend(
            &harness.api_backend_cert,
            &harness.api_backend_key,
            *b"po",
            *b"ng",
        )
        .await;

    let identity = harness.trusted_endpoint.endpoint_identity.to_string();
    let tunnels = |http_redirect: bool| {
        format!(
            r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":["{APP_HOSTNAME}","{API_HOSTNAME}"],"allow_hosts":["{identity}"],"http_redirect":{http_redirect}}}]}}"#
        )
    };
    harness.push_authorization("rev-redirect-on", &tunnels(true));
    wait_for_applied(&mut harness.event_rx, "rev-redirect-on").await;
    wait_for_readiness_open(harness.readiness_addr).await;
    harness
        .spawn_dual_hostname_endpoint("endpoint-one", app_backend.0, api_backend_addr)
        .await
        .expect("dual-hostname Endpoint must connect");
    sleep(Duration::from_millis(50)).await;

    // Hold one placed API Visitor session open across the flag flip.
    let (mut api_session, _api_wire) = connect_recorded_tls(
        harness.visitor_addr,
        &harness.api_backend_cert,
        API_HOSTNAME,
    )
    .await
    .expect("API hostname must work before the flag flip");
    api_session.write_all(b"ping").await.unwrap();
    let mut first_chunk = [0_u8; 2];
    api_session.read_exact(&mut first_chunk).await.unwrap();
    assert_eq!(&first_chunk, b"po");
    timeout(Duration::from_secs(2), api_backend_started)
        .await
        .expect("staged backend must signal")
        .expect("staged backend signals");

    harness.push_authorization("rev-redirect-off", &tunnels(false));
    wait_for_applied(&mut harness.event_rx, "rev-redirect-off").await;
    wait_for_state_revision(&harness.control.metrics, "rev-redirect-off").await;

    api_backend_release.notify_one();
    let mut rest = Vec::new();
    timeout(Duration::from_secs(2), api_session.read_to_end(&mut rest))
        .await
        .expect("placed Visitor must finish")
        .expect("placed Visitor must read its remaining bytes");
    assert_eq!(
        rest, b"ng",
        "a flag-only flip must not reset placed Visitors"
    );
    let app_after = visitor_ping(
        harness.visitor_addr,
        &harness.app_backend_cert,
        APP_HOSTNAME,
    )
    .await
    .expect("new HTTPS Visitors must still route after the flag flip");
    assert_eq!(app_after, *b"pong");

    app_backend.1.abort();
    api_backend_task.abort();
    let _ = app_backend.1.await;
    let _ = api_backend_task.await;
    harness.shutdown().await;
}

#[tokio::test]
async fn managed_relay_unrelated_identity_survives_targeted_revocation() {
    let mut harness = ManagedRelayHarness::start().await;
    let app_backend = spawn_tls_backend(
        &harness.app_backend_cert,
        &harness.app_backend_key,
        *b"pong",
    )
    .await;
    let api_backend = spawn_tls_backend(
        &harness.api_backend_cert,
        &harness.api_backend_key,
        *b"pong",
    )
    .await;

    let first_identity = harness.trusted_endpoint.endpoint_identity.to_string();
    let second_identity = harness.second_endpoint.endpoint_identity.to_string();
    harness.push_authorization(
        "rev-both",
        &format!(
            r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":["{APP_HOSTNAME}"],"allow_hosts":["{first_identity}"],"http_redirect":true}},{{"id":"t2","visitor_hostnames":["{API_HOSTNAME}"],"allow_hosts":["{second_identity}"],"http_redirect":true}}]}}"#
        ),
    );
    wait_for_applied(&mut harness.event_rx, "rev-both").await;
    wait_for_readiness_open(harness.readiness_addr).await;

    harness
        .spawn_endpoint("endpoint-one", app_backend.0)
        .await
        .expect("endpoint-one must connect");
    harness
        .spawn_endpoint("endpoint-two", api_backend.0)
        .await
        .expect("endpoint-two must connect");
    sleep(Duration::from_millis(50)).await;

    assert_eq!(
        visitor_ping(
            harness.visitor_addr,
            &harness.app_backend_cert,
            APP_HOSTNAME
        )
        .await
        .expect("APP must work before targeted revocation"),
        *b"pong"
    );
    assert_eq!(
        visitor_ping(
            harness.visitor_addr,
            &harness.api_backend_cert,
            API_HOSTNAME
        )
        .await
        .expect("API must work before targeted revocation"),
        *b"pong"
    );

    harness.push_authorization(
        "rev-drop-one",
        &format!(
            r#"{{"tunnels":[{{"id":"t2","visitor_hostnames":["{API_HOSTNAME}"],"allow_hosts":["{second_identity}"],"http_redirect":true}}]}}"#
        ),
    );
    wait_for_applied(&mut harness.event_rx, "rev-drop-one").await;
    wait_for_state_revision(&harness.control.metrics, "rev-drop-one").await;

    wait_for_tls_failure(
        harness.visitor_addr,
        &harness.app_backend_cert,
        APP_HOSTNAME,
    )
    .await
    .expect("revoked endpoint-one/APP must fail");
    let api_still = visitor_ping(
        harness.visitor_addr,
        &harness.api_backend_cert,
        API_HOSTNAME,
    )
    .await
    .expect("unrelated endpoint-two/API must survive targeted revocation");
    assert_eq!(api_still, *b"pong");

    app_backend.1.abort();
    api_backend.1.abort();
    let _ = app_backend.1.await;
    let _ = api_backend.1.await;
    harness.shutdown().await;
}

#[tokio::test]
async fn managed_relay_retains_authorization_through_control_session_loss() {
    let mut harness = ManagedRelayHarness::start().await;
    let app_backend = spawn_tls_backend(
        &harness.app_backend_cert,
        &harness.app_backend_key,
        *b"pong",
    )
    .await;

    let identity = harness.trusted_endpoint.endpoint_identity.to_string();
    let auth_input = format!(
        r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":["{APP_HOSTNAME}"],"allow_hosts":["{identity}"],"http_redirect":true}}]}}"#
    );
    harness.push_authorization("rev-1", &auth_input);
    wait_for_applied(&mut harness.event_rx, "rev-1").await;
    wait_for_readiness_open(harness.readiness_addr).await;
    wait_for_state_revision(&harness.control.metrics, "rev-1").await;

    harness
        .spawn_endpoint("endpoint-one", app_backend.0)
        .await
        .expect("authorized Endpoint must connect");
    sleep(Duration::from_millis(50)).await;
    assert_eq!(
        visitor_ping(
            harness.visitor_addr,
            &harness.app_backend_cert,
            APP_HOSTNAME
        )
        .await
        .expect("visitor traffic must work before session loss"),
        *b"pong"
    );

    let tls_before = harness.control.metrics.tls_accepts.load(Ordering::SeqCst);
    let reports_before = harness.control.metrics.state_bodies.lock().unwrap().len();
    harness
        .control
        .push_snapshot("event: patch\ndata: {}\n\n".to_owned());
    wait_for_reconnecting(&mut harness.event_rx).await;

    wait_for_readiness_open(harness.readiness_addr).await;
    assert_eq!(
        visitor_ping(
            harness.visitor_addr,
            &harness.app_backend_cert,
            APP_HOSTNAME
        )
        .await
        .expect("authorization must be retained while Control reconnects"),
        *b"pong"
    );

    harness.push_authorization("rev-1", &auth_input);
    timeout(Duration::from_secs(5), async {
        loop {
            let resumed = {
                let bodies = harness.control.metrics.state_bodies.lock().unwrap();
                if bodies.len() > reports_before {
                    assert_eq!(
                        bodies.last().and_then(|body| body.get("revision")),
                        Some(&json!("rev-1")),
                        "equal revision after reconnect must be acknowledged"
                    );
                    true
                } else {
                    false
                }
            };
            if resumed {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("equal revision after reconnect must be acknowledged");
    assert!(
        harness.control.metrics.tls_accepts.load(Ordering::SeqCst) > tls_before,
        "Control reconnect must open a new TLS connection"
    );

    app_backend.1.abort();
    let _ = app_backend.1.await;
    harness.shutdown().await;
}

#[tokio::test]
async fn managed_relay_applies_authorization_change_during_graceful_drain() {
    let mut harness = ManagedRelayHarness::start_with_graceful_drain(Duration::from_secs(5)).await;
    let (backend_addr, backend_started, backend_release, backend_task) = spawn_staged_tls_backend(
        &harness.app_backend_cert,
        &harness.app_backend_key,
        *b"on",
        *b"e!",
    )
    .await;

    let identity = harness.trusted_endpoint.endpoint_identity.to_string();
    harness.push_authorization(
        "rev-live",
        &format!(
            r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":["{APP_HOSTNAME}"],"allow_hosts":["{identity}"],"http_redirect":true}}]}}"#
        ),
    );
    wait_for_applied(&mut harness.event_rx, "rev-live").await;
    wait_for_readiness_open(harness.readiness_addr).await;

    harness
        .spawn_endpoint("endpoint-one", backend_addr)
        .await
        .expect("authorized Endpoint must connect");
    sleep(Duration::from_millis(50)).await;

    let connector = TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(root_store_with(&harness.app_backend_cert))
            .with_no_client_auth(),
    ));
    let tcp_stream = TcpStream::connect(harness.visitor_addr).await.unwrap();
    let mut tls_stream = connector
        .connect(
            ServerName::try_from(APP_HOSTNAME.to_owned()).unwrap(),
            tcp_stream,
        )
        .await
        .unwrap();
    tls_stream.write_all(b"ping").await.unwrap();

    timeout(Duration::from_secs(1), backend_started)
        .await
        .expect("timed out waiting for the first backend response chunk")
        .expect("staged backend should signal once the first response chunk is sent");

    let mut initial_bytes = [0_u8; 2];
    tls_stream.read_exact(&mut initial_bytes).await.unwrap();
    assert_eq!(&initial_bytes, b"on");

    harness.begin_graceful();
    wait_for_readiness_closed(harness.readiness_addr).await;
    let mut relay_task = harness
        .relay_task
        .take()
        .expect("graceful drain harness owns the Relay task");
    assert!(
        timeout(Duration::from_millis(100), &mut relay_task)
            .await
            .is_err(),
        "graceful drain must stay alive while the landed stream is still active"
    );

    harness.push_authorization("rev-drain-revoke", r#"{"tunnels":[]}"#);
    wait_for_applied(&mut harness.event_rx, "rev-drain-revoke").await;
    wait_for_state_revision(&harness.control.metrics, "rev-drain-revoke").await;

    let mut rest = [0_u8; 2];
    let aborted = timeout(Duration::from_secs(1), tls_stream.read_exact(&mut rest)).await;
    assert!(
        matches!(aborted, Ok(Err(_)) | Err(_)),
        "authorization revocation during drain must abort the landed stream immediately"
    );
    drop(backend_release);

    timeout(Duration::from_secs(2), &mut relay_task)
        .await
        .expect("Relay should complete after revocation clears active streams")
        .expect("Relay task should join cleanly")
        .expect("Relay shutdown should succeed");

    backend_task.abort();
    let _ = backend_task.await;
    harness.shutdown().await;
}

#[tokio::test]
async fn managed_relay_closes_managed_session_immediately_on_fast_shutdown() {
    let mut harness = ManagedRelayHarness::start_with_graceful_drain(Duration::from_secs(5)).await;
    let identity = harness.trusted_endpoint.endpoint_identity.to_string();
    harness.push_authorization(
        "rev-live",
        &format!(
            r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":["{APP_HOSTNAME}"],"allow_hosts":["{identity}"],"http_redirect":true}}]}}"#
        ),
    );
    wait_for_applied(&mut harness.event_rx, "rev-live").await;
    wait_for_readiness_open(harness.readiness_addr).await;
    wait_for_state_revision(&harness.control.metrics, "rev-live").await;

    assert!(
        harness
            .control
            .metrics
            .concurrent_streams
            .load(Ordering::SeqCst)
            >= 1,
        "SSE downlink should remain open after the first apply"
    );

    let reports_before = harness.control.metrics.state_bodies.lock().unwrap().len();
    harness.begin_fast();

    let mut session_task = std::mem::replace(&mut harness.session_task, tokio::spawn(async {}));
    timeout(Duration::from_secs(2), &mut session_task)
        .await
        .expect("fast shutdown must close the Managed session immediately")
        .expect("session task should join cleanly");

    timeout(Duration::from_secs(2), async {
        loop {
            if harness
                .control
                .metrics
                .concurrent_streams
                .load(Ordering::SeqCst)
                == 0
            {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("fast shutdown must drop the SSE downlink");

    let mut relay_task = harness
        .relay_task
        .take()
        .expect("fast shutdown harness owns the Relay task");
    timeout(Duration::from_secs(2), &mut relay_task)
        .await
        .expect("fast shutdown must complete Relay runtime promptly")
        .expect("Relay task should join cleanly")
        .expect("Relay shutdown should succeed");

    // After the session closes, Control must not receive further applied-state writes.
    sleep(Duration::from_millis(100)).await;
    let reports_after = harness.control.metrics.state_bodies.lock().unwrap().len();
    assert_eq!(
        reports_after, reports_before,
        "closed Managed session must not send state acknowledgments"
    );

    harness.stop_tx.take();
    harness.control.shutdown().await;
}

fn write_endpoint_identity_material(
    directory: &std::path::Path,
    identity: &GeneratedEndpointIdentity,
) {
    fs::create_dir_all(directory).unwrap();
    fs::write(directory.join("endpoint.key"), &identity.private_key_pem).unwrap();
}

fn write_endpoint_config(
    base: &std::path::Path,
    identity_dir: &str,
    backend_addr: SocketAddr,
) -> std::path::PathBuf {
    let path = base.join(format!("{identity_dir}.toml"));
    fs::write(
        &path,
        format!(
            r#"
relays = ["{RELAY_HOSTNAME}"]
ca-file = "relay-cert/relay.crt"
identity-key = "{identity_dir}/endpoint.key"

[[service]]
name = "svc-1"
visitor-hostnames = ["*"]
backend = "tcp://{backend_addr}"
"#
        ),
    )
    .unwrap();
    path
}

fn write_dual_hostname_endpoint_config(
    base: &std::path::Path,
    identity_dir: &str,
    app_backend_addr: SocketAddr,
    api_backend_addr: SocketAddr,
) -> std::path::PathBuf {
    let path = base.join(format!("{identity_dir}-dual.toml"));
    fs::write(
        &path,
        format!(
            r#"
relays = ["{RELAY_HOSTNAME}"]
ca-file = "relay-cert/relay.crt"
identity-key = "{identity_dir}/endpoint.key"

[[service]]
name = "svc-2"
visitor-hostnames = ["{APP_HOSTNAME}"]
backend = "tcp://{app_backend_addr}"

[[service]]
name = "svc-3"
visitor-hostnames = ["{API_HOSTNAME}"]
backend = "tcp://{api_backend_addr}"
"#
        ),
    )
    .unwrap();
    path
}

async fn connect_running_endpoint(
    harness: &ManagedRelayHarness,
    identity_dir: &str,
    backend_addr: SocketAddr,
) -> Result<JoinHandle<()>, Box<dyn std::error::Error + Send + Sync>> {
    let config_path = write_endpoint_config(harness._tempdir.path(), identity_dir, backend_addr);
    let settings = load_endpoint_config(&config_path)?;
    let endpoint =
        PreparedEndpoint::connect_to(&settings, localhost(0), harness.tunnel_addr).await?;
    Ok(tokio::spawn(async move {
        let _ = endpoint.run().await;
    }))
}

async fn connect_running_dual_hostname_endpoint(
    harness: &ManagedRelayHarness,
    identity_dir: &str,
    app_backend_addr: SocketAddr,
    api_backend_addr: SocketAddr,
) -> Result<JoinHandle<()>, Box<dyn std::error::Error + Send + Sync>> {
    let config_path = write_dual_hostname_endpoint_config(
        harness._tempdir.path(),
        identity_dir,
        app_backend_addr,
        api_backend_addr,
    );
    let settings = load_endpoint_config(&config_path)?;
    let endpoint =
        PreparedEndpoint::connect_to(&settings, localhost(0), harness.tunnel_addr).await?;
    Ok(tokio::spawn(async move {
        let _ = endpoint.run().await;
    }))
}

async fn wait_for_applied(
    event_rx: &mut mpsc::UnboundedReceiver<ManagedSessionEvent>,
    revision: &str,
) {
    timeout(Duration::from_secs(5), async {
        loop {
            match event_rx.recv().await {
                Some(ManagedSessionEvent::Applied { revision: applied }) if applied == revision => {
                    break;
                }
                Some(_) => {}
                None => panic!("managed session event channel closed"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for Applied {{ revision: {revision} }}"));
}

async fn wait_for_rejected(
    event_rx: &mut mpsc::UnboundedReceiver<ManagedSessionEvent>,
    revision: &str,
) {
    timeout(Duration::from_secs(5), async {
        loop {
            match event_rx.recv().await {
                Some(ManagedSessionEvent::Rejected { revision: rejected })
                    if rejected == revision =>
                {
                    break;
                }
                Some(_) => {}
                None => panic!("managed session event channel closed"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for Rejected {{ revision: {revision} }}"));
}

async fn wait_for_reconnecting(event_rx: &mut mpsc::UnboundedReceiver<ManagedSessionEvent>) {
    timeout(Duration::from_secs(5), async {
        loop {
            match event_rx.recv().await {
                Some(ManagedSessionEvent::Reconnecting { .. }) => break,
                Some(_) => {}
                None => panic!("managed session event channel closed"),
            }
        }
    })
    .await
    .expect("timed out waiting for ManagedSessionEvent::Reconnecting");
}

/// Wait for a state document matching `predicate` and return it.
async fn wait_for_managed_state_document(
    metrics: &FixtureMetrics,
    description: &str,
    predicate: impl Fn(&Value) -> bool,
) -> Value {
    wait_for_managed_state_document_after(metrics, 0, description, predicate).await
}

/// Number of state documents received so far, to wait only for later ones.
fn state_document_count(metrics: &FixtureMetrics) -> usize {
    metrics.state_bodies.lock().unwrap().len()
}

/// Wait for a state document sent after the first `skip` documents that matches `predicate`.
async fn wait_for_managed_state_document_after(
    metrics: &FixtureMetrics,
    skip: usize,
    description: &str,
    predicate: impl Fn(&Value) -> bool,
) -> Value {
    timeout(Duration::from_secs(5), async {
        loop {
            let found = metrics
                .state_bodies
                .lock()
                .unwrap()
                .iter()
                .skip(skip)
                .rev()
                .find(|body| predicate(body))
                .cloned();
            if let Some(body) = found {
                break body;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        let bodies = metrics.state_bodies.lock().unwrap().clone();
        panic!("timed out waiting for a state document with {description}: {bodies:?}")
    })
}

/// Wait for a state document reporting `revision` and return the Relay generation it reports.
async fn wait_for_state_revision(metrics: &FixtureMetrics, revision: &str) -> String {
    let body = timeout(Duration::from_secs(5), async {
        loop {
            let found = metrics
                .state_bodies
                .lock()
                .unwrap()
                .iter()
                .find(|body| body.get("revision") == Some(&json!(revision)))
                .cloned();
            if let Some(body) = found {
                break body;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for state revision {revision}"));
    let fields = body.as_object().expect("state body is a JSON object");
    let mut keys: Vec<_> = fields.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        ["draining", "generation", "revision", "tunnels", "visitors"],
        "Relay state document fields: {body}"
    );
    let generation = fields["generation"]
        .as_str()
        .expect("generation is a string")
        .to_owned();
    let parsed = uuid::Uuid::try_parse(&generation).expect("generation is a UUID");
    assert_eq!(
        parsed.hyphenated().to_string(),
        generation,
        "generation is in canonical lowercase hyphenated form"
    );
    assert_eq!(
        parsed.get_version_num(),
        7,
        "generation is a UUIDv7: {generation}"
    );
    generation
}

async fn wait_for_readiness_open(readiness_addr: SocketAddr) {
    timeout(Duration::from_secs(2), async {
        loop {
            if TcpStream::connect(readiness_addr).await.is_ok() {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("readiness must open after the first successful apply");
}

async fn wait_for_readiness_closed(readiness_addr: SocketAddr) {
    timeout(Duration::from_secs(2), async {
        loop {
            if TcpStream::connect(readiness_addr).await.is_err() {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("readiness must close when graceful drain begins");
}

fn snapshot_sse(revision: &str, input: &str) -> String {
    format!("event: snapshot\ndata: {{\"revision\":\"{revision}\",\"input\":{input}}}\n\n")
}

type ResponseBody = HttpBoxBody<Bytes, Infallible>;

fn empty_body() -> ResponseBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

fn boxed_stream<S>(stream: S) -> ResponseBody
where
    S: Stream<Item = Result<Frame<Bytes>, Infallible>> + Send + Sync + 'static,
{
    StreamBody::new(stream)
        .map_err(|never| match never {})
        .boxed()
}

async fn handle_request(
    request: Request<Incoming>,
    metrics: Arc<FixtureMetrics>,
    snapshots: Arc<AsyncMutex<mpsc::UnboundedReceiver<String>>>,
    connection_session_id: Arc<Mutex<Option<String>>>,
) -> Result<Response<ResponseBody>, Infallible> {
    let path = request.uri().path().to_owned();
    if path == RELAY_EVENTS_PATH {
        let request_markers: Vec<String> = request
            .headers()
            .get_all("runewarp-contract")
            .iter()
            .map(|value| value.to_str().unwrap().to_owned())
            .collect();
        metrics
            .request_contract_headers
            .lock()
            .unwrap()
            .push(request_markers);
        let request_generations: Vec<String> = request
            .headers()
            .get_all("runewarp-relay-generation")
            .iter()
            .map(|value| value.to_str().unwrap().to_owned())
            .collect();
        metrics
            .request_relay_generation_headers
            .lock()
            .unwrap()
            .push(request_generations);
        let session_id = uuid::Uuid::now_v7().to_string();
        *connection_session_id.lock().unwrap() = Some(session_id.clone());
        metrics
            .admitted_session_ids
            .lock()
            .unwrap()
            .push(session_id.clone());
        metrics.begin_stream();
        let metrics_drop = metrics.clone();
        let body = boxed_stream(SnapshotFeedStream {
            snapshots,
            pending: None,
            metrics: Some(metrics_drop),
        });
        let mut response = Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/event-stream")
            .header("runewarp-session-id", session_id);
        for marker in metrics.response_contract_markers.lock().unwrap().iter() {
            response = response.header("runewarp-contract", marker);
        }
        return Ok(response.body(body).unwrap());
    }

    if path == RELAY_STATE_PATH {
        let ids: Vec<_> = request
            .headers()
            .get_all("runewarp-session-id")
            .iter()
            .map(|id| id.to_str().unwrap().to_owned())
            .collect();
        let expected = connection_session_id
            .lock()
            .unwrap()
            .clone()
            .expect("state PUT requires an admitted downlink session ID");
        assert_eq!(ids, [expected.as_str()]);
        metrics.state_session_ids.lock().unwrap().push(expected);
        metrics.begin_stream();
        let body = request.collect().await.unwrap().to_bytes();
        let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        metrics.state_bodies.lock().unwrap().push(parsed);
        metrics.state_raw_bodies.lock().unwrap().push(body);
        metrics.state_statuses.lock().unwrap().push(204);
        metrics.end_stream();
        return Ok(Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(empty_body())
            .unwrap());
    }

    Ok(Response::builder()
        .status(StatusCode::NOT_FOUND)
        .body(empty_body())
        .unwrap())
}

struct SnapshotFeedStream {
    snapshots: Arc<AsyncMutex<mpsc::UnboundedReceiver<String>>>,
    pending: Option<String>,
    metrics: Option<Arc<FixtureMetrics>>,
}

impl Stream for SnapshotFeedStream {
    type Item = Result<Frame<Bytes>, Infallible>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if let Some(payload) = this.pending.take() {
            return Poll::Ready(Some(Ok(Frame::data(Bytes::from(payload)))));
        }
        let mut guard = match this.snapshots.try_lock() {
            Ok(guard) => guard,
            Err(_) => {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        };
        match guard.poll_recv(cx) {
            Poll::Ready(Some(payload)) => Poll::Ready(Some(Ok(Frame::data(Bytes::from(payload))))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for SnapshotFeedStream {
    fn drop(&mut self) {
        if let Some(metrics) = self.metrics.take() {
            metrics.end_stream();
        }
    }
}

fn build_control_acceptor(
    material: &ControlMtlsMaterial,
    admission: &PinnedSpkiAdmission,
) -> TlsAcceptor {
    let endpoint_verifier = admission.verifier();
    let control_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(material.control_cert_pem.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
    let control_key = PrivateKeyDer::from_pem_slice(material.control_key_pem.as_bytes()).unwrap();
    let mut control_config = ServerConfig::builder()
        .with_client_cert_verifier(endpoint_verifier)
        .with_single_cert(control_certs, control_key)
        .unwrap();
    control_config.alpn_protocols = vec![CONTROL_ALPN_H2.to_vec()];
    TlsAcceptor::from(Arc::new(control_config))
}

fn localhost(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

fn make_self_signed_cert(server_name: &str) -> (CertificateDer<'static>, Vec<u8>) {
    let certified_key = generate_simple_self_signed(vec![server_name.to_owned()]).unwrap();
    (
        CertificateDer::from(certified_key.cert),
        certified_key.signing_key.serialize_der(),
    )
}

fn private_key_from_der(der: &[u8]) -> PrivateKeyDer<'static> {
    PrivatePkcs8KeyDer::from(der.to_vec()).into()
}

fn root_store_with(certificate: &CertificateDer<'static>) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    roots
}

async fn spawn_tls_backend(
    certificate: &CertificateDer<'static>,
    private_key: &[u8],
    response: [u8; 4],
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind(localhost(0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(
        RustlsServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], private_key_from_der(private_key))
            .unwrap(),
    ));

    let task = tokio::spawn(async move {
        loop {
            let (tcp_stream, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let mut tls_stream = acceptor.accept(tcp_stream).await.unwrap();
                let mut request = [0_u8; 4];
                tls_stream.read_exact(&mut request).await.unwrap();
                assert_eq!(&request, b"ping");
                tls_stream.write_all(&response).await.unwrap();
                let _ = tls_stream.shutdown().await;
            });
        }
    });

    (addr, task)
}

async fn spawn_staged_tls_backend(
    certificate: &CertificateDer<'static>,
    private_key: &[u8],
    first_chunk: [u8; 2],
    second_chunk: [u8; 2],
) -> (
    SocketAddr,
    oneshot::Receiver<()>,
    Arc<Notify>,
    JoinHandle<()>,
) {
    let listener = TcpListener::bind(localhost(0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(
        RustlsServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], private_key_from_der(private_key))
            .unwrap(),
    ));
    let (started_tx, started_rx) = oneshot::channel();
    let release = Arc::new(Notify::new());
    let release_for_task = release.clone();

    let task = tokio::spawn(async move {
        let (tcp_stream, _) = listener.accept().await.unwrap();
        let mut tls_stream = acceptor.accept(tcp_stream).await.unwrap();
        let mut request = [0_u8; 4];
        tls_stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"ping");
        tls_stream.write_all(&first_chunk).await.unwrap();
        tls_stream.flush().await.unwrap();
        let _ = started_tx.send(());
        release_for_task.notified().await;
        let _ = tls_stream.write_all(&second_chunk).await;
        let _ = tls_stream.shutdown().await;
    });

    (addr, started_rx, release, task)
}

async fn visitor_ping(
    visitor_addr: SocketAddr,
    backend_cert: &CertificateDer<'static>,
    server_name: &str,
) -> io::Result<[u8; 4]> {
    timeout(Duration::from_secs(2), async {
        loop {
            match request_tls_response(visitor_addr, backend_cert, server_name).await {
                Ok(response) => return Ok(response),
                Err(_) => sleep(Duration::from_millis(10)).await,
            }
        }
    })
    .await
    .map_err(io::Error::other)?
}

async fn wait_for_tls_failure(
    visitor_addr: SocketAddr,
    backend_cert: &CertificateDer<'static>,
    server_name: &str,
) -> io::Result<()> {
    timeout(Duration::from_secs(2), async {
        loop {
            if request_tls_response(visitor_addr, backend_cert, server_name)
                .await
                .is_err()
            {
                return Ok(());
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(io::Error::other)?
}

/// Retry new Visitor handshakes until one fails with a fatal `unrecognized_name` alert.
async fn wait_for_unrecognized_name(visitor_addr: SocketAddr, server_name: &str) -> io::Result<()> {
    timeout(Duration::from_secs(2), async {
        loop {
            // The alert precedes any certificate, so the client trusts nothing.
            let connector = TlsConnector::from(Arc::new(
                rustls::ClientConfig::builder()
                    .with_root_certificates(RootCertStore::empty())
                    .with_no_client_auth(),
            ));
            let tcp_stream = TcpStream::connect(visitor_addr).await?;
            let name = ServerName::try_from(server_name.to_owned()).map_err(io::Error::other)?;
            if let Err(error) = connector.connect(name, tcp_stream).await
                && rustls_error(&error)
                    == Some(&rustls::Error::AlertReceived(
                        rustls::AlertDescription::UnrecognisedName,
                    ))
            {
                return Ok(());
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(io::Error::other)?
}

fn rustls_error(error: &io::Error) -> Option<&rustls::Error> {
    error.get_ref()?.downcast_ref::<rustls::Error>()
}

/// Every byte read from the Visitor TCP socket, beneath TLS.
type WireRecord = Arc<Mutex<Vec<u8>>>;

async fn connect_recorded_tls(
    visitor_addr: SocketAddr,
    backend_cert: &CertificateDer<'static>,
    server_name: &str,
) -> io::Result<(tokio_rustls::client::TlsStream<RecordingStream>, WireRecord)> {
    let connector = TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(root_store_with(backend_cert))
            .with_no_client_auth(),
    ));
    let record = WireRecord::default();
    let tcp_stream = RecordingStream {
        inner: TcpStream::connect(visitor_addr).await?,
        record: record.clone(),
    };
    let server_name = ServerName::try_from(server_name.to_owned()).map_err(io::Error::other)?;
    Ok((connector.connect(server_name, tcp_stream).await?, record))
}

struct RecordingStream {
    inner: TcpStream,
    record: WireRecord,
}

impl AsyncRead for RecordingStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let filled = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = poll {
            self.record
                .lock()
                .unwrap()
                .extend_from_slice(&buf.filled()[filled..]);
        }
        poll
    }
}

impl AsyncWrite for RecordingStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn request_tls_response(
    visitor_addr: SocketAddr,
    backend_cert: &CertificateDer<'static>,
    server_name: &str,
) -> io::Result<[u8; 4]> {
    let connector = TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(root_store_with(backend_cert))
            .with_no_client_auth(),
    ));
    let tcp_stream = TcpStream::connect(visitor_addr).await?;
    let server_name = ServerName::try_from(server_name.to_owned()).map_err(io::Error::other)?;
    let mut tls_stream = connector.connect(server_name, tcp_stream).await?;
    tls_stream.write_all(b"ping").await?;
    let mut response = [0_u8; 4];
    tls_stream.read_exact(&mut response).await?;
    Ok(response)
}

/// TLS backend that sends the first half of `tag`, then the rest once `gate` opens, so a
/// test can hold placed Visitor streams open across an Authorization replacement.
async fn spawn_gated_tls_backend(
    certificate: &CertificateDer<'static>,
    private_key: &[u8],
    tag: [u8; 4],
    gate: tokio::sync::watch::Receiver<bool>,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind(localhost(0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(
        RustlsServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], private_key_from_der(private_key))
            .unwrap(),
    ));
    let task = tokio::spawn(async move {
        loop {
            let (tcp_stream, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            let mut gate = gate.clone();
            tokio::spawn(async move {
                let Ok(mut tls_stream) = acceptor.accept(tcp_stream).await else {
                    return;
                };
                let mut request = [0_u8; 4];
                if tls_stream.read_exact(&mut request).await.is_err() {
                    return;
                }
                let _ = tls_stream.write_all(&tag[..2]).await;
                let _ = tls_stream.flush().await;
                let _ = gate.wait_for(|open| *open).await;
                let _ = tls_stream.write_all(&tag[2..]).await;
                let _ = tls_stream.shutdown().await;
            });
        }
    });
    (addr, task)
}

/// A placed Visitor stream that has received the first half of its backend's tag.
async fn open_held_visitor(
    visitor_addr: SocketAddr,
    certificate: &CertificateDer<'static>,
    server_name: &str,
    expected_half: &[u8; 2],
) -> tokio_rustls::client::TlsStream<TcpStream> {
    timeout(Duration::from_secs(2), async {
        loop {
            let attempt = async {
                let connector = TlsConnector::from(Arc::new(
                    rustls::ClientConfig::builder()
                        .with_root_certificates(root_store_with(certificate))
                        .with_no_client_auth(),
                ));
                let tcp_stream = TcpStream::connect(visitor_addr).await?;
                let name =
                    ServerName::try_from(server_name.to_owned()).map_err(io::Error::other)?;
                let mut tls_stream = connector.connect(name, tcp_stream).await?;
                tls_stream.write_all(b"ping").await?;
                let mut half = [0_u8; 2];
                tls_stream.read_exact(&mut half).await?;
                Ok::<_, io::Error>((tls_stream, half))
            }
            .await;
            match attempt {
                Ok((stream, half)) if &half == expected_half => return stream,
                Ok((_, half)) => panic!("{server_name} reached the wrong backend: {half:?}"),
                Err(_) => sleep(Duration::from_millis(10)).await,
            }
        }
    })
    .await
    .expect("held Visitor must open")
}

async fn assert_visitor_reset(mut stream: tokio_rustls::client::TlsStream<TcpStream>, name: &str) {
    let mut rest = Vec::new();
    let _ = timeout(Duration::from_secs(2), stream.read_to_end(&mut rest))
        .await
        .unwrap_or_else(|_| panic!("{name} Visitor stream must be reset"));
    assert!(
        rest.is_empty(),
        "{name} must receive no more bytes: {rest:?}"
    );
}

#[tokio::test]
async fn managed_relay_wildcard_carve_outs_move_hostnames_and_reset_only_moved_streams() {
    let mut harness = ManagedRelayHarness::start().await;
    let (wildcard_cert, wildcard_key) = make_self_signed_cert("*.example.test");
    let (wild_gate, wild_gate_rx) = tokio::sync::watch::channel(false);
    let (carve_gate, carve_gate_rx) = tokio::sync::watch::channel(true);
    let wild_backend =
        spawn_gated_tls_backend(&wildcard_cert, &wildcard_key, *b"wild", wild_gate_rx).await;
    let carve_backend =
        spawn_gated_tls_backend(&wildcard_cert, &wildcard_key, *b"carv", carve_gate_rx).await;

    let wild_identity = harness.trusted_endpoint.endpoint_identity.to_string();
    let carve_identity = harness.second_endpoint.endpoint_identity.to_string();
    let wildcard_only = format!(
        r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":["*.example.test"],"allow_hosts":["{wild_identity}"],"http_redirect":true}}]}}"#
    );
    let with_carve_out = format!(
        r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":["*.example.test"],"allow_hosts":["{wild_identity}"],"http_redirect":true}},{{"id":"t2","visitor_hostnames":["{APP_HOSTNAME}","keep.example.test"],"allow_hosts":["{carve_identity}"],"http_redirect":true}}]}}"#
    );
    // Drops only the APP carve-out; t2 stays live with its other exact name.
    let carve_out_removed = format!(
        r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":["*.example.test"],"allow_hosts":["{wild_identity}"],"http_redirect":true}},{{"id":"t2","visitor_hostnames":["keep.example.test"],"allow_hosts":["{carve_identity}"],"http_redirect":true}}]}}"#
    );

    harness.push_authorization("rev-wild", &wildcard_only);
    wait_for_applied(&mut harness.event_rx, "rev-wild").await;
    harness
        .spawn_endpoint("endpoint-one", wild_backend.0)
        .await
        .expect("wildcard Endpoint must connect");

    // Both names route through the wildcard Tunnel; hold one placed stream for each.
    let app_on_wildcard =
        open_held_visitor(harness.visitor_addr, &wildcard_cert, APP_HOSTNAME, b"wi").await;
    let mut api_on_wildcard =
        open_held_visitor(harness.visitor_addr, &wildcard_cert, API_HOSTNAME, b"wi").await;

    // Adding the carve-out moves only APP; its stream resets, API's survives.
    harness.push_authorization("rev-carve", &with_carve_out);
    wait_for_applied(&mut harness.event_rx, "rev-carve").await;
    wait_for_state_revision(&harness.control.metrics, "rev-carve").await;
    assert_visitor_reset(app_on_wildcard, APP_HOSTNAME).await;
    wild_gate.send(true).unwrap();
    let mut rest = [0_u8; 2];
    api_on_wildcard.read_exact(&mut rest).await.unwrap();
    assert_eq!(&rest, b"ld", "unmoved stream must finish");

    // The carve-out Tunnel has no connection yet: APP must not fall through.
    wait_for_tls_failure(harness.visitor_addr, &wildcard_cert, APP_HOSTNAME)
        .await
        .expect("offline exact Tunnel must not fall through to the wildcard");
    assert_eq!(
        visitor_ping(harness.visitor_addr, &wildcard_cert, "other.example.test")
            .await
            .unwrap(),
        *b"wild"
    );

    harness
        .spawn_endpoint("endpoint-two", carve_backend.0)
        .await
        .expect("carve-out Endpoint must connect");
    assert_eq!(
        visitor_ping(harness.visitor_addr, &wildcard_cert, APP_HOSTNAME)
            .await
            .unwrap(),
        *b"carv"
    );

    // Removing the carve-out hands APP back to the wildcard while both Tunnels stay live:
    // only APP's stream resets; the stream for t2's remaining name survives.
    carve_gate.send(false).unwrap();
    let app_on_carve =
        open_held_visitor(harness.visitor_addr, &wildcard_cert, APP_HOSTNAME, b"ca").await;
    let mut keep_on_carve = open_held_visitor(
        harness.visitor_addr,
        &wildcard_cert,
        "keep.example.test",
        b"ca",
    )
    .await;
    harness.push_authorization("rev-unwild", &carve_out_removed);
    wait_for_applied(&mut harness.event_rx, "rev-unwild").await;
    wait_for_state_revision(&harness.control.metrics, "rev-unwild").await;
    assert_visitor_reset(app_on_carve, APP_HOSTNAME).await;
    carve_gate.send(true).unwrap();
    let mut rest = [0_u8; 2];
    keep_on_carve.read_exact(&mut rest).await.unwrap();
    assert_eq!(
        &rest, b"rv",
        "stream for the retained exact name must finish"
    );
    assert_eq!(
        visitor_ping(harness.visitor_addr, &wildcard_cert, APP_HOSTNAME)
            .await
            .unwrap(),
        *b"wild"
    );
    wait_for_unrecognized_name(harness.visitor_addr, "example.test")
        .await
        .expect("a wildcard never covers its parent");

    wild_backend.1.abort();
    carve_backend.1.abort();
    harness.shutdown().await;
}

/// Marks the child process of the Relay-hostname redaction test.
const RELAY_HOSTNAME_LOG_CHILD: &str = "RUNEWARP_RELAY_HOSTNAME_LOG_TEST_CHILD";
const IDENTITY: &str = "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md";

#[test]
fn a_tunnel_claiming_the_relay_hostname_logs_its_position_not_the_hostname() {
    const NAME: &str = "a_tunnel_claiming_the_relay_hostname_logs_its_position_not_the_hostname";
    if std::env::var(RELAY_HOSTNAME_LOG_CHILD).is_ok() {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                // The process-wide logger on the real stderr, as `runewarp relay` installs it.
                runewarp::runtime_log::install(runewarp::LogLevel::Info, runewarp::LogFormat::Json)
                    .unwrap();
                let mut harness = ManagedRelayHarness::start().await;
                let hostname = RELAY_HOSTNAME.to_ascii_uppercase();
                harness.push_authorization(
                    "rev-bad",
                    &format!(
                        r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":["{APP_HOSTNAME}","{hostname}."],"allow_hosts":["{IDENTITY}"]}}]}}"#
                    ),
                );
                wait_for_rejected(&mut harness.event_rx, "rev-bad").await;
                harness.shutdown().await;
            });
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", NAME, "--test-threads=1", "--nocapture"])
        .env(RELAY_HOSTNAME_LOG_CHILD, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}\n{stderr}"
    );
    // Startup lines name the configured Relay hostname by design; the rejection must not.
    let rejections = stderr
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|line| line["message"] == "managed session role input rejected")
        .collect::<Vec<_>>();
    assert_eq!(rejections.len(), 1, "{stderr}");
    assert_eq!(
        rejections[0]["error"], "tunnels[0].visitor_hostnames[1] must not be the Relay hostname",
        "{stderr}"
    );
    assert!(
        !rejections[0]
            .to_string()
            .to_ascii_lowercase()
            .contains(RELAY_HOSTNAME),
        "{stderr}"
    );
}

#[tokio::test]
async fn rejected_visitor_networks_snapshot_keeps_prior_policy() {
    let mut harness = ManagedRelayHarness::start().await;
    let (backend_addr, _backend_task) = spawn_tls_backend(
        &harness.app_backend_cert,
        &harness.app_backend_key,
        *b"ok!!",
    )
    .await;
    let identity = harness.trusted_endpoint.endpoint_identity.to_string();

    // Apply initial policy restricting app.example.test to 203.0.113.0/24 (refusing 127.0.0.1).
    harness.push_authorization(
        "rev-scoped",
        &format!(
            r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":["{APP_HOSTNAME}"],"allow_hosts":["{identity}"],"visitor_networks":["203.0.113.0/24"]}}]}}"#
        ),
    );
    wait_for_applied(&mut harness.event_rx, "rev-scoped").await;
    wait_for_readiness_open(harness.readiness_addr).await;
    harness
        .spawn_endpoint("endpoint-one", backend_addr)
        .await
        .expect("authorized Endpoint must connect");

    // Push rejected snapshots (`null` and invalid CIDR); both must be rejected and keep prior policy.
    harness.push_authorization(
        "rev-null",
        &format!(
            r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":["{APP_HOSTNAME}"],"allow_hosts":["{identity}"],"visitor_networks":null}}]}}"#
        ),
    );
    wait_for_rejected(&mut harness.event_rx, "rev-null").await;

    harness.push_authorization(
        "rev-bad-cidr",
        &format!(
            r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":["{APP_HOSTNAME}"],"allow_hosts":["{identity}"],"visitor_networks":["127.0.0.1"]}}]}}"#
        ),
    );
    wait_for_rejected(&mut harness.event_rx, "rev-bad-cidr").await;

    // 127.0.0.1 is still refused under the retained policy.
    let connector = TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(root_store_with(&harness.app_backend_cert))
            .with_no_client_auth(),
    ));
    let tcp_stream = TcpStream::connect(harness.visitor_addr).await.unwrap();
    let error = connector
        .connect(
            ServerName::try_from(APP_HOSTNAME.to_owned()).unwrap(),
            tcp_stream,
        )
        .await
        .expect_err("127.0.0.1 must still be refused after rejected updates");
    assert_eq!(
        error.kind(),
        io::ErrorKind::InvalidData,
        "expected unrecognized_name alert, got {error:?}"
    );

    // Now widen to 127.0.0.0/8 and confirm 127.0.0.1 reaches the backend.
    harness.push_authorization(
        "rev-allow-loopback",
        &format!(
            r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":["{APP_HOSTNAME}"],"allow_hosts":["{identity}"],"visitor_networks":["127.0.0.0/8"]}}]}}"#
        ),
    );
    wait_for_applied(&mut harness.event_rx, "rev-allow-loopback").await;

    let tcp_stream = TcpStream::connect(harness.visitor_addr).await.unwrap();
    let mut tls_stream = connector
        .connect(
            ServerName::try_from(APP_HOSTNAME.to_owned()).unwrap(),
            tcp_stream,
        )
        .await
        .expect("127.0.0.1 must succeed after widening");
    tls_stream.write_all(b"ping").await.unwrap();
    let mut reply = [0_u8; 4];
    tls_stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ok!!");
    harness.shutdown().await;
}

#[tokio::test]
async fn managed_relay_requires_contract_marker_2_before_readiness_or_apply() {
    for (label, markers) in [
        ("marker-1", vec!["1".to_owned()]),
        ("missing", vec![]),
        ("duplicate", vec!["2".to_owned(), "2".to_owned()]),
        ("wrong", vec!["3".to_owned()]),
    ] {
        let mut harness = ManagedRelayHarness::start_with_contract_markers(markers).await;
        let identity = harness.trusted_endpoint.endpoint_identity.to_string();
        harness.push_authorization(
            "rev-refused",
            &format!(
                r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":["{APP_HOSTNAME}"],"allow_hosts":["{identity}"]}}]}}"#
            ),
        );

        let first_event = timeout(Duration::from_secs(5), harness.event_rx.recv())
            .await
            .expect("relay session event")
            .expect("event channel open");
        assert!(
            matches!(first_event, ManagedSessionEvent::Reconnecting { .. }),
            "{label}: expected Reconnecting before any apply, got {first_event:?}"
        );
        // Wait for at least one retry to prove no fallback to marker 1.
        timeout(Duration::from_secs(5), async {
            loop {
                if harness
                    .control
                    .metrics
                    .request_contract_headers
                    .lock()
                    .unwrap()
                    .len()
                    >= 2
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("relay should retry events request");
        let sent = harness
            .control
            .metrics
            .request_contract_headers
            .lock()
            .unwrap()
            .clone();
        assert!(
            sent.iter().all(|headers| headers == &["2"]),
            "{label}: every events request must send only marker 2, got {sent:?}"
        );
        assert!(
            harness
                .control
                .metrics
                .state_bodies
                .lock()
                .unwrap()
                .is_empty(),
            "{label}: rejected session must never PUT state"
        );
        if let Ok(Ok(_)) = timeout(
            Duration::from_millis(100),
            TcpStream::connect(harness.readiness_addr),
        )
        .await
        {
            panic!("{label}: readiness must stay Unready when contract marker is rejected");
        }
        harness.shutdown().await;
    }

    // Matching marker 2 applies authorization, opens readiness, and reports state.
    let mut harness = ManagedRelayHarness::start_with_contract_markers(vec!["2".to_owned()]).await;
    let identity = harness.trusted_endpoint.endpoint_identity.to_string();
    harness.push_authorization(
        "rev-marker-2",
        &format!(
            r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":["{APP_HOSTNAME}"],"allow_hosts":["{identity}"]}}]}}"#
        ),
    );
    wait_for_applied(&mut harness.event_rx, "rev-marker-2").await;
    wait_for_state_revision(&harness.control.metrics, "rev-marker-2").await;
    TcpStream::connect(harness.readiness_addr)
        .await
        .expect("readiness must open once marker 2 snapshot applies");
    let sent = harness
        .control
        .metrics
        .request_contract_headers
        .lock()
        .unwrap()
        .clone();
    assert_eq!(sent, vec![vec!["2".to_owned()]]);
    harness.shutdown().await;
}

#[tokio::test]
async fn managed_relay_runtime_binds_generation_at_open_keeps_it_on_reconnect_and_mints_fresh_on_restart()
 {
    let tempdir = tempfile::tempdir().unwrap();
    let material = generate_control_mtls_material("runewarp-relay-gen");
    let control =
        ControlFixture::start_with_contract_markers(&material, vec!["2".to_owned()]).await;

    let relay_hostname = RelayHostname::try_from(RELAY_HOSTNAME).unwrap();
    generate_self_signed_relay_certificate(
        &tempdir.path().join("relay-cert/relay.crt"),
        &tempdir.path().join("relay-cert/relay.key"),
        &relay_hostname,
    )
    .unwrap();
    write_control_ca_and_certs(tempdir.path().join("control").as_path(), &material);
    write_control_endpoint_as_relay_identity(
        &tempdir.path().join("relay-identity/identity.key"),
        &material,
    );
    let data_dir = tempdir.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    fs::write(
        tempdir.path().join("relay.toml"),
        format!(
            r#"
control = "localhost:{}"
ca-file = "control/ca.crt"
hostname = "{RELAY_HOSTNAME}"
cert-file = "relay-cert/relay.crt"
key-file = "relay-cert/relay.key"
identity-key = "relay-identity/identity.key"
readiness-listeners = ["127.0.0.1:0"]
visitor-listeners = ["127.0.0.1:0"]
tunnel-listeners = ["127.0.0.1:0"]
http-redirect-listeners = ["127.0.0.1:0"]
"#,
            control.port
        ),
    )
    .unwrap();
    let settings = load_relay_config(&tempdir.path().join("relay.toml")).unwrap();
    let endpoint = generate_endpoint_identity().unwrap();
    let endpoint_id = endpoint.endpoint_identity.to_string();

    // Runtime 1 starts: Control observes runewarp-relay-generation at stream open BEFORE any snapshot.
    let gen1 = runewarp::RelayRuntimeGeneration::generate();
    let gen1_text = gen1.to_string();
    let runtime1 = runewarp::RelayRuntime::prepare(&settings, localhost(0), localhost(0), gen1)
        .await
        .expect("runtime 1 prepares");
    let shutdown1 = runtime1.shutdown();
    let task1 = tokio::spawn(runtime1.run());

    timeout(Duration::from_secs(5), async {
        loop {
            if !control
                .metrics
                .request_relay_generation_headers
                .lock()
                .unwrap()
                .is_empty()
            {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("Control must observe Relay generation at stream open before first snapshot");

    assert_eq!(
        control
            .metrics
            .request_relay_generation_headers
            .lock()
            .unwrap()[0],
        vec![gen1_text.clone()]
    );
    assert!(
        control.metrics.state_bodies.lock().unwrap().is_empty(),
        "no state PUT before first snapshot"
    );

    // First snapshot applies and reports state with gen1 and session1.
    control.push_snapshot(format!(
        "event: snapshot\ndata: {{\"revision\":\"rev-same\",\"input\":{{\"tunnels\":[{{\"id\":\"t1\",\"visitor_hostnames\":[\"{APP_HOSTNAME}\"],\"allow_hosts\":[\"{endpoint_id}\"]}}]}}}}\n\n"
    ));
    timeout(Duration::from_secs(5), async {
        loop {
            if !control.metrics.state_bodies.lock().unwrap().is_empty() {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("runtime 1 must PUT state after first snapshot");
    {
        let bodies = control.metrics.state_bodies.lock().unwrap();
        assert_eq!(bodies[0]["revision"], json!("rev-same"));
        assert_eq!(bodies[0]["generation"], json!(gen1_text));
        assert_eq!(bodies[0]["tunnels"], json!({"t1": 0}));
    }

    // Force reconnect within the same RelayRuntime process.
    let reports_before = control.metrics.state_bodies.lock().unwrap().len();
    control.push_snapshot("event: patch\ndata: {}\n\n".to_owned());
    timeout(Duration::from_secs(5), async {
        loop {
            if control
                .metrics
                .request_relay_generation_headers
                .lock()
                .unwrap()
                .len()
                >= 2
            {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("runtime 1 must reconnect");

    // Reconnect sends the EXACT same Relay generation and gets a fresh session incarnation.
    assert_eq!(
        control
            .metrics
            .request_relay_generation_headers
            .lock()
            .unwrap()[1],
        vec![gen1_text.clone()]
    );
    {
        let sessions = control.metrics.admitted_session_ids.lock().unwrap();
        assert_ne!(sessions[0], sessions[1]);
        assert_ne!(sessions[1], gen1_text);
    }

    // Push fresh input under the EXACT SAME Revision text; runtime 1 must apply it and PUT fresh full state.
    control.push_snapshot(format!(
        "event: snapshot\ndata: {{\"revision\":\"rev-same\",\"input\":{{\"tunnels\":[{{\"id\":\"t2\",\"visitor_hostnames\":[\"{API_HOSTNAME}\"],\"allow_hosts\":[\"{endpoint_id}\"]}}]}}}}\n\n"
    ));
    timeout(Duration::from_secs(5), async {
        loop {
            if control.metrics.state_bodies.lock().unwrap().len() > reports_before {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("runtime 1 must apply fresh input and PUT full state on reconnect even when Revision repeats");
    {
        let bodies = control.metrics.state_bodies.lock().unwrap();
        let latest = bodies.last().unwrap();
        assert_eq!(latest["revision"], json!("rev-same"));
        assert_eq!(latest["generation"], json!(gen1_text));
        assert_eq!(latest["tunnels"], json!({"t2": 0}));
    }
    {
        let state_sessions = control.metrics.state_session_ids.lock().unwrap();
        assert_ne!(state_sessions[0], *state_sessions.last().unwrap());
    }

    shutdown1.begin_fast();
    task1.await.unwrap().expect("runtime 1 exits cleanly");

    // Runtime 2 (process restart) mints a fresh RelayRuntimeGeneration and binds it at stream open.
    let gen2 = runewarp::RelayRuntimeGeneration::generate();
    assert_ne!(gen1, gen2);
    let gen2_text = gen2.to_string();
    let runtime2 = runewarp::RelayRuntime::prepare(&settings, localhost(0), localhost(0), gen2)
        .await
        .expect("runtime 2 prepares");
    let shutdown2 = runtime2.shutdown();
    let task2 = tokio::spawn(runtime2.run());

    timeout(Duration::from_secs(5), async {
        loop {
            if control
                .metrics
                .request_relay_generation_headers
                .lock()
                .unwrap()
                .len()
                >= 3
            {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("Control must observe fresh Relay generation on restart before first snapshot");

    assert_eq!(
        control
            .metrics
            .request_relay_generation_headers
            .lock()
            .unwrap()[2],
        vec![gen2_text]
    );

    shutdown2.begin_fast();
    task2.await.unwrap().expect("runtime 2 exits cleanly");
    control.shutdown().await;
}

#[tokio::test]
async fn managed_relay_refuses_identity_change_on_reconnect_and_fresh_process_requires_fresh_input()
{
    let logs = log_capture::Logs::default();
    let _ = tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .finish(),
    );

    let tempdir = tempfile::tempdir().unwrap();
    let material = generate_control_mtls_material("runewarp-relay-id-a");
    let replacement_relay_key = runewarp::IdentityKey::generate().unwrap().to_pem();
    let control =
        ControlFixture::start_with_contract_markers(&material, vec!["2".to_owned()]).await;
    control.admission.pin_key(&replacement_relay_key);

    let relay_hostname = RelayHostname::try_from(RELAY_HOSTNAME).unwrap();
    generate_self_signed_relay_certificate(
        &tempdir.path().join("relay-cert/relay.crt"),
        &tempdir.path().join("relay-cert/relay.key"),
        &relay_hostname,
    )
    .unwrap();
    write_control_ca_and_certs(tempdir.path().join("control").as_path(), &material);
    let relay_identity_path = tempdir.path().join("relay-identity/identity.key");
    write_control_endpoint_as_relay_identity(&relay_identity_path, &material);
    let data_dir = tempdir.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    fs::write(
        tempdir.path().join("relay.toml"),
        format!(
            r#"
control = "localhost:{}"
ca-file = "control/ca.crt"
hostname = "{RELAY_HOSTNAME}"
cert-file = "relay-cert/relay.crt"
key-file = "relay-cert/relay.key"
identity-key = "relay-identity/identity.key"
readiness-listeners = ["127.0.0.1:0"]
visitor-listeners = ["127.0.0.1:0"]
tunnel-listeners = ["127.0.0.1:0"]
http-redirect-listeners = ["127.0.0.1:0"]
"#,
            control.port
        ),
    )
    .unwrap();
    let settings1 = load_relay_config(&tempdir.path().join("relay.toml")).unwrap();
    let endpoint = generate_endpoint_identity().unwrap();
    let endpoint_id = endpoint.endpoint_identity.to_string();

    // 1. Running Managed Relay applies initial snapshot and becomes ready.
    let gen1 = runewarp::RelayRuntimeGeneration::generate();
    let runtime1 = runewarp::RelayRuntime::prepare(&settings1, localhost(0), localhost(0), gen1)
        .await
        .expect("runtime 1 prepares");
    let readiness1 = runtime1.readiness_addr().expect("readiness listener");
    let shutdown1 = runtime1.shutdown();
    let task1 = tokio::spawn(runtime1.run());

    control.push_snapshot(format!(
        "event: snapshot\ndata: {{\"revision\":\"rev-1\",\"input\":{{\"tunnels\":[{{\"id\":\"t1\",\"visitor_hostnames\":[\"{APP_HOSTNAME}\"],\"allow_hosts\":[\"{endpoint_id}\"]}}]}}}}\n\n"
    ));
    wait_for_readiness_open(readiness1).await;
    wait_for_state_revision(&control.metrics, "rev-1").await;
    assert_eq!(control.metrics.tls_accepts.load(Ordering::SeqCst), 1);

    // 2. Replace Relay identity key on disk under the running process and force reconnect.
    let logged_before = logs.read().len();
    fs::write(&relay_identity_path, &replacement_relay_key).unwrap();
    control.push_snapshot("event: patch\ndata: {}\n\n".to_owned());

    // Wait until the reconnect attempt actually runs and logs the actionable refusal diagnostic.
    timeout(Duration::from_secs(5), async {
        loop {
            let captured = logs.read();
            let after = &captured[logged_before..];
            if after.contains("identity fingerprint changed")
                && after.contains("restart the process")
            {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "running Managed Relay must log an actionable restart-required refusal; got logs:\n{}",
            logs.read()
        )
    });
    assert_eq!(
        control.metrics.tls_accepts.load(Ordering::SeqCst),
        1,
        "running Managed Relay must refuse changed identity and never open a new Control stream"
    );
    assert_eq!(
        control
            .metrics
            .request_relay_generation_headers
            .lock()
            .unwrap()
            .len(),
        1
    );

    let _ = shutdown1.begin_fast();
    let _ = timeout(Duration::from_secs(5), task1).await;

    // 3. Fresh Managed Relay process with the replacement key must require fresh Control input
    //    before opening readiness or admitting traffic.
    let settings2 = load_relay_config(&tempdir.path().join("relay.toml")).unwrap();
    let gen2 = runewarp::RelayRuntimeGeneration::generate();
    let runtime2 = runewarp::RelayRuntime::prepare(&settings2, localhost(0), localhost(0), gen2)
        .await
        .expect("runtime 2 prepares with replacement key");
    let readiness2 = runtime2.readiness_addr().expect("readiness listener 2");
    let shutdown2 = runtime2.shutdown();
    let task2 = tokio::spawn(runtime2.run());

    timeout(Duration::from_secs(5), async {
        loop {
            if control.metrics.tls_accepts.load(Ordering::SeqCst) >= 2 {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("fresh Relay process with replacement key must connect to Control");

    assert!(
        TcpStream::connect(readiness2).await.is_err(),
        "fresh Relay process must stay unready until fresh Control input applies"
    );

    control.push_snapshot(format!(
        "event: snapshot\ndata: {{\"revision\":\"rev-2\",\"input\":{{\"tunnels\":[{{\"id\":\"t1\",\"visitor_hostnames\":[\"{APP_HOSTNAME}\"],\"allow_hosts\":[\"{endpoint_id}\"]}}]}}}}\n\n"
    ));
    wait_for_readiness_open(readiness2).await;
    wait_for_state_revision(&control.metrics, "rev-2").await;

    let _ = shutdown2.begin_fast();
    let _ = timeout(Duration::from_secs(5), task2).await;
    control.shutdown().await;
}

/// Decrements an active backend connection counter on drop and wakes waiters when it reaches zero.
struct ActiveBackendGuard {
    active: Arc<AtomicUsize>,
    zero_notify: Arc<Notify>,
}

impl Drop for ActiveBackendGuard {
    fn drop(&mut self) {
        if self.active.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.zero_notify.notify_waiters();
        }
    }
}

/// Real TLS backend supporting raw TCP echo, RFC 6455 WebSocket frames, and HTTP/2 (`h2`).
async fn spawn_multiprotocol_tls_backend(
    cert: &CertificateDer<'static>,
    key_der: &[u8],
) -> (
    SocketAddr,
    Arc<AtomicUsize>,
    Arc<Notify>,
    Arc<Notify>,
    JoinHandle<()>,
) {
    let mut server_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.clone()],
            PrivatePkcs8KeyDer::from(key_der.to_vec()).into(),
        )
        .unwrap();
    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
    let listener = TcpListener::bind(localhost(0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let active = Arc::new(AtomicUsize::new(0));
    let zero_notify = Arc::new(Notify::new());
    let hold_reached = Arc::new(Notify::new());
    let task_active = active.clone();
    let task_zero = zero_notify.clone();
    let task_hold = hold_reached.clone();

    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let active = task_active.clone();
            let zero_notify = task_zero.clone();
            let hold_reached = task_hold.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                active.fetch_add(1, Ordering::SeqCst);
                let _guard = ActiveBackendGuard {
                    active,
                    zero_notify,
                };
                let is_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
                if is_h2 {
                    let service = hyper::service::service_fn(
                        move |req: hyper::Request<hyper::body::Incoming>| {
                            let hold_reached = hold_reached.clone();
                            async move {
                                if req.uri().path() == "/hold" {
                                    hold_reached.notify_waiters();
                                    // Hold this stream open until the connection is reset.
                                    std::future::pending::<()>().await;
                                }
                                Ok::<_, std::convert::Infallible>(hyper::Response::new(
                                    http_body_util::Full::new(bytes::Bytes::from_static(b"h2-ok")),
                                ))
                            }
                        },
                    );
                    let _ = hyper::server::conn::http2::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                    .await;
                    return;
                }
                let mut prefix = [0_u8; 4];
                if tls.read_exact(&mut prefix).await.is_err() {
                    return;
                }
                if &prefix == b"GET " {
                    // RFC 6455 WebSocket upgrade handshake, then masked text-frame echo.
                    let mut req = prefix.to_vec();
                    let mut byte = [0_u8; 1];
                    while !req.ends_with(b"\r\n\r\n") && req.len() < 4096 {
                        if tls.read_exact(&mut byte).await.is_err() {
                            return;
                        }
                        req.push(byte[0]);
                    }
                    let response = b"HTTP/1.1 101 Switching Protocols\r\n\
                        Upgrade: websocket\r\n\
                        Connection: Upgrade\r\n\
                        Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
                    if tls.write_all(response).await.is_err() {
                        return;
                    }
                    loop {
                        let mut hdr = [0_u8; 2];
                        if tls.read_exact(&mut hdr).await.is_err() {
                            return;
                        }
                        let len = (hdr[1] & 0x7f) as usize;
                        let mut mask = [0_u8; 4];
                        if tls.read_exact(&mut mask).await.is_err() {
                            return;
                        }
                        let mut payload = vec![0_u8; len];
                        if tls.read_exact(&mut payload).await.is_err() {
                            return;
                        }
                        for (i, b) in payload.iter_mut().enumerate() {
                            *b ^= mask[i % 4];
                        }
                        let mut frame = Vec::with_capacity(2 + payload.len());
                        frame.push(0x81);
                        frame.push(payload.len() as u8);
                        frame.extend_from_slice(&payload);
                        if tls.write_all(&frame).await.is_err() {
                            return;
                        }
                    }
                } else {
                    if tls.write_all(&prefix).await.is_err() {
                        return;
                    }
                    let mut buf = [0_u8; 256];
                    loop {
                        match tls.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                if tls.write_all(&buf[..n]).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, active, zero_notify, hold_reached, task)
}

async fn spawn_tls_echo_backend(
    cert: &CertificateDer<'static>,
    key_der: &[u8],
) -> (SocketAddr, JoinHandle<()>) {
    let server_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.clone()],
            PrivatePkcs8KeyDer::from(key_der.to_vec()).into(),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
    let listener = TcpListener::bind(localhost(0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buf = [0_u8; 256];
                loop {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if tls.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, task)
}

async fn spawn_plaintext_echo_backend() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind(localhost(0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 256];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, task)
}

async fn connect_tls_client(
    visitor_addr: SocketAddr,
    backend_cert: &CertificateDer<'static>,
    hostname: &str,
    alpn: &[&[u8]],
) -> io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let mut roots = RootCertStore::empty();
    roots.add(backend_cert.clone()).unwrap();
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect(visitor_addr).await?;
    let server_name = ServerName::try_from(hostname.to_owned()).unwrap();
    connector.connect(server_name, tcp).await
}

async fn ws_roundtrip(
    stream: &mut tokio_rustls::client::TlsStream<TcpStream>,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let mask = [0x12_u8, 0x34, 0x56, 0x78];
    let mut frame = Vec::with_capacity(6 + payload.len());
    frame.push(0x81);
    frame.push(0x80 | (payload.len() as u8));
    frame.extend_from_slice(&mask);
    for (i, b) in payload.iter().enumerate() {
        frame.push(b ^ mask[i % 4]);
    }
    stream.write_all(&frame).await?;
    let mut hdr = [0_u8; 2];
    stream.read_exact(&mut hdr).await?;
    let len = (hdr[1] & 0x7f) as usize;
    let mut reply = vec![0_u8; len];
    stream.read_exact(&mut reply).await?;
    Ok(reply)
}

async fn http_redirect_status(addr: SocketAddr, host: &str) -> io::Result<Option<u16>> {
    let mut stream = TcpStream::connect(addr).await?;
    stream
        .write_all(format!("GET /check HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
        .await?;
    let mut buf = Vec::new();
    match stream.read_to_end(&mut buf).await {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        Err(error) => return Err(error),
    }
    if buf.is_empty() {
        return Ok(None);
    }
    let head = std::str::from_utf8(&buf).unwrap_or("");
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|code| code.parse::<u16>().ok());
    Ok(status)
}

#[tokio::test]
async fn managed_relay_withdrawal_races_tcp_websocket_http2_redirects_and_sni_preserving_unrelated_and_private()
 {
    let mut harness = ManagedRelayHarness::start_localhost().await;
    let (api_backend_addr, api_active, api_zero, api_hold_reached, api_backend_task) =
        spawn_multiprotocol_tls_backend(&harness.api_backend_cert, &harness.api_backend_key).await;
    let (app_backend_addr, app_backend_task) =
        spawn_tls_echo_backend(&harness.app_backend_cert, &harness.app_backend_key).await;
    let (private_backend_addr, private_backend_task) = spawn_plaintext_echo_backend().await;

    let host_identity = harness.trusted_endpoint.endpoint_identity.to_string();
    let caller_identity = harness.second_endpoint.endpoint_identity.to_string();
    let initial_input = format!(
        r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":["{APP_HOSTNAME}","{API_HOSTNAME}"],"allow_hosts":["{host_identity}"],"allow_peers":["{caller_identity}"],"http_redirect":true}}]}}"#
    );
    let withdrawn_input = format!(
        r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":["{APP_HOSTNAME}"],"allow_hosts":["{host_identity}"],"allow_peers":["{caller_identity}"],"http_redirect":true}}]}}"#
    );

    harness.push_authorization("rev-1", &initial_input);
    wait_for_applied(&mut harness.event_rx, "rev-1").await;
    wait_for_readiness_open(harness.readiness_addr).await;

    // Start hosting Endpoint serving both public hostnames and a private Peer service.
    let host_config_path = harness._tempdir.path().join("endpoint-host-full.toml");
    fs::write(
        &host_config_path,
        format!(
            r#"
relays = ["localhost:{}"]
ca-file = "relay-cert/relay.crt"
identity-key = "endpoint-one/endpoint.key"

[[service]]
name = "app"
visitor-hostnames = ["{APP_HOSTNAME}"]
backend = "tcp://{app_backend_addr}"

[[service]]
name = "api"
visitor-hostnames = ["{API_HOSTNAME}"]
backend = "tcp://{api_backend_addr}"

[[service]]
name = "private"
backend = "tcp://{private_backend_addr}"
allow-peers = ["*"]
"#,
            harness.tunnel_addr.port()
        ),
    )
    .unwrap();
    let host_settings = runewarp::EndpointConfigSource::from_cli(
        Some(host_config_path),
        runewarp::EndpointRuntimeArgs::default(),
    )
    .unwrap()
    .resolve()
    .unwrap();
    let (host_stop_tx, host_stop_rx) = oneshot::channel::<()>();
    let host_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let host_runtime = runewarp::EndpointRuntime::prepare(&host_settings, localhost(0))
                .await
                .expect("host EndpointRuntime prepares");
            let _ = host_runtime
                .run(async move {
                    let _ = host_stop_rx.await;
                    Ok(ShutdownMode::Fast)
                })
                .await;
        });
    });

    // Start calling Endpoint with a local TCP Forward to `host/private` through the same Relay.
    let forward_probe = TcpListener::bind(localhost(0)).await.unwrap();
    let forward_addr = forward_probe.local_addr().unwrap();
    drop(forward_probe);
    let caller_config_path = harness._tempdir.path().join("endpoint-caller.toml");
    fs::write(
        &caller_config_path,
        format!(
            r#"
relays = ["localhost:{}"]
ca-file = "relay-cert/relay.crt"
identity-key = "endpoint-two/endpoint.key"

[peers]
host = "{host_identity}"

[[forward]]
listen = "tcp://{forward_addr}"
target = "host/private"
"#,
            harness.tunnel_addr.port()
        ),
    )
    .unwrap();
    let caller_settings = runewarp::EndpointConfigSource::from_cli(
        Some(caller_config_path),
        runewarp::EndpointRuntimeArgs::default(),
    )
    .unwrap()
    .resolve()
    .unwrap();
    let (caller_stop_tx, caller_stop_rx) = oneshot::channel::<()>();
    let caller_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let caller_runtime = runewarp::EndpointRuntime::prepare(&caller_settings, localhost(0))
                .await
                .expect("caller EndpointRuntime prepares");
            let _ = caller_runtime
                .run(async move {
                    let _ = caller_stop_rx.await;
                    Ok(ShutdownMode::Fast)
                })
                .await;
        });
    });

    // Wait for the host Endpoint to join the Relay before opening Visitor connections.
    let mut api_tcp = timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(mut stream) = connect_tls_client(
                harness.visitor_addr,
                &harness.api_backend_cert,
                API_HOSTNAME,
                &[],
            )
            .await
                && stream.write_all(b"TCP!").await.is_ok()
            {
                let mut reply = [0_u8; 4];
                if stream.read_exact(&mut reply).await.is_ok() && &reply == b"TCP!" {
                    return stream;
                }
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("affected TCP TLS connects once host joins");
    let mut tcp_reply = [0_u8; 4];

    // 2. Establish affected RFC 6455 WebSocket over TLS on API_HOSTNAME.
    let mut api_ws = connect_tls_client(
        harness.visitor_addr,
        &harness.api_backend_cert,
        API_HOSTNAME,
        &[b"http/1.1"],
    )
    .await
    .expect("affected WebSocket TLS connects");
    api_ws
        .write_all(
            format!(
                "GET /ws HTTP/1.1\r\nHost: {API_HOSTNAME}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut ws_hdr = Vec::new();
    let mut byte = [0_u8; 1];
    while !ws_hdr.ends_with(b"\r\n\r\n") {
        api_ws.read_exact(&mut byte).await.unwrap();
        ws_hdr.push(byte[0]);
    }
    assert!(
        std::str::from_utf8(&ws_hdr)
            .unwrap()
            .starts_with("HTTP/1.1 101 ")
    );
    assert_eq!(ws_roundtrip(&mut api_ws, b"ws-1").await.unwrap(), b"ws-1");

    // 3. Establish affected HTTP/2 over TLS on API_HOSTNAME with an in-flight stream.
    let api_h2_tls = connect_tls_client(
        harness.visitor_addr,
        &harness.api_backend_cert,
        API_HOSTNAME,
        &[b"h2"],
    )
    .await
    .expect("affected HTTP/2 TLS connects");
    let (mut h2_sender, h2_conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(api_h2_tls),
    )
    .await
    .expect("HTTP/2 handshake succeeds");
    let h2_driver = tokio::spawn(h2_conn);
    let resp = h2_sender
        .send_request(
            hyper::Request::builder()
                .uri(format!("https://{API_HOSTNAME}/ping"))
                .body(http_body_util::Empty::<bytes::Bytes>::new())
                .unwrap(),
        )
        .await
        .expect("initial HTTP/2 request succeeds");
    assert_eq!(resp.status(), hyper::StatusCode::OK);
    let hold_notified = api_hold_reached.notified();
    tokio::pin!(hold_notified);
    hold_notified.as_mut().enable();
    let held_h2_stream = tokio::spawn(
        h2_sender.send_request(
            hyper::Request::builder()
                .uri(format!("https://{API_HOSTNAME}/hold"))
                .body(http_body_util::Empty::<bytes::Bytes>::new())
                .unwrap(),
        ),
    );
    timeout(Duration::from_secs(2), hold_notified)
        .await
        .expect("HTTP/2 /hold request must reach backend before withdrawal");
    assert_eq!(api_active.load(Ordering::SeqCst), 3);

    // 4. Establish unrelated distinct TLS backend stream on APP_HOSTNAME.
    let mut app_tcp = connect_tls_client(
        harness.visitor_addr,
        &harness.app_backend_cert,
        APP_HOSTNAME,
        &[],
    )
    .await
    .expect("unrelated APP TLS connects");
    app_tcp.write_all(b"app1").await.unwrap();
    let mut app_reply = [0_u8; 4];
    app_tcp.read_exact(&mut app_reply).await.unwrap();
    assert_eq!(&app_reply, b"app1");

    // 5. Establish private Endpoint-link TCP flow through the same Relay.
    let mut private_flow = timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(mut stream) = TcpStream::connect(forward_addr).await
                && stream.write_all(b"priv1").await.is_ok()
            {
                let mut reply = [0_u8; 5];
                if matches!(
                    timeout(Duration::from_secs(1), stream.read_exact(&mut reply)).await,
                    Ok(Ok(_))
                ) && &reply == b"priv1"
                {
                    return stream;
                }
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("private Endpoint-link flow must establish before withdrawal");

    // 6. Start racing HTTP redirects and new SNI placement against withdrawal.
    let racing = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (redirects_started_tx, redirects_started_rx) = oneshot::channel::<()>();
    let race_redirects = tokio::spawn({
        let racing = racing.clone();
        let redirect_addr = harness.http_redirect_addr;
        async move {
            let mut started = Some(redirects_started_tx);
            while racing.load(Ordering::Relaxed) {
                let app_status = http_redirect_status(redirect_addr, APP_HOSTNAME)
                    .await
                    .expect("unrelated redirect must never transport-fail");
                assert_eq!(app_status, Some(308));
                let _ = http_redirect_status(redirect_addr, API_HOSTNAME).await;
                if let Some(tx) = started.take() {
                    let _ = tx.send(());
                }
                tokio::task::yield_now().await;
            }
        }
    });
    let (sni_started_tx, sni_started_rx) = oneshot::channel::<()>();
    let race_new_sni = tokio::spawn({
        let racing = racing.clone();
        let visitor_addr = harness.visitor_addr;
        let cert = harness.api_backend_cert.clone();
        async move {
            let mut started = Some(sni_started_tx);
            while racing.load(Ordering::Relaxed) {
                if let Ok(mut stream) =
                    connect_tls_client(visitor_addr, &cert, API_HOSTNAME, &[]).await
                {
                    let _ = stream.write_all(b"TCP!").await;
                    let mut buf = [0_u8; 4];
                    let _ = stream.read(&mut buf).await;
                }
                if let Some(tx) = started.take() {
                    let _ = tx.send(());
                }
                tokio::task::yield_now().await;
            }
        }
    });
    timeout(Duration::from_secs(2), redirects_started_rx)
        .await
        .expect("redirect racer must start before withdrawal")
        .expect("redirect racer started");
    timeout(Duration::from_secs(2), sni_started_rx)
        .await
        .expect("SNI racer must start before withdrawal")
        .expect("SNI racer started");

    // 7. Withdraw API_HOSTNAME while preserving APP_HOSTNAME and Caller grant.
    harness.push_authorization("rev-2-withdraw", &withdrawn_input);
    wait_for_applied(&mut harness.event_rx, "rev-2-withdraw").await;
    racing.store(false, Ordering::Relaxed);
    race_redirects.await.unwrap();
    race_new_sni.await.unwrap();

    // Affected backend must observe every connection stop.
    timeout(Duration::from_secs(3), async {
        loop {
            let notified = api_zero.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if api_active.load(Ordering::SeqCst) == 0 {
                return;
            }
            notified.await;
        }
    })
    .await
    .expect("affected backend must observe all connections stop on withdrawal");

    // Affected established TCP, WebSocket, and HTTP/2 connections must be closed/failed,
    // including new HTTP/2 requests over the existing connection.
    let mut rest = [0_u8; 8];
    assert!(
        matches!(
            timeout(Duration::from_secs(2), api_tcp.read(&mut rest)).await,
            Ok(Ok(0)) | Ok(Err(_))
        ),
        "withdrawn TCP stream must close"
    );
    assert!(
        ws_roundtrip(&mut api_ws, b"ws-after").await.is_err(),
        "withdrawn WebSocket must fail"
    );
    assert!(
        timeout(Duration::from_secs(2), held_h2_stream)
            .await
            .expect("held HTTP/2 stream must fail promptly")
            .expect("h2 stream task")
            .is_err(),
        "held HTTP/2 stream must error on withdrawal"
    );
    assert!(
        h2_sender
            .send_request(
                hyper::Request::builder()
                    .uri(format!("https://{API_HOSTNAME}/after"))
                    .body(http_body_util::Empty::<bytes::Bytes>::new())
                    .unwrap(),
            )
            .await
            .is_err(),
        "new HTTP/2 request over existing withdrawn connection must fail"
    );
    let _ = timeout(Duration::from_secs(2), h2_driver).await;

    // New SNI and HTTP redirect for withdrawn API_HOSTNAME are rejected.
    wait_for_unrecognized_name(harness.visitor_addr, API_HOSTNAME)
        .await
        .expect("withdrawn hostname gets unrecognized_name");
    assert_eq!(
        http_redirect_status(harness.http_redirect_addr, API_HOSTNAME)
            .await
            .unwrap(),
        Some(421)
    );

    // Unrelated distinct backend (APP_HOSTNAME) continues on existing and new connections.
    app_tcp.write_all(b"app2").await.unwrap();
    app_tcp.read_exact(&mut app_reply).await.unwrap();
    assert_eq!(&app_reply, b"app2");
    assert_eq!(
        http_redirect_status(harness.http_redirect_addr, APP_HOSTNAME)
            .await
            .unwrap(),
        Some(308)
    );

    // Private Endpoint-link traffic continues on existing and new flows.
    private_flow.write_all(b"priv2").await.unwrap();
    let mut priv_reply = [0_u8; 5];
    private_flow.read_exact(&mut priv_reply).await.unwrap();
    assert_eq!(&priv_reply, b"priv2");
    let mut fresh_private = TcpStream::connect(forward_addr).await.unwrap();
    fresh_private.write_all(b"priv3").await.unwrap();
    fresh_private.read_exact(&mut priv_reply).await.unwrap();
    assert_eq!(&priv_reply, b"priv3");

    // 8. Regrant, establish fresh TCP/WebSocket/HTTP/2 connections, then push withdrawal and an
    //    immediate identical regrant back-to-back: old connections cannot be resurrected.
    harness.push_authorization("rev-3-regrant", &initial_input);
    wait_for_applied(&mut harness.event_rx, "rev-3-regrant").await;

    let mut regrant_tcp = connect_tls_client(
        harness.visitor_addr,
        &harness.api_backend_cert,
        API_HOSTNAME,
        &[],
    )
    .await
    .expect("fresh API TCP connects after regrant");
    regrant_tcp.write_all(b"TCP2").await.unwrap();
    regrant_tcp.read_exact(&mut tcp_reply).await.unwrap();
    assert_eq!(&tcp_reply, b"TCP2");

    let mut regrant_ws = connect_tls_client(
        harness.visitor_addr,
        &harness.api_backend_cert,
        API_HOSTNAME,
        &[b"http/1.1"],
    )
    .await
    .expect("fresh API WebSocket connects after regrant");
    regrant_ws
        .write_all(
            format!(
                "GET /ws HTTP/1.1\r\nHost: {API_HOSTNAME}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    ws_hdr.clear();
    while !ws_hdr.ends_with(b"\r\n\r\n") {
        regrant_ws.read_exact(&mut byte).await.unwrap();
        ws_hdr.push(byte[0]);
    }
    assert_eq!(
        ws_roundtrip(&mut regrant_ws, b"ws-2").await.unwrap(),
        b"ws-2"
    );

    let regrant_h2_tls = connect_tls_client(
        harness.visitor_addr,
        &harness.api_backend_cert,
        API_HOSTNAME,
        &[b"h2"],
    )
    .await
    .expect("fresh API HTTP/2 connects after regrant");
    let (mut regrant_h2_sender, regrant_h2_conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(regrant_h2_tls),
    )
    .await
    .expect("regrant HTTP/2 handshake succeeds");
    let regrant_h2_driver = tokio::spawn(regrant_h2_conn);
    let resp = regrant_h2_sender
        .send_request(
            hyper::Request::builder()
                .uri(format!("https://{API_HOSTNAME}/ping"))
                .body(http_body_util::Empty::<bytes::Bytes>::new())
                .unwrap(),
        )
        .await
        .expect("regrant HTTP/2 request succeeds");
    assert_eq!(resp.status(), hyper::StatusCode::OK);

    // Withdraw and immediately regrant identically before inspecting the old connections.
    harness.push_authorization("rev-4-withdraw", &withdrawn_input);
    wait_for_applied(&mut harness.event_rx, "rev-4-withdraw").await;
    harness.push_authorization("rev-5-regrant", &initial_input);
    wait_for_applied(&mut harness.event_rx, "rev-5-regrant").await;

    assert!(
        matches!(
            timeout(Duration::from_secs(2), regrant_tcp.read(&mut rest)).await,
            Ok(Ok(0)) | Ok(Err(_))
        ),
        "immediate identical regrant must not resurrect old TCP stream"
    );
    assert!(
        ws_roundtrip(&mut regrant_ws, b"ws-resurrect")
            .await
            .is_err(),
        "immediate identical regrant must not resurrect old WebSocket"
    );
    assert!(
        regrant_h2_sender
            .send_request(
                hyper::Request::builder()
                    .uri(format!("https://{API_HOSTNAME}/resurrect"))
                    .body(http_body_util::Empty::<bytes::Bytes>::new())
                    .unwrap(),
            )
            .await
            .is_err(),
        "immediate identical regrant must not resurrect old HTTP/2 connection"
    );
    let _ = timeout(Duration::from_secs(2), regrant_h2_driver).await;

    // Fresh connections after immediate regrant succeed.
    let mut fresh_api = connect_tls_client(
        harness.visitor_addr,
        &harness.api_backend_cert,
        API_HOSTNAME,
        &[],
    )
    .await
    .expect("fresh API TLS connects after immediate regrant");
    fresh_api.write_all(b"TCP3").await.unwrap();
    fresh_api.read_exact(&mut tcp_reply).await.unwrap();
    assert_eq!(&tcp_reply, b"TCP3");
    assert_eq!(
        http_redirect_status(harness.http_redirect_addr, API_HOSTNAME)
            .await
            .unwrap(),
        Some(308)
    );

    drop(fresh_api);
    drop(app_tcp);
    drop(private_flow);
    drop(fresh_private);
    let _ = caller_stop_tx.send(());
    let _ = host_stop_tx.send(());
    let _ = tokio::task::spawn_blocking(move || {
        let _ = caller_thread.join();
        let _ = host_thread.join();
    })
    .await;
    api_backend_task.abort();
    app_backend_task.abort();
    private_backend_task.abort();
    harness.shutdown().await;
}
