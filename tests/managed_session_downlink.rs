//! Black-box integration tests for Managed-session Control downlinks (#153).

mod common;

#[path = "common/log_capture.rs"]
mod log_capture;

use std::convert::Infallible;
use std::fs;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream::Stream;
use http::header::{CONTENT_TYPE, LOCATION};
use http::{Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::{BodyExt, Empty, StreamBody, combinators::BoxBody as HttpBoxBody};
use hyper::body::Incoming;
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use runewarp::{
    ControlAddress, ControlRoleIdentityMaterial, ControlTrust, ManagedSession, ManagedSessionEvent,
    ManagedSessionRole, RelayRuntimeGeneration, SessionMaterial,
};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{NamedGroup, ServerConfig};
use std::sync::Mutex;
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use common::{
    AcceptingEndpointAdapter, AcceptingRelayAdapter, CONTROL_ALPN_H2, ControlMtlsMaterial,
    ENDPOINT_EVENTS_PATH, ENDPOINT_STATE_PATH, MANAGED_SESSION_SILENCE_TIMEOUT,
    PinnedSpkiAdmission, RELAY_EVENTS_PATH, RELAY_STATE_PATH, generate_control_endpoint_identity,
    generate_control_mtls_material, write_control_ca_and_certs,
};

const ENDPOINT_SNAPSHOT_SSE: &str =
    "event: snapshot\ndata: {\"revision\":\"rev-1\",\"input\":{\"relays\":[]}}\n\n";
const RELAY_SNAPSHOT_SSE: &str =
    "event: snapshot\ndata: {\"revision\":\"rev-1\",\"input\":{\"tunnels\":[]}}\n\n";
const REDIRECT_TARGET: &str = "/v1/endpoint/events/redirect-target";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SseBehavior {
    SuccessSnapshot,
    SessionHeaders(&'static [&'static str]),
    ContractHeaders(&'static [&'static str]),
    Status(StatusCode),
    StatusWithContract(StatusCode, &'static str),
    DelayedHeadersThenSnapshot,
    SnapshotAtDeadline,
    Redirect,
    CloseAfterFirstByte,
    WrongContentType,
    NeverRespond,
}

#[derive(Debug)]
struct FixtureMetrics {
    tls_accepts: AtomicUsize,
    request_paths: Mutex<Vec<String>>,
    peer_cert_fingerprints: Mutex<Vec<String>>,
    peer_cert_ders: Mutex<Vec<Vec<u8>>>,
    concurrent_sse: AtomicUsize,
    max_concurrent_sse: AtomicUsize,
    redirect_target_hits: AtomicUsize,
    negotiated_alpn: Mutex<Vec<Option<Vec<u8>>>>,
    negotiated_groups: Mutex<Vec<Option<NamedGroup>>>,
    /// The fixture terminator's own reason for each TLS handshake it rejected.
    tls_rejections: Mutex<Vec<String>>,
}

impl FixtureMetrics {
    fn new() -> Self {
        Self {
            tls_accepts: AtomicUsize::new(0),
            request_paths: Mutex::new(Vec::new()),
            peer_cert_fingerprints: Mutex::new(Vec::new()),
            peer_cert_ders: Mutex::new(Vec::new()),
            concurrent_sse: AtomicUsize::new(0),
            max_concurrent_sse: AtomicUsize::new(0),
            redirect_target_hits: AtomicUsize::new(0),
            negotiated_alpn: Mutex::new(Vec::new()),
            negotiated_groups: Mutex::new(Vec::new()),
            tls_rejections: Mutex::new(Vec::new()),
        }
    }

    fn record_tls_accept(
        &self,
        alpn: Option<Vec<u8>>,
        peer_fingerprint: Option<String>,
        peer_cert_der: Option<Vec<u8>>,
        group: Option<NamedGroup>,
    ) {
        self.tls_accepts.fetch_add(1, Ordering::SeqCst);
        self.negotiated_groups.lock().unwrap().push(group);
        if let Some(fingerprint) = peer_fingerprint {
            self.peer_cert_fingerprints
                .lock()
                .unwrap()
                .push(fingerprint);
        }
        if let Some(der) = peer_cert_der {
            self.peer_cert_ders.lock().unwrap().push(der);
        }
        self.negotiated_alpn.lock().unwrap().push(alpn);
    }

    async fn record_path(&self, path: &str) {
        self.request_paths.lock().unwrap().push(path.to_owned());
    }

    fn begin_sse(&self) {
        let current = self.concurrent_sse.fetch_add(1, Ordering::SeqCst) + 1;
        let mut max = self.max_concurrent_sse.load(Ordering::SeqCst);
        while current > max {
            match self.max_concurrent_sse.compare_exchange_weak(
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

    fn end_sse(&self) {
        self.concurrent_sse.fetch_sub(1, Ordering::SeqCst);
    }
}

struct ControlFixture {
    port: u16,
    admission: PinnedSpkiAdmission,
    acceptor: Arc<Mutex<TlsAcceptor>>,
    metrics: Arc<FixtureMetrics>,
    shutdown: Arc<Notify>,
    task: JoinHandle<()>,
}

impl ControlFixture {
    async fn start(material: &ControlMtlsMaterial, behavior: SseBehavior) -> Self {
        Self::start_with_tls(material, behavior, ControlTls::Default).await
    }

    async fn start_with_tls(
        material: &ControlMtlsMaterial,
        behavior: SseBehavior,
        tls: ControlTls,
    ) -> Self {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let admission = PinnedSpkiAdmission::for_keys(&[material.endpoint_key_pem.as_str()]);
        let acceptor = Arc::new(Mutex::new(build_control_acceptor(
            material, &admission, tls,
        )));
        let metrics = Arc::new(FixtureMetrics::new());
        let behavior = Arc::new(Mutex::new(behavior));
        let shutdown = Arc::new(Notify::new());
        let shutdown_wait = shutdown.clone();

        let acceptor_task = acceptor.clone();
        let metrics_task = metrics.clone();
        let behavior_task = behavior.clone();
        let task = tokio::spawn(async move {
            loop {
                let accept = tokio::select! {
                    _ = shutdown_wait.notified() => break,
                    accept = listener.accept() => accept,
                };
                let Ok((tcp, _)) = accept else {
                    break;
                };
                let acceptor = acceptor_task.lock().unwrap().clone();
                let metrics = metrics_task.clone();
                let behavior = behavior_task.clone();
                tokio::spawn(async move {
                    let tls = match acceptor.accept(tcp).await {
                        Ok(tls) => tls,
                        Err(error) => {
                            metrics
                                .tls_rejections
                                .lock()
                                .unwrap()
                                .push(error.to_string());
                            return;
                        }
                    };
                    let (_, connection) = tls.get_ref();
                    let alpn = connection.alpn_protocol().map(|value| value.to_vec());
                    let peer_cert = connection
                        .peer_certificates()
                        .and_then(|certs| certs.first());
                    let peer_fingerprint = peer_cert.map(cert_fingerprint);
                    let peer_cert_der = peer_cert.map(|cert| cert.as_ref().to_vec());
                    let group = connection
                        .negotiated_key_exchange_group()
                        .map(|group| group.name());
                    metrics.record_tls_accept(alpn, peer_fingerprint, peer_cert_der, group);

                    let service = service_fn({
                        let metrics = metrics.clone();
                        let behavior = behavior.clone();
                        move |request: Request<Incoming>| {
                            let metrics = metrics.clone();
                            let behavior = behavior.clone();
                            async move { handle_request(request, metrics, behavior).await }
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
            acceptor,
            metrics,
            shutdown,
            task,
        }
    }

    fn replace_server_tls(&self, material: &ControlMtlsMaterial) {
        let next = build_control_acceptor(material, &self.admission, ControlTls::Default);
        *self.acceptor.lock().unwrap() = next;
    }

    fn control_address(&self) -> ControlAddress {
        ControlAddress::parse(&format!("localhost:{}", self.port)).unwrap()
    }

    async fn shutdown(self) {
        self.shutdown.notify_waiters();
        let _ = self.task.await;
    }
}

struct SessionHandle {
    stop_tx: tokio::sync::oneshot::Sender<()>,
    runner: JoinHandle<()>,
    event_rx: tokio::sync::mpsc::UnboundedReceiver<ManagedSessionEvent>,
}

impl SessionHandle {
    async fn stop(self) {
        let _ = self.stop_tx.send(());
        let _ = self.runner.await;
    }

    fn abort(self) {
        self.runner.abort();
    }
}

/// Pinned SPKI fingerprint of a presented identity certificate, as Control records it.
fn cert_fingerprint(cert: &CertificateDer<'_>) -> String {
    runewarp::endpoint_identity_from_certificate_der(cert.as_ref())
        .unwrap()
        .to_string()
}

fn key_fingerprint(key_pem: &str) -> String {
    runewarp::IdentityKey::from_pem(key_pem)
        .unwrap()
        .endpoint_identity()
        .to_string()
}

/// TLS policy of the Control fixture's terminator. Every other part of its TLS stays the same.
#[derive(Clone, Copy, Debug)]
enum ControlTls {
    /// The aws-lc-rs defaults: TLS 1.3 and 1.2, hybrid and classical key exchange groups.
    Default,
    /// A terminator without post-quantum key exchange.
    ClassicalOnly,
    /// A terminator without TLS 1.3.
    Tls12Only,
}

fn build_control_acceptor(
    material: &ControlMtlsMaterial,
    admission: &PinnedSpkiAdmission,
    tls: ControlTls,
) -> TlsAcceptor {
    let endpoint_verifier = admission.verifier();

    let control_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(material.control_cert_pem.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
    let control_key = PrivateKeyDer::from_pem_slice(material.control_key_pem.as_bytes()).unwrap();

    let (provider, versions): (_, &[&rustls::SupportedProtocolVersion]) = match tls {
        ControlTls::Default => (default_provider(), rustls::DEFAULT_VERSIONS),
        ControlTls::ClassicalOnly => (
            CryptoProvider {
                kx_groups: vec![kx_group::X25519, kx_group::SECP256R1],
                ..default_provider()
            },
            rustls::DEFAULT_VERSIONS,
        ),
        ControlTls::Tls12Only => (default_provider(), &[&rustls::version::TLS12]),
    };
    let mut control_config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .unwrap()
        .with_client_cert_verifier(endpoint_verifier)
        .with_single_cert(control_certs, control_key)
        .unwrap();
    control_config.alpn_protocols = vec![CONTROL_ALPN_H2.to_vec()];

    TlsAcceptor::from(Arc::new(control_config))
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
    behavior: Arc<Mutex<SseBehavior>>,
) -> Result<Response<ResponseBody>, Infallible> {
    let path = request.uri().path().to_owned();
    metrics.record_path(&path).await;

    if path == REDIRECT_TARGET {
        metrics.redirect_target_hits.fetch_add(1, Ordering::SeqCst);
        return Ok(Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(empty_body())
            .unwrap());
    }

    if path == ENDPOINT_STATE_PATH || path == RELAY_STATE_PATH {
        return Ok(Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(empty_body())
            .unwrap());
    }

    if path != ENDPOINT_EVENTS_PATH && path != RELAY_EVENTS_PATH {
        return Ok(Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(empty_body())
            .unwrap());
    }

    let snapshot_sse = if path == RELAY_EVENTS_PATH {
        RELAY_SNAPSHOT_SSE
    } else {
        ENDPOINT_SNAPSHOT_SSE
    };

    let behavior = *behavior.lock().unwrap();
    match behavior {
        SseBehavior::NeverRespond => std::future::pending().await,
        SseBehavior::DelayedHeadersThenSnapshot => {
            tokio::time::sleep(Duration::from_secs(40)).await;
            metrics.begin_sse();
            let metrics_drop = metrics.clone();
            let body = boxed_stream(DelayedSnapshotStream {
                snapshot_sse,
                delay: Box::pin(tokio::time::sleep(Duration::from_secs(30))),
                sent_snapshot: false,
                metrics: Some(metrics_drop),
            });
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "text/event-stream")
                .header("runewarp-contract", "2")
                .header(
                    "runewarp-session-id",
                    "01928f3e-7b6a-7c3d-8e4f-0123456789ab",
                )
                .body(body)
                .unwrap())
        }
        SseBehavior::SnapshotAtDeadline => {
            metrics.begin_sse();
            let metrics_drop = metrics.clone();
            let body = boxed_stream(DelayedSnapshotStream {
                snapshot_sse,
                delay: Box::pin(tokio::time::sleep(Duration::from_secs(60))),
                sent_snapshot: false,
                metrics: Some(metrics_drop),
            });
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "text/event-stream")
                .header("runewarp-contract", "2")
                .header(
                    "runewarp-session-id",
                    "01928f3e-7b6a-7c3d-8e4f-0123456789ab",
                )
                .body(body)
                .unwrap())
        }
        SseBehavior::Redirect => Ok(Response::builder()
            .status(StatusCode::FOUND)
            .header(LOCATION, REDIRECT_TARGET)
            .header(CONTENT_TYPE, "text/event-stream")
            .header("runewarp-contract", "2")
            .header(
                "runewarp-session-id",
                "01928f3e-7b6a-7c3d-8e4f-0123456789ab",
            )
            .body(empty_body())
            .unwrap()),
        SseBehavior::WrongContentType => Ok(Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(empty_body())
            .unwrap()),
        SseBehavior::CloseAfterFirstByte => {
            metrics.begin_sse();
            let metrics_drop = metrics.clone();
            let body = boxed_stream(CloseAfterFirstByteStream {
                sent_byte: false,
                metrics: Some(metrics_drop),
            });
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "text/event-stream")
                .header("runewarp-contract", "2")
                .header(
                    "runewarp-session-id",
                    "01928f3e-7b6a-7c3d-8e4f-0123456789ab",
                )
                .body(body)
                .unwrap())
        }
        SseBehavior::Status(status) => Ok(Response::builder()
            .status(status)
            .body(empty_body())
            .unwrap()),
        SseBehavior::StatusWithContract(status, contract) => Ok(Response::builder()
            .status(status)
            .header("runewarp-contract", contract)
            .body(empty_body())
            .unwrap()),
        SseBehavior::SuccessSnapshot
        | SseBehavior::SessionHeaders(_)
        | SseBehavior::ContractHeaders(_) => {
            metrics.begin_sse();
            let metrics_drop = metrics.clone();
            let body = boxed_stream(HoldAfterSnapshotStream {
                snapshot_sse,
                sent_snapshot: false,
                metrics: Some(metrics_drop),
            });
            let mut response = Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "text/event-stream");
            let contracts = match behavior {
                SseBehavior::ContractHeaders(markers) => markers,
                _ => &["2"][..],
            };
            for marker in contracts {
                response = response.header("runewarp-contract", *marker);
            }
            let ids = match behavior {
                SseBehavior::SessionHeaders(ids) => ids,
                _ => &["01928f3e-7b6a-7c3d-8e4f-0123456789ab"][..],
            };
            for id in ids {
                response = response.header("runewarp-session-id", *id);
            }
            Ok(response.body(body).unwrap())
        }
    }
}

struct HoldAfterSnapshotStream {
    snapshot_sse: &'static str,
    sent_snapshot: bool,
    metrics: Option<Arc<FixtureMetrics>>,
}

impl Stream for HoldAfterSnapshotStream {
    type Item = Result<Frame<Bytes>, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if !self.sent_snapshot {
            self.sent_snapshot = true;
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(
                self.snapshot_sse.as_bytes(),
            )))))
        } else {
            Poll::Pending
        }
    }
}

impl Drop for HoldAfterSnapshotStream {
    fn drop(&mut self) {
        if let Some(metrics) = self.metrics.take() {
            metrics.end_sse();
        }
    }
}

struct CloseAfterFirstByteStream {
    sent_byte: bool,
    metrics: Option<Arc<FixtureMetrics>>,
}

struct DelayedSnapshotStream {
    snapshot_sse: &'static str,
    delay: Pin<Box<tokio::time::Sleep>>,
    sent_snapshot: bool,
    metrics: Option<Arc<FixtureMetrics>>,
}

impl Stream for DelayedSnapshotStream {
    type Item = Result<Frame<Bytes>, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.sent_snapshot {
            return Poll::Pending;
        }
        if self.delay.as_mut().poll(context).is_pending() {
            return Poll::Pending;
        }
        self.sent_snapshot = true;
        Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(
            self.snapshot_sse.as_bytes(),
        )))))
    }
}

impl Drop for DelayedSnapshotStream {
    fn drop(&mut self) {
        if let Some(metrics) = self.metrics.take() {
            metrics.end_sse();
        }
    }
}

impl Stream for CloseAfterFirstByteStream {
    type Item = Result<Frame<Bytes>, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if !self.sent_byte {
            self.sent_byte = true;
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"e")))))
        } else {
            Poll::Ready(None)
        }
    }
}

impl Drop for CloseAfterFirstByteStream {
    fn drop(&mut self) {
        if let Some(metrics) = self.metrics.take() {
            metrics.end_sse();
        }
    }
}

fn session_material(
    control_hostname: &str,
    ca_cert: &std::path::Path,
    endpoint_key: &std::path::Path,
) -> SessionMaterial {
    SessionMaterial {
        control_hostname: control_hostname.to_owned(),
        trust: ControlTrust::CaFile(ca_cert.to_path_buf()),
        identity: ControlRoleIdentityMaterial::endpoint(endpoint_key.to_path_buf()),
    }
}

async fn spawn_endpoint_session(
    address: ControlAddress,
    material: SessionMaterial,
) -> SessionHandle {
    let mut session = ManagedSession::new(
        address,
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        material,
    )
    .unwrap();
    let (event_tx, event_rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let runner = tokio::spawn(async move {
        let _ = session
            .run(
                &mut AcceptingEndpointAdapter,
                move |event| {
                    let event_tx = event_tx.clone();
                    async move {
                        let _ = event_tx.send(event);
                    }
                },
                async {
                    let _ = stop_rx.await;
                },
            )
            .await;
    });
    SessionHandle {
        stop_tx,
        runner,
        event_rx,
    }
}

async fn spawn_relay_session(address: ControlAddress, material: SessionMaterial) -> SessionHandle {
    spawn_relay_session_with_generation(address, material, RelayRuntimeGeneration::generate()).await
}

async fn spawn_relay_session_with_generation(
    address: ControlAddress,
    material: SessionMaterial,
    generation: RelayRuntimeGeneration,
) -> SessionHandle {
    let mut session =
        ManagedSession::new(address, ManagedSessionRole::Relay(generation), material).unwrap();
    let (event_tx, event_rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let runner = tokio::spawn(async move {
        let _ = session
            .run(
                &mut AcceptingRelayAdapter,
                move |event| {
                    let event_tx = event_tx.clone();
                    async move {
                        let _ = event_tx.send(event);
                    }
                },
                async {
                    let _ = stop_rx.await;
                },
            )
            .await;
    });
    SessionHandle {
        stop_tx,
        runner,
        event_rx,
    }
}

async fn wait_for_event<F>(
    event_rx: &mut tokio::sync::mpsc::UnboundedReceiver<ManagedSessionEvent>,
    mut predicate: F,
) -> ManagedSessionEvent
where
    F: FnMut(&ManagedSessionEvent) -> bool,
{
    loop {
        match event_rx.recv().await {
            Some(event) if predicate(&event) => return event,
            Some(_) => {}
            None => panic!("event channel closed before expected event"),
        }
    }
}

async fn wait_for_applied(
    event_rx: &mut tokio::sync::mpsc::UnboundedReceiver<ManagedSessionEvent>,
) {
    let _ = wait_for_event(event_rx, |event| {
        matches!(event, ManagedSessionEvent::Applied { .. })
    })
    .await;
}

async fn wait_for_reconnecting(
    event_rx: &mut tokio::sync::mpsc::UnboundedReceiver<ManagedSessionEvent>,
) {
    let _ = wait_for_event(event_rx, |event| {
        matches!(event, ManagedSessionEvent::Reconnecting { .. })
    })
    .await;
}

#[test]
fn invalid_initial_tls_material_fails_session_construction() {
    let dir = tempdir().unwrap();
    let material = session_material(
        "localhost",
        &dir.path().join("missing-ca.crt"),
        &dir.path().join("missing-endpoint.key"),
    );
    let address = ControlAddress::parse("localhost:443").unwrap();

    assert!(
        ManagedSession::new(
            address,
            ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
            material
        )
        .is_err(),
        "invalid local material must fail initial startup"
    );
}

#[tokio::test]
async fn session_returns_shutdown_result_to_runtime() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material("localhost", &paths.ca_cert, &paths.endpoint_key);
    let address = ControlAddress::parse("localhost:443").unwrap();
    let mut session = ManagedSession::new(
        address,
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        session_material,
    )
    .unwrap();

    let result = session
        .run(&mut AcceptingEndpointAdapter, |_event| async {}, async {
            Err::<(), _>(std::io::Error::other("shutdown unavailable"))
        })
        .await;

    assert_eq!(
        result.unwrap().unwrap_err().to_string(),
        "shutdown unavailable"
    );
}

#[tokio::test]
async fn mtls_peer_identity_is_observed_by_control_fixture() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let fixture = ControlFixture::start(&material, SseBehavior::SuccessSnapshot).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session = session_material("localhost", &paths.ca_cert, &paths.endpoint_key);

    let mut handle = spawn_endpoint_session(fixture.control_address(), session).await;
    tokio::time::timeout(
        Duration::from_secs(5),
        wait_for_applied(&mut handle.event_rx),
    )
    .await
    .expect("session should apply the first snapshot");

    {
        let fingerprints = fixture.metrics.peer_cert_fingerprints.lock().unwrap();
        assert_eq!(fingerprints.len(), 1);
        let expected = key_fingerprint(&material.endpoint_key_pem);
        assert_eq!(fingerprints[0], expected);
    }

    handle.stop().await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn http2_alpn_is_negotiated_on_fixture_and_endpoint() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let fixture = ControlFixture::start(&material, SseBehavior::SuccessSnapshot).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session = session_material("localhost", &paths.ca_cert, &paths.endpoint_key);

    let mut handle = spawn_endpoint_session(fixture.control_address(), session).await;
    tokio::time::timeout(
        Duration::from_secs(5),
        wait_for_applied(&mut handle.event_rx),
    )
    .await
    .expect("session should apply the first snapshot");

    {
        let alpn = fixture.metrics.negotiated_alpn.lock().unwrap();
        assert_eq!(alpn.len(), 1);
        assert_eq!(alpn[0].as_deref(), Some(CONTROL_ALPN_H2));
    }

    handle.stop().await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn endpoint_role_uses_exact_events_path_without_selectors() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let fixture = ControlFixture::start(&material, SseBehavior::SuccessSnapshot).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session = session_material("localhost", &paths.ca_cert, &paths.endpoint_key);

    let mut handle = spawn_endpoint_session(fixture.control_address(), session).await;
    tokio::time::timeout(
        Duration::from_secs(5),
        wait_for_applied(&mut handle.event_rx),
    )
    .await
    .expect("session should apply the first snapshot");
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if fixture
                .metrics
                .request_paths
                .lock()
                .unwrap()
                .iter()
                .any(|path| path == ENDPOINT_STATE_PATH)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("applied revision should be reported on the state path");

    {
        let paths_seen = fixture.metrics.request_paths.lock().unwrap();
        assert_eq!(paths_seen[0], ENDPOINT_EVENTS_PATH);
        assert!(paths_seen.iter().any(|path| path == ENDPOINT_STATE_PATH));
        assert!(paths_seen.iter().all(|path| !path.contains('?')));
    }

    handle.stop().await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn relay_role_uses_exact_events_path_without_selectors() {
    let material = generate_control_mtls_material("runewarp-relay-a");
    let fixture = ControlFixture::start(&material, SseBehavior::SuccessSnapshot).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session = session_material("localhost", &paths.ca_cert, &paths.endpoint_key);

    let mut handle = spawn_relay_session(fixture.control_address(), session).await;
    tokio::time::timeout(
        Duration::from_secs(5),
        wait_for_applied(&mut handle.event_rx),
    )
    .await
    .expect("session should apply the first snapshot");
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if fixture
                .metrics
                .request_paths
                .lock()
                .unwrap()
                .iter()
                .any(|path| path == RELAY_STATE_PATH)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("applied revision should be reported on the state path");

    {
        let paths_seen = fixture.metrics.request_paths.lock().unwrap();
        assert_eq!(paths_seen[0], RELAY_EVENTS_PATH);
        assert!(paths_seen.iter().any(|path| path == RELAY_STATE_PATH));
        assert!(paths_seen.iter().all(|path| !path.contains('?')));
    }

    handle.stop().await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn exactly_one_sse_downlink_opens_per_connection() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let fixture = ControlFixture::start(&material, SseBehavior::SuccessSnapshot).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session = session_material("localhost", &paths.ca_cert, &paths.endpoint_key);

    let mut handle = spawn_endpoint_session(fixture.control_address(), session).await;
    tokio::time::timeout(
        Duration::from_secs(5),
        wait_for_applied(&mut handle.event_rx),
    )
    .await
    .expect("session should apply the first snapshot");

    assert_eq!(fixture.metrics.concurrent_sse.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.metrics.max_concurrent_sse.load(Ordering::SeqCst), 1);

    handle.stop().await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn redirects_are_not_followed_and_fail_the_session() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let fixture = ControlFixture::start(&material, SseBehavior::Redirect).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session = session_material("localhost", &paths.ca_cert, &paths.endpoint_key);

    let mut handle = spawn_endpoint_session(fixture.control_address(), session).await;
    tokio::time::timeout(
        Duration::from_secs(5),
        wait_for_reconnecting(&mut handle.event_rx),
    )
    .await
    .expect("redirect should fail the session into reconnect");

    {
        let paths_seen = fixture.metrics.request_paths.lock().unwrap();
        assert!(paths_seen.iter().all(|path| path == ENDPOINT_EVENTS_PATH));
        assert_eq!(
            fixture.metrics.redirect_target_hits.load(Ordering::SeqCst),
            0
        );
    }

    handle.stop().await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn sse_failure_establishes_a_new_tls_connection() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let fixture = ControlFixture::start(&material, SseBehavior::CloseAfterFirstByte).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session = session_material("localhost", &paths.ca_cert, &paths.endpoint_key);
    let metrics = fixture.metrics.clone();

    let handle = spawn_endpoint_session(fixture.control_address(), session).await;

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if metrics.tls_accepts.load(Ordering::SeqCst) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("expected a second TLS handshake after SSE failure");

    assert!(fixture.metrics.tls_accepts.load(Ordering::SeqCst) >= 2);
    handle.stop().await;
    fixture.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn response_header_stall_reconnects_after_first_snapshot_deadline() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let fixture = ControlFixture::start(&material, SseBehavior::NeverRespond).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material("localhost", &paths.ca_cert, &paths.endpoint_key);
    let mut session = ManagedSession::new(
        fixture.control_address(),
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        session_material,
    )
    .unwrap();
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let runner = tokio::spawn(async move {
        let _ = session
            .run(
                &mut AcceptingEndpointAdapter,
                move |event| {
                    let event_tx = event_tx.clone();
                    async move {
                        let _ = event_tx.send(event);
                    }
                },
                std::future::pending::<()>(),
            )
            .await;
    });

    let event = tokio::time::timeout(Duration::from_secs(61), event_rx.recv())
        .await
        .expect("connection establishment should time out")
        .expect("session should emit a reconnect event");
    assert!(matches!(event, ManagedSessionEvent::Reconnecting { .. }));

    runner.abort();
    let _ = runner.await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn delayed_headers_and_snapshot_share_one_first_snapshot_deadline() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let fixture = ControlFixture::start(&material, SseBehavior::DelayedHeadersThenSnapshot).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material("localhost", &paths.ca_cert, &paths.endpoint_key);
    let mut session = ManagedSession::new(
        fixture.control_address(),
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        session_material,
    )
    .unwrap();
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let runner = tokio::spawn(async move {
        let _ = session
            .run(
                &mut AcceptingEndpointAdapter,
                move |event| {
                    let event_tx = event_tx.clone();
                    async move {
                        let _ = event_tx.send(event);
                    }
                },
                std::future::pending::<()>(),
            )
            .await;
    });

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if fixture
                .metrics
                .request_paths
                .lock()
                .unwrap()
                .iter()
                .any(|path| path == ENDPOINT_EVENTS_PATH)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("fixture should receive the SSE request before time is paused");

    tokio::time::pause();
    // A second past the fixture's delay, whose timer rounds up to the next millisecond.
    tokio::time::advance(Duration::from_secs(41)).await;
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert_eq!(fixture.metrics.concurrent_sse.load(Ordering::SeqCst), 1);

    tokio::time::advance(Duration::from_secs(20)).await;
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    let event = event_rx
        .try_recv()
        .expect("one first-snapshot deadline should cover headers and snapshot");
    assert!(matches!(event, ManagedSessionEvent::Reconnecting { .. }));

    tokio::time::resume();
    runner.abort();
    let _ = runner.await;
    fixture.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn snapshot_ready_at_first_snapshot_deadline_loses_to_timeout() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let fixture = ControlFixture::start(&material, SseBehavior::SnapshotAtDeadline).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material("localhost", &paths.ca_cert, &paths.endpoint_key);
    let mut session = ManagedSession::new(
        fixture.control_address(),
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        session_material,
    )
    .unwrap();
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let runner = tokio::spawn(async move {
        let _ = session
            .run(
                &mut AcceptingEndpointAdapter,
                move |event| {
                    let event_tx = event_tx.clone();
                    async move {
                        let _ = event_tx.send(event);
                    }
                },
                std::future::pending::<()>(),
            )
            .await;
    });

    for _ in 0..1_000 {
        if fixture.metrics.concurrent_sse.load(Ordering::SeqCst) != 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(fixture.metrics.concurrent_sse.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_secs(60)).await;
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }

    let event = event_rx
        .try_recv()
        .expect("deadline and snapshot should produce one observable outcome");
    assert!(matches!(event, ManagedSessionEvent::Reconnecting { .. }));

    runner.abort();
    let _ = runner.await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn silence_after_snapshot_reconnects_the_session() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    // SuccessSnapshot sends one valid snapshot, then holds the SSE body open with
    // no further bytes (including no keepalive comments).
    let fixture = ControlFixture::start(&material, SseBehavior::SuccessSnapshot).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material("localhost", &paths.ca_cert, &paths.endpoint_key);
    let mut handle = spawn_endpoint_session(fixture.control_address(), session_material).await;

    tokio::time::timeout(
        Duration::from_secs(5),
        wait_for_applied(&mut handle.event_rx),
    )
    .await
    .expect("first snapshot should apply before silence starts");

    let accepts_after_apply = fixture.metrics.tls_accepts.load(Ordering::SeqCst);
    assert_eq!(accepts_after_apply, 1);

    // Pause only after apply so connection setup uses real I/O timing.
    tokio::time::pause();
    tokio::time::advance(MANAGED_SESSION_SILENCE_TIMEOUT + Duration::from_secs(1)).await;
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }

    tokio::time::timeout(
        Duration::from_secs(5),
        wait_for_reconnecting(&mut handle.event_rx),
    )
    .await
    .expect("60s silence after a valid snapshot must fail the session");

    // Resume for the replacement TLS handshake after silence failure.
    tokio::time::resume();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if fixture.metrics.tls_accepts.load(Ordering::SeqCst) > accepts_after_apply {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("silence failure must replace the whole Managed-session TLS connection");

    handle.abort();
    fixture.shutdown().await;
}

#[tokio::test]
async fn wrong_content_type_is_treated_as_session_failure() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let fixture = ControlFixture::start(&material, SseBehavior::WrongContentType).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session = session_material("localhost", &paths.ca_cert, &paths.endpoint_key);

    let mut handle = spawn_endpoint_session(fixture.control_address(), session).await;
    tokio::time::timeout(
        Duration::from_secs(5),
        wait_for_reconnecting(&mut handle.event_rx),
    )
    .await
    .expect("wrong content type should fail the session into reconnect");

    handle.stop().await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn changed_identity_key_is_refused_on_live_reconnect_for_both_roles() {
    let logs = log_capture::Logs::default();
    let _subscriber = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .finish(),
    );

    for role in [
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        ManagedSessionRole::Relay(RelayRuntimeGeneration::generate()),
    ] {
        let material_a = generate_control_mtls_material("runewarp-role-a");
        let replacement_key_pem = generate_control_endpoint_identity();
        let fixture = ControlFixture::start(&material_a, SseBehavior::SuccessSnapshot).await;
        fixture.admission.pin_key(&replacement_key_pem);
        let dir = tempdir().unwrap();
        let paths = write_control_ca_and_certs(dir.path(), &material_a);
        let logged_before = logs.read().len();

        let mut handle = spawn_role_session(role, fixture.control_address(), &paths).await;
        tokio::time::timeout(
            Duration::from_secs(5),
            wait_for_applied(&mut handle.event_rx),
        )
        .await
        .expect("first snapshot should apply before identity replacement");

        let first_fingerprint = {
            let fingerprints = fixture.metrics.peer_cert_fingerprints.lock().unwrap();
            fingerprints[0].clone()
        };

        // Replace the identity key on disk under the running ManagedSession.
        fs::write(&paths.endpoint_key, &replacement_key_pem).unwrap();

        // Force reconnect via silence timeout; the reconnect attempt must refuse the changed key.
        tokio::time::pause();
        tokio::time::advance(MANAGED_SESSION_SILENCE_TIMEOUT + Duration::from_secs(1)).await;
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        tokio::time::timeout(
            Duration::from_secs(5),
            wait_for_reconnecting(&mut handle.event_rx),
        )
        .await
        .expect("silence should trigger reconnect");

        // Advance past the first reconnect backoff so the refused attempt runs.
        tokio::time::advance(Duration::from_secs(3)).await;
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        tokio::time::timeout(
            Duration::from_secs(5),
            wait_for_reconnecting(&mut handle.event_rx),
        )
        .await
        .expect("changed identity key must be refused and enter backoff");

        assert_eq!(
            fixture.metrics.tls_accepts.load(Ordering::SeqCst),
            1,
            "{role:?}: changed identity must not open a new Managed TLS connection or stream"
        );
        assert_eq!(
            fixture
                .metrics
                .peer_cert_fingerprints
                .lock()
                .unwrap()
                .as_slice(),
            std::slice::from_ref(&first_fingerprint)
        );

        // Restore the original key (same SPKI): reconnect must succeed and regenerate a fresh cert.
        fs::write(&paths.endpoint_key, &material_a.endpoint_key_pem).unwrap();
        tokio::time::advance(Duration::from_secs(5)).await;
        tokio::time::resume();

        tokio::time::timeout(
            Duration::from_secs(5),
            wait_for_applied(&mut handle.event_rx),
        )
        .await
        .expect("same-SPKI key must reconnect and apply fresh input without restart");

        assert!(fixture.metrics.tls_accepts.load(Ordering::SeqCst) >= 2);
        {
            let fingerprints = fixture.metrics.peer_cert_fingerprints.lock().unwrap();
            let ders = fixture.metrics.peer_cert_ders.lock().unwrap();
            assert_eq!(fingerprints[0], first_fingerprint);
            assert_eq!(fingerprints[1], first_fingerprint);
            assert_ne!(
                ders[0], ders[1],
                "same-SPKI certificate regeneration must be permitted without restart"
            );
        }

        handle.stop().await;

        let captured = &logs.read()[logged_before..];
        assert!(
            captured.contains("identity fingerprint changed")
                && captured.contains("restart the process"),
            "{role:?}: expected actionable restart-required diagnostic, got logs:\n{captured}"
        );

        fixture.shutdown().await;
    }
}

#[tokio::test]
async fn control_ca_update_succeeds_on_reconnect_without_restart_for_both_roles() {
    for role in [
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        ManagedSessionRole::Relay(RelayRuntimeGeneration::generate()),
    ] {
        let material_a = generate_control_mtls_material("runewarp-ca-a");
        let material_b = generate_control_mtls_material("runewarp-ca-b");
        let fixture = ControlFixture::start(&material_a, SseBehavior::SuccessSnapshot).await;
        let dir = tempdir().unwrap();
        let paths = write_control_ca_and_certs(dir.path(), &material_a);

        let mut handle = spawn_role_session(role, fixture.control_address(), &paths).await;
        tokio::time::timeout(
            Duration::from_secs(5),
            wait_for_applied(&mut handle.event_rx),
        )
        .await
        .expect("first snapshot should apply under initial Control CA");

        // Update Control's server certificate to a new CA and update ca-file on disk.
        fixture.replace_server_tls(&material_b);
        fs::write(&paths.ca_cert, &material_b.ca_cert_pem).unwrap();

        tokio::time::pause();
        tokio::time::advance(MANAGED_SESSION_SILENCE_TIMEOUT + Duration::from_secs(1)).await;
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        tokio::time::timeout(
            Duration::from_secs(5),
            wait_for_reconnecting(&mut handle.event_rx),
        )
        .await
        .expect("silence should trigger reconnect after CA update");
        tokio::time::advance(Duration::from_secs(3)).await;
        tokio::time::resume();

        tokio::time::timeout(
            Duration::from_secs(5),
            wait_for_applied(&mut handle.event_rx),
        )
        .await
        .expect("Control CA update must succeed on reconnect without restart");

        assert!(fixture.metrics.tls_accepts.load(Ordering::SeqCst) >= 2);
        {
            let expected_fingerprint = key_fingerprint(&material_a.endpoint_key_pem);
            let fingerprints = fixture.metrics.peer_cert_fingerprints.lock().unwrap();
            assert_eq!(fingerprints[0], expected_fingerprint);
            assert_eq!(fingerprints[1], expected_fingerprint);
        }

        handle.stop().await;
        fixture.shutdown().await;
    }
}

#[tokio::test]
async fn invalid_session_incarnations_fail_before_snapshot_or_apply_for_both_roles() {
    for role in [
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        ManagedSessionRole::Relay(RelayRuntimeGeneration::generate()),
    ] {
        for headers in [
            &[][..],
            &["not-a-uuid"][..],
            &["01928F3E-7B6A-7C3D-8E4F-0123456789AB"][..],
            &["01928f3e-7b6a-4c3d-8e4f-0123456789ab"][..],
            &["01928f3e-7b6a-7c3d-ce4f-0123456789ab"][..],
            &["01928f3e7b6a7c3d8e4f0123456789ab"][..],
            &[
                "01928f3e-7b6a-7c3d-8e4f-0123456789ab",
                "01928f3e-7b6a-7c3d-8e4f-0123456789ab",
            ][..],
            &["01928f3e-7b6a-7c3d-8e4f-0123456789ab, 01928f3e-7b6a-7c3d-8e4f-0123456789ab"][..],
        ] {
            let material = generate_control_mtls_material("session-incarnation");
            let fixture =
                ControlFixture::start(&material, SseBehavior::SessionHeaders(headers)).await;
            let dir = tempdir().unwrap();
            let paths = write_control_ca_and_certs(dir.path(), &material);
            let material = session_material("localhost", &paths.ca_cert, &paths.endpoint_key);
            let mut handle = match role {
                ManagedSessionRole::Endpoint(_) => {
                    spawn_endpoint_session(fixture.control_address(), material).await
                }
                ManagedSessionRole::Relay(generation) => {
                    spawn_relay_session_with_generation(
                        fixture.control_address(),
                        material,
                        generation,
                    )
                    .await
                }
            };
            let first = tokio::time::timeout(Duration::from_secs(5), handle.event_rx.recv())
                .await
                .unwrap();
            assert!(
                matches!(first, Some(ManagedSessionEvent::Reconnecting { .. })),
                "{role:?} accepted {headers:?}: {first:?}"
            );
            assert!(
                !fixture
                    .metrics
                    .request_paths
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|path| path.ends_with("/state"))
            );
            handle.stop().await;
            fixture.shutdown().await;
        }
    }
}

fn relay_session_material(
    ca_cert: &std::path::Path,
    relay_key: &std::path::Path,
) -> SessionMaterial {
    SessionMaterial {
        control_hostname: "localhost".to_owned(),
        trust: ControlTrust::CaFile(ca_cert.to_path_buf()),
        identity: ControlRoleIdentityMaterial::relay(relay_key.to_path_buf()),
    }
}

async fn spawn_role_session(
    role: ManagedSessionRole,
    address: ControlAddress,
    paths: &common::ControlMtlsPaths,
) -> SessionHandle {
    match role {
        ManagedSessionRole::Endpoint(_) => {
            let material = session_material("localhost", &paths.ca_cert, &paths.endpoint_key);
            spawn_endpoint_session(address, material).await
        }
        ManagedSessionRole::Relay(generation) => {
            let material = relay_session_material(&paths.ca_cert, &paths.endpoint_key);
            spawn_relay_session_with_generation(address, material, generation).await
        }
    }
}

#[tokio::test]
async fn both_roles_negotiate_hybrid_key_exchange_with_control() {
    for role in [
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        ManagedSessionRole::Relay(RelayRuntimeGeneration::generate()),
    ] {
        let material = generate_control_mtls_material("runewarp-participant");
        let fixture = ControlFixture::start(&material, SseBehavior::SuccessSnapshot).await;
        let dir = tempdir().unwrap();
        let paths = write_control_ca_and_certs(dir.path(), &material);

        let mut handle = spawn_role_session(role, fixture.control_address(), &paths).await;
        tokio::time::timeout(
            Duration::from_secs(5),
            wait_for_applied(&mut handle.event_rx),
        )
        .await
        .unwrap_or_else(|_| panic!("the {role:?} session should apply the first snapshot"));

        assert_eq!(
            *fixture.metrics.negotiated_groups.lock().unwrap(),
            [Some(NamedGroup::X25519MLKEM768)],
            "{role:?}"
        );
        handle.stop().await;
        fixture.shutdown().await;
    }
}

#[tokio::test]
async fn both_roles_fail_closed_against_a_control_without_hybrid_tls_1_3() {
    let logs = log_capture::Logs::default();
    let _subscriber = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .finish(),
    );
    let expected = "control TLS handshake failed: Control's TLS terminator must support hybrid post-quantum key exchange (TLS 1.3 with X25519MLKEM768); upgrade it if it doesn't: ";

    for tls in [ControlTls::ClassicalOnly, ControlTls::Tls12Only] {
        for role in [
            ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
            ManagedSessionRole::Relay(RelayRuntimeGeneration::generate()),
        ] {
            let material = generate_control_mtls_material("runewarp-participant");
            let fixture =
                ControlFixture::start_with_tls(&material, SseBehavior::SuccessSnapshot, tls).await;
            let dir = tempdir().unwrap();
            let paths = write_control_ca_and_certs(dir.path(), &material);
            let logged_before = logs.read().matches(expected).count();

            let mut handle = spawn_role_session(role, fixture.control_address(), &paths).await;
            let event = tokio::time::timeout(
                Duration::from_secs(5),
                wait_for_event(&mut handle.event_rx, |event| {
                    matches!(
                        event,
                        ManagedSessionEvent::Applied { .. }
                            | ManagedSessionEvent::Reconnecting { .. }
                    )
                }),
            )
            .await
            .unwrap_or_else(|_| panic!("the {role:?} session against {tls:?} should end"));

            assert!(
                matches!(event, ManagedSessionEvent::Reconnecting { .. }),
                "{role:?} against {tls:?} must fail closed, got {event:?}"
            );
            assert_eq!(
                fixture.metrics.tls_accepts.load(Ordering::SeqCst),
                0,
                "{role:?} against {tls:?}"
            );
            // The terminator itself names the policy that failed, so a client that lost its
            // TLS 1.3 pin can't pass the TLS 1.2 case on its group alone.
            let rejection = match tls {
                ControlTls::ClassicalOnly => "peer is incompatible: NoKxGroupsInCommon",
                ControlTls::Tls12Only => "peer is incompatible: Tls12NotOfferedOrEnabled",
                ControlTls::Default => unreachable!("the default terminator accepts"),
            };
            assert_eq!(
                *fixture.metrics.tls_rejections.lock().unwrap(),
                [rejection],
                "{role:?} against {tls:?}"
            );
            assert_eq!(
                logs.read().matches(expected).count(),
                logged_before + 1,
                "{role:?} against {tls:?}:\n{}",
                logs.read()
            );
            handle.stop().await;
            fixture.shutdown().await;
        }
    }
}

#[tokio::test]
async fn both_roles_distinguish_confirmed_contract_incompatibility_from_ambiguous_errors() {
    let logs = log_capture::Logs::default();
    let _subscriber = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .finish(),
    );

    let confirmed_cases: [(&str, &'static [&'static str], &str); 4] = [
        ("missing", &[], "missing header"),
        ("duplicate", &["2", "2"], "duplicate header"),
        ("marker-1", &["1"], "mismatched value"),
        (
            "untrusted-value",
            &["sentinel-wrong-marker"],
            "mismatched value",
        ),
    ];

    for (label, markers, expected_reason) in confirmed_cases {
        let expected = format!(
            "incompatible Control contract: control SSE response requires exactly one `runewarp-contract: 2` header ({expected_reason}); upgrade Control, Relays and Endpoints together"
        );
        for role in [
            ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
            ManagedSessionRole::Relay(RelayRuntimeGeneration::generate()),
        ] {
            let material = generate_control_mtls_material("runewarp-participant");
            let fixture =
                ControlFixture::start(&material, SseBehavior::ContractHeaders(markers)).await;
            let dir = tempdir().unwrap();
            let paths = write_control_ca_and_certs(dir.path(), &material);
            let logged_before = logs.read().matches(&expected).count();

            let mut handle = spawn_role_session(role, fixture.control_address(), &paths).await;
            let event = tokio::time::timeout(
                Duration::from_secs(5),
                wait_for_event(&mut handle.event_rx, |event| {
                    matches!(
                        event,
                        ManagedSessionEvent::Applied { .. }
                            | ManagedSessionEvent::Reconnecting { .. }
                    )
                }),
            )
            .await
            .unwrap_or_else(|_| panic!("{role:?} against {label} should fail"));

            assert!(
                matches!(event, ManagedSessionEvent::Reconnecting { .. }),
                "{role:?} against {label} must fail before apply, got {event:?}"
            );
            let captured = logs.read();
            assert_eq!(
                captured.matches(&expected).count(),
                logged_before + 1,
                "{role:?} against {label}:\n{captured}"
            );
            assert!(
                !captured.contains("sentinel-wrong-marker"),
                "{role:?} against {label}: diagnostic must not echo untrusted header value:\n{captured}"
            );
            handle.stop().await;
            fixture.shutdown().await;
        }
    }

    let ambiguous_expected = "control SSE response was not status 200 event-stream";
    let confirmed_prefix = "incompatible Control contract";
    for status in [StatusCode::BAD_REQUEST, StatusCode::INTERNAL_SERVER_ERROR] {
        for role in [
            ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
            ManagedSessionRole::Relay(RelayRuntimeGeneration::generate()),
        ] {
            let material = generate_control_mtls_material("runewarp-participant");
            let fixture = ControlFixture::start(&material, SseBehavior::Status(status)).await;
            let dir = tempdir().unwrap();
            let paths = write_control_ca_and_certs(dir.path(), &material);
            let ambiguous_before = logs.read().matches(ambiguous_expected).count();
            let confirmed_before = logs.read().matches(confirmed_prefix).count();

            let mut handle = spawn_role_session(role, fixture.control_address(), &paths).await;
            let event = tokio::time::timeout(
                Duration::from_secs(5),
                wait_for_event(&mut handle.event_rx, |event| {
                    matches!(
                        event,
                        ManagedSessionEvent::Applied { .. }
                            | ManagedSessionEvent::Reconnecting { .. }
                    )
                }),
            )
            .await
            .unwrap_or_else(|_| panic!("{role:?} against {status} should fail"));

            assert!(
                matches!(event, ManagedSessionEvent::Reconnecting { .. }),
                "{role:?} against {status} must fail before apply, got {event:?}"
            );
            let captured = logs.read();
            assert_eq!(
                captured.matches(ambiguous_expected).count(),
                ambiguous_before + 1,
                "{role:?} against {status}:\n{captured}"
            );
            assert_eq!(
                captured.matches(confirmed_prefix).count(),
                confirmed_before,
                "{role:?} against {status} must not claim confirmed incompatibility:\n{captured}"
            );
            handle.stop().await;
            fixture.shutdown().await;
        }
    }
}

#[tokio::test]
async fn distinguishes_confirmed_retirement_from_incompatibility_and_unknown_failure() {
    let logs = log_capture::Logs::default();
    let _subscriber = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .finish(),
    );

    let retired_expected = "managed identity retired by Control (410 Gone)";
    let incompatible_prefix = "incompatible Control contract";
    let unknown_expected = "control SSE response was not status 200 event-stream";

    // Confirmed retirement: 410 Gone with validated runewarp-contract: 2.
    let material = generate_control_mtls_material("runewarp-participant");
    let fixture = ControlFixture::start(
        &material,
        SseBehavior::StatusWithContract(StatusCode::GONE, "2"),
    )
    .await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let retired_before = logs.read().matches(retired_expected).count();
    let incompatible_before = logs.read().matches(incompatible_prefix).count();
    let unknown_before = logs.read().matches(unknown_expected).count();

    let mut handle = spawn_role_session(
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        fixture.control_address(),
        &paths,
    )
    .await;
    let event = tokio::time::timeout(
        Duration::from_secs(5),
        wait_for_event(&mut handle.event_rx, |event| {
            matches!(
                event,
                ManagedSessionEvent::Applied { .. } | ManagedSessionEvent::Reconnecting { .. }
            )
        }),
    )
    .await
    .expect("confirmed retirement should fail and emit Reconnecting");
    assert!(matches!(event, ManagedSessionEvent::Reconnecting { .. }));
    let captured = logs.read();
    assert_eq!(
        captured.matches(retired_expected).count(),
        retired_before + 1,
        "confirmed 410 Gone + contract: 2 must log retirement:\n{captured}"
    );
    assert_eq!(
        captured.matches(incompatible_prefix).count(),
        incompatible_before
    );
    assert_eq!(captured.matches(unknown_expected).count(), unknown_before);
    handle.stop().await;
    fixture.shutdown().await;

    // Bare 410 Gone (no contract marker), 401, and 403 stay unknown failures (no guessing).
    for behavior in [
        SseBehavior::Status(StatusCode::GONE),
        SseBehavior::Status(StatusCode::UNAUTHORIZED),
        SseBehavior::Status(StatusCode::FORBIDDEN),
        SseBehavior::StatusWithContract(StatusCode::FORBIDDEN, "2"),
    ] {
        let material = generate_control_mtls_material("runewarp-participant");
        let fixture = ControlFixture::start(&material, behavior).await;
        let dir = tempdir().unwrap();
        let paths = write_control_ca_and_certs(dir.path(), &material);
        let retired_before = logs.read().matches(retired_expected).count();
        let incompatible_before = logs.read().matches(incompatible_prefix).count();
        let unknown_before = logs.read().matches(unknown_expected).count();

        let mut handle = spawn_role_session(
            ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
            fixture.control_address(),
            &paths,
        )
        .await;
        let event = tokio::time::timeout(
            Duration::from_secs(5),
            wait_for_event(&mut handle.event_rx, |event| {
                matches!(
                    event,
                    ManagedSessionEvent::Applied { .. } | ManagedSessionEvent::Reconnecting { .. }
                )
            }),
        )
        .await
        .expect("unknown failure should emit Reconnecting");
        assert!(matches!(event, ManagedSessionEvent::Reconnecting { .. }));
        let captured = logs.read();
        assert_eq!(
            captured.matches(unknown_expected).count(),
            unknown_before + 1,
            "unknown failure must log generic SSE rejection:\n{captured}"
        );
        assert_eq!(
            captured.matches(retired_expected).count(),
            retired_before,
            "unknown failure must not guess retirement:\n{captured}"
        );
        assert_eq!(
            captured.matches(incompatible_prefix).count(),
            incompatible_before,
            "unknown failure must not guess incompatibility:\n{captured}"
        );
        handle.stop().await;
        fixture.shutdown().await;
    }
}
