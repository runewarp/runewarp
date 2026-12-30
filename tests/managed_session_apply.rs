//! Black-box integration tests for Managed-session apply and state acknowledgment (#154).

mod common;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::future::BoxFuture;
use futures_util::stream::Stream;
use http::header::CONTENT_TYPE;
use http::{Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::{BodyExt, Empty, Full, StreamBody, combinators::BoxBody as HttpBoxBody};
use hyper::body::Incoming;
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use runewarp::{
    ApplyError, ControlAddress, ControlRoleIdentityMaterial, ControlTrust, EndpointManagedInput,
    ManagedSession, ManagedSessionEvent, ManagedSessionLimits, ManagedSessionRole,
    RelayManagedInput, RelayRuntimeGeneration, RoleAdapter, RoleState, SessionMaterial,
    StateFields, parse_endpoint_input, parse_relay_input,
};
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{Value, json};
use std::sync::Mutex;
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use common::{
    AcceptingEndpointAdapter, AcceptingRelayAdapter, CONTROL_ALPN_H2, ControlMtlsMaterial,
    ENDPOINT_EVENTS_PATH, ENDPOINT_STATE_PATH, PinnedSpkiAdmission, RELAY_EVENTS_PATH,
    RELAY_STATE_PATH, generate_control_mtls_material, managed_fixture, write_control_ca_and_certs,
};

#[derive(Clone, Debug)]
enum StateBehavior {
    Success,
    FailOnceThenSuccess,
    HangOnceThenSuccess,
    /// Return 204 with a non-empty body (must be rejected without unbounded collect).
    BodyBearing204,
    /// Hold the state response until `release` is notified, then succeed.
    HoldUntil(Arc<Notify>),
}

#[derive(Debug)]
struct FixtureMetrics {
    tls_accepts: AtomicUsize,
    request_paths: Mutex<Vec<String>>,
    session_ids: Mutex<Vec<String>>,
    state_bodies: Mutex<Vec<Value>>,
    state_raw_bodies: Mutex<Vec<Bytes>>,
    state_statuses: Mutex<Vec<u16>>,
    concurrent_streams: AtomicUsize,
    max_concurrent_streams: AtomicUsize,
    state_fail_once: AtomicBool,
}

impl FixtureMetrics {
    fn new() -> Self {
        Self {
            tls_accepts: AtomicUsize::new(0),
            request_paths: Mutex::new(Vec::new()),
            session_ids: Mutex::new(Vec::new()),
            state_bodies: Mutex::new(Vec::new()),
            state_raw_bodies: Mutex::new(Vec::new()),
            state_statuses: Mutex::new(Vec::new()),
            concurrent_streams: AtomicUsize::new(0),
            max_concurrent_streams: AtomicUsize::new(0),
            state_fail_once: AtomicBool::new(false),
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
    metrics: Arc<FixtureMetrics>,
    snapshot_tx: tokio::sync::mpsc::UnboundedSender<String>,
    state_behavior: Arc<Mutex<StateBehavior>>,
    shutdown: Arc<Notify>,
    task: JoinHandle<()>,
}

impl ControlFixture {
    async fn start(material: &ControlMtlsMaterial, initial_snapshots: Vec<String>) -> Self {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = build_control_acceptor(material);
        let metrics = Arc::new(FixtureMetrics::new());
        let (snapshot_tx, snapshot_rx) = tokio::sync::mpsc::unbounded_channel();
        for snapshot in initial_snapshots {
            snapshot_tx.send(snapshot).unwrap();
        }
        let snapshot_rx = Arc::new(AsyncMutex::new(snapshot_rx));
        let state_behavior = Arc::new(Mutex::new(StateBehavior::Success));
        let shutdown = Arc::new(Notify::new());
        let shutdown_wait = shutdown.clone();

        let metrics_task = metrics.clone();
        let snapshots_task = snapshot_rx.clone();
        let behavior_task = state_behavior.clone();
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
                let behavior = behavior_task.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    metrics.tls_accepts.fetch_add(1, Ordering::SeqCst);
                    let session_id = uuid::Uuid::now_v7().to_string();
                    let service = service_fn({
                        let metrics = metrics.clone();
                        let snapshots = snapshots.clone();
                        let behavior = behavior.clone();
                        move |request: Request<Incoming>| {
                            let metrics = metrics.clone();
                            let snapshots = snapshots.clone();
                            let behavior = behavior.clone();
                            let session_id = session_id.clone();
                            async move {
                                handle_request(request, metrics, snapshots, behavior, session_id)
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
            metrics,
            snapshot_tx,
            state_behavior,
            shutdown,
            task,
        }
    }

    fn control_address(&self) -> ControlAddress {
        ControlAddress::parse(&format!("localhost:{}", self.port)).unwrap()
    }

    fn push_snapshot(&self, sse: String) {
        self.snapshot_tx.send(sse).unwrap();
    }

    fn set_state_behavior(&self, behavior: StateBehavior) {
        if matches!(
            behavior,
            StateBehavior::FailOnceThenSuccess | StateBehavior::HangOnceThenSuccess
        ) {
            self.metrics.state_fail_once.store(true, Ordering::SeqCst);
        }
        *self.state_behavior.lock().unwrap() = behavior;
    }

    async fn shutdown(self) {
        self.shutdown.notify_waiters();
        let _ = self.task.await;
    }
}

fn build_control_acceptor(material: &ControlMtlsMaterial) -> TlsAcceptor {
    let endpoint_verifier =
        PinnedSpkiAdmission::for_keys(&[material.endpoint_key_pem.as_str()]).verifier();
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

fn snapshot_sse(revision: &str, input: &str) -> String {
    format!("event: snapshot\ndata: {{\"revision\":\"{revision}\",\"input\":{input}}}\n\n")
}

async fn yield_tasks() {
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
}

async fn handle_request(
    request: Request<Incoming>,
    metrics: Arc<FixtureMetrics>,
    snapshots: Arc<AsyncMutex<tokio::sync::mpsc::UnboundedReceiver<String>>>,
    behavior: Arc<Mutex<StateBehavior>>,
    session_id: String,
) -> Result<Response<ResponseBody>, Infallible> {
    let path = request.uri().path().to_owned();
    let method = request.method().clone();
    metrics
        .request_paths
        .lock()
        .unwrap()
        .push(format!("{method} {path}"));

    if path == ENDPOINT_EVENTS_PATH || path == RELAY_EVENTS_PATH {
        metrics.session_ids.lock().unwrap().push(session_id.clone());
        metrics.begin_stream();
        let metrics_drop = metrics.clone();
        let body = boxed_stream(SnapshotFeedStream {
            snapshots,
            pending: None,
            metrics: Some(metrics_drop),
        });
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/event-stream")
            .header("runewarp-contract", "2")
            .header("runewarp-session-id", session_id)
            .body(body)
            .unwrap());
    }

    if path == ENDPOINT_STATE_PATH || path == RELAY_STATE_PATH {
        let ids: Vec<_> = request
            .headers()
            .get_all("runewarp-session-id")
            .iter()
            .map(|id| id.to_str().unwrap())
            .collect();
        assert_eq!(
            ids,
            [session_id.as_str()],
            "every report belongs to its downlink incarnation"
        );
        metrics.begin_stream();
        let body = request.collect().await.unwrap().to_bytes();
        let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        metrics.state_bodies.lock().unwrap().push(parsed);
        metrics.state_raw_bodies.lock().unwrap().push(body);

        let behavior = behavior.lock().unwrap().clone();
        let (fail, hang, body_bearing, hold) = match behavior {
            StateBehavior::Success => (false, false, false, None),
            StateBehavior::FailOnceThenSuccess => (
                metrics.state_fail_once.swap(false, Ordering::SeqCst),
                false,
                false,
                None,
            ),
            StateBehavior::HangOnceThenSuccess => (
                false,
                metrics.state_fail_once.swap(false, Ordering::SeqCst),
                false,
                None,
            ),
            StateBehavior::BodyBearing204 => (false, false, true, None),
            StateBehavior::HoldUntil(notify) => (false, false, false, Some(notify)),
        };
        if hang {
            std::future::pending::<()>().await;
        }
        if let Some(notify) = hold {
            notify.notified().await;
        }
        metrics.end_stream();
        if fail {
            metrics.state_statuses.lock().unwrap().push(500);
            return Ok(Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(
                    Full::new(Bytes::from_static(b"nope"))
                        .map_err(|never| match never {})
                        .boxed(),
                )
                .unwrap());
        }
        if body_bearing {
            metrics.state_statuses.lock().unwrap().push(204);
            return Ok(Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(
                    Full::new(Bytes::from_static(b"not-empty"))
                        .map_err(|never| match never {})
                        .boxed(),
                )
                .unwrap());
        }
        metrics.state_statuses.lock().unwrap().push(204);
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
    snapshots: Arc<AsyncMutex<tokio::sync::mpsc::UnboundedReceiver<String>>>,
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

fn session_material(ca_cert: &std::path::Path, endpoint_key: &std::path::Path) -> SessionMaterial {
    SessionMaterial {
        control_hostname: "localhost".to_owned(),
        trust: ControlTrust::CaFile(ca_cert.to_path_buf()),
        identity: ControlRoleIdentityMaterial::endpoint(endpoint_key.to_path_buf()),
    }
}

struct RecordingAdapter {
    applied: Mutex<Vec<EndpointManagedInput>>,
}

impl RecordingAdapter {
    fn new() -> Self {
        Self {
            applied: Mutex::new(Vec::new()),
        }
    }
}

impl RoleAdapter for RecordingAdapter {
    type Input = EndpointManagedInput;

    fn parse_input(
        input: &str,
        limits: &runewarp::ManagedSessionLimits,
    ) -> Result<Self::Input, runewarp::InputError> {
        parse_endpoint_input(input, limits)
    }

    async fn apply(&mut self, input: Self::Input) -> Result<(), ApplyError> {
        self.applied.lock().unwrap().push(input);
        Ok(())
    }
}

/// Holds one apply until released so tests can observe mid-apply behavior.
struct GatedAdapter {
    applied_labels: Arc<Mutex<Vec<String>>>,
    gate_next: Arc<AtomicBool>,
    apply_started: Arc<Notify>,
    release: Arc<Notify>,
}

impl GatedAdapter {
    fn new() -> Self {
        Self {
            applied_labels: Arc::new(Mutex::new(Vec::new())),
            gate_next: Arc::new(AtomicBool::new(false)),
            apply_started: Arc::new(Notify::new()),
            release: Arc::new(Notify::new()),
        }
    }

    fn label(input: &EndpointManagedInput) -> String {
        input
            .relays
            .first()
            .map(|address| address.hostname().as_str().to_owned())
            .unwrap_or_else(|| "empty".to_owned())
    }
}

impl RoleAdapter for GatedAdapter {
    type Input = EndpointManagedInput;

    fn parse_input(
        input: &str,
        limits: &runewarp::ManagedSessionLimits,
    ) -> Result<Self::Input, runewarp::InputError> {
        parse_endpoint_input(input, limits)
    }

    async fn apply(&mut self, input: Self::Input) -> Result<(), ApplyError> {
        let label = Self::label(&input);
        if self.gate_next.swap(false, Ordering::SeqCst) {
            self.apply_started.notify_waiters();
            self.release.notified().await;
        }
        self.applied_labels.lock().unwrap().push(label);
        Ok(())
    }
}

/// Role facts a test adapter reports: a fixed generation and a changeable Visitor count.
struct TestRoleState {
    visitors: Mutex<u64>,
    changed: Notify,
}

impl TestRoleState {
    fn set_visitors(&self, visitors: u64) {
        *self.visitors.lock().unwrap() = visitors;
        self.changed.notify_one();
    }
}

impl RoleState for TestRoleState {
    fn fields(&self) -> BoxFuture<'_, StateFields> {
        let visitors = *self.visitors.lock().unwrap();
        Box::pin(async move {
            vec![
                ("generation", json!(REPORTED_GENERATION)),
                // A role cannot replace the session-owned revision.
                ("revision", json!("spoofed")),
                ("visitors", json!(visitors)),
            ]
        })
    }

    fn changed(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.changed.notified())
    }
}

/// Relay-role adapter that reports [`TestRoleState`] in every state document.
struct FactReportingAdapter {
    state: Arc<TestRoleState>,
}

const REPORTED_GENERATION: &str = "01928f3e-7b6a-7c3d-8e4f-0123456789ab";

impl RoleAdapter for FactReportingAdapter {
    type Input = RelayManagedInput;

    fn parse_input(
        input: &str,
        limits: &runewarp::ManagedSessionLimits,
    ) -> Result<Self::Input, runewarp::InputError> {
        parse_relay_input(input, limits)
    }

    async fn apply(&mut self, _input: Self::Input) -> Result<(), ApplyError> {
        Ok(())
    }

    fn role_state(&self) -> Option<Arc<dyn RoleState>> {
        Some(self.state.clone())
    }
}

async fn wait_for_state_bodies(metrics: &FixtureMetrics, count: usize) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if metrics.state_raw_bodies.lock().unwrap().len() >= count {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("expected {count} state documents"));
}

#[tokio::test]
async fn state_documents_carry_role_facts_and_coalesce_changes_to_one_per_second() {
    let material = generate_control_mtls_material("runewarp-relay-a");
    let fixture =
        ControlFixture::start(&material, vec![snapshot_sse("srv-42", "{\"tunnels\":[]}")]).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material(&paths.ca_cert, &paths.endpoint_key);
    let mut session = ManagedSession::new(
        fixture.control_address(),
        ManagedSessionRole::Relay(RelayRuntimeGeneration::generate()),
        session_material,
    )
    .unwrap();
    let state = Arc::new(TestRoleState {
        visitors: Mutex::new(17),
        changed: Notify::new(),
    });
    let mut adapter = FactReportingAdapter {
        state: state.clone(),
    };
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let runner = tokio::spawn(async move {
        let _ = session
            .run(&mut adapter, |_| async {}, async {
                let _ = stop_rx.await;
            })
            .await;
    });

    wait_for_state_bodies(&fixture.metrics, 1).await;
    let first_at = tokio::time::Instant::now();
    assert_eq!(
        fixture.metrics.state_raw_bodies.lock().unwrap()[0],
        Bytes::from(format!(
            r#"{{"revision":"srv-42","generation":"{REPORTED_GENERATION}","visitors":17}}"#
        ))
    );

    // A burst of fact changes coalesces into one document carrying the latest facts.
    for visitors in [3, 2, 1, 0] {
        state.set_visitors(visitors);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    wait_for_state_bodies(&fixture.metrics, 2).await;
    assert!(
        first_at.elapsed() >= Duration::from_millis(700),
        "state requests start at most once per second"
    );
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert_eq!(
        *fixture.metrics.state_raw_bodies.lock().unwrap(),
        [
            Bytes::from(format!(
                r#"{{"revision":"srv-42","generation":"{REPORTED_GENERATION}","visitors":17}}"#
            )),
            Bytes::from(format!(
                r#"{{"revision":"srv-42","generation":"{REPORTED_GENERATION}","visitors":0}}"#
            )),
        ]
    );
    assert!(
        fixture
            .metrics
            .request_paths
            .lock()
            .unwrap()
            .iter()
            .any(|path| path == &format!("PUT {RELAY_STATE_PATH}"))
    );

    let _ = stop_tx.send(());
    runner.await.unwrap();
    fixture.shutdown().await;
}

#[tokio::test]
async fn apply_acknowledges_revision_on_same_connection_with_exact_payload() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let fixture =
        ControlFixture::start(&material, vec![snapshot_sse("rev-1", "{\"relays\":[]}")]).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material(&paths.ca_cert, &paths.endpoint_key);
    let mut session = ManagedSession::new(
        fixture.control_address(),
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        session_material,
    )
    .unwrap();
    let mut adapter = RecordingAdapter::new();
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let runner = tokio::spawn(async move {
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
                    let _ = stop_rx.await;
                },
            )
            .await;
        adapter
    });

    let applied = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match event_rx.recv().await {
                Some(ManagedSessionEvent::Applied { revision }) if revision == "rev-1" => break,
                Some(_) => {}
                None => panic!("event channel closed"),
            }
        }
    })
    .await;
    assert!(applied.is_ok(), "expected immediate apply of rev-1");

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if !fixture.metrics.state_bodies.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("expected immediate state acknowledgment");

    {
        let bodies = fixture.metrics.state_raw_bodies.lock().unwrap();
        assert_eq!(
            bodies[0],
            Bytes::from_static(br#"{"revision":"rev-1","services":{"seq":1,"names":[]}}"#)
        );
        let statuses = fixture.metrics.state_statuses.lock().unwrap();
        assert_eq!(statuses[0], 204);
        let paths = fixture.metrics.request_paths.lock().unwrap();
        assert!(
            paths
                .iter()
                .any(|path| path == &format!("GET {ENDPOINT_EVENTS_PATH}"))
        );
        assert!(
            paths
                .iter()
                .any(|path| path == &format!("PUT {ENDPOINT_STATE_PATH}"))
        );
        assert_eq!(fixture.metrics.tls_accepts.load(Ordering::SeqCst), 1);
        assert!(
            fixture
                .metrics
                .max_concurrent_streams
                .load(Ordering::SeqCst)
                >= 2
        );
    }

    let _ = stop_tx.send(());
    let adapter = runner.await.unwrap();
    assert_eq!(adapter.applied.lock().unwrap().len(), 1);
    fixture.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn applied_revision_is_not_repeated_without_another_snapshot() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let fixture =
        ControlFixture::start(&material, vec![snapshot_sse("rev-1", "{\"relays\":[]}")]).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material(&paths.ca_cert, &paths.endpoint_key);
    let mut session = ManagedSession::new(
        fixture.control_address(),
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        session_material,
    )
    .unwrap();
    let mut adapter = AcceptingEndpointAdapter;
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let metrics = fixture.metrics.clone();
    let runner = tokio::spawn(async move {
        let _ = session
            .run(&mut adapter, |_event| async {}, async {
                let _ = stop_rx.await;
            })
            .await;
    });

    // Allow the immediate report (paused time does not auto-advance sleeps).
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if !metrics.state_bodies.lock().unwrap().is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("expected immediate state acknowledgment");
    yield_tasks().await;
    tokio::time::advance(Duration::from_millis(1)).await;
    yield_tasks().await;
    let after_immediate = metrics.state_bodies.lock().unwrap().len();
    assert_eq!(after_immediate, 1);

    tokio::time::advance(Duration::from_secs(29)).await;
    yield_tasks().await;
    assert_eq!(
        metrics.state_bodies.lock().unwrap().len(),
        after_immediate,
        "hosting session must not refresh before the 30s interval"
    );

    tokio::time::advance(Duration::from_secs(2)).await;
    yield_tasks().await;
    let bodies = metrics.state_bodies.lock().unwrap().clone();
    assert_eq!(
        bodies.len(),
        after_immediate + 1,
        "hosting session must refresh once after the 30s interval"
    );
    assert_eq!(
        bodies[1],
        serde_json::json!({"revision":"rev-1","services":{"seq":2,"names":[]}})
    );

    let _ = stop_tx.send(());
    let _ = runner.await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn state_acknowledgment_failure_reconnects_and_reacks_equal_snapshot() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let fixture =
        ControlFixture::start(&material, vec![snapshot_sse("rev-1", "{\"relays\":[]}")]).await;
    fixture.set_state_behavior(StateBehavior::FailOnceThenSuccess);
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material(&paths.ca_cert, &paths.endpoint_key);
    let mut session = ManagedSession::new(
        fixture.control_address(),
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        session_material,
    )
    .unwrap();
    let mut adapter = AcceptingEndpointAdapter;
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let metrics = fixture.metrics.clone();
    let runner = tokio::spawn(async move {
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
                    let _ = stop_rx.await;
                },
            )
            .await;
    });

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if matches!(
                event_rx.recv().await,
                Some(ManagedSessionEvent::Applied { .. })
            ) {
                break;
            }
        }
    })
    .await
    .unwrap();

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if matches!(
                event_rx.recv().await,
                Some(ManagedSessionEvent::Reconnecting { .. })
            ) {
                break;
            }
        }
    })
    .await
    .expect("failed state acknowledgment should replace the Managed session");

    fixture.push_snapshot(snapshot_sse("rev-1", "{\"relays\":[]}"));

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let ready = {
                let statuses = metrics.state_statuses.lock().unwrap();
                metrics.tls_accepts.load(Ordering::SeqCst) >= 2
                    && statuses.contains(&500)
                    && statuses.contains(&204)
            };
            if ready {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("fresh first snapshot should be re-acknowledged after reconnect");

    {
        let ids = metrics.session_ids.lock().unwrap();
        assert_eq!(ids.len(), 2);
        assert_ne!(ids[0], ids[1], "reconnect has a fresh downlink incarnation");
    }

    let _ = stop_tx.send(());
    let _ = runner.await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn state_acknowledgment_timeout_reconnects_session() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let fixture =
        ControlFixture::start(&material, vec![snapshot_sse("rev-1", "{\"relays\":[]}")]).await;
    fixture.set_state_behavior(StateBehavior::HangOnceThenSuccess);
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material(&paths.ca_cert, &paths.endpoint_key);
    let mut session = ManagedSession::new(
        fixture.control_address(),
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        session_material,
    )
    .unwrap();
    let mut adapter = AcceptingEndpointAdapter;
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let runner = tokio::spawn(async move {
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
                    let _ = stop_rx.await;
                },
            )
            .await;
    });

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if matches!(
                event_rx.recv().await,
                Some(ManagedSessionEvent::Applied { revision }) if revision == "rev-1"
            ) {
                break;
            }
        }
    })
    .await
    .expect("snapshot should apply before its state acknowledgment stalls");

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if !fixture.metrics.state_bodies.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Control should receive the state acknowledgment request");

    tokio::time::pause();
    tokio::time::advance(ManagedSessionLimits::default().state_request_deadline).await;
    yield_tasks().await;

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if matches!(
                event_rx.recv().await,
                Some(ManagedSessionEvent::Reconnecting { .. })
            ) {
                break;
            }
        }
    })
    .await
    .expect("stalled state acknowledgment should replace the Managed session");

    let _ = stop_tx.send(());
    let _ = runner.await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn repeated_revision_skips_reconciliation_and_is_acknowledged_again() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let fixture =
        ControlFixture::start(&material, vec![snapshot_sse("rev-1", "{\"relays\":[]}")]).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material(&paths.ca_cert, &paths.endpoint_key);
    let mut session = ManagedSession::new(
        fixture.control_address(),
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        session_material,
    )
    .unwrap();
    let mut adapter = RecordingAdapter::new();
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let runner = tokio::spawn(async move {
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
                    let _ = stop_rx.await;
                },
            )
            .await;
        adapter
    });

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if matches!(
                event_rx.recv().await,
                Some(ManagedSessionEvent::Applied { .. })
            ) {
                break;
            }
        }
    })
    .await
    .unwrap();

    let reports_before = fixture.metrics.state_bodies.lock().unwrap().len();
    fixture.push_snapshot(snapshot_sse("rev-1", "{\"relays\":[]}"));

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if fixture.metrics.state_bodies.lock().unwrap().len() > reports_before {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("equal revision should still report");

    let _ = stop_tx.send(());
    let adapter = runner.await.unwrap();
    assert_eq!(
        adapter.applied.lock().unwrap().len(),
        1,
        "equal applied revision must not re-apply"
    );
    fixture.shutdown().await;
}

#[tokio::test]
async fn reconnect_applies_fresh_input_and_reports_full_state_even_when_revision_repeats() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let fixture = ControlFixture::start(
        &material,
        vec![snapshot_sse(
            "rev-1",
            r#"{"relays":["relay-a.example.test"]}"#,
        )],
    )
    .await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material(&paths.ca_cert, &paths.endpoint_key);
    let mut session = ManagedSession::new(
        fixture.control_address(),
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        session_material,
    )
    .unwrap();
    let mut adapter = RecordingAdapter::new();
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let runner = tokio::spawn(async move {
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
                    let _ = stop_rx.await;
                },
            )
            .await;
        adapter
    });

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if matches!(
                event_rx.recv().await,
                Some(ManagedSessionEvent::Applied { revision }) if revision == "rev-1"
            ) {
                break;
            }
        }
    })
    .await
    .expect("initial snapshot should apply");

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if !fixture.metrics.state_bodies.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("initial state PUT should arrive");

    let reports_before = fixture.metrics.state_bodies.lock().unwrap().len();
    fixture.push_snapshot("event: patch\ndata: {}\n\n".to_owned());
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if matches!(
                event_rx.recv().await,
                Some(ManagedSessionEvent::Reconnecting { .. })
            ) {
                break;
            }
        }
    })
    .await
    .expect("patch event should force reconnect");

    // Reconnect delivers fresh input under the exact same Revision text.
    fixture.push_snapshot(snapshot_sse(
        "rev-1",
        r#"{"relays":["relay-b.example.test"]}"#,
    ));

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if matches!(
                event_rx.recv().await,
                Some(ManagedSessionEvent::Applied { revision }) if revision == "rev-1"
            ) {
                break;
            }
        }
    })
    .await
    .expect("fresh input with repeated Revision text must apply after reconnect");

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if fixture.metrics.state_bodies.lock().unwrap().len() > reports_before {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("fresh full state PUT must be sent after reconnect");

    let ids = fixture.metrics.session_ids.lock().unwrap().clone();
    assert_eq!(ids.len(), 2);
    assert_ne!(ids[0], ids[1], "reconnect must use a fresh session ID");

    let _ = stop_tx.send(());
    let adapter = runner.await.unwrap();
    {
        let applied = adapter.applied.lock().unwrap();
        assert_eq!(
            applied.len(),
            2,
            "reconnect must apply fresh input even when Revision text repeats"
        );
        assert_eq!(
            applied[0].relays[0].hostname().as_str(),
            "relay-a.example.test"
        );
        assert_eq!(
            applied[1].relays[0].hostname().as_str(),
            "relay-b.example.test"
        );
    }
    fixture.shutdown().await;
}

#[tokio::test]
async fn invalid_input_is_not_acknowledged_and_preserves_prior_revision() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let fixture =
        ControlFixture::start(&material, vec![snapshot_sse("rev-1", "{\"relays\":[]}")]).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material(&paths.ca_cert, &paths.endpoint_key);
    let mut session = ManagedSession::new(
        fixture.control_address(),
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        session_material,
    )
    .unwrap();
    let mut adapter = RecordingAdapter::new();
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let runner = tokio::spawn(async move {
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
                    let _ = stop_rx.await;
                },
            )
            .await;
        adapter
    });

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if matches!(
                event_rx.recv().await,
                Some(ManagedSessionEvent::Applied { revision }) if revision == "rev-1"
            ) {
                break;
            }
        }
    })
    .await
    .unwrap();

    let reports_before = fixture.metrics.state_bodies.lock().unwrap().len();
    fixture.push_snapshot(snapshot_sse("rev-bad", "{\"relays\":[\"127.0.0.1\"]}"));

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if matches!(
                event_rx.recv().await,
                Some(ManagedSessionEvent::Rejected { revision }) if revision == "rev-bad"
            ) {
                break;
            }
        }
    })
    .await
    .expect("invalid input should be rejected locally");

    // An equal snapshot re-acknowledges the prior successfully applied revision.
    fixture.push_snapshot(snapshot_sse("rev-1", "{\"relays\":[]}"));
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let ready = {
                let bodies = fixture.metrics.state_bodies.lock().unwrap();
                bodies.len() > reports_before
                    && bodies.last().is_some_and(|body| {
                        body["revision"] == serde_json::json!("rev-1")
                            && body["services"]["names"] == serde_json::json!([])
                            && body["services"]["seq"].as_u64().is_some_and(|seq| seq >= 2)
                    })
            };
            if ready {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    {
        let bodies = fixture.metrics.state_bodies.lock().unwrap();
        assert!(
            bodies
                .iter()
                .all(|body| body.get("revision").and_then(Value::as_str) != Some("rev-bad")),
            "rejected revision must not be acknowledged"
        );
    }

    let _ = stop_tx.send(());
    let adapter = runner.await.unwrap();
    assert_eq!(adapter.applied.lock().unwrap().len(), 1);
    fixture.shutdown().await;
}

#[tokio::test]
async fn rollback_to_previously_applied_revision_is_applied() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let fixture = ControlFixture::start(
        &material,
        vec![snapshot_sse("rev-a", "{\"relays\":[\"a.example.test\"]}")],
    )
    .await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material(&paths.ca_cert, &paths.endpoint_key);
    let mut session = ManagedSession::new(
        fixture.control_address(),
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        session_material,
    )
    .unwrap();
    let mut adapter = RecordingAdapter::new();
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let runner = tokio::spawn(async move {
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
                    let _ = stop_rx.await;
                },
            )
            .await;
        adapter
    });

    for expected in ["rev-a"] {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if matches!(
                    event_rx.recv().await,
                    Some(ManagedSessionEvent::Applied { revision }) if revision == expected
                ) {
                    break;
                }
            }
        })
        .await
        .unwrap();
    }

    fixture.push_snapshot(snapshot_sse("rev-b", "{\"relays\":[\"b.example.test\"]}"));
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if matches!(
                event_rx.recv().await,
                Some(ManagedSessionEvent::Applied { revision }) if revision == "rev-b"
            ) {
                break;
            }
        }
    })
    .await
    .unwrap();

    fixture.push_snapshot(snapshot_sse("rev-a", "{\"relays\":[\"a.example.test\"]}"));
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if matches!(
                event_rx.recv().await,
                Some(ManagedSessionEvent::Applied { revision }) if revision == "rev-a"
            ) {
                break;
            }
        }
    })
    .await
    .expect("previously applied revision remains a valid rollback candidate");

    let _ = stop_tx.send(());
    let adapter = runner.await.unwrap();
    assert_eq!(adapter.applied.lock().unwrap().len(), 3);
    fixture.shutdown().await;
}

#[tokio::test]
async fn mid_apply_collapses_to_newest() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let fixture =
        ControlFixture::start(&material, vec![snapshot_sse("rev-1", "{\"relays\":[]}")]).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material(&paths.ca_cert, &paths.endpoint_key);
    let mut session = ManagedSession::new(
        fixture.control_address(),
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        session_material,
    )
    .unwrap();
    let mut adapter = GatedAdapter::new();
    let apply_started = adapter.apply_started.clone();
    let release = adapter.release.clone();
    let gate_next = adapter.gate_next.clone();
    let applied_labels = adapter.applied_labels.clone();
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let runner = tokio::spawn(async move {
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
                    let _ = stop_rx.await;
                },
            )
            .await;
    });

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if matches!(
                event_rx.recv().await,
                Some(ManagedSessionEvent::Applied { revision }) if revision == "rev-1"
            ) {
                break;
            }
        }
    })
    .await
    .unwrap();

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if !fixture.metrics.state_bodies.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    gate_next.store(true, Ordering::SeqCst);
    fixture.push_snapshot(snapshot_sse(
        "rev-hold",
        "{\"relays\":[\"hold.example.test\"]}",
    ));

    tokio::time::timeout(Duration::from_secs(5), async {
        apply_started.notified().await;
    })
    .await
    .expect("gated apply should start");

    // Supersede mid-apply: only the newest pending candidate should remain.
    fixture.push_snapshot(snapshot_sse(
        "rev-mid",
        "{\"relays\":[\"mid.example.test\"]}",
    ));
    fixture.push_snapshot(snapshot_sse(
        "rev-newest",
        "{\"relays\":[\"newest.example.test\"]}",
    ));
    // Invalid input must not displace the newest valid pending candidate.
    fixture.push_snapshot(snapshot_sse("rev-bad", "{\"relays\":[\"127.0.0.1\"]}"));

    let mut saw_superseded_mid = false;
    let mut saw_rejected_bad = false;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match event_rx.recv().await {
                Some(ManagedSessionEvent::Superseded { revision }) if revision == "rev-mid" => {
                    saw_superseded_mid = true;
                }
                Some(ManagedSessionEvent::Rejected { revision }) if revision == "rev-bad" => {
                    saw_rejected_bad = true;
                    break;
                }
                Some(_) => {}
                None => panic!("event channel closed before invalid mid-apply rejection"),
            }
        }
    })
    .await
    .expect("invalid mid-apply input should be rejected without ack");
    assert!(
        saw_superseded_mid,
        "queued mid-apply candidate must emit Superseded when collapsed by a newer snapshot"
    );
    assert!(saw_rejected_bad);

    release.notify_waiters();

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if matches!(
                event_rx.recv().await,
                Some(ManagedSessionEvent::Applied { revision }) if revision == "rev-newest"
            ) {
                break;
            }
        }
    })
    .await
    .expect("newest pending candidate should apply after the gated apply finishes");

    assert_eq!(
        *applied_labels.lock().unwrap(),
        vec![
            "empty".to_owned(),
            "hold.example.test".to_owned(),
            "newest.example.test".to_owned(),
        ],
        "superseded mid-apply candidate must be discarded"
    );

    let _ = stop_tx.send(());
    let _ = runner.await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn state_acknowledgments_begin_only_after_first_successful_apply() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let fixture = ControlFixture::start(&material, Vec::new()).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material(&paths.ca_cert, &paths.endpoint_key);
    let mut session = ManagedSession::new(
        fixture.control_address(),
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        session_material,
    )
    .unwrap();
    let mut adapter = RecordingAdapter::new();
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let runner = tokio::spawn(async move {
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
                    let _ = stop_rx.await;
                },
            )
            .await;
    });

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let opened = {
                let paths = fixture.metrics.request_paths.lock().unwrap();
                paths.iter().any(|path| path.contains(ENDPOINT_EVENTS_PATH))
            };
            if opened {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("SSE downlink should open before the first snapshot");

    // Give the session time on the open downlink before any snapshot arrives.
    // Reporting starts only after apply, so state_bodies must stay empty.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        fixture.metrics.state_bodies.lock().unwrap().is_empty(),
        "state acknowledgment must not begin before the first successful apply"
    );

    fixture.push_snapshot(snapshot_sse("rev-1", "{\"relays\":[]}"));
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if matches!(
                event_rx.recv().await,
                Some(ManagedSessionEvent::Applied { revision }) if revision == "rev-1"
            ) {
                break;
            }
        }
    })
    .await
    .expect("first snapshot should apply");

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if !fixture.metrics.state_bodies.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("first successful apply must produce a state acknowledgment");

    {
        let bodies = fixture.metrics.state_bodies.lock().unwrap();
        assert_eq!(
            bodies[0],
            serde_json::json!({"revision":"rev-1","services":{"seq":1,"names":[]}})
        );
    }

    let _ = stop_tx.send(());
    let _ = runner.await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn body_bearing_204_reconnects_session() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let fixture =
        ControlFixture::start(&material, vec![snapshot_sse("rev-1", "{\"relays\":[]}")]).await;
    fixture.set_state_behavior(StateBehavior::BodyBearing204);
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material(&paths.ca_cert, &paths.endpoint_key);
    let mut session = ManagedSession::new(
        fixture.control_address(),
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        session_material,
    )
    .unwrap();
    let mut adapter = AcceptingEndpointAdapter;
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let runner = tokio::spawn(async move {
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
                    let _ = stop_rx.await;
                },
            )
            .await;
    });

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if matches!(
                event_rx.recv().await,
                Some(ManagedSessionEvent::Applied { revision }) if revision == "rev-1"
            ) {
                break;
            }
        }
    })
    .await
    .expect("snapshot should apply");

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if matches!(
                event_rx.recv().await,
                Some(ManagedSessionEvent::Reconnecting { .. })
            ) {
                break;
            }
        }
    })
    .await
    .expect("body-bearing 204 must replace the Managed session");

    let _ = stop_tx.send(());
    let _ = runner.await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn cardinality_limit_violation_replaces_session() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let fixture = ControlFixture::start(
        &material,
        vec![snapshot_sse(
            "rev-over",
            "{\"relays\":[\"a.example.test\",\"b.example.test\"]}",
        )],
    )
    .await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material(&paths.ca_cert, &paths.endpoint_key);
    let limits = ManagedSessionLimits {
        max_relay_addresses: 1,
        ..ManagedSessionLimits::default()
    };
    let mut session = ManagedSession::with_limits(
        fixture.control_address(),
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        session_material,
        limits,
    )
    .unwrap();
    let mut adapter = AcceptingEndpointAdapter;
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let runner = tokio::spawn(async move {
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
                    let _ = stop_rx.await;
                },
            )
            .await;
    });

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if matches!(
                event_rx.recv().await,
                Some(ManagedSessionEvent::Reconnecting { .. })
            ) {
                break;
            }
        }
    })
    .await
    .expect("cardinality limit violation must replace the Managed session");

    assert!(
        fixture.metrics.state_bodies.lock().unwrap().is_empty(),
        "oversized input must not be acknowledged"
    );

    let _ = stop_tx.send(());
    let _ = runner.await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn reporting_coalesces_to_latest_pending_revision() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let release = Arc::new(Notify::new());
    let fixture =
        ControlFixture::start(&material, vec![snapshot_sse("rev-1", "{\"relays\":[]}")]).await;
    fixture.set_state_behavior(StateBehavior::HoldUntil(release.clone()));
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material(&paths.ca_cert, &paths.endpoint_key);
    let mut session = ManagedSession::new(
        fixture.control_address(),
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        session_material,
    )
    .unwrap();
    let mut adapter = AcceptingEndpointAdapter;
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let runner = tokio::spawn(async move {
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
                    let _ = stop_rx.await;
                },
            )
            .await;
    });

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if matches!(
                event_rx.recv().await,
                Some(ManagedSessionEvent::Applied { revision }) if revision == "rev-1"
            ) {
                break;
            }
        }
    })
    .await
    .expect("first snapshot should apply");

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if !fixture.metrics.state_bodies.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("first state report should be in flight and held");

    fixture.push_snapshot(snapshot_sse("rev-2", "{\"relays\":[\"a.example.test\"]}"));
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if matches!(
                event_rx.recv().await,
                Some(ManagedSessionEvent::Applied { revision }) if revision == "rev-2"
            ) {
                break;
            }
        }
    })
    .await
    .expect("second snapshot should apply while first report is held");

    fixture.push_snapshot(snapshot_sse("rev-3", "{\"relays\":[]}"));
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if matches!(
                event_rx.recv().await,
                Some(ManagedSessionEvent::Applied { revision }) if revision == "rev-3"
            ) {
                break;
            }
        }
    })
    .await
    .expect("third snapshot should apply and coalesce pending report");

    fixture.set_state_behavior(StateBehavior::Success);
    release.notify_waiters();

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let bodies = fixture.metrics.state_bodies.lock().unwrap().clone();
            let revisions: Vec<_> = bodies
                .iter()
                .filter_map(|body| body.get("revision").and_then(Value::as_str))
                .collect();
            if revisions == ["rev-1", "rev-3"] {
                break;
            }
            drop(bodies);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("reports must coalesce to rev-1 then latest pending rev-3 (skipping rev-2)");

    let _ = stop_tx.send(());
    let _ = runner.await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn fragmented_sse_line_limit_replaces_session() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    // Empty initial feed; fragments are pushed after the session is running.
    let fixture = ControlFixture::start(&material, Vec::new()).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material(&paths.ca_cert, &paths.endpoint_key);
    let limits = ManagedSessionLimits {
        max_sse_line_bytes: 8,
        ..ManagedSessionLimits::default()
    };
    let mut session = ManagedSession::with_limits(
        fixture.control_address(),
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        session_material,
        limits,
    )
    .unwrap();
    let mut adapter = AcceptingEndpointAdapter;
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let runner = tokio::spawn(async move {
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
                    let _ = stop_rx.await;
                },
            )
            .await;
    });

    // Wait until the SSE downlink is open, then feed an oversize line across
    // multiple HTTP body frames so the session enforces the limit incrementally.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if fixture.metrics.concurrent_streams.load(Ordering::SeqCst) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("SSE downlink should open");

    fixture.push_snapshot("aaaa".to_owned());
    fixture.push_snapshot("bbbb".to_owned());
    fixture.push_snapshot("c".to_owned());

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if matches!(
                event_rx.recv().await,
                Some(ManagedSessionEvent::Reconnecting { .. })
            ) {
                break;
            }
        }
    })
    .await
    .expect("fragmented oversize SSE line must replace the Managed session");

    assert!(
        fixture.metrics.state_bodies.lock().unwrap().is_empty(),
        "limit violations must not be acknowledged"
    );

    let _ = stop_tx.send(());
    let _ = runner.await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn snapshot_byte_limit_replaces_session() {
    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let oversized = format!(
        "event: snapshot\ndata: {{\"revision\":\"rev-big\",\"input\":{{\"relays\":[{}]}}}}\n\n",
        "\"host.example.test\"".repeat(20)
    );
    let fixture = ControlFixture::start(&material, vec![oversized]).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material(&paths.ca_cert, &paths.endpoint_key);
    let limits = ManagedSessionLimits {
        max_snapshot_bytes: 64,
        max_sse_event_data_bytes: 1024,
        ..ManagedSessionLimits::default()
    };
    let mut session = ManagedSession::with_limits(
        fixture.control_address(),
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        session_material,
        limits,
    )
    .unwrap();
    let mut adapter = AcceptingEndpointAdapter;
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let runner = tokio::spawn(async move {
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
                    let _ = stop_rx.await;
                },
            )
            .await;
    });

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if matches!(
                event_rx.recv().await,
                Some(ManagedSessionEvent::Reconnecting { .. })
            ) {
                break;
            }
        }
    })
    .await
    .expect("snapshot byte limit violation must replace the Managed session");

    assert!(
        fixture.metrics.state_bodies.lock().unwrap().is_empty(),
        "oversized snapshot must not be acknowledged"
    );

    let _ = stop_tx.send(());
    let _ = runner.await;
    fixture.shutdown().await;
}

/// Records how many Tunnels, Public hostnames and Endpoint identities each applied input had.
struct CountingRelayAdapter {
    applied: Arc<Mutex<Vec<(usize, usize, usize)>>>,
}

impl RoleAdapter for CountingRelayAdapter {
    type Input = RelayManagedInput;

    fn parse_input(
        input: &str,
        limits: &runewarp::ManagedSessionLimits,
    ) -> Result<Self::Input, runewarp::InputError> {
        parse_relay_input(input, limits)
    }

    async fn apply(&mut self, input: Self::Input) -> Result<(), ApplyError> {
        let count = |each: fn(&runewarp::RelayTunnelConfig) -> usize| {
            input
                .tunnels
                .iter()
                .map(|(tunnel, _)| each(tunnel))
                .sum::<usize>()
        };
        self.applied.lock().unwrap().push((
            input.tunnels.len(),
            count(|tunnel| tunnel.public_hostnames.len()),
            count(|tunnel| tunnel.authorized_endpoint_identities.len()),
        ));
        Ok(())
    }
}

/// A Relay snapshot at every total cardinality maximum, with every value at its longest:
/// 4,096 Tunnels with 128-character IDs of four-byte characters, 4,096 253-byte Public hostnames
/// and 4,096 `rw1` Endpoint identities, under a 128-character four-byte revision. Pretty-printed and sent one `data:` line per JSON line, so no line nears the
/// 4 KiB SSE line limit.
fn maximum_relay_snapshot_sse() -> String {
    let label = |fill: char, len: usize| fill.to_string().repeat(len);
    let tunnels = (0..4_096)
        .map(|index| {
            json!({
                "id": format!("{index:05}{}", label('🦀', 123)),
                "visitor_hostnames": [format!(
                    "{index:05}{}.{}.{}.{}",
                    label('a', 58),
                    label('b', 63),
                    label('c', 63),
                    label('d', 61),
                )],
                "allow_hosts": [common::indexed_identity_text(index)],
                "http_redirect": true,
            })
        })
        .collect::<Vec<_>>();
    let snapshot = json!({
        "revision": label('🦀', 128),
        "input": {
            "tunnels": tunnels,
            "replacement_generation": "01928f3e-9c1d-7fed-9cba-9876543210fe",
            "drain": false,
        },
    });
    let pretty = serde_json::to_string_pretty(&snapshot).unwrap();
    assert!(pretty.len() > 2 * 1024 * 1024, "{}", pretty.len());
    let mut sse = String::from("event: snapshot\n");
    for line in pretty.lines() {
        sse.push_str("data: ");
        sse.push_str(line);
        sse.push('\n');
    }
    sse.push('\n');
    sse
}

#[tokio::test]
async fn snapshot_at_every_cardinality_maximum_with_longest_values_applies() {
    let material = generate_control_mtls_material("runewarp-relay-a");
    let fixture = ControlFixture::start(&material, vec![maximum_relay_snapshot_sse()]).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material(&paths.ca_cert, &paths.endpoint_key);
    let mut session = ManagedSession::new(
        fixture.control_address(),
        ManagedSessionRole::Relay(RelayRuntimeGeneration::generate()),
        session_material,
    )
    .unwrap();
    let applied = Arc::new(Mutex::new(Vec::new()));
    let mut adapter = CountingRelayAdapter {
        applied: applied.clone(),
    };
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let runner = tokio::spawn(async move {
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
                    let _ = stop_rx.await;
                },
            )
            .await;
    });

    let event = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match event_rx.recv().await {
                Some(event @ ManagedSessionEvent::Applied { .. })
                | Some(event @ ManagedSessionEvent::Rejected { .. })
                | Some(event @ ManagedSessionEvent::Reconnecting { .. }) => break event,
                Some(_) => {}
                None => panic!("session ended"),
            }
        }
    })
    .await
    .expect("the maximum snapshot must be handled");
    assert_eq!(
        event,
        ManagedSessionEvent::Applied {
            revision: "🦀".repeat(128)
        }
    );
    assert_eq!(*applied.lock().unwrap(), [(4_096, 4_096, 4_096)]);

    let _ = stop_tx.send(());
    let _ = runner.await;
    fixture.shutdown().await;
}

/// Applies inputs without Relay addresses and rejects the rest.
struct EmptyOnlyAdapter;

impl RoleAdapter for EmptyOnlyAdapter {
    type Input = EndpointManagedInput;

    fn parse_input(
        input: &str,
        limits: &runewarp::ManagedSessionLimits,
    ) -> Result<Self::Input, runewarp::InputError> {
        parse_endpoint_input(input, limits)
    }

    async fn apply(&mut self, input: Self::Input) -> Result<(), ApplyError> {
        if input.relays.is_empty() {
            Ok(())
        } else {
            Err(ApplyError::new("addresses refused"))
        }
    }
}

#[tokio::test]
async fn applies_export_managed_apply_spans_with_role_revision_and_outcome() {
    // Callsite interest is process-wide: with one scoped subscriber live, a parallel test that
    // registers the span callsite first can disable it here. Run alone in a child process.
    const CHILD: &str = "RUNEWARP_TRACE_TEST_CHILD";
    const NAME: &str = "applies_export_managed_apply_spans_with_role_revision_and_outcome";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--test-threads=1"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    use opentelemetry::trace::TracerProvider as _;
    use tracing_subscriber::layer::SubscriberExt;

    let exporter = opentelemetry_sdk::trace::InMemorySpanExporter::default();
    let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
        .with_simple_exporter(exporter.clone())
        .build();
    let _trace = tracing::subscriber::set_default(
        tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("test"))),
    );

    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let fixture =
        ControlFixture::start(&material, vec![snapshot_sse("rev-1", "{\"relays\":[]}")]).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material(&paths.ca_cert, &paths.endpoint_key);
    let mut session = ManagedSession::new(
        fixture.control_address(),
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        session_material,
    )
    .unwrap();
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let runner = tokio::spawn(async move {
        let _ = session
            .run(
                &mut EmptyOnlyAdapter,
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
    wait_for_event(
        &mut event_rx,
        ManagedSessionEvent::Applied {
            revision: "rev-1".to_owned(),
        },
    )
    .await;
    fixture.push_snapshot(snapshot_sse(
        "rev-2",
        "{\"relays\":[\"tunnel.example.test\"]}",
    ));
    wait_for_event(
        &mut event_rx,
        ManagedSessionEvent::Rejected {
            revision: "rev-2".to_owned(),
        },
    )
    .await;

    let spans = exporter.get_finished_spans().unwrap();
    eprintln!(
        "DBG {:?}",
        spans.iter().map(|s| s.name.to_string()).collect::<Vec<_>>()
    );
    let applies = spans
        .iter()
        .filter(|span| span.name == "managed.apply")
        .map(|span| {
            let attribute = |key: &str| {
                span.attributes
                    .iter()
                    .find(|attribute| attribute.key.as_str() == key)
                    .map(|attribute| attribute.value.to_string())
            };
            for attribute in &span.attributes {
                assert!(
                    !attribute.value.to_string().contains("tunnel.example.test"),
                    "managed.apply exports a hostname"
                );
            }
            (
                attribute("runewarp.role"),
                attribute("runewarp.revision"),
                attribute("runewarp.outcome"),
            )
        })
        .collect::<Vec<_>>();
    let some = |value: &str| Some(value.to_owned());
    assert_eq!(
        applies,
        vec![
            (some("endpoint"), some("rev-1"), some("applied")),
            (some("endpoint"), some("rev-2"), some("rejected")),
        ]
    );

    let _ = stop_tx.send(());
    runner.await.unwrap();
    fixture.shutdown().await;
}

#[tokio::test]
async fn shutdown_during_the_rejection_callback_keeps_the_rejected_error_span() {
    // Callsite interest is process-wide, so run alone in a child process.
    const CHILD: &str = "RUNEWARP_TRACE_TEST_CHILD";
    const NAME: &str = "shutdown_during_the_rejection_callback_keeps_the_rejected_error_span";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--test-threads=1"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    use opentelemetry::trace::TracerProvider as _;
    use tracing_subscriber::layer::SubscriberExt;

    let exporter = opentelemetry_sdk::trace::InMemorySpanExporter::default();
    let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
        .with_simple_exporter(exporter.clone())
        .build();
    let _trace = tracing::subscriber::set_default(
        tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("test"))),
    );

    let material = generate_control_mtls_material("runewarp-endpoint-a");
    let fixture = ControlFixture::start(
        &material,
        vec![snapshot_sse(
            "rev-1",
            "{\"relays\":[\"tunnel.example.test\"]}",
        )],
    )
    .await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material(&paths.ca_cert, &paths.endpoint_key);
    let mut session = ManagedSession::new(
        fixture.control_address(),
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        session_material,
    )
    .unwrap();
    let (rejected_tx, rejected_rx) = tokio::sync::oneshot::channel::<()>();
    let rejected_tx = Arc::new(Mutex::new(Some(rejected_tx)));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let runner = tokio::spawn(async move {
        let _ = session
            .run(
                &mut EmptyOnlyAdapter,
                move |event| {
                    let rejected_tx = Arc::clone(&rejected_tx);
                    async move {
                        if matches!(event, ManagedSessionEvent::Rejected { .. }) {
                            if let Some(tx) = rejected_tx.lock().unwrap().take() {
                                let _ = tx.send(());
                            }
                            // Shutdown arrives while the rejection is still being reported.
                            std::future::pending::<()>().await;
                        }
                    }
                },
                async {
                    let _ = stop_rx.await;
                },
            )
            .await;
    });
    tokio::time::timeout(Duration::from_secs(5), rejected_rx)
        .await
        .expect("rejection reported")
        .unwrap();
    let _ = stop_tx.send(());
    tokio::time::timeout(Duration::from_secs(5), runner)
        .await
        .expect("session stops")
        .unwrap();

    let spans = exporter.get_finished_spans().unwrap();
    let apply = spans
        .iter()
        .find(|span| span.name == "managed.apply")
        .expect("managed.apply exported");
    let outcome = apply
        .attributes
        .iter()
        .find(|attribute| attribute.key.as_str() == "runewarp.outcome")
        .map(|attribute| attribute.value.to_string());
    assert_eq!(outcome.as_deref(), Some("rejected"));
    assert_eq!(apply.status, opentelemetry::trace::Status::error(""));
    fixture.shutdown().await;
}

/// Accept OTLP/HTTP exports and forward each request body.
async fn collect_otlp(listener: TcpListener, bodies: tokio::sync::mpsc::UnboundedSender<Vec<u8>>) {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    while let Ok((socket, _)) = listener.accept().await {
        let bodies = bodies.clone();
        tokio::spawn(async move {
            let mut reader = BufReader::new(socket);
            loop {
                let mut request_line = String::new();
                if reader.read_line(&mut request_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).await.unwrap();
                    let line = line.trim_end();
                    if line.is_empty() {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':')
                        && name.eq_ignore_ascii_case("content-length")
                    {
                        length = value.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).await.unwrap();
                let _ = bodies.send(body);
                reader
                    .get_mut()
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                    .await
                    .unwrap();
            }
        });
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_managed_apply_spans_export_with_the_runtime_generation_resource() {
    // Installs the process-wide logger, so it runs alone in a child process.
    const CHILD: &str = "RUNEWARP_TRACE_TEST_CHILD";
    const NAME: &str = "relay_managed_apply_spans_export_with_the_runtime_generation_resource";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--test-threads=1"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let collector = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", collector.local_addr().unwrap());
    let (body_tx, mut body_rx) = tokio::sync::mpsc::unbounded_channel();
    let collector = tokio::spawn(collect_otlp(collector, body_tx));
    let generation = runewarp::RelayRuntimeGeneration::generate();
    let trace_export = runewarp::TraceExportConfig::new(&endpoint, None).unwrap();
    runewarp::runtime_log::install_with_trace_export(
        runewarp::LogLevel::Error,
        runewarp::LogFormat::Text,
        Some(&trace_export),
        runewarp::TraceRole::Relay(generation),
    )
    .unwrap();

    let material = generate_control_mtls_material("runewarp-relay-a");
    let fixture =
        ControlFixture::start(&material, vec![snapshot_sse("rev-1", "{\"relays\":[]}")]).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material(&paths.ca_cert, &paths.endpoint_key);
    let mut session = ManagedSession::new(
        fixture.control_address(),
        ManagedSessionRole::Relay(RelayRuntimeGeneration::generate()),
        session_material,
    )
    .unwrap();
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let runner = tokio::spawn(async move {
        let _ = session
            .run(
                &mut EmptyOnlyAdapter,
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
    wait_for_event(
        &mut event_rx,
        ManagedSessionEvent::Applied {
            revision: "rev-1".to_owned(),
        },
    )
    .await;
    // Let the state report land so stopping does not cut its request short.
    wait_for_state_bodies(&fixture.metrics, 1).await;
    let _ = stop_tx.send(());
    runner.await.unwrap();
    // Shutdown flushes the batch queue to the collector.
    runewarp::runtime_log::shutdown_trace_export().await;

    // Each collector body is one OTLP request. Find the resource that owns `managed.apply`.
    use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
    use opentelemetry_proto::tonic::common::v1::any_value::Value;
    use prost::Message as _;
    let mut resources = Vec::new();
    while let Ok(body) = body_rx.try_recv() {
        let request = ExportTraceServiceRequest::decode(body.as_slice()).unwrap();
        for resource_spans in request.resource_spans {
            let owns_apply = resource_spans
                .scope_spans
                .iter()
                .flat_map(|scope| &scope.spans)
                .any(|span| span.name == "managed.apply");
            if owns_apply {
                resources.push(resource_spans.resource.unwrap_or_default());
            }
        }
    }
    assert!(!resources.is_empty(), "no managed.apply span exported");
    for resource in resources {
        let instance = resource
            .attributes
            .iter()
            .find(|attribute| attribute.key == "service.instance.id")
            .and_then(|attribute| attribute.value.as_ref()?.value.as_ref());
        assert_eq!(
            instance,
            Some(&Value::StringValue(generation.to_string())),
            "managed.apply resource lacks the Relay generation"
        );
    }
    collector.abort();
    fixture.shutdown().await;
}

/// Mode of the child process in the JSON log correlation test.
const JSON_TRACE_CHILD: &str = "RUNEWARP_JSON_TRACE_TEST_CHILD";

#[test]
fn rejected_apply_logs_json_lines_with_its_trace_ids_and_exports_error_status() {
    const NAME: &str = "rejected_apply_logs_json_lines_with_its_trace_ids_and_exports_error_status";
    if let Ok(mode) = std::env::var(JSON_TRACE_CHILD) {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
            .block_on(reject_one_apply_with_json_logs(mode == "export"));
        return;
    }
    // Each child installs the process-wide logger on its real stderr, as `runewarp` does.
    let run_child = |mode: &str| {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--test-threads=1", "--nocapture"])
            .env(JSON_TRACE_CHILD, mode)
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{stderr}"
        );
        let lines = stderr
            .lines()
            .filter(|line| line.starts_with('{'))
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        (stdout, lines)
    };
    let rejection_lines = |lines: &[Value]| {
        lines
            .iter()
            .filter(|line| {
                let message = line["message"].as_str().unwrap_or_default();
                message == "managed session role input rejected"
                    || message.starts_with("managed session revision rejected")
            })
            .cloned()
            .collect::<Vec<_>>()
    };

    let (stdout, lines) = run_child("export");
    // The child prints the rejected span's IDs after reading them from the OTLP export.
    let exported = stdout
        .lines()
        // libtest may print the test name on the same line first.
        .find_map(|line| Some(line.split_once("rejected managed.apply ")?.1))
        .unwrap_or_else(|| panic!("child reports the rejected span:\n{stdout}"));
    let (trace_id, span_id) = exported.split_once(' ').unwrap();
    let rejected = rejection_lines(&lines);
    assert_eq!(rejected.len(), 2, "{lines:?}");
    for line in &rejected {
        assert_eq!(line["trace_id"], trace_id, "{line}");
        assert_eq!(line["span_id"], span_id, "{line}");
    }
    // Lines outside the span, such as the applied revision, carry neither field.
    let applied = lines
        .iter()
        .find(|line| {
            line["message"]
                .as_str()
                .is_some_and(|message| message.starts_with("managed session revision applied"))
        })
        .expect("applied line");
    assert!(applied.get("trace_id").is_none() && applied.get("span_id").is_none());

    let (_, lines) = run_child("plain");
    assert_eq!(rejection_lines(&lines).len(), 2, "{lines:?}");
    for line in &lines {
        assert!(
            line.get("trace_id").is_none() && line.get("span_id").is_none(),
            "{line}"
        );
    }
}

/// Apply `rev-1`, reject `rev-2`, and with `export` check the exported spans.
async fn reject_one_apply_with_json_logs(export: bool) {
    let collector = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", collector.local_addr().unwrap());
    let (body_tx, mut body_rx) = tokio::sync::mpsc::unbounded_channel();
    let collector = tokio::spawn(collect_otlp(collector, body_tx));
    let trace_export = runewarp::TraceExportConfig::new(&endpoint, None).unwrap();
    runewarp::runtime_log::install_with_trace_export(
        runewarp::LogLevel::Info,
        runewarp::LogFormat::Json,
        export.then_some(&trace_export),
        runewarp::TraceRole::Relay(runewarp::RelayRuntimeGeneration::generate()),
    )
    .unwrap();

    let material = generate_control_mtls_material("runewarp-relay-a");
    let fixture =
        ControlFixture::start(&material, vec![snapshot_sse("rev-1", "{\"relays\":[]}")]).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material(&paths.ca_cert, &paths.endpoint_key);
    let mut session = ManagedSession::new(
        fixture.control_address(),
        ManagedSessionRole::Relay(RelayRuntimeGeneration::generate()),
        session_material,
    )
    .unwrap();
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let runner = tokio::spawn(async move {
        let _ = session
            .run(
                &mut EmptyOnlyAdapter,
                move |event| {
                    let event_tx = event_tx.clone();
                    async move {
                        // Log each event as the Relay runtime does.
                        runewarp::runtime_log::managed_session_event(
                            ManagedSessionRole::Relay(RelayRuntimeGeneration::generate()),
                            &event,
                        );
                        let _ = event_tx.send(event);
                    }
                },
                async {
                    let _ = stop_rx.await;
                },
            )
            .await;
    });
    wait_for_event(
        &mut event_rx,
        ManagedSessionEvent::Applied {
            revision: "rev-1".to_owned(),
        },
    )
    .await;
    fixture.push_snapshot(snapshot_sse(
        "rev-2",
        "{\"relays\":[\"tunnel.example.test\"]}",
    ));
    wait_for_event(
        &mut event_rx,
        ManagedSessionEvent::Rejected {
            revision: "rev-2".to_owned(),
        },
    )
    .await;
    let _ = stop_tx.send(());
    runner.await.unwrap();
    runewarp::runtime_log::shutdown_trace_export().await;

    if export {
        use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
        use opentelemetry_proto::tonic::common::v1::any_value::Value;
        use opentelemetry_proto::tonic::trace::v1::status::StatusCode;
        use prost::Message as _;
        let mut applies = Vec::new();
        while let Ok(body) = body_rx.try_recv() {
            let request = ExportTraceServiceRequest::decode(body.as_slice()).unwrap();
            applies.extend(
                request
                    .resource_spans
                    .into_iter()
                    .flat_map(|resource| resource.scope_spans)
                    .flat_map(|scope| scope.spans)
                    .filter(|span| span.name == "managed.apply"),
            );
        }
        assert_eq!(applies.len(), 2, "{applies:?}");
        let revision = |name: &str| {
            applies
                .iter()
                .find(|span| {
                    span.attributes.iter().any(|attribute| {
                        attribute.key == "runewarp.revision"
                            && attribute
                                .value
                                .as_ref()
                                .and_then(|value| value.value.as_ref())
                                == Some(&Value::StringValue(name.to_owned()))
                    })
                })
                .unwrap_or_else(|| panic!("no managed.apply span for {name}"))
        };
        let status = |span: &opentelemetry_proto::tonic::trace::v1::Span| {
            let status = span.status.clone().unwrap_or_default();
            (status.code, status.message)
        };
        assert_eq!(
            status(revision("rev-1")),
            (StatusCode::Unset as i32, String::new())
        );
        // ERROR carries no description, so no error text leaves the process.
        assert_eq!(
            status(revision("rev-2")),
            (StatusCode::Error as i32, String::new())
        );
        let rejected = [revision("rev-2")];
        let hex = |bytes: &[u8]| {
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        println!(
            "rejected managed.apply {} {}",
            hex(&rejected[0].trace_id),
            hex(&rejected[0].span_id)
        );
    }
    collector.abort();
    fixture.shutdown().await;
}

async fn wait_for_event(
    events: &mut tokio::sync::mpsc::UnboundedReceiver<ManagedSessionEvent>,
    expected: ManagedSessionEvent,
) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while events.recv().await != Some(expected.clone()) {}
    })
    .await
    .expect("expected Managed-session event");
}

/// Reports fixed role facts, in wire order, in every state document.
struct FixedRoleState {
    fields: StateFields,
    hosted_services: Option<Vec<String>>,
    changed: Notify,
}

impl RoleState for FixedRoleState {
    fn fields(&self) -> BoxFuture<'_, StateFields> {
        let fields = self.fields.clone();
        Box::pin(async move { fields })
    }

    fn changed(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.changed.notified())
    }

    fn hosted_services(&self) -> BoxFuture<'_, Option<Vec<String>>> {
        let services = self.hosted_services.clone();
        Box::pin(async move { services })
    }
}

/// Accepts any valid input for its role and reports [`FixedRoleState`].
struct FixedStateAdapter<I> {
    state: Arc<FixedRoleState>,
    applied: Arc<Mutex<Vec<I>>>,
}

impl<I> FixedStateAdapter<I> {
    fn new(fields: StateFields) -> Self {
        Self::with_hosted_services(fields, None)
    }

    fn with_hosted_services(fields: StateFields, hosted_services: Option<Vec<String>>) -> Self {
        Self {
            state: Arc::new(FixedRoleState {
                fields,
                hosted_services,
                changed: Notify::new(),
            }),
            applied: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl RoleAdapter for FixedStateAdapter<RelayManagedInput> {
    type Input = RelayManagedInput;

    fn parse_input(
        input: &str,
        limits: &runewarp::ManagedSessionLimits,
    ) -> Result<Self::Input, runewarp::InputError> {
        parse_relay_input(input, limits)
    }

    fn input_change_seq(input: &Self::Input) -> Option<u64> {
        input.change_seq
    }

    async fn apply(&mut self, input: Self::Input) -> Result<(), ApplyError> {
        self.applied.lock().unwrap().push(input);
        Ok(())
    }

    fn role_state(&self) -> Option<Arc<dyn RoleState>> {
        Some(self.state.clone())
    }
}

impl RoleAdapter for FixedStateAdapter<EndpointManagedInput> {
    type Input = EndpointManagedInput;

    fn parse_input(
        input: &str,
        limits: &runewarp::ManagedSessionLimits,
    ) -> Result<Self::Input, runewarp::InputError> {
        parse_endpoint_input(input, limits)
    }

    async fn apply(&mut self, input: Self::Input) -> Result<(), ApplyError> {
        self.applied.lock().unwrap().push(input);
        Ok(())
    }

    fn role_state(&self) -> Option<Arc<dyn RoleState>> {
        Some(self.state.clone())
    }
}

/// Fixture JSON without insignificant whitespace, keeping its field order. The v0.4 fixtures hold
/// no whitespace inside strings.
fn compact_fixture(name: &str) -> String {
    managed_fixture(name).split_whitespace().collect()
}

/// The role facts of a state fixture, in the given wire order.
fn fixture_facts(name: &str, order: &[&'static str]) -> StateFields {
    let document: Value = serde_json::from_str(&managed_fixture(name)).unwrap();
    order
        .iter()
        .map(|field| (*field, document[*field].clone()))
        .collect()
}

/// What one Managed session sent Control: its request lines and its first state document.
struct WireExchange {
    request_paths: Vec<String>,
    first_state_body: Bytes,
}

/// Run one session that receives `snapshot_fixture` as its first snapshot and reports
/// `facts`, and return what it sent once the first state document arrives.
async fn exchange_fixture<A>(
    role: ManagedSessionRole,
    snapshot_fixture: &str,
    mut adapter: A,
) -> (WireExchange, A)
where
    A: RoleAdapter + Send + 'static,
{
    let material = generate_control_mtls_material("runewarp-wire-fixture");
    let snapshot = format!(
        "event: snapshot\ndata: {}\n\n",
        compact_fixture(snapshot_fixture)
    );
    let fixture = ControlFixture::start(&material, vec![snapshot]).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let mut session = ManagedSession::new(
        fixture.control_address(),
        role,
        session_material(&paths.ca_cert, &paths.endpoint_key),
    )
    .unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let runner = tokio::spawn(async move {
        let _ = session
            .run(&mut adapter, |_| async {}, async {
                let _ = stop_rx.await;
            })
            .await;
        adapter
    });

    wait_for_state_bodies(&fixture.metrics, 1).await;
    let exchange = WireExchange {
        request_paths: fixture.metrics.request_paths.lock().unwrap().clone(),
        first_state_body: fixture.metrics.state_raw_bodies.lock().unwrap()[0].clone(),
    };
    let _ = stop_tx.send(());
    let adapter = runner.await.unwrap();
    fixture.shutdown().await;
    (exchange, adapter)
}

const RELAY_FACTS: &[&str] = &["generation", "draining", "tunnels", "visitors"];
const ENDPOINT_FACTS: &[&str] = &["relays"];

#[tokio::test]
async fn relay_sessions_use_relay_paths_and_send_fixture_state_documents() {
    for (snapshot, state) in [
        ("relay-snapshot.json", "relay-state.json"),
        ("relay-snapshot-drain.json", "relay-state-drained.json"),
    ] {
        let adapter =
            FixedStateAdapter::<RelayManagedInput>::new(fixture_facts(state, RELAY_FACTS));
        let (exchange, adapter) = exchange_fixture(
            ManagedSessionRole::Relay(RelayRuntimeGeneration::generate()),
            snapshot,
            adapter,
        )
        .await;
        assert_eq!(
            exchange.request_paths,
            ["GET /v1/relay/events", "PUT /v1/relay/state"],
            "{snapshot}"
        );
        assert_eq!(
            exchange.first_state_body,
            Bytes::from(compact_fixture(state)),
            "{state}"
        );
        assert_eq!(adapter.applied.lock().unwrap().len(), 1, "{snapshot}");
    }
}

#[tokio::test]
async fn endpoint_sessions_use_endpoint_paths_and_send_fixture_state_documents() {
    for (role, snapshot, state) in [
        (
            runewarp::EndpointSessionRole::Hosting,
            "endpoint-snapshot.json",
            "endpoint-state.json",
        ),
        (
            runewarp::EndpointSessionRole::Hosting,
            "endpoint-snapshot-empty.json",
            "endpoint-state-empty.json",
        ),
        (
            runewarp::EndpointSessionRole::Caller,
            "endpoint-snapshot.json",
            "endpoint-state-one-shot.json",
        ),
    ] {
        let parsed: serde_json::Value =
            serde_json::from_str(&compact_fixture(state)).expect("valid fixture JSON");
        let hosted_services = parsed
            .get("services")
            .and_then(|services| services.get("names"))
            .and_then(|names| names.as_array())
            .map(|names| {
                names
                    .iter()
                    .map(|name| name.as_str().expect("string service name").to_owned())
                    .collect::<Vec<_>>()
            });
        let adapter = FixedStateAdapter::<EndpointManagedInput>::with_hosted_services(
            fixture_facts(state, ENDPOINT_FACTS),
            hosted_services,
        );
        let (exchange, adapter) =
            exchange_fixture(ManagedSessionRole::Endpoint(role), snapshot, adapter).await;
        assert_eq!(
            exchange.request_paths,
            ["GET /v1/endpoint/events", "PUT /v1/endpoint/state"],
            "{snapshot}"
        );
        assert_eq!(
            exchange.first_state_body,
            Bytes::from(compact_fixture(state)),
            "{state}"
        );
        assert_eq!(adapter.applied.lock().unwrap().len(), 1, "{snapshot}");
    }
}

/// Mode of the child process in the rejected-input redaction test.
const REDACTION_CHILD: &str = "RUNEWARP_REDACTION_TEST_CHILD";

const IDENTITY_A: &str = "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md";
const IDENTITY_B: &str = "rw1qy352euf40x77qfrg4ncn27dauqjx3t83x4ummcpydzk0zdtehhs2rl57e";

/// Every rejected value carries this marker, so finding it in a log line means a value leaked.
const LEAK: &str = "leak";
/// A valid Endpoint identity rejected only as a duplicate; it has no room for the marker.
const LEAK_IDENTITY: &str = "rw1r6h3atc74u027840r6h3atc74u027840r6h3atc74u027840r6hsdxpdj0";
/// A bare hex digest, rejected as the wrong length without echoing the digest.
const LEAK_BARE_HEX: &str = "1eaf1eaf1eaf1eaf1eaf1eaf1eaf1eaf1eaf1eaf1eaf1eaf1eaf1eaf1eaf1eaf";

#[test]
fn rejected_input_logs_carry_field_paths_but_no_values_or_control_characters() {
    const NAME: &str = "rejected_input_logs_carry_field_paths_but_no_values_or_control_characters";
    if let Ok(mode) = std::env::var(REDACTION_CHILD) {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
            .block_on(reject_inputs_with_logs(mode == "json"));
        return;
    }
    // Each child installs the process-wide logger on its real stderr, as `runewarp` does.
    let run_child = |mode: &str| {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--test-threads=1", "--nocapture"])
            .env(REDACTION_CHILD, mode)
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{stderr}"
        );
        assert!(
            !stderr.to_ascii_lowercase().contains(LEAK) && !stderr.contains(LEAK_BARE_HEX),
            "a rejected value reached the logs:\n{stderr}"
        );
        assert!(
            !stderr.chars().any(|ch| ch.is_control() && ch != '\n'),
            "a control character reached the logs:\n{stderr:?}"
        );
        stderr
    };

    let stderr = run_child("json");
    let lines = stderr
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap_or_else(|_| panic!("{line}")))
        .collect::<Vec<_>>();
    let errors = |message: &str| {
        lines
            .iter()
            .filter(|line| line["message"] == message)
            .map(|line| line["error"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        errors("managed session role input invalid"),
        [
            "tunnels[0].id is invalid: opaque Control token contains ASCII whitespace or control characters",
            "tunnels[0].visitor_hostnames[1] is invalid: hostname must contain only lowercase ASCII letters, digits, dots, and hyphens",
            "tunnels[0].allow_hosts[0] is invalid: endpoint identity must be `rw1` followed by 58 lowercase Bech32m characters, 61 in all",
            "tunnels[0].allow_hosts[0] is invalid: endpoint identity must be `rw1` followed by 58 lowercase Bech32m characters, 61 in all",
            "tunnel ids must be unique across all tunnels: tunnels[1].id",
            "visitor_hostnames must be unique after normalization: tunnels[1].visitor_hostnames[0]",
            "allow_hosts must be unique across all tunnels: tunnels[1].allow_hosts[0]",
            "relay input was not a JSON object with tunnel entries",
            "relays[0] is invalid: hostname must contain only lowercase ASCII letters, digits, dots, and hyphens",
            "relays contains a duplicate Relay address: relays[1]",
        ],
        "{stderr}"
    );
    assert_eq!(
        errors("managed session failed"),
        ["unknown SSE event type"],
        "{stderr}"
    );

    // Text lines write values unescaped, so a raw value could forge or split a line.
    let stderr = run_child("text");
    assert_eq!(
        stderr
            .lines()
            .filter(|line| line.contains("managed session role input invalid"))
            .count(),
        10,
        "{stderr}"
    );
}

/// Run a Relay and then an Endpoint session that reject one input per rejection path.
async fn reject_inputs_with_logs(json: bool) {
    let format = if json {
        runewarp::LogFormat::Json
    } else {
        runewarp::LogFormat::Text
    };
    runewarp::runtime_log::install(runewarp::LogLevel::Info, format).unwrap();
    let bad = format!("{LEAK}\u{7}\n{LEAK}");
    let tunnel = |id: &str, hostnames: &[&str], identities: &[&str]| {
        json!({
            "id": id,
            "visitor_hostnames": hostnames,
            "allow_hosts": identities,
        })
    };
    let relay_inputs = [
        json!({"tunnels": [tunnel(&bad, &["app.example.test"], &[IDENTITY_A])]}),
        json!({"tunnels": [tunnel(
            "t1",
            &["app.example.test", &format!("{bad}.example.test")],
            &[IDENTITY_A],
        )]}),
        json!({"tunnels": [tunnel("t1", &["app.example.test"], &[&bad])]}),
        json!({"tunnels": [tunnel("t1", &["app.example.test"], &[LEAK_BARE_HEX])]}),
        json!({"tunnels": [
            tunnel("leak-id", &["app.example.test"], &[IDENTITY_A]),
            tunnel("leak-id", &["api.example.test"], &[IDENTITY_B]),
        ]}),
        json!({"tunnels": [
            tunnel("t1", &["leak.example.test"], &[IDENTITY_A]),
            tunnel("t2", &["LEAK.example.test."], &[IDENTITY_B]),
        ]}),
        json!({"tunnels": [
            tunnel("t1", &["app.example.test"], &[LEAK_IDENTITY]),
            tunnel("t2", &["api.example.test"], &[LEAK_IDENTITY]),
        ]}),
        // A wrong-typed field fails decoding, and serde's message would quote the value.
        json!({"tunnels": [], "drain": bad}),
    ];
    let mut relay_snapshots = relay_inputs
        .iter()
        .enumerate()
        .map(|(index, input)| snapshot_sse(&format!("rev-{index}"), &input.to_string()))
        .collect::<Vec<_>>();
    relay_snapshots.push(format!("event: {LEAK}\u{7}type\ndata: {{}}\n\n"));
    reject_with_session(
        "runewarp-relay-a",
        ManagedSessionRole::Relay(RelayRuntimeGeneration::generate()),
        &mut AcceptingRelayAdapter,
        relay_snapshots,
        relay_inputs.len(),
        true,
    )
    .await;

    let endpoint_inputs = [
        json!({"relays": [format!("{bad}.example.test")]}),
        json!({"relays": ["leak.example.test", "LEAK.example.test.:443"]}),
    ];
    reject_with_session(
        "runewarp-endpoint-a",
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        &mut AcceptingEndpointAdapter,
        endpoint_inputs
            .iter()
            .enumerate()
            .map(|(index, input)| snapshot_sse(&format!("rev-{index}"), &input.to_string()))
            .collect(),
        endpoint_inputs.len(),
        false,
    )
    .await;
}

/// Run one session over `snapshots`, logging events as the runtimes do, until it rejects
/// `rejections` revisions and, with `then_fails`, reconnects.
async fn reject_with_session<A: RoleAdapter + Send + 'static>(
    name: &str,
    role: ManagedSessionRole,
    adapter: &mut A,
    snapshots: Vec<String>,
    rejections: usize,
    then_fails: bool,
) {
    let material = generate_control_mtls_material(name);
    let fixture = ControlFixture::start(&material, snapshots).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let session_material = session_material(&paths.ca_cert, &paths.endpoint_key);
    let mut session =
        ManagedSession::new(fixture.control_address(), role, session_material).unwrap();
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let run = session.run(
        adapter,
        move |event| {
            let event_tx = event_tx.clone();
            async move {
                runewarp::runtime_log::managed_session_event(role, &event);
                let _ = event_tx.send(event);
            }
        },
        async {
            let _ = stop_rx.await;
        },
    );
    let watch = async move {
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut rejected = 0;
            loop {
                match event_rx.recv().await {
                    Some(ManagedSessionEvent::Rejected { .. }) => rejected += 1,
                    Some(ManagedSessionEvent::Reconnecting { .. }) => {
                        assert!(then_fails, "unexpected reconnect");
                        break;
                    }
                    Some(_) => {}
                    None => panic!("session ended"),
                }
                if rejected == rejections && !then_fails {
                    break;
                }
            }
            assert_eq!(rejected, rejections);
        })
        .await
        .expect("every input is rejected");
        let _ = stop_tx.send(());
    };
    let _ = tokio::join!(run, watch);
    fixture.shutdown().await;
}

#[tokio::test]
async fn hosting_session_periodically_refreshes_with_monotonic_seq_and_caller_and_relay_do_not() {
    assert_eq!(
        runewarp::ManagedSessionLimits::default().hosting_state_refresh_interval,
        Duration::from_secs(30),
        "default hosting state refresh interval must be 30s"
    );

    let short_limits = runewarp::ManagedSessionLimits {
        hosting_state_refresh_interval: Duration::from_millis(1100),
        ..runewarp::ManagedSessionLimits::default()
    };

    // 1. Hosting session periodically refreshes with strictly monotonic `seq` while `revision` is
    //    unchanged.
    let material = generate_control_mtls_material("runewarp-periodic-refresh");
    let endpoint_snapshot = snapshot_sse("rev-1", &json!({"relays": []}).to_string());
    let fixture = ControlFixture::start(&material, vec![endpoint_snapshot.clone()]).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let mut session = ManagedSession::with_limits(
        fixture.control_address(),
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        session_material(&paths.ca_cert, &paths.endpoint_key),
        short_limits,
    )
    .unwrap();
    let mut adapter = FixedStateAdapter::<EndpointManagedInput>::with_hosted_services(
        vec![("relays", json!({}))],
        Some(vec!["api".to_owned(), "web".to_owned()]),
    );
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let runner = tokio::spawn(async move {
        let _ = session
            .run(&mut adapter, |_| async {}, async {
                let _ = stop_rx.await;
            })
            .await;
    });

    wait_for_state_bodies(&fixture.metrics, 3).await;
    let _ = stop_tx.send(());
    runner.await.unwrap();
    let bodies = fixture.metrics.state_bodies.lock().unwrap().clone();
    assert!(bodies.len() >= 3);
    for (idx, expected_seq) in [(0, 1u64), (1, 2u64), (2, 3u64)] {
        assert_eq!(bodies[idx]["revision"], json!("rev-1"));
        assert_eq!(bodies[idx]["relays"], json!({}));
        assert_eq!(
            bodies[idx]["services"],
            json!({"seq": expected_seq, "names": ["api", "web"]}),
            "body {idx}: {}",
            bodies[idx]
        );
    }
    fixture.shutdown().await;

    // 2. Caller session with the same short refresh interval sends only the initial report,
    //    never refreshes periodically, and omits `services`.
    let caller_fixture = ControlFixture::start(&material, vec![endpoint_snapshot]).await;
    let mut caller_session = ManagedSession::with_limits(
        caller_fixture.control_address(),
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Caller),
        session_material(&paths.ca_cert, &paths.endpoint_key),
        short_limits,
    )
    .unwrap();
    let mut caller_adapter = FixedStateAdapter::<EndpointManagedInput>::with_hosted_services(
        vec![("relays", json!({}))],
        Some(vec!["must-not-leak".to_owned()]),
    );
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let caller_runner = tokio::spawn(async move {
        let _ = caller_session
            .run(&mut caller_adapter, |_| async {}, async {
                let _ = stop_rx.await;
            })
            .await;
    });
    wait_for_state_bodies(&caller_fixture.metrics, 1).await;
    tokio::time::sleep(Duration::from_millis(2400)).await;
    let _ = stop_tx.send(());
    caller_runner.await.unwrap();
    let caller_bodies = caller_fixture.metrics.state_bodies.lock().unwrap().clone();
    assert_eq!(
        caller_bodies.len(),
        1,
        "caller must not run periodic refresh: {caller_bodies:?}"
    );
    assert!(
        caller_bodies[0].get("services").is_none(),
        "caller must omit services: {}",
        caller_bodies[0]
    );
    caller_fixture.shutdown().await;

    // 3. Relay session with the same short refresh interval sends only the initial report,
    //    never refreshes periodically, and omits `services`.
    let relay_snapshot = snapshot_sse("rly-1", &json!({"tunnels": []}).to_string());
    let relay_fixture = ControlFixture::start(&material, vec![relay_snapshot]).await;
    let mut relay_session = ManagedSession::with_limits(
        relay_fixture.control_address(),
        ManagedSessionRole::Relay(RelayRuntimeGeneration::generate()),
        session_material(&paths.ca_cert, &paths.endpoint_key),
        short_limits,
    )
    .unwrap();
    let mut relay_adapter = FixedStateAdapter::<RelayManagedInput>::new(vec![
        ("generation", json!("01928f3e-7b6a-7c3d-8e4f-0123456789ab")),
        ("draining", json!(false)),
        ("tunnels", json!({})),
        ("visitors", json!(0)),
    ]);
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let relay_runner = tokio::spawn(async move {
        let _ = relay_session
            .run(&mut relay_adapter, |_| async {}, async {
                let _ = stop_rx.await;
            })
            .await;
    });
    wait_for_state_bodies(&relay_fixture.metrics, 1).await;
    tokio::time::sleep(Duration::from_millis(2400)).await;
    let _ = stop_tx.send(());
    relay_runner.await.unwrap();
    let relay_bodies = relay_fixture.metrics.state_bodies.lock().unwrap().clone();
    assert_eq!(
        relay_bodies.len(),
        1,
        "relay must not run periodic refresh: {relay_bodies:?}"
    );
    assert!(
        relay_bodies[0].get("services").is_none(),
        "relay must omit services: {}",
        relay_bodies[0]
    );
    relay_fixture.shutdown().await;
}

struct GatedRelayState {
    tunnels: Mutex<Value>,
    changed: Arc<Notify>,
}

impl RoleState for GatedRelayState {
    fn fields(&self) -> BoxFuture<'_, StateFields> {
        let tunnels = self.tunnels.lock().unwrap().clone();
        Box::pin(async move {
            vec![
                ("generation", json!("01928f3e-7b6a-7c3d-8e4f-0123456789ab")),
                ("draining", json!(false)),
                ("tunnels", tunnels),
                ("visitors", json!(0)),
            ]
        })
    }

    fn changed(&self) -> BoxFuture<'_, ()> {
        let changed = self.changed.clone();
        Box::pin(async move {
            changed.notified().await;
        })
    }
}

struct GatedRelayOrderAdapter {
    applied_seqs: Arc<Mutex<Vec<Option<u64>>>>,
    gate_seq: Option<u64>,
    apply_started: Arc<Notify>,
    release: Arc<Notify>,
    state: Arc<GatedRelayState>,
}

impl RoleAdapter for GatedRelayOrderAdapter {
    type Input = RelayManagedInput;

    fn parse_input(
        input: &str,
        limits: &ManagedSessionLimits,
    ) -> Result<Self::Input, runewarp::InputError> {
        parse_relay_input(input, limits)
    }

    fn input_change_seq(input: &Self::Input) -> Option<u64> {
        input.change_seq
    }

    async fn apply(&mut self, input: Self::Input) -> Result<(), ApplyError> {
        let mut tunnels = serde_json::Map::new();
        for (tunnel, _) in &input.tunnels {
            if let Some(id) = &tunnel.id {
                tunnels.insert(id.to_string(), json!(1));
            }
        }
        *self.state.tunnels.lock().unwrap() = Value::Object(tunnels);
        self.state.changed.notify_one();
        if self.gate_seq == input.change_seq {
            self.apply_started.notify_waiters();
            self.release.notified().await;
        }
        self.applied_seqs.lock().unwrap().push(input.change_seq);
        Ok(())
    }

    fn role_state(&self) -> Option<Arc<dyn RoleState>> {
        Some(self.state.clone())
    }
}

#[tokio::test]
async fn relay_equal_revision_with_new_change_seq_applies_and_rejects_stale_or_conflicting_seqs() {
    let material = generate_control_mtls_material("runewarp-relay-order");
    let fixture = ControlFixture::start(
        &material,
        vec![snapshot_sse(
            "rev-same",
            &json!({"tunnels": [], "change_seq": 1}).to_string(),
        )],
    )
    .await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let mut session = ManagedSession::new(
        fixture.control_address(),
        ManagedSessionRole::Relay(RelayRuntimeGeneration::generate()),
        session_material(&paths.ca_cert, &paths.endpoint_key),
    )
    .unwrap();
    let applied_seqs = Arc::new(Mutex::new(Vec::new()));
    let mut adapter = GatedRelayOrderAdapter {
        applied_seqs: applied_seqs.clone(),
        gate_seq: None,
        apply_started: Arc::new(Notify::new()),
        release: Arc::new(Notify::new()),
        state: Arc::new(GatedRelayState {
            tunnels: Mutex::new(json!({})),
            changed: Arc::new(Notify::new()),
        }),
    };
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let runner = tokio::spawn(async move {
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
                    let _ = stop_rx.await;
                },
            )
            .await;
    });

    wait_for_state_bodies(&fixture.metrics, 1).await;
    assert_eq!(
        fixture.metrics.state_bodies.lock().unwrap()[0]["completed_change_seq"],
        json!(1)
    );

    // Equal revision with a newer change_seq must NOT skip apply; it must apply and report seq 2.
    fixture.push_snapshot(snapshot_sse(
        "rev-same",
        &json!({"tunnels": [], "change_seq": 2}).to_string(),
    ));
    wait_for_state_bodies(&fixture.metrics, 2).await;
    assert_eq!(
        fixture.metrics.state_bodies.lock().unwrap()[1]["completed_change_seq"],
        json!(2)
    );
    assert_eq!(*applied_seqs.lock().unwrap(), vec![Some(1), Some(2)]);

    // Stale/regressed change_seq, conflicting revision on same change_seq, and invalid change_seq=0
    // with equal revision must all be rejected without applying or regressing completed_change_seq.
    fixture.push_snapshot(snapshot_sse(
        "rev-stale",
        &json!({"tunnels": [], "change_seq": 1}).to_string(),
    ));
    fixture.push_snapshot(snapshot_sse(
        "rev-conflict",
        &json!({"tunnels": [], "change_seq": 2}).to_string(),
    ));
    fixture.push_snapshot(snapshot_sse(
        "rev-same",
        &json!({"tunnels": [], "change_seq": 0}).to_string(),
    ));

    let mut rejected = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while rejected.len() < 3 {
            if let Some(ManagedSessionEvent::Rejected { revision }) = event_rx.recv().await {
                rejected.push(revision);
            }
        }
    })
    .await
    .expect("stale, conflicting, and zero change_seq snapshots must be rejected");
    assert_eq!(rejected, vec!["rev-stale", "rev-conflict", "rev-same"]);
    assert_eq!(*applied_seqs.lock().unwrap(), vec![Some(1), Some(2)]);

    let _ = stop_tx.send(());
    runner.await.unwrap();
    fixture.shutdown().await;
}

#[tokio::test]
async fn relay_report_defers_while_applying_and_skips_superseded_or_rejected_change_seqs() {
    let material = generate_control_mtls_material("runewarp-relay-coherent");
    let host_key = "rw1faak775mpuxjhy0f9j99ma4yfcqjx3t83x4ummcpydzk0zdtehhsxsqd7a";
    let grant_input = json!({
        "tunnels": [{
            "id": "t1",
            "visitor_hostnames": ["app.example.test"],
            "allow_hosts": [host_key],
        }],
        "change_seq": 1,
    })
    .to_string();
    let fixture =
        ControlFixture::start(&material, vec![snapshot_sse("rev-grant", &grant_input)]).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let mut session = ManagedSession::new(
        fixture.control_address(),
        ManagedSessionRole::Relay(RelayRuntimeGeneration::generate()),
        session_material(&paths.ca_cert, &paths.endpoint_key),
    )
    .unwrap();
    let applied_seqs = Arc::new(Mutex::new(Vec::new()));
    let apply_started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let mut adapter = GatedRelayOrderAdapter {
        applied_seqs: applied_seqs.clone(),
        gate_seq: Some(2),
        apply_started: apply_started.clone(),
        release: release.clone(),
        state: Arc::new(GatedRelayState {
            tunnels: Mutex::new(json!({})),
            changed: Arc::new(Notify::new()),
        }),
    };
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let runner = tokio::spawn(async move {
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
                    let _ = stop_rx.await;
                },
            )
            .await;
    });

    wait_for_state_bodies(&fixture.metrics, 1).await;
    assert_eq!(
        fixture.metrics.state_bodies.lock().unwrap()[0],
        json!({
            "revision": "rev-grant",
            "generation": "01928f3e-7b6a-7c3d-8e4f-0123456789ab",
            "draining": false,
            "tunnels": {"t1": 1},
            "visitors": 0,
            "completed_change_seq": 1,
        })
    );

    // Wait past the 1s state-request spacing so a fact change while applying WOULD fire immediately
    // if reporting were not deferred during apply.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let count_before_seq2 = fixture.metrics.state_bodies.lock().unwrap().len();

    // Start seq 2 (withdraw t1). Its apply mutates RoleState tunnels to `{}` and notifies changed,
    // then blocks on `release`.
    let started = apply_started.notified();
    tokio::pin!(started);
    started.as_mut().enable();
    fixture.push_snapshot(snapshot_sse(
        "rev-withdraw-2",
        &json!({"tunnels": [], "change_seq": 2}).to_string(),
    ));
    tokio::time::timeout(Duration::from_secs(5), started)
        .await
        .expect("seq 2 apply should start");

    // While seq 2 is still applying:
    // - seq 3 (withdraw) is queued
    // - seq 4 (regrant) supersedes seq 3
    // - stale seq 3 and invalid seq 5 are rejected without displacing seq 4
    fixture.push_snapshot(snapshot_sse(
        "rev-withdraw-3",
        &json!({"tunnels": [], "change_seq": 3}).to_string(),
    ));
    fixture.push_snapshot(snapshot_sse(
        "rev-regrant-4",
        &json!({
            "tunnels": [{
                "id": "t1",
                "visitor_hostnames": ["app.example.test"],
                "allow_hosts": [host_key],
            }],
            "change_seq": 4,
        })
        .to_string(),
    ));
    fixture.push_snapshot(snapshot_sse(
        "rev-stale-3",
        &json!({"tunnels": [], "change_seq": 3}).to_string(),
    ));
    fixture.push_snapshot(snapshot_sse(
        "rev-bad-5",
        &json!({"tunnels": [{"id": "t1", "allow_hosts": [host_key]}], "change_seq": 5}).to_string(),
    ));

    let mut saw_superseded = false;
    let mut rejected = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !saw_superseded || rejected.len() < 2 {
            match event_rx.recv().await {
                Some(ManagedSessionEvent::Superseded { revision })
                    if revision == "rev-withdraw-3" =>
                {
                    saw_superseded = true;
                }
                Some(ManagedSessionEvent::Rejected { revision }) => {
                    rejected.push(revision);
                }
                Some(_) => {}
                None => panic!("event stream ended early"),
            }
        }
    })
    .await
    .expect("mid-apply supersession and rejections must be observed");
    assert_eq!(rejected, vec!["rev-stale-3", "rev-bad-5"]);

    // While seq 2 is still blocked in apply, NO new PUT may have been sent:
    // neither old rev-grant paired with new `{}` tunnels nor premature completed_change_seq=2.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let bodies_while_applying = fixture.metrics.state_bodies.lock().unwrap().clone();
    assert_eq!(
        bodies_while_applying.len(),
        count_before_seq2,
        "must not emit stale-revision/new-state or premature completion report while applying: {bodies_while_applying:?}"
    );

    // Release seq 2. Seq 2 finishes (coherent report with empty tunnels + seq 2), then seq 4
    // applies (coherent report with t1 + seq 4). Seq 3 (superseded) and seq 5 (rejected) never apply.
    release.notify_waiters();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let done = fixture
                .metrics
                .state_bodies
                .lock()
                .unwrap()
                .iter()
                .any(|body| body["completed_change_seq"] == json!(4));
            if done {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("seq 4 completion must be reported");

    let _ = stop_tx.send(());
    runner.await.unwrap();
    assert_eq!(
        *applied_seqs.lock().unwrap(),
        vec![Some(1), Some(2), Some(4)]
    );
    let bodies = fixture.metrics.state_bodies.lock().unwrap().clone();
    for body in &bodies {
        assert_ne!(
            body.get("completed_change_seq"),
            Some(&json!(3)),
            "superseded seq 3 must never be reported: {bodies:?}"
        );
        assert_ne!(
            body.get("completed_change_seq"),
            Some(&json!(5)),
            "rejected seq 5 must never be reported: {bodies:?}"
        );
        if body["revision"] == json!("rev-grant") {
            assert_eq!(
                body["tunnels"],
                json!({"t1": 1}),
                "rev-grant must never pair with post-withdrawal tunnels: {body}"
            );
        }
        if body["revision"] == json!("rev-withdraw-2") {
            assert_eq!(
                body["tunnels"],
                json!({}),
                "rev-withdraw-2 must pair with empty tunnels, not regranted t1: {body}"
            );
        }
        if body["revision"] == json!("rev-regrant-4") {
            assert_eq!(
                body["tunnels"],
                json!({"t1": 1}),
                "rev-regrant-4 must pair with regranted t1: {body}"
            );
        }
    }
    fixture.shutdown().await;
}

struct BlockingRenderRelayState {
    tunnels: Mutex<Value>,
    changed: Arc<Notify>,
    block_fields: Arc<std::sync::atomic::AtomicBool>,
    fields_started: Arc<Notify>,
    fields_release: Arc<Notify>,
}

impl RoleState for BlockingRenderRelayState {
    fn fields(&self) -> futures_util::future::BoxFuture<'_, StateFields> {
        Box::pin(async move {
            if self.block_fields.load(std::sync::atomic::Ordering::SeqCst) {
                self.fields_started.notify_waiters();
                self.fields_release.notified().await;
            }
            let tunnels = self.tunnels.lock().unwrap().clone();
            vec![
                ("generation", json!("01928f3e-7b6a-7c3d-8e4f-0123456789ab")),
                ("draining", json!(false)),
                ("tunnels", tunnels),
                ("visitors", json!(0)),
            ]
        })
    }

    fn changed(&self) -> futures_util::future::BoxFuture<'_, ()> {
        Box::pin(self.changed.notified())
    }
}

struct BlockingRenderRelayAdapter {
    applied_seqs: Arc<Mutex<Vec<Option<u64>>>>,
    state: Arc<BlockingRenderRelayState>,
}

impl RoleAdapter for BlockingRenderRelayAdapter {
    type Input = RelayManagedInput;

    fn parse_input(
        input: &str,
        limits: &ManagedSessionLimits,
    ) -> Result<Self::Input, runewarp::managed_session::InputError> {
        parse_relay_input(input, limits)
    }

    fn input_change_seq(input: &Self::Input) -> Option<u64> {
        input.change_seq
    }

    async fn apply(&mut self, input: Self::Input) -> Result<(), ApplyError> {
        let mut tunnels = serde_json::Map::new();
        for (tunnel, _) in &input.tunnels {
            if let Some(id) = &tunnel.id {
                tunnels.insert(id.as_str().to_owned(), json!(1));
            }
        }
        *self.state.tunnels.lock().unwrap() = Value::Object(tunnels);
        self.applied_seqs.lock().unwrap().push(input.change_seq);
        self.state.changed.notify_one();
        Ok(())
    }

    fn role_state(&self) -> Option<Arc<dyn RoleState>> {
        Some(self.state.clone())
    }
}

#[tokio::test]
async fn blocked_role_state_rendering_does_not_block_reconciliation_and_honors_request_deadline() {
    use std::sync::atomic::{AtomicBool, Ordering};

    // Part A: A blocked RoleState::fields() render must NOT block receiving or applying a newer
    // withdrawal snapshot, and the unfinished render must be discarded so old revision/change_seq
    // never pairs with post-withdrawal state.
    let material = generate_control_mtls_material("runewarp-relay-render-nonblocking");
    let host_key = "rw1faak775mpuxjhy0f9j99ma4yfcqjx3t83x4ummcpydzk0zdtehhsxsqd7a";
    let grant_input = json!({
        "tunnels": [{
            "id": "t1",
            "visitor_hostnames": ["app.example.test"],
            "allow_hosts": [host_key],
        }],
        "change_seq": 1,
    })
    .to_string();
    let fixture =
        ControlFixture::start(&material, vec![snapshot_sse("rev-grant-1", &grant_input)]).await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let mut session = ManagedSession::new(
        fixture.control_address(),
        ManagedSessionRole::Relay(RelayRuntimeGeneration::generate()),
        session_material(&paths.ca_cert, &paths.endpoint_key),
    )
    .unwrap();
    let block_fields = Arc::new(AtomicBool::new(true));
    let fields_started = Arc::new(Notify::new());
    let fields_release = Arc::new(Notify::new());
    let applied_seqs = Arc::new(Mutex::new(Vec::new()));
    let mut adapter = BlockingRenderRelayAdapter {
        applied_seqs: applied_seqs.clone(),
        state: Arc::new(BlockingRenderRelayState {
            tunnels: Mutex::new(json!({})),
            changed: Arc::new(Notify::new()),
            block_fields: block_fields.clone(),
            fields_started: fields_started.clone(),
            fields_release: fields_release.clone(),
        }),
    };
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let started_wait = fields_started.notified();
    tokio::pin!(started_wait);
    started_wait.as_mut().enable();
    let runner = tokio::spawn(async move {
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
                    let _ = stop_rx.await;
                },
            )
            .await;
    });

    // Wait until rev-grant-1 has applied and its async RoleState::fields() render is blocked.
    tokio::time::timeout(Duration::from_secs(5), started_wait)
        .await
        .expect("rev-grant-1 render should begin and block inside RoleState::fields()");
    assert!(
        fixture.metrics.state_bodies.lock().unwrap().is_empty(),
        "no PUT may be sent while RoleState::fields() is blocked"
    );

    // While rev-grant-1's render is STILL blocked, push withdrawal rev-withdraw-2.
    // Reconciliation must stay responsive and apply rev-withdraw-2 without waiting for fields().
    fixture.push_snapshot(snapshot_sse(
        "rev-withdraw-2",
        &json!({"tunnels": [], "change_seq": 2}).to_string(),
    ));
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if matches!(
                event_rx.recv().await,
                Some(ManagedSessionEvent::Applied { revision }) if revision == "rev-withdraw-2"
            ) {
                break;
            }
        }
    })
    .await
    .expect("withdrawal rev-withdraw-2 must apply while prior RoleState::fields() is blocked");

    // Unblock rendering: the cancelled rev-grant-1 render must never be sent, and the fresh
    // rev-withdraw-2 report must carry seq 2 with empty tunnels.
    block_fields.store(false, Ordering::SeqCst);
    fields_release.notify_waiters();
    wait_for_state_bodies(&fixture.metrics, 1).await;
    {
        let bodies = fixture.metrics.state_bodies.lock().unwrap().clone();
        assert_eq!(
            bodies.len(),
            1,
            "stale render must be discarded: {bodies:?}"
        );
        assert_eq!(bodies[0]["revision"], json!("rev-withdraw-2"));
        assert_eq!(bodies[0]["completed_change_seq"], json!(2));
        assert_eq!(bodies[0]["tunnels"], json!({}));
    }
    assert_eq!(*applied_seqs.lock().unwrap(), vec![Some(1), Some(2)]);

    let _ = stop_tx.send(());
    runner.await.unwrap();
    fixture.shutdown().await;

    // Part B: A RoleState::fields() that stays blocked past state_request_deadline must time out
    // and reconnect rather than stalling reporting indefinitely, even when Control keeps repeating
    // the exact same (revision, change_seq) snapshot before each deadline.
    let timeout_fixture =
        ControlFixture::start(&material, vec![snapshot_sse("rev-timeout", &grant_input)]).await;
    let limits = ManagedSessionLimits {
        state_request_deadline: Duration::from_millis(250),
        ..ManagedSessionLimits::default()
    };
    let mut timeout_session = ManagedSession::with_limits(
        timeout_fixture.control_address(),
        ManagedSessionRole::Relay(RelayRuntimeGeneration::generate()),
        session_material(&paths.ca_cert, &paths.endpoint_key),
        limits,
    )
    .unwrap();
    let timeout_fields_started = Arc::new(Notify::new());
    let mut timeout_adapter = BlockingRenderRelayAdapter {
        applied_seqs: Arc::new(Mutex::new(Vec::new())),
        state: Arc::new(BlockingRenderRelayState {
            tunnels: Mutex::new(json!({})),
            changed: Arc::new(Notify::new()),
            block_fields: Arc::new(AtomicBool::new(true)),
            fields_started: timeout_fields_started.clone(),
            fields_release: Arc::new(Notify::new()),
        }),
    };
    let (tx2, mut rx2) = tokio::sync::mpsc::unbounded_channel();
    let (stop2_tx, stop2_rx) = tokio::sync::oneshot::channel::<()>();
    let timeout_started_wait = timeout_fields_started.notified();
    tokio::pin!(timeout_started_wait);
    timeout_started_wait.as_mut().enable();
    let runner2 = tokio::spawn(async move {
        let _ = timeout_session
            .run(
                &mut timeout_adapter,
                move |event| {
                    let tx2 = tx2.clone();
                    async move {
                        let _ = tx2.send(event);
                    }
                },
                async {
                    let _ = stop2_rx.await;
                },
            )
            .await;
    });

    tokio::time::timeout(Duration::from_secs(3), timeout_started_wait)
        .await
        .expect("rev-timeout render should begin and block inside RoleState::fields()");

    // Repeatedly push the identical ("rev-timeout", change_seq=1) snapshot every 60 ms (well under
    // the 250 ms deadline). If repeated snapshots reset the active render deadline, the session
    // would stay stuck forever instead of reconnecting within ~250 ms.
    let mut repeat_interval = tokio::time::interval(Duration::from_millis(60));
    repeat_interval.tick().await;
    let mut repeats_sent = 0_usize;
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            tokio::select! {
                _ = repeat_interval.tick() => {
                    timeout_fixture.push_snapshot(snapshot_sse("rev-timeout", &grant_input));
                    repeats_sent += 1;
                }
                event = rx2.recv() => {
                    if matches!(event, Some(ManagedSessionEvent::Reconnecting { .. })) {
                        break;
                    }
                }
            }
        }
    })
    .await
    .expect("blocked RoleState::fields() must time out under state_request_deadline even when identical snapshots repeat");
    assert!(
        repeats_sent >= 2,
        "test must send repeated identical snapshots while rendering is blocked (sent {repeats_sent})"
    );

    let _ = stop2_tx.send(());
    runner2.await.unwrap();
    timeout_fixture.shutdown().await;
}

#[tokio::test]
async fn unsequenced_snapshot_superseding_pending_preserves_change_seq_high_water() {
    let material = generate_control_mtls_material("runewarp-relay-high-water");
    let fixture = ControlFixture::start(
        &material,
        vec![snapshot_sse(
            "rev-1",
            &json!({"tunnels": [], "change_seq": 1}).to_string(),
        )],
    )
    .await;
    let dir = tempdir().unwrap();
    let paths = write_control_ca_and_certs(dir.path(), &material);
    let mut session = ManagedSession::new(
        fixture.control_address(),
        ManagedSessionRole::Relay(RelayRuntimeGeneration::generate()),
        session_material(&paths.ca_cert, &paths.endpoint_key),
    )
    .unwrap();
    let applied_seqs = Arc::new(Mutex::new(Vec::new()));
    let apply_started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let mut adapter = GatedRelayOrderAdapter {
        applied_seqs: applied_seqs.clone(),
        gate_seq: Some(1),
        apply_started: apply_started.clone(),
        release: release.clone(),
        state: Arc::new(GatedRelayState {
            tunnels: Mutex::new(json!({})),
            changed: Arc::new(Notify::new()),
        }),
    };
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let started = apply_started.notified();
    tokio::pin!(started);
    started.as_mut().enable();
    let runner = tokio::spawn(async move {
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
                    let _ = stop_rx.await;
                },
            )
            .await;
    });

    tokio::time::timeout(Duration::from_secs(5), started)
        .await
        .expect("seq 1 apply should start and hold");

    // While seq 1 applies: queue seq 5, supersede it with an unsequenced snapshot, then submit
    // regressed seq 4 and conflicting seq 5 (different revision). Both must be rejected because
    // the connection retains its high-water (5, "rev-5") across unsequenced supersession.
    fixture.push_snapshot(snapshot_sse(
        "rev-5",
        &json!({"tunnels": [], "change_seq": 5}).to_string(),
    ));
    fixture.push_snapshot(snapshot_sse(
        "rev-unseq",
        &json!({"tunnels": []}).to_string(),
    ));
    fixture.push_snapshot(snapshot_sse(
        "rev-4-stale",
        &json!({"tunnels": [], "change_seq": 4}).to_string(),
    ));
    fixture.push_snapshot(snapshot_sse(
        "rev-5-conflict",
        &json!({"tunnels": [], "change_seq": 5}).to_string(),
    ));
    fixture.push_snapshot(snapshot_sse(
        "rev-6",
        &json!({"tunnels": [], "change_seq": 6}).to_string(),
    ));

    let mut superseded = Vec::new();
    let mut rejected = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while superseded.len() < 2 || rejected.len() < 2 {
            match event_rx.recv().await {
                Some(ManagedSessionEvent::Superseded { revision }) => superseded.push(revision),
                Some(ManagedSessionEvent::Rejected { revision }) => rejected.push(revision),
                Some(_) => {}
                None => panic!("event stream ended early"),
            }
        }
    })
    .await
    .expect("supersessions and high-water rejections must be observed");
    assert_eq!(superseded, vec!["rev-5", "rev-unseq"]);
    assert_eq!(rejected, vec!["rev-4-stale", "rev-5-conflict"]);

    release.notify_waiters();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let done = fixture
                .metrics
                .state_bodies
                .lock()
                .unwrap()
                .iter()
                .any(|body| body["completed_change_seq"] == json!(6));
            if done {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("seq 6 completion must be reported");

    let _ = stop_tx.send(());
    runner.await.unwrap();
    assert_eq!(*applied_seqs.lock().unwrap(), vec![Some(1), Some(6)]);
    fixture.shutdown().await;
}
