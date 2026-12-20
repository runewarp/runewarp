//! Managed sessions against a Control stand-in over mutually authenticated HTTP/2.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use futures_util::StreamExt as _;
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::{BodyExt as _, Empty, StreamBody, combinators::UnsyncBoxBody};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::time::timeout;

use super::super::*;
use crate::{
    ControlAddress, ControlTrust, GeneratedEndpointIdentity, IdentityRole, RelayRuntimeGeneration,
};

const STEP: Duration = Duration::from_secs(10);
const SESSION_HEADER: &str = "runewarp-session-id";
// Spelled out here, so a change to what goes on the wire fails these tests.
const CONTRACT_HEADER: &str = "runewarp-contract";
const CONTRACT: &str = "2";
const RELAY_GENERATION_HEADER: &str = "runewarp-relay-generation";
const ENDPOINT_ROLE_HEADER: &str = "runewarp-endpoint-role";

fn both_roles() -> [ManagedSessionRole; 2] {
    [
        ManagedSessionRole::Endpoint(EndpointSessionRole::Hosting),
        ManagedSessionRole::Relay(RelayRuntimeGeneration::generate()),
    ]
}

/// How a Control stand-in treats the contract.
#[derive(Clone)]
enum Control {
    /// Requires the marker and answers with these response markers.
    New(Vec<String>),
    /// Requires the marker and answers with it, but with these session IDs.
    NewWithSessionIds(Vec<&'static str>),
    /// Knows no marker: it ignores one in the request and answers without.
    Old,
    /// Answers the events request with a non-200 status (ambiguous server error).
    Status(StatusCode),
    /// Pops a scripted status override per events request; `None` admits normally with marker 2.
    StatusSequence(Arc<Mutex<std::collections::VecDeque<Option<StatusCode>>>>),
}

#[derive(Clone, Debug)]
pub(crate) struct Seen {
    /// Which accepted connection carried the request.
    pub(crate) connection: usize,
    pub(crate) method: Method,
    path: String,
    pub(crate) headers: HeaderMap,
    /// A state document, parsed.
    pub(crate) body: Option<serde_json::Value>,
}

impl Seen {
    /// The session ID this request names.
    pub(crate) fn session_id(&self) -> Option<&str> {
        self.headers.get(SESSION_HEADER)?.to_str().ok()
    }
}

/// What Control serves: the latest snapshot, sent to every open downlink as it changes.
#[derive(Default)]
struct Script {
    revision: usize,
    input: Option<String>,
    downlinks: Vec<mpsc::UnboundedSender<Bytes>>,
    /// Relay generations bound to their owning mTLS identity at stream open.
    relay_generations: HashMap<RelayRuntimeGeneration, crate::EndpointIdentity>,
    /// Active session ID per accepted connection.
    connection_sessions: HashMap<usize, String>,
    /// Latest admitted session ID per Relay generation (older sessions are superseded).
    latest_relay_sessions: HashMap<RelayRuntimeGeneration, String>,
    /// Relay generation bound to each accepted connection (if any).
    connection_generations: HashMap<usize, RelayRuntimeGeneration>,
}

impl Script {
    fn snapshot(&self, connection: usize) -> Bytes {
        let revision = match self.input {
            Some(_) => self.revision.to_string(),
            None => connection.to_string(),
        };
        let input = self.input.as_deref().unwrap_or("{}");
        // A long input spans lines, as each event line has its own limit.
        let data: String = format!(r#"{{"revision":"rev-{revision}","input":{input}}}"#)
            .lines()
            .map(|line| format!("data: {line}\n"))
            .collect();
        Bytes::from(format!("event: snapshot\n{data}\n"))
    }
}

/// A Control stand-in. Its accept loop ends when it drops.
pub(crate) struct Fixture {
    address: ControlAddress,
    key_path: PathBuf,
    second_key_path: PathBuf,
    ca_path: PathBuf,
    seen: Arc<Mutex<Vec<Seen>>>,
    /// Ends every open downlink.
    end_downlinks: Arc<Notify>,
    script: Arc<Mutex<Script>>,
    /// State requests get no answer while this is true.
    held: tokio::sync::watch::Sender<bool>,
    /// Control is unreachable: connections close at once.
    down: Arc<std::sync::atomic::AtomicBool>,
    accepting: tokio::task::JoinHandle<()>,
    _directory: tempfile::TempDir,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

impl Fixture {
    /// A Control that speaks the contract.
    pub(crate) async fn speaking() -> Self {
        Self::start(Control::New(vec![CONTRACT.to_owned()])).await
    }

    async fn start(control: Control) -> Self {
        let key: GeneratedEndpointIdentity = crate::generate_endpoint_identity().expect("identity");
        let second_key: GeneratedEndpointIdentity =
            crate::generate_endpoint_identity().expect("second identity");
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("Control certificate");
        let directory = tempfile::tempdir().expect("directory");
        let key_path = directory.path().join("identity.key");
        let second_key_path = directory.path().join("second-identity.key");
        let ca_path = directory.path().join("ca.pem");
        std::fs::write(&ca_path, certified.cert.pem()).expect("CA file");
        std::fs::write(&key_path, &key.private_key_pem).expect("key file");
        std::fs::write(&second_key_path, &second_key.private_key_pem).expect("second key file");

        let mut tls = crate::quic::pinned_endpoint_auth_tls_crypto(
            vec![CertificateDer::from(certified.cert)],
            PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()).into(),
            Arc::new(
                crate::quic::StaticEndpointIdentityAdmission::from_identities(&[
                    key.endpoint_identity,
                    second_key.endpoint_identity,
                ]),
            ),
        )
        .expect("Control TLS");
        tls.alpn_protocols = vec![tls::CONTROL_ALPN_H2.to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let listener = tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("Control listener");
        let port = listener.local_addr().expect("address").port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let end_downlinks = Arc::new(Notify::new());
        let script = Arc::new(Mutex::new(Script::default()));
        let (held, holding) = tokio::sync::watch::channel(false);
        let down = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let accepting = tokio::spawn({
            let (seen, end_downlinks, script, down) = (
                seen.clone(),
                end_downlinks.clone(),
                script.clone(),
                down.clone(),
            );
            async move {
                let connections = AtomicUsize::new(0);
                let mut serving = tokio::task::JoinSet::new();
                while let Ok((tcp, _)) = listener.accept().await {
                    if down.load(Ordering::SeqCst) {
                        continue;
                    }
                    let connection = connections.fetch_add(1, Ordering::SeqCst);
                    let (acceptor, control, seen, end, script, holding) = (
                        acceptor.clone(),
                        control.clone(),
                        seen.clone(),
                        end_downlinks.clone(),
                        script.clone(),
                        holding.clone(),
                    );
                    serving.spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let peer_identity = tls
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|certs| certs.first())
                            .and_then(|cert| {
                                crate::endpoint_identity_from_certificate_der(cert.as_ref()).ok()
                            })
                            .expect("authenticated peer identity");
                        let service = service_fn(move |request: Request<Incoming>| {
                            let (control, peer_identity, seen, end, script, mut holding) = (
                                control.clone(),
                                peer_identity.clone(),
                                seen.clone(),
                                end.clone(),
                                script.clone(),
                                holding.clone(),
                            );
                            async move {
                                let (parts, body) = request.into_parts();
                                let body = body.collect().await.map(|body| body.to_bytes());
                                let request = Seen {
                                    connection,
                                    method: parts.method,
                                    path: parts.uri.path().to_owned(),
                                    headers: parts.headers,
                                    body: body
                                        .ok()
                                        .and_then(|body| serde_json::from_slice(&body).ok()),
                                };
                                seen.lock().expect("seen").push(request.clone());
                                if request.method == Method::PUT {
                                    let _ = holding.wait_for(|held| !held).await;
                                }
                                let response =
                                    respond(&control, peer_identity, &request, end, &script);
                                Ok::<_, Infallible>(response)
                            }
                        });
                        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(tls), service)
                            .await;
                    });
                }
            }
        });
        Self {
            address: ControlAddress::parse(&format!("localhost:{port}")).expect("address"),
            key_path,
            second_key_path,
            ca_path,
            seen,
            end_downlinks,
            script,
            held,
            down,
            accepting,
            _directory: directory,
        }
    }

    /// Serve a new revision with `input` on every open downlink and every later one.
    pub(crate) fn publish(&self, input: &str) -> String {
        let mut script = self.script.lock().expect("script");
        script.revision += 1;
        script.input = Some(input.to_owned());
        let snapshot = script.snapshot(0);
        script
            .downlinks
            .retain(|downlink| downlink.send(snapshot.clone()).is_ok());
        format!("rev-{}", script.revision)
    }

    /// Leave state requests unanswered until `release`.
    pub(crate) fn hold_state(&self) {
        self.held.send_replace(true);
    }

    pub(crate) fn release_state(&self) {
        self.held.send_replace(false);
    }

    /// Become unreachable: every downlink ends and new connections close.
    pub(crate) fn go_down(&self) {
        self.down.store(true, Ordering::SeqCst);
        self.end_downlinks.notify_waiters();
    }

    pub(crate) fn come_back(&self) {
        self.down.store(false, Ordering::SeqCst);
    }

    /// End every open downlink, so each session reconnects as a new incarnation.
    pub(crate) fn end_downlinks(&self) {
        self.end_downlinks.notify_waiters();
    }

    /// The state documents sent so far, in arrival order.
    pub(crate) fn states(&self) -> Vec<Seen> {
        self.seen(Method::PUT)
    }

    pub(crate) fn session(&self, role: ManagedSessionRole) -> ManagedSession {
        self.session_with_limits(role, ManagedSessionLimits::default())
    }

    pub(crate) fn session_with_limits(
        &self,
        role: ManagedSessionRole,
        limits: ManagedSessionLimits,
    ) -> ManagedSession {
        ManagedSession::with_limits(
            self.address.clone(),
            role,
            SessionMaterial {
                control_hostname: "localhost".to_owned(),
                trust: ControlTrust::CaFile(self.ca_path.clone()),
                identity: ControlRoleIdentityMaterial {
                    role: match role {
                        ManagedSessionRole::Relay(_) => IdentityRole::Relay,
                        ManagedSessionRole::Endpoint(_) => IdentityRole::Endpoint,
                    },
                    key_path: self.key_path.clone(),
                },
            },
            limits,
        )
        .expect("session material")
    }

    fn seen(&self, method: Method) -> Vec<Seen> {
        let seen = self.seen.lock().expect("seen");
        seen.iter()
            .filter(|request| request.method == method)
            .cloned()
            .collect()
    }

    async fn wait_for(&self, method: Method, count: usize) -> Vec<Seen> {
        timeout(STEP, async {
            loop {
                let seen = self.seen(method.clone());
                if seen.len() >= count {
                    return seen;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("Control sees the requests")
    }
}

/// A session ID unique to `connection`.
fn session_id(connection: usize) -> String {
    format!("01928f3e-7b6a-7c3d-8e4f-{connection:012}")
}

/// Whether `headers` carry exactly one marker, with the expected value.
fn marked(headers: &HeaderMap) -> bool {
    headers
        .get_all(CONTRACT_HEADER)
        .iter()
        .eq([CONTRACT].iter())
}

/// Parse exactly one canonical lowercase hyphenated UUIDv7 Relay generation header.
fn parse_relay_generation_header(headers: &HeaderMap) -> Option<RelayRuntimeGeneration> {
    let mut values = headers.get_all(RELAY_GENERATION_HEADER).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let text = first.to_str().ok()?;
    RelayRuntimeGeneration::parse(text)
}

/// Parse exactly one valid `runewarp-endpoint-role` header (`hosting` or `caller`).
fn parse_endpoint_role_header(headers: &HeaderMap) -> Option<EndpointSessionRole> {
    let mut values = headers.get_all(ENDPOINT_ROLE_HEADER).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    match first.to_str().ok()? {
        "hosting" => Some(EndpointSessionRole::Hosting),
        "caller" => Some(EndpointSessionRole::Caller),
        _ => None,
    }
}

type Body = UnsyncBoxBody<Bytes, Infallible>;

/// Every downlink delivers a valid snapshot at once, so only the contract can hold it back.
fn respond(
    control: &Control,
    peer_identity: crate::EndpointIdentity,
    request: &Seen,
    end: Arc<Notify>,
    script: &Mutex<Script>,
) -> Response<Body> {
    let empty = |status| {
        Response::builder()
            .status(status)
            .body(Empty::new().boxed_unsync())
            .expect("response")
    };
    if request.method == Method::PUT {
        let session_header = {
            let mut values = request.headers.get_all(SESSION_HEADER).iter();
            match (values.next(), values.next()) {
                (Some(value), None) => value.to_str().ok(),
                _ => None,
            }
        };
        let script = script.lock().expect("script");
        let expected_connection_session = script.connection_sessions.get(&request.connection);
        let matches_connection =
            session_header.is_some_and(|id| expected_connection_session.is_some_and(|e| e == id));
        let superseded = script
            .connection_generations
            .get(&request.connection)
            .and_then(|generation| script.latest_relay_sessions.get(generation))
            .is_some_and(|latest| session_header != Some(latest.as_str()));
        if !matches_connection || superseded {
            return empty(StatusCode::CONFLICT);
        }
        return empty(StatusCode::NO_CONTENT);
    }
    let mut response = Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_TYPE, "text/event-stream");
    let mut session_ids = vec![session_id(request.connection)];
    let mut bound_relay_generation = None;
    match control {
        Control::Old => {}
        Control::Status(status) => return empty(*status),
        Control::StatusSequence(sequence) => {
            if let Some(Some(status)) = sequence.lock().expect("sequence").pop_front() {
                return empty(status);
            }
            if !marked(&request.headers) {
                return empty(StatusCode::BAD_REQUEST);
            }
            if request.path == "/v1/endpoint/events"
                && parse_endpoint_role_header(&request.headers).is_none()
            {
                return empty(StatusCode::BAD_REQUEST);
            }
            response = response.header(CONTRACT_HEADER, CONTRACT);
        }
        _ if !marked(&request.headers) => return empty(StatusCode::BAD_REQUEST),
        Control::New(markers) => {
            if request.path == "/v1/relay/events" {
                if request.headers.contains_key(ENDPOINT_ROLE_HEADER) {
                    return empty(StatusCode::BAD_REQUEST);
                }
                let Some(generation) = parse_relay_generation_header(&request.headers) else {
                    return empty(StatusCode::BAD_REQUEST);
                };
                let mut script = script.lock().expect("script");
                if let Some(owner) = script.relay_generations.get(&generation)
                    && *owner != peer_identity
                {
                    return empty(StatusCode::CONFLICT);
                }
                script.relay_generations.insert(generation, peer_identity);
                bound_relay_generation = Some(generation);
            } else {
                if request.headers.contains_key(RELAY_GENERATION_HEADER) {
                    return empty(StatusCode::BAD_REQUEST);
                }
                if parse_endpoint_role_header(&request.headers).is_none() {
                    return empty(StatusCode::BAD_REQUEST);
                }
            }
            for marker in markers {
                response = response.header(CONTRACT_HEADER, marker);
            }
        }
        Control::NewWithSessionIds(ids) => {
            response = response.header(CONTRACT_HEADER, CONTRACT);
            session_ids = ids.iter().map(|id| (*id).to_owned()).collect();
        }
    }
    for id in &session_ids {
        response = response.header(SESSION_HEADER, id);
    }
    let (later, snapshots) = mpsc::unbounded_channel();
    let first = {
        let mut script = script.lock().expect("script");
        if session_ids.len() == 1 {
            let admitted_id = session_ids[0].clone();
            script
                .connection_sessions
                .insert(request.connection, admitted_id.clone());
            if let Some(generation) = bound_relay_generation {
                script
                    .connection_generations
                    .insert(request.connection, generation);
                script.latest_relay_sessions.insert(generation, admitted_id);
            }
        }
        script.downlinks.push(later);
        script.snapshot(request.connection)
    };
    let snapshots = futures_util::stream::once(std::future::ready(first)).chain(
        futures_util::stream::unfold(snapshots, |mut snapshots| async move {
            let next = snapshots.recv().await?;
            Some((next, snapshots))
        }),
    );
    let frames = snapshots
        .map(|snapshot| Ok::<_, Infallible>(Frame::data(snapshot)))
        .take_until(async move { end.notified().await });
    response
        .body(StreamBody::new(frames).boxed_unsync())
        .expect("response")
}

/// Records every applied input and accepts them all.
struct Applies(mpsc::UnboundedSender<String>);

impl RoleAdapter for Applies {
    type Input = String;

    fn parse_input(input: &str, _limits: &ManagedSessionLimits) -> Result<String, InputError> {
        Ok(input.to_owned())
    }

    async fn apply(&mut self, input: String) -> Result<(), ApplyError> {
        let _ = self.0.send(input);
        Ok(())
    }
}

/// A running session with everything it applied and reported.
struct Running {
    applied: mpsc::UnboundedReceiver<String>,
    events: mpsc::UnboundedReceiver<ManagedSessionEvent>,
    _stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Running {
    fn start(mut session: ManagedSession) -> Self {
        let (apply, applied) = mpsc::unbounded_channel();
        let (event, events) = mpsc::unbounded_channel();
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            session
                .run(
                    &mut Applies(apply),
                    |next| {
                        let _ = event.send(next);
                        std::future::ready(())
                    },
                    stopped,
                )
                .await
                .ok();
        });
        Self {
            applied,
            events,
            _stop: stop,
            task,
        }
    }

    async fn next_event(&mut self) -> ManagedSessionEvent {
        timeout(STEP, self.events.recv())
            .await
            .expect("an event")
            .expect("session runs")
    }

    /// Require that the first connection ended without a snapshot or an apply.
    async fn is_refused(&mut self, fixture: &Fixture, case: &str) {
        assert!(
            matches!(
                self.next_event().await,
                ManagedSessionEvent::Reconnecting { .. }
            ),
            "{case}: the session must fail before any data"
        );
        assert!(self.applied.try_recv().is_err(), "{case}: applied");
        assert!(fixture.seen(Method::PUT).is_empty(), "{case}: reported");
    }
}

#[tokio::test]
async fn matching_peers_exchange_one_marker_before_data() {
    for role in both_roles() {
        let fixture = Fixture::start(Control::New(vec!["2".to_owned()])).await;
        let mut running = Running::start(fixture.session(role));
        let applied = timeout(STEP, running.applied.recv())
            .await
            .expect("applied");
        assert_eq!(applied.as_deref(), Some("{}"));

        let events = fixture.seen(Method::GET);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].path, role::events_path(role));
        assert!(marked(&events[0].headers), "exactly one marker");
    }
}

#[tokio::test]
async fn core_rejects_a_response_without_exactly_one_matching_marker() {
    let fixture = super::fixtures::json("contract-markers.json");
    assert_eq!(fixture["header"], CONTRACT_HEADER);
    let markers = |case: &str| -> Vec<Vec<String>> {
        serde_json::from_value(fixture[case].clone()).expect("markers")
    };
    for markers in markers("accepted") {
        for role in both_roles() {
            let fixture = Fixture::start(Control::New(markers.clone())).await;
            let mut running = Running::start(fixture.session(role));
            let applied = timeout(STEP, running.applied.recv()).await;
            assert!(applied.expect("applied").is_some(), "{role:?} {markers:?}");
        }
    }
    let rejected = markers("rejected");
    assert!(!rejected.is_empty());
    for markers in rejected {
        for role in both_roles() {
            let case = format!("{role:?} {markers:?}");
            let fixture = Fixture::start(Control::New(markers.clone())).await;
            Running::start(fixture.session(role))
                .is_refused(&fixture, &case)
                .await;
        }
    }
}

#[tokio::test]
async fn a_new_core_refuses_an_old_control_and_never_drops_its_marker() {
    for (case, control) in [
        ("unmarked Control", Control::Old),
        ("marker-1 Control", Control::New(vec!["1".to_owned()])),
    ] {
        for role in both_roles() {
            let fixture = Fixture::start(control.clone()).await;
            let mut running = Running::start(fixture.session(role));
            running
                .is_refused(&fixture, &format!("{role:?} {case}"))
                .await;
            // The retry asks for the same contract again without negotiating or falling back.
            let events = fixture.wait_for(Method::GET, 2).await;
            assert!(events.iter().all(|request| marked(&request.headers)));
            assert!(
                events
                    .iter()
                    .all(|request| request.path == role::events_path(role))
            );
            assert!(running.applied.try_recv().is_err());
            assert!(fixture.seen(Method::PUT).is_empty());
        }
    }
}

#[tokio::test]
async fn the_marker_does_not_replace_the_session_id() {
    for ids in [
        vec![],
        vec!["not-a-session-id"],
        vec![
            "01928f3e-7b6a-7c3d-8e4f-0123456789ab",
            "01928f3e-7b6a-7c3d-8e4f-0123456789ab",
        ],
    ] {
        let case = format!("{ids:?}");
        let fixture = Fixture::start(Control::NewWithSessionIds(ids)).await;
        Running::start(fixture.session(ManagedSessionRole::Endpoint(EndpointSessionRole::Hosting)))
            .is_refused(&fixture, &case)
            .await;
    }
}

#[tokio::test]
async fn reports_stay_on_the_admitted_connection_and_name_its_incarnation() {
    for role in both_roles() {
        let fixture = Fixture::start(Control::New(vec!["2".to_owned()])).await;
        let _running = Running::start(fixture.session(role));
        fixture.wait_for(Method::PUT, 1).await;
        fixture.end_downlinks();
        let reports = timeout(STEP, async {
            loop {
                let reports = fixture.seen(Method::PUT);
                if reports.iter().any(|report| report.connection == 1) {
                    return reports;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the next incarnation reports");
        for report in reports {
            assert_eq!(report.path, role::state_path(role));
            let ids: Vec<_> = report.headers.get_all(SESSION_HEADER).iter().collect();
            assert_eq!(ids, [session_id(report.connection).as_str()]);
            assert!(report.headers.get(CONTRACT_HEADER).is_none());
        }
        let events = fixture.seen(Method::GET);
        assert!(events.iter().all(|request| marked(&request.headers)));
    }
}

#[tokio::test]
async fn control_fixture_rejects_requests_with_missing_duplicate_or_wrong_marker() {
    let fixture = super::fixtures::json("contract-markers.json");
    let rejected: Vec<Vec<String>> =
        serde_json::from_value(fixture["rejected"].clone()).expect("rejected markers");
    let control = Fixture::start(Control::New(vec![CONTRACT.to_owned()])).await;
    let tls_material = tls::load_control_tls_material(
        &SessionMaterial {
            control_hostname: "localhost".to_owned(),
            trust: ControlTrust::CaFile(control.ca_path.clone()),
            identity: ControlRoleIdentityMaterial {
                role: IdentityRole::Endpoint,
                key_path: control.key_path.clone(),
            },
        },
        None,
    )
    .expect("tls material");

    for role in both_roles() {
        for values in &rejected {
            let tcp = tokio::net::TcpStream::connect(("localhost", control.address.port()))
                .await
                .expect("tcp");
            let server_name = rustls::pki_types::ServerName::try_from("localhost")
                .expect("server name")
                .to_owned();
            let tls = tokio_rustls::TlsConnector::from(tls_material.client_config.clone())
                .connect(server_name, tcp)
                .await
                .expect("tls");
            let (mut sender, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                    .await
                    .expect("h2");
            let driver = tokio::spawn(conn);
            let mut request = Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "https://localhost:{}{}",
                    control.address.port(),
                    role::events_path(role)
                ))
                .header(http::header::ACCEPT, "text/event-stream");
            for value in values {
                request = request.header(CONTRACT_HEADER, value);
            }
            let response = sender
                .send_request(
                    request
                        .body(http_body_util::Full::new(Bytes::new()))
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "{role:?} {values:?}"
            );
            assert!(
                response.headers().get(SESSION_HEADER).is_none(),
                "{role:?} {values:?}: must not allocate a session ID"
            );
            let body = response
                .into_body()
                .collect()
                .await
                .expect("body")
                .to_bytes();
            assert!(body.is_empty(), "{role:?} {values:?}: must stream no data");
            driver.abort();
        }
    }
}

#[tokio::test]
async fn ambiguous_server_error_fails_session_without_applying_or_reporting() {
    for status in [StatusCode::BAD_REQUEST, StatusCode::INTERNAL_SERVER_ERROR] {
        for role in both_roles() {
            let fixture = Fixture::start(Control::Status(status)).await;
            Running::start(fixture.session(role))
                .is_refused(&fixture, &format!("{role:?} {status}"))
                .await;
            let events = fixture.seen(Method::GET);
            assert!(events.iter().all(|request| marked(&request.headers)));
        }
    }
}

async fn open_raw_h2(
    control: &Fixture,
    key_path: &std::path::Path,
    role: IdentityRole,
) -> (
    hyper::client::conn::http2::SendRequest<http_body_util::Full<Bytes>>,
    tokio::task::JoinHandle<Result<(), hyper::Error>>,
) {
    let tls_material = tls::load_control_tls_material(
        &SessionMaterial {
            control_hostname: "localhost".to_owned(),
            trust: ControlTrust::CaFile(control.ca_path.clone()),
            identity: ControlRoleIdentityMaterial {
                role,
                key_path: key_path.to_path_buf(),
            },
        },
        None,
    )
    .expect("tls material");
    let tcp = tokio::net::TcpStream::connect(("localhost", control.address.port()))
        .await
        .expect("tcp");
    let server_name = rustls::pki_types::ServerName::try_from("localhost")
        .expect("server name")
        .to_owned();
    let tls = tokio_rustls::TlsConnector::from(tls_material.client_config)
        .connect(server_name, tcp)
        .await
        .expect("tls");
    let (sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .expect("h2");
    (sender, tokio::spawn(conn))
}

#[tokio::test]
async fn relay_events_open_binds_generation_before_first_snapshot_and_keeps_it_distinct() {
    let generation = RelayRuntimeGeneration::generate();
    let generation_text = generation.to_string();
    let fixture = Fixture::speaking().await;
    let _running = Running::start(fixture.session(ManagedSessionRole::Relay(generation)));

    let first_put = fixture.wait_for(Method::PUT, 1).await;
    let first_events = fixture.seen(Method::GET);
    assert_eq!(first_events.len(), 1);
    let generation_headers: Vec<_> = first_events[0]
        .headers
        .get_all(RELAY_GENERATION_HEADER)
        .iter()
        .collect();
    assert_eq!(generation_headers, [generation_text.as_str()]);
    assert!(marked(&first_events[0].headers));
    assert!(
        first_put[0].headers.get(RELAY_GENERATION_HEADER).is_none(),
        "state PUTs carry session ID and body generation, not the stream-open generation header"
    );
    assert!(first_put[0].headers.get(CONTRACT_HEADER).is_none());
    let first_session_id = first_put[0].session_id().expect("session ID").to_owned();
    assert_ne!(
        first_session_id, generation_text,
        "session incarnation must stay distinct from Relay runtime generation"
    );

    // Reconnect within the same ManagedSession sends the exact same Relay generation
    // and receives a fresh session incarnation.
    fixture.end_downlinks();
    let reports = fixture.wait_for(Method::PUT, 2).await;
    let events = fixture.seen(Method::GET);
    assert_eq!(events.len(), 2);
    for event in &events {
        let values: Vec<_> = event
            .headers
            .get_all(RELAY_GENERATION_HEADER)
            .iter()
            .collect();
        assert_eq!(values, [generation_text.as_str()]);
    }
    let second_session_id = reports[1].session_id().expect("second session ID");
    assert_ne!(second_session_id, first_session_id);
    assert_ne!(second_session_id, generation_text);

    // Endpoint events must never carry runewarp-relay-generation.
    let endpoint_fixture = Fixture::speaking().await;
    let _endpoint = Running::start(
        endpoint_fixture.session(ManagedSessionRole::Endpoint(EndpointSessionRole::Hosting)),
    );
    endpoint_fixture.wait_for(Method::PUT, 1).await;
    let endpoint_events = endpoint_fixture.seen(Method::GET);
    assert!(
        endpoint_events
            .iter()
            .all(|event| event.headers.get(RELAY_GENERATION_HEADER).is_none()),
        "Endpoint events must not send runewarp-relay-generation"
    );
}

#[tokio::test]
async fn control_fixture_rejects_missing_invalid_and_conflicting_relay_generation_at_stream_open() {
    let fixture_json = super::fixtures::json("relay-generation-headers.json");
    assert_eq!(fixture_json["header"], RELAY_GENERATION_HEADER);
    let accepted: Vec<Vec<String>> =
        serde_json::from_value(fixture_json["accepted"].clone()).expect("accepted");
    let rejected: Vec<Vec<String>> =
        serde_json::from_value(fixture_json["rejected"].clone()).expect("rejected");
    assert!(!accepted.is_empty());
    assert!(!rejected.is_empty());

    let control = Fixture::speaking().await;

    // Missing and invalid headers are rejected with 400 before session allocation or snapshot.
    for values in &rejected {
        let (mut sender, driver) =
            open_raw_h2(&control, &control.key_path, IdentityRole::Relay).await;
        let mut request = Request::builder()
            .method(Method::GET)
            .uri(format!(
                "https://localhost:{}/v1/relay/events",
                control.address.port()
            ))
            .header(http::header::ACCEPT, "text/event-stream")
            .header(CONTRACT_HEADER, CONTRACT);
        for value in values {
            request = request.header(RELAY_GENERATION_HEADER, value);
        }
        let response = sender
            .send_request(
                request
                    .body(http_body_util::Full::new(Bytes::new()))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{values:?}");
        assert!(
            response.headers().get(SESSION_HEADER).is_none(),
            "{values:?}: must not allocate a session ID"
        );
        let body = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        assert!(body.is_empty(), "{values:?}: must stream no data");
        driver.abort();
    }

    // Accepted canonical UUIDv7 binds the generation to the first Relay identity.
    for values in &accepted {
        let (mut sender, driver) =
            open_raw_h2(&control, &control.key_path, IdentityRole::Relay).await;
        let mut request = Request::builder()
            .method(Method::GET)
            .uri(format!(
                "https://localhost:{}/v1/relay/events",
                control.address.port()
            ))
            .header(http::header::ACCEPT, "text/event-stream")
            .header(CONTRACT_HEADER, CONTRACT);
        for value in values {
            request = request.header(RELAY_GENERATION_HEADER, value);
        }
        let response = sender
            .send_request(
                request
                    .body(http_body_util::Full::new(Bytes::new()))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK, "{values:?}");
        let session = response
            .headers()
            .get(SESSION_HEADER)
            .and_then(|v| v.to_str().ok())
            .expect("admitted session ID");
        assert_ne!(session, values[0].as_str());
        driver.abort();

        // A second Relay identity claiming that same generation conflicts (409) before session allocation.
        let (mut second_sender, second_driver) =
            open_raw_h2(&control, &control.second_key_path, IdentityRole::Relay).await;
        let conflict = second_sender
            .send_request(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "https://localhost:{}/v1/relay/events",
                        control.address.port()
                    ))
                    .header(http::header::ACCEPT, "text/event-stream")
                    .header(CONTRACT_HEADER, CONTRACT)
                    .header(RELAY_GENERATION_HEADER, &values[0])
                    .body(http_body_util::Full::new(Bytes::new()))
                    .expect("request"),
            )
            .await
            .expect("conflict response");
        assert_eq!(conflict.status(), StatusCode::CONFLICT, "{values:?}");
        assert!(
            conflict.headers().get(SESSION_HEADER).is_none(),
            "conflicting generation must not allocate a session ID"
        );
        let body = conflict
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        assert!(
            body.is_empty(),
            "conflicting generation must stream no data"
        );
        second_driver.abort();
    }
}

#[tokio::test]
async fn control_fixture_rejects_superseded_session_reports_without_disturbing_active_session() {
    let generation = RelayRuntimeGeneration::generate();
    let generation_text = generation.to_string();
    let control = Fixture::speaking().await;

    // Session 1 opens and reports successfully.
    let (mut sender1, driver1) =
        open_raw_h2(&control, &control.key_path, IdentityRole::Relay).await;
    let resp1 = sender1
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "https://localhost:{}/v1/relay/events",
                    control.address.port()
                ))
                .header(http::header::ACCEPT, "text/event-stream")
                .header(CONTRACT_HEADER, CONTRACT)
                .header(RELAY_GENERATION_HEADER, &generation_text)
                .body(http_body_util::Full::new(Bytes::new()))
                .expect("request"),
        )
        .await
        .expect("resp1");
    assert_eq!(resp1.status(), StatusCode::OK);
    let session1 = resp1
        .headers()
        .get(SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .expect("session1")
        .to_owned();

    // Session 2 reconnects with the same Relay generation, superseding session 1.
    let (mut sender2, driver2) =
        open_raw_h2(&control, &control.key_path, IdentityRole::Relay).await;
    let resp2 = sender2
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "https://localhost:{}/v1/relay/events",
                    control.address.port()
                ))
                .header(http::header::ACCEPT, "text/event-stream")
                .header(CONTRACT_HEADER, CONTRACT)
                .header(RELAY_GENERATION_HEADER, &generation_text)
                .body(http_body_util::Full::new(Bytes::new()))
                .expect("request"),
        )
        .await
        .expect("resp2");
    assert_eq!(resp2.status(), StatusCode::OK);
    let session2 = resp2
        .headers()
        .get(SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .expect("session2")
        .to_owned();
    assert_ne!(session1, session2);

    // A late state PUT from superseded session 1 receives 409 Conflict with empty body.
    let stale_put = sender1
        .send_request(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("https://localhost:{}/v1/relay/state", control.address.port()))
                .header(http::header::CONTENT_TYPE, "application/json")
                .header(SESSION_HEADER, &session1)
                .body(http_body_util::Full::new(Bytes::from(format!(
                    r#"{{"revision":"rev-0","generation":"{generation_text}","draining":false,"tunnels":{{}},"visitors":0}}"#
                ))))
                .expect("stale put"),
        )
        .await
        .expect("stale response");
    assert_eq!(stale_put.status(), StatusCode::CONFLICT);
    let stale_body = stale_put
        .into_body()
        .collect()
        .await
        .expect("stale body")
        .to_bytes();
    assert!(stale_body.is_empty());

    // Session 2 remains active and its state PUT succeeds with 204.
    let active_put = sender2
        .send_request(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("https://localhost:{}/v1/relay/state", control.address.port()))
                .header(http::header::CONTENT_TYPE, "application/json")
                .header(SESSION_HEADER, &session2)
                .body(http_body_util::Full::new(Bytes::from(format!(
                    r#"{{"revision":"rev-1","generation":"{generation_text}","draining":false,"tunnels":{{}},"visitors":0}}"#
                ))))
                .expect("active put"),
        )
        .await
        .expect("active response");
    assert_eq!(active_put.status(), StatusCode::NO_CONTENT);

    driver1.abort();
    driver2.abort();
}

#[tokio::test]
async fn endpoint_events_open_declares_hosting_or_caller_and_omits_it_elsewhere() {
    for (endpoint_role, expected_value) in [
        (EndpointSessionRole::Hosting, "hosting"),
        (EndpointSessionRole::Caller, "caller"),
    ] {
        let fixture = Fixture::speaking().await;
        let _running = Running::start(fixture.session(ManagedSessionRole::Endpoint(endpoint_role)));

        let puts = fixture.wait_for(Method::PUT, 1).await;
        let events = fixture.seen(Method::GET);
        assert_eq!(events.len(), 1);
        let role_headers: Vec<_> = events[0]
            .headers
            .get_all(ENDPOINT_ROLE_HEADER)
            .iter()
            .collect();
        assert_eq!(role_headers, [expected_value]);
        assert!(marked(&events[0].headers));
        assert!(events[0].headers.get(RELAY_GENERATION_HEADER).is_none());
        assert!(
            puts[0].headers.get(ENDPOINT_ROLE_HEADER).is_none(),
            "state PUTs must not carry runewarp-endpoint-role"
        );
        assert!(puts[0].headers.get(CONTRACT_HEADER).is_none());
    }

    // Relay events must never carry runewarp-endpoint-role.
    let relay_fixture = Fixture::speaking().await;
    let _relay = Running::start(
        relay_fixture.session(ManagedSessionRole::Relay(RelayRuntimeGeneration::generate())),
    );
    let relay_puts = relay_fixture.wait_for(Method::PUT, 1).await;
    let relay_events = relay_fixture.seen(Method::GET);
    assert!(
        relay_events
            .iter()
            .all(|event| event.headers.get(ENDPOINT_ROLE_HEADER).is_none()),
        "Relay events must not send runewarp-endpoint-role"
    );
    assert!(relay_puts[0].headers.get(ENDPOINT_ROLE_HEADER).is_none());
}

#[tokio::test]
async fn control_fixture_rejects_missing_and_invalid_endpoint_role_at_stream_open() {
    let fixture_json = super::fixtures::json("endpoint-role-headers.json");
    assert_eq!(fixture_json["header"], ENDPOINT_ROLE_HEADER);
    let accepted: Vec<Vec<String>> =
        serde_json::from_value(fixture_json["accepted"].clone()).expect("accepted");
    let rejected: Vec<Vec<String>> =
        serde_json::from_value(fixture_json["rejected"].clone()).expect("rejected");
    assert_eq!(accepted, vec![vec!["hosting"], vec!["caller"]]);
    assert!(!rejected.is_empty());

    let control = Fixture::speaking().await;

    for values in &rejected {
        let (mut sender, driver) =
            open_raw_h2(&control, &control.key_path, IdentityRole::Endpoint).await;
        let mut request = Request::builder()
            .method(Method::GET)
            .uri(format!(
                "https://localhost:{}/v1/endpoint/events",
                control.address.port()
            ))
            .header(http::header::ACCEPT, "text/event-stream")
            .header(CONTRACT_HEADER, CONTRACT);
        for value in values {
            request = request.header(ENDPOINT_ROLE_HEADER, value);
        }
        let response = sender
            .send_request(
                request
                    .body(http_body_util::Full::new(Bytes::new()))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{values:?}");
        assert!(
            response.headers().get(SESSION_HEADER).is_none(),
            "{values:?}: must not allocate a session ID"
        );
        let body = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        assert!(body.is_empty(), "{values:?}: must stream no data");
        driver.abort();
    }

    for values in &accepted {
        let (mut sender, driver) =
            open_raw_h2(&control, &control.key_path, IdentityRole::Endpoint).await;
        let mut request = Request::builder()
            .method(Method::GET)
            .uri(format!(
                "https://localhost:{}/v1/endpoint/events",
                control.address.port()
            ))
            .header(http::header::ACCEPT, "text/event-stream")
            .header(CONTRACT_HEADER, CONTRACT);
        for value in values {
            request = request.header(ENDPOINT_ROLE_HEADER, value);
        }
        let response = sender
            .send_request(
                request
                    .body(http_body_util::Full::new(Bytes::new()))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK, "{values:?}");
        assert!(response.headers().get(SESSION_HEADER).is_some());
        driver.abort();
    }
}

#[tokio::test]
async fn hosting_409_conflict_exits_after_bounded_retries_and_keeps_relay_and_caller_retrying() {
    let limits = ManagedSessionLimits {
        max_hosting_conflict_attempts: 2,
        ..ManagedSessionLimits::default()
    };

    // Hosting session exits after 2 consecutive 409 attempts with 1 reconnect wait between them.
    let hosting_fixture = Fixture::start(Control::Status(StatusCode::CONFLICT)).await;
    let mut hosting_session = hosting_fixture.session_with_limits(
        ManagedSessionRole::Endpoint(EndpointSessionRole::Hosting),
        limits,
    );
    let (apply_tx, _apply_rx) = mpsc::unbounded_channel();
    let mut observed = Vec::new();
    let error = timeout(
        STEP,
        hosting_session.run(
            &mut Applies(apply_tx),
            |event| {
                observed.push(event);
                std::future::ready(())
            },
            std::future::pending::<()>(),
        ),
    )
    .await
    .expect("hosting session exits within bound")
    .expect_err("hosting session must exit with HostingSlotOccupied");
    assert_eq!(
        error,
        ManagedSessionRunError::HostingSlotOccupied { attempts: 2 }
    );
    assert_eq!(observed.len(), 1);
    assert!(matches!(
        observed[0],
        ManagedSessionEvent::Reconnecting { .. }
    ));
    let hosting_gets = hosting_fixture.seen(Method::GET);
    assert_eq!(hosting_gets.len(), 2);
    assert!(
        hosting_gets
            .iter()
            .all(|req| req.headers.get(ENDPOINT_ROLE_HEADER)
                == Some(&http::HeaderValue::from_static("hosting")))
    );

    // Caller and Relay sessions keep retrying past the hosting conflict bound.
    for role in [
        ManagedSessionRole::Endpoint(EndpointSessionRole::Caller),
        ManagedSessionRole::Relay(RelayRuntimeGeneration::generate()),
    ] {
        let fixture = Fixture::start(Control::Status(StatusCode::CONFLICT)).await;
        let mut running = Running::start(fixture.session_with_limits(role, limits));
        for attempt in 0..3 {
            let event = running.next_event().await;
            assert!(
                matches!(event, ManagedSessionEvent::Reconnecting { .. }),
                "{role:?} attempt {attempt}: {event:?}"
            );
        }
        assert!(fixture.seen(Method::GET).len() >= 3);
    }
}

#[tokio::test]
async fn hosting_409_consecutive_counter_resets_after_session_admission() {
    let sequence = Arc::new(Mutex::new(std::collections::VecDeque::from([
        Some(StatusCode::CONFLICT),
        None,
        Some(StatusCode::CONFLICT),
        Some(StatusCode::CONFLICT),
    ])));
    let fixture = Fixture::start(Control::StatusSequence(sequence)).await;
    let limits = ManagedSessionLimits {
        max_hosting_conflict_attempts: 2,
        ..ManagedSessionLimits::default()
    };
    let mut session = fixture.session_with_limits(
        ManagedSessionRole::Endpoint(EndpointSessionRole::Hosting),
        limits,
    );
    let (apply_tx, _apply_rx) = mpsc::unbounded_channel();
    let end_downlinks = fixture.end_downlinks.clone();
    let error = timeout(
        STEP,
        session.run(
            &mut Applies(apply_tx),
            |event| {
                let end_downlinks = end_downlinks.clone();
                async move {
                    if matches!(event, ManagedSessionEvent::Applied { .. }) {
                        // Drop the admitted session so subsequent 409s start a fresh streak.
                        end_downlinks.notify_waiters();
                    }
                }
            },
            std::future::pending::<()>(),
        ),
    )
    .await
    .expect("hosting session exits after second conflict streak")
    .expect_err("hosting session must exit with HostingSlotOccupied");
    assert_eq!(
        error,
        ManagedSessionRunError::HostingSlotOccupied { attempts: 2 }
    );
    assert_eq!(
        fixture.seen(Method::GET).len(),
        4,
        "1st 409 + 1 admitted session + 2 consecutive 409s after reconnect"
    );
}

#[tokio::test]
async fn hosting_409_conflict_budget_does_not_reset_on_pre_admission_errors() {
    let sequence = Arc::new(Mutex::new(std::collections::VecDeque::from([
        Some(StatusCode::CONFLICT),
        Some(StatusCode::SERVICE_UNAVAILABLE),
        Some(StatusCode::CONFLICT),
    ])));
    let fixture = Fixture::start(Control::StatusSequence(sequence)).await;
    let limits = ManagedSessionLimits {
        max_hosting_conflict_attempts: 2,
        ..ManagedSessionLimits::default()
    };
    let mut session = fixture.session_with_limits(
        ManagedSessionRole::Endpoint(EndpointSessionRole::Hosting),
        limits,
    );
    let (apply_tx, _apply_rx) = mpsc::unbounded_channel();
    let error = timeout(
        STEP,
        session.run(
            &mut Applies(apply_tx),
            |_| std::future::ready(()),
            std::future::pending::<()>(),
        ),
    )
    .await
    .expect("hosting session exits after second 409 despite intervening 503")
    .expect_err("hosting session must exit with HostingSlotOccupied");
    assert_eq!(
        error,
        ManagedSessionRunError::HostingSlotOccupied { attempts: 2 }
    );
    assert_eq!(
        fixture.seen(Method::GET).len(),
        3,
        "409 -> 503 -> 409 must not reset the hosting conflict budget before admission"
    );
}
