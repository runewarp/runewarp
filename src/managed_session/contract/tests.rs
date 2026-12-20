//! Managed sessions against a Control stand-in over mutually authenticated HTTP/2.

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
use crate::{ControlAddress, ControlTrust, GeneratedEndpointIdentity, IdentityRole};

const STEP: Duration = Duration::from_secs(10);
const SESSION_HEADER: &str = "runewarp-session-id";
// Spelled out here, so a change to what goes on the wire fails these tests.
const CONTRACT_HEADER: &str = "runewarp-contract";
const CONTRACT: &str = "2";
const BOTH_ROLES: [ManagedSessionRole; 2] =
    [ManagedSessionRole::Endpoint, ManagedSessionRole::Relay];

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
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("Control certificate");
        let directory = tempfile::tempdir().expect("directory");
        let key_path = directory.path().join("identity.key");
        let ca_path = directory.path().join("ca.pem");
        std::fs::write(&ca_path, certified.cert.pem()).expect("CA file");
        std::fs::write(&key_path, &key.private_key_pem).expect("key file");

        let mut tls = crate::quic::pinned_endpoint_auth_tls_crypto(
            vec![CertificateDer::from(certified.cert)],
            PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()).into(),
            Arc::new(
                crate::quic::StaticEndpointIdentityAdmission::from_identities(&[
                    key.endpoint_identity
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
                        let service = service_fn(move |request: Request<Incoming>| {
                            let (control, seen, end, script, mut holding) = (
                                control.clone(),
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
                                let response = respond(&control, &request, end, &script);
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
        ManagedSession::new(
            self.address.clone(),
            role,
            SessionMaterial {
                control_hostname: "localhost".to_owned(),
                trust: ControlTrust::CaFile(self.ca_path.clone()),
                identity: ControlRoleIdentityMaterial {
                    role: match role {
                        ManagedSessionRole::Relay => IdentityRole::Relay,
                        ManagedSessionRole::Endpoint => IdentityRole::Endpoint,
                    },
                    key_path: self.key_path.clone(),
                },
            },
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

type Body = UnsyncBoxBody<Bytes, Infallible>;

/// Every downlink delivers a valid snapshot at once, so only the contract can hold it back.
fn respond(
    control: &Control,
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
        return empty(StatusCode::NO_CONTENT);
    }
    let mut response = Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_TYPE, "text/event-stream");
    let mut session_ids = vec![session_id(request.connection)];
    match control {
        Control::Old => {}
        Control::Status(status) => return empty(*status),
        _ if !marked(&request.headers) => return empty(StatusCode::BAD_REQUEST),
        Control::New(markers) => {
            for marker in markers {
                response = response.header(CONTRACT_HEADER, marker);
            }
        }
        Control::NewWithSessionIds(ids) => {
            response = response.header(CONTRACT_HEADER, CONTRACT);
            session_ids = ids.iter().map(|id| (*id).to_owned()).collect();
        }
    }
    for id in session_ids {
        response = response.header(SESSION_HEADER, id);
    }
    let (later, snapshots) = mpsc::unbounded_channel();
    let first = {
        let mut script = script.lock().expect("script");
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
    for role in BOTH_ROLES {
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
        for role in BOTH_ROLES {
            let fixture = Fixture::start(Control::New(markers.clone())).await;
            let mut running = Running::start(fixture.session(role));
            let applied = timeout(STEP, running.applied.recv()).await;
            assert!(applied.expect("applied").is_some(), "{role:?} {markers:?}");
        }
    }
    let rejected = markers("rejected");
    assert!(!rejected.is_empty());
    for markers in rejected {
        for role in BOTH_ROLES {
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
        for role in BOTH_ROLES {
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
        Running::start(fixture.session(ManagedSessionRole::Endpoint))
            .is_refused(&fixture, &case)
            .await;
    }
}

#[tokio::test]
async fn reports_stay_on_the_admitted_connection_and_name_its_incarnation() {
    for role in BOTH_ROLES {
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

#[test]
fn contract_marker_fixture_classifies_every_accepted_and_rejected_header_set() {
    let fixture = super::fixtures::json("contract-markers.json");
    assert_eq!(fixture["header"], CONTRACT_HEADER);
    let cases = |case: &str| -> Vec<Vec<String>> {
        serde_json::from_value(fixture[case].clone()).expect("markers")
    };
    let build_headers = |values: &[String]| {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(
                super::CONTRACT_HEADER,
                http::HeaderValue::from_str(value).expect("header value"),
            );
        }
        headers
    };

    for values in cases("accepted") {
        let headers = build_headers(&values);
        assert_eq!(super::validate(&headers), Ok(()), "{values:?}");
    }

    let rejected = cases("rejected");
    assert!(!rejected.is_empty());
    for values in rejected {
        let headers = build_headers(&values);
        let expected = match values.len() {
            0 => super::ContractMarkerError::Missing,
            1 => super::ContractMarkerError::Incompatible,
            _ => super::ContractMarkerError::Duplicate,
        };
        assert_eq!(super::validate(&headers), Err(expected), "{values:?}");
    }
}

#[tokio::test]
async fn control_fixture_rejects_requests_with_missing_duplicate_or_wrong_marker() {
    let fixture = super::fixtures::json("contract-markers.json");
    let rejected: Vec<Vec<String>> =
        serde_json::from_value(fixture["rejected"].clone()).expect("rejected markers");
    let control = Fixture::start(Control::New(vec![CONTRACT.to_owned()])).await;
    let tls_material = tls::load_control_tls_material(&SessionMaterial {
        control_hostname: "localhost".to_owned(),
        trust: ControlTrust::CaFile(control.ca_path.clone()),
        identity: ControlRoleIdentityMaterial {
            role: IdentityRole::Endpoint,
            key_path: control.key_path.clone(),
        },
    })
    .expect("tls material");

    for role in BOTH_ROLES {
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

#[test]
fn confirmed_contract_incompatibility_diagnostics_are_distinct_from_ambiguous_errors() {
    use super::super::connection::ConnectionError;

    for (reason, label) in [
        (super::ContractMarkerError::Missing, "missing header"),
        (super::ContractMarkerError::Duplicate, "duplicate header"),
        (super::ContractMarkerError::Incompatible, "mismatched value"),
    ] {
        let message = ConnectionError::ContractRejected(reason).to_string();
        assert!(
            message.contains("incompatible Control contract")
                && message.contains("runewarp-contract: 2")
                && message.contains(label),
            "unexpected diagnostic for {reason:?}: {message}"
        );
    }

    let ambiguous = ConnectionError::SseRejected.to_string();
    assert!(
        ambiguous.contains("control SSE response was not status 200 event-stream"),
        "unexpected ambiguous SSE diagnostic: {ambiguous}"
    );
    assert!(
        !ambiguous.contains("incompatible Control contract"),
        "ambiguous SSE error must not claim confirmed incompatibility: {ambiguous}"
    );
}

#[tokio::test]
async fn ambiguous_server_error_fails_session_without_applying_or_reporting() {
    for status in [StatusCode::BAD_REQUEST, StatusCode::INTERNAL_SERVER_ERROR] {
        for role in BOTH_ROLES {
            let fixture = Fixture::start(Control::Status(status)).await;
            Running::start(fixture.session(role))
                .is_refused(&fixture, &format!("{role:?} {status}"))
                .await;
            let events = fixture.seen(Method::GET);
            assert!(events.iter().all(|request| marked(&request.headers)));
        }
    }
}
