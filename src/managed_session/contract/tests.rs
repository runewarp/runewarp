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
const CONTRACT: &str = "1";
const BOTH_ROLES: [ManagedSessionRole; 2] =
    [ManagedSessionRole::Endpoint, ManagedSessionRole::Relay];

/// How a Control stand-in treats the contract.
#[derive(Clone)]
enum Control {
    /// Requires the marker and answers with these response markers.
    New(Vec<&'static str>),
    /// Requires the marker and answers with it, but with these session IDs.
    NewWithSessionIds(Vec<&'static str>),
    /// Knows no marker: it ignores one in the request and answers without.
    Old,
}

#[derive(Clone, Debug)]
struct Seen {
    /// Which accepted connection carried the request.
    connection: usize,
    method: Method,
    path: String,
    headers: HeaderMap,
}

struct Fixture {
    address: ControlAddress,
    key_path: PathBuf,
    ca_path: PathBuf,
    seen: Arc<Mutex<Vec<Seen>>>,
    /// Ends every open downlink.
    end_downlinks: Arc<Notify>,
    accepting: tokio::task::JoinHandle<()>,
    _directory: tempfile::TempDir,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

impl Fixture {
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
        let accepting = tokio::spawn({
            let (seen, end_downlinks) = (seen.clone(), end_downlinks.clone());
            async move {
                let connections = AtomicUsize::new(0);
                let mut serving = tokio::task::JoinSet::new();
                while let Ok((tcp, _)) = listener.accept().await {
                    let connection = connections.fetch_add(1, Ordering::SeqCst);
                    let (acceptor, control, seen, end) = (
                        acceptor.clone(),
                        control.clone(),
                        seen.clone(),
                        end_downlinks.clone(),
                    );
                    serving.spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let service = service_fn(move |request: Request<Incoming>| {
                            let (parts, _) = request.into_parts();
                            let request = Seen {
                                connection,
                                method: parts.method,
                                path: parts.uri.path().to_owned(),
                                headers: parts.headers,
                            };
                            seen.lock().expect("seen").push(request.clone());
                            let response = respond(&control, &request, end.clone());
                            async move { Ok::<_, Infallible>(response) }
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
            accepting,
            _directory: directory,
        }
    }

    fn session(&self, role: ManagedSessionRole) -> ManagedSession {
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
fn respond(control: &Control, request: &Seen, end: Arc<Notify>) -> Response<Body> {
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
        _ if !marked(&request.headers) => return empty(StatusCode::BAD_REQUEST),
        Control::New(markers) => {
            for marker in markers {
                response = response.header(CONTRACT_HEADER, *marker);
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
    let snapshot = format!(
        "event: snapshot\ndata: {{\"revision\":\"rev-{}\",\"input\":{{}}}}\n\n",
        request.connection
    );
    let first = futures_util::stream::once(async move {
        Ok::<_, Infallible>(Frame::data(Bytes::from(snapshot)))
    });
    let held_open = futures_util::stream::once(async move { end.notified().await })
        .filter_map(|()| std::future::ready(None));
    response
        .body(StreamBody::new(first.chain(held_open)).boxed_unsync())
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
        let fixture = Fixture::start(Control::New(vec!["1"])).await;
        let mut running = Running::start(fixture.session(role).with_contract());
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
    for markers in [
        vec![],
        vec!["2"],
        vec!["1", "1"],
        vec!["1", "2"],
        vec!["2", "1"],
        vec!["1, 1"],
        vec!["1,2"],
        vec!["01"],
        vec![""],
    ] {
        for role in BOTH_ROLES {
            let case = format!("{role:?} {markers:?}");
            let fixture = Fixture::start(Control::New(markers.clone())).await;
            Running::start(fixture.session(role).with_contract())
                .is_refused(&fixture, &case)
                .await;
        }
    }
}

#[tokio::test]
async fn a_new_core_refuses_an_old_control_and_never_drops_its_marker() {
    for role in BOTH_ROLES {
        let fixture = Fixture::start(Control::Old).await;
        let mut running = Running::start(fixture.session(role).with_contract());
        running.is_refused(&fixture, "old Control").await;
        // The retry asks for the same contract again.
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

#[tokio::test]
async fn an_old_core_is_refused_by_a_new_control() {
    for role in BOTH_ROLES {
        let fixture = Fixture::start(Control::New(vec!["1"])).await;
        // The session as it ships today.
        Running::start(fixture.session(role))
            .is_refused(&fixture, "old Core")
            .await;
        assert!(
            fixture.seen(Method::GET)[0]
                .headers
                .get(CONTRACT_HEADER)
                .is_none()
        );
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
        Running::start(
            fixture
                .session(ManagedSessionRole::Endpoint)
                .with_contract(),
        )
        .is_refused(&fixture, &case)
        .await;
    }
}

#[tokio::test]
async fn reports_stay_on_the_admitted_connection_and_name_its_incarnation() {
    for role in BOTH_ROLES {
        let fixture = Fixture::start(Control::New(vec!["1"])).await;
        let _running = Running::start(fixture.session(role).with_contract());
        fixture.wait_for(Method::PUT, 1).await;
        fixture.end_downlinks.notify_waiters();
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
