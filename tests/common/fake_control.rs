//! A Control server for black-box tests: one fixed snapshot per identity key, role-aware
//! hosting-slot enforcement, and every state document it was sent.

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_util::StreamExt as _;
use http::{Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::{BodyExt as _, Empty, StreamBody, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use runewarp::EndpointIdentity;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::{Notify, broadcast};
use tokio_rustls::TlsAcceptor;

use super::{CONTROL_ALPN_H2, ControlMtlsMaterial, PinnedSpkiAdmission};

/// A state document and the session that sent it.
#[derive(Clone, Debug)]
pub struct Report {
    pub identity: EndpointIdentity,
    pub session: String,
    pub state: Value,
    pub raw_body: String,
}

struct ControlState {
    inputs: Mutex<HashMap<EndpointIdentity, (String, String)>>,
    reports: Mutex<Vec<Report>>,
    hosting_slots: Mutex<HashMap<EndpointIdentity, String>>,
    active_sessions: Mutex<HashSet<String>>,
    hosting_conflicts: AtomicUsize,
    reject_connects: std::sync::atomic::AtomicBool,
    republish: broadcast::Sender<()>,
    end_downlinks: Notify,
}

impl ControlState {
    fn new(inputs: HashMap<EndpointIdentity, (String, String)>) -> Self {
        let (republish, _) = broadcast::channel(16);
        Self {
            inputs: Mutex::new(inputs),
            reports: Mutex::default(),
            hosting_slots: Mutex::default(),
            active_sessions: Mutex::default(),
            hosting_conflicts: AtomicUsize::default(),
            reject_connects: std::sync::atomic::AtomicBool::new(false),
            republish,
            end_downlinks: Notify::new(),
        }
    }

    fn snapshot_bytes(&self, identity: &EndpointIdentity) -> Bytes {
        let (revision, input) = self.inputs.lock().unwrap()[identity].clone();
        Bytes::from(format!(
            "event: snapshot\ndata: {{\"revision\":\"{revision}\",\"input\":{input}}}\n\n"
        ))
    }
}

struct SessionGuard {
    state: Arc<ControlState>,
    identity: EndpointIdentity,
    session: String,
    is_hosting: bool,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.state
            .active_sessions
            .lock()
            .unwrap()
            .remove(&self.session);
        if self.is_hosting {
            let mut slots = self.state.hosting_slots.lock().unwrap();
            if slots.get(&self.identity).map(String::as_str) == Some(self.session.as_str()) {
                slots.remove(&self.identity);
            }
        }
    }
}

struct GuardedStream<S> {
    inner: Pin<Box<S>>,
    _guard: Option<SessionGuard>,
}

impl<S> futures_util::Stream for GuardedStream<S>
where
    S: futures_util::Stream<Item = Result<Frame<Bytes>, Infallible>>,
{
    type Item = Result<Frame<Bytes>, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let poll = self.inner.as_mut().poll_next(cx);
        if matches!(poll, Poll::Ready(None)) {
            self._guard = None;
        }
        poll
    }
}

pub struct FakeControl {
    pub port: u16,
    state: Arc<ControlState>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeControl {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeControl {
    /// Serve `inputs`: for each private key PEM, the input of its one revision.
    pub async fn start(material: &ControlMtlsMaterial, inputs: &[(&str, Value)]) -> Self {
        let keys: Vec<&str> = inputs.iter().map(|(key, _)| *key).collect();
        let certificates = CertificateDer::pem_slice_iter(material.control_cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let mut tls = rustls::ServerConfig::builder()
            .with_client_cert_verifier(PinnedSpkiAdmission::for_keys(&keys).verifier())
            .with_single_cert(
                certificates,
                PrivateKeyDer::from_pem_slice(material.control_key_pem.as_bytes()).unwrap(),
            )
            .unwrap();
        tls.alpn_protocols = vec![CONTROL_ALPN_H2.to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let inputs: HashMap<EndpointIdentity, (String, String)> = inputs
            .iter()
            .map(|(key, input)| {
                let key = runewarp::IdentityKey::from_pem(key).unwrap();
                (
                    key.endpoint_identity(),
                    ("rev-1".to_owned(), input.to_string()),
                )
            })
            .collect();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(ControlState::new(inputs));
        let shared = state.clone();
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let state = shared.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let certificate = tls.get_ref().1.peer_certificates().unwrap()[0].clone();
                    let identity =
                        runewarp::endpoint_identity_from_certificate_der(certificate.as_ref())
                            .unwrap();
                    let session = uuid::Uuid::now_v7().to_string();
                    let service = service_fn(move |request| {
                        answer(request, identity.clone(), session.clone(), state.clone())
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                });
            }
        });
        Self { port, state, task }
    }

    /// Replace `identity`'s snapshot input with a new `revision` and push it to open downlinks.
    #[allow(dead_code)]
    pub fn update_input(&self, identity: &EndpointIdentity, revision: &str, input: Value) {
        self.state
            .inputs
            .lock()
            .unwrap()
            .insert(identity.clone(), (revision.to_owned(), input.to_string()));
        let _ = self.state.republish.send(());
    }

    /// Every report so far, oldest first.
    pub fn reports(&self) -> Vec<Report> {
        self.state.reports.lock().unwrap().clone()
    }

    /// Total number of `409 Conflict` responses returned for occupied hosting slots.
    pub fn hosting_conflicts(&self) -> usize {
        self.state.hosting_conflicts.load(Ordering::SeqCst)
    }

    /// Push the same `rev-1` snapshot event again to every open SSE downlink so connected
    /// sessions emit a fresh state document without reconnecting.
    pub fn republish_snapshot(&self) {
        let _ = self.state.republish.send(());
    }

    /// End every currently open SSE downlink so connected sessions reconnect.
    pub fn disconnect_all(&self) {
        self.state.end_downlinks.notify_waiters();
    }

    /// Reject new `GET /v1/endpoint/events` connections with `503 Service Unavailable` until
    /// re-enabled, so tests can hold Control offline after [`Self::disconnect_all`].
    #[allow(dead_code)]
    pub fn set_reject_connects(&self, reject: bool) {
        self.state.reject_connects.store(reject, Ordering::SeqCst);
    }

    /// Whether a live hosting session is currently active for `identity`.
    #[allow(dead_code)]
    pub fn has_live_hosting_session(&self, identity: &EndpointIdentity) -> bool {
        self.state
            .hosting_slots
            .lock()
            .unwrap()
            .contains_key(identity)
    }

    /// Open a live mTLS HTTP/2 caller session (`GET /v1/endpoint/events`), keeping its SSE
    /// downlink active so tests can send `PUT /v1/endpoint/state` with both stale and valid
    /// `runewarp-session-id` headers on the same admitted connection.
    pub async fn open_caller_session(
        &self,
        material: &ControlMtlsMaterial,
        identity_key_pem: &str,
    ) -> ActiveControlSession {
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(material.ca_cert_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let key = runewarp::IdentityKey::from_pem(identity_key_pem).unwrap();
        let credentials = key
            .tls_credentials(runewarp::IdentityRole::Endpoint)
            .unwrap();
        let mut client_config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_client_auth_cert(credentials.cert_chain, credentials.private_key)
            .unwrap();
        client_config.alpn_protocols = vec![CONTROL_ALPN_H2.to_vec()];
        let tcp = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, self.port))
            .await
            .unwrap();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls = connector.connect(server_name, tcp).await.unwrap();
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .unwrap();
        let driver = tokio::spawn(conn);
        let events_request = Request::builder()
            .method("GET")
            .uri(format!(
                "https://localhost:{}{}",
                self.port,
                super::ENDPOINT_EVENTS_PATH
            ))
            .header("runewarp-contract", "2")
            .header("runewarp-endpoint-role", "caller")
            .body(http_body_util::Full::new(Bytes::new()))
            .unwrap();
        let response = sender.send_request(events_request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let session_id = response.headers()["runewarp-session-id"]
            .to_str()
            .unwrap()
            .to_owned();
        ActiveControlSession {
            port: self.port,
            session_id,
            sender,
            _events_body: response.into_body(),
            driver,
        }
    }
}

/// An admitted HTTP/2 caller session against [`FakeControl`] with an open SSE downlink.
pub struct ActiveControlSession {
    port: u16,
    pub session_id: String,
    sender: hyper::client::conn::http2::SendRequest<http_body_util::Full<Bytes>>,
    _events_body: Incoming,
    driver: tokio::task::JoinHandle<Result<(), hyper::Error>>,
}

impl Drop for ActiveControlSession {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl ActiveControlSession {
    /// Send `PUT /v1/endpoint/state` on this active connection with an explicit
    /// `runewarp-session-id` header and return the HTTP status code.
    pub async fn put_state(&mut self, session_id: &str, body: &Value) -> StatusCode {
        let request = Request::builder()
            .method("PUT")
            .uri(format!(
                "https://localhost:{}{}",
                self.port,
                super::ENDPOINT_STATE_PATH
            ))
            .header(http::header::CONTENT_TYPE, "application/json")
            .header("runewarp-session-id", session_id)
            .body(http_body_util::Full::new(Bytes::from(body.to_string())))
            .unwrap();
        let response = self.sender.send_request(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert!(bytes.is_empty(), "expected empty body, got {bytes:?}");
        status
    }
}

async fn answer(
    request: Request<Incoming>,
    identity: EndpointIdentity,
    session: String,
    state: Arc<ControlState>,
) -> Result<Response<BoxBody<Bytes, Infallible>>, hyper::Error> {
    const SESSION: &str = "runewarp-session-id";
    const ENDPOINT_ROLE: &str = "runewarp-endpoint-role";
    let response = Response::builder();
    if request.uri().path() == super::ENDPOINT_EVENTS_PATH {
        if state.reject_connects.load(Ordering::SeqCst) {
            return Ok(response
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .body(BoxBody::new(Empty::new()))
                .unwrap());
        }
        assert_eq!(request.headers()["runewarp-contract"], "2");
        let roles: Vec<&str> = request
            .headers()
            .get_all(ENDPOINT_ROLE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .collect();
        let guard = match roles.as_slice() {
            ["hosting"] => {
                let mut slots = state.hosting_slots.lock().unwrap();
                if slots.contains_key(&identity) {
                    state.hosting_conflicts.fetch_add(1, Ordering::SeqCst);
                    return Ok(response
                        .status(StatusCode::CONFLICT)
                        .body(BoxBody::new(Empty::new()))
                        .unwrap());
                }
                slots.insert(identity.clone(), session.clone());
                state
                    .active_sessions
                    .lock()
                    .unwrap()
                    .insert(session.clone());
                Some(SessionGuard {
                    state: state.clone(),
                    identity: identity.clone(),
                    session: session.clone(),
                    is_hosting: true,
                })
            }
            ["caller"] => {
                state
                    .active_sessions
                    .lock()
                    .unwrap()
                    .insert(session.clone());
                Some(SessionGuard {
                    state: state.clone(),
                    identity: identity.clone(),
                    session: session.clone(),
                    is_hosting: false,
                })
            }
            _ => {
                return Ok(response
                    .status(StatusCode::BAD_REQUEST)
                    .body(BoxBody::new(Empty::new()))
                    .unwrap());
            }
        };
        let first_bytes = state.snapshot_bytes(&identity);
        let first = futures_util::stream::iter([Ok(Frame::data(first_bytes))]);
        let republish_rx = state.republish.subscribe();
        let stream_state = state.clone();
        let stream_identity = identity.clone();
        let repeated = futures_util::stream::unfold(republish_rx, move |mut rx| {
            let stream_state = stream_state.clone();
            let stream_identity = stream_identity.clone();
            async move {
                loop {
                    match rx.recv().await {
                        Ok(()) => {
                            let bytes = stream_state.snapshot_bytes(&stream_identity);
                            return Some((Ok(Frame::data(bytes)), rx));
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => return None,
                    }
                }
            }
        });
        let end = state.clone();
        let tail = repeated.take_until(async move { end.end_downlinks.notified().await });
        let body = StreamBody::new(GuardedStream {
            inner: Box::pin(first.chain(tail)),
            _guard: guard,
        });
        return Ok(response
            .header("content-type", "text/event-stream")
            .header("runewarp-contract", "2")
            .header(SESSION, session)
            .body(BoxBody::new(body))
            .unwrap());
    }
    assert_eq!(request.uri().path(), super::ENDPOINT_STATE_PATH);
    assert!(request.headers().get(ENDPOINT_ROLE).is_none());
    let session_headers: Vec<&str> = request
        .headers()
        .get_all(SESSION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    let active = state.active_sessions.lock().unwrap().contains(&session);
    if !active || session_headers.as_slice() != [session.as_str()] {
        return Ok(response
            .status(StatusCode::CONFLICT)
            .body(BoxBody::new(Empty::new()))
            .unwrap());
    }
    let body = request.collect().await?.to_bytes();
    let raw_body = String::from_utf8(body.to_vec()).unwrap();
    state.reports.lock().unwrap().push(Report {
        identity,
        session,
        state: serde_json::from_str(&raw_body).unwrap(),
        raw_body,
    });
    Ok(response
        .status(StatusCode::NO_CONTENT)
        .body(BoxBody::new(Empty::new()))
        .unwrap())
}
