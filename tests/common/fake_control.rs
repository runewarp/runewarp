//! A Control server for black-box tests: one fixed snapshot per identity key, role-aware
//! hosting-slot enforcement, and every state document it was sent.

use std::collections::HashMap;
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
use tokio::sync::Notify;
use tokio_rustls::TlsAcceptor;

use super::{CONTROL_ALPN_H2, ControlMtlsMaterial, PinnedSpkiAdmission};

/// A state document and the session that sent it.
#[derive(Clone, Debug)]
pub struct Report {
    pub identity: EndpointIdentity,
    pub session: String,
    pub state: Value,
}

#[derive(Default)]
struct ControlState {
    reports: Mutex<Vec<Report>>,
    hosting_slots: Mutex<HashMap<EndpointIdentity, String>>,
    hosting_conflicts: AtomicUsize,
    end_downlinks: Notify,
}

struct HostingSlotGuard {
    state: Arc<ControlState>,
    identity: EndpointIdentity,
    session: String,
}

impl Drop for HostingSlotGuard {
    fn drop(&mut self) {
        let mut slots = self.state.hosting_slots.lock().unwrap();
        if slots.get(&self.identity).map(String::as_str) == Some(self.session.as_str()) {
            slots.remove(&self.identity);
        }
    }
}

struct GuardedStream<S> {
    inner: Pin<Box<S>>,
    _guard: Option<HostingSlotGuard>,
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
        let inputs: Arc<HashMap<EndpointIdentity, String>> = Arc::new(
            inputs
                .iter()
                .map(|(key, input)| {
                    let key = runewarp::IdentityKey::from_pem(key).unwrap();
                    (key.endpoint_identity(), input.to_string())
                })
                .collect(),
        );
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(ControlState::default());
        let shared = state.clone();
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (acceptor, inputs) = (acceptor.clone(), inputs.clone());
                let state = shared.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let certificate = tls.get_ref().1.peer_certificates().unwrap()[0].clone();
                    let identity =
                        runewarp::endpoint_identity_from_certificate_der(certificate.as_ref())
                            .unwrap();
                    let input = inputs[&identity].clone();
                    let session = uuid::Uuid::now_v7().to_string();
                    let service = service_fn(move |request| {
                        answer(
                            request,
                            identity.clone(),
                            session.clone(),
                            input.clone(),
                            state.clone(),
                        )
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                });
            }
        });
        Self { port, state, task }
    }

    /// Every report so far, oldest first.
    pub fn reports(&self) -> Vec<Report> {
        self.state.reports.lock().unwrap().clone()
    }

    /// Total number of `409 Conflict` responses returned for occupied hosting slots.
    pub fn hosting_conflicts(&self) -> usize {
        self.state.hosting_conflicts.load(Ordering::SeqCst)
    }

    /// End every currently open SSE downlink so connected sessions reconnect.
    pub fn disconnect_all(&self) {
        self.state.end_downlinks.notify_waiters();
    }
}

async fn answer(
    request: Request<Incoming>,
    identity: EndpointIdentity,
    session: String,
    input: String,
    state: Arc<ControlState>,
) -> Result<Response<BoxBody<Bytes, Infallible>>, hyper::Error> {
    const SESSION: &str = "runewarp-session-id";
    const ENDPOINT_ROLE: &str = "runewarp-endpoint-role";
    let response = Response::builder();
    if request.uri().path() == super::ENDPOINT_EVENTS_PATH {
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
                Some(HostingSlotGuard {
                    state: state.clone(),
                    identity: identity.clone(),
                    session: session.clone(),
                })
            }
            ["caller"] => None,
            _ => {
                return Ok(response
                    .status(StatusCode::BAD_REQUEST)
                    .body(BoxBody::new(Empty::new()))
                    .unwrap());
            }
        };
        let snapshot =
            format!("event: snapshot\ndata: {{\"revision\":\"rev-1\",\"input\":{input}}}\n\n");
        let snapshot = futures_util::stream::iter([Ok(Frame::data(Bytes::from(snapshot)))]);
        let end = state.clone();
        let tail = futures_util::stream::pending()
            .take_until(async move { end.end_downlinks.notified().await });
        let body = StreamBody::new(GuardedStream {
            inner: Box::pin(snapshot.chain(tail)),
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
    assert_eq!(request.headers()[SESSION], session.as_str());
    let body = request.collect().await?.to_bytes();
    state.reports.lock().unwrap().push(Report {
        identity,
        session,
        state: serde_json::from_slice(&body).unwrap(),
    });
    Ok(response
        .status(StatusCode::NO_CONTENT)
        .body(BoxBody::new(Empty::new()))
        .unwrap())
}
