//! A Control server for black-box tests: one fixed snapshot per identity key, and every state
//! document it was sent.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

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
use tokio_rustls::TlsAcceptor;

use super::{CONTROL_ALPN_H2, ControlMtlsMaterial, PinnedSpkiAdmission};

/// A state document and the session that sent it.
#[derive(Clone, Debug)]
pub struct Report {
    pub identity: EndpointIdentity,
    pub session: String,
    pub state: Value,
}

pub struct FakeControl {
    pub port: u16,
    reports: Arc<Mutex<Vec<Report>>>,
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
        let reports = Arc::new(Mutex::new(Vec::new()));
        let recording = reports.clone();
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (acceptor, inputs) = (acceptor.clone(), inputs.clone());
                let reports = recording.clone();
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
                            reports.clone(),
                        )
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                });
            }
        });
        Self {
            port,
            reports,
            task,
        }
    }

    /// Every report so far, oldest first.
    pub fn reports(&self) -> Vec<Report> {
        self.reports.lock().unwrap().clone()
    }
}

async fn answer(
    request: Request<Incoming>,
    identity: EndpointIdentity,
    session: String,
    input: String,
    reports: Arc<Mutex<Vec<Report>>>,
) -> Result<Response<BoxBody<Bytes, Infallible>>, hyper::Error> {
    const SESSION: &str = "runewarp-session-id";
    let response = Response::builder();
    if request.uri().path() == super::ENDPOINT_EVENTS_PATH {
        assert_eq!(request.headers()["runewarp-contract"], "2");
        let snapshot =
            format!("event: snapshot\ndata: {{\"revision\":\"rev-1\",\"input\":{input}}}\n\n");
        let snapshot = futures_util::stream::iter([Ok(Frame::data(Bytes::from(snapshot)))]);
        let body = StreamBody::new(snapshot.chain(futures_util::stream::pending()));
        return Ok(response
            .header("content-type", "text/event-stream")
            .header("runewarp-contract", "2")
            .header(SESSION, session)
            .body(BoxBody::new(body))
            .unwrap());
    }
    assert_eq!(request.uri().path(), super::ENDPOINT_STATE_PATH);
    assert_eq!(request.headers()[SESSION], session.as_str());
    let body = request.collect().await?.to_bytes();
    reports.lock().unwrap().push(Report {
        identity,
        session,
        state: serde_json::from_slice(&body).unwrap(),
    });
    Ok(response
        .status(StatusCode::NO_CONTENT)
        .body(BoxBody::new(Empty::new()))
        .unwrap())
}
