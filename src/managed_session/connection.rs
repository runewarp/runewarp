//! One authenticated HTTP/2 Control connection carrying the SSE downlink and
//! concurrent applied-state acknowledgments.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http2::{self, SendRequest};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::contract::ContractMarkerError;
use super::limits::ManagedSessionLimits;
use super::role::{EndpointSessionRole, ManagedSessionRole, events_path, state_path};
use super::state::{HostedServicesState, ManagedStateDocument, RoleState};
use super::status::{
    SseResponseClass, StateResponseClass, classify_sse_response, classify_state_incoming,
};
use super::tls::{CONTROL_ALPN_H2, ControlTlsMaterial};
use crate::ControlAddress;

/// Error establishing or using a Managed-session connection.
#[derive(Debug)]
pub(crate) enum ConnectionError {
    Dns(std::io::Error),
    Connect(std::io::Error),
    Tls(std::io::Error),
    Alpn,
    ServerName(String),
    Http(hyper::Error),
    SseRejected,
    HostingSlotOccupied,
    IdentityRetired,
    SessionIdRejected,
    ContractRejected(ContractMarkerError),
    StateRejected,
    StateRequestTimeout,
    StateResponseTimeout,
    Body(hyper::Error),
}

impl fmt::Display for ConnectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dns(error) => write!(formatter, "control DNS lookup failed: {error}"),
            Self::Connect(error) => write!(formatter, "control TCP connect failed: {error}"),
            Self::Tls(error) if is_key_exchange_policy_failure(error) => write!(
                formatter,
                "control TLS handshake failed: Control's TLS terminator {}: {error}",
                crate::crypto::HYBRID_KEY_EXCHANGE_REQUIRED
            ),
            Self::Tls(error) => write!(formatter, "control TLS handshake failed: {error}"),
            Self::Alpn => formatter.write_str("control TLS did not negotiate HTTP/2 ALPN"),
            Self::ServerName(name) => write!(formatter, "invalid control server name `{name}`"),
            Self::Http(error) => write!(formatter, "control HTTP/2 error: {error}"),
            Self::SseRejected => {
                formatter.write_str("control SSE response was not status 200 event-stream")
            }
            Self::HostingSlotOccupied => formatter.write_str(
                "control rejected hosting session with 409 Conflict: another hosting Endpoint instance already occupies this identity's hosting slot",
            ),
            Self::IdentityRetired => formatter.write_str(
                "managed identity retired by Control (410 Gone); replace the retired identity key and re-enroll",
            ),
            Self::SessionIdRejected => {
                formatter.write_str("control SSE response requires one canonical UUIDv7 session ID")
            }
            Self::ContractRejected(reason) => write!(
                formatter,
                "incompatible Control contract: control SSE response requires exactly one `runewarp-contract: 2` header ({reason}); upgrade Control, Relays and Endpoints together"
            ),
            Self::StateRejected => {
                formatter.write_str("control state response was not status 204 with an empty body")
            }
            Self::StateRequestTimeout => {
                formatter.write_str("control state request timed out waiting for response headers")
            }
            Self::StateResponseTimeout => {
                formatter.write_str("control state response timed out waiting for an ended body")
            }
            Self::Body(error) => write!(formatter, "control SSE body error: {error}"),
        }
    }
}

/// Whether a Control TLS handshake failed because Control lacks TLS 1.3 with X25519MLKEM768.
fn is_key_exchange_policy_failure(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .and_then(|error| error.downcast_ref::<rustls::Error>())
        .is_some_and(crate::crypto::is_key_exchange_policy_failure)
}

impl std::error::Error for ConnectionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Dns(error) | Self::Connect(error) | Self::Tls(error) => Some(error),
            Self::Http(error) | Self::Body(error) => Some(error),
            Self::Alpn
            | Self::ServerName(_)
            | Self::SseRejected
            | Self::HostingSlotOccupied
            | Self::IdentityRetired
            | Self::SessionIdRejected
            | Self::StateRejected
            | Self::StateRequestTimeout
            | Self::StateResponseTimeout => None,
            Self::ContractRejected(_) => None,
        }
    }
}

/// Authenticated HTTP/2 connection with an open SSE downlink.
///
/// The sender half remains available so applied-state acknowledgments can open concurrent
/// streams on the same connection. Dropping this value closes the connection.
pub(crate) struct ManagedSessionConnection {
    sender: SendRequest<Full<Bytes>>,
    // Keep the connection driver alive for the lifetime of the session.
    conn: Option<tokio::task::JoinHandle<Result<(), hyper::Error>>>,
    body: Incoming,
    authority: String,
    role: ManagedSessionRole,
    session_id: http::HeaderValue,
}

impl Drop for ManagedSessionConnection {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            conn.abort();
        }
    }
}

impl ManagedSessionConnection {
    /// Dial Control, enforce HTTP/2 ALPN, and open exactly one role SSE stream.
    pub async fn connect(
        address: &ControlAddress,
        tls: &ControlTlsMaterial,
        role: ManagedSessionRole,
    ) -> Result<Self, ConnectionError> {
        let host = address.hostname().as_str();
        let port = address.port();
        let socket_addrs: Vec<_> = match test_control_connect_ip() {
            Some(ip) => vec![std::net::SocketAddr::new(ip, port)],
            None => tokio::net::lookup_host((host, port))
                .await
                .map_err(ConnectionError::Dns)?
                .collect(),
        };
        if socket_addrs.is_empty() {
            return Err(ConnectionError::Dns(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "control hostname resolved to no addresses",
            )));
        }

        // Try every resolved address. Linux commonly returns `::1` before
        // `127.0.0.1`; one refused family must not discard a reachable peer.
        let tcp = TcpStream::connect(socket_addrs.as_slice())
            .await
            .map_err(ConnectionError::Connect)?;
        tcp.set_nodelay(true).map_err(ConnectionError::Connect)?;

        let server_name = ServerName::try_from(tls.server_name.as_str())
            .map_err(|_| ConnectionError::ServerName(tls.server_name.clone()))?
            .to_owned();
        let connector = TlsConnector::from(tls.client_config.clone());
        let tls_stream = connector
            .connect(server_name, tcp)
            .await
            .map_err(ConnectionError::Tls)?;

        let negotiated = tls_stream.get_ref().1.alpn_protocol();
        if negotiated != Some(CONTROL_ALPN_H2) {
            return Err(ConnectionError::Alpn);
        }

        handshake_and_open_sse(tls_stream, host, port, role).await
    }

    /// Read the next body chunk from the SSE stream.
    pub async fn next_chunk(&mut self) -> Result<Option<Bytes>, ConnectionError> {
        match self.body.frame().await {
            None => Ok(None),
            Some(Ok(frame)) => Ok(frame.into_data().ok()),
            Some(Err(error)) => Err(ConnectionError::Body(error)),
        }
    }

    /// Start a state-document request on a concurrent stream.
    ///
    /// Renders the role's facts when the request starts, so it reports the latest state. Uses a
    /// cloned HTTP/2 sender so the SSE body can keep being read while the request is in flight.
    /// Deadlines bound request headers and body classification separately.
    pub fn begin_put_state(
        &self,
        revision: String,
        hosting_seq: Option<u64>,
        role_state: Option<Arc<dyn RoleState>>,
        limits: &ManagedSessionLimits,
    ) -> Pin<Box<dyn Future<Output = Result<(), ConnectionError>> + Send>> {
        let mut sender = self.sender.clone();
        let authority = self.authority.clone();
        let role = self.role;
        let session_id = self.session_id.clone();
        let request_deadline = limits.state_request_deadline;
        let response_deadline = limits.state_response_deadline;
        Box::pin(async move {
            let (fields, hosted_services) = match role_state {
                Some(role_state) => {
                    let fields = role_state.fields().await;
                    let services = match hosting_seq {
                        Some(_) => Some(role_state.hosted_services().await.unwrap_or_default()),
                        None => None,
                    };
                    (fields, services)
                }
                None => (Vec::new(), hosting_seq.map(|_| Vec::new())),
            };
            let services = match (hosting_seq, hosted_services.as_deref()) {
                (Some(seq), Some(names)) => Some(HostedServicesState { seq, names }),
                _ => None,
            };
            let payload = serde_json::to_vec(&ManagedStateDocument {
                revision: &revision,
                fields: &fields,
                services,
            })
            .expect("a string revision and JSON values always serialize");
            put_applied_revision_on_sender(
                &mut sender,
                &authority,
                role,
                payload,
                session_id,
                request_deadline,
                response_deadline,
            )
            .await
        })
    }
}

async fn put_applied_revision_on_sender(
    sender: &mut SendRequest<Full<Bytes>>,
    authority: &str,
    role: ManagedSessionRole,
    payload: Vec<u8>,
    session_id: http::HeaderValue,
    request_deadline: Duration,
    response_deadline: Duration,
) -> Result<(), ConnectionError> {
    let uri = Uri::builder()
        .scheme("https")
        .authority(authority.to_owned())
        .path_and_query(state_path(role))
        .build()
        .expect("control state URI is valid by construction");
    let body = Full::new(Bytes::from(payload));
    let request = Request::builder()
        .method("PUT")
        .uri(uri)
        .header(http::header::CONTENT_TYPE, "application/json")
        .header("runewarp-session-id", session_id)
        .body(body)
        .expect("state request is valid by construction");

    let response = tokio::time::timeout(request_deadline, sender.send_request(request))
        .await
        .map_err(|_| ConnectionError::StateRequestTimeout)?
        .map_err(ConnectionError::Http)?;
    let status = response.status();
    let class = tokio::time::timeout(
        response_deadline,
        classify_state_incoming(status, response.into_body()),
    )
    .await
    .map_err(|_| ConnectionError::StateResponseTimeout)?
    .map_err(ConnectionError::Http)?;
    if class != StateResponseClass::Success {
        return Err(ConnectionError::StateRejected);
    }
    Ok(())
}

async fn handshake_and_open_sse<S>(
    stream: S,
    host: &str,
    port: u16,
    role: ManagedSessionRole,
) -> Result<ManagedSessionConnection, ConnectionError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), io)
        .await
        .map_err(ConnectionError::Http)?;

    let conn_handle = tokio::spawn(conn);

    let path = events_path(role);
    let authority = if port == 443 {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    };
    let uri = Uri::builder()
        .scheme("https")
        .authority(authority.clone())
        .path_and_query(path)
        .build()
        .expect("control SSE URI is valid by construction");

    let mut request = Request::builder()
        .method("GET")
        .uri(uri)
        .header(http::header::ACCEPT, "text/event-stream")
        .header(super::contract::CONTRACT_HEADER, super::contract::CONTRACT);
    match role {
        ManagedSessionRole::Relay(generation) => {
            request = request.header(
                super::contract::RELAY_GENERATION_HEADER,
                generation.to_string(),
            );
        }
        ManagedSessionRole::Endpoint(endpoint_role) => {
            request = request.header(
                super::contract::ENDPOINT_ROLE_HEADER,
                endpoint_role.as_header_value(),
            );
        }
    }
    let request = request
        .body(Full::new(Bytes::new()))
        .expect("SSE request is valid by construction");

    let response = sender
        .send_request(request)
        .await
        .map_err(ConnectionError::Http)?;

    match classify_sse_response(response.status(), response.headers()) {
        SseResponseClass::Success => {}
        SseResponseClass::Conflict => {
            conn_handle.abort();
            return Err(match role {
                ManagedSessionRole::Endpoint(EndpointSessionRole::Hosting) => {
                    ConnectionError::HostingSlotOccupied
                }
                ManagedSessionRole::Relay(_)
                | ManagedSessionRole::Endpoint(EndpointSessionRole::Caller) => {
                    ConnectionError::SseRejected
                }
            });
        }
        SseResponseClass::Retired => {
            conn_handle.abort();
            return Err(ConnectionError::IdentityRetired);
        }
        SseResponseClass::RetryableFailure => {
            // Aborting the connection driver closes the entire HTTP/2 session.
            conn_handle.abort();
            return Err(ConnectionError::SseRejected);
        }
    }

    if let Err(reason) = super::contract::validate(response.headers()) {
        conn_handle.abort();
        return Err(ConnectionError::ContractRejected(reason));
    }

    let Some(session_id) = session_id(response.headers()) else {
        conn_handle.abort();
        return Err(ConnectionError::SessionIdRejected);
    };

    Ok(ManagedSessionConnection {
        sender,
        conn: Some(conn_handle),
        body: response.into_body(),
        authority,
        role,
        session_id,
    })
}

// Incarnations identify one successful downlink. UUID time bits confer no
// ordering or authority; retain the exact canonical value for every report.
fn session_id(headers: &http::HeaderMap) -> Option<http::HeaderValue> {
    let mut values = headers.get_all("runewarp-session-id").iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let text = value.to_str().ok()?;
    let id = uuid::Uuid::parse_str(text).ok()?;
    if id.get_version_num() != 7
        || id.get_variant() != uuid::Variant::RFC4122
        || id.hyphenated().to_string() != text
    {
        return None;
    }
    Some(value.clone())
}

#[cfg(debug_assertions)]
fn test_control_connect_ip() -> Option<std::net::IpAddr> {
    std::env::var("RUNEWARP_TEST_CONTROL_CONNECT_IP")
        .ok()
        .filter(|value| !value.is_empty())
        .and_then(|value| value.parse().ok())
}

#[cfg(not(debug_assertions))]
fn test_control_connect_ip() -> Option<std::net::IpAddr> {
    None
}
