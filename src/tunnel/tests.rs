//! Loopback tests for HTTP/3 Tunnel connections.
//!
//! Each test runs a real Quinn/rustls connection with required mTLS. Raw `h3` peers stand in for
//! the other side where a test needs to observe or violate the wire contract.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};
use futures_util::future::poll_fn;
use h3::error::Code;
use http::{Method, Request, Response, StatusCode, header};
use quinn::{ConnectionError, Endpoint};
use rcgen::generate_simple_self_signed;
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

use super::events::{RelayRuntimeGeneration, TunnelEventState};
use super::{
    EndpointTunnel, RelayTunnel, TUNNEL_EVENTS_PATH, TunnelError, TunnelTiming,
    make_endpoint_tunnel_h3_config, make_relay_tunnel_h3_config,
};
use crate::quic::StaticEndpointIdentityAdmission;
use crate::tls_material::{certificate_chain_from_pem, private_key_from_pem};
use crate::{EndpointIdentity, RelayHostname, generate_endpoint_identity};

mod candidates;
mod sessions;
mod snapshots;
mod streams;
mod withdrawal;

const RELAY_NAME: &str = "tunnel.example.test";
const STEP: Duration = Duration::from_secs(2);

type RawServerConnection = h3::server::Connection<h3_quinn::Connection, Bytes>;
type RawServerStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
type RawSendRequest = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;
type RawClientStream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

fn fast_timing() -> TunnelTiming {
    TunnelTiming {
        request_deadline: Duration::from_secs(1),
        keepalive_comment_interval: Duration::from_millis(50),
        blocked_write_deadline: Duration::from_secs(1),
        initial_state_deadline: Duration::from_millis(300),
        silence_deadline: Duration::from_millis(300),
        resubscribe_delay: Duration::from_millis(20),
        post_quiescence_close: Duration::from_millis(300),
    }
}

/// An Endpoint stream budget with no permits: the Endpoint offers no Visitor credit.
fn no_credit() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(0))
}

fn relay_hostname() -> RelayHostname {
    RelayHostname::try_from(RELAY_NAME).expect("valid Relay hostname")
}

fn localhost(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

/// Relay and Endpoint material plus endpoints for authenticated loopback connections.
struct Fixture {
    relay_endpoint: Endpoint,
    endpoint_quic: Endpoint,
    endpoint_identity: EndpointIdentity,
    server_config: quinn::ServerConfig,
    relay_certificate_pem: String,
    endpoint_certificate_pem: String,
    endpoint_key_pem: String,
}

impl Fixture {
    fn new() -> io::Result<Self> {
        Self::with_admitted(None)
    }

    /// Admit only `admitted`, or the fixture's own Endpoint identity when `None`.
    fn with_admitted(admitted: Option<EndpointIdentity>) -> io::Result<Self> {
        let relay =
            generate_simple_self_signed(vec![RELAY_NAME.to_owned(), "localhost".to_owned()])
                .map_err(io::Error::other)?;
        let relay_certificate_pem = relay.cert.pem();
        let relay_certificate = CertificateDer::from(relay.cert);
        let relay_key: PrivateKeyDer<'static> =
            PrivatePkcs8KeyDer::from(relay.signing_key.serialize_der()).into();

        let generated = generate_endpoint_identity().map_err(io::Error::other)?;
        let endpoint_chain = certificate_chain_from_pem(generated.certificate_pem.as_bytes())
            .map_err(io::Error::other)?;
        let endpoint_key =
            private_key_from_pem(generated.private_key_pem.as_bytes()).map_err(io::Error::other)?;
        let admitted = admitted.unwrap_or_else(|| generated.endpoint_identity.clone());

        let server_config = make_relay_tunnel_h3_config(
            vec![relay_certificate.clone()],
            relay_key,
            Arc::new(StaticEndpointIdentityAdmission::from_identities(&[
                admitted,
            ])),
        )
        .map_err(io::Error::other)?;
        let relay_endpoint = Endpoint::server(server_config.clone(), localhost(0))?;

        let mut roots = RootCertStore::empty();
        roots.add(relay_certificate).map_err(io::Error::other)?;
        let mut endpoint_quic = Endpoint::client(localhost(0))?;
        endpoint_quic.set_default_client_config(
            make_endpoint_tunnel_h3_config(roots, endpoint_chain, endpoint_key)
                .map_err(io::Error::other)?,
        );

        Ok(Self {
            relay_endpoint,
            endpoint_quic,
            endpoint_identity: generated.endpoint_identity,
            server_config,
            relay_certificate_pem,
            endpoint_certificate_pem: generated.certificate_pem,
            endpoint_key_pem: generated.private_key_pem,
        })
    }

    /// Complete one authenticated QUIC handshake: `(Relay side, Endpoint side)`.
    async fn connect(&self) -> io::Result<(quinn::Connection, quinn::Connection)> {
        self.connect_inner(None).await
    }

    /// Like [`Self::connect`], with a test-specific Endpoint QUIC configuration.
    async fn connect_with(
        &self,
        client_config: quinn::ClientConfig,
    ) -> io::Result<(quinn::Connection, quinn::Connection)> {
        self.connect_inner(Some(client_config)).await
    }

    async fn connect_inner(
        &self,
        client_config: Option<quinn::ClientConfig>,
    ) -> io::Result<(quinn::Connection, quinn::Connection)> {
        let relay_addr = self.relay_endpoint.local_addr()?;
        let accept = async {
            let incoming = self
                .relay_endpoint
                .accept()
                .await
                .ok_or_else(|| io::Error::other("relay QUIC socket closed"))?;
            incoming.await.map_err(io::Error::other)
        };
        let connect = async {
            match client_config {
                Some(config) => self
                    .endpoint_quic
                    .connect_with(config, relay_addr, RELAY_NAME),
                None => self.endpoint_quic.connect(relay_addr, RELAY_NAME),
            }
            .map_err(io::Error::other)?
            .await
            .map_err(io::Error::other)
        };
        timeout(STEP, async { tokio::try_join!(accept, connect) })
            .await
            .map_err(|_| io::Error::other("QUIC handshake timed out"))?
    }
}

async fn establish_pair(
    fixture: &Fixture,
    generation: impl Into<super::RelayTunnelEvents>,
    budget: Arc<Semaphore>,
) -> (RelayTunnel, EndpointTunnel) {
    let (relay_connection, endpoint_connection) =
        fixture.connect().await.expect("authenticated handshake");
    let hostname = relay_hostname();
    let (relay, endpoint) = timeout(STEP, async {
        tokio::join!(
            RelayTunnel::establish_with_timing(
                relay_connection,
                relay_hostname(),
                generation,
                fast_timing(),
            ),
            EndpointTunnel::establish_with_timing(
                endpoint_connection,
                &hostname,
                budget,
                fast_timing(),
            ),
        )
    })
    .await
    .expect("establishment finishes");
    (
        relay.expect("relay establishes"),
        endpoint.expect("endpoint passes the gate"),
    )
}

/// HTTP/3 application close code of a closed connection.
fn application_close_code(error: &ConnectionError) -> Option<u64> {
    match error {
        ConnectionError::ApplicationClosed(close) => Some(close.error_code.into_inner()),
        _ => None,
    }
}

async fn raw_endpoint(connection: quinn::Connection) -> (RawSendRequest, JoinHandle<()>) {
    let (mut driver, send_request) = h3::client::builder()
        .enable_webtransport(true)
        .enable_extended_connect(true)
        .enable_datagram(true)
        .max_webtransport_sessions(1)
        .webtransport_drafts([h3::ext::WebTransportDraft::Draft07])
        .build(h3_quinn::Connection::new(connection))
        .await
        .expect("raw h3 client");
    let driver = tokio::spawn(async move {
        let _ = poll_fn(|context| driver.poll_close(context)).await;
    });
    (send_request, driver)
}

async fn raw_relay(connection: quinn::Connection) -> RawServerConnection {
    h3::server::builder()
        .enable_webtransport(true)
        .enable_extended_connect(true)
        .enable_datagram(true)
        .max_webtransport_sessions(1)
        .webtransport_drafts([h3::ext::WebTransportDraft::Draft07])
        .build(h3_quinn::Connection::new(connection))
        .await
        .expect("raw h3 server")
}

async fn raw_request(
    send_request: &mut RawSendRequest,
    method: Method,
    uri: &str,
) -> (Response<()>, RawClientStream) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .body(())
        .expect("valid request");
    let mut stream = send_request
        .send_request(request)
        .await
        .expect("request opens");
    stream.finish().await.expect("request ends");
    let response = timeout(STEP, stream.recv_response())
        .await
        .expect("response arrives")
        .expect("valid response");
    (response, stream)
}

/// Read DATA until the next blank-line event boundary, or `None` at FIN.
async fn read_event_block(stream: &mut RawClientStream) -> Option<String> {
    let mut block = String::new();
    while !block.ends_with("\n\n") {
        let mut chunk = timeout(STEP, stream.recv_data())
            .await
            .expect("event data arrives")
            .expect("event stream stays valid")?;
        block.push_str(
            std::str::from_utf8(&chunk.copy_to_bytes(chunk.remaining())).expect("UTF-8 events"),
        );
    }
    Some(block)
}

async fn accept_raw_request(
    connection: &mut RawServerConnection,
) -> (Request<()>, RawServerStream) {
    let resolver = timeout(STEP, connection.accept())
        .await
        .expect("request arrives")
        .expect("connection stays open")
        .expect("request stream");
    resolver.resolve_request().await.expect("valid request")
}

async fn respond_events(stream: &mut RawServerStream, body: &[u8]) {
    let response = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .body(())
        .expect("valid response");
    stream.send_response(response).await.expect("response sent");
    if !body.is_empty() {
        stream
            .send_data(Bytes::copy_from_slice(body))
            .await
            .expect("event data sent");
    }
}

#[tokio::test]
async fn endpoint_passes_the_gate_with_the_relay_generation() {
    let fixture = Fixture::new().expect("fixture");
    let generation = RelayRuntimeGeneration::generate();

    let (relay, endpoint) = establish_pair(&fixture, generation, no_credit()).await;

    assert_eq!(endpoint.relay_generation(), generation);
    assert_eq!(relay.endpoint_identity(), &fixture.endpoint_identity);
}

#[tokio::test]
async fn relay_refuses_an_endpoint_identity_it_does_not_admit() {
    let other = generate_endpoint_identity()
        .expect("identity")
        .endpoint_identity;
    let fixture = Fixture::with_admitted(Some(other)).expect("fixture");

    assert!(fixture.connect().await.is_err());
}

#[tokio::test]
async fn resumed_connections_never_send_application_early_data() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("first");
    // Wait for the resumption ticket, then close the first connection.
    sleep(Duration::from_millis(50)).await;
    endpoint_connection.close(0_u8.into(), b"");
    drop(relay_connection);

    let relay_addr = fixture.relay_endpoint.local_addr().expect("address");
    let connecting = fixture
        .endpoint_quic
        .connect(relay_addr, RELAY_NAME)
        .expect("second connection starts");

    assert!(connecting.into_0rtt().is_err());
}

#[tokio::test]
async fn endpoint_rejects_an_incompatible_event_stream_and_closes_the_connection() {
    let generation = RelayRuntimeGeneration::generate();
    let legacy_state = format!("event: state\ndata: {{\"generation\":\"{generation}\"}}\n\n");
    let null_hint = format!(
        "event: snapshot\ndata: {{\"generation\":\"{generation}\",\"replacement_generation\":null}}\n\n"
    );
    for (body, reason) in [
        (legacy_state.into_bytes(), "unexpected-event-type"),
        (null_hint.into_bytes(), "malformed-state"),
        (
            b"event: other\ndata: {}\n\n".to_vec(),
            "unexpected-event-type",
        ),
        (b"data: \xff\n\n".to_vec(), "invalid-sse-framing"),
    ] {
        let fixture = Fixture::new().expect("fixture");
        let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
        let fake_relay = tokio::spawn(async move {
            let mut connection = raw_relay(relay_connection.clone()).await;
            let (_, mut stream) = accept_raw_request(&mut connection).await;
            respond_events(&mut stream, &body).await;
            let closed = relay_connection.closed().await;
            drop((stream, connection));
            closed
        });

        let result = EndpointTunnel::establish_with_timing(
            endpoint_connection,
            &relay_hostname(),
            no_credit(),
            fast_timing(),
        )
        .await;

        assert!(
            matches!(result, Err(TunnelError::Incompatible(actual)) if actual == reason),
            "{reason}: {:?}",
            result.err()
        );
        let closed = timeout(STEP, fake_relay)
            .await
            .expect("relay sees close")
            .expect("fake relay task");
        assert_eq!(
            application_close_code(&closed),
            Some(Code::H3_GENERAL_PROTOCOL_ERROR.value()),
            "{reason}"
        );
    }
}

#[tokio::test]
async fn endpoint_rejects_a_non_event_stream_response() {
    for (status, content_type, reason) in [
        (
            StatusCode::NOT_FOUND,
            "text/event-stream",
            "unexpected-status",
        ),
        (
            StatusCode::OK,
            "application/json",
            "unexpected-content-type",
        ),
    ] {
        let fixture = Fixture::new().expect("fixture");
        let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
        let fake_relay = tokio::spawn(async move {
            let mut connection = raw_relay(relay_connection.clone()).await;
            let (_, mut stream) = accept_raw_request(&mut connection).await;
            let response = Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, content_type)
                .body(())
                .expect("valid response");
            stream.send_response(response).await.expect("response sent");
            let _ = stream.finish().await;
            let _ = relay_connection.closed().await;
            drop(connection);
        });

        let result = EndpointTunnel::establish_with_timing(
            endpoint_connection,
            &relay_hostname(),
            no_credit(),
            fast_timing(),
        )
        .await;

        assert!(
            matches!(result, Err(TunnelError::Incompatible(actual)) if actual == reason),
            "{reason}: {:?}",
            result.err()
        );
        fake_relay.abort();
    }
}

#[tokio::test]
async fn comment_keepalives_do_not_satisfy_the_gate() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let fake_relay = tokio::spawn(async move {
        let mut connection = raw_relay(relay_connection.clone()).await;
        let (_, mut stream) = accept_raw_request(&mut connection).await;
        respond_events(&mut stream, b": keepalive\n\n").await;
        loop {
            sleep(Duration::from_millis(50)).await;
            if stream
                .send_data(Bytes::from_static(b": keepalive\n\n"))
                .await
                .is_err()
            {
                return;
            }
        }
    });

    let result = EndpointTunnel::establish_with_timing(
        endpoint_connection,
        &relay_hostname(),
        no_credit(),
        fast_timing(),
    )
    .await;

    assert!(
        matches!(result, Err(TunnelError::InitialStateTimeout)),
        "{:?}",
        result.err()
    );
    fake_relay.abort();
}

#[tokio::test]
async fn endpoint_resubscribes_after_an_end_or_silence_and_keeps_the_connection() {
    let fixture = Fixture::new().expect("fixture");
    let generation = RelayRuntimeGeneration::generate();
    let state = TunnelEventState::current(generation).encode_sse();
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let fake_relay = tokio::spawn(async move {
        let mut connection = raw_relay(relay_connection).await;
        // First subscription ends with FIN after its state.
        let (_, mut first) = accept_raw_request(&mut connection).await;
        respond_events(&mut first, &state).await;
        first.finish().await.expect("first subscription ends");
        let session = accept_raw_session(&mut connection).await;
        // Second subscription goes silent after its state.
        let (_, mut second) = accept_raw_request(&mut connection).await;
        respond_events(&mut second, &state).await;
        // Third subscription proves the Endpoint resubscribed after silence.
        let (request, mut third) = accept_raw_request(&mut connection).await;
        respond_events(&mut third, &state).await;
        (request, connection, second, third, session)
    });

    let endpoint = EndpointTunnel::establish_with_timing(
        endpoint_connection,
        &relay_hostname(),
        no_credit(),
        fast_timing(),
    )
    .await
    .expect("gate passes");

    let (request, _connection, _second, _third, _session) =
        timeout(Duration::from_secs(3), fake_relay)
            .await
            .expect("Endpoint resubscribes twice")
            .expect("fake relay task");
    assert_eq!(request.method(), Method::GET);
    assert_eq!(request.uri().path(), TUNNEL_EVENTS_PATH);
    assert_eq!(endpoint.relay_generation(), generation);
    assert!(
        timeout(Duration::from_millis(100), endpoint.closed())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn endpoint_closes_when_the_generation_changes_on_one_connection() {
    let fixture = Fixture::new().expect("fixture");
    let first_state = TunnelEventState::current(RelayRuntimeGeneration::generate()).encode_sse();
    let second_state = TunnelEventState::current(RelayRuntimeGeneration::generate()).encode_sse();
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let fake_relay = tokio::spawn(async move {
        let mut connection = raw_relay(relay_connection.clone()).await;
        let (_, mut stream) = accept_raw_request(&mut connection).await;
        respond_events(&mut stream, &first_state).await;
        let session = accept_raw_session(&mut connection).await;
        stream
            .send_data(second_state)
            .await
            .expect("changed state sent");
        let closed = relay_connection.closed().await;
        drop((stream, session, connection));
        closed
    });

    let endpoint = EndpointTunnel::establish_with_timing(
        endpoint_connection,
        &relay_hostname(),
        no_credit(),
        fast_timing(),
    )
    .await
    .expect("gate passes");

    let closed = timeout(STEP, fake_relay)
        .await
        .expect("Endpoint closes")
        .expect("fake relay task");
    assert_eq!(
        application_close_code(&closed),
        Some(Code::H3_GENERAL_PROTOCOL_ERROR.value())
    );
    drop(endpoint);
}

#[tokio::test]
async fn relay_sends_state_first_then_keepalives_and_supersedes_older_subscriptions() {
    let fixture = Fixture::new().expect("fixture");
    let generation = RelayRuntimeGeneration::generate();
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let (relay, (mut send_request, _driver)) = tokio::join!(
        RelayTunnel::establish_with_timing(
            relay_connection,
            relay_hostname(),
            generation,
            fast_timing(),
        ),
        raw_endpoint(endpoint_connection),
    );
    let _relay = relay.expect("relay establishes");
    let uri = format!("https://{RELAY_NAME}{TUNNEL_EVENTS_PATH}");

    let (response, mut first) = raw_request(&mut send_request, Method::GET, &uri).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .map(|value| value.as_bytes()),
        Some(b"text/event-stream".as_slice())
    );
    let expected_state =
        String::from_utf8(TunnelEventState::current(generation).encode_sse().to_vec())
            .expect("UTF-8 state");
    assert_eq!(
        read_event_block(&mut first).await,
        Some(expected_state.clone())
    );
    assert_eq!(
        read_event_block(&mut first).await.as_deref(),
        Some(": keepalive\n\n")
    );

    let (_, mut second) = raw_request(&mut send_request, Method::GET, &uri).await;
    assert_eq!(read_event_block(&mut second).await, Some(expected_state));
    // The superseded subscription ends with FIN after any in-flight keepalive.
    let mut ended = false;
    for _ in 0..4 {
        if read_event_block(&mut first).await.is_none() {
            ended = true;
            break;
        }
    }
    assert!(ended, "the older subscription should end");
}

#[tokio::test]
async fn relay_answers_other_requests_with_bodyless_statuses() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let (relay, (mut send_request, _driver)) = tokio::join!(
        RelayTunnel::establish_with_timing(
            relay_connection,
            relay_hostname(),
            RelayRuntimeGeneration::generate(),
            fast_timing(),
        ),
        raw_endpoint(endpoint_connection),
    );
    let _relay = relay.expect("relay establishes");

    for (method, uri, status, allow) in [
        (
            Method::GET,
            "https://other.example.test/v1/tunnel/events",
            StatusCode::MISDIRECTED_REQUEST,
            None,
        ),
        (
            Method::GET,
            "https://tunnel.example.test/v1/unknown",
            StatusCode::NOT_FOUND,
            None,
        ),
        (
            Method::PUT,
            "https://tunnel.example.test/v1/tunnel/events",
            StatusCode::METHOD_NOT_ALLOWED,
            Some("GET"),
        ),
    ] {
        let (response, mut stream) = raw_request(&mut send_request, method, uri).await;

        assert_eq!(response.status(), status, "{uri}");
        assert_eq!(
            response
                .headers()
                .get(header::ALLOW)
                .and_then(|value| value.to_str().ok()),
            allow
        );
        let body = timeout(STEP, stream.recv_data())
            .await
            .expect("response ends")
            .expect("valid response stream");
        assert!(body.is_none(), "{uri} must be bodyless");
    }
}

#[tokio::test]
async fn shutdown_sends_goaway_ends_the_event_stream_and_closes_cleanly() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let (relay, (mut send_request, _driver)) = tokio::join!(
        RelayTunnel::establish_with_timing(
            relay_connection,
            relay_hostname(),
            RelayRuntimeGeneration::generate(),
            fast_timing(),
        ),
        raw_endpoint(endpoint_connection.clone()),
    );
    let relay = relay.expect("relay establishes");
    let uri = format!("https://{RELAY_NAME}{TUNNEL_EVENTS_PATH}");
    let (_, mut events) = raw_request(&mut send_request, Method::GET, &uri).await;
    assert!(read_event_block(&mut events).await.is_some());

    let shutdown = tokio::spawn(async move { relay.shutdown(STEP).await });
    let mut ended = false;
    for _ in 0..4 {
        if read_event_block(&mut events).await.is_none() {
            ended = true;
            break;
        }
    }
    assert!(ended, "GOAWAY should end the event stream with FIN");

    let after_goaway = Request::get(&uri).body(()).expect("valid request");
    assert!(send_request.send_request(after_goaway).await.is_err());

    timeout(STEP, shutdown)
        .await
        .expect("shutdown finishes")
        .expect("shutdown task");
    let closed = timeout(STEP, endpoint_connection.closed())
        .await
        .expect("connection closes");
    assert_eq!(
        application_close_code(&closed),
        Some(Code::H3_NO_ERROR.value())
    );
}

#[tokio::test]
async fn dropping_either_handle_closes_the_connection_without_error() {
    let fixture = Fixture::new().expect("fixture");
    let (relay, endpoint) =
        establish_pair(&fixture, RelayRuntimeGeneration::generate(), no_credit()).await;

    drop(relay);

    let closed = timeout(STEP, endpoint.closed())
        .await
        .expect("connection closes");
    assert_eq!(
        application_close_code(&closed),
        Some(Code::H3_NO_ERROR.value())
    );
}

/// How a raw client sends one event-stream request after its HEADERS.
struct RequestShape {
    content_length: Option<&'static str>,
    data: Option<&'static [u8]>,
    trailers: bool,
    finish: bool,
}

/// The Relay's answer: a final status, or a stream reset with its H3 code.
#[derive(Debug, PartialEq)]
enum RequestOutcome {
    Status(StatusCode),
    Reset(Code),
}

async fn send_shaped_events_request(
    send_request: &mut RawSendRequest,
    shape: &RequestShape,
) -> RequestOutcome {
    let mut request = Request::get(format!("https://{RELAY_NAME}{TUNNEL_EVENTS_PATH}"));
    if let Some(length) = shape.content_length {
        request = request.header(header::CONTENT_LENGTH, length);
    }
    let mut stream = send_request
        .send_request(request.body(()).expect("valid request"))
        .await
        .expect("request opens");
    if let Some(data) = shape.data {
        stream
            .send_data(Bytes::from_static(data))
            .await
            .expect("request data sent");
    }
    if shape.trailers {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("x-trailer", "1".parse().expect("valid header"));
        stream.send_trailers(trailers).await.expect("trailers sent");
    }
    if shape.finish {
        stream.finish().await.expect("request ends");
    }
    match timeout(Duration::from_secs(3), stream.recv_response())
        .await
        .expect("the Relay answers")
    {
        Ok(response) => RequestOutcome::Status(response.status()),
        Err(h3::error::StreamError::RemoteTerminate { code, .. }) => RequestOutcome::Reset(code),
        Err(error) => panic!("unexpected stream error: {error:?}"),
    }
}

#[tokio::test]
async fn event_stream_requests_must_be_complete_and_bodyless() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let (relay, (mut send_request, _driver)) = tokio::join!(
        RelayTunnel::establish_with_timing(
            relay_connection,
            relay_hostname(),
            RelayRuntimeGeneration::generate(),
            fast_timing(),
        ),
        raw_endpoint(endpoint_connection),
    );
    let _relay = relay.expect("relay establishes");
    let shape = |content_length, data, trailers, finish| RequestShape {
        content_length,
        data,
        trailers,
        finish,
    };

    for (label, request, expected) in [
        (
            "zero padded length",
            shape(Some("00"), None, false, true),
            RequestOutcome::Status(StatusCode::OK),
        ),
        (
            "content without a length",
            shape(None, Some(b"body"), false, true),
            RequestOutcome::Status(StatusCode::BAD_REQUEST),
        ),
        (
            "trailers",
            shape(None, None, true, true),
            RequestOutcome::Status(StatusCode::BAD_REQUEST),
        ),
        (
            "positive declared length",
            shape(Some("4"), Some(b"body"), false, true),
            RequestOutcome::Status(StatusCode::BAD_REQUEST),
        ),
        (
            "malformed length",
            shape(Some("abc"), None, false, true),
            RequestOutcome::Reset(Code::H3_MESSAGE_ERROR),
        ),
        (
            "conflicting length lists",
            shape(Some("0, 1"), None, false, true),
            RequestOutcome::Reset(Code::H3_MESSAGE_ERROR),
        ),
        (
            "content beyond a zero length",
            shape(Some("0"), Some(b"body"), false, true),
            RequestOutcome::Reset(Code::H3_MESSAGE_ERROR),
        ),
        (
            "request never ends",
            shape(None, None, false, false),
            RequestOutcome::Status(StatusCode::REQUEST_TIMEOUT),
        ),
    ] {
        assert_eq!(
            send_shaped_events_request(&mut send_request, &request).await,
            expected,
            "{label}"
        );
    }
}

/// Read a QUIC varint without pulling bytes from the next HTTP/3 field.
async fn read_varint(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> u64 {
    use tokio::io::AsyncReadExt;
    let mut first = [0];
    stream.read_exact(&mut first).await.expect("varint starts");
    let width = 1_usize << (first[0] >> 6);
    let mut value = u64::from(first[0] & 0x3f);
    for _ in 1..width {
        let mut byte = [0];
        stream.read_exact(&mut byte).await.expect("varint ends");
        value = (value << 8) | u64::from(byte[0]);
    }
    value
}

async fn advertised_settings(
    connection: &quinn::Connection,
) -> std::collections::BTreeMap<u64, u64> {
    timeout(STEP, async {
        loop {
            let mut stream = connection.accept_uni().await.expect("H3 uni stream");
            if read_varint(&mut stream).await != 0 {
                continue;
            }
            assert_eq!(read_varint(&mut stream).await, 4, "SETTINGS is first");
            let length = read_varint(&mut stream).await;
            assert!(length <= 1024, "bounded test SETTINGS payload");
            let mut payload = vec![0; usize::try_from(length).expect("small length")];
            stream
                .read_exact(&mut payload)
                .await
                .expect("SETTINGS payload");
            let mut payload = payload.as_slice();
            let mut settings = std::collections::BTreeMap::new();
            while !payload.is_empty() {
                let id = read_varint(&mut payload).await;
                let value = read_varint(&mut payload).await;
                assert!(settings.insert(id, value).is_none(), "no duplicate setting");
            }
            return settings;
        }
    })
    .await
    .expect("SETTINGS arrive")
}

async fn advertised_header_bound(connection: &quinn::Connection) -> u64 {
    *advertised_settings(connection)
        .await
        .get(&6)
        .expect("header bound")
}

#[tokio::test]
async fn both_peers_advertise_a_16_kib_header_section_bound() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let relay = RelayTunnel::establish(
        relay_connection,
        relay_hostname(),
        RelayRuntimeGeneration::generate(),
    )
    .await
    .expect("Relay establishes");
    assert_eq!(advertised_header_bound(&endpoint_connection).await, 16_384);
    drop(relay);

    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let endpoint = tokio::spawn(async move {
        EndpointTunnel::establish(endpoint_connection, &relay_hostname(), no_credit()).await
    });
    assert_eq!(advertised_header_bound(&relay_connection).await, 16_384);
    endpoint.abort();
}

#[tokio::test]
async fn oversized_request_headers_are_bodyless_rejections_before_handler_spawn_and_allow_reuse() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let relay = RelayTunnel::establish(
        relay_connection,
        relay_hostname(),
        RelayRuntimeGeneration::generate(),
    )
    .await
    .expect("Relay establishes");
    // Send before polling the raw Endpoint driver, so its cached SETTINGS cannot prevent this
    // deliberately over-limit request from reaching the Relay.
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(endpoint_connection))
        .await
        .expect("raw Endpoint");
    let request = Request::get(format!("https://{RELAY_NAME}{TUNNEL_EVENTS_PATH}"))
        .header("x-padding", "a".repeat(16_384))
        .body(())
        .expect("valid request");
    let mut stream = timeout(STEP, sender.send_request(request))
        .await
        .expect("request opens promptly")
        .expect("raw Endpoint has not received SETTINGS");
    stream.finish().await.expect("request FIN");
    let driver = tokio::spawn(async move {
        let _ = poll_fn(|context| driver.poll_close(context)).await;
    });
    let response = timeout(STEP, stream.recv_response())
        .await
        .expect("rejection arrives")
        .expect("bodyless rejection response");
    assert_eq!(
        response.status(),
        StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
    );
    assert!(
        timeout(STEP, stream.recv_data())
            .await
            .expect("response ends")
            .expect("valid body")
            .is_none()
    );
    assert_eq!(relay.handlers_spawned(), 0);

    let (response, mut events) = raw_request(
        &mut sender,
        Method::GET,
        &format!("https://{RELAY_NAME}{TUNNEL_EVENTS_PATH}"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        read_event_block(&mut events)
            .await
            .expect("snapshot event")
            .contains("event: snapshot")
    );
    assert_eq!(relay.handlers_spawned(), 1);
    driver.abort();
}

#[tokio::test]
async fn a_stalled_header_section_does_not_block_other_requests() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let relay = RelayTunnel::establish(
        relay_connection,
        relay_hostname(),
        RelayRuntimeGeneration::generate(),
    )
    .await
    .expect("Relay establishes");
    let (mut stalled_send, _stalled_recv) =
        endpoint_connection.open_bi().await.expect("raw stream");
    // HEADERS type with no length or payload, kept open beyond the valid request's deadline.
    stalled_send.write_all(&[1]).await.expect("partial HEADERS");
    let (mut sender, driver) = raw_endpoint(endpoint_connection).await;
    let (response, _) = timeout(
        STEP,
        raw_request(
            &mut sender,
            Method::GET,
            &format!("https://{RELAY_NAME}/unknown"),
        ),
    )
    .await
    .expect("valid request finishes before the stalled header's five-second deadline");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(relay.handlers_spawned(), 1);
    driver.abort();
}

/// Accept the mandatory session while a fake Relay exercises event-stream behavior.
async fn accept_raw_session(connection: &mut RawServerConnection) -> RawServerStream {
    let (request, mut stream) = accept_raw_request(connection).await;
    assert_eq!(request.method(), Method::CONNECT);
    assert_eq!(request.uri().path(), super::TUNNEL_SESSION_PATH);
    stream
        .send_response(
            Response::builder()
                .status(StatusCode::OK)
                .body(())
                .expect("response"),
        )
        .await
        .expect("session accepted");
    stream
}
