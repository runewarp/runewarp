//! Loopback tests for WebTransport Tunnel connections.
//!
//! Each test runs a real Quinn/rustls connection with required mTLS. Raw WebTransport peers built
//! on `web-transport-quinn` stand in for the other side where a test needs to observe or violate
//! the wire contract.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use quinn::{ConnectionError, Endpoint};
use rcgen::generate_simple_self_signed;
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::BufReader;
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};
use web_transport_quinn::proto::{
    ConnectError as ProtoConnectError, ConnectRequest, ConnectResponse, Setting, Settings,
    VarInt as ProtoVarInt,
};
use web_transport_quinn::{SessionError, WebTransportError};

use super::control::{
    ControlMessage, ControlRead, KIND_CONTROL, kind_prefix, read_control, read_varint,
};
use super::events::{RelayRuntimeGeneration, TunnelEventState};
use super::join::Availability;
use super::{
    EndpointTunnel, RelayTunnel, TUNNEL_PATH, TunnelError, TunnelTiming,
    make_endpoint_tunnel_h3_config, make_relay_tunnel_h3_config,
};
use crate::quic::StaticEndpointIdentityAdmission;
use crate::tls_material::{certificate_chain_from_pem, private_key_from_pem};
use crate::{EndpointIdentity, RelayHostname, generate_endpoint_identity};

mod candidates;
mod contention;
mod contexts;
mod control;
mod join;
mod links;
mod sessions;
mod snapshots;
mod stalled;
mod streams;
mod withdrawal;

const RELAY_NAME: &str = "tunnel.example.test";
const STEP: Duration = Duration::from_secs(2);

fn fast_timing() -> TunnelTiming {
    TunnelTiming {
        initial_state_deadline: Duration::from_millis(300),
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

fn tunnel_url(authority: &str, path: &str) -> url::Url {
    url::Url::parse(&format!("https://{authority}{path}")).expect("valid URL")
}

fn current(generation: RelayRuntimeGeneration) -> ControlMessage {
    ControlMessage::Snapshot(TunnelEventState::current(generation))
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

    /// The fixture Endpoint's QUIC configuration with a test-specific transport.
    fn endpoint_config(&self, transport: quinn::TransportConfig) -> quinn::ClientConfig {
        let mut roots = RootCertStore::empty();
        for certificate in
            certificate_chain_from_pem(self.relay_certificate_pem.as_bytes()).expect("certificate")
        {
            roots.add(certificate).expect("root");
        }
        let mut config = make_endpoint_tunnel_h3_config(
            roots,
            certificate_chain_from_pem(self.endpoint_certificate_pem.as_bytes()).expect("chain"),
            private_key_from_pem(self.endpoint_key_pem.as_bytes()).expect("key"),
        )
        .expect("endpoint config");
        config.transport_config(Arc::new(transport));
        config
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

/// WebTransport session close code a peer reported, from its capsule or its mapped QUIC close.
fn session_code(error: &SessionError) -> Option<u32> {
    match error {
        SessionError::WebTransportError(WebTransportError::Closed(code, _)) => Some(*code),
        SessionError::ConnectionError(error) => connection_code(error),
        _ => None,
    }
}

async fn wait_for_code(session: &web_transport_quinn::Session, code: u32) {
    let closed = timeout(STEP, session.closed()).await.expect("peer closes");
    assert_eq!(session_code(&closed), Some(code), "{closed:?}");
}

/// WebTransport session close code carried by a peer's mapped QUIC application close.
fn connection_code(error: &ConnectionError) -> Option<u32> {
    match error {
        ConnectionError::ApplicationClosed(close) => {
            web_transport_quinn::proto::error_from_http3(close.error_code.into_inner())
        }
        _ => None,
    }
}

/// Whether a connection ended as an orderly close: session code 0, or a local close after the
/// peer's code-0 capsule.
fn clean_close(error: &ConnectionError) -> bool {
    matches!(error, ConnectionError::LocallyClosed) || connection_code(error) == Some(0)
}

/// One side of a raw Tunnel control stream with a cancel-safe line buffer.
struct RawControl {
    send: web_transport_quinn::SendStream,
    recv: BufReader<web_transport_quinn::RecvStream>,
    line: Vec<u8>,
}

impl RawControl {
    fn new(send: web_transport_quinn::SendStream, recv: web_transport_quinn::RecvStream) -> Self {
        Self {
            send,
            recv: BufReader::new(recv),
            line: Vec::new(),
        }
    }

    async fn write(&mut self, bytes: &[u8]) {
        self.send.write_all(bytes).await.expect("control write");
    }

    async fn send(&mut self, message: &ControlMessage) {
        self.write(&message.encode()).await;
    }

    async fn read(&mut self) -> ControlRead {
        timeout(STEP, read_control(&mut self.recv, &mut self.line))
            .await
            .expect("control line arrives")
    }

    async fn read_message(&mut self) -> ControlMessage {
        match self.read().await {
            ControlRead::Message(message) => message,
            other => panic!("expected a control message, got {other:?}"),
        }
    }
}

/// A raw Relay peer: an accepted CONNECT and the Endpoint's control stream, kind already read.
struct RawRelay {
    session: web_transport_quinn::Session,
    control: RawControl,
}

impl RawRelay {
    /// Accept CONNECT and the control stream on `connection`, without sending a snapshot.
    async fn accept(connection: quinn::Connection) -> Self {
        let request = timeout(STEP, web_transport_quinn::Request::accept(connection))
            .await
            .expect("CONNECT arrives")
            .expect("valid CONNECT");
        let session = request
            .respond(ConnectResponse::default().with_protocol(TUNNEL_CONTRACT))
            .await
            .expect("session accepted");
        let (send, mut recv) = timeout(STEP, session.accept_bi())
            .await
            .expect("control stream arrives")
            .expect("control stream");
        assert_eq!(
            read_varint(&mut recv).await.expect("kind"),
            KIND_CONTROL,
            "the first Endpoint stream is the control stream"
        );
        Self {
            session,
            control: RawControl::new(send, recv),
        }
    }
}

impl RawRelay {
    /// Read the Endpoint's `join` and accept all of it.
    async fn answer_join(&mut self) {
        let ControlMessage::Join { offer, .. } = self.control.read_message().await else {
            panic!("the Endpoint joins after the first snapshot");
        };
        self.control.send(&ControlMessage::Joined(offer)).await;
    }
}

/// What a raw Endpoint offers and a production Endpoint offers by default.
const VISITORS: Availability = Availability {
    visitor: true,
    peer: false,
};

// Spelled out here, so a change to what goes on the wire fails these tests.
const TUNNEL_CONTRACT: &str = "runewarp-tunnel.1";

/// The raw CONNECT answer to an Endpoint offering `protocols`.
async fn connect_offering(
    connection: quinn::Connection,
    protocols: &[&str],
) -> Result<web_transport_quinn::Session, web_transport_quinn::ClientError> {
    let request = ConnectRequest::new(tunnel_url(RELAY_NAME, TUNNEL_PATH))
        .with_protocols(protocols.iter().map(|protocol| (*protocol).to_owned()));
    timeout(
        STEP,
        web_transport_quinn::Session::connect(connection, request),
    )
    .await
    .expect("CONNECT answered")
}

/// A raw Endpoint peer: an open session and control stream, kind already written.
struct RawEndpoint {
    session: web_transport_quinn::Session,
    control: RawControl,
}

impl RawEndpoint {
    async fn connect(connection: quinn::Connection) -> Self {
        let session = connect_offering(connection, &[TUNNEL_CONTRACT])
            .await
            .expect("session accepted");
        Self::open(session).await
    }

    /// Open the control stream on an accepted `session`.
    async fn open(session: web_transport_quinn::Session) -> Self {
        let (mut send, recv) = session.open_bi().await.expect("control stream");
        send.write_all(&kind_prefix(KIND_CONTROL))
            .await
            .expect("control kind");
        Self {
            session,
            control: RawControl::new(send, recv),
        }
    }

    /// Connect, read the Relay's first snapshot and join offering to host Visitors.
    async fn joined(connection: quinn::Connection) -> (Self, TunnelEventState) {
        let mut endpoint = Self::connect(connection).await;
        let state = endpoint.join_first().await;
        (endpoint, state)
    }

    /// Read the Relay's first snapshot and join its generation.
    async fn join_first(&mut self) -> TunnelEventState {
        let ControlMessage::Snapshot(state) = self.control.read_message().await else {
            panic!("the first Relay message is a snapshot");
        };
        self.join(state.relay_generation).await;
        state
    }

    /// Join `generation` offering to host Visitors, and read the acknowledgement past any
    /// snapshots.
    async fn join(&mut self, generation: RelayRuntimeGeneration) {
        self.control
            .send(&ControlMessage::Join {
                generation,
                offer: VISITORS,
            })
            .await;
        loop {
            match self.control.read_message().await {
                ControlMessage::Joined(effective) => {
                    assert_eq!(effective, VISITORS);
                    return;
                }
                ControlMessage::Snapshot(_) => {}
                other => panic!("expected the join acknowledgement, got {other:?}"),
            }
        }
    }
}

/// Establish a production Endpoint against `relay`'s raw side, which answers with `first`.
async fn endpoint_against_raw_relay(
    relay_connection: quinn::Connection,
    endpoint_connection: quinn::Connection,
    first: &ControlMessage,
) -> (RawRelay, EndpointTunnel) {
    let endpoint = tokio::spawn(async move {
        EndpointTunnel::establish_with_timing(
            endpoint_connection,
            &relay_hostname(),
            no_credit(),
            fast_timing(),
        )
        .await
    });
    let mut relay = RawRelay::accept(relay_connection).await;
    relay.control.send(first).await;
    relay.answer_join().await;
    let endpoint = timeout(STEP, endpoint)
        .await
        .expect("Endpoint establishes")
        .expect("task")
        .expect("Endpoint passes the gate");
    (relay, endpoint)
}

/// The WebTransport bidirectional stream header for session 0: signal `0x41`, then the CONNECT
/// stream ID.
const SESSION_ZERO_BIDI: [u8; 3] = [0x40, 0x41, 0x00];

/// SETTINGS a `web-transport-quinn` peer sends: draft-07 and earlier, one session, 16 KiB headers.
fn crate_settings() -> Settings {
    let mut settings = Settings::default();
    settings.enable_webtransport(1);
    settings
}

/// SETTINGS of a peer that knows only WebTransport draft-02.
fn draft02_settings() -> Settings {
    let mut settings = Settings::default();
    for (id, value) in [(0x06, 16_384), (0x33, 1), (0xff_d277, 1), (0x2b60_3742, 1)] {
        settings.insert(
            Setting(ProtoVarInt::from_u32(id)),
            ProtoVarInt::from_u32(value),
        );
    }
    settings
}

/// A HEADERS frame carrying a WebTransport CONNECT to `url` under the Tunnel contract.
fn connect_frame(url: url::Url) -> Vec<u8> {
    let mut frame = Vec::new();
    ConnectRequest::new(url)
        .with_protocol(TUNNEL_CONTRACT)
        .encode(&mut frame)
        .expect("valid CONNECT");
    frame
}

/// A HEADERS frame carrying a CONNECT response with `status`, selecting the Tunnel contract on
/// success.
fn response_frame(status: http::StatusCode) -> Vec<u8> {
    let mut frame = Vec::new();
    let response = ConnectResponse::new(status);
    let response = if status.is_success() {
        response.with_protocol(TUNNEL_CONTRACT)
    } else {
        response
    };
    response.encode(&mut frame).expect("valid response");
    frame
}

/// A HEADERS frame whose declared field section is one byte over the 16 KiB bound.
fn oversized_headers_frame() -> Vec<u8> {
    let length = 16 * 1024 + 1;
    let mut frame = vec![0x01];
    ProtoVarInt::from_u32(length).encode(&mut frame);
    frame.resize(frame.len() + length as usize, 0);
    frame
}

/// A peer outside `web-transport-quinn` that drives HTTP/3 SETTINGS, CONNECT and WebTransport
/// stream headers by hand.
struct RawH3 {
    connection: quinn::Connection,
    _settings: quinn::SendStream,
    connect_send: quinn::SendStream,
    connect_recv: quinn::RecvStream,
}

impl RawH3 {
    async fn send_settings(
        connection: &quinn::Connection,
        settings: &Settings,
    ) -> quinn::SendStream {
        let mut send = connection.open_uni().await.expect("HTTP/3 control stream");
        settings.write(&mut send).await.expect("SETTINGS");
        send
    }

    /// As a client: send `settings`, then the CONNECT `frame` on stream 0.
    async fn connect(connection: quinn::Connection, settings: &Settings, frame: &[u8]) -> Self {
        let settings = Self::send_settings(&connection, settings).await;
        let (mut connect_send, connect_recv) = connection.open_bi().await.expect("CONNECT stream");
        assert_eq!(connect_send.id().index(), 0, "CONNECT is stream 0");
        connect_send.write_all(frame).await.expect("CONNECT");
        Self {
            connection,
            _settings: settings,
            connect_send,
            connect_recv,
        }
    }

    /// The peer's CONNECT response.
    async fn response(&mut self) -> Result<ConnectResponse, ProtoConnectError> {
        timeout(STEP, ConnectResponse::read(&mut self.connect_recv))
            .await
            .expect("CONNECT answered")
    }

    /// As a server: send `settings`, then read the peer's CONNECT.
    async fn accept(connection: quinn::Connection, settings: &Settings) -> (Self, ConnectRequest) {
        let settings = Self::send_settings(&connection, settings).await;
        let (connect_send, mut connect_recv) = timeout(STEP, connection.accept_bi())
            .await
            .expect("CONNECT arrives")
            .expect("CONNECT stream");
        let request = ConnectRequest::read(&mut connect_recv)
            .await
            .expect("valid CONNECT");
        (
            Self {
                connection,
                _settings: settings,
                connect_send,
                connect_recv,
            },
            request,
        )
    }

    async fn respond(&mut self, frame: &[u8]) {
        self.connect_send.write_all(frame).await.expect("response");
    }

    /// Open a session-0 bidirectional stream that starts with `kind`.
    async fn open(&self, kind: u64) -> (quinn::SendStream, quinn::RecvStream) {
        let (mut send, recv) = self.connection.open_bi().await.expect("stream credit");
        send.write_all(&SESSION_ZERO_BIDI).await.expect("header");
        send.write_all(&kind_prefix(kind)).await.expect("kind");
        (send, recv)
    }

    /// Accept a session-0 bidirectional stream and read its kind.
    async fn accept_stream(&self) -> (quinn::SendStream, BufReader<quinn::RecvStream>, u64) {
        let (send, recv) = timeout(STEP, self.connection.accept_bi())
            .await
            .expect("stream arrives")
            .expect("stream");
        let mut recv = BufReader::new(recv);
        let mut header = [0; 3];
        tokio::io::AsyncReadExt::read_exact(&mut recv, &mut header)
            .await
            .expect("header");
        assert_eq!(header, SESSION_ZERO_BIDI);
        let kind = read_varint(&mut recv).await.expect("kind");
        (send, recv, kind)
    }
}

/// Read one control line from a raw stream.
async fn raw_control_line(
    recv: &mut BufReader<quinn::RecvStream>,
    line: &mut Vec<u8>,
) -> ControlRead {
    timeout(STEP, read_control(recv, line))
        .await
        .expect("control line arrives")
}

/// As a raw Relay on raw streams: read the Endpoint's `join` and accept all of it.
async fn raw_answer_join(send: &mut quinn::SendStream, recv: &mut BufReader<quinn::RecvStream>) {
    let mut line = Vec::new();
    let ControlRead::Message(ControlMessage::Join { offer, .. }) =
        raw_control_line(recv, &mut line).await
    else {
        panic!("the Endpoint joins after the first snapshot");
    };
    send.write_all(&ControlMessage::Joined(offer).encode())
        .await
        .expect("joined");
}

/// As a raw Endpoint on raw streams: read the first snapshot, join offering to host Visitors and
/// read the acknowledgement. Returns the snapshot.
async fn raw_join(
    send: &mut quinn::SendStream,
    recv: &mut BufReader<quinn::RecvStream>,
) -> TunnelEventState {
    let mut line = Vec::new();
    let ControlRead::Message(ControlMessage::Snapshot(state)) =
        raw_control_line(recv, &mut line).await
    else {
        panic!("the first Relay message is a snapshot");
    };
    let join = ControlMessage::Join {
        generation: state.relay_generation,
        offer: VISITORS,
    };
    send.write_all(&join.encode()).await.expect("join");
    assert!(matches!(
        raw_control_line(recv, &mut line).await,
        ControlRead::Message(ControlMessage::Joined(VISITORS))
    ));
    state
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
async fn a_control_stream_ending_before_the_first_snapshot_closes_with_code_one() {
    for reset in [false, true] {
        let fixture = Fixture::new().expect("fixture");
        let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
        let endpoint = tokio::spawn(async move {
            EndpointTunnel::establish_with_timing(
                endpoint_connection,
                &relay_hostname(),
                no_credit(),
                fast_timing(),
            )
            .await
        });
        let mut relay = RawRelay::accept(relay_connection).await;
        if reset {
            relay.control.send.reset(0).expect("reset");
        } else {
            relay.control.send.finish().expect("FIN");
        }

        let result = timeout(STEP, endpoint)
            .await
            .expect("rejects")
            .expect("task");
        assert!(
            matches!(result, Err(TunnelError::ControlStreamEnded)),
            "reset={reset}: {:?}",
            result.err()
        );
        let closed = timeout(STEP, relay.session.closed())
            .await
            .expect("Relay sees close");
        assert_eq!(session_code(&closed), Some(1), "reset={reset}");
    }
}

#[tokio::test]
async fn endpoint_rejects_an_incompatible_first_line_and_closes_with_code_one() {
    let null_hint = format!(
        "{{\"type\":\"snapshot\",\"generation\":\"{}\",\"replacement_generation\":null}}\n",
        RelayRuntimeGeneration::generate()
    );
    for (line, reason) in [
        (null_hint.into_bytes(), "malformed-control-message"),
        (b"not json\n".to_vec(), "malformed-control-message"),
        (
            // A UUIDv4 is not a Relay runtime generation.
            b"{\"type\":\"snapshot\",\"generation\":\"0b7e4a52-4c0f-4c9a-9d55-6a6f0e3b1c2d\"}\n"
                .to_vec(),
            "invalid-generation",
        ),
    ] {
        let fixture = Fixture::new().expect("fixture");
        let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
        let endpoint = tokio::spawn(async move {
            EndpointTunnel::establish_with_timing(
                endpoint_connection,
                &relay_hostname(),
                no_credit(),
                fast_timing(),
            )
            .await
        });
        let mut relay = RawRelay::accept(relay_connection).await;
        relay.control.write(&line).await;

        let result = timeout(STEP, endpoint)
            .await
            .expect("rejects")
            .expect("task");
        assert!(
            matches!(result, Err(TunnelError::Incompatible(actual)) if actual == reason),
            "{reason}: {:?}",
            result.err()
        );
        let closed = timeout(STEP, relay.session.closed())
            .await
            .expect("Relay sees close");
        assert_eq!(session_code(&closed), Some(1), "{reason}");
    }
}

#[tokio::test]
async fn only_a_snapshot_passes_the_gate_and_unknown_lines_are_ignored() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let endpoint = tokio::spawn(async move {
        EndpointTunnel::establish_with_timing(
            endpoint_connection,
            &relay_hostname(),
            no_credit(),
            fast_timing(),
        )
        .await
    });
    let mut relay = RawRelay::accept(relay_connection).await;
    relay
        .control
        .write(b"{\"type\":\"keepalive\",\"extra\":1}\n")
        .await;
    let result = timeout(STEP, endpoint)
        .await
        .expect("deadline")
        .expect("task");
    assert!(
        matches!(result, Err(TunnelError::InitialStateTimeout)),
        "{:?}",
        result.err()
    );
    assert_eq!(
        session_code(&timeout(STEP, relay.session.closed()).await.expect("closed")),
        Some(0)
    );

    // The same unknown line followed by a snapshot passes.
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let generation = RelayRuntimeGeneration::generate();
    let endpoint = tokio::spawn(async move {
        EndpointTunnel::establish_with_timing(
            endpoint_connection,
            &relay_hostname(),
            no_credit(),
            fast_timing(),
        )
        .await
    });
    let mut relay = RawRelay::accept(relay_connection).await;
    relay
        .control
        .write(b"{\"type\":\"keepalive\",\"extra\":1}\n")
        .await;
    relay.control.send(&current(generation)).await;
    relay.answer_join().await;
    let endpoint = timeout(STEP, endpoint)
        .await
        .expect("establishes")
        .expect("task")
        .expect("gate passes");
    assert_eq!(endpoint.relay_generation(), generation);
}

#[tokio::test]
async fn endpoint_closes_with_code_one_when_the_generation_changes_on_one_connection() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let (mut relay, endpoint) = endpoint_against_raw_relay(
        relay_connection,
        endpoint_connection,
        &current(RelayRuntimeGeneration::generate()),
    )
    .await;

    relay
        .control
        .send(&current(RelayRuntimeGeneration::generate()))
        .await;

    let closed = timeout(STEP, relay.session.closed())
        .await
        .expect("Endpoint closes");
    assert_eq!(session_code(&closed), Some(1));
    drop(endpoint);
}

#[tokio::test]
async fn shutdown_seals_placement_sends_drain_and_closes_cleanly() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let (relay, (mut endpoint, _)) = tokio::join!(
        RelayTunnel::establish_with_timing(
            relay_connection,
            relay_hostname(),
            RelayRuntimeGeneration::generate(),
            fast_timing(),
        ),
        RawEndpoint::joined(endpoint_connection),
    );
    let relay = Arc::new(relay.expect("Relay establishes"));

    let shutdown = tokio::spawn({
        let relay = relay.clone();
        async move { relay.shutdown(STEP).await }
    });
    assert!(matches!(
        endpoint.control.read_message().await,
        ControlMessage::Drain
    ));
    assert!(!relay.accepts_visitors(), "placement is sealed");
    assert!(relay.open_tunnel_stream(STEP).await.is_err());

    // A drained Endpoint closes the session with code 0, which ends shutdown.
    endpoint.session.close(0, b"drained");
    timeout(STEP, shutdown)
        .await
        .expect("shutdown finishes")
        .expect("shutdown task");
    assert!(clean_close(&relay.closed().await));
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
    assert_eq!(connection_code(&closed), Some(0));

    let (relay, endpoint) =
        establish_pair(&fixture, RelayRuntimeGeneration::generate(), no_credit()).await;
    drop(endpoint);
    let closed = timeout(STEP, relay.closed())
        .await
        .expect("connection closes");
    assert_eq!(connection_code(&closed), Some(0));
}
