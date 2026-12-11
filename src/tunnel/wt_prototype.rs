//! PROTOTYPE, never merge. Throwaway carrier for "WebTransport - Prototype the dedicated
//! WebTransport Tunnel carrier" (runewarp/runewarp#518).
//!
//! Question: does `web-transport-quinn` =0.14.0 on Quinn 0.11.12 / quinn-proto 0.11.19 pass
//! Runewarp's Tunnel invariants with the in-session signaling from #517? Each test is one gate.
//! The real crypto provider, pinned-identity mTLS and `VisitorCredits` controller are used as is;
//! the Relay and Endpoint here are minimal stand-ins for `src/tunnel/{relay,endpoint}.rs`.
//!
//! Run: `cargo test wt_prototype`.

use std::collections::HashMap;
use std::error::Error;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use h3::error::StreamError;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Runtime, TransportConfig, UdpPoller};
use quinn_proto::{ConnectionId, ConnectionIdGenerator, InvalidCid};
use rcgen::generate_simple_self_signed;
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader, ReadBuf,
};
use tokio::sync::{Mutex, Semaphore, mpsc, watch};
use tokio::time::{Instant, sleep_until, timeout};
use url::Url;
use web_transport_quinn as wtq;

use super::credit::{CreditMaintenance, VisitorCredits};
use super::stream::{RecvHalf, SendHalf, TunnelStream};
use super::{MAX_IDLE_VISITOR_CREDIT, make_endpoint_tunnel_h3_config, make_relay_tunnel_h3_config};
use crate::quic::StaticEndpointIdentityAdmission;
use crate::tls_material::{certificate_chain_from_pem, private_key_from_pem};
use crate::{EndpointIdentity, generate_endpoint_identity};

type Res<T> = Result<T, Box<dyn Error + Send + Sync>>;

const RELAY_NAME: &str = "tunnel.example.test";
const TUNNEL_PATH: &str = "/v1/tunnel";
const STEP: Duration = Duration::from_secs(2);
const KIND_CONTROL: u64 = 0x00;
const KIND_VISITOR_TCP: u64 = 0x01;
const MAX_CONTROL_LINE: usize = 4096;
/// The Relay allows the Endpoint CONNECT plus the control stream.
const ENDPOINT_BIDI_STREAMS: u8 = 2;
const CLOSE_ORDERLY: u32 = 0;
const CLOSE_PROTOCOL: u32 = 1;

fn tunnel_url() -> Url {
    format!("https://{RELAY_NAME}{TUNNEL_PATH}")
        .parse()
        .expect("valid URL")
}

fn localhost() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

// ---------------------------------------------------------------------------------------------
// Varints and control lines
// ---------------------------------------------------------------------------------------------

fn varint(value: u64) -> Bytes {
    let mut buf = BytesMut::new();
    put_varint(&mut buf, value);
    buf.freeze()
}

fn put_varint(buf: &mut BytesMut, value: u64) {
    match value {
        0..=0x3f => buf.put_u8(value as u8),
        0x40..=0x3fff => buf.put_u16(0x4000 | value as u16),
        0x4000..=0x3fff_ffff => buf.put_u32(0x8000_0000 | value as u32),
        _ => buf.put_u64(0xc000_0000_0000_0000 | value),
    }
}

async fn read_varint<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<u64> {
    let first = reader.read_u8().await?;
    let len = 1usize << (first >> 6);
    let mut value = u64::from(first & 0x3f);
    for _ in 1..len {
        value = (value << 8) | u64::from(reader.read_u8().await?);
    }
    Ok(value)
}

fn decode_varint(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let first = *bytes.first()?;
    let len = 1usize << (first >> 6);
    let head = bytes.get(..len)?;
    let mut value = u64::from(first & 0x3f);
    for byte in &head[1..] {
        value = (value << 8) | u64::from(*byte);
    }
    Some((value, &bytes[len..]))
}

fn line(value: serde_json::Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(&value).expect("JSON");
    bytes.push(b'\n');
    bytes
}

/// One JSON Lines control message, capped at [`MAX_CONTROL_LINE`] bytes including LF.
async fn read_control<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> io::Result<Option<serde_json::Value>> {
    let mut bytes = Vec::new();
    let read = reader
        .take(MAX_CONTROL_LINE as u64)
        .read_until(b'\n', &mut bytes)
        .await?;
    if read == 0 {
        return Ok(None);
    }
    if bytes.last() != Some(&b'\n') {
        return Err(io::Error::other("control line over 4 KiB or truncated"));
    }
    bytes.pop();
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(io::Error::other)
}

fn message_type(message: &serde_json::Value) -> &str {
    message
        .get("type")
        .and_then(|kind| kind.as_str())
        .unwrap_or("")
}

/// A canonical UUIDv7, as today's snapshot validation requires.
fn valid_generation(value: Option<&serde_json::Value>) -> Option<String> {
    let text = value?.as_str()?;
    let uuid = uuid::Uuid::parse_str(text).ok()?;
    (uuid.get_version_num() == 7 && uuid.hyphenated().to_string() == text).then(|| text.to_owned())
}

// ---------------------------------------------------------------------------------------------
// Gate: custom AsyncUdpSocket and cryptographic ConnectionIdGenerator
// ---------------------------------------------------------------------------------------------

/// A caller-owned socket wrapper: the shape a shared `443/udp` demux needs.
#[derive(Debug)]
struct CountingSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    sent: Arc<AtomicUsize>,
}

impl AsyncUdpSocket for CountingSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }
    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.sent.fetch_add(1, Ordering::Relaxed);
        self.inner.try_send(transmit)
    }
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(cx, bufs, meta)
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

const CID_LEN: usize = 16;

/// Random nonce plus a keyed SHA-256 tag, so the socket owner can authenticate its own CIDs.
struct KeyedCids {
    key: [u8; 32],
    issued: Arc<AtomicUsize>,
}

fn cid_tag(key: &[u8; 32], nonce: &[u8]) -> [u8; 8] {
    let digest = Sha256::new()
        .chain_update(key)
        .chain_update(nonce)
        .finalize();
    let mut tag = [0; 8];
    tag.copy_from_slice(&digest[..8]);
    tag
}

impl ConnectionIdGenerator for KeyedCids {
    fn generate_cid(&mut self) -> ConnectionId {
        let nonce: [u8; 8] = rand::random();
        let mut cid = [0; CID_LEN];
        cid[..8].copy_from_slice(&nonce);
        cid[8..].copy_from_slice(&cid_tag(&self.key, &nonce));
        self.issued.fetch_add(1, Ordering::Relaxed);
        ConnectionId::new(&cid)
    }
    fn validate(&self, cid: &ConnectionId) -> Result<(), InvalidCid> {
        if cid.len() == CID_LEN && cid[8..] == cid_tag(&self.key, &cid[..8]) {
            Ok(())
        } else {
            Err(InvalidCid)
        }
    }
    fn cid_len(&self) -> usize {
        CID_LEN
    }
    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

#[derive(Clone, Default)]
struct Counters {
    sent: Arc<AtomicUsize>,
    cids: Arc<AtomicUsize>,
}

fn endpoint_config(counters: &Counters) -> quinn::EndpointConfig {
    let mut config = quinn::EndpointConfig::default();
    let key: [u8; 32] = rand::random();
    let issued = counters.cids.clone();
    config.cid_generator(move || {
        Box::new(KeyedCids {
            key,
            issued: issued.clone(),
        })
    });
    config
}

fn quic_endpoint(
    server: Option<quinn::ServerConfig>,
    counters: &Counters,
) -> io::Result<quinn::Endpoint> {
    let runtime = Arc::new(quinn::TokioRuntime);
    let inner = runtime.wrap_udp_socket(std::net::UdpSocket::bind(localhost())?)?;
    let socket = Arc::new(CountingSocket {
        inner,
        sent: counters.sent.clone(),
    });
    quinn::Endpoint::new_with_abstract_socket(endpoint_config(counters), server, socket, runtime)
}

fn transport(relay: bool) -> TransportConfig {
    let mut transport = super::config::base_transport_config();
    if relay {
        transport.max_concurrent_bidi_streams(ENDPOINT_BIDI_STREAMS.into());
        transport.keep_alive_interval(None);
    } else {
        transport.max_concurrent_bidi_streams(0_u8.into());
        transport.keep_alive_interval(Some(crate::quic::KEEPALIVE_INTERVAL));
    }
    // Inner links need room for a 1200-byte inner QUIC packet plus the datagram headers.
    transport.initial_mtu(1452);
    transport
}

// ---------------------------------------------------------------------------------------------
// Fixture: production pinned-identity mTLS, controlled X25519MLKEM768 crypto
// ---------------------------------------------------------------------------------------------

struct Fixture {
    relay: quinn::Endpoint,
    endpoint: quinn::Endpoint,
    server_config: quinn::ServerConfig,
    client_config: quinn::ClientConfig,
    counters: Counters,
}

impl Fixture {
    fn new() -> Res<Self> {
        Self::with_admitted(None)
    }

    fn with_admitted(admitted: Option<EndpointIdentity>) -> Res<Self> {
        let relay = generate_simple_self_signed(vec![RELAY_NAME.to_owned()])?;
        let relay_certificate = CertificateDer::from(relay.cert);
        let relay_key: PrivateKeyDer<'static> =
            PrivatePkcs8KeyDer::from(relay.signing_key.serialize_der()).into();
        let generated = generate_endpoint_identity()?;
        let endpoint_chain = certificate_chain_from_pem(generated.certificate_pem.as_bytes())?;
        let endpoint_key = private_key_from_pem(generated.private_key_pem.as_bytes())?;
        let admitted = admitted.unwrap_or(generated.endpoint_identity);

        let mut server_config = make_relay_tunnel_h3_config(
            vec![relay_certificate.clone()],
            relay_key,
            Arc::new(StaticEndpointIdentityAdmission::from_identities(&[
                admitted,
            ])),
        )?;
        server_config.transport_config(Arc::new(transport(true)));
        let mut roots = RootCertStore::empty();
        roots.add(relay_certificate)?;
        let mut client_config =
            make_endpoint_tunnel_h3_config(roots, endpoint_chain, endpoint_key)?;
        client_config.transport_config(Arc::new(transport(false)));

        let counters = Counters::default();
        Ok(Self {
            relay: quic_endpoint(Some(server_config.clone()), &counters)?,
            endpoint: quic_endpoint(None, &counters)?,
            server_config,
            client_config,
            counters,
        })
    }

    /// One authenticated QUIC handshake: `(Relay side, Endpoint side)`.
    async fn connect(&self) -> Res<(quinn::Connection, quinn::Connection)> {
        let addr = self.relay.local_addr()?;
        let accept = async {
            let incoming = self.relay.accept().await.ok_or("Relay socket closed")?;
            Ok::<_, Box<dyn Error + Send + Sync>>(incoming.await?)
        };
        let connect = async {
            Ok(self
                .endpoint
                .connect_with(self.client_config.clone(), addr, RELAY_NAME)?
                .await?)
        };
        Ok(timeout(STEP, async { tokio::try_join!(accept, connect) }).await??)
    }
}

// ---------------------------------------------------------------------------------------------
// Visitor stream adapters: the production TunnelStream over the crate's stream types
// ---------------------------------------------------------------------------------------------

type Visitor = TunnelStream<wtq::RecvStream, wtq::SendStream>;

fn undefined(error: impl Error + Send + Sync + 'static) -> StreamError {
    StreamError::Undefined(Box::new(error))
}

impl SendHalf for wtq::SendStream {
    async fn send_data(&mut self, data: Bytes) -> Result<(), StreamError> {
        self.write_all(&data).await.map_err(undefined)
    }
    async fn finish(&mut self) -> Result<(), StreamError> {
        wtq::SendStream::finish(self).map_err(undefined)
    }
    fn reset(&mut self) {
        let _ = wtq::SendStream::reset(self, 0);
    }
}

impl RecvHalf for wtq::RecvStream {
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, StreamError>> {
        let mut storage = [0_u8; 16 * 1024];
        let mut buf = ReadBuf::new(&mut storage);
        match Pin::new(self).poll_read(cx, &mut buf) {
            Poll::Ready(Ok(())) if buf.filled().is_empty() => Poll::Ready(Ok(None)),
            Poll::Ready(Ok(())) => Poll::Ready(Ok(Some(Bytes::copy_from_slice(buf.filled())))),
            Poll::Ready(Err(error)) => Poll::Ready(Err(undefined(error))),
            Poll::Pending => Poll::Pending,
        }
    }
}

fn close_code(error: &wtq::SessionError) -> Option<u32> {
    match error {
        wtq::SessionError::WebTransportError(wtq::WebTransportError::Closed(code, _)) => {
            Some(*code)
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// Relay stand-in
// ---------------------------------------------------------------------------------------------

struct Relay {
    session: wtq::Session,
    control: Mutex<wtq::SendStream>,
    generation: String,
    withdrawals: watch::Receiver<usize>,
}

impl Relay {
    /// Accept CONNECT `/v1/tunnel`, then the Endpoint's control stream. Sends no snapshot.
    async fn accept(connection: quinn::Connection) -> Res<Self> {
        let request = wtq::Request::accept(connection).await?;
        let url = &request.connect().url;
        if url.host_str() != Some(RELAY_NAME)
            || url.port().is_some_and(|port| port != 443)
            || url.path() != TUNNEL_PATH
        {
            request.reject(http::StatusCode::NOT_FOUND).await?;
            return Err("wrong authority or path".into());
        }
        let session = request.ok().await?;
        let (control, recv) = timeout(Duration::from_secs(60), session.accept_bi()).await??;
        let mut recv = BufReader::new(recv);
        if read_varint(&mut recv).await? != KIND_CONTROL {
            session.close(CLOSE_PROTOCOL, b"expected control stream");
            return Err("first Endpoint stream was not control".into());
        }
        let (withdrawn, withdrawals) = watch::channel(0);
        tokio::spawn({
            let session = session.clone();
            async move {
                loop {
                    let message = match read_control(&mut recv).await {
                        Ok(Some(message)) => message,
                        _ => {
                            session.close(CLOSE_PROTOCOL, b"control stream failed");
                            return;
                        }
                    };
                    match message_type(&message) {
                        "withdraw" if *withdrawn.borrow() == 0 => {
                            withdrawn.send_replace(1);
                        }
                        "withdraw" | "snapshot" | "drain" => {
                            session.close(CLOSE_PROTOCOL, b"unexpected control message");
                            return;
                        }
                        _ => {}
                    }
                }
            }
        });
        Ok(Self {
            session,
            control: Mutex::new(control),
            generation: uuid::Uuid::now_v7().to_string(),
            withdrawals,
        })
    }

    async fn send(&self, message: serde_json::Value) -> Res<()> {
        self.control.lock().await.write_all(&line(message)).await?;
        Ok(())
    }

    async fn send_snapshot(&self) -> Res<()> {
        self.send(serde_json::json!({"type": "snapshot", "generation": self.generation}))
            .await
    }

    async fn send_drain(&self) -> Res<()> {
        self.send(serde_json::json!({"type": "drain"})).await
    }

    /// Open one Visitor TCP stream (kind `0x01`), waiting up to `deadline` for credit.
    async fn open_visitor(&self, deadline: Duration) -> Res<Visitor> {
        let (send, recv) = timeout(deadline, self.session.open_bi()).await??;
        let mut stream = TunnelStream::new(recv, send, Arc::new(()));
        stream.write_all(&varint(KIND_VISITOR_TCP)).await?;
        Ok(stream)
    }

    async fn open_kind(&self, kind: u64) -> Res<Visitor> {
        let (send, recv) = timeout(STEP, self.session.open_bi()).await??;
        let mut stream = TunnelStream::new(recv, send, Arc::new(()));
        stream.write_all(&varint(kind)).await?;
        Ok(stream)
    }

    /// Wait for the Endpoint's session close and close the connection, as the Relay does.
    async fn closed(&self) -> Option<u32> {
        let error = self.session.closed().await;
        close_code(&error)
    }
}

// ---------------------------------------------------------------------------------------------
// Endpoint stand-in: production session-task credit loop on the crate's session
// ---------------------------------------------------------------------------------------------

struct Endpoint {
    session: wtq::Session,
    credits: Arc<VisitorCredits>,
    accepted: mpsc::UnboundedReceiver<Visitor>,
    control: Arc<Mutex<wtq::SendStream>>,
    withdrawn: Arc<AtomicBool>,
    confirmed: watch::Receiver<bool>,
    kind_resets: Arc<AtomicUsize>,
}

impl Endpoint {
    async fn establish(
        connection: quinn::Connection,
        url: Url,
        budget: Arc<Semaphore>,
    ) -> Res<Self> {
        let session = wtq::Session::connect(connection.clone(), url).await?;
        let (mut control, recv) = session.open_bi().await?;
        control.write_all(&varint(KIND_CONTROL)).await?;
        let mut recv = BufReader::new(recv);
        // No credit before the first valid snapshot. One 60 s window covers CONNECT to here.
        let first = timeout(Duration::from_secs(60), read_control(&mut recv)).await??;
        let generation = match first {
            Some(message) if message_type(&message) == "snapshot" => {
                valid_generation(message.get("generation"))
            }
            _ => None,
        };
        let Some(generation) = generation else {
            session.close(CLOSE_PROTOCOL, b"invalid first snapshot");
            return Err("invalid first snapshot".into());
        };

        let credits = VisitorCredits::new(
            connection,
            budget,
            None,
            crate::metrics::CreditGauges::default(),
        );
        let (drain, drained) = watch::channel(false);
        let (confirm, confirmed) = watch::channel(false);
        let withdrawn = Arc::new(AtomicBool::new(false));
        tokio::spawn({
            let session = session.clone();
            let withdrawn = withdrawn.clone();
            async move {
                loop {
                    let message = match read_control(&mut recv).await {
                        Ok(Some(message)) => message,
                        _ => {
                            session.close(CLOSE_PROTOCOL, b"control stream failed");
                            return;
                        }
                    };
                    match message_type(&message) {
                        "snapshot"
                            if valid_generation(message.get("generation")).as_ref()
                                == Some(&generation) => {}
                        "drain" => {
                            confirm.send_replace(withdrawn.load(Ordering::SeqCst));
                            drain.send_replace(true);
                        }
                        "snapshot" | "withdraw" => {
                            session.close(CLOSE_PROTOCOL, b"unexpected control message");
                            return;
                        }
                        _ => {}
                    }
                }
            }
        });

        let (assigned, accepted) = mpsc::unbounded_channel();
        let kind_resets = Arc::new(AtomicUsize::new(0));
        tokio::spawn(session_task(
            session.clone(),
            CreditMaintenance(credits.clone()),
            drained,
            assigned,
            kind_resets.clone(),
        ));
        Ok(Self {
            session,
            credits,
            accepted,
            control: Arc::new(Mutex::new(control)),
            withdrawn,
            confirmed,
            kind_resets,
        })
    }

    async fn accept_visitor(&mut self) -> Option<Visitor> {
        self.accepted.recv().await
    }

    fn counts(&self) -> (usize, usize) {
        self.credits.counts()
    }

    fn guard_rejections(&self) -> usize {
        self.credits.guard_rejections.load(Ordering::Relaxed)
    }

    /// Placement withdrawal: stop replenishing, then send `withdraw`. `drain` confirms it.
    async fn withdraw(&self) -> Res<()> {
        self.credits.stop_replenishing();
        self.withdrawn.store(true, Ordering::SeqCst);
        self.control
            .lock()
            .await
            .write_all(&line(serde_json::json!({"type": "withdraw"})))
            .await?;
        Ok(())
    }
}

/// The production intake loop (src/tunnel/endpoint.rs), with `drain` from the control stream in
/// place of the DRAIN capsule and the kind varint read after permit assignment.
async fn session_task(
    session: wtq::Session,
    maintenance: CreditMaintenance,
    mut drain: watch::Receiver<bool>,
    assigned: mpsc::UnboundedSender<Visitor>,
    kind_resets: Arc<AtomicUsize>,
) {
    let credits = &maintenance.0;
    let mut draining = false;
    let mut idle_stopped = false;
    let acquisition = Some(credits.budget().acquire_owned());
    tokio::pin!(acquisition);
    let readvertise = sleep_until(Instant::now());
    tokio::pin!(readvertise);
    loop {
        let needs_idle = credits.needs_idle();
        let next_readvertise = credits.next_readvertise(Instant::now());
        if let Some(deadline) = next_readvertise
            && readvertise.deadline() != deadline
        {
            readvertise.as_mut().reset(deadline);
        }
        let stream = tokio::select! {
            _ = session.closed() => break,
            stream = session.accept_bi() => match stream {
                Ok(stream) => stream,
                Err(_) => break,
            },
            _ = drain.wait_for(|drain| *drain), if !draining => {
                draining = true;
                acquisition.set(None);
                credits.stop_idle();
                continue;
            }
            _ = credits.idle_stopped(), if !idle_stopped => {
                idle_stopped = true;
                acquisition.set(None);
                continue;
            }
            _ = credits.drained(), if draining => {
                session.close(CLOSE_ORDERLY, b"drained");
                break;
            }
            permit = async {
                acquisition.as_mut().as_pin_mut().expect("idle maintenance owns an acquisition").await
            }, if needs_idle => {
                match permit {
                    Ok(permit) => {
                        let deficit = credits.idle_deficit();
                        let mut batch = vec![permit];
                        while batch.len() < deficit {
                            match credits.budget().try_acquire_owned() {
                                Ok(extra) => batch.push(extra),
                                Err(_) => break,
                            }
                        }
                        credits.offer_batch(batch);
                    }
                    Err(_) => break,
                }
                acquisition.set(Some(credits.budget().acquire_owned()));
                continue;
            }
            () = &mut readvertise, if next_readvertise.is_some() => {
                credits.readvertise();
                continue;
            }
            () = credits.wait_released(), if next_readvertise.is_none() => continue,
        };
        let (mut send, mut recv) = stream;
        let Some(permit) = credits.assign() else {
            let _ = send.reset(0);
            let _ = recv.stop(0);
            continue;
        };
        let mut visitor = TunnelStream::new(recv, send, permit);
        let assigned = assigned.clone();
        let kind_resets = kind_resets.clone();
        // The permit bounds streams still waiting for their kind byte.
        tokio::spawn(async move {
            match read_varint(&mut visitor).await {
                Ok(KIND_VISITOR_TCP) => {
                    let _ = assigned.send(visitor);
                }
                _ => {
                    // Unknown or wrong-direction kind: dropping without FIN resets the stream.
                    kind_resets.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
    }
}

// ---------------------------------------------------------------------------------------------
// Inner Endpoint link over a virtual AsyncUdpSocket carried in session datagrams
// ---------------------------------------------------------------------------------------------

#[derive(Debug)]
struct AlwaysWritable;
impl UdpPoller for AlwaysWritable {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// One datagram context of a Tunnel session, presented to Quinn as a UDP socket.
struct VirtualSocket {
    session: wtq::Session,
    context: u64,
    local: SocketAddr,
    peer: SocketAddr,
    incoming: StdMutex<mpsc::UnboundedReceiver<Bytes>>,
}

impl fmt::Debug for VirtualSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VirtualSocket")
            .field("context", &self.context)
            .finish()
    }
}

impl AsyncUdpSocket for VirtualSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(AlwaysWritable)
    }
    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let mut datagram = BytesMut::with_capacity(8 + transmit.contents.len());
        put_varint(&mut datagram, self.context);
        datagram.extend_from_slice(transmit.contents);
        match self.session.send_datagram(datagram.freeze()) {
            Ok(()) => Ok(()),
            // Too large or buffer full: drop it, like UDP.
            Err(_) if self.session.close_reason().is_none() => Ok(()),
            Err(error) => Err(io::Error::other(error)),
        }
    }
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut incoming = self
            .incoming
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        match incoming.poll_recv(cx) {
            Poll::Ready(Some(packet)) => {
                let len = packet.len().min(bufs[0].len());
                bufs[0][..len].copy_from_slice(&packet[..len]);
                let mut received = RecvMeta::default();
                received.addr = self.peer;
                received.len = len;
                received.stride = len;
                received.dst_ip = Some(self.local.ip());
                meta[0] = received;
                Poll::Ready(Ok(1))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::Error::other("Tunnel session ended"))),
            Poll::Pending => Poll::Pending,
        }
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
    fn may_fragment(&self) -> bool {
        false
    }
}

/// Route session datagrams to their context's virtual socket; drop unknown contexts silently.
fn datagram_router(
    session: wtq::Session,
) -> (
    Arc<StdMutex<HashMap<u64, mpsc::UnboundedSender<Bytes>>>>,
    Arc<AtomicUsize>,
) {
    let routes: Arc<StdMutex<HashMap<u64, mpsc::UnboundedSender<Bytes>>>> = Arc::default();
    let dropped = Arc::new(AtomicUsize::new(0));
    tokio::spawn({
        let routes = routes.clone();
        let dropped = dropped.clone();
        async move {
            while let Ok(datagram) = session.read_datagram().await {
                let Some((context, payload)) = decode_varint(&datagram) else {
                    dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                let route = routes
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .get(&context)
                    .cloned();
                match route {
                    Some(route) if context != 0 => {
                        let _ = route.send(Bytes::copy_from_slice(payload));
                    }
                    _ => {
                        dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
    });
    (routes, dropped)
}

fn virtual_socket(
    session: &wtq::Session,
    routes: &StdMutex<HashMap<u64, mpsc::UnboundedSender<Bytes>>>,
    context: u64,
    local: SocketAddr,
    peer: SocketAddr,
) -> Arc<VirtualSocket> {
    let (sender, incoming) = mpsc::unbounded_channel();
    routes
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .insert(context, sender);
    Arc::new(VirtualSocket {
        session: session.clone(),
        context,
        local,
        peer,
        incoming: StdMutex::new(incoming),
    })
}

// ---------------------------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------------------------

fn budget(permits: usize) -> Arc<Semaphore> {
    Arc::new(Semaphore::new(permits))
}

async fn pair(fixture: &Fixture, budget: Arc<Semaphore>) -> (Relay, Endpoint) {
    let (relay, endpoint) = fixture.connect().await.expect("handshake");
    let (relay, endpoint) = timeout(STEP, async {
        tokio::join!(
            async {
                let relay = Relay::accept(relay).await?;
                relay.send_snapshot().await?;
                Ok::<_, Box<dyn Error + Send + Sync>>(relay)
            },
            Endpoint::establish(endpoint, tunnel_url(), budget),
        )
    })
    .await
    .expect("establishment finishes");
    (relay.expect("Relay"), endpoint.expect("Endpoint"))
}

async fn wait_for_credit(endpoint: &Endpoint, active: usize, idle: usize) {
    timeout(STEP, async {
        while endpoint.counts() != (active, idle) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "credit converges to {:?}, at {:?}",
            (active, idle),
            endpoint.counts()
        )
    });
}

async fn fill(relay: &Relay, endpoint: &mut Endpoint, count: usize) -> Vec<(Visitor, Visitor)> {
    let mut pairs = Vec::new();
    for _ in 0..count {
        let mut remote = relay.open_visitor(STEP).await.expect("fill credit");
        remote.write_all(b"v").await.expect("byte");
        remote.flush().await.expect("flush");
        let mut local = timeout(STEP, endpoint.accept_visitor())
            .await
            .expect("handoff")
            .expect("open");
        assert_eq!(local.read_u8().await.expect("not reset"), b'v');
        pairs.push((remote, local));
    }
    pairs
}

#[derive(Clone, Copy, Debug)]
enum Release {
    Fin,
    RelayAbort,
    EndpointAbort,
}

async fn release(mut remote: Visitor, local: Visitor, release: Release) {
    let mut bytes = Vec::new();
    match release {
        Release::Fin => {
            let (mut read, mut write) = local.into_split();
            remote.shutdown().await.expect("Relay FIN");
            read.read_to_end(&mut bytes).await.expect("Endpoint EOF");
            write.shutdown().await.expect("Endpoint FIN");
            remote.read_to_end(&mut bytes).await.expect("Relay EOF");
        }
        Release::RelayAbort => {
            drop(remote);
            let mut local = local;
            assert!(local.read_to_end(&mut bytes).await.is_err(), "Relay reset");
        }
        Release::EndpointAbort => {
            drop(local);
            assert!(
                remote.read_to_end(&mut bytes).await.is_err(),
                "Endpoint reset"
            );
        }
    }
}

/// Full budget, two Visitors waiting, one release: exactly one is admitted, promptly.
async fn saturation_recovery(
    relay: &Relay,
    endpoint: &mut Endpoint,
    mut pairs: Vec<(Visitor, Visitor)>,
    how: Release,
) {
    let first = relay.open_visitor(Duration::from_secs(5));
    let second = relay.open_visitor(Duration::from_secs(5));
    tokio::pin!(first, second);
    assert!(
        timeout(Duration::from_millis(50), &mut first)
            .await
            .is_err(),
        "no credit at full budget"
    );
    assert!(
        timeout(Duration::from_millis(50), &mut second)
            .await
            .is_err()
    );
    let (remote, local) = pairs.pop().expect("filled");
    release(remote, local, how).await;
    let started = std::time::Instant::now();
    let (opened, waiting) = match futures_util::future::select(first, second).await {
        futures_util::future::Either::Left(done) => done,
        futures_util::future::Either::Right(done) => done,
    };
    let mut next =
        opened.unwrap_or_else(|error| panic!("{how:?}: {error} at {:?}", endpoint.counts()));
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{how:?}: took {:?}",
        started.elapsed()
    );
    next.write_all(b"replacement").await.expect("bytes");
    next.flush().await.expect("flush");
    let mut local = timeout(STEP, endpoint.accept_visitor())
        .await
        .expect("handoff")
        .expect("open");
    let mut request = [0_u8; 11];
    local.read_exact(&mut request).await.expect("not reset");
    assert_eq!(&request, b"replacement");
    assert!(
        timeout(Duration::from_millis(350), waiting).await.is_err(),
        "{how:?}: exactly one replacement"
    );
    assert_eq!(endpoint.guard_rejections(), 0);
    drop(pairs);
}

// ---------------------------------------------------------------------------------------------
// Gates
// ---------------------------------------------------------------------------------------------

/// Gates: custom `quinn::Endpoint` over a custom `AsyncUdpSocket` with a cryptographic
/// `ConnectionIdGenerator`; pinned-identity mTLS with aws-lc-rs and X25519MLKEM768.
#[tokio::test]
async fn wt_prototype_custom_socket_cids_and_pinned_mtls() {
    let fixture = Fixture::new().expect("fixture");
    let (relay, endpoint) = fixture.connect().await.expect("admitted identity");
    let group = endpoint
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .map(|data| data.negotiated_key_exchange_group);
    assert_eq!(group, Some(rustls::NamedGroup::X25519MLKEM768));
    assert!(
        crate::quic::peer_endpoint_identity(&relay).is_some(),
        "Relay sees the pinned identity"
    );
    assert!(
        fixture.counters.sent.load(Ordering::Relaxed) > 0,
        "custom socket carried the handshake"
    );
    assert!(
        fixture.counters.cids.load(Ordering::Relaxed) > 0,
        "custom CID generator issued CIDs"
    );
    let cids = fixture.counters.cids.clone();
    let (_r, mut e) = pair(&fixture, budget(1)).await;
    assert!(cids.load(Ordering::Relaxed) >= 2);
    assert!(
        timeout(Duration::from_millis(50), e.accept_visitor())
            .await
            .is_err()
    );

    let other = generate_endpoint_identity()
        .expect("identity")
        .endpoint_identity;
    let refused = Fixture::with_admitted(Some(other)).expect("fixture");
    assert!(
        refused.connect().await.is_err(),
        "unadmitted identity is refused"
    );
}

/// Gates: CONNECT on stream 0 with path `/v1/tunnel`; wrong authority or path gets 404.
#[tokio::test]
async fn wt_prototype_relay_rejects_wrong_authority_or_path() {
    let fixture = Fixture::new().expect("fixture");
    for url in [
        "https://wrong.example.test/v1/tunnel",
        "https://tunnel.example.test/v1/tunnel/session",
        "https://tunnel.example.test:8443/v1/tunnel",
    ] {
        let (relay, endpoint) = fixture.connect().await.expect("handshake");
        let (relay, endpoint) = tokio::join!(
            Relay::accept(relay),
            Endpoint::establish(endpoint, url.parse().expect("URL"), budget(1)),
        );
        assert!(relay.is_err(), "{url}: Relay refuses");
        let error = endpoint.err().expect("Endpoint fails").to_string();
        assert!(error.contains("404"), "{url}: {error}");
    }
}

/// Gates: no credit before the first snapshot; Endpoint bidi limit 2; kind dispatch resets
/// unknown and wrong-direction kinds; snapshot generation changes and oversized lines close
/// with code 1.
#[tokio::test]
async fn wt_prototype_in_session_signaling_and_kind_dispatch() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_conn, endpoint_conn) = fixture.connect().await.expect("handshake");
    let establishing = tokio::spawn(Endpoint::establish(endpoint_conn, tunnel_url(), budget(4)));
    let relay = Relay::accept(relay_conn).await.expect("Relay");
    assert!(
        relay
            .open_visitor(Duration::from_millis(200))
            .await
            .is_err(),
        "no Visitor credit before the first snapshot"
    );
    relay.send_snapshot().await.expect("snapshot");
    let mut endpoint = establishing.await.expect("task").expect("Endpoint");
    wait_for_credit(&endpoint, 0, 4).await;

    // Endpoint has used CONNECT and control: a third bidirectional stream has no credit.
    assert!(
        timeout(Duration::from_millis(200), endpoint.session.open_bi())
            .await
            .is_err()
    );

    // Unknown kind and wrong-direction control kind: reset, never handed to a handler.
    for kind in [0x02, KIND_CONTROL] {
        let mut stream = relay.open_kind(kind).await.expect("stream");
        stream.flush().await.expect("flush");
        assert!(
            timeout(STEP, stream.read_u8())
                .await
                .expect("prompt")
                .is_err(),
            "kind {kind} reset"
        );
    }
    assert_eq!(endpoint.kind_resets.load(Ordering::Relaxed), 2);
    assert!(
        timeout(Duration::from_millis(50), endpoint.accept_visitor())
            .await
            .is_err()
    );
    wait_for_credit(&endpoint, 0, 4).await;

    // Unknown types and fields are ignored; a repeat snapshot with the same generation is fine.
    relay
        .send(serde_json::json!({"type": "future", "x": 1}))
        .await
        .expect("send");
    relay
        .send(
            serde_json::json!({"type": "snapshot", "generation": relay.generation, "extra": true}),
        )
        .await
        .expect("send");
    let mut visitor = relay.open_visitor(STEP).await.expect("Visitor");
    visitor.write_all(b"hi").await.expect("bytes");
    let mut local = timeout(STEP, endpoint.accept_visitor())
        .await
        .expect("handoff")
        .expect("open");
    let mut hi = [0; 2];
    local.read_exact(&mut hi).await.expect("bytes");
    assert_eq!(&hi, b"hi");

    // A changed generation is a protocol error: session close code 1.
    relay
        .send(
            serde_json::json!({"type": "snapshot", "generation": uuid::Uuid::now_v7().to_string()}),
        )
        .await
        .expect("send");
    assert_eq!(
        timeout(STEP, relay.closed()).await.expect("closes"),
        Some(CLOSE_PROTOCOL)
    );

    // An oversized control line also closes with code 1.
    let (_relay, endpoint) = pair(&fixture, budget(1)).await;
    let big = "x".repeat(MAX_CONTROL_LINE);
    endpoint
        .control
        .lock()
        .await
        .write_all(&line(serde_json::json!({"type": "future", "pad": big})))
        .await
        .expect("send");
    let error = timeout(STEP, endpoint.session.closed())
        .await
        .expect("closes");
    assert_eq!(close_code(&error), Some(CLOSE_PROTOCOL), "{error}");
}

/// Gate: the raw eight-to-nine explicit credit regression, on a live crate session.
#[tokio::test]
async fn wt_prototype_eight_to_nine_reserved_credit() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_conn, endpoint_conn) = fixture.connect().await.expect("handshake");
    // A live crate session on both sides, but no Endpoint intake: this isolates Quinn credit.
    let (relay, endpoint_session) = tokio::join!(Relay::accept(relay_conn), async {
        let session = wtq::Session::connect(endpoint_conn.clone(), tunnel_url()).await?;
        let (mut control, recv) = session.open_bi().await?;
        control.write_all(&varint(KIND_CONTROL)).await?;
        Ok::<_, Box<dyn Error + Send + Sync>>((session, control, recv))
    },);
    let relay = relay.expect("Relay");
    let _endpoint_session = endpoint_session.expect("Endpoint session");
    let credits = VisitorCredits::new(
        endpoint_conn,
        budget(9),
        None,
        crate::metrics::CreditGauges::default(),
    );
    for _ in 0..8 {
        credits.offer(credits.budget().acquire_owned().await.expect("permit"));
    }
    let mut streams = Vec::new();
    for _ in 0..8 {
        streams.push(relay.open_visitor(STEP).await.expect("eight credits"));
    }
    credits.offer(credits.budget().acquire_owned().await.expect("ninth"));
    streams.push(
        relay
            .open_visitor(Duration::from_millis(200))
            .await
            .expect("ninth reserved credit advertised"),
    );
    assert!(
        relay.open_visitor(Duration::from_millis(20)).await.is_err(),
        "no tenth credit without a permit"
    );
}

/// Gate: full-budget burst. A budget above the idle reserve fills with no guard resets, and the
/// next Visitor waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wt_prototype_full_budget_without_resets() {
    let total = MAX_IDLE_VISITOR_CREDIT + 44;
    let fixture = Fixture::new().expect("fixture");
    let permits = budget(total);
    let (relay, mut endpoint) = pair(&fixture, permits.clone()).await;
    wait_for_credit(&endpoint, 0, MAX_IDLE_VISITOR_CREDIT).await;
    let pairs = timeout(Duration::from_secs(20), fill(&relay, &mut endpoint, total))
        .await
        .expect("fill");
    wait_for_credit(&endpoint, total, 0).await;
    assert_eq!(permits.available_permits(), 0);
    assert!(
        relay
            .open_visitor(Duration::from_millis(100))
            .await
            .is_err(),
        "budget bounds streams"
    );
    assert_eq!(endpoint.guard_rejections(), 0);
    drop(pairs);
    wait_for_credit(&endpoint, 0, MAX_IDLE_VISITOR_CREDIT).await;
}

/// Gate: Visitor 257 saturation recovery at budget 256 (Quinn batches MAX_STREAMS at 256 / 8).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wt_prototype_visitor_257_saturation_recovery() {
    for how in [Release::Fin, Release::RelayAbort, Release::EndpointAbort] {
        let fixture = Fixture::new().expect("fixture");
        let (relay, mut endpoint) = pair(&fixture, budget(MAX_IDLE_VISITOR_CREDIT)).await;
        wait_for_credit(&endpoint, 0, MAX_IDLE_VISITOR_CREDIT).await;
        let pairs = fill(&relay, &mut endpoint, MAX_IDLE_VISITOR_CREDIT).await;
        timeout(
            Duration::from_secs(10),
            saturation_recovery(&relay, &mut endpoint, pairs, how),
        )
        .await
        .expect("bounded recovery");
    }
}

/// Gate: wrong-session and truncated WebTransport headers never reach a handler, and credit
/// is unchanged. A valid raw header with session ID 0 does: CONNECT was stream 0.
#[tokio::test]
async fn wt_prototype_wrong_session_and_truncated_headers() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_conn, endpoint_conn) = fixture.connect().await.expect("handshake");
    let raw = relay_conn.clone();
    let (relay, endpoint) = tokio::join!(
        async {
            let relay = Relay::accept(relay_conn).await?;
            relay.send_snapshot().await?;
            Ok::<_, Box<dyn Error + Send + Sync>>(relay)
        },
        Endpoint::establish(endpoint_conn, tunnel_url(), budget(4)),
    );
    let _relay = relay.expect("Relay");
    let mut endpoint = endpoint.expect("Endpoint");
    wait_for_credit(&endpoint, 0, 4).await;
    for (prefix, finish) in [
        (&[0x40, 0x41, 0x04][..], false),       // session 4 does not exist
        (&[0x40, 0x41, 0x40, 0x04][..], false), // session 4, two-byte varint
        (&[0x40, 0x41][..], true),              // FIN before the session ID
        (&[0x40, 0x41, 0x40][..], true),        // truncated session ID varint
        (&[0x40][..], true),                    // truncated stream type
    ] {
        let (mut send, mut recv) = timeout(STEP, raw.open_bi())
            .await
            .expect("credit")
            .expect("stream");
        send.write_all(prefix).await.expect("prefix");
        if finish {
            send.finish().expect("FIN");
        }
        // The crate drops a rejected stream: STOP_SENDING on our send half, and an implicit
        // FIN (not a reset) on its send half. Either way no data arrives.
        let read = timeout(STEP, recv.read_chunk(1, false))
            .await
            .expect("rejected promptly");
        assert!(!matches!(read, Ok(Some(_))), "{prefix:x?}: no data");
        let stopped = timeout(STEP, send.stopped())
            .await
            .expect("stopped promptly")
            .expect("stop result");
        eprintln!(
            "{prefix:x?}: read {:?}, stopped {stopped:?}",
            read.map(|chunk| chunk.is_some())
        );
        assert!(finish || stopped.is_some(), "{prefix:x?}: STOP_SENDING");
    }
    assert!(
        timeout(Duration::from_millis(50), endpoint.accept_visitor())
            .await
            .is_err()
    );
    assert_eq!(
        endpoint.counts(),
        (0, 4),
        "rejected headers consumed no permit"
    );

    // Raw session-0 header plus kind 0x01 is a Visitor: the session ID is 0.
    let (mut send, _recv) = raw.open_bi().await.expect("stream");
    send.write_all(&[0x40, 0x41, 0x00, 0x01, b'z'])
        .await
        .expect("header");
    let mut local = timeout(STEP, endpoint.accept_visitor())
        .await
        .expect("handoff")
        .expect("open");
    assert_eq!(local.read_u8().await.expect("byte"), b'z');
    assert_eq!(endpoint.guard_rejections(), 0);
}

/// Gate: a header that stalls forever holds one QUIC stream slot but never a permit, and
/// saturation recovery still works around it at budget 256.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wt_prototype_stalled_header_does_not_block_recovery() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_conn, endpoint_conn) = fixture.connect().await.expect("handshake");
    let raw = relay_conn.clone();
    let (relay, endpoint) = tokio::join!(
        async {
            let relay = Relay::accept(relay_conn).await?;
            relay.send_snapshot().await?;
            Ok::<_, Box<dyn Error + Send + Sync>>(relay)
        },
        Endpoint::establish(endpoint_conn, tunnel_url(), budget(MAX_IDLE_VISITOR_CREDIT)),
    );
    let relay = relay.expect("Relay");
    let mut endpoint = endpoint.expect("Endpoint");
    wait_for_credit(&endpoint, 0, MAX_IDLE_VISITOR_CREDIT).await;
    let (mut stalled, _stalled_recv) = raw.open_bi().await.expect("stream");
    stalled
        .write_all(&[0x40, 0x41])
        .await
        .expect("partial header");
    // A stalled kind byte after a valid header holds a permit, which credit bounds.
    let (mut kindless, _kindless_recv) = raw.open_bi().await.expect("stream");
    kindless
        .write_all(&[0x40, 0x41, 0x00])
        .await
        .expect("header without kind");
    wait_for_credit(&endpoint, 1, MAX_IDLE_VISITOR_CREDIT - 1).await;

    let pairs = fill(&relay, &mut endpoint, MAX_IDLE_VISITOR_CREDIT - 2).await;
    timeout(
        Duration::from_secs(10),
        saturation_recovery(&relay, &mut endpoint, pairs, Release::Fin),
    )
    .await
    .expect("bounded recovery around a stalled header");

    // The Relay giving up on its stalled stream frees the slot for one more Visitor.
    stalled.reset(0_u8.into()).expect("reset");
    let _extra = relay
        .open_visitor(Duration::from_secs(1))
        .await
        .expect("slot returns after the stalled stream ends");
}

/// Gate: graceful drain via the in-session `drain` message keeps final Visitor bytes, releases
/// idle credit to a sibling first, then the Endpoint closes the session with code 0.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wt_prototype_drain_delivers_final_bytes() {
    let total = MAX_IDLE_VISITOR_CREDIT + 1;
    let fixture = Fixture::new().expect("fixture");
    let permits = budget(total);
    let (relay, mut endpoint) = pair(&fixture, permits.clone()).await;
    wait_for_credit(&endpoint, 0, MAX_IDLE_VISITOR_CREDIT).await;
    let mut remote = relay.open_visitor(STEP).await.expect("Visitor");
    let mut local = timeout(STEP, endpoint.accept_visitor())
        .await
        .expect("handoff")
        .expect("open");
    wait_for_credit(&endpoint, 1, total - 1).await;
    local.shutdown().await.expect("Endpoint FIN");
    remote
        .read_to_end(&mut Vec::new())
        .await
        .expect("Relay EOF");
    remote.write_all(b"final tail").await.expect("tail");
    remote.shutdown().await.expect("Relay FIN");
    drop(remote);

    relay.send_drain().await.expect("drain");
    wait_for_credit(&endpoint, 1, 0).await;
    assert_eq!(
        permits.available_permits(),
        total - 1,
        "idle credit released before the tail"
    );

    let (sibling_relay, mut sibling) = pair(&fixture, permits.clone()).await;
    wait_for_credit(&sibling, 0, total - 1).await;
    let mut visitor = sibling_relay
        .open_visitor(STEP)
        .await
        .expect("reclaimed credit");
    visitor.write_all(b"sibling").await.expect("bytes");
    let mut sibling_local = timeout(STEP, sibling.accept_visitor())
        .await
        .expect("handoff")
        .expect("open");
    let mut bytes = [0; 7];
    sibling_local.read_exact(&mut bytes).await.expect("bytes");
    assert_eq!(&bytes, b"sibling");

    let closed = tokio::spawn(async move { relay.closed().await });
    sleep_until(Instant::now() + Duration::from_millis(100)).await;
    assert!(
        !closed.is_finished(),
        "a retained lease keeps the session open"
    );
    let mut tail = Vec::new();
    local
        .read_to_end(&mut tail)
        .await
        .expect("tail and FIN survive drain");
    assert_eq!(tail, b"final tail");
    drop(local);
    assert_eq!(
        timeout(STEP, closed).await.expect("closes").expect("task"),
        Some(CLOSE_ORDERLY)
    );
    wait_for_credit(&endpoint, 0, 0).await;
    assert_eq!(endpoint.guard_rejections(), 0);
}

/// Gate: Placement withdrawal in-session. `withdraw` stops replenishing; `drain` after it is
/// the confirmation; a second `withdraw` is a protocol error.
#[tokio::test]
async fn wt_prototype_placement_withdrawal() {
    let fixture = Fixture::new().expect("fixture");
    let (relay, endpoint) = pair(&fixture, budget(4)).await;
    wait_for_credit(&endpoint, 0, 4).await;
    endpoint.withdraw().await.expect("withdraw");
    let mut withdrawals = relay.withdrawals.clone();
    timeout(STEP, withdrawals.wait_for(|count| *count == 1))
        .await
        .expect("received")
        .expect("watch");
    relay.send_drain().await.expect("drain");
    let mut confirmed = endpoint.confirmed.clone();
    timeout(STEP, confirmed.wait_for(|confirmed| *confirmed))
        .await
        .expect("confirmed")
        .expect("watch");
    assert_eq!(
        timeout(STEP, relay.closed()).await.expect("closes"),
        Some(CLOSE_ORDERLY)
    );

    let (relay, endpoint) = pair(&fixture, budget(4)).await;
    endpoint.withdraw().await.expect("first");
    endpoint.withdraw().await.expect("second");
    let error = timeout(STEP, endpoint.session.closed())
        .await
        .expect("closes");
    assert_eq!(close_code(&error), Some(CLOSE_PROTOCOL), "{error}");
    drop(relay);
}

/// Gate: a peer advertising only draft-02 (`0x2b603742`, no `0xc671706a`) gets a session.
#[tokio::test]
async fn wt_prototype_draft02_only_peer_gets_a_session() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_conn, endpoint_conn) = fixture.connect().await.expect("handshake");
    let relay = tokio::spawn(Relay::accept(relay_conn));

    let mut settings = BytesMut::new();
    for (id, value) in [(0x06, 16384), (0x33, 1), (0xffd277, 1), (0x2b603742, 1)] {
        put_varint(&mut settings, id);
        put_varint(&mut settings, value);
    }
    let mut control = endpoint_conn.open_uni().await.expect("control");
    let mut frame = BytesMut::new();
    put_varint(&mut frame, 0x00); // control stream
    put_varint(&mut frame, 0x04); // SETTINGS
    put_varint(&mut frame, settings.len() as u64);
    frame.extend_from_slice(&settings);
    control.write_all(&frame).await.expect("SETTINGS");
    let mut relay_control = endpoint_conn.accept_uni().await.expect("Relay control");
    let relay_settings = wtq::proto::Settings::read(&mut relay_control)
        .await
        .expect("Relay SETTINGS");
    assert!(relay_settings.supports_webtransport() > 0);

    let (mut connect, mut response) = endpoint_conn.open_bi().await.expect("CONNECT stream");
    assert_eq!(u64::from(connect.id().index()), 0, "CONNECT on stream 0");
    wtq::proto::ConnectRequest::new(tunnel_url())
        .write(&mut connect)
        .await
        .expect("CONNECT");
    let response = wtq::proto::ConnectResponse::read(&mut response)
        .await
        .expect("response");
    assert_eq!(response.status, http::StatusCode::OK);

    let (mut send, recv) = endpoint_conn.open_bi().await.expect("control stream");
    send.write_all(&[0x40, 0x41, 0x00, KIND_CONTROL as u8])
        .await
        .expect("header");
    let relay = timeout(STEP, relay)
        .await
        .expect("accepted")
        .expect("task")
        .expect("Relay session");
    relay.send_snapshot().await.expect("snapshot");
    let mut recv = BufReader::new(recv);
    let snapshot = read_control(&mut recv).await.expect("read").expect("line");
    assert_eq!(message_type(&snapshot), "snapshot");
    drop(control);
}

/// Gate: unreliable datagrams with a varint context prefix and a ceiling query, and an inner
/// Endpoint link (QUIC with mTLS) over a virtual `AsyncUdpSocket` on those datagrams.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wt_prototype_datagrams_and_inner_link_over_virtual_socket() {
    let fixture = Fixture::new().expect("fixture");
    let (relay, endpoint) = pair(&fixture, budget(1)).await;
    let ceiling = endpoint.session.max_datagram_size();
    assert!(
        ceiling > 1200 + 1,
        "ceiling {ceiling} fits a 1200-byte inner packet plus context"
    );

    let (relay_routes, relay_dropped) = datagram_router(relay.session.clone());
    let (endpoint_routes, _) = datagram_router(endpoint.session.clone());

    // Unknown and reserved contexts are dropped silently; oversize sends fail locally.
    for context in [0_u64, 9] {
        let mut datagram = BytesMut::new();
        put_varint(&mut datagram, context);
        datagram.extend_from_slice(b"x");
        endpoint
            .session
            .send_datagram(datagram.freeze())
            .expect("send");
    }
    assert!(
        endpoint
            .session
            .send_datagram(Bytes::from(vec![0; ceiling + 1]))
            .is_err()
    );
    timeout(STEP, async {
        while relay_dropped.load(Ordering::Relaxed) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("dropped");

    let relay_addr: SocketAddr = "10.0.0.1:443".parse().expect("addr");
    let endpoint_addr: SocketAddr = "10.0.0.2:443".parse().expect("addr");
    let link = 1;
    let mut inner_server = fixture.server_config.clone();
    let mut inner_transport = super::config::base_transport_config();
    inner_transport.mtu_discovery_config(None);
    inner_server.transport_config(Arc::new(inner_transport));
    let counters = Counters::default();
    let inner_relay = quinn::Endpoint::new_with_abstract_socket(
        endpoint_config(&counters),
        Some(inner_server),
        virtual_socket(
            &relay.session,
            &relay_routes,
            link,
            relay_addr,
            endpoint_addr,
        ),
        Arc::new(quinn::TokioRuntime),
    )
    .expect("inner Relay");
    let inner_endpoint = quinn::Endpoint::new_with_abstract_socket(
        endpoint_config(&counters),
        None,
        virtual_socket(
            &endpoint.session,
            &endpoint_routes,
            link,
            endpoint_addr,
            relay_addr,
        ),
        Arc::new(quinn::TokioRuntime),
    )
    .expect("inner Endpoint");
    let mut client = fixture.client_config.clone();
    let mut client_transport = super::config::base_transport_config();
    client_transport.mtu_discovery_config(None);
    client_transport.max_concurrent_bidi_streams(1_u8.into());
    client.transport_config(Arc::new(client_transport));

    let (server_side, client_side) = timeout(Duration::from_secs(5), async {
        tokio::join!(
            async { inner_relay.accept().await.expect("incoming").await },
            async {
                inner_endpoint
                    .connect_with(client, relay_addr, RELAY_NAME)
                    .expect("connect")
                    .await
            },
        )
    })
    .await
    .expect("inner handshake over datagrams");
    let server_side = server_side.expect("inner server");
    let client_side = client_side.expect("inner client");
    assert!(
        crate::quic::peer_endpoint_identity(&server_side).is_some(),
        "inner link mTLS"
    );
    let (mut send, mut recv) = server_side.open_bi().await.expect("inner stream");
    send.write_all(&[7; 20_000]).await.expect("write");
    send.finish().expect("FIN");
    let (mut back, mut incoming) = client_side.accept_bi().await.expect("accept");
    let bytes = timeout(Duration::from_secs(5), incoming.read_to_end(1 << 20))
        .await
        .expect("bounded")
        .expect("read");
    assert_eq!(bytes, vec![7; 20_000]);
    back.write_all(b"ok").await.expect("reply");
    back.finish().expect("FIN");
    assert_eq!(recv.read_to_end(16).await.expect("reply"), b"ok");
}
