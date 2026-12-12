//! PROTOTYPE for #553, throwaway. Can a real browser act as an Endpoint?
//!
//! `relay`: lab Relay. Core's WebTransport stack and Tunnel framing, but no TLS client certificate.
//!          The browser proves its identity with a signature over this session's TLS exporter.
//! `peer`:  native destination Endpoint for the inner link. Core's own mTLS config, unmodified.
//! `core`:  Core's unmodified Relay Tunnel TLS and QUIC config. Negative control for a browser.
//!
//! Every process prints one JSON object per line and exits after 90 seconds.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine, prelude::BASE64_STANDARD as B64};
use bytes::{BufMut, Bytes, BytesMut};
use quinn::crypto::rustls::QuicServerConfig;
use runewarp::{EndpointIdentity, EndpointIdentityAdmission, IdentityKey, IdentityRole};
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout};
use web_transport_quinn::{RecvStream, Request, SendStream, Session};

type Error = Box<dyn std::error::Error + Send + Sync>;
type Result<T = ()> = std::result::Result<T, Error>;

const PROBE: u8 = 1;
const LINK: u8 = 2;
/// Lab floor: a minimum-size inner QUIC packet plus a one-byte context.
const LAB_FLOOR: usize = 1_201;
/// #464 and #181: the native `OPEN` gate, which fits a 1,200-byte application UDP message.
const NATIVE_FLOOR: usize = 1_242;

fn emit(value: Value) {
    println!("{value}");
}

#[derive(Debug)]
struct Pinned(EndpointIdentity);
impl EndpointIdentityAdmission for Pinned {
    fn authorizes_endpoint_identity(&self, identity: &EndpointIdentity) -> bool {
        *identity == self.0
    }
}

#[tokio::main]
async fn main() -> Result {
    tokio::spawn(async {
        sleep(Duration::from_secs(90)).await;
        std::process::exit(2);
    });
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["relay", spki, origin, routes, out] => relay(spki, origin, routes, out).await,
        ["peer", spki] => peer(spki).await,
        ["thief", spki, cert] => thief(spki, cert).await,
        ["core", spki] => core(spki).await,
        _ => Err("usage: relay <spki> <origin> <routes> <out> | peer <spki> | core <spki>".into()),
    }
}

fn identity(spki: &str) -> Result<EndpointIdentity> {
    Ok(EndpointIdentity::from_subject_public_key_info(
        &B64.decode(spki)?,
    ))
}

/// A short-lived P-256 certificate, which is what `serverCertificateHashes` accepts.
fn lab_certificate() -> Result<(
    Vec<rustls::pki_types::CertificateDer<'static>>,
    PrivateKeyDer<'static>,
)> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut params = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])?;
    params.not_before = time::OffsetDateTime::now_utc() - time::Duration::hours(1);
    params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(7);
    let cert = params.self_signed(&key)?;
    Ok((
        vec![cert.der().clone()],
        PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    ))
}

fn listening(endpoint: &quinn::Endpoint, cert: &[u8], extra: Value) -> Result {
    emit(
        json!({"event": "listening", "addr": endpoint.local_addr()?.to_string(),
        "cert": B64.encode(Sha256::digest(cert)), "extra": extra}),
    );
    Ok(())
}

fn handshake(conn: &quinn::Connection) -> Value {
    let data = conn
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok());
    data.map_or(Value::Null, |data| {
        json!({"alpn": data.protocol.map(|p| String::from_utf8_lossy(&p).into_owned()),
            "sni": data.server_name, "kx": format!("{:?}", data.negotiated_key_exchange_group),
            "client_cert": conn.peer_identity().is_some()})
    })
}

// ---------------------------------------------------------------- lab Relay

struct Relay {
    addr: String,
    origin: String,
    spki: Vec<u8>,
    /// `rw1` identity to the peer's UDP address. A lying Relay simply maps it elsewhere.
    routes: HashMap<String, String>,
    out: String,
}

async fn relay(spki: &str, origin: &str, routes: &str, out: &str) -> Result {
    let (chain, key) = lab_certificate()?;
    let cert = chain[0].to_vec();
    // Core's controlled-link policy: TLS 1.3 with X25519MLKEM768 only. The one difference from
    // Core's Relay is `with_no_client_auth`.
    let provider = rustls::crypto::CryptoProvider {
        kx_groups: vec![kx_group::X25519MLKEM768],
        ..default_provider()
    };
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    // Core's Relay transport values from src/tunnel/config.rs.
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(2_u8.into());
    transport.max_concurrent_uni_streams(8_u8.into());
    transport.receive_window((64_u32 * 1024 * 1024).into());
    transport.stream_receive_window(1_250_000_u32.into());
    transport.max_idle_timeout(Some(Duration::from_secs(60).try_into()?));
    if let Ok(bytes) = std::env::var("LAB_SEND_BUFFER") {
        transport.datagram_send_buffer_size(bytes.parse()?);
    }
    config.transport_config(Arc::new(transport));
    // Ceiling measurements only: another address family or connection ID length.
    let bind = std::env::var("LAB_BIND").unwrap_or_else(|_| "127.0.0.1:0".into());
    let mut endpoint_config = quinn::EndpointConfig::default();
    if let Ok(length) = std::env::var("LAB_CID") {
        let length = length.parse()?;
        endpoint_config
            .cid_generator(move || Box::new(quinn_proto::RandomConnectionIdGenerator::new(length)));
    }
    let endpoint = quinn::Endpoint::new(
        endpoint_config,
        Some(config),
        std::net::UdpSocket::bind(bind)?,
        Arc::new(quinn::TokioRuntime),
    )?;
    listening(&endpoint, &cert, Value::Null)?;
    let relay = Arc::new(Relay {
        addr: endpoint.local_addr()?.to_string(),
        origin: origin.into(),
        spki: B64.decode(spki)?,
        routes: serde_json::from_str(routes)?,
        out: out.into(),
    });
    for id in 0..32 {
        let Some(incoming) = endpoint.accept().await else {
            break;
        };
        let relay = Arc::clone(&relay);
        tokio::spawn(async move {
            if let Err(error) = relay_session(&relay, id, incoming).await {
                emit(json!({"event": "session-error", "id": id, "error": error.to_string()}));
            }
        });
    }
    sleep(Duration::from_secs(90)).await;
    Ok(())
}

/// The draft-ietf-webtrans-http3 section 4.8 session exporter: the TLS exporter under
/// `EXPORTER-WebTransport`, whose context binds the session ID and the application label.
fn session_exporter(conn: &quinn::Connection, label: &[u8]) -> Result<[u8; 32]> {
    let mut context = vec![0_u8; 8]; // session ID 0
    context.push(label.len() as u8);
    context.extend_from_slice(label);
    context.push(0); // empty application context
    let mut output = [0; 32];
    conn.export_keying_material(&mut output, b"EXPORTER-WebTransport", &context)
        .map_err(|_| "exporter")?;
    Ok(output)
}

fn proof_message(role: &str, authority: &str, origin: &str, exporter: &[u8]) -> Vec<u8> {
    format!(
        "runewarp-lab-553 endpoint proof v1\n{role}\n{authority}/v1/tunnel\n{origin}\n{}",
        B64.encode(exporter)
    )
    .into_bytes()
}

/// `spki` is the enrolled P-256 key in DER: a fixed 26-byte prefix, then the 65-byte point. WebCrypto
/// emits the fixed 64-byte signature form.
fn verify(spki: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
    spki.len() == 91
        && UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &spki[26..])
            .verify(message, signature)
            .is_ok()
}

struct Control {
    send: SendStream,
    recv: BufReader<RecvStream>,
}
impl Control {
    async fn write(&mut self, value: Value) -> Result {
        self.send.write_all(format!("{value}\n").as_bytes()).await?;
        Ok(())
    }
}

/// One JSON line of at most 4 KiB, as on the Tunnel control stream.
async fn read_line(recv: &mut BufReader<RecvStream>, line: &mut Vec<u8>) -> Result<Option<Value>> {
    loop {
        let chunk = recv.fill_buf().await?;
        if chunk.is_empty() {
            return Ok(None);
        }
        let end = chunk.iter().position(|b| *b == b'\n');
        let take = end.map_or(chunk.len(), |end| end + 1);
        line.extend_from_slice(&chunk[..take]);
        recv.consume(take);
        if line.len() > 4096 {
            return Err("control line over 4 KiB".into());
        }
        if end.is_some() {
            let value = serde_json::from_slice(line)?;
            line.clear();
            return Ok(Some(value));
        }
    }
}

async fn relay_session(relay: &Relay, id: usize, incoming: quinn::Incoming) -> Result {
    let conn = timeout(Duration::from_secs(5), incoming).await??;
    emit(json!({"event": "handshake", "id": id, "tls": handshake(&conn)}));
    let request = timeout(Duration::from_secs(5), Request::accept(conn.clone())).await??;
    let origin = request.headers.get("origin").and_then(|v| v.to_str().ok());
    let origin = origin.unwrap_or_default().to_owned();
    let authority = format!(
        "{}:{}",
        request.url.host_str().unwrap_or_default(),
        request.url.port().unwrap_or(443)
    );
    emit(
        json!({"event": "connect", "id": id, "authority": authority, "path": request.url.path(), "origin": origin}),
    );
    if authority != relay.addr || request.url.path() != "/v1/tunnel" || origin != relay.origin {
        emit(json!({"event": "connect-refused", "id": id}));
        request.reject(http::StatusCode::FORBIDDEN).await?;
        return Ok(());
    }
    let session = request.ok().await?;
    let ceiling_at_open = session.max_datagram_size();
    if std::env::var_os("LAB_COUNT_CREDIT").is_some() {
        // Before any proof: how many streams does the browser already let the Relay open?
        let mut streams = Vec::new();
        while let Ok(Ok(stream)) = timeout(Duration::from_millis(300), session.open_bi()).await {
            streams.push(stream);
        }
        emit(json!({"event": "credit-before-proof", "streams": streams.len()}));
        session.close(0, b"counted");
        return Ok(());
    }
    // Control for the early-datagram drop below: leave them in Quinn's receive buffer instead.
    let drain = std::env::var_os("LAB_NO_DRAIN").is_none();

    // Nothing is placed before the proof. Datagrams that arrive first are read and dropped here,
    // because Quinn would otherwise buffer them until the authenticated loop started.
    let mut early = 0_usize;
    let mut control = None;
    let mut line = Vec::new();
    let proof = timeout(Duration::from_secs(5), async {
        loop {
            match &mut control {
                None => tokio::select! {
                    accepted = session.accept_bi() => {
                        let (send, mut recv) = accepted?;
                        if recv.read_u8().await? != 0 {
                            return Err::<_, Error>("first stream is not Tunnel control".into());
                        }
                        control = Some(Control { send, recv: BufReader::new(recv) });
                    }
                    datagram = session.read_datagram(), if drain => { datagram?; early += 1; }
                },
                Some(control) => tokio::select! {
                    message = read_line(&mut control.recv, &mut line) => return message,
                    datagram = session.read_datagram(), if drain => { datagram?; early += 1; }
                },
            }
        }
    })
    .await;
    let admitted = match &proof {
        Ok(Ok(Some(proof))) if proof["type"] == "proof" => {
            let message = proof_message(
                "endpoint",
                &relay.addr,
                &relay.origin,
                &session_exporter(&conn, b"rw553")?,
            );
            let signature = B64.decode(proof["signature"].as_str().unwrap_or_default())?;
            verify(&relay.spki, &message, &signature)
        }
        _ => false,
    };
    emit(json!({"event": "admission", "id": id, "admitted": admitted,
        "dropped_before_proof": early, "timed_out": proof.is_err()}));
    let Some(mut control) = control.filter(|_| admitted) else {
        session.close(1, b"denied");
        session.closed().await;
        return Ok(());
    };
    control
        .write(json!({"type": "snapshot", "generation": "01928f3e-7b6a-7c3d-8e4f-0123456789ab"}))
        .await?;

    let run = admitted_session(relay, id, &session, control, ceiling_at_open).await;
    let closed = timeout(Duration::from_secs(5), session.closed()).await;
    emit(
        json!({"event": "closed", "id": id, "run": run.err().map(|e| e.to_string()),
        "close": closed.map(|e| e.to_string()).unwrap_or_else(|_| "backstop".into())}),
    );
    Ok(())
}

fn context(context: u8, payload: &[u8]) -> Bytes {
    let mut datagram = BytesMut::with_capacity(payload.len() + 1);
    datagram.put_u8(context);
    datagram.put_slice(payload);
    datagram.freeze()
}

async fn admitted_session(
    relay: &Relay,
    id: usize,
    session: &Session,
    mut control: Control,
    ceiling_at_open: usize,
) -> Result {
    let mut line = Vec::new();
    let (mut probes, mut unknown, mut forwarded, mut returned, mut too_big) = (0, 0, 0, 0, 0);
    let mut link: Option<UdpSocket> = None;
    let mut link_capture = Vec::new();
    let mut probe_capture = Vec::new();
    let mut packet = vec![0; 2048];
    loop {
        let from_peer = async {
            match &link {
                Some(socket) => socket.recv(&mut packet).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            datagram = session.read_datagram() => {
                let datagram = datagram?;
                match datagram.first() {
                    Some(&PROBE) => {
                        probes += 1;
                        if probe_capture.len() < 1 << 20 { probe_capture.extend_from_slice(&datagram[1..]); }
                        if datagram.get(1) == Some(&b'e') { let _ = session.send_datagram(datagram); }
                    }
                    Some(&LINK) if link.is_some() => {
                        forwarded += 1;
                        link_capture.extend_from_slice(&datagram[1..]);
                        if let Some(socket) = &link { let _ = socket.send(&datagram[1..]).await; }
                    }
                    _ => unknown += 1,
                }
            }
            read = from_peer => {
                let read = match read { Ok(read) => read, Err(_) => continue };
                if read + 1 > session.max_datagram_size() { too_big += 1; continue; }
                returned += 1;
                link_capture.extend_from_slice(&packet[..read]);
                session.send_datagram(context(LINK, &packet[..read]))?;
            }
            message = read_line(&mut control.recv, &mut line) => {
                let Some(message) = message? else { return Ok(()) };
                match message["type"].as_str().unwrap_or_default() {
                    "open" => {
                        let Some(addr) = relay.routes.get(message["identity"].as_str().unwrap_or_default()) else {
                            control.write(json!({"type": "reject", "code": "unavailable"})).await?;
                            continue;
                        };
                        // The Relay's own leg starts at Quinn's 1,200-byte MTU. Wait for discovery.
                        let started = tokio::time::Instant::now();
                        while session.max_datagram_size() < LAB_FLOOR {
                            if started.elapsed() > Duration::from_secs(5) { return Err("relay leg below floor".into()); }
                            sleep(Duration::from_millis(5)).await;
                        }
                        let socket = UdpSocket::bind("127.0.0.1:0").await?;
                        socket.connect(addr).await?;
                        link = Some(socket);
                        control.write(json!({"type": "accept", "context": LINK,
                            "relay_ceiling_at_open": ceiling_at_open,
                            "relay_ceiling": session.max_datagram_size(),
                            "wait_ms": started.elapsed().as_millis() as u64,
                            "native_floor": NATIVE_FLOOR})).await?;
                    }
                    "lab-visitor" => {
                        let (mut send, mut recv) = session.open_bi().await?;
                        send.write_all(b"\x01visitor bytes").await?;
                        send.finish()?;
                        let reply = recv.read_to_end(1024).await?;
                        control.write(json!({"type": "lab", "reply": String::from_utf8_lossy(&reply)})).await?;
                    }
                    "lab-unknown-kind" => {
                        let (mut send, mut recv) = session.open_bi().await?;
                        send.write_all(&[7]).await?;
                        let outcome = recv.read_to_end(16).await.map_err(|e| e.to_string());
                        control.write(json!({"type": "lab", "outcome": format!("{outcome:?}")})).await?;
                    }
                    "lab-stall" => {
                        // Never read for a second: the browser must stall at the stream window.
                        let (mut send, mut recv) = session.open_bi().await?;
                        send.write_all(&[1]).await?;
                        sleep(Duration::from_secs(1)).await;
                        let total = recv.read_to_end(8 << 20).await?.len();
                        control.write(json!({"type": "lab", "total": total})).await?;
                    }
                    "lab-sizes" => {
                        let max = session.max_datagram_size();
                        let mut payload = vec![b'x'; max];
                        payload[0] = PROBE;
                        let at_max = session.send_datagram(payload.clone().into()).map_err(|e| e.to_string());
                        payload.push(b'x');
                        let over = session.send_datagram(payload.into()).map_err(|e| e.to_string());
                        control.write(json!({"type": "lab", "max": max, "at_max": format!("{at_max:?}"), "over": format!("{over:?}")})).await?;
                    }
                    "lab-flood" => {
                        let count = message["count"].as_u64().unwrap_or(0).min(20_000);
                        for _ in 0..count { session.send_datagram(context(PROBE, &[b'f'; 1000]))?; }
                        control.write(json!({"type": "lab", "sent": count})).await?;
                    }
                    "lab-counters" => control.write(json!({"type": "lab", "probes": probes, "unknown": unknown,
                        "forwarded": forwarded, "returned": returned, "too_big": too_big})).await?,
                    "withdraw" => {
                        std::fs::write(format!("{}/relay-link-{id}.bin", relay.out), &link_capture)?;
                        std::fs::write(format!("{}/relay-probe-{id}.bin", relay.out), &probe_capture)?;
                        control.write(json!({"type": "drain"})).await?;
                        return Ok(());
                    }
                    _ => {} // unknown types are ignored, as in Core
                }
            }
        }
    }
}

// ---------------------------------------------------------------- native peer

fn core_config(spki: &str) -> Result<(quinn::ServerConfig, String, String, Vec<u8>)> {
    let key = IdentityKey::generate()?;
    let name = key.endpoint_identity().to_string();
    let digest: String = key
        .endpoint_identity()
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let credentials = key.tls_credentials(IdentityRole::Endpoint)?;
    let cert = credentials.cert_chain[0].to_vec();
    let config = runewarp::make_relay_tunnel_h3_config(
        credentials.cert_chain,
        credentials.private_key,
        Arc::new(Pinned(identity(spki)?)),
    )?;
    Ok((config, name, digest, cert))
}

async fn peer(spki: &str) -> Result {
    let (config, name, digest, cert) = core_config(spki)?;
    let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse()?)?;
    listening(
        &endpoint,
        &cert,
        json!({"identity": name, "digest": digest, "certificate": B64.encode(&cert), "caller": identity(spki)?.to_string()}),
    )?;
    while let Some(incoming) = endpoint.accept().await {
        tokio::spawn(async move {
            match timeout(Duration::from_secs(5), incoming).await {
                Ok(Ok(conn)) => {
                    emit(json!({"event": "link", "tls": handshake(&conn)}));
                    if let Err(error) = serve_link(conn).await {
                        emit(json!({"event": "link-ended", "error": error.to_string()}));
                    }
                }
                Ok(Err(error)) => {
                    emit(json!({"event": "link-refused", "error": error.to_string()}))
                }
                Err(_) => emit(json!({"event": "link-refused", "error": "timeout"})),
            }
        });
    }
    Ok(())
}

/// The `notes` test Service, which exists only in this process. No Local backend socket.
async fn serve_link(conn: quinn::Connection) -> Result {
    let request = Request::accept(conn).await?;
    if request.url.path() != "/v1/link" {
        request.reject(http::StatusCode::NOT_FOUND).await?;
        return Ok(());
    }
    let session = request.ok().await?;
    loop {
        let (mut send, recv) = session.accept_bi().await?;
        let flow = send.quic_id().index() as u8;
        let mut recv = BufReader::new(recv);
        let header = read_line(&mut recv, &mut Vec::new())
            .await?
            .unwrap_or_default();
        match (header["service"].as_str(), header["transport"].as_str()) {
            (Some("notes"), Some("tcp")) => {
                let (mut total, mut buffer) = (0, vec![0; 16 * 1024]);
                loop {
                    let read = recv.read(&mut buffer).await?;
                    if read == 0 {
                        break;
                    }
                    total += read;
                    buffer[..read].make_ascii_uppercase();
                    send.write_all(&buffer[..read]).await?;
                }
                send.finish()?;
                emit(json!({"event": "flow", "transport": "tcp", "bytes": total}));
            }
            (Some("notes"), Some("udp")) => {
                // Datagrams carry the flow ID. Each one is answered in upper case. `MAX` asks for
                // the largest datagram this peer can send.
                let ceiling = session.max_datagram_size();
                send.write_all(
                    format!("{}\n", json!({"flow": flow, "peer_max": ceiling - 1})).as_bytes(),
                )
                .await?;
                let mut end = [0; 1];
                let mut count = 0;
                loop {
                    tokio::select! {
                        datagram = session.read_datagram() => {
                            let datagram = datagram?;
                            if datagram.first() != Some(&flow) { continue }
                            count += 1;
                            let reply = if &datagram[1..] == b"MAX" {
                                vec![b'M'; session.max_datagram_size() - 1]
                            } else {
                                datagram[1..].to_ascii_uppercase()
                            };
                            session.send_datagram(context(flow, &reply))?;
                        }
                        read = recv.read(&mut end) => if read? == 0 { break },
                    }
                }
                send.finish()?;
                emit(json!({"event": "flow", "transport": "udp", "datagrams": count}));
            }
            _ => {
                emit(json!({"event": "flow-refused", "header": header}));
                send.reset(0)?;
            }
        }
    }
}

/// Presents the real peer's certificate, so the pin matches, but holds a different key.
#[derive(Debug)]
struct Stolen(Arc<rustls::sign::CertifiedKey>);
impl rustls::server::ResolvesServerCert for Stolen {
    fn resolve(
        &self,
        _: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

async fn thief(spki: &str, certificate: &str) -> Result {
    let certificate = B64.decode(certificate)?;
    let (_, key) = lab_certificate()?;
    let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)?;
    let stolen = rustls::sign::CertifiedKey::new(vec![certificate.clone().into()], key);
    let config = runewarp::make_relay_tunnel_h3_config_with_resolver(
        Arc::new(Stolen(Arc::new(stolen))),
        Arc::new(Pinned(identity(spki)?)),
    )?;
    let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse()?)?;
    listening(&endpoint, &certificate, Value::Null)?;
    while let Some(incoming) = endpoint.accept().await {
        let outcome = incoming
            .await
            .map(|_| "accepted")
            .map_err(|e| e.to_string());
        emit(json!({"event": "thief-handshake", "outcome": format!("{outcome:?}")}));
    }
    Ok(())
}

// ---------------------------------------------------------------- negative control

async fn core(spki: &str) -> Result {
    let (chain, key) = lab_certificate()?;
    let cert = chain[0].to_vec();
    let config =
        runewarp::make_relay_tunnel_h3_config(chain, key, Arc::new(Pinned(identity(spki)?)))?;
    let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse()?)?;
    listening(&endpoint, &cert, Value::Null)?;
    while let Some(incoming) = endpoint.accept().await {
        let outcome = incoming
            .await
            .map(|conn| handshake(&conn))
            .map_err(|e| e.to_string());
        emit(json!({"event": "core-handshake", "outcome": format!("{outcome:?}")}));
    }
    Ok(())
}
