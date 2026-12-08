//! PROTOTYPE (#464) shared pieces: varints, wire constants, TLS and transport configs.

use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use runewarp::{
    EndpointIdentity, IdentityKey, IdentityRole, endpoint_identity_from_certificate_der,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};

pub type Error = Box<dyn std::error::Error + Send + Sync>;

/// Tunnel session path (outer) and link session path (inner).
pub const TUNNEL_PATH: &str = "/.well-known/runewarp/tunnel";
pub const LINK_PATH: &str = "/v1/link";

/// WebTransport bidi stream signal value.
pub const WT_BIDI: u64 = 0x41;
/// Outer stream kind: link control.
pub const KIND_LINK_CONTROL: u64 = 1;

pub const OP_OPEN: u8 = 1;
pub const OP_ACCEPT: u8 = 2;
pub const OP_REJECT: u8 = 3;
pub const REJECT_UNAVAILABLE: u8 = 1;
pub const REJECT_BUSY: u8 = 2;
pub const REJECT_TOO_SMALL: u8 = 3;

pub const TRANSPORT_TCP: u8 = 0;
pub const TRANSPORT_UDP: u8 = 1;

/// One reset code for every refused flow (unknown Service, denied caller, missing target).
pub const FLOW_REFUSED: u32 = 0x52;

/// The inner link must carry a 1,200-byte QUIC packet.
pub const INNER_MIN_MTU: u16 = 1200;

pub fn reject_name(code: u8) -> &'static str {
    match code {
        REJECT_UNAVAILABLE => "unavailable",
        REJECT_BUSY => "busy",
        REJECT_TOO_SMALL => "too_small",
        _ => "unknown",
    }
}

pub fn put_varint(out: &mut Vec<u8>, v: u64) {
    if v < 1 << 6 {
        out.push(v as u8);
    } else if v < 1 << 14 {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < 1 << 30 {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

pub fn varint_len(v: u64) -> usize {
    match v {
        _ if v < 1 << 6 => 1,
        _ if v < 1 << 14 => 2,
        _ if v < 1 << 30 => 4,
        _ => 8,
    }
}

pub fn get_varint(buf: &[u8]) -> Option<(u64, &[u8])> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut v = (first & 0x3f) as u64;
    for b in &buf[1..len] {
        v = (v << 8) | *b as u64;
    }
    Some((v, &buf[len..]))
}

pub async fn read_varint<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> std::io::Result<u64> {
    use tokio::io::AsyncReadExt;
    let first = r.read_u8().await?;
    let len = 1usize << (first >> 6);
    let mut v = (first & 0x3f) as u64;
    for _ in 1..len {
        v = (v << 8) | r.read_u8().await? as u64;
    }
    Ok(v)
}

pub fn now_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
}

pub fn log(role: &str, msg: impl AsRef<str>) {
    println!("{} {role} {}", now_ms(), msg.as_ref());
}

pub fn load_key(path: &str) -> IdentityKey {
    IdentityKey::read(std::path::Path::new(path)).expect("identity key")
}

pub fn parse_id(s: &str) -> [u8; 32] {
    *s.parse::<EndpointIdentity>()
        .expect("rwid_ identity")
        .as_bytes()
}

pub fn id_text(id: &[u8; 32]) -> String {
    let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
    format!("rwid_{hex}")
}

pub fn short(id: &[u8; 32]) -> String {
    id_text(id)[5..13].to_string()
}

pub fn peer_id(conn: &quinn::Connection) -> Option<[u8; 32]> {
    let certs = conn
        .peer_identity()?
        .downcast::<Vec<CertificateDer<'static>>>()
        .ok()?;
    let id = endpoint_identity_from_certificate_der(certs.first()?).ok()?;
    Some(*id.as_bytes())
}

/// Controlled link crypto: TLS 1.3 with X25519MLKEM768 only (ADR-0016).
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
        ..rustls::crypto::aws_lc_rs::default_provider()
    })
}

/// Pins the peer's SPKI SHA-256 to `expected`, or accepts any key when `None`.
#[derive(Debug)]
pub struct Pin {
    expected: Option<[u8; 32]>,
    provider: Arc<CryptoProvider>,
}

impl Pin {
    pub fn new(expected: Option<[u8; 32]>) -> Arc<Self> {
        Arc::new(Self {
            expected,
            provider: provider(),
        })
    }

    fn check(&self, cert: &CertificateDer<'_>) -> Result<(), rustls::Error> {
        let id = endpoint_identity_from_certificate_der(cert)
            .map_err(|_| rustls::Error::General("bad identity certificate".into()))?;
        match self.expected {
            Some(e) if e != *id.as_bytes() => Err(rustls::Error::General(format!(
                "pinned identity mismatch: presented {}",
                short(id.as_bytes())
            ))),
            _ => Ok(()),
        }
    }

    fn tls13(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

impl ServerCertVerifier for Pin {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.check(end_entity)
            .map(|_| ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2".into()))
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.tls13(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes()
    }
}

impl ClientCertVerifier for Pin {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.check(end_entity)
            .map(|_| ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2".into()))
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.tls13(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes()
    }
}

fn creds(
    key: &IdentityKey,
    role: IdentityRole,
) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let c = key.tls_credentials(role).expect("credentials");
    (c.cert_chain, c.private_key)
}

pub fn server_crypto(
    key: &IdentityKey,
    role: IdentityRole,
    client: Option<[u8; 32]>,
) -> Arc<QuicServerConfig> {
    let (chain, pk) = creds(key, role);
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(Pin::new(client))
        .with_single_cert(chain, pk)
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.max_early_data_size = 0;
    Arc::new(QuicServerConfig::try_from(tls).unwrap())
}

pub fn client_crypto(key: &IdentityKey, server: [u8; 32], sni: bool) -> Arc<QuicClientConfig> {
    let (chain, pk) = creds(key, IdentityRole::Endpoint);
    let mut tls = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Pin::new(Some(server)))
        .with_client_auth_cert(chain, pk)
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.enable_early_data = false;
    tls.enable_sni = sni;
    Arc::new(QuicClientConfig::try_from(tls).unwrap())
}

fn env_secs(name: &str, default: u64) -> Duration {
    Duration::from_millis(
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse::<f64>().ok())
            .map(|s| (s * 1000.0) as u64)
            .unwrap_or(default * 1000),
    )
}

/// Tunnel transport, mirroring `src/tunnel/config.rs` (Quinn MTU defaults, 60 s idle).
pub fn tunnel_transport(endpoint_side: bool) -> quinn::TransportConfig {
    let mut t = quinn::TransportConfig::default();
    t.max_concurrent_uni_streams(8u32.into());
    t.max_concurrent_bidi_streams(1024u32.into());
    t.receive_window((64u32 * 1024 * 1024).into());
    t.stream_receive_window(1_250_000u32.into());
    t.max_idle_timeout(Some(Duration::from_secs(60).try_into().unwrap()));
    t.keep_alive_interval(endpoint_side.then(|| Duration::from_secs(20)));
    let mut mtu = quinn::MtuDiscoveryConfig::default();
    mtu.black_hole_cooldown(env_secs("TUNNEL_BH_COOLDOWN", 60));
    t.mtu_discovery_config(Some(mtu));
    if let Ok(v) = std::env::var("TUNNEL_DGRAM_SEND_BUF") {
        t.datagram_send_buffer_size(v.parse().unwrap());
    }
    t
}

/// Inner link transport (#462 item 22): `min_mtu` 1,200, PMTUD capped at the carrier ceiling,
/// short black-hole cooldown.
pub fn link_transport(upper_bound: u16) -> Arc<quinn::TransportConfig> {
    let mut t = quinn::TransportConfig::default();
    t.initial_mtu(INNER_MIN_MTU);
    t.min_mtu(INNER_MIN_MTU);
    let mut mtu = quinn::MtuDiscoveryConfig::default();
    mtu.upper_bound(upper_bound.max(INNER_MIN_MTU));
    mtu.black_hole_cooldown(env_secs("LINK_BH_COOLDOWN", 2));
    mtu.interval(Duration::from_secs(30));
    t.mtu_discovery_config(Some(mtu));
    t.max_concurrent_bidi_streams(256u32.into());
    t.max_concurrent_uni_streams(8u32.into());
    t.keep_alive_interval(Some(env_secs("LINK_KEEPALIVE", 5)));
    t.max_idle_timeout(Some(env_secs("LINK_IDLE", 20).try_into().unwrap()));
    if std::env::var("LINK_CC").as_deref() == Ok("bbr") {
        t.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    }
    Arc::new(t)
}

/// Lab stateless-reset key (keyed SHA-256, not HMAC), so a restarted Relay can reset old Tunnels.
pub struct ResetKey(pub [u8; 32]);

impl quinn::crypto::HmacKey for ResetKey {
    fn sign(&self, data: &[u8], out: &mut [u8]) {
        use sha2::Digest;
        let d = sha2::Sha256::new()
            .chain_update(self.0)
            .chain_update(data)
            .finalize();
        out.copy_from_slice(&d[..out.len()]);
    }
    fn signature_len(&self) -> usize {
        32
    }
    fn verify(&self, data: &[u8], sig: &[u8]) -> Result<(), quinn::crypto::CryptoError> {
        let mut e = [0u8; 32];
        self.sign(data, &mut e);
        if e[..] == sig[..] {
            Ok(())
        } else {
            Err(quinn::crypto::CryptoError)
        }
    }
}

/// Percentiles over a set of millisecond samples.
pub fn pct(samples: &mut [f64], p: f64) -> f64 {
    if samples.is_empty() {
        return f64::NAN;
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let i = ((p / 100.0) * (samples.len() - 1) as f64).round() as usize;
    samples[i]
}

pub fn elapsed_ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}
