//! Witness for runewarp#420: an Endpoint–Relay QUIC mTLS handshake in which both directions
//! authenticate with pure ML-DSA-65, using only released crates.
//!
//! The shape mirrors Core's Tunnel:
//!
//! - Both peers use the aws-lc-rs provider restricted to X25519MLKEM768 and TLS 1.3, like
//!   `crypto::controlled_*_config_builder`.
//! - The Relay (server) requires a client certificate and admits it by pinning the SHA-256 of its
//!   SPKI, like `quic::PinnedEndpointCertVerifier`. Its pinned scheme is ML-DSA-65 instead of
//!   ECDSA P-256.
//! - The Endpoint (client) verifies the Relay's certificate chain with rustls's WebPKI verifier
//!   against a root store, like `tunnel::config`. Here the root CA and the Relay leaf are ML-DSA-65.
//!
//! Each side records the `CertificateVerify` scheme it verified, and the program fails unless both
//! are ML-DSA-65. Negative checks confirm the Relay rejects a P-256 Endpoint and an unpinned
//! ML-DSA-65 Endpoint.

use std::error::Error;
use std::fmt;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
    PKCS_ML_DSA_65, SignatureAlgorithm,
};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    AlertDescription, CertificateError, DigitallySignedStruct, DistinguishedName, PeerMisbehaved,
    RootCertStore, SignatureScheme,
};

const ALPN: &[u8] = b"runewarp-pq-witness";
const RELAY_NAME: &str = "relay.example.test";
const IDENTITY_SCHEME: SignatureScheme = SignatureScheme::ML_DSA_65;

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

#[tokio::main]
async fn main() -> Result<()> {
    let provider = Arc::new(controlled_provider());

    let ca_key = KeyPair::generate_for(&PKCS_ML_DSA_65)?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "witness root");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let ca = Issuer::new(ca_params, ca_key);

    let relay_key = KeyPair::generate_for(&PKCS_ML_DSA_65)?;
    let relay_cert = CertificateParams::new(vec![RELAY_NAME.into()])?.signed_by(&relay_key, &ca)?;

    let endpoint = self_signed_identity(&PKCS_ML_DSA_65)?;
    let pinned_spki = spki_sha256(&endpoint.cert)?;

    println!("== Versions");
    println!("rustls 0.23.48, quinn 0.11.12, rcgen 0.14.11, x509-parser 0.18.1 (see Cargo.lock)");
    println!();
    println!("== Encodings");
    describe_certificate("root CA", ca_cert.der())?;
    describe_certificate("Relay leaf", relay_cert.der())?;
    describe_certificate("Endpoint identity", &endpoint.cert)?;
    describe_pkcs8("Endpoint identity", &endpoint.key)?;
    println!("Endpoint pin (SPKI SHA-256): {}", hex(&pinned_spki));
    // Core reloads a stored identity key this way before it signs the identity certificate.
    let reload = KeyPair::try_from(&PrivateKeyDer::Pkcs8(endpoint.key.clone_key()));
    println!(
        "rcgen KeyPair::try_from(ML-DSA-65 PKCS#8): {}",
        match reload {
            Ok(key) => format!("ok, {:?}", key.algorithm()),
            Err(error) => format!("error: {error}"),
        }
    );
    println!();

    let mut roots = RootCertStore::empty();
    roots.add(ca_cert.der().clone())?;
    let relay_chain = vec![relay_cert.der().clone()];
    let relay_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(relay_key.serialize_der()));

    println!("== Positive: ML-DSA-65 in both directions");
    let outcome = handshake(
        &provider,
        &roots,
        &relay_chain,
        &relay_key,
        &endpoint,
        pinned_spki,
    )
    .await?;
    let Handshake::Accepted(outcome) = outcome else {
        return Err(format!("expected the Relay to accept the Endpoint: {outcome}").into());
    };
    println!("{outcome}");
    if outcome.relay_verified != Some(IDENTITY_SCHEME)
        || outcome.endpoint_verified != Some(IDENTITY_SCHEME)
    {
        return Err("both directions must authenticate with ML-DSA-65".into());
    }
    println!();

    println!("== Negative: P-256 Endpoint identity, pinned");
    let classical = self_signed_identity(&PKCS_ECDSA_P256_SHA256)?;
    let classical_pin = spki_sha256(&classical.cert)?;
    expect_rejection(
        handshake(
            &provider,
            &roots,
            &relay_chain,
            &relay_key,
            &classical,
            classical_pin,
        )
        .await?,
        AlertDescription::CertificateRequired,
    )?;

    println!("== Negative: unpinned ML-DSA-65 Endpoint identity");
    let stranger = self_signed_identity(&PKCS_ML_DSA_65)?;
    expect_rejection(
        handshake(
            &provider,
            &roots,
            &relay_chain,
            &relay_key,
            &stranger,
            pinned_spki,
        )
        .await?,
        AlertDescription::AccessDenied,
    )?;

    println!("Witness passed.");
    Ok(())
}

/// The provider Core's controlled links use: aws-lc-rs defaults, X25519MLKEM768 only.
fn controlled_provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![kx_group::X25519MLKEM768],
        ..default_provider()
    }
}

struct Identity {
    cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
}

fn self_signed_identity(algorithm: &'static SignatureAlgorithm) -> Result<Identity> {
    let key = KeyPair::generate_for(algorithm)?;
    let cert = CertificateParams::new(Vec::<String>::new())?.self_signed(&key)?;
    Ok(Identity {
        cert: cert.der().clone(),
        key: PrivatePkcs8KeyDer::from(key.serialize_der()),
    })
}

struct Outcome {
    alpn: Option<Vec<u8>>,
    relay_verified: Option<SignatureScheme>,
    endpoint_verified: Option<SignatureScheme>,
    echoed: Vec<u8>,
    handshake_stats: quinn::ConnectionStats,
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "TLS 1.3 with X25519MLKEM768: the only version and group either peer offers"
        )?;
        writeln!(
            f,
            "ALPN: {:?}",
            self.alpn.as_deref().map(String::from_utf8_lossy)
        )?;
        writeln!(
            f,
            "Relay CertificateVerify scheme, verified by Endpoint: {:?}",
            self.relay_verified
        )?;
        writeln!(
            f,
            "Endpoint CertificateVerify scheme, verified by Relay: {:?}",
            self.endpoint_verified
        )?;
        writeln!(
            f,
            "echoed over a bidirectional stream: {:?}",
            String::from_utf8_lossy(&self.echoed)
        )?;
        let stats = &self.handshake_stats;
        write!(
            f,
            "Endpoint UDP at handshake completion: sent {} bytes in {} datagrams, received {} bytes in {} datagrams",
            stats.udp_tx.bytes, stats.udp_tx.datagrams, stats.udp_rx.bytes, stats.udp_rx.datagrams
        )
    }
}

async fn handshake(
    provider: &Arc<CryptoProvider>,
    roots: &RootCertStore,
    relay_chain: &[CertificateDer<'static>],
    relay_key: &PrivateKeyDer<'static>,
    endpoint: &Identity,
    pinned_spki: [u8; 32],
) -> Result<Handshake> {
    let relay_verifier = Arc::new(PinnedIdentityVerifier {
        pinned_spki,
        provider: Arc::clone(provider),
        verified: Mutex::new(None),
    });
    let mut server_crypto = rustls::ServerConfig::builder_with_provider(Arc::clone(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(relay_verifier.clone())
        .with_single_cert(relay_chain.to_vec(), relay_key.clone_key())?;
    server_crypto.alpn_protocols = vec![ALPN.to_vec()];
    let server_config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_crypto)?));
    let relay = quinn::Endpoint::server(server_config, (Ipv6Addr::LOCALHOST, 0).into())?;
    let relay_addr: SocketAddr = relay.local_addr()?;

    let endpoint_verifier = Arc::new(RecordingServerVerifier {
        inner: WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots.clone()),
            Arc::clone(provider),
        )
        .build()?,
        verified: Mutex::new(None),
    });
    let mut client_crypto = rustls::ClientConfig::builder_with_provider(Arc::clone(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(endpoint_verifier.clone())
        .with_client_auth_cert(
            vec![endpoint.cert.clone()],
            PrivateKeyDer::Pkcs8(endpoint.key.clone_key()),
        )?;
    client_crypto.alpn_protocols = vec![ALPN.to_vec()];
    let mut client = quinn::Endpoint::client((Ipv6Addr::LOCALHOST, 0).into())?;
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(client_crypto)?,
    )));

    let server = tokio::spawn(async move {
        let incoming = relay
            .accept()
            .await
            .ok_or_else(|| RelayFailure::Other("Relay endpoint closed".into()))?;
        let connection = incoming.await.map_err(RelayFailure::Handshake)?;
        let other = |error: &dyn fmt::Display| RelayFailure::Other(error.to_string());
        let (mut send, mut recv) = connection.accept_bi().await.map_err(|e| other(&e))?;
        let request = recv.read_to_end(64).await.map_err(|e| other(&e))?;
        send.write_all(&request).await.map_err(|e| other(&e))?;
        send.finish().map_err(|e| other(&e))?;
        connection.closed().await;
        Ok::<_, RelayFailure>(())
    });

    let result = async {
        let connection = client.connect(relay_addr, RELAY_NAME)?.await?;
        let handshake_stats = connection.stats();
        let handshake = connection
            .handshake_data()
            .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok());
        let (mut send, mut recv) = connection.open_bi().await?;
        send.write_all(b"ping").await?;
        send.finish()?;
        let echoed = recv.read_to_end(64).await?;
        connection.close(0u32.into(), b"done");
        Ok::<_, Box<dyn Error + Send + Sync>>(Outcome {
            alpn: handshake.and_then(|data| data.protocol),
            relay_verified: *endpoint_verifier.verified.lock().map_err(|_| "poisoned")?,
            endpoint_verified: *relay_verifier.verified.lock().map_err(|_| "poisoned")?,
            echoed,
            handshake_stats,
        })
    }
    .await;
    client.wait_idle().await;
    match result {
        Ok(outcome) => {
            server.abort();
            Ok(Handshake::Accepted(Box::new(outcome)))
        }
        // In TLS 1.3 the client finishes its handshake before the server checks the client
        // certificate, so a rejected Endpoint fails later, on its first stream, and what it sees
        // depends on timing. Report the Relay's own error too.
        Err(endpoint_error) => {
            let relay = match tokio::time::timeout(Duration::from_secs(5), server).await {
                Ok(Ok(Err(failure))) => failure,
                Ok(Ok(Ok(()))) => {
                    RelayFailure::Other("Relay accepted and served the stream".into())
                }
                Ok(Err(error)) => RelayFailure::Other(error.to_string()),
                Err(_) => RelayFailure::Other("no Relay result within 5 s".into()),
            };
            Ok(Handshake::Rejected {
                endpoint: endpoint_error.to_string(),
                relay,
            })
        }
    }
}

/// Requires that the Relay failed the handshake with the TLS alert `expected`.
fn expect_rejection(handshake: Handshake, expected: AlertDescription) -> Result<()> {
    let expected_code = quinn::TransportErrorCode::crypto(u8::from(expected));
    match &handshake {
        Handshake::Rejected {
            relay: RelayFailure::Handshake(quinn::ConnectionError::TransportError(error)),
            ..
        } if error.code == expected_code => {
            println!("rejected with {expected:?}: {handshake}");
            println!();
            Ok(())
        }
        _ => Err(format!(
            "expected the Relay to fail the handshake with {expected:?}: {handshake}"
        )
        .into()),
    }
}

enum Handshake {
    Accepted(Box<Outcome>),
    Rejected {
        endpoint: String,
        relay: RelayFailure,
    },
}

impl fmt::Display for Handshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Accepted(outcome) => write!(f, "accepted\n{outcome}"),
            Self::Rejected { endpoint, relay } => write!(f, "Endpoint: {endpoint}; Relay: {relay}"),
        }
    }
}

/// Why the Relay side of a handshake attempt ended without serving the stream.
enum RelayFailure {
    /// The QUIC handshake failed, carrying the TLS alert the Relay sent.
    Handshake(quinn::ConnectionError),
    /// Anything else, which never counts as an expected rejection.
    Other(String),
}

impl fmt::Display for RelayFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Handshake(error) => write!(f, "{error}"),
            Self::Other(error) => write!(f, "{error}"),
        }
    }
}

/// The Relay's client verifier: admits only the pinned SPKI and only ML-DSA-65 signatures.
#[derive(Debug)]
struct PinnedIdentityVerifier {
    pinned_spki: [u8; 32],
    provider: Arc<CryptoProvider>,
    verified: Mutex<Option<SignatureScheme>>,
}

impl ClientCertVerifier for PinnedIdentityVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        let spki = spki_sha256(end_entity)
            .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
        if spki == self.pinned_spki {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerMisbehaved(
            PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        if dss.scheme != IDENTITY_SCHEME {
            return Err(rustls::Error::PeerMisbehaved(
                PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme,
            ));
        }
        let valid = verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )?;
        *self.verified.lock().map_err(|_| poisoned())? = Some(dss.scheme);
        Ok(valid)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![IDENTITY_SCHEME]
    }
}

/// The Endpoint's server verifier: rustls's WebPKI verifier, recording the verified scheme.
#[derive(Debug)]
struct RecordingServerVerifier {
    inner: Arc<WebPkiServerVerifier>,
    verified: Mutex<Option<SignatureScheme>>,
}

impl ServerCertVerifier for RecordingServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        let valid = self.inner.verify_tls13_signature(message, cert, dss)?;
        *self.verified.lock().map_err(|_| poisoned())? = Some(dss.scheme);
        Ok(valid)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn poisoned() -> rustls::Error {
    rustls::Error::General("verifier state poisoned".into())
}

fn spki_sha256(cert: &CertificateDer<'_>) -> Result<[u8; 32]> {
    let (_, parsed) = x509_parser::parse_x509_certificate(cert.as_ref())?;
    let digest = aws_lc_rs_sha256(parsed.tbs_certificate.subject_pki.raw);
    Ok(digest)
}

fn aws_lc_rs_sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut out = [0; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

fn describe_certificate(label: &str, der: &[u8]) -> Result<()> {
    let (_, parsed) = x509_parser::parse_x509_certificate(der)?;
    let spki = &parsed.tbs_certificate.subject_pki;
    println!(
        "{label}: cert {} bytes, signatureAlgorithm {} (params: {}), SPKI algorithm {} (params: {}), SPKI {} bytes, public key {} bytes",
        der.len(),
        parsed.signature_algorithm.algorithm,
        if parsed.signature_algorithm.parameters.is_some() {
            "present"
        } else {
            "absent"
        },
        spki.algorithm.algorithm,
        if spki.algorithm.parameters.is_some() {
            "present"
        } else {
            "absent"
        },
        spki.raw.len(),
        spki.subject_public_key.data.len(),
    );
    Ok(())
}

fn describe_pkcs8(label: &str, key: &PrivatePkcs8KeyDer<'_>) -> Result<()> {
    let (_, info) = x509_parser::der_parser::parse_der(key.secret_pkcs8_der())?;
    let fields = info.as_sequence()?;
    let version = fields.first().ok_or("missing version")?.as_u32()?;
    let algorithm = fields
        .get(1)
        .ok_or("missing algorithm")?
        .as_sequence()?
        .first()
        .ok_or("missing OID")?
        .as_oid()?
        .to_id_string();
    let private_key = fields.get(2).ok_or("missing privateKey")?.as_slice()?;
    // RFC 9881 ML-DSA-PrivateKey CHOICE: seed [0] IMPLICIT OCTET STRING (SIZE (32)) is 0x80 0x20.
    let form = match private_key {
        [0x80, 0x20, rest @ ..] if rest.len() == 32 => "seed [0], 32 bytes",
        [0x04, ..] => "expandedKey OCTET STRING",
        [0x30, ..] => "both SEQUENCE",
        _ => "unknown",
    };
    println!(
        "{label} PKCS#8: {} bytes, version {version}, algorithm {algorithm}, privateKey form: {form}",
        key.secret_pkcs8_der().len()
    );
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
