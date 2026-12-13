#[cfg(test)]
use std::collections::HashSet;
use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, SignatureScheme};

use crate::{
    EndpointIdentity, PeerIdentityError, endpoint_identity_from_certificate_der, runtime_log,
};

/// Live Endpoint-identity handshake admission consulted by the QUIC verifier.
pub trait EndpointIdentityAdmission: Send + Sync + fmt::Debug {
    fn authorizes_endpoint_identity(&self, identity: &EndpointIdentity) -> bool;
}

pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const ADMISSION_FAILURE_LOG_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub enum QuicConfigError {
    Rustls(rustls::Error),
    NoInitialCipherSuite(quinn::crypto::rustls::NoInitialCipherSuite),
}

impl fmt::Display for QuicConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rustls(_) => formatter.write_str("TLS configuration error"),
            Self::NoInitialCipherSuite(_) => formatter.write_str("QUIC TLS configuration error"),
        }
    }
}

impl std::error::Error for QuicConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Rustls(error) => Some(error),
            Self::NoInitialCipherSuite(error) => Some(error),
        }
    }
}

impl From<rustls::Error> for QuicConfigError {
    fn from(error: rustls::Error) -> Self {
        Self::Rustls(error)
    }
}

impl From<quinn::crypto::rustls::NoInitialCipherSuite> for QuicConfigError {
    fn from(error: quinn::crypto::rustls::NoInitialCipherSuite) -> Self {
        Self::NoInitialCipherSuite(error)
    }
}

/// Relay TLS that requires an Endpoint identity certificate whose pinned identity `admission` authorizes.
///
/// Callers set ALPN and wrap it in their QUIC transport configuration.
pub(crate) fn pinned_endpoint_auth_tls_crypto(
    cert_chain: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
    admission: Arc<dyn EndpointIdentityAdmission>,
) -> Result<rustls::ServerConfig, QuicConfigError> {
    Ok(pinned_endpoint_auth_tls_builder(admission).with_single_cert(cert_chain, private_key)?)
}

pub(crate) fn pinned_endpoint_auth_tls_builder(
    admission: Arc<dyn EndpointIdentityAdmission>,
) -> rustls::ConfigBuilder<rustls::ServerConfig, rustls::server::WantsServerCert> {
    let verifier = PinnedEndpointCertVerifier::new(
        admission,
        crate::crypto::provider().signature_verification_algorithms,
    );
    // Tunnel links are controlled links: TLS 1.3 with X25519MLKEM768 only.
    crate::crypto::controlled_server_config_builder().with_client_cert_verifier(Arc::new(verifier))
}

/// Pinned Endpoint identity of an authenticated QUIC connection's leaf certificate.
pub(crate) fn peer_endpoint_identity(connection: &quinn::Connection) -> Option<EndpointIdentity> {
    let identity = connection.peer_identity()?;
    let certificate_chain = identity.downcast::<Vec<CertificateDer<'static>>>().ok()?;
    let certificate = certificate_chain.first()?;
    endpoint_identity_from_certificate_der(certificate.as_ref()).ok()
}

/// Whether a Tunnel handshake failed because a peer lacks TLS 1.3 with X25519MLKEM768, whether
/// this side detected it or the peer reported it.
pub(crate) fn is_key_exchange_policy_failure(error: &quinn::ConnectionError) -> bool {
    let code = match error {
        quinn::ConnectionError::TransportError(error) => error.code,
        quinn::ConnectionError::ConnectionClosed(close) => close.error_code,
        _ => return false,
    };
    crate::crypto::KEY_EXCHANGE_POLICY_ALERTS
        .into_iter()
        .any(|alert| code == quinn::TransportErrorCode::crypto(u8::from(alert)))
}

pub(crate) fn is_tls_access_denied(error: &quinn::ConnectionError) -> bool {
    const TLS_ACCESS_DENIED_ALERT: u8 = 0x31;
    matches!(
        error,
        quinn::ConnectionError::TransportError(error)
            if error.code == quinn::TransportErrorCode::crypto(TLS_ACCESS_DENIED_ALERT)
    ) || matches!(error, quinn::ConnectionError::ConnectionClosed(close)
        if close.error_code == quinn::TransportErrorCode::crypto(TLS_ACCESS_DENIED_ALERT))
}

pub(crate) async fn with_handshake_timeout<F, T, E>(
    future: F,
    timeout: Duration,
    on_timeout: impl FnOnce() -> E,
) -> Result<T, E>
where
    F: Future<Output = Result<T, E>>,
{
    match tokio::time::timeout(timeout, future).await {
        Ok(result) => result,
        Err(_) => Err(on_timeout()),
    }
}

#[cfg(test)]
#[derive(Debug)]
pub(crate) struct StaticEndpointIdentityAdmission {
    trusted_endpoint_identities: HashSet<EndpointIdentity>,
}

#[cfg(test)]
impl StaticEndpointIdentityAdmission {
    pub(crate) fn from_identities(trusted_endpoint_identities: &[EndpointIdentity]) -> Self {
        Self {
            trusted_endpoint_identities: trusted_endpoint_identities.iter().cloned().collect(),
        }
    }
}

#[cfg(test)]
impl EndpointIdentityAdmission for StaticEndpointIdentityAdmission {
    fn authorizes_endpoint_identity(&self, identity: &EndpointIdentity) -> bool {
        self.trusted_endpoint_identities.contains(identity)
    }
}

#[derive(Debug)]
struct PinnedEndpointCertVerifier {
    admission: Arc<dyn EndpointIdentityAdmission>,
    supported_algorithms: WebPkiSupportedAlgorithms,
    root_hint_subjects: Vec<DistinguishedName>,
    last_unauthorized_log: Mutex<Option<Instant>>,
}

impl PinnedEndpointCertVerifier {
    fn new(
        admission: Arc<dyn EndpointIdentityAdmission>,
        supported_algorithms: WebPkiSupportedAlgorithms,
    ) -> Self {
        Self {
            admission,
            supported_algorithms,
            root_hint_subjects: Vec::new(),
            last_unauthorized_log: Mutex::new(None),
        }
    }

    fn should_log_unauthorized(&self) -> bool {
        let now = Instant::now();
        let mut last_logged = self
            .last_unauthorized_log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if last_logged.is_some_and(|last| {
            now.saturating_duration_since(last) < ADMISSION_FAILURE_LOG_INTERVAL
        }) {
            return false;
        }
        *last_logged = Some(now);
        true
    }
}

impl ClientCertVerifier for PinnedEndpointCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.root_hint_subjects
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let endpoint_identity = endpoint_identity_from_certificate_der(end_entity.as_ref())
            .map_err(|error| match error {
                PeerIdentityError::ParseCertificate => {
                    rustls::Error::InvalidCertificate(CertificateError::BadEncoding)
                }
                PeerIdentityError::UnsupportedAlgorithm | PeerIdentityError::NonCanonicalPoint => {
                    rustls::Error::InvalidCertificate(CertificateError::Other(rustls::OtherError(
                        Arc::new(error),
                    )))
                }
            })?;
        if self
            .admission
            .authorizes_endpoint_identity(&endpoint_identity)
        {
            Ok(ClientCertVerified::assertion())
        } else {
            if self.should_log_unauthorized() {
                runtime_log::relay_tunnel_connection_unauthorized(&endpoint_identity);
            }
            Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        require_identity_signature_scheme(dss)?;
        verify_tls12_signature(message, cert, dss, &self.supported_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        require_identity_signature_scheme(dss)?;
        verify_tls13_signature(message, cert, dss, &self.supported_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![IDENTITY_SIGNATURE_SCHEME]
    }
}

/// The only signature scheme accepted from identity keys (ECDSA P-256 with SHA-256).
pub(crate) const IDENTITY_SIGNATURE_SCHEME: SignatureScheme =
    SignatureScheme::ECDSA_NISTP256_SHA256;

pub(crate) fn require_identity_signature_scheme(
    dss: &DigitallySignedStruct,
) -> Result<(), rustls::Error> {
    if dss.scheme == IDENTITY_SIGNATURE_SCHEME {
        Ok(())
    } else {
        Err(rustls::Error::PeerMisbehaved(
            rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme,
        ))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::future::pending;
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use rustls::server::danger::ClientCertVerifier;
    use tracing_subscriber::fmt::writer::MakeWriter;
    use tracing_subscriber::layer::SubscriberExt;

    use super::{
        PinnedEndpointCertVerifier, StaticEndpointIdentityAdmission, with_handshake_timeout,
    };
    use crate::{IdentityKey, IdentityRole};

    #[tokio::test]
    async fn handshake_timeout_wrapper_returns_the_timeout_error_after_the_deadline() {
        let error = with_handshake_timeout(
            pending::<Result<(), io::Error>>(),
            Duration::from_millis(10),
            || io::Error::new(io::ErrorKind::TimedOut, "handshake timed out"),
        )
        .await
        .expect_err("pending handshake should time out");

        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "handshake timed out");
    }

    #[test]
    fn unauthorized_endpoint_identity_verification_rate_limits_warn_logs() {
        let key = IdentityKey::generate().unwrap();
        let certificate = key
            .tls_credentials(IdentityRole::Endpoint)
            .unwrap()
            .cert_chain
            .remove(0);
        let endpoint_identity = key.endpoint_identity();
        let provider = crate::crypto::provider();
        let verifier = PinnedEndpointCertVerifier::new(
            Arc::new(StaticEndpointIdentityAdmission::from_identities(&[])),
            provider.signature_verification_algorithms,
        );

        let output = capture_logs(|| {
            let result =
                verifier.verify_client_cert(&certificate, &[], rustls::pki_types::UnixTime::now());
            assert!(result.is_err());
            let repeated =
                verifier.verify_client_cert(&certificate, &[], rustls::pki_types::UnixTime::now());
            assert!(repeated.is_err());
        });

        assert!(
            output.contains(
                format!(
                    "WARN relay tunnel connection unauthorized: endpoint-identity={endpoint_identity}"
                )
                .as_str()
            )
        );
        assert_eq!(
            output
                .matches("WARN relay tunnel connection unauthorized")
                .count(),
            1
        );
    }

    struct CompressedPublicKey(Vec<u8>);

    impl rcgen::PublicKeyData for CompressedPublicKey {
        fn der_bytes(&self) -> &[u8] {
            &self.0
        }

        fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
            &rcgen::PKCS_ECDSA_P256_SHA256
        }
    }

    #[test]
    fn compressed_point_p256_certificates_are_rejected_even_when_pinned() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let uncompressed = rcgen::PublicKeyData::der_bytes(&key);
        let mut compressed = vec![2 + (uncompressed[64] & 1)];
        compressed.extend_from_slice(&uncompressed[1..33]);
        let compressed = CompressedPublicKey(compressed);
        let params = rcgen::CertificateParams::new(vec!["runewarp-endpoint".to_owned()]).unwrap();
        let issuer = rcgen::Issuer::new(params.clone(), &key);
        let certificate = params.signed_by(&compressed, &issuer).unwrap();
        let pinned = crate::EndpointIdentity::from_subject_public_key_info(
            &rcgen::PublicKeyData::subject_public_key_info(&compressed),
        );
        let verifier = PinnedEndpointCertVerifier::new(
            Arc::new(StaticEndpointIdentityAdmission::from_identities(&[pinned])),
            crate::crypto::provider().signature_verification_algorithms,
        );

        let result =
            verifier.verify_client_cert(certificate.der(), &[], rustls::pki_types::UnixTime::now());

        assert!(result.is_err());
    }

    #[test]
    fn verifier_advertises_only_the_p256_signature_scheme() {
        let verifier = PinnedEndpointCertVerifier::new(
            Arc::new(StaticEndpointIdentityAdmission::from_identities(&[])),
            crate::crypto::provider().signature_verification_algorithms,
        );

        assert_eq!(
            verifier.supported_verify_schemes(),
            [rustls::SignatureScheme::ECDSA_NISTP256_SHA256]
        );
    }

    #[derive(Clone, Default)]
    struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

    struct BufferWriter(SharedBuffer);

    impl SharedBuffer {
        fn read(&self) -> String {
            String::from_utf8(self.0.lock().expect("buffer mutex poisoned").clone())
                .expect("runtime log output must be valid UTF-8")
        }
    }

    impl Write for BufferWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .0
                .lock()
                .expect("buffer mutex poisoned")
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'writer> MakeWriter<'writer> for SharedBuffer {
        type Writer = BufferWriter;

        fn make_writer(&'writer self) -> Self::Writer {
            BufferWriter(self.clone())
        }
    }

    pub(crate) fn capture_logs(action: impl FnOnce()) -> String {
        let buffer = SharedBuffer::default();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_writer(buffer.clone())
                .with_ansi(false)
                .without_time()
                .with_target(false),
        );
        tracing::subscriber::with_default(subscriber, action);
        buffer.read()
    }
}
