//! TLS and QUIC settings inside a link: both ends prove one exact Endpoint key to each other.
//!
//! The link runs over the Relay, so its TLS is what keeps the Relay out. Both ends present their
//! Endpoint identity certificate and accept exactly one key from the other: the caller the
//! destination it resolved, the host the caller the Relay announced. Like a Tunnel connection it
//! is a controlled link, TLS 1.3 with X25519MLKEM768 only. It sends no SNI and no early data.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{MtuDiscoveryConfig, TransportConfig, VarInt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, SignatureScheme};

use crate::quic::{IDENTITY_SIGNATURE_SCHEME, QuicConfigError, require_identity_signature_scheme};
use crate::tunnel::{LINK_PACKET, TUNNEL_H3_ALPN};
use crate::{EndpointIdentity, endpoint_identity_from_certificate_der};

/// The name a caller passes to QUIC. With SNI off it never leaves the process.
pub(super) const SERVER_NAME: &str = "link";

/// Bidirectional streams a host lets its caller open: the WebTransport CONNECT, the flows, and
/// room for streams that ended but whose credit is not announced yet. Quinn announces it only once
/// an eighth of this limit is free, so without the room a caller at its flow limit could wait for
/// many flows to end before starting one. The host enforces the flow limit itself.
const MAX_CALLER_STREAMS: u32 = 1 + super::MAX_FLOWS as u32 + super::MAX_FLOWS as u32 / 4;

/// The HTTP/3 control and QPACK streams, with room for reserved types a peer may send.
const MAX_H3_UNI_STREAMS: u32 = 8;

/// Unread bytes one flow may hold at the receiver.
const STREAM_RECEIVE_WINDOW: u32 = 1_250_000;

/// Unread bytes one link may hold at the receiver, all its flows together.
const RECEIVE_WINDOW: u32 = 4 * 1024 * 1024;

/// Unread datagrams one link holds, and unsent ones it queues.
const DATAGRAM_BUFFER: usize = 64 * 1024;

/// Accepts one exact Endpoint key, as either end of a link.
#[derive(Debug)]
pub(super) struct ExactKey {
    expected: EndpointIdentity,
    algorithms: WebPkiSupportedAlgorithms,
    /// Set when a certificate for another key arrived, so the failure can say so.
    mismatched: AtomicBool,
}

impl ExactKey {
    pub(super) fn new(expected: EndpointIdentity) -> Arc<Self> {
        Arc::new(Self {
            expected,
            algorithms: crate::crypto::provider().signature_verification_algorithms,
            mismatched: AtomicBool::new(false),
        })
    }

    /// Whether the peer presented a certificate for a key other than the expected one.
    pub(super) fn mismatched(&self) -> bool {
        self.mismatched.load(Ordering::Relaxed)
    }

    fn check(&self, end_entity: &CertificateDer<'_>) -> Result<(), rustls::Error> {
        let presented = endpoint_identity_from_certificate_der(end_entity.as_ref())
            .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
        if presented != self.expected {
            self.mismatched.store(true, Ordering::Relaxed);
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(())
    }

    fn verify_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        require_identity_signature_scheme(dss)?;
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }
}

impl ServerCertVerifier for ExactKey {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.check(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls13RequiredForQuic,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verify_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![IDENTITY_SIGNATURE_SCHEME]
    }
}

impl ClientCertVerifier for ExactKey {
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
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.check(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls13RequiredForQuic,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verify_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![IDENTITY_SIGNATURE_SCHEME]
    }
}

/// This Endpoint's own certificate, presented on every link it calls or hosts.
pub(crate) struct Credentials {
    pub(crate) chain: Vec<CertificateDer<'static>>,
    pub(crate) key: PrivateKeyDer<'static>,
}

impl Clone for Credentials {
    fn clone(&self) -> Self {
        Self {
            chain: self.chain.clone(),
            key: self.key.clone_key(),
        }
    }
}

/// How a link's QUIC behaves. Timings are shortened only in tests that wait for them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LinkTransport {
    pub(crate) keepalive: Duration,
    pub(crate) idle_timeout: Duration,
}

impl Default for LinkTransport {
    fn default() -> Self {
        Self {
            keepalive: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(20),
        }
    }
}

/// The caller's QUIC for a link to exactly `destination`. `carriage` is the largest packet this
/// side's Tunnel connection sends whole now; the link never discovers a larger one.
pub(super) fn client_config(
    credentials: &Credentials,
    destination: &Arc<ExactKey>,
    timing: LinkTransport,
    carriage: usize,
) -> Result<quinn::ClientConfig, QuicConfigError> {
    let mut crypto = crate::crypto::controlled_client_config_builder()
        .dangerous()
        .with_custom_certificate_verifier(destination.clone())
        .with_client_auth_cert(credentials.chain.clone(), credentials.key.clone_key())?;
    crypto.alpn_protocols = vec![TUNNEL_H3_ALPN.to_vec()];
    crypto.enable_sni = false;
    crypto.enable_early_data = false;
    let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(crypto)?));
    // The host opens nothing.
    config.transport_config(Arc::new(transport(timing, carriage, 0)));
    Ok(config)
}

/// The host's QUIC for a link from exactly `caller`.
pub(super) fn server_config(
    credentials: &Credentials,
    caller: &Arc<ExactKey>,
    timing: LinkTransport,
    carriage: usize,
) -> Result<quinn::ServerConfig, QuicConfigError> {
    let mut crypto = crate::crypto::controlled_server_config_builder()
        .with_client_cert_verifier(caller.clone())
        .with_single_cert(credentials.chain.clone(), credentials.key.clone_key())?;
    crypto.alpn_protocols = vec![TUNNEL_H3_ALPN.to_vec()];
    crypto.max_early_data_size = 0;
    let mut config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(crypto)?));
    config.transport_config(Arc::new(transport(timing, carriage, MAX_CALLER_STREAMS)));
    config.migration(false);
    Ok(config)
}

fn transport(timing: LinkTransport, carriage: usize, peer_streams: u32) -> TransportConfig {
    let mut transport = TransportConfig::default();
    transport.congestion_controller_factory(Arc::new(quinn::congestion::CubicConfig::default()));
    transport.keep_alive_interval(Some(timing.keepalive));
    transport.max_idle_timeout(timing.idle_timeout.try_into().ok());
    // A link exists only on a path that carries this much, so it starts there and never goes
    // below. A 1,200-byte message then fits: 38 bytes of QUIC, one session byte, eight flow ID.
    let floor = u16::try_from(LINK_PACKET).unwrap_or(u16::MAX);
    transport.initial_mtu(floor);
    transport.min_mtu(floor);
    let mut discovery = MtuDiscoveryConfig::default();
    discovery.upper_bound(u16::try_from(carriage).unwrap_or(u16::MAX).max(floor));
    transport.mtu_discovery_config(Some(discovery));
    transport.max_concurrent_bidi_streams(VarInt::from_u32(peer_streams));
    transport.max_concurrent_uni_streams(VarInt::from_u32(MAX_H3_UNI_STREAMS));
    transport.stream_receive_window(VarInt::from_u32(STREAM_RECEIVE_WINDOW));
    transport.receive_window(VarInt::from_u32(RECEIVE_WINDOW));
    transport.datagram_receive_buffer_size(Some(DATAGRAM_BUFFER));
    transport.datagram_send_buffer_size(DATAGRAM_BUFFER);
    transport
}
