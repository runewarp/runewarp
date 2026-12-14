//! QUIC and TLS configuration for WebTransport Tunnel connections.

use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{MtuDiscoveryConfig, TransportConfig};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::quic::{
    EndpointIdentityAdmission, IDLE_TIMEOUT, KEEPALIVE_INTERVAL, QuicConfigError,
    pinned_endpoint_auth_tls_builder, pinned_endpoint_auth_tls_crypto,
};

use super::TUNNEL_H3_ALPN;
use super::congestion::PacedCubicConfig;

/// Shared unread transport-byte bound, not a whole-process memory bound. More credit permits
/// more buffering without isolating stalled Visitors. See docs/research/visitor-capacity-benchmark.md.
pub(super) const CONNECTION_RECEIVE_WINDOW: u32 = 64 * 1024 * 1024;

/// Per-stream unread transport-byte bound. Retaining this window avoids adding buffering while
/// shared-window starvation remains. See docs/research/visitor-capacity-benchmark.md.
const STREAM_RECEIVE_WINDOW: u32 = 1_250_000;

/// Bidirectional streams the Relay lets the Endpoint open: WebTransport CONNECT and the Tunnel
/// control stream. Visitor streams are Relay-opened against the Endpoint's own limit.
pub(crate) const MAX_ENDPOINT_BIDI_STREAMS: u32 = 2;

/// Bytes of outgoing datagrams one connection buffers.
pub(super) const DATAGRAM_SEND_BUFFER: usize = 64 * 1024;

/// Unidirectional streams each peer admits: the HTTP/3 control stream, both QPACK streams, and
/// headroom for reserved stream types that peers may send and receivers must ignore.
const MAX_H3_UNI_STREAMS: u32 = 8;

/// Relay QUIC configuration for Tunnel connections.
///
/// Requires an Endpoint identity certificate whose pinned identity `admission` authorizes, negotiates ALPN
/// `h3`, and never accepts application early data.
pub fn make_relay_tunnel_h3_config(
    cert_chain: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
    admission: Arc<dyn EndpointIdentityAdmission>,
) -> Result<quinn::ServerConfig, QuicConfigError> {
    let server_crypto = pinned_endpoint_auth_tls_crypto(cert_chain, private_key, admission)?;
    relay_config(server_crypto)
}

/// Relay Tunnel configuration with a live certificate resolver, including ACME.
pub fn make_relay_tunnel_h3_config_with_resolver(
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
    admission: Arc<dyn EndpointIdentityAdmission>,
) -> Result<quinn::ServerConfig, QuicConfigError> {
    relay_config(pinned_endpoint_auth_tls_builder(admission).with_cert_resolver(resolver))
}

fn relay_config(
    mut server_crypto: rustls::ServerConfig,
) -> Result<quinn::ServerConfig, QuicConfigError> {
    server_crypto.alpn_protocols = vec![TUNNEL_H3_ALPN.to_vec()];
    server_crypto.max_early_data_size = 0;

    let mut relay_config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_crypto)?));
    relay_config.transport_config(Arc::new(server_transport_config()));
    Ok(relay_config)
}

/// Endpoint QUIC configuration for Tunnel connections.
///
/// Presents the Endpoint identity certificate, negotiates ALPN `h3`, and never sends application
/// early data. Session resumption may remain; every connection still waits for a fresh handshake.
pub fn make_endpoint_tunnel_h3_config(
    roots: RootCertStore,
    cert_chain: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
) -> Result<quinn::ClientConfig, QuicConfigError> {
    // Tunnel links are controlled links: TLS 1.3 with X25519MLKEM768 only.
    let mut client_crypto = crate::crypto::controlled_client_config_builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(cert_chain, private_key)?;
    client_crypto.alpn_protocols = vec![TUNNEL_H3_ALPN.to_vec()];
    client_crypto.enable_early_data = false;

    let mut endpoint_config =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_crypto)?));
    endpoint_config.transport_config(Arc::new(client_transport_config()));
    Ok(endpoint_config)
}

pub(super) fn server_transport_config() -> TransportConfig {
    let mut transport_config = base_transport_config();
    transport_config.max_concurrent_bidi_streams(MAX_ENDPOINT_BIDI_STREAMS.into());
    // Only the Endpoint sends keepalives; the Relay relies on received traffic and idle timeout.
    transport_config.keep_alive_interval(None);
    transport_config
}

pub(super) fn client_transport_config() -> TransportConfig {
    let mut transport_config = base_transport_config();
    // Grant no Relay stream credit until an established session reserves handler permits.
    transport_config.max_concurrent_bidi_streams(0_u8.into());
    transport_config.keep_alive_interval(Some(KEEPALIVE_INTERVAL));
    transport_config
}

fn base_transport_config() -> TransportConfig {
    let mut transport_config = TransportConfig::default();
    transport_config.max_concurrent_uni_streams(MAX_H3_UNI_STREAMS.into());
    transport_config.receive_window(CONNECTION_RECEIVE_WINDOW.into());
    transport_config.stream_receive_window(STREAM_RECEIVE_WINDOW.into());
    transport_config.max_idle_timeout(Some(
        IDLE_TIMEOUT
            .try_into()
            .expect("the fixed idle timeout should fit quinn's idle timeout type"),
    ));
    transport_config.datagram_send_buffer_size(DATAGRAM_SEND_BUFFER);
    transport_config.mtu_discovery_config(Some(mtu_discovery()));
    transport_config.congestion_controller_factory(Arc::new(PacedCubicConfig::default()));
    transport_config
}

/// Quinn falls back to 1,200-byte packets when it loses several bursts of larger ones. Congestion
/// does that too, and Endpoint links need more than 1,200 bytes, so ask again soon rather than in a
/// minute. A search in vain repeats every ten seconds rather than every ten minutes, or no link
/// works for that long after a path widens again. It costs nothing on a path of full size.
fn mtu_discovery() -> MtuDiscoveryConfig {
    let mut discovery = MtuDiscoveryConfig::default();
    discovery.black_hole_cooldown(Duration::from_millis(500));
    discovery.interval(Duration::from_secs(10));
    discovery
}

#[cfg(test)]
mod tests {
    use super::{client_transport_config, server_transport_config};

    #[test]
    fn both_peers_bound_connection_and_stream_receive_windows() {
        for config in [server_transport_config(), client_transport_config()] {
            let config = format!("{config:?}");
            assert!(config.contains("receive_window: 67108864"), "{config}");
            assert!(
                config.contains("stream_receive_window: 1250000"),
                "{config}"
            );
        }
    }

    #[test]
    fn relay_admits_connect_and_control_only_and_keeps_alive_from_the_endpoint() {
        let relay = format!("{:?}", server_transport_config());
        let endpoint = format!("{:?}", client_transport_config());

        assert!(relay.contains("max_concurrent_bidi_streams: 2"), "{relay}");
        assert!(relay.contains("keep_alive_interval: None"), "{relay}");
        assert!(
            endpoint.contains("max_concurrent_bidi_streams: 0"),
            "{endpoint}"
        );
        assert!(
            endpoint.contains("keep_alive_interval: Some(20s)"),
            "{endpoint}"
        );
        for config in [&relay, &endpoint] {
            assert!(config.contains("max_concurrent_uni_streams: 8"), "{config}");
            assert!(config.contains("max_idle_timeout: Some(60000)"), "{config}");
        }
    }
}
