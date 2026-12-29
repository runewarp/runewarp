//! Shared Tunnel peers for runtime tests. Every fixture uses the production gate and WebTransport
//! Visitor carrier.

use super::{
    Contexts, DatagramContext, EndpointTunnel, EndpointTunnelStream, OpenContextError,
    RelayRuntimeGeneration, RelayTunnel, TunnelReadHalf, TunnelWriteHalf,
};
use std::{io, sync::Arc, time::Duration};
use tokio::sync::{Mutex, Semaphore};

impl Contexts {
    /// Open a context that ends at the Relay, to exercise one Tunnel connection alone.
    pub(crate) async fn open(
        self: &Arc<Self>,
        deadline: Duration,
    ) -> Result<DatagramContext, OpenContextError> {
        let caller = crate::EndpointIdentity::from_subject_public_key_info(b"caller");
        let leg = self
            .offer(&caller, tokio::time::Instant::now() + deadline)
            .await?;
        Ok(leg.terminate())
    }
}

pub(crate) type RelayRead = TunnelReadHalf<super::stream::VisitorRecv>;
pub(crate) type RelayWrite = TunnelWriteHalf<super::stream::VisitorSend>;
pub(crate) type EndpointRead = RelayRead;
pub(crate) type EndpointWrite = RelayWrite;

pub(crate) fn test_relay_tunnel_config(
    chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
    identities: &[crate::EndpointIdentity],
) -> Result<quinn::ServerConfig, crate::QuicConfigError> {
    super::make_relay_tunnel_h3_config(
        chain,
        key,
        Arc::new(crate::quic::StaticEndpointIdentityAdmission::from_identities(identities)),
    )
}

#[derive(Clone)]
pub(crate) struct EndpointPeer {
    endpoint: Arc<Mutex<EndpointTunnel>>,
    // Hold a Relay peer for tests that return only the Endpoint peer from their setup.
    _relay: Arc<RelayTunnel>,
}

impl EndpointPeer {
    pub(crate) async fn accept_stream(&self) -> io::Result<(EndpointWrite, EndpointRead)> {
        let stream = self
            .endpoint
            .lock()
            .await
            .accept_tunnel_stream()
            .await
            .ok_or_else(|| io::Error::other("tunnel ended"))?;
        let (recv, send) = stream.into_split();
        Ok((send, recv))
    }

    /// Resolves when the Endpoint's Tunnel connection ends.
    pub(crate) async fn closed(&self) -> impl std::future::Future<Output = ()> + Send + use<> {
        let closed = self.endpoint.lock().await.closed();
        async move {
            closed.await;
        }
    }

    /// Close the Endpoint's Tunnel connection, as when the Relay loses it.
    pub(crate) async fn close(&self) {
        self.endpoint.lock().await.close();
    }

    /// Send one `withdraw` without waiting for the Relay's `drain`.
    pub(crate) async fn send_withdrawal(&self) -> io::Result<()> {
        self.endpoint
            .lock()
            .await
            .write_control_for_test(&super::control::ControlMessage::Withdraw.encode())
            .await
    }
}

pub(crate) async fn establish_peers(
    relay: quinn::Connection,
    endpoint: quinn::Connection,
    permits: usize,
) -> io::Result<(Arc<RelayTunnel>, EndpointPeer)> {
    establish_peers_with_budget(relay, endpoint, Arc::new(Semaphore::new(permits))).await
}

pub(crate) async fn establish_peers_with_budget(
    relay: quinn::Connection,
    endpoint: quinn::Connection,
    budget: Arc<Semaphore>,
) -> io::Result<(Arc<RelayTunnel>, EndpointPeer)> {
    let hostname = crate::RelayHostname::try_from("tunnel.example.test").expect("test hostname");
    let (relay, endpoint) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(
            RelayTunnel::establish(relay, hostname.clone(), RelayRuntimeGeneration::generate()),
            EndpointTunnel::establish(endpoint, &hostname, budget),
        )
    })
    .await
    .map_err(|_| io::Error::other("Tunnel peers timed out"))?;
    let relay = Arc::new(relay.map_err(io::Error::other)?);
    let endpoint = endpoint.map_err(io::Error::other)?;
    Ok((
        relay.clone(),
        EndpointPeer {
            endpoint: Arc::new(Mutex::new(endpoint)),
            _relay: relay,
        },
    ))
}

pub(crate) trait RelayStreams {
    async fn open_stream(&self) -> io::Result<(RelayWrite, RelayRead)>;
}

impl RelayStreams for Arc<RelayTunnel> {
    async fn open_stream(&self) -> io::Result<(RelayWrite, RelayRead)> {
        let (recv, send) = self
            .open_tunnel_stream(Duration::from_secs(1))
            .await
            .map_err(io::Error::other)?
            .into_split();
        Ok((send, recv))
    }
}

pub(crate) fn endpoint_stream(send: EndpointWrite, recv: EndpointRead) -> EndpointTunnelStream {
    EndpointTunnelStream::from_split(recv, send)
}

pub(crate) async fn read_to_end<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut bytes = Vec::new();
    reader
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() > limit {
        return Err(io::Error::other("stream exceeded test byte limit"));
    }
    Ok(bytes)
}

/// One authenticated QUIC connection for `key` on its own loopback sockets: `(Relay, Endpoint)`.
pub(crate) async fn connect_quic(
    key: &crate::GeneratedEndpointIdentity,
) -> (quinn::Connection, quinn::Connection) {
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
    let localhost = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
    let relay = rcgen::generate_simple_self_signed(vec!["tunnel.example.test".to_owned()])
        .expect("Relay certificate");
    let certificate = CertificateDer::from(relay.cert);
    let server = quinn::Endpoint::server(
        test_relay_tunnel_config(
            vec![certificate.clone()],
            PrivatePkcs8KeyDer::from(relay.signing_key.serialize_der()).into(),
            std::slice::from_ref(&key.endpoint_identity),
        )
        .expect("Relay config"),
        localhost,
    )
    .expect("Relay socket");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).expect("root");
    let config = super::make_endpoint_tunnel_h3_config(
        roots,
        crate::tls_material::certificate_chain_from_pem(key.certificate_pem.as_bytes())
            .expect("chain"),
        crate::tls_material::private_key_from_pem(key.private_key_pem.as_bytes()).expect("key"),
    )
    .expect("Endpoint config");
    let client = quinn::Endpoint::client(localhost).expect("Endpoint socket");
    let address = server.local_addr().expect("address");
    let connecting = client
        .connect_with(config, address, "tunnel.example.test")
        .expect("connect");
    // Both sockets live on in their connections.
    let (relay, endpoint) = tokio::join!(
        async { server.accept().await.expect("incoming").await },
        connecting
    );
    (
        relay.expect("Relay handshake"),
        endpoint.expect("Endpoint handshake"),
    )
}

/// An Endpoint that opens its control stream under the Tunnel contract, then reads and sends only
/// what a test asks for.
pub(crate) struct RawJoin {
    session: web_transport_quinn::Session,
    send: web_transport_quinn::SendStream,
    recv: tokio::io::BufReader<web_transport_quinn::RecvStream>,
    /// What has arrived of the next line, so a dropped [`Self::line`] loses nothing.
    partial: Vec<u8>,
}

impl RawJoin {
    pub(crate) async fn connect(
        connection: quinn::Connection,
        relay_hostname: &crate::RelayHostname,
    ) -> Self {
        let url = url::Url::parse(&format!("https://{relay_hostname}{}", super::TUNNEL_PATH))
            .expect("valid URL");
        let request = web_transport_quinn::proto::ConnectRequest::new(url)
            .with_protocol(super::join::TUNNEL_CONTRACT);
        let session = web_transport_quinn::Session::connect(connection, request)
            .await
            .expect("CONNECT");
        let (mut send, recv) = session.open_bi().await.expect("control stream");
        send.write_all(&super::control::kind_prefix(super::control::KIND_CONTROL))
            .await
            .expect("control kind");
        Self {
            session,
            send,
            recv: tokio::io::BufReader::new(recv),
            partial: Vec::new(),
        }
    }

    /// Send `join`, as if the snapshot naming `generation` had been read.
    pub(crate) async fn offer(
        &mut self,
        generation: RelayRuntimeGeneration,
        offer: super::join::Availability,
    ) {
        let join = super::control::ControlMessage::Join { generation, offer };
        self.send
            .write_all(&join.encode())
            .await
            .expect("join written");
    }

    /// Read the snapshot, which unblocks `joined`, then `joined`.
    pub(crate) async fn read_acknowledgement(&mut self) {
        use super::control::{ControlMessage, ControlRead, read_control};
        let mut line = Vec::new();
        for joined in [false, true] {
            let read = read_control(&mut self.recv, &mut line).await;
            let ControlRead::Message(message) = read else {
                panic!("expected a control message, got {read:?}");
            };
            assert_eq!(matches!(message, ControlMessage::Joined(_)), joined);
        }
    }

    /// Send `lines`, whole or not.
    pub(crate) async fn send(&mut self, lines: &str) {
        self.send
            .write_all(lines.as_bytes())
            .await
            .expect("control bytes");
    }

    /// The next control line as it arrived, without its LF.
    pub(crate) async fn line(&mut self) -> String {
        use tokio::io::AsyncBufReadExt as _;
        let read = self.recv.read_until(b'\n', &mut self.partial);
        tokio::time::timeout(Duration::from_secs(5), read)
            .await
            .expect("a control line arrives")
            .expect("control stream");
        assert_eq!(self.partial.pop(), Some(b'\n'), "a whole line");
        String::from_utf8(std::mem::take(&mut self.partial)).expect("text")
    }

    pub(crate) fn send_datagram(&self, datagram: &[u8]) {
        self.session
            .send_datagram(bytes::Bytes::copy_from_slice(datagram))
            .expect("datagram");
    }

    /// The next datagram, or `None` when none arrives within `wait`.
    pub(crate) async fn datagram(&self, wait: Duration) -> Option<bytes::Bytes> {
        let datagram = tokio::time::timeout(wait, self.session.read_datagram()).await;
        Some(datagram.ok()?.expect("session"))
    }

    /// Wait until the Relay closes the connection.
    pub(crate) async fn closed(&self) -> web_transport_quinn::SessionError {
        tokio::time::timeout(Duration::from_secs(5), self.session.closed())
            .await
            .expect("the Relay closes the connection")
    }
}
