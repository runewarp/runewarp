//! Shared H3 peers for runtime tests. Every fixture uses the production gate and WebTransport Visitor carrier.

use super::{
    EndpointTunnel, EndpointTunnelStream, RelayRuntimeGeneration, RelayTunnel, TunnelReadHalf,
    TunnelWriteHalf,
};
use std::{io, sync::Arc, time::Duration};
use tokio::sync::{Mutex, Semaphore};

pub(crate) type RelayRead = TunnelReadHalf<super::stream::VisitorRecv>;
pub(crate) type RelayWrite = TunnelWriteHalf<super::stream::VisitorSend>;
pub(crate) type EndpointRead = RelayRead;
pub(crate) type EndpointWrite = RelayWrite;

pub(crate) fn test_relay_h3_config(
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

    /// Send one bodyless placement withdrawal without waiting for its delayed `204`. Hold the
    /// returned request stream to keep waiting for that response.
    pub(crate) async fn send_withdrawal(&self) -> io::Result<impl Sized + use<>> {
        let mut sender = self.endpoint.lock().await.send_request_for_test();
        let request = http::Request::put(format!(
            "https://tunnel.example.test{}",
            super::TUNNEL_WITHDRAWAL_PATH
        ))
        .body(())
        .map_err(io::Error::other)?;
        let mut stream = sender
            .send_request(request)
            .await
            .map_err(io::Error::other)?;
        stream.finish().await.map_err(io::Error::other)?;
        Ok(stream)
    }
}

pub(crate) async fn establish_peers(
    relay: quinn::Connection,
    endpoint: quinn::Connection,
    permits: usize,
) -> io::Result<(Arc<RelayTunnel>, EndpointPeer)> {
    let hostname = crate::RelayHostname::try_from("tunnel.example.test").expect("test hostname");
    let (relay, endpoint) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(
            RelayTunnel::establish(relay, hostname.clone(), RelayRuntimeGeneration::generate()),
            EndpointTunnel::establish(endpoint, &hostname, Arc::new(Semaphore::new(permits))),
        )
    })
    .await
    .map_err(|_| io::Error::other("H3 peers timed out"))?;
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
