//! One QUIC endpoint per process for every link, called or hosted, whose "UDP" is the link's
//! datagram context on a Tunnel connection.
//!
//! Each link is a virtual peer with an address of its own that means nothing outside this process.
//! A packet QUIC sends to that address goes out on the link's context, and a packet that arrives on
//! the context reaches QUIC from that address. Nothing waits: a packet that cannot go out or be
//! taken in drops, as on a congested path. Packets cross in the form [`wire`] describes.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};

use bytes::Bytes;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::sync::{Notify, mpsc, oneshot, watch};

#[cfg(test)]
mod test;
mod wire;

#[cfg(test)]
pub(crate) use wire::PAD_FROM;

use super::Owned;
use super::tls::{Credentials, ExactKey, LinkTransport, SERVER_NAME, client_config, server_config};
use crate::tunnel::{ContextSender, DatagramContext, DatagramDrop, LINK_PACKET};

/// Packets from every link waiting for QUIC to read them.
const INBOUND_PACKETS: usize = 1024;

/// Hosted links waiting for their caller's first packet, by address.
type Waiting = Arc<Mutex<HashMap<SocketAddr, oneshot::Sender<quinn::Incoming>>>>;

/// The shared QUIC endpoint and the links on it.
pub(crate) struct SharedEndpoint {
    endpoint: quinn::Endpoint,
    socket: Arc<VirtualSocket>,
    credentials: Credentials,
    pub(super) transport: LinkTransport,
    hosted: Waiting,
    _accepting: Owned,
}

impl SharedEndpoint {
    pub(crate) fn new(credentials: Credentials, transport: LinkTransport) -> io::Result<Arc<Self>> {
        let (inbound, packets) = mpsc::channel(INBOUND_PACKETS);
        let socket = Arc::new(VirtualSocket {
            peers: Mutex::new(HashMap::new()),
            inbound: inbound.clone(),
            packets: Mutex::new(packets),
            next_address: AtomicU64::new(1),
            #[cfg(test)]
            overrun: AtomicU64::new(0),
            #[cfg(test)]
            rejected: AtomicU64::new(0),
            #[cfg(test)]
            test: test::Hooks::default(),
        });
        // Every hosted link is accepted with its own configuration, pinned to its caller.
        let refuse_all = server_config(
            &credentials,
            &ExactKey::new(crate::EndpointIdentity::from_subject_public_key_info(b"")),
            transport,
        )
        .map_err(io::Error::other)?;
        // Every inner QUIC packet keeps its fixed bit, which tells it from a padded one.
        let mut config = quinn::EndpointConfig::default();
        config.grease_quic_bit(false);
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            config,
            Some(refuse_all),
            socket.clone(),
            Arc::new(quinn::TokioRuntime),
        )?;
        let hosted: Waiting = Arc::default();
        let accepting = Owned::spawn({
            let (endpoint, hosted) = (endpoint.clone(), hosted.clone());
            async move {
                while let Some(incoming) = endpoint.accept().await {
                    let waiting = lock(&hosted).remove(&incoming.remote_address());
                    match waiting {
                        Some(waiting) => {
                            if let Err(incoming) = waiting.send(incoming) {
                                incoming.refuse();
                            }
                        }
                        // Only a hosted link's caller starts a handshake.
                        None => incoming.refuse(),
                    }
                }
            }
        });
        Ok(Arc::new(Self {
            endpoint,
            socket,
            credentials,
            transport,
            hosted,
            _accepting: accepting,
        }))
    }

    /// Carry a link this side calls on `context`.
    pub(super) fn attach(&self, context: DatagramContext) -> VirtualPeer {
        self.socket.attach(context)
    }

    /// Carry a link this side hosts on `context`. The receiver gets its caller's first packet.
    pub(super) fn attach_hosted(
        &self,
        context: DatagramContext,
    ) -> (VirtualPeer, oneshot::Receiver<quinn::Incoming>) {
        let (waiting, incoming) = oneshot::channel();
        let address = self.socket.allocate();
        lock(&self.hosted).insert(address, waiting);
        let peer = self
            .socket
            .attach_at(address, context, Some(self.hosted.clone()));
        (peer, incoming)
    }

    /// Start the handshake with exactly `destination` over `peer`.
    pub(super) fn connect(
        &self,
        peer: &VirtualPeer,
        destination: &Arc<ExactKey>,
    ) -> io::Result<quinn::Connecting> {
        let config = client_config(&self.credentials, destination, self.transport)
            .map_err(io::Error::other)?;
        self.endpoint
            .connect_with(config, peer.address, SERVER_NAME)
            .map_err(io::Error::other)
    }

    /// Answer the handshake from exactly `caller`.
    pub(super) fn accept(
        &self,
        incoming: quinn::Incoming,
        caller: &Arc<ExactKey>,
    ) -> io::Result<quinn::Connecting> {
        let config =
            server_config(&self.credentials, caller, self.transport).map_err(io::Error::other)?;
        incoming
            .accept_with(Arc::new(config))
            .map_err(io::Error::other)
    }

    /// Packets dropped because QUIC read too slowly.
    #[cfg(test)]
    pub(crate) fn overrun(&self) -> u64 {
        self.socket.overrun.load(Ordering::Relaxed)
    }

    /// Packets dropped because they did not arrive in the one form they are sent in.
    #[cfg(test)]
    pub(crate) fn rejected(&self) -> u64 {
        self.socket.rejected.load(Ordering::Relaxed)
    }

    /// What tests use to watch and change packets as the Relay forwards them.
    #[cfg(test)]
    pub(crate) fn test_hooks(&self) -> &test::Hooks {
        &self.socket.test
    }
}

impl Drop for SharedEndpoint {
    fn drop(&mut self) {
        self.endpoint.close(0_u8.into(), b"");
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One link's place on the shared endpoint. Dropping it closes the link's context.
pub(super) struct VirtualPeer {
    address: SocketAddr,
    pub(super) undersized: Arc<Notify>,
    /// Becomes true once the context ended.
    pub(super) ended: watch::Receiver<bool>,
    /// Becomes true once the Tunnel connection below takes no more links.
    pub(super) sealed: watch::Receiver<bool>,
    socket: Arc<VirtualSocket>,
    hosted: Option<Waiting>,
    _reading: Owned,
}

impl Drop for VirtualPeer {
    fn drop(&mut self) {
        lock(&self.socket.peers).remove(&self.address);
        if let Some(hosted) = &self.hosted {
            lock(hosted).remove(&self.address);
        }
    }
}

/// The socket QUIC sees.
struct VirtualSocket {
    peers: Mutex<HashMap<SocketAddr, ContextSender>>,
    inbound: mpsc::Sender<(SocketAddr, Bytes)>,
    packets: Mutex<mpsc::Receiver<(SocketAddr, Bytes)>>,
    next_address: AtomicU64,
    #[cfg(test)]
    overrun: AtomicU64,
    #[cfg(test)]
    rejected: AtomicU64,
    #[cfg(test)]
    test: test::Hooks,
}

impl fmt::Debug for VirtualSocket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("VirtualSocket")
    }
}

impl VirtualSocket {
    /// A fresh address, never used again in this process.
    fn allocate(&self) -> SocketAddr {
        let next = self.next_address.fetch_add(1, Ordering::Relaxed);
        let [a, b, c, d] = [48, 32, 16, 0].map(|shift| (next >> shift) as u16);
        SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0xfd00, 0, 0, 0, a, b, c, d),
            1,
            0,
            0,
        ))
    }

    fn attach(self: &Arc<Self>, context: DatagramContext) -> VirtualPeer {
        let address = self.allocate();
        self.attach_at(address, context, None)
    }

    fn attach_at(
        self: &Arc<Self>,
        address: SocketAddr,
        mut context: DatagramContext,
        hosted: Option<Waiting>,
    ) -> VirtualPeer {
        let sender = context.sender();
        let (undersized, sealed) = (context.undersized(), context.sealed());
        lock(&self.peers).insert(address, sender);
        let (ended, ended_watch) = watch::channel(false);
        let socket = self.clone();
        // Owns the context: it closes when the peer drops.
        let reading = Owned::spawn(async move {
            while let Some(wire) = context.recv().await {
                #[cfg(test)]
                let arrived = socket.test.arrive(wire);
                #[cfg(not(test))]
                let arrived = [wire];
                for wire in arrived {
                    if let Err(reason) = socket.receive(address, wire) {
                        context.drop_received(reason);
                    }
                }
            }
            ended.send_replace(true);
            // Keeps the closed context until the peer drops, so its ID is not reused meanwhile.
            std::future::pending::<()>().await;
        });
        VirtualPeer {
            address,
            undersized,
            ended: ended_watch,
            sealed,
            socket: self.clone(),
            hosted,
            _reading: reading,
        }
    }
}

impl VirtualSocket {
    /// Pass a packet that crossed in its one form to QUIC, as if it came from `address`.
    fn receive(&self, address: SocketAddr, wire: Bytes) -> Result<(), DatagramDrop> {
        let Ok(packet) = wire::decode(&wire) else {
            #[cfg(test)]
            self.rejected.fetch_add(1, Ordering::Relaxed);
            return Err(DatagramDrop::Malformed);
        };
        let packet = wire.slice_ref(packet);
        self.inbound.try_send((address, packet)).map_err(|_| {
            #[cfg(test)]
            self.overrun.fetch_add(1, Ordering::Relaxed);
            DatagramDrop::Overrun
        })
    }
}

impl AsyncUdpSocket for VirtualSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(AlwaysWritable)
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let peer = lock(&self.peers).get(&transmit.destination).cloned();
        let mut buffer = [0; LINK_PACKET];
        // What does not go out is lost, and the context counts why. Inner QUIC never sends more
        // than a link packet.
        if let (Some(peer), Some(wire)) = (peer, wire::encode(transmit.contents, &mut buffer)) {
            #[cfg(test)]
            self.test.depart(wire);
            let _ = peer.send(wire);
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let (Some(buffer), Some(meta)) = (buffers.first_mut(), meta.first_mut()) else {
            return Poll::Ready(Ok(0));
        };
        loop {
            let Poll::Ready(Some((from, packet))) = lock(&self.packets).poll_recv(cx) else {
                // The socket holds a sender, so the channel never closes.
                return Poll::Pending;
            };
            // Larger than QUIC's buffer: it would be cut, so it is lost instead.
            let Some(destination) = buffer.get_mut(..packet.len()) else {
                continue;
            };
            destination.copy_from_slice(&packet);
            *meta = RecvMeta {
                addr: from,
                len: packet.len(),
                stride: packet.len(),
                ecn: None,
                dst_ip: None,
            };
            return Poll::Ready(Ok(1));
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0),
            1,
            0,
            0,
        )))
    }

    /// A context carries a packet whole or not at all.
    fn may_fragment(&self) -> bool {
        false
    }
}

#[derive(Debug)]
struct AlwaysWritable;

impl UdpPoller for AlwaysWritable {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
