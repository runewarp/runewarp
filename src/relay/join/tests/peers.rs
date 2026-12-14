//! Whole Endpoints that call and host encrypted links over real Relays, with real local backends.
//! Each node runs one shared QUIC endpoint for every link it calls or hosts, as a process would.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv6Addr};

use tokio::net::{TcpListener, TcpStream, UdpSocket};

use super::*;
use crate::RelayAddress;
use crate::endpoint::links::{JoinedGuard, JoinedRelays, LinkError, Links, MAX_LINK_HANDSHAKES};
use crate::endpoint::peer::{
    AllowPeers, CheckTiming, Credentials, FlowDrop, ForwardTarget, Health, LinkTransport,
    PeerAuthenticator, PeerCounters, PeerLink, PeerService, PeerTiming, Refusal, Services,
    SharedEndpoint, TcpForward, UdpForward,
};

mod bindings;
mod bulk;
mod checks;
mod connect;
mod cost;
mod flows;
mod limits;
mod links;
mod load;
mod managed;
mod path;
mod revoke;
mod sizes;
mod wire;
mod withdraw;

/// Checks a hundred times faster than in production, for tests that wait for them.
const QUICK: CheckTiming = CheckTiming {
    interval: Duration::from_millis(500),
    unanswered: Duration::from_millis(100),
    recovery: Duration::from_millis(500),
    reprobe: Duration::from_millis(20),
};

fn credentials(key: &GeneratedEndpointIdentity) -> Credentials {
    Credentials {
        chain: certificate_chain_from_pem(key.certificate_pem.as_bytes()).expect("chain"),
        key: private_key_from_pem(key.private_key_pem.as_bytes()).expect("key"),
    }
}

fn address(name: &str) -> RelayAddress {
    RelayAddress::parse(name).expect("valid address")
}

/// A Service that only `callers` may use, or anyone admitted when `callers` is empty.
fn service(
    name: &str,
    tcp: Option<SocketAddr>,
    udp: Option<SocketAddr>,
    callers: &[&GeneratedEndpointIdentity],
) -> PeerService {
    let allow = match callers {
        [] => AllowPeers::Any,
        callers => AllowPeers::Only(
            callers
                .iter()
                .map(|key| key.endpoint_identity.clone())
                .collect::<HashSet<_>>(),
        ),
    };
    PeerService {
        name: name.to_owned(),
        tcp: tcp.map(|backend| backend.to_string()),
        udp: udp.map(|backend| backend.to_string()),
        allow,
    }
}

/// One Endpoint process: it calls and hosts links on every Relay it joins.
struct Node {
    key: GeneratedEndpointIdentity,
    endpoint: Arc<SharedEndpoint>,
    counters: Arc<PeerCounters>,
    relays: Arc<JoinedRelays>,
    links: Arc<Links<PeerAuthenticator>>,
    host: Arc<PeerAuthenticator>,
    services: Arc<Services>,
    descriptors: Arc<Semaphore>,
    hosted: mpsc::UnboundedReceiver<PeerLink>,
    hosted_ready: mpsc::UnboundedSender<PeerLink>,
    joined: Vec<(Peer, JoinedGuard, Option<tokio::task::JoinHandle<()>>)>,
    names: Vec<RelayAddress>,
}

/// How a node differs from an ordinary one.
struct Setup {
    services: Vec<PeerService>,
    timing: PeerTiming,
    transport: LinkTransport,
    /// The key its links present, if not its Tunnel key.
    inner: Option<GeneratedEndpointIdentity>,
    descriptors: usize,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            services: Vec::new(),
            timing: PeerTiming {
                checks: QUICK,
                ..PeerTiming::default()
            },
            transport: LinkTransport::default(),
            inner: None,
            descriptors: 1_024,
        }
    }
}

impl Node {
    fn new(key: &GeneratedEndpointIdentity, services: Vec<PeerService>) -> Self {
        Self::with(
            key,
            Setup {
                services,
                ..Setup::default()
            },
        )
    }

    fn with(key: &GeneratedEndpointIdentity, setup: Setup) -> Self {
        let inner = setup.inner.as_ref().unwrap_or(key);
        let endpoint =
            SharedEndpoint::new(credentials(inner), setup.transport).expect("shared endpoint");
        let counters = Arc::new(PeerCounters::default());
        let descriptors = Arc::new(Semaphore::new(setup.descriptors));
        let services = Services::new(setup.services, descriptors.clone());
        let relays = Arc::new(JoinedRelays::default());
        let links = Links::new(
            relays.clone(),
            PeerAuthenticator::caller(endpoint.clone(), setup.timing, counters.clone()),
            Arc::new(Semaphore::new(MAX_LINK_HANDSHAKES)),
            LINK_SETUP_BUDGET,
            counters.setups.clone(),
        );
        let host = Arc::new(PeerAuthenticator::host(
            endpoint.clone(),
            setup.timing,
            counters.clone(),
            services.clone(),
        ));
        let (hosted_ready, hosted) = mpsc::unbounded_channel();
        Self {
            key: key.clone(),
            endpoint,
            counters,
            relays,
            links,
            host,
            services,
            descriptors,
            hosted,
            hosted_ready,
            joined: Vec::new(),
            names: Vec::new(),
        }
    }

    /// Join `relay` under `name`, calling through it and hosting on it as `offer` says.
    async fn join(&mut self, relay: &Harness, name: &str, offer: Availability) {
        let peer = relay.join_ready(&self.key, offer).await;
        self.joined_as(peer, name, offer);
    }

    /// Join `relay` through whatever is at `address`, without waiting for the path to carry links.
    async fn join_at(
        &mut self,
        relay: &Harness,
        address: SocketAddr,
        name: &str,
        offer: Availability,
    ) {
        let peer = relay
            .try_join_at(address, &self.key, offer, None)
            .await
            .expect("joins");
        self.joined_as(peer, name, offer);
    }

    fn joined_as(&mut self, peer: Peer, name: &str, offer: Availability) {
        let contexts = peer.tunnel.contexts();
        if !self.names.contains(&address(name)) {
            self.names.push(address(name));
        }
        self.relays.assign(self.names.clone());
        let guard = self.relays.join(
            address(name),
            peer.tunnel.relay_generation(),
            contexts.clone(),
            peer.tunnel.hosting().availability(),
        );
        let hosting = offer.peer.then(|| {
            let services = self.services.clone();
            tokio::spawn(crate::endpoint::links::host_links(
                contexts,
                move |caller: &EndpointIdentity| services.admits(caller),
                Arc::new(Semaphore::new(MAX_LINK_HANDSHAKES)),
                self.host.clone(),
                self.hosted_ready.clone(),
            ))
        });
        self.joined.push((peer, guard, hosting));
    }

    async fn link(&self, target: &GeneratedEndpointIdentity) -> Result<Arc<PeerLink>, LinkError> {
        timeout(
            Duration::from_secs(10),
            self.links.link(&target.endpoint_identity),
        )
        .await
        .expect("answered")
    }

    /// The next link a caller set up to this node.
    async fn hosted(&mut self) -> PeerLink {
        timeout(STEP, self.hosted.recv())
            .await
            .expect("a link is hosted")
            .expect("hosting")
    }

    fn target(&self, peer: &GeneratedEndpointIdentity, service: &str) -> ForwardTarget {
        ForwardTarget::pinned(peer.endpoint_identity.clone(), service)
    }

    async fn forward_tcp(&self, peer: &GeneratedEndpointIdentity, service: &str) -> TcpForward {
        TcpForward::bind(
            localhost(),
            self.target(peer, service),
            self.links.clone(),
            self.counters.clone(),
            self.descriptors.clone(),
        )
        .await
        .expect("listener")
    }

    async fn forward_udp(&self, peer: &GeneratedEndpointIdentity, service: &str) -> UdpForward {
        UdpForward::bind(
            localhost(),
            self.target(peer, service),
            self.links.clone(),
            self.counters.clone(),
            self.descriptors.clone(),
        )
        .await
        .expect("socket")
    }

    /// The Relay's side of this node's connection to `relay`.
    async fn relay_side(&self, relay: &Harness) -> Arc<Contexts> {
        let (peer, _, _) = self
            .joined
            .iter()
            .find(|(peer, _, _)| peer.tunnel.relay_generation() == relay.generation)
            .expect("joined");
        relay.relay_side(&self.key, &peer._quic).await
    }

    /// Leave `relay`: its connection closes, and every link on it ends.
    fn leave(&mut self, relay: &Harness) {
        let index = self
            .joined
            .iter()
            .position(|(peer, _, _)| peer.tunnel.relay_generation() == relay.generation)
            .expect("joined");
        let (peer, guard, hosting) = self.joined.remove(index);
        if let Some(hosting) = hosting {
            hosting.abort();
        }
        drop(guard);
        peer._quic.close(0_u8.into(), b"");
    }

    /// Send one Visitor to `hostname` through `relay` and require this node to receive it.
    async fn visited(&mut self, relay: &Harness, hostname: &str, payload: &[u8]) {
        let (peer, _, _) = self
            .joined
            .iter_mut()
            .find(|(peer, _, _)| peer.tunnel.relay_generation() == relay.generation)
            .expect("joined");
        relay.visitor_reaches(hostname, peer, payload).await;
    }

    /// This node's side of its connection to `relay`.
    fn own_side(&self, relay: &Harness) -> Arc<Contexts> {
        self.joined
            .iter()
            .find(|(peer, _, _)| peer.tunnel.relay_generation() == relay.generation)
            .expect("joined")
            .0
            .tunnel
            .contexts()
    }
}

fn localhost() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

/// One Relay whose single Tunnel hosts `hosts` and lets `callers` call them.
fn relay(hosts: &[&GeneratedEndpointIdentity], callers: &[&GeneratedEndpointIdentity]) -> Harness {
    Harness::new(&[tunnel("home", None, hosts, Some(callers))])
}

/// A TCP backend that answers each connection with what it read, after the caller's FIN.
struct TcpBackend {
    address: SocketAddr,
    accepted: Arc<std::sync::atomic::AtomicUsize>,
    _serving: tokio::task::JoinHandle<()>,
}

impl TcpBackend {
    /// A backend that sends back whatever arrives, as it arrives.
    async fn echoing() -> Self {
        let listener = TcpListener::bind(localhost()).await.expect("backend");
        let address = listener.local_addr().expect("address");
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let serving = tokio::spawn({
            let accepted = accepted.clone();
            async move {
                while let Ok((mut tcp, _)) = listener.accept().await {
                    accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    tokio::spawn(async move {
                        let (mut from, mut to) = tcp.split();
                        let _ = tokio::io::copy(&mut from, &mut to).await;
                    });
                }
            }
        });
        Self {
            address,
            accepted,
            _serving: serving,
        }
    }

    async fn start(reply: &'static [u8]) -> Self {
        let listener = TcpListener::bind(localhost()).await.expect("backend");
        let address = listener.local_addr().expect("address");
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let serving = tokio::spawn({
            let accepted = accepted.clone();
            async move {
                while let Ok((mut tcp, _)) = listener.accept().await {
                    accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    tokio::spawn(async move {
                        let mut request = Vec::new();
                        if tcp.read_to_end(&mut request).await.is_ok() {
                            let _ = tcp.write_all(reply).await;
                            let _ = tcp.write_all(&request).await;
                            let _ = tcp.shutdown().await;
                        }
                    });
                }
            }
        });
        Self {
            address,
            accepted,
            _serving: serving,
        }
    }

    fn accepted(&self) -> usize {
        self.accepted.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Write `request`, half-close, and read the answer to its end.
async fn tcp_exchange(forward: SocketAddr, request: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut tcp = tokio::net::TcpStream::connect(forward).await?;
    tcp.write_all(request).await?;
    tcp.shutdown().await?;
    let mut answer = Vec::new();
    timeout(STEP, tcp.read_to_end(&mut answer))
        .await
        .map_err(|_| std::io::Error::other("no answer in time"))??;
    // A Forward that closes before it has read anything looks like an end, not a reset.
    match answer.is_empty() {
        true => Err(std::io::ErrorKind::UnexpectedEof.into()),
        false => Ok(answer),
    }
}

/// A local TCP connection through a Forward to an echoing backend.
struct Echo(TcpStream);

impl Echo {
    async fn connect(forward: &TcpForward) -> Self {
        Self(
            TcpStream::connect(forward.address())
                .await
                .expect("Forward"),
        )
    }

    /// Connect and require an answer.
    async fn open(forward: &TcpForward) -> Self {
        let mut echo = Self::connect(forward).await;
        echo.round(b"first").await;
        echo
    }

    /// Connect until one gets an answer: a host takes up a role it gained within a round trip.
    async fn soon(forward: &TcpForward) -> Self {
        let answered = async {
            loop {
                let mut echo = Self::connect(forward).await;
                let mut back = [0; 5];
                let asked = echo.0.write_all(b"ready").await;
                if asked.is_ok() && echo.0.read_exact(&mut back).await.is_ok() {
                    return echo;
                }
                sleep(Duration::from_millis(5)).await;
            }
        };
        timeout(STEP, answered).await.expect("answered in time")
    }

    async fn round(&mut self, bytes: &[u8]) {
        self.0.write_all(bytes).await.expect("sent");
        let mut back = vec![0; bytes.len()];
        timeout(STEP, self.0.read_exact(&mut back))
            .await
            .expect("echoed in time")
            .expect("echoed");
        assert_eq!(back, bytes);
    }

    /// Require the connection to end without carrying anything sent now.
    async fn refuses(&mut self) {
        let _ = self.0.write_all(b"late").await;
        self.ends().await;
    }

    /// Require the connection to end without more bytes.
    async fn ends(&mut self) {
        let mut byte = [0; 1];
        match timeout(STEP, self.0.read(&mut byte)).await {
            Ok(Ok(0) | Err(_)) => {}
            Ok(Ok(_)) => panic!("bytes after the end"),
            Err(_) => panic!("still open"),
        }
    }
}

/// What a UDP backend received, and from where.
type Received = Arc<std::sync::Mutex<Vec<(SocketAddr, Vec<u8>)>>>;

/// A UDP backend that answers each message, prefixed, to whichever socket sent it.
struct UdpBackend {
    address: SocketAddr,
    received: Received,
    _serving: tokio::task::JoinHandle<()>,
}

impl UdpBackend {
    async fn start(on: IpAddr, prefix: &'static [u8]) -> Self {
        let socket = UdpSocket::bind((on, 0)).await.expect("backend");
        let address = socket.local_addr().expect("address");
        let received: Received = Arc::default();
        let serving = tokio::spawn({
            let received = received.clone();
            async move {
                let mut message = vec![0; 2_048];
                while let Ok((length, from)) = socket.recv_from(&mut message).await {
                    let message = message[..length].to_vec();
                    received
                        .lock()
                        .expect("received")
                        .push((from, message.clone()));
                    let _ = socket.send_to(&[prefix, &message].concat(), from).await;
                }
            }
        });
        Self {
            address,
            received,
            _serving: serving,
        }
    }

    fn received(&self) -> Vec<(SocketAddr, Vec<u8>)> {
        self.received.lock().expect("received").clone()
    }
}

/// A local UDP application talking to a Forward.
struct UdpClient {
    socket: UdpSocket,
    forward: SocketAddr,
}

impl UdpClient {
    async fn new(forward: SocketAddr) -> Self {
        let socket = UdpSocket::bind(SocketAddr::new(forward.ip(), 0))
            .await
            .expect("client");
        Self { socket, forward }
    }

    async fn send(&self, message: &[u8]) {
        self.socket
            .send_to(message, self.forward)
            .await
            .expect("sent");
    }

    async fn reply(&self, wait: Duration) -> Option<Vec<u8>> {
        let mut message = vec![0; 2_048];
        let (length, _) = timeout(wait, self.socket.recv_from(&mut message))
            .await
            .ok()?
            .expect("received");
        Some(message[..length].to_vec())
    }

    /// Send `message` until a reply arrives, as an application that tolerates loss does. The first
    /// message of a conversation may overtake its flow's header and be lost.
    async fn exchange(&self, message: &[u8]) -> Vec<u8> {
        for _ in 0..50 {
            self.send(message).await;
            if let Some(reply) = self.reply(BRIEF).await {
                return reply;
            }
        }
        panic!("no reply");
    }
}

/// A message of `length` bytes that is unlikely to appear by chance.
fn message(tag: u8, length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| tag.wrapping_add((index % 251) as u8))
        .collect()
}

/// Wait until `link` reaches `health`.
async fn reaches(link: &PeerLink, health: Health, within: Duration) {
    timeout(within, async {
        while link.health() != health {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("expected {health:?}, still {:?}", link.health()));
}

fn ipv6_loopback() -> IpAddr {
    IpAddr::V6(Ipv6Addr::LOCALHOST)
}
