//! Admission through the real Relay policy and a real authenticated connection. Tests observe who
//! receives Visitor bytes and link offers, and which peer sees a connection end.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::{Mutex, Semaphore, mpsc};
use tokio::time::{Instant, sleep, timeout};

use super::{JoinRefusal, accept_join};
use crate::relay::admission::{AdmissionLimit, RelayAdmissionLimits, RelayAdmissionPolicy};
use crate::relay::authorization::PeerPolicy;
use crate::relay::drain::RelayDrain;
use crate::relay::tunnel_router::{TunnelRouteOutcome, TunnelRouter};
use crate::relay::{end_connections, follow_shutdown};
use crate::tls_material::{certificate_chain_from_pem, private_key_from_pem};
use crate::tunnel::test_support::RawJoin;
use crate::tunnel::{
    Availability, Contexts, DatagramContext, DatagramDrop, EndpointTunnel, LINK_PACKET,
    LINK_SETUP_BUDGET, LinkRefusal, OpenContextError, RelayRuntimeGeneration, RelayTunnel,
    RelayTunnelEvents, TunnelError, TunnelTiming,
};
use crate::{
    EndpointIdentity, GeneratedEndpointIdentity, HANDSHAKE_TIMEOUT, OrderlyShutdown,
    PublicHostname, PublicHostnamePattern, RelayAuthorization, RelayHostname, RelayTunnelConfig,
    TunnelId, generate_endpoint_identity, make_endpoint_tunnel_h3_config,
    make_relay_tunnel_h3_config,
};

mod calls;
mod charges;
mod link_limits;
mod link_placement;
mod link_wire;
mod offers;
mod peers;
mod policy;
mod replacement;
mod revoke;
mod roles;
mod saturation;
mod stalled;

const RELAY_NAME: &str = "tunnel.example.test";
const STEP: Duration = Duration::from_secs(5);
const BRIEF: Duration = Duration::from_millis(150);

const VISITOR: Availability = Availability {
    visitor: true,
    peer: false,
};
const PEER: Availability = Availability {
    visitor: false,
    peer: true,
};
const BOTH: Availability = Availability {
    visitor: true,
    peer: true,
};
/// What a one-shot `connect` and a daemon with only Forwards offer.
const NONE: Availability = Availability {
    visitor: false,
    peer: false,
};

fn relay_hostname() -> RelayHostname {
    RelayHostname::try_from(RELAY_NAME).expect("valid hostname")
}

fn key() -> GeneratedEndpointIdentity {
    generate_endpoint_identity().expect("identity")
}

/// One Tunnel's policy. Peer-only without a `hostname`.
fn tunnel(
    id: &str,
    hostname: Option<&str>,
    hosts: &[&GeneratedEndpointIdentity],
    callers: Option<&[&GeneratedEndpointIdentity]>,
) -> (RelayTunnelConfig, PeerPolicy) {
    let keys = |keys: &[&GeneratedEndpointIdentity]| -> Vec<EndpointIdentity> {
        keys.iter()
            .map(|key| key.endpoint_identity.clone())
            .collect()
    };
    (
        RelayTunnelConfig {
            id: Some(TunnelId::parse(id).expect("valid ID")),
            public_hostnames: hostname
                .map(|name| PublicHostnamePattern::try_from(name).expect("valid hostname"))
                .into_iter()
                .collect(),
            authorized_endpoint_identities: keys(hosts),
            http_redirect: true,
            visitor_networks: None,
        },
        callers.map(keys),
    )
}

/// A Relay accepting joins on loopback under a replaceable policy.
struct Harness {
    router: TunnelRouter,
    admission: RelayAdmissionPolicy,
    generation: RelayRuntimeGeneration,
    events: RelayTunnelEvents,
    address: SocketAddr,
    certificate: CertificateDer<'static>,
    certificate_key: PrivatePkcs8KeyDer<'static>,
    refusals: Mutex<mpsc::UnboundedReceiver<JoinRefusal>>,
    accepting: tokio::task::JoinHandle<()>,
}

/// The accept loop and its joins end with the harness.
impl Drop for Harness {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

impl Harness {
    fn new(tunnels: &[(RelayTunnelConfig, PeerPolicy)]) -> Self {
        Self::with(
            tunnels,
            RelayAdmissionLimits::default(),
            TunnelTiming::default(),
        )
    }

    fn limited(tunnels: &[(RelayTunnelConfig, PeerPolicy)], limits: RelayAdmissionLimits) -> Self {
        Self::with(tunnels, limits, TunnelTiming::default())
    }

    fn with(
        tunnels: &[(RelayTunnelConfig, PeerPolicy)],
        limits: RelayAdmissionLimits,
        timing: TunnelTiming,
    ) -> Self {
        Self::on(IpAddr::V4(Ipv4Addr::LOCALHOST), tunnels, limits, timing)
    }

    /// A Relay listening on loopback of the family `ip` belongs to.
    fn on(
        ip: IpAddr,
        tunnels: &[(RelayTunnelConfig, PeerPolicy)],
        limits: RelayAdmissionLimits,
        timing: TunnelTiming,
    ) -> Self {
        let relay = rcgen::generate_simple_self_signed(vec![RELAY_NAME.to_owned()])
            .expect("Relay certificate");
        let certificate = CertificateDer::from(relay.cert);
        let key = PrivatePkcs8KeyDer::from(relay.signing_key.serialize_der());
        Self::serving(
            SocketAddr::new(ip, 0),
            (certificate, key),
            tunnels,
            limits,
            timing,
        )
    }

    /// The process behind this Relay started again: a new runtime with the same certificate at
    /// the same address, which the old one has to have left.
    fn restarted(
        &self,
        tunnels: &[(RelayTunnelConfig, PeerPolicy)],
        limits: RelayAdmissionLimits,
    ) -> Self {
        Self::serving(
            self.address,
            (self.certificate.clone(), self.certificate_key.clone_key()),
            tunnels,
            limits,
            TunnelTiming::default(),
        )
    }

    fn serving(
        address: SocketAddr,
        (certificate, certificate_key): (CertificateDer<'static>, PrivatePkcs8KeyDer<'static>),
        tunnels: &[(RelayTunnelConfig, PeerPolicy)],
        limits: RelayAdmissionLimits,
        timing: TunnelTiming,
    ) -> Self {
        let authorization = RelayAuthorization::from_shared_tunnels(&relay_hostname(), tunnels)
            .expect("valid policy");
        let admission = RelayAdmissionPolicy::new(limits);
        let router = TunnelRouter::from_authorization_with_admission(
            authorization.clone(),
            admission.tunnel_connections(),
            crate::metrics::RelayMetrics::for_test(),
        )
        .expect("router");
        let config = make_relay_tunnel_h3_config(
            vec![certificate.clone()],
            certificate_key.clone_key().into(),
            Arc::new(authorization),
        )
        .expect("Relay config");
        let quic = quinn::Endpoint::server(config, address).expect("Relay socket");
        let address = quic.local_addr().expect("address");
        let generation = RelayRuntimeGeneration::generate();
        let events = RelayTunnelEvents::new(generation);
        let (refused, refusals) = mpsc::unbounded_channel();
        let accepting = tokio::spawn({
            let (router, admission, events) = (router.clone(), admission.clone(), events.clone());
            async move {
                let mut joins = tokio::task::JoinSet::new();
                let mut last = None;
                while let Some(incoming) = quic.accept().await {
                    // A ClientHello spans two datagrams. The second one arriving after a refusal
                    // shows up as the same dial again, which must not count as another refusal.
                    let dial = (incoming.remote_address(), incoming.orig_dst_cid());
                    if last.replace(dial) == Some(dial) {
                        incoming.refuse();
                        continue;
                    }
                    let (router, admission, events, refused) = (
                        router.clone(),
                        admission.clone(),
                        events.clone(),
                        refused.clone(),
                    );
                    joins.spawn(async move {
                        let joined = accept_join(
                            &router,
                            &admission,
                            incoming,
                            relay_hostname(),
                            events,
                            timing,
                        )
                        .await;
                        if let Err(refusal) = joined {
                            let _ = refused.send(refusal);
                        }
                    });
                }
            }
        });
        Self {
            router,
            admission,
            generation,
            events,
            address,
            certificate,
            certificate_key,
            refusals: Mutex::new(refusals),
            accepting,
        }
    }

    /// Shut this Relay down as the process does once `shutdown` starts or Control asks for a
    /// `drain`. Returns when every connection ended, with the time.
    fn end_after(
        &self,
        shutdown: &OrderlyShutdown,
        drain: &RelayDrain,
    ) -> tokio::task::JoinHandle<Instant> {
        let (router, shutdown, drain) = (self.router.clone(), shutdown.clone(), drain.clone());
        let local = OrderlyShutdown::new(
            shutdown.graceful_shutdown_duration(),
            shutdown.quic_close_flush_duration(),
        );
        tokio::spawn(async move {
            let ending = async {
                let mode = local.wait_started().await;
                router.stop_accepting_new_work();
                end_connections(&router, &local, mode).await;
            };
            tokio::select! {
                () = ending => Instant::now(),
                never = follow_shutdown(&shutdown, &drain, &local) => match never {},
            }
        })
    }

    async fn replace(&self, tunnels: &[(RelayTunnelConfig, PeerPolicy)]) {
        self.router
            .replace_shared_authorization(&relay_hostname(), tunnels)
            .await
            .expect("valid policy");
    }

    /// Complete the authenticated QUIC handshake as `key`.
    async fn dial(
        &self,
        key: &GeneratedEndpointIdentity,
        transport: Option<quinn::TransportConfig>,
    ) -> Result<(quinn::Endpoint, quinn::Connection), quinn::ConnectionError> {
        self.dial_at(self.address, key, transport).await
    }

    /// Dial the Relay at `address`, which may be a path in front of it.
    async fn dial_at(
        &self,
        address: SocketAddr,
        key: &GeneratedEndpointIdentity,
        transport: Option<quinn::TransportConfig>,
    ) -> Result<(quinn::Endpoint, quinn::Connection), quinn::ConnectionError> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.certificate.clone()).expect("root");
        let mut config = make_endpoint_tunnel_h3_config(
            roots,
            certificate_chain_from_pem(key.certificate_pem.as_bytes()).expect("chain"),
            private_key_from_pem(key.private_key_pem.as_bytes()).expect("key"),
        )
        .expect("Endpoint config");
        if let Some(transport) = transport {
            config.transport_config(Arc::new(transport));
        }
        let quic =
            quinn::Endpoint::client(SocketAddr::new(address.ip(), 0)).expect("Endpoint socket");
        let handshake = quic
            .connect_with(config, address, RELAY_NAME)
            .expect("connect");
        let connection = timeout(HANDSHAKE_TIMEOUT, handshake)
            .await
            .unwrap_or(Err(quinn::ConnectionError::TimedOut))?;
        Ok((quic, connection))
    }

    async fn try_join(
        &self,
        key: &GeneratedEndpointIdentity,
        offer: Availability,
    ) -> Result<Peer, TunnelError> {
        self.try_join_generation(key, offer, None).await
    }

    /// Join as a candidate for `expected` when it names a generation.
    async fn try_join_generation(
        &self,
        key: &GeneratedEndpointIdentity,
        offer: Availability,
        expected: Option<RelayRuntimeGeneration>,
    ) -> Result<Peer, TunnelError> {
        self.try_join_at(self.address, key, offer, expected).await
    }

    async fn try_join_at(
        &self,
        address: SocketAddr,
        key: &GeneratedEndpointIdentity,
        offer: Availability,
        expected: Option<RelayRuntimeGeneration>,
    ) -> Result<Peer, TunnelError> {
        let (quic, connection) = self
            .dial_at(address, key, None)
            .await
            .map_err(TunnelError::Transport)?;
        let tunnel = EndpointTunnel::join_with_timing(
            connection,
            &relay_hostname(),
            Arc::new(Semaphore::new(8)),
            offer,
            expected,
            TunnelTiming::default(),
        )
        .await?;
        Ok(Peer {
            tunnel,
            _quic: quic,
        })
    }

    async fn join(&self, key: &GeneratedEndpointIdentity, offer: Availability) -> Peer {
        self.try_join(key, offer).await.expect("joins")
    }

    /// Join and wait until both ends found that the path carries links.
    async fn join_ready(&self, key: &GeneratedEndpointIdentity, offer: Availability) -> Peer {
        let peer = self.join(key, offer).await;
        carries_links(&peer.tunnel.contexts()).await;
        let relay_side = self.relay_side(key, &peer._quic).await;
        carries_links(&relay_side).await;
        peer
    }

    async fn refused(&self, key: &GeneratedEndpointIdentity, offer: Availability) -> JoinRefusal {
        assert!(self.try_join(key, offer).await.is_err());
        self.refusal().await
    }

    async fn refusal(&self) -> JoinRefusal {
        timeout(STEP, self.refusals.lock().await.recv())
            .await
            .expect("the Relay refuses")
            .expect("accept loop")
    }

    /// Wait until a closed connection has returned its place and its slot.
    async fn settled(&self, sessions: usize) {
        timeout(STEP, async {
            while self.router.active_connection_count().await != sessions {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("closed connections leave");
    }

    /// The Relay's side of the links on the connection that `key` made from `quic`.
    async fn relay_side(
        &self,
        key: &GeneratedEndpointIdentity,
        quic: &quinn::Endpoint,
    ) -> Arc<Contexts> {
        self.relay_side_from(key, quic.local_addr().expect("address"))
            .await
    }

    /// The Relay's side of `key`'s connection that arrives from `address`.
    async fn relay_side_from(
        &self,
        key: &GeneratedEndpointIdentity,
        address: SocketAddr,
    ) -> Arc<Contexts> {
        let connections = self.router.connections_of(&key.endpoint_identity).await;
        connections
            .iter()
            .find(|connection| connection.remote_address() == address)
            .expect("joined")
            .contexts()
    }

    /// Join as an Endpoint that speaks the wire itself, and wait until its path carries links.
    async fn join_raw(&self, key: &GeneratedEndpointIdentity, offer: Availability) -> RawPeer {
        self.join_raw_with(key, offer, None).await
    }

    async fn join_raw_with(
        &self,
        key: &GeneratedEndpointIdentity,
        offer: Availability,
        transport: Option<quinn::TransportConfig>,
    ) -> RawPeer {
        let (quic, connection) = self.dial(key, transport).await.expect("handshake");
        let mut wire = RawJoin::connect(connection, &relay_hostname()).await;
        wire.offer(self.generation, offer).await;
        wire.read_acknowledgement().await;
        let relay_side = self.relay_side(key, &quic).await;
        carries_links(&relay_side).await;
        RawPeer {
            wire,
            relay_side,
            _quic: quic,
        }
    }

    /// The connection the next Visitor for `hostname` is placed on.
    async fn visitor_route(&self, hostname: &str) -> Option<Arc<RelayTunnel>> {
        let hostname = PublicHostname::try_from(hostname).expect("valid hostname");
        match self
            .router
            .route_tunnel_connection(&hostname, IpAddr::V4(Ipv4Addr::LOCALHOST))
            .await
        {
            TunnelRouteOutcome::Connected(route) => Some(route.connection()),
            _ => None,
        }
    }

    /// Send one Visitor with `payload` to `hostname` and require `host` to receive it.
    async fn visitor_reaches(&self, hostname: &str, host: &mut Peer, payload: &[u8]) {
        let connection = self
            .visitor_route(hostname)
            .await
            .expect("a placeable host");
        let mut visitor = connection
            .open_tunnel_stream(STEP)
            .await
            .expect("Visitor credit");
        visitor.write_all(payload).await.expect("Visitor bytes");
        let mut received = timeout(STEP, host.tunnel.accept_tunnel_stream())
            .await
            .expect("the Visitor arrives")
            .expect("host connected");
        let mut bytes = vec![0; payload.len()];
        received.read_exact(&mut bytes).await.expect("payload");
        assert_eq!(bytes, payload);
    }
}

/// A joined Endpoint that speaks the wire itself.
struct RawPeer {
    wire: RawJoin,
    relay_side: Arc<Contexts>,
    _quic: quinn::Endpoint,
}

/// Wait until this side of a connection found that its path takes a link's largest packets.
async fn carries_links(contexts: &Contexts) {
    timeout(STEP, async {
        while contexts.check_packets().is_err() {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the path carries links");
}

/// Open a link from one joined connection to `target`, hosted by another.
async fn linked(
    caller: &Arc<Contexts>,
    target: &GeneratedEndpointIdentity,
    host: &Arc<Contexts>,
) -> (DatagramContext, DatagramContext) {
    let (called, hosted) = tokio::join!(open(caller, target, STEP), async {
        let offer = timeout(STEP, host.next_offer())
            .await
            .expect("the offer arrives")
            .expect("host connected");
        offer.accept().expect("the link is still wanted")
    });
    (called.expect("the link opens"), hosted)
}

/// Ask for a link within `budget`. A connection carries one only once it found that its path takes
/// the packets, which is a moment after it joined.
async fn open(
    caller: &Arc<Contexts>,
    target: &GeneratedEndpointIdentity,
    budget: Duration,
) -> Result<DatagramContext, LinkRefusal> {
    let deadline = Instant::now() + budget;
    loop {
        let opened = caller.open_link(&target.endpoint_identity, deadline).await;
        match opened.map_err(OpenContextError::refusal) {
            Err(LinkRefusal::TooSmall) => sleep(Duration::from_millis(5)).await,
            opened => return opened,
        }
    }
}

/// Require the largest packet to arrive whole and unchanged both ways.
async fn exchange(called: &mut DatagramContext, hosted: &mut DatagramContext) {
    let packet: Vec<u8> = (0..LINK_PACKET).map(|byte| byte as u8).collect();
    called.send(&packet).expect("the caller sends");
    assert_eq!(received(hosted).await, packet);
    hosted.send(&packet[1..]).expect("the host sends");
    assert_eq!(received(called).await, packet[1..]);
}

async fn received(context: &mut DatagramContext) -> bytes::Bytes {
    timeout(STEP, context.recv())
        .await
        .expect("the packet arrives")
        .expect("the link is open")
}

/// A connection whose window takes the first snapshot and then blocks `joined` behind it until the
/// peer reads. Returns once the Relay accepted `offer`.
async fn unread_acknowledgement(
    harness: &Harness,
    key: &GeneratedEndpointIdentity,
    offer: Availability,
) -> (quinn::Endpoint, RawJoin) {
    let sessions = harness.router.active_connection_count().await;
    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window(96_u32.into());
    let (quic, connection) = harness.dial(key, Some(transport)).await.expect("handshake");
    let mut stalled = RawJoin::connect(connection, &relay_hostname()).await;
    stalled.offer(harness.generation, offer).await;
    // The place and the slot are reserved as soon as the offer is accepted.
    harness.settled(sessions + 1).await;
    (quic, stalled)
}

/// A joined Endpoint and the socket it runs on.
struct Peer {
    tunnel: EndpointTunnel,
    _quic: quinn::Endpoint,
}

impl Peer {
    /// Call `target`, and require `host` to receive the link and a packet each way.
    async fn reaches(&self, target: &GeneratedEndpointIdentity, host: &Peer) {
        self.reaches_on(target, &host.tunnel.contexts()).await;
    }

    async fn reaches_on(&self, target: &GeneratedEndpointIdentity, host: &Arc<Contexts>) {
        let (mut called, mut hosted) = linked(&self.tunnel.contexts(), target, host).await;
        exchange(&mut called, &mut hosted).await;
    }

    /// Require the answer that an unknown, a denied and an offline target share.
    async fn cannot_reach(&self, target: &GeneratedEndpointIdentity) {
        assert_eq!(
            open(&self.tunnel.contexts(), target, STEP).await.err(),
            Some(LinkRefusal::Unavailable)
        );
    }

    /// Require that no Visitor and no link offer is waiting or arrives soon.
    async fn receives_nothing(&mut self) {
        let offers = self.tunnel.contexts();
        tokio::select! {
            _ = self.tunnel.accept_tunnel_stream() => panic!("a Visitor, or the connection ended"),
            _ = offers.next_offer() => panic!("a link offer, or the connection ended"),
            () = sleep(BRIEF) => {}
        }
    }

    async fn closed(&self) {
        timeout(STEP, self.tunnel.closed())
            .await
            .expect("the connection ends");
    }
}

fn saturated(refusal: JoinRefusal) -> AdmissionLimit {
    match refusal {
        JoinRefusal::Saturated(rejection) => rejection.limit,
        other => panic!("expected saturation, got {other:?}"),
    }
}
