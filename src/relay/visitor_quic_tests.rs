//! Step 4 of the shared socket and the association table behind it, driven through the classifier
//! over real Tunnel connections. Time is an argument, so the timeout tests never sleep.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use quinn::ConnectionId;
use quinn::udp::{RecvMeta, Transmit};
use tokio::time::timeout;

use super::admission::RelayAdmissionLimits;
use super::shared_socket::{
    Classifier, ClassifierLimits, DropReason, RelayConnectionIds, Verdict, VisitorSide,
};
use super::tunnel_router::TunnelRouter;
use super::tunnel_router::tests::TunnelConnectionFixture;
use super::visitor_quic::{
    AssociationTableLimits, InitialReply, VisitorAssociations, VisitorTuple,
};
use crate::metrics::test_support::sample;
use crate::quic_initial::Version;
use crate::quic_initial::test_support::{
    ClientPacket, crypto_frame, open_server_initial, padded, quic_client_hello,
};
use crate::tunnel::{
    AssociationCloseReason, AssociationRejectReason, EndpointAssociation, RelayTunnel,
};
use crate::{
    PublicHostname, RelayAuthorization, RelayHostname, RelayTunnelConfig, VisitorProtocols,
    generate_endpoint_identity,
};

const RELAY: &str = "tunnel.example.test";
const APP: &str = "app.example.test";
const OTHER: &str = "other.example.test";
const DCID: [u8; 8] = [0x11; 8];
const SCID: [u8; 8] = [0x5c; 8];
const STEP: Duration = Duration::from_secs(5);

/// One datagram toward a Visitor: its destination, source IP and payload.
type Sent = (SocketAddr, Option<IpAddr>, Vec<u8>);

/// The Visitor-facing socket: records what the Relay sends, or takes nothing while `full`.
#[derive(Debug, Default)]
struct VisitorSocket {
    sent: Mutex<Vec<Sent>>,
    full: AtomicBool,
}

impl VisitorSocket {
    async fn sent(&self, count: usize) -> Vec<Sent> {
        eventually(|| self.sent.lock().unwrap().len() >= count).await;
        std::mem::take(&mut self.sent.lock().unwrap())
    }
}

impl quinn::AsyncUdpSocket for VisitorSocket {
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        unreachable!("associations never wait for the socket")
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> std::io::Result<()> {
        if self.full.load(Ordering::SeqCst) {
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        self.sent.lock().unwrap().push((
            transmit.destination,
            transmit.src_ip,
            transmit.contents.to_vec(),
        ));
        Ok(())
    }

    fn poll_recv(
        &self,
        _cx: &mut Context<'_>,
        _bufs: &mut [std::io::IoSliceMut<'_>],
        _meta: &mut [RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Pending
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(SocketAddr::from(([0, 0, 0, 0], 443)))
    }
}

async fn eventually(mut reached: impl FnMut() -> bool) {
    timeout(STEP, async {
        while !reached() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("the condition is reached");
}

/// One shared socket in front of a Tunnel for [`APP`] and [`OTHER`].
struct Relay {
    classifier: Classifier,
    associations: Arc<VisitorAssociations>,
    socket: Arc<VisitorSocket>,
    tunnels: Vec<TunnelConnectionFixture>,
}

struct Setup {
    connections: usize,
    visitor_protocols: VisitorProtocols,
    visitor_networks: Option<Vec<crate::VisitorNetwork>>,
    limits: AssociationTableLimits,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            connections: 1,
            visitor_protocols: VisitorProtocols::TlsAndQuic,
            visitor_networks: None,
            limits: AssociationTableLimits::default(),
        }
    }
}

impl Setup {
    async fn start(self) -> Relay {
        let identity = generate_endpoint_identity().unwrap();
        let relay_hostname = RelayHostname::try_from(RELAY).unwrap();
        let authorization = RelayAuthorization::from_static_tunnels(
            &relay_hostname,
            &[RelayTunnelConfig {
                id: None,
                public_hostnames: vec![hostname(APP).into(), hostname(OTHER).into()],
                authorized_endpoint_identities: vec![identity.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: self.visitor_networks,
                visitor_protocols: self.visitor_protocols,
            }],
        )
        .unwrap();
        let router = TunnelRouter::from_authorization_with_admission(
            authorization,
            super::admission::TunnelConnectionAdmission::new(RelayAdmissionLimits::default()),
            crate::metrics::RelayMetrics::for_test(),
        )
        .unwrap();
        let mut tunnels = Vec::new();
        for _ in 0..self.connections {
            let tunnel = TunnelConnectionFixture::connect(&identity).await.unwrap();
            // Path MTU discovery raises the ceiling past an Initial soon after the handshake.
            eventually(|| tunnel.relay_connection.max_association_payload() >= 1_400).await;
            router.register(tunnel.relay_connection.clone()).await;
            tunnels.push(tunnel);
        }
        let associations = VisitorAssociations::new(router, self.limits);
        let socket = Arc::new(VisitorSocket::default());
        let classifier = Classifier::new(
            RelayConnectionIds::generate(),
            relay_hostname,
            ClassifierLimits::default(),
            VisitorSide {
                associations: Arc::clone(&associations),
                socket: socket.clone(),
                local: SocketAddr::from(([0, 0, 0, 0], 443)),
            },
        );
        Relay {
            classifier,
            associations,
            socket,
            tunnels,
        }
    }
}

impl Relay {
    fn receive(&mut self, now: Instant, from: SocketAddr, datagram: &[u8]) -> Verdict {
        self.receive_on(now, from, LOCAL_IP, datagram)
    }

    fn receive_on(
        &mut self,
        now: Instant,
        from: SocketAddr,
        local: IpAddr,
        datagram: &[u8],
    ) -> Verdict {
        let meta = RecvMeta {
            addr: from,
            len: datagram.len(),
            stride: datagram.len(),
            ecn: None,
            dst_ip: Some(local),
        };
        self.classifier.classify(now, meta, datagram)
    }

    /// Sends a new ClientHello for `server_name`, split over two datagrams as one with a
    /// post-quantum key share is, and returns what became of the second.
    fn hello(&mut self, now: Instant, from: SocketAddr, server_name: &str) -> Verdict {
        let [first, second] = hello(server_name);
        assert_eq!(self.receive(now, from, &first), Verdict::Held);
        self.receive(now, from, &second)
    }

    fn relay_tunnel(&self) -> &Arc<RelayTunnel> {
        &self.tunnels[0].relay_connection
    }

    /// The next association on the first connection, past its ClientHello.
    async fn accept(&self) -> EndpointAssociation {
        let mut association = accept(&self.tunnels[0]).await;
        payload(&mut association).await;
        payload(&mut association).await;
        association
    }

    /// Asserts the Relay sent the Visitor on `port` exactly one packet: an Initial close its client
    /// can open, from the address it reached.
    async fn assert_one_initial_close(&self, to: SocketAddr) {
        let sent = self.socket.sent(1).await;
        let [(destination, source, close)] = &sent[..] else {
            panic!("expected one packet, got {sent:?}");
        };
        assert_eq!((*destination, *source), (to, Some(LOCAL_IP)));
        assert!(
            close.len() * 10 < crate::quic_initial::MIN_INITIAL_DATAGRAM,
            "{} bytes would amplify a spoofed Initial",
            close.len()
        );
        let (dcid, frames) = open_server_initial(Version::V1, &DCID, close);
        assert_eq!(dcid, SCID);
        // CONNECTION_CLOSE, CRYPTO_ERROR 0x0170 (unrecognized_name).
        assert_eq!(&frames[..3], &[0x1c, 0x41, 0x70]);
    }

    fn assert_nothing_sent(&self) {
        assert!(self.socket.sent.lock().unwrap().is_empty());
    }

    fn metric(&self, series: &str) -> Option<f64> {
        sample(&self.associations.metrics().render(), series)
    }

    fn retired(&self, reason: &str) -> Option<f64> {
        self.metric(&format!(
            "runewarp_relay_visitor_associations_retired_total{{reason=\"{reason}\"}}"
        ))
    }
}

const LOCAL_IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 1));

async fn accept(tunnel: &TunnelConnectionFixture) -> EndpointAssociation {
    timeout(STEP, tunnel.endpoint_connection.accept_association())
        .await
        .expect("an association arrives")
        .unwrap()
}

async fn payload(association: &mut EndpointAssociation) -> Bytes {
    timeout(STEP, association.recv())
        .await
        .expect("a datagram arrives")
        .expect("the association is live")
}

async fn ended(association: &mut EndpointAssociation) {
    assert_eq!(
        timeout(STEP, association.recv())
            .await
            .expect("the association ends"),
        None
    );
}

fn hostname(value: &str) -> PublicHostname {
    PublicHostname::try_from(value).unwrap()
}

fn visitor(port: u16) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 1], port))
}

fn key(from: SocketAddr) -> VisitorTuple {
    VisitorTuple {
        local: SocketAddr::new(LOCAL_IP, 443),
        remote: from,
    }
}

fn hello(server_name: &str) -> [Vec<u8>; 2] {
    hello_to(&DCID, server_name)
}

/// The Initial datagrams of a new connection to `dcid`, its ClientHello split in two.
fn hello_to(dcid: &[u8], server_name: &str) -> [Vec<u8>; 2] {
    let hello = quic_client_hello(Some(server_name), &[b"h3"]);
    let (first, second) = hello.split_at(hello.len() / 2);
    [
        initial(dcid, dcid, 0, crypto_frame(0, first)),
        initial(dcid, dcid, 1, crypto_frame(first.len() as u64, second)),
    ]
}

fn initial(original_dcid: &[u8], dcid: &[u8], packet_number: usize, frames: Vec<u8>) -> Vec<u8> {
    sized_initial(original_dcid, dcid, packet_number, frames, 1_160)
}

fn sized_initial(
    original_dcid: &[u8],
    dcid: &[u8],
    packet_number: usize,
    frames: Vec<u8>,
    length: usize,
) -> Vec<u8> {
    ClientPacket {
        version: Version::V1,
        original_dcid,
        dcid,
        scid: &SCID,
        packet_number: packet_number as u64,
        packet_number_length: 2,
        frames: padded(frames, length),
    }
    .initial()
}

fn short_header(fill: u8) -> Vec<u8> {
    let mut datagram = vec![0x40];
    datagram.extend_from_slice(&[fill; 60]);
    datagram
}

#[tokio::test]
async fn a_visitor_is_carried_whole_and_confirmed_by_its_first_short_header_packet() {
    let mut relay = Setup::default().start().await;
    let now = Instant::now();
    let datagrams = hello(APP);

    assert_eq!(relay.receive(now, visitor(1), &datagrams[0]), Verdict::Held);
    assert_eq!(relay.associations.counts(), (0, 0));
    assert_eq!(
        relay.receive(now, visitor(1), &datagrams[1]),
        Verdict::Carried
    );

    let mut association = accept(&relay.tunnels[0]).await;
    assert_eq!(*association.hostname(), hostname(APP));
    assert_eq!(payload(&mut association).await, datagrams[0]);
    assert_eq!(payload(&mut association).await, datagrams[1]);
    assert_eq!(relay.associations.counts(), (1, 0));
    assert_eq!(
        relay.associations.reply(&key(visitor(1))),
        Some(InitialReply {
            version: Version::V1,
            original_dcid: ConnectionId::new(&DCID),
            client_scid: ConnectionId::new(&SCID),
        })
    );

    // The backend answers before the Visitor is confirmed, from the address the Visitor reached.
    association.send(b"server hello").unwrap();
    assert_eq!(
        relay.socket.sent(1).await,
        [(visitor(1), Some(LOCAL_IP), b"server hello".to_vec())]
    );
    assert_eq!(relay.associations.counts(), (1, 0));

    let confirming = short_header(7);
    assert_eq!(
        relay.receive(now, visitor(1), &confirming),
        Verdict::Carried
    );
    assert_eq!(payload(&mut association).await, confirming);
    assert_eq!(relay.associations.counts(), (0, 1));
    assert_eq!(relay.associations.reply(&key(visitor(1))), None);
}

#[tokio::test]
async fn a_live_tuple_keeps_its_hostname() {
    let mut relay = Setup::default().start().await;
    let now = Instant::now();
    let original = hello(APP);
    assert_eq!(relay.receive(now, visitor(1), &original[0]), Verdict::Held);
    assert_eq!(
        relay.receive(now, visitor(1), &original[1]),
        Verdict::Carried
    );
    let mut association = relay.accept().await;

    // A retransmitted Initial, one for the backend's connection ID, a Handshake and a 0-RTT
    // packet.
    let later = [
        original[0].clone(),
        initial(&DCID, &[0xbb; 8], 4, vec![0x01]),
        long_header(1),
        long_header(2),
    ];
    for datagram in &later {
        assert_eq!(relay.receive(now, visitor(1), datagram), Verdict::Carried);
        assert_eq!(payload(&mut association).await, *datagram);
    }
    let undersized = sized_initial(&DCID, &DCID, 3, crypto_frame(0, b"x"), 200);
    assert_eq!(
        relay.receive(now, visitor(1), &undersized),
        Verdict::Drop(DropReason::UndersizedInitial)
    );

    // The same name to another connection ID: after a backend's Retry, or a client that starts
    // over on this port.
    let again = hello_to(&[0x22; 8], APP);
    assert_eq!(relay.receive(now, visitor(1), &again[0]), Verdict::Held);
    assert_eq!(relay.receive(now, visitor(1), &again[1]), Verdict::Carried);
    // Its retransmissions and acknowledgements are then carried at once.
    assert_eq!(relay.receive(now, visitor(1), &again[0]), Verdict::Carried);
    for datagram in [&again[0], &again[1], &again[0]] {
        assert_eq!(payload(&mut association).await, *datagram);
    }
    assert_eq!(
        relay
            .associations
            .reply(&key(visitor(1)))
            .map(|reply| reply.original_dcid),
        Some(ConnectionId::new(&[0x22; 8]))
    );
    assert_eq!(relay.associations.counts(), (1, 0));
}

#[tokio::test]
async fn another_hostname_on_a_live_tuple_drops() {
    let mut relay = Setup::default().start().await;
    let now = Instant::now();
    relay.hello(now, visitor(1), APP);
    relay.receive(now, visitor(1), &short_header(1));
    let mut association = relay.accept().await;
    payload(&mut association).await;

    // The Relay's own name is no exception: no Tunnel handshake starts here.
    for (dcid, other) in [([0x31; 8], OTHER), ([0x32; 8], RELAY)] {
        let [first, second] = hello_to(&dcid, other);
        assert_eq!(relay.receive(now, visitor(1), &first), Verdict::Held);
        assert_eq!(
            relay.receive(now, visitor(1), &second),
            Verdict::Drop(DropReason::ServerNameChanged)
        );
    }
    assert_eq!(
        relay.classifier.dropped(DropReason::ServerNameChanged),
        4,
        "the held datagrams drop too"
    );

    // Nothing of them reached the backend.
    relay.receive(now, visitor(1), &short_header(2));
    assert_eq!(payload(&mut association).await, short_header(2));
    assert_eq!(relay.associations.counts(), (0, 1));
}

fn long_header(type_bits: u8) -> Vec<u8> {
    let mut datagram = vec![0xc0 | (type_bits << 4)];
    datagram.extend_from_slice(&1_u32.to_be_bytes());
    for id in [DCID, SCID] {
        datagram.push(id.len() as u8);
        datagram.extend_from_slice(&id);
    }
    datagram.resize(400, 0);
    datagram
}

#[tokio::test]
async fn the_full_local_and_remote_tuple_tells_visitors_apart() {
    let mut relay = Setup::default().start().await;
    let now = Instant::now();
    let other_local = IpAddr::from([198, 51, 100, 2]);

    assert_eq!(relay.hello(now, visitor(1), APP), Verdict::Carried);
    assert_eq!(relay.hello(now, visitor(2), APP), Verdict::Carried);
    let [first, second] = hello(APP);
    assert_eq!(
        relay.receive_on(now, visitor(1), other_local, &first),
        Verdict::Held
    );
    assert_eq!(
        relay.receive_on(now, visitor(1), other_local, &second),
        Verdict::Carried
    );
    assert_eq!(relay.associations.counts(), (3, 0));
    assert_eq!(
        relay.receive(now, visitor(3), &short_header(1)),
        Verdict::Drop(DropReason::Unroutable)
    );

    let _first = relay.accept().await;
    let _second = relay.accept().await;
    let third = relay.accept().await;
    third.send(b"reply").unwrap();
    assert_eq!(
        relay.socket.sent(1).await,
        [(visitor(1), Some(other_local), b"reply".to_vec())]
    );
}

#[tokio::test]
async fn an_unconfirmed_association_lasts_ten_seconds() {
    let mut relay = Setup::default().start().await;
    let now = Instant::now();
    relay.hello(now, visitor(1), APP);
    let mut association = relay.accept().await;

    // Long-header traffic does not extend it.
    let almost = now + Duration::from_millis(9_900);
    assert_eq!(
        relay.receive(almost, visitor(1), &long_header(2)),
        Verdict::Carried
    );
    payload(&mut association).await;
    relay.associations.expire(almost);
    assert_eq!(relay.associations.counts(), (1, 0));

    relay.associations.expire(now + Duration::from_secs(10));
    assert_eq!(relay.associations.counts(), (0, 0));
    ended(&mut association).await;
    assert_eq!(
        relay.receive(now + Duration::from_secs(10), visitor(1), &short_header(1)),
        Verdict::Drop(DropReason::Unroutable)
    );
    assert!(relay.socket.sent.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_confirmed_association_lasts_sixty_idle_seconds_in_both_directions() {
    let mut relay = Setup::default().start().await;
    let now = Instant::now();
    relay.hello(now, visitor(1), APP);
    relay.receive(now, visitor(1), &short_header(1));
    let mut association = relay.accept().await;
    payload(&mut association).await;

    relay.associations.expire(now + Duration::from_secs(59));
    assert_eq!(relay.associations.counts(), (0, 1));
    relay.receive(now + Duration::from_secs(59), visitor(1), &short_header(2));
    payload(&mut association).await;
    relay.associations.expire(now + Duration::from_secs(118));
    assert_eq!(relay.associations.counts(), (0, 1));
    relay.associations.expire(now + Duration::from_secs(119));
    assert_eq!(relay.associations.counts(), (0, 0));
    ended(&mut association).await;
}

#[tokio::test]
async fn backend_traffic_keeps_a_confirmed_association() {
    let limits = AssociationTableLimits {
        idle_timeout: Duration::from_millis(400),
        unconfirmed_timeout: Duration::from_millis(1),
        ..AssociationTableLimits::default()
    };
    let mut relay = Setup {
        limits,
        ..Setup::default()
    }
    .start()
    .await;
    let start = Instant::now();
    relay.hello(start, visitor(1), APP);
    relay.receive(start, visitor(1), &short_header(1));
    let association = relay.accept().await;

    tokio::time::sleep(Duration::from_millis(200)).await;
    association.send(b"event").unwrap();
    relay.socket.sent(1).await;
    relay
        .associations
        .expire(start + Duration::from_millis(400));
    assert_eq!(relay.associations.counts(), (0, 1));
    relay
        .associations
        .expire(Instant::now() + Duration::from_millis(400));
    assert_eq!(relay.associations.counts(), (0, 0));
}

#[tokio::test]
async fn unconfirmed_associations_are_capped_per_source_and_in_total() {
    let limits = AssociationTableLimits {
        max_unconfirmed: 3,
        max_unconfirmed_per_source: 2,
        ..AssociationTableLimits::default()
    };
    let mut relay = Setup {
        limits,
        ..Setup::default()
    }
    .start()
    .await;
    let now = Instant::now();
    let full = Verdict::Drop(DropReason::AssociationLimit);

    assert_eq!(relay.hello(now, visitor(1), APP), Verdict::Carried);
    assert_eq!(relay.hello(now, visitor(2), APP), Verdict::Carried);
    assert_eq!(relay.hello(now, visitor(3), APP), full);
    let second_source = SocketAddr::from(([192, 0, 2, 2], 1));
    let third_source = SocketAddr::from(([192, 0, 2, 3], 1));
    assert_eq!(relay.hello(now, second_source, APP), Verdict::Carried);
    assert_eq!(relay.hello(now, third_source, APP), full);
    relay.assert_nothing_sent();

    // A confirmed association no longer counts.
    relay.receive(now, visitor(1), &short_header(1));
    assert_eq!(relay.hello(now, visitor(3), APP), Verdict::Carried);
    assert_eq!(relay.associations.counts(), (3, 1));
    assert_eq!(relay.relay_tunnel().association_count(), 4);
}

#[tokio::test]
async fn confirmed_associations_have_their_own_cap() {
    let limits = AssociationTableLimits {
        max_confirmed: 1,
        ..AssociationTableLimits::default()
    };
    let mut relay = Setup {
        limits,
        ..Setup::default()
    }
    .start()
    .await;
    let now = Instant::now();
    relay.hello(now, visitor(1), APP);
    relay.hello(now, visitor(2), APP);

    assert_eq!(
        relay.receive(now, visitor(1), &short_header(1)),
        Verdict::Carried
    );
    assert_eq!(
        relay.receive(now, visitor(2), &short_header(1)),
        Verdict::Drop(DropReason::AssociationLimit)
    );
    assert_eq!(relay.associations.counts(), (0, 1));
    let _first = relay.accept().await;
    let mut second = accept(&relay.tunnels[0]).await;
    timeout(STEP, async { while second.recv().await.is_some() {} })
        .await
        .expect("the Endpoint side ends too");
}

#[tokio::test]
async fn a_refused_visitor_gets_one_initial_close() {
    let now = Instant::now();
    let mut tcp_only = Setup {
        visitor_protocols: VisitorProtocols::Tls,
        ..Setup::default()
    }
    .start()
    .await;
    let [first, second] = hello(APP);
    assert_eq!(tcp_only.receive(now, visitor(1), &first), Verdict::Held);
    tcp_only.assert_nothing_sent();
    assert_eq!(
        tcp_only.receive(now, visitor(1), &second),
        Verdict::Drop(DropReason::ProtocolNotAllowed)
    );
    tcp_only.assert_one_initial_close(visitor(1)).await;
    // The held datagram drops with the one that completed the ClientHello.
    assert_eq!(
        tcp_only.classifier.dropped(DropReason::ProtocolNotAllowed),
        2
    );
    assert_eq!(tcp_only.associations.counts(), (0, 0));

    let mut restricted = Setup {
        visitor_networks: Some(vec!["192.0.2.0/24".parse().unwrap()]),
        ..Setup::default()
    }
    .start()
    .await;
    let outside = SocketAddr::from(([203, 0, 113, 1], 1));
    assert_eq!(
        restricted.hello(now, outside, APP),
        Verdict::Drop(DropReason::SourceNotAllowed)
    );
    restricted.assert_one_initial_close(outside).await;
    // A dual-stack socket reports an IPv4 Visitor as a mapped address.
    let mapped = SocketAddr::new("::ffff:192.0.2.9".parse().unwrap(), 1);
    assert_eq!(restricted.hello(now, mapped, APP), Verdict::Carried);
    restricted.assert_nothing_sent();
    assert_eq!(
        restricted.hello(now, visitor(2), "none.example.test"),
        Verdict::Drop(DropReason::UnauthorizedHostname)
    );
    restricted.assert_one_initial_close(visitor(2)).await;
}

#[tokio::test]
async fn a_visitor_without_a_fitting_connection_is_dropped_until_one_takes_it() {
    let mut relay = Setup::default().start().await;
    let now = Instant::now();
    let ceiling = relay.relay_tunnel().max_association_payload();
    let hello = quic_client_hello(Some(APP), &[b"h3"]);
    let oversized = sized_initial(&DCID, &DCID, 0, crypto_frame(0, &hello), ceiling);
    assert!(oversized.len() > ceiling);
    let no_connection = Verdict::Drop(DropReason::NoTunnelConnection);

    assert_eq!(relay.receive(now, visitor(1), &oversized), no_connection);
    assert_eq!(relay.associations.counts(), (0, 0));
    relay.assert_nothing_sent();
    // The same port may try again at once.
    assert_eq!(relay.hello(now, visitor(1), APP), Verdict::Carried);

    // A later datagram over the ceiling drops alone and is counted.
    let mut association = relay.accept().await;
    let mut large = short_header(3);
    large.resize(ceiling + 1, 0);
    assert_eq!(
        relay.receive(now, visitor(1), &large),
        Verdict::Drop(DropReason::Oversized)
    );
    assert_eq!(relay.classifier.dropped(DropReason::Oversized), 1);
    large.truncate(ceiling);
    assert_eq!(relay.receive(now, visitor(1), &large), Verdict::Carried);
    assert_eq!(payload(&mut association).await, large);

    relay.tunnels[0]
        .endpoint_connection
        .send_withdrawal()
        .await
        .unwrap();
    let tunnel = relay.relay_tunnel().clone();
    eventually(|| !tunnel.accepts_associations()).await;
    assert_eq!(relay.hello(now, visitor(2), APP), no_connection);
    // The withdrawn connection keeps the association it has.
    assert_eq!(
        relay.receive(now, visitor(1), &short_header(4)),
        Verdict::Carried
    );
}

#[tokio::test]
async fn placement_takes_the_connection_with_the_fewest_associations() {
    let mut relay = Setup {
        connections: 2,
        ..Setup::default()
    }
    .start()
    .await;
    let now = Instant::now();
    let counts = |relay: &Relay| {
        relay
            .tunnels
            .iter()
            .map(|tunnel| tunnel.relay_connection.association_count())
            .collect::<Vec<_>>()
    };

    for port in 1..=4 {
        relay.hello(now, visitor(port), APP);
    }
    assert_eq!(counts(&relay), [2, 2]);

    // One connection's associations end: the next Visitors go there.
    for _ in 0..2 {
        accept(&relay.tunnels[1])
            .await
            .close(AssociationCloseReason::Backend);
    }
    eventually(|| counts(&relay) == [2, 0]).await;
    relay.hello(now, visitor(5), APP);
    relay.hello(now, visitor(6), APP);
    assert_eq!(counts(&relay), [2, 2]);
}

#[tokio::test]
async fn an_endpoint_without_the_service_refuses_an_unconfirmed_visitor_with_an_initial_close() {
    let mut relay = Setup::default().start().await;
    let now = Instant::now();

    relay.hello(now, visitor(1), APP);
    relay
        .accept()
        .await
        .reject(AssociationRejectReason::NoService);
    relay.assert_one_initial_close(visitor(1)).await;
    assert_eq!(relay.associations.counts(), (0, 0));

    // A confirmed Visitor is past its Initial keys, so the same reject is silent.
    relay.hello(now, visitor(1), APP);
    relay.receive(now, visitor(1), &short_header(1));
    relay
        .accept()
        .await
        .reject(AssociationRejectReason::NoService);
    eventually(|| relay.retired("no_service") == Some(2.0)).await;
    relay.assert_nothing_sent();
}

#[tokio::test]
async fn any_other_endpoint_end_retires_the_association_without_a_word() {
    let mut relay = Setup::default().start().await;
    let now = Instant::now();

    relay.hello(now, visitor(1), APP);
    relay
        .accept()
        .await
        .reject(AssociationRejectReason::Unavailable);
    eventually(|| relay.retired("unavailable") == Some(1.0)).await;

    relay.hello(now, visitor(1), APP);
    relay.receive(now, visitor(1), &short_header(1));
    assert_eq!(relay.associations.counts(), (0, 1));
    relay.accept().await.close(AssociationCloseReason::Backend);
    eventually(|| relay.retired("endpoint_closed") == Some(1.0)).await;
    assert_eq!(relay.associations.counts(), (0, 0));

    assert_eq!(
        relay.receive(now, visitor(1), &short_header(1)),
        Verdict::Drop(DropReason::Unroutable)
    );
    relay.assert_nothing_sent();
}

#[tokio::test]
async fn association_metrics_follow_each_state() {
    let mut relay = Setup::default().start().await;
    let now = Instant::now();
    let live = |relay: &Relay| {
        ["unconfirmed", "confirmed"].map(|state| {
            relay
                .metric(&format!(
                    "runewarp_relay_visitor_associations{{state=\"{state}\"}}"
                ))
                .unwrap()
        })
    };

    for port in 1..=2 {
        relay.hello(now, visitor(port), APP);
    }
    assert_eq!(live(&relay), [2.0, 0.0]);
    relay.receive(now, visitor(1), &short_header(1));
    assert_eq!(live(&relay), [1.0, 1.0]);

    relay.associations.expire(now + Duration::from_secs(11));
    assert_eq!(live(&relay), [0.0, 1.0]);
    relay.associations.expire(now + Duration::from_secs(120));
    assert_eq!(live(&relay), [0.0, 0.0]);
    assert_eq!(relay.retired("unconfirmed"), Some(1.0));
    assert_eq!(relay.retired("idle"), Some(1.0));
    assert_eq!(
        relay.metric("runewarp_relay_visitor_associations_opened_total"),
        Some(2.0)
    );
}

#[tokio::test]
async fn losing_the_tunnel_connection_retires_its_associations_only() {
    let mut relay = Setup {
        connections: 2,
        ..Setup::default()
    }
    .start()
    .await;
    let now = Instant::now();
    relay.hello(now, visitor(1), APP);
    relay.hello(now, visitor(2), APP);
    assert_eq!(relay.associations.counts(), (2, 0));

    relay.tunnels[0].endpoint_connection.close().await;
    eventually(|| relay.associations.counts() == (1, 0)).await;
    assert_eq!(relay.retired("connection_lost"), Some(1.0));
    assert_eq!(relay.tunnels[1].relay_connection.association_count(), 1);
}

#[tokio::test]
async fn a_full_visitor_socket_drops_and_counts() {
    let mut relay = Setup::default().start().await;
    relay.hello(Instant::now(), visitor(1), APP);
    let association = relay.accept().await;

    relay.socket.full.store(true, Ordering::SeqCst);
    association.send(b"lost").unwrap();
    eventually(|| relay.classifier.dropped(DropReason::SendFailed) == 1).await;
    relay.socket.full.store(false, Ordering::SeqCst);
    association.send(b"sent").unwrap();
    assert_eq!(
        relay.socket.sent(1).await,
        [(visitor(1), Some(LOCAL_IP), b"sent".to_vec())]
    );
}
