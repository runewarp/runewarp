//! Full-size messages across every send a link takes, and the paths that cannot carry them.

use bytes::Bytes;

use super::*;
use crate::endpoint::peer::MESSAGE;

/// The first context ID that takes the widest encoding a link's context carries.
const WIDE: u64 = 1 << 14;

/// A host serving `udp` and `ssh` on one Relay, and a caller of it, on loopback of `ip`'s family.
struct Pair {
    relay: Harness,
    host: Node,
    caller: Node,
    host_key: GeneratedEndpointIdentity,
}

impl Pair {
    async fn new(ip: IpAddr, udp: SocketAddr, ssh: SocketAddr) -> Self {
        let (caller_key, host_key) = (key(), key());
        let relay = Harness::on(
            ip,
            &[tunnel("home", None, &[&host_key], Some(&[&caller_key]))],
            RelayAdmissionLimits::default(),
            TunnelTiming::default(),
        );
        // These tests are about sizes, so nothing here should fail a check for being slow.
        let setup = |services| Setup {
            services,
            timing: PeerTiming::default(),
            ..Setup::default()
        };
        let services = vec![
            service("udp", None, Some(udp), &[]),
            service("ssh", Some(ssh), None, &[]),
        ];
        let mut host = Node::with(&host_key, setup(services));
        host.join(&relay, "a.test", PEER).await;
        let mut caller = Node::with(&caller_key, setup(Vec::new()));
        caller.join(&relay, "a.test", NONE).await;
        Self {
            relay,
            host,
            caller,
            host_key,
        }
    }

    /// The four sends a link packet takes: each Endpoint's own and the Relay's to each of them.
    async fn sends(&self) -> [Arc<Contexts>; 4] {
        [
            self.caller.own_side(&self.relay),
            self.caller.relay_side(&self.relay).await,
            self.host.own_side(&self.relay),
            self.host.relay_side(&self.relay).await,
        ]
    }
}

#[tokio::test]
async fn full_messages_cross_both_ways_at_the_widest_ids_on_both_families() {
    for ip in [IpAddr::V4(Ipv4Addr::LOCALHOST), ipv6_loopback()] {
        let backend = UdpBackend::start(ip, b"").await;
        let ssh = TcpBackend::start(b"ssh:").await;
        let pair = Pair::new(ip, backend.address, ssh.address).await;
        let sends = pair.sends().await;
        // Both legs number the link at the widest encoding, and every send takes exactly a link
        // packet: nothing larger leaves, and nothing smaller would do.
        sends[1].spend_ids_through(WIDE - 1);
        sends[3].spend_ids_through(WIDE - 1);
        for send in &sends {
            send.limit_packets(LINK_PACKET);
        }
        pair.caller.endpoint.test_hooks().record();

        let link = pair.caller.link(&pair.host_key).await.expect("a link");
        let forward = pair.caller.forward_udp(&pair.host_key, "udp").await;
        let client = UdpClient::new(forward.address()).await;
        let full = message(1, MESSAGE);
        assert_eq!(client.exchange(&full).await, full, "{ip}");
        assert_eq!(
            backend.received().last().map(|(_, message)| message.len()),
            Some(MESSAGE)
        );
        // TCP rides the same proven link.
        let tcp = pair.caller.forward_tcp(&pair.host_key, "ssh").await;
        let answer = tcp_exchange(tcp.address(), b"hello").await.expect("answer");
        assert_eq!(answer, b"ssh:hello");

        // One byte more never leaves the caller.
        client.send(&message(2, MESSAGE + 1)).await;
        timeout(STEP, async {
            while pair.caller.counters.dropped(FlowDrop::Oversized) == 0 {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("counted");
        assert_eq!(client.reply(BRIEF).await, None);

        assert_eq!(link.health(), Health::Ready);
        for send in &sends {
            assert_eq!(send.dropped(DatagramDrop::Oversized), 0, "{ip}");
        }
        let largest = pair
            .caller
            .endpoint
            .test_hooks()
            .recorded()
            .iter()
            .map(Bytes::len)
            .max();
        assert!(largest.is_some_and(|largest| largest > MESSAGE && largest <= LINK_PACKET));
        drop(pair.relay);
    }
}

#[tokio::test]
async fn a_send_one_byte_short_refuses_even_a_tcp_link_before_any_backend() {
    for short in 0..4 {
        let ssh = TcpBackend::start(b"ssh:").await;
        let unused = UdpBackend::start(IpAddr::V4(Ipv4Addr::LOCALHOST), b"").await;
        let pair = Pair::new(IpAddr::V4(Ipv4Addr::LOCALHOST), unused.address, ssh.address).await;
        pair.sends().await[short].limit_packets(LINK_PACKET - 1);
        assert!(
            matches!(
                pair.caller.link(&pair.host_key).await,
                Err(LinkError::Refused(LinkRefusal::TooSmall))
            ),
            "send {short}"
        );
        let tcp = pair.caller.forward_tcp(&pair.host_key, "ssh").await;
        assert!(tcp_exchange(tcp.address(), b"hello").await.is_err());
        assert_eq!(ssh.accepted(), 0);
    }
}

#[tokio::test]
async fn a_path_that_shrank_after_its_estimate_fails_the_attempt_before_any_backend() {
    // Each leg in turn loses full-size packets while its estimate still says they fit.
    for leg in [1, 3] {
        let ssh = TcpBackend::start(b"ssh:").await;
        let unused = UdpBackend::start(IpAddr::V4(Ipv4Addr::LOCALHOST), b"").await;
        let pair = Pair::new(IpAddr::V4(Ipv4Addr::LOCALHOST), unused.address, ssh.address).await;
        // The inner handshake pads its first packets to a full link packet, and the first checks
        // are full link packets too, so it fails here.
        pair.sends().await[leg].discard_above(LINK_PACKET - 1);
        let started = Instant::now();
        assert!(
            matches!(
                pair.caller.link(&pair.host_key).await,
                Err(LinkError::Refused(LinkRefusal::Timeout))
            ),
            "leg {leg}"
        );
        assert!(started.elapsed() >= LINK_SETUP_BUDGET);
        let tcp = pair.caller.forward_tcp(&pair.host_key, "ssh").await;
        assert!(tcp_exchange(tcp.address(), b"hello").await.is_err());
        assert_eq!(ssh.accepted(), 0);
    }
}

#[tokio::test]
async fn a_wider_path_still_carries_nothing_above_the_proven_link_packet() {
    let backend = UdpBackend::start(IpAddr::V4(Ipv4Addr::LOCALHOST), b"").await;
    let ssh = TcpBackend::start(b"").await;
    let pair = Pair::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        backend.address,
        ssh.address,
    )
    .await;
    let sends = pair.sends().await;
    // Every leg carries what loopback does, far more than a link packet.
    assert!(sends.iter().all(|send| send.max_packet() > LINK_PACKET));
    pair.caller.endpoint.test_hooks().record();

    let link = pair.caller.link(&pair.host_key).await.expect("a link");
    let watching = tokio::spawn({
        let link = link.clone();
        async move {
            let mut seen = HashSet::new();
            loop {
                seen.insert(format!("{:?}", link.health()));
                if seen.len() > 1 {
                    return seen;
                }
                sleep(Duration::from_millis(1)).await;
            }
        }
    });
    // Bulk TCP both ways would give inner QUIC reason to look for larger packets.
    let tcp = pair.caller.forward_tcp(&pair.host_key, "ssh").await;
    let bulk = message(3, 512 * 1024);
    for _ in 0..3 {
        let answer = tcp_exchange(tcp.address(), &bulk).await.expect("answer");
        assert_eq!(answer.len(), bulk.len());
    }
    let forward = pair.caller.forward_udp(&pair.host_key, "udp").await;
    let client = UdpClient::new(forward.address()).await;
    let full = message(4, MESSAGE);
    assert_eq!(client.exchange(&full).await, full);

    // Only a size check proves a packet size, so nothing larger than the checks ever left.
    let largest = pair
        .caller
        .endpoint
        .test_hooks()
        .recorded()
        .iter()
        .map(Bytes::len)
        .max();
    assert_eq!(largest, Some(LINK_PACKET));
    assert!(!watching.is_finished(), "health changed");
    watching.abort();
    assert_eq!(pair.caller.counters.retired_undersized(), 0);
}

/// A path whose links take at most `limit` UDP payload bytes, as the IPv6 minimum MTU leaves 1,232.
struct NarrowPath {
    address: SocketAddr,
    _forwarding: tokio::task::JoinHandle<()>,
}

impl NarrowPath {
    async fn to(relay: SocketAddr, limit: usize) -> Self {
        let outside = Arc::new(UdpSocket::bind((relay.ip(), 0)).await.expect("path"));
        let inside = Arc::new(UdpSocket::bind((relay.ip(), 0)).await.expect("path"));
        inside.connect(relay).await.expect("path");
        let address = outside.local_addr().expect("address");
        let forwarding = tokio::spawn(async move {
            let mut client = None;
            let mut up = vec![0; 65_536];
            let mut down = vec![0; 65_536];
            loop {
                tokio::select! {
                    Ok((length, from)) = outside.recv_from(&mut up) => {
                        client = Some(from);
                        if length <= limit {
                            let _ = inside.send(&up[..length]).await;
                        }
                    }
                    Ok(length) = inside.recv(&mut down) => {
                        if let (Some(client), true) = (client, length <= limit) {
                            let _ = outside.send_to(&down[..length], client).await;
                        }
                    }
                }
            }
        });
        Self {
            address,
            _forwarding: forwarding,
        }
    }
}

#[tokio::test]
async fn a_minimum_ipv6_path_fails_peer_ssh_cleanly_while_visitors_still_arrive() {
    let (caller_key, host_key) = (key(), key());
    let ssh = TcpBackend::start(b"ssh:").await;
    let relay = Harness::on(
        ipv6_loopback(),
        &[tunnel(
            "home",
            Some("home.example.test"),
            &[&host_key],
            Some(&[&caller_key]),
        )],
        RelayAdmissionLimits::default(),
        TunnelTiming::default(),
    );
    let path = NarrowPath::to(relay.address, 1_280 - 40 - 8).await;
    let mut host = Node::new(
        &host_key,
        vec![service("ssh", Some(ssh.address), None, &[])],
    );
    host.join_at(&relay, path.address, "a.test", BOTH).await;
    let mut caller = Node::new(&caller_key, Vec::new());
    caller.join(&relay, "a.test", NONE).await;

    // Whatever the host's Tunnel discovers, a link packet does not fit in it.
    sleep(Duration::from_secs(1)).await;
    assert!(host.own_side(&relay).max_packet() < LINK_PACKET);
    let started = Instant::now();
    assert!(matches!(
        caller.link(&host_key).await,
        Err(LinkError::Refused(LinkRefusal::TooSmall))
    ));
    assert!(started.elapsed() < STEP);
    let tcp = caller.forward_tcp(&host_key, "ssh").await;
    assert!(tcp_exchange(tcp.address(), b"hello").await.is_err());
    assert_eq!(ssh.accepted(), 0);

    host.visited(&relay, "home.example.test", b"still served")
        .await;
}
