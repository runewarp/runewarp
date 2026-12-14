//! TCP and UDP flows between Peers: real bytes to real backends, and who may reach which Service.

use super::*;
use crate::endpoint::peer::REFUSED;

/// One host, one Relay and any number of callers that the Relay lets call it.
struct Site {
    relay: Harness,
    host: Node,
}

impl Site {
    async fn new(
        host_key: &GeneratedEndpointIdentity,
        callers: &[&GeneratedEndpointIdentity],
        services: Vec<PeerService>,
    ) -> Self {
        let relay = relay(&[host_key], callers);
        let mut host = Node::new(host_key, services);
        host.join(&relay, "a.test", PEER).await;
        Self { relay, host }
    }

    async fn caller(&self, key: &GeneratedEndpointIdentity) -> Node {
        let mut caller = Node::new(key, Vec::new());
        caller.join(&self.relay, "a.test", NONE).await;
        caller
    }
}

/// Open a TCP flow and say whether the host reset it with the one refusal code.
async fn refused(link: crate::endpoint::peer::PeerLink, service: &str) -> bool {
    match link.open_tcp(service).await {
        Ok(opened) => opened.reset_code().await == Some(REFUSED),
        Err(other) => panic!("expected a flow, got {other:?}"),
    }
}

#[tokio::test]
async fn tcp_bytes_cross_with_each_direction_closing_on_its_own() {
    let (caller_key, host_key) = (key(), key());
    // Speaks first and half-closes, then reads what the caller sends after that.
    let listener = TcpListener::bind(localhost()).await.expect("backend");
    let backend = listener.local_addr().expect("address");
    let (heard, mut hearing) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("accepted");
        tcp.write_all(b"banner").await.expect("banner");
        tcp.shutdown().await.expect("FIN");
        let mut late = Vec::new();
        tcp.read_to_end(&mut late).await.expect("caller's bytes");
        let _ = heard.send(late);
    });
    let site = Site::new(
        &host_key,
        &[&caller_key],
        vec![service("ssh", Some(backend), None, &[])],
    )
    .await;
    let caller = site.caller(&caller_key).await;
    let forward = caller.forward_tcp(&host_key, "ssh").await;

    let mut tcp = tokio::net::TcpStream::connect(forward.address())
        .await
        .expect("local connection");
    let mut banner = Vec::new();
    timeout(STEP, tcp.read_to_end(&mut banner))
        .await
        .expect("the backend's FIN arrives")
        .expect("read");
    assert_eq!(banner, b"banner");
    // The other direction is still open.
    tcp.write_all(b"after your FIN").await.expect("write");
    tcp.shutdown().await.expect("FIN");
    let late = timeout(STEP, hearing.recv()).await.expect("heard");
    assert_eq!(late.as_deref(), Some(&b"after your FIN"[..]));

    // And the usual order: the caller finishes first, then reads the answer.
    let echo = TcpBackend::start(b"echo:").await;
    let site = Site::new(
        &host_key,
        &[&caller_key],
        vec![service("ssh", Some(echo.address), None, &[])],
    )
    .await;
    let caller = site.caller(&caller_key).await;
    let forward = caller.forward_tcp(&host_key, "ssh").await;
    let request = message(9, 100_000);
    let answer = tcp_exchange(forward.address(), &request)
        .await
        .expect("answer");
    assert_eq!(answer, [&b"echo:"[..], &request].concat());
}

#[tokio::test]
async fn one_link_reaches_only_the_services_each_caller_may_use() {
    let (player, admin, stranger, host_key) = (key(), key(), key(), key());
    let game = UdpBackend::start(Ipv4Addr::LOCALHOST.into(), b"game:").await;
    let ssh = TcpBackend::start(b"ssh:").await;
    // The stranger may join the Relay to call elsewhere, but has no grant to call home.
    let elsewhere = key();
    let relay = Harness::new(&[
        tunnel("home", None, &[&host_key], Some(&[&player, &admin])),
        tunnel("elsewhere", None, &[&elsewhere], Some(&[&stranger])),
    ]);
    let mut host = Node::new(
        &host_key,
        vec![
            service("game", None, Some(game.address), &[]),
            service("ssh", Some(ssh.address), None, &[&admin]),
        ],
    );
    host.join(&relay, "a.test", PEER).await;
    let site = Site { relay, host };

    let player_node = site.caller(&player).await;
    let game_forward = player_node.forward_udp(&host_key, "game").await;
    let ssh_forward = player_node.forward_tcp(&host_key, "ssh").await;
    let client = UdpClient::new(game_forward.address()).await;
    assert_eq!(client.exchange(b"move").await, b"game:move");
    assert!(
        tcp_exchange(ssh_forward.address(), b"login")
            .await
            .map_or(true, |answer| answer.is_empty())
    );
    assert_eq!(ssh.accepted(), 0, "a denied flow contacts no backend");

    let admin_node = site.caller(&admin).await;
    let game_forward = admin_node.forward_udp(&host_key, "game").await;
    let ssh_forward = admin_node.forward_tcp(&host_key, "ssh").await;
    let client = UdpClient::new(game_forward.address()).await;
    assert_eq!(client.exchange(b"move").await, b"game:move");
    assert_eq!(
        tcp_exchange(ssh_forward.address(), b"login")
            .await
            .expect("ssh"),
        b"ssh:login"
    );

    let stranger_node = site.caller(&stranger).await;
    assert!(matches!(
        stranger_node.link(&host_key).await,
        Err(LinkError::Refused(LinkRefusal::Unavailable))
    ));
    let ssh_forward = stranger_node.forward_tcp(&host_key, "ssh").await;
    assert!(
        tcp_exchange(ssh_forward.address(), b"login")
            .await
            .map_or(true, |answer| answer.is_empty())
    );
    assert_eq!(ssh.accepted(), 1, "only the admin reached SSH");

    // Each caller used one link for both Services.
    let mut host = site.host;
    host.hosted().await;
    host.hosted().await;
    assert!(timeout(BRIEF, host.hosted()).await.is_err());
}

#[tokio::test]
async fn unknown_denied_and_missing_transport_all_get_the_same_reset() {
    let (caller_key, admin, host_key) = (key(), key(), key());
    let backend = TcpBackend::start(b"").await;
    let game = UdpBackend::start(Ipv4Addr::LOCALHOST.into(), b"").await;
    let site = Site::new(
        &host_key,
        &[&caller_key],
        vec![
            service("ssh", Some(backend.address), None, &[&admin]),
            service("game", None, Some(game.address), &[]),
        ],
    )
    .await;
    let caller = site.caller(&caller_key).await;
    let link = (*caller.link(&host_key).await.expect("a link")).clone();
    for service in ["nope", "ssh", "game"] {
        assert!(refused(link.clone(), service).await, "{service}");
    }
    let counters = &site.host.counters;
    assert_eq!(
        [
            Refusal::UnknownService,
            Refusal::Denied,
            Refusal::MissingTransport
        ]
        .map(|reason| counters.refused(reason)),
        [1, 1, 1]
    );
    assert_eq!(backend.accepted(), 0);
    assert!(game.received().is_empty());
    // A refusal ends only that flow.
    assert_eq!(link.health(), Health::Ready);
}

#[tokio::test]
async fn two_endpoints_call_each_other_on_separate_links() {
    let (home_key, laptop_key) = (key(), key());
    let ssh = TcpBackend::start(b"home:").await;
    let db = TcpBackend::start(b"laptop:").await;
    let relay = Harness::new(&[
        tunnel("home", None, &[&home_key], Some(&[&laptop_key])),
        tunnel("laptop", None, &[&laptop_key], Some(&[&home_key])),
    ]);
    let mut home = Node::new(
        &home_key,
        vec![service("ssh", Some(ssh.address), None, &[])],
    );
    home.join(&relay, "a.test", PEER).await;
    let mut laptop = Node::new(
        &laptop_key,
        vec![service("db", Some(db.address), None, &[])],
    );
    laptop.join(&relay, "a.test", PEER).await;

    let to_home = laptop.forward_tcp(&home_key, "ssh").await;
    let to_laptop = home.forward_tcp(&laptop_key, "db").await;
    let (from_home, from_laptop) = tokio::join!(
        tcp_exchange(to_home.address(), b"hi"),
        tcp_exchange(to_laptop.address(), b"query"),
    );
    assert_eq!(from_home.expect("home"), b"home:hi");
    assert_eq!(from_laptop.expect("laptop"), b"laptop:query");

    // Neither link lets its host open a flow, and neither direction grants the other.
    let hosted_by_home = home.hosted().await;
    let hosted_by_laptop = laptop.hosted().await;
    for hosted in [&hosted_by_home, &hosted_by_laptop] {
        assert!(timeout(BRIEF, hosted.open_stream()).await.is_err());
    }
    let called_by_home = home.link(&laptop_key).await.expect("home's link");
    assert!(refused((*called_by_home).clone(), "ssh").await);
}

#[tokio::test]
async fn the_relay_sees_neither_the_service_nor_the_bytes() {
    let (caller_key, host_key) = (key(), key());
    let backend = TcpBackend::start(b"").await;
    let game = UdpBackend::start(Ipv4Addr::LOCALHOST.into(), b"").await;
    let site = Site::new(
        &host_key,
        &[&caller_key],
        vec![
            service("very-private-ssh", Some(backend.address), None, &[]),
            service("very-private-game", None, Some(game.address), &[]),
        ],
    )
    .await;
    let caller = site.caller(&caller_key).await;
    caller.endpoint.test_hooks().record();
    site.host.endpoint.test_hooks().record();
    let tcp = caller.forward_tcp(&host_key, "very-private-ssh").await;
    let udp = caller.forward_udp(&host_key, "very-private-game").await;
    let secret = b"plaintext-that-only-the-peers-see";
    assert_eq!(
        tcp_exchange(tcp.address(), secret).await.expect("answer"),
        secret
    );
    let client = UdpClient::new(udp.address()).await;
    assert_eq!(client.exchange(secret).await, secret);

    let seen: Vec<_> = [
        caller.endpoint.test_hooks().recorded(),
        site.host.endpoint.test_hooks().recorded(),
    ]
    .concat();
    assert!(seen.len() > 4);
    for needle in [&b"very-private"[..], secret, b"/v1/link"] {
        assert!(
            !seen
                .iter()
                .any(|packet| packet.windows(needle.len()).any(|window| window == needle)),
            "{}",
            String::from_utf8_lossy(needle)
        );
    }
}

#[tokio::test]
async fn conversations_keep_their_own_flows_and_replies() {
    let (caller_key, host_key) = (key(), key());
    let game = UdpBackend::start(Ipv4Addr::LOCALHOST.into(), b"to:").await;
    let site = Site::new(
        &host_key,
        &[&caller_key],
        vec![service("game", None, Some(game.address), &[])],
    )
    .await;
    let caller = site.caller(&caller_key).await;
    let forward = caller.forward_udp(&host_key, "game").await;
    let clients = [
        UdpClient::new(forward.address()).await,
        UdpClient::new(forward.address()).await,
    ];
    for round in 0..3_u8 {
        for (index, client) in clients.iter().enumerate() {
            let said = [b'a' + index as u8, round];
            assert_eq!(client.exchange(&said).await, [&b"to:"[..], &said].concat());
        }
    }
    assert_eq!(forward.conversations(), 2);
    // Each conversation reached the backend from a socket of its own.
    let sources: HashSet<_> = game.received().iter().map(|(from, _)| *from).collect();
    assert_eq!(sources.len(), 2);
}

/// A backend that ends its side at once, then only reads.
async fn silent_backend() -> SocketAddr {
    let listener = TcpListener::bind(localhost()).await.expect("backend");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = tcp.shutdown().await;
                let _ = tcp.read_to_end(&mut Vec::new()).await;
            });
        }
    });
    address
}

/// Proxy a flow to a [`silent_backend`] until this side has sent an upload and its end, none of
/// which arrives. The result is the proxy's, as `runewarp connect` exits by it.
async fn lost_upload(
    site: &Site,
    caller: &Node,
    link: &Arc<PeerLink>,
) -> tokio::task::JoinHandle<std::io::Result<()>> {
    let flow = link.open_tcp("ssh").await.expect("a flow");
    let (mut stdin, reader) = tokio::io::duplex(1_024);
    let (writer, mut stdout) = tokio::io::duplex(1_024);
    let proxying = tokio::spawn({
        let link = link.clone();
        async move { flow.proxy(reader, writer, &link).await }
    });
    let answer = timeout(STEP, stdout.read_to_end(&mut Vec::new())).await;
    assert_eq!(answer.expect("ends").expect("read"), 0);

    caller.own_side(&site.relay).discard_above(0);
    stdin.write_all(b"upload").await.expect("taken");
    stdin.shutdown().await.expect("half-closed");
    sleep(Duration::from_millis(20)).await;
    assert!(!proxying.is_finished(), "nothing was acknowledged");
    proxying
}

#[tokio::test]
async fn a_link_lost_before_the_peer_has_every_byte_fails_the_flow() {
    let (caller_key, host_key) = (key(), key());
    let ssh = service("ssh", Some(silent_backend().await), None, &[]);
    let site = Site::new(&host_key, &[&caller_key], vec![ssh]).await;
    // The stream and the link learn of the loss in either order, so one round proves little.
    for round in 0..8 {
        let caller = site.caller(&caller_key).await;
        let link = caller.link(&host_key).await.expect("a ready link");
        let proxying = lost_upload(&site, &caller, &link).await;
        link.connection().close(0_u8.into(), b"");
        let ended = timeout(STEP, proxying).await.expect("ends").expect("proxy");
        assert!(ended.is_err(), "{round}: the upload is lost");
    }
}

#[tokio::test]
async fn a_service_revoked_before_it_has_every_byte_fails_the_flow() {
    let (caller_key, host_key) = (key(), key());
    let backend = silent_backend().await;
    let offered = |name: &str| service(name, Some(backend), None, &[]);
    let site = Site::new(
        &host_key,
        &[&caller_key],
        vec![offered("ssh"), offered("other")],
    )
    .await;
    let caller = site.caller(&caller_key).await;
    let link = caller.link(&host_key).await.expect("a ready link");
    let proxying = lost_upload(&site, &caller, &link).await;

    // The link stays for the other Service, so only the stream says what happened.
    site.host.services.replace(vec![offered("other")]);
    let ended = timeout(STEP, proxying).await.expect("ends").expect("proxy");
    let refused = ended.expect_err("the upload is lost");
    assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);
    assert_eq!(link.health(), Health::Ready);
}

#[tokio::test]
async fn a_message_that_overtakes_its_header_is_dropped_and_never_replayed() {
    let (caller_key, host_key) = (key(), key());
    let game = UdpBackend::start(Ipv4Addr::LOCALHOST.into(), b"to:").await;
    let site = Site::new(
        &host_key,
        &[&caller_key],
        vec![service("game", None, Some(game.address), &[])],
    )
    .await;
    let caller = site.caller(&caller_key).await;
    caller.link(&host_key).await.expect("a ready link");
    let forward = caller.forward_udp(&host_key, "game").await;
    let client = UdpClient::new(forward.address()).await;

    // The host takes the flow's header only once the first message has arrived without it.
    let held = site.host.services.hold.write().await;
    client.send(b"first").await;
    timeout(STEP, async {
        while site.host.counters.dropped(FlowDrop::Early) == 0 {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the first message arrives before its header");
    drop(held);

    // The conversation goes on with the next message, and the first never comes back.
    client.send(b"second").await;
    assert_eq!(client.reply(STEP).await.as_deref(), Some(&b"to:second"[..]));
    assert_eq!(client.reply(BRIEF).await, None);
    let delivered: Vec<_> = game.received().into_iter().map(|(_, said)| said).collect();
    assert_eq!(delivered, [b"second".to_vec()]);
}

#[tokio::test]
async fn a_reused_source_never_hears_its_predecessors_replies() {
    let (caller_key, host_key) = (key(), key());
    let game = UdpBackend::start(Ipv4Addr::LOCALHOST.into(), b"to:").await;
    let site = Site::new(
        &host_key,
        &[&caller_key],
        vec![service("game", None, Some(game.address), &[])],
    )
    .await;
    let mut caller = Node::with(
        &caller_key,
        Setup {
            timing: PeerTiming {
                checks: QUICK,
                idle: Duration::from_millis(300),
            },
            ..Setup::default()
        },
    );
    caller.join(&site.relay, "a.test", NONE).await;
    let forward = caller.forward_udp(&host_key, "game").await;
    let client = UdpClient::new(forward.address()).await;
    assert_eq!(client.exchange(b"one").await, b"to:one");
    let mut host = site.host;
    let hosted = host.hosted().await;

    // The conversation goes idle and ends. The same source then starts another.
    timeout(STEP, async {
        while forward.conversations() > 0 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the conversation expires");
    assert_eq!(client.exchange(b"two").await, b"to:two");

    // A late reply on the first flow, the link's first stream after CONNECT, goes nowhere.
    let late = host.counters.dropped(FlowDrop::Late) + caller.counters.dropped(FlowDrop::Late);
    hosted.send_as(4, b"stale");
    timeout(STEP, async {
        while caller.counters.dropped(FlowDrop::Late) == late {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the stale reply is dropped and counted");
    assert_eq!(client.reply(BRIEF).await, None);
    let sources: HashSet<_> = game.received().iter().map(|(from, _)| *from).collect();
    assert_eq!(
        sources.len(),
        2,
        "each conversation had its own backend socket"
    );
}

#[tokio::test]
async fn a_received_message_over_1200_bytes_is_dropped_and_counted() {
    let (caller_key, host_key) = (key(), key());
    let game = UdpBackend::start(Ipv4Addr::LOCALHOST.into(), b"").await;
    let site = Site::new(
        &host_key,
        &[&caller_key],
        vec![service("game", None, Some(game.address), &[])],
    )
    .await;
    let caller = site.caller(&caller_key).await;
    let forward = caller.forward_udp(&host_key, "game").await;
    let client = UdpClient::new(forward.address()).await;
    assert_eq!(client.exchange(b"one").await, b"one");
    let link = caller.link(&host_key).await.expect("the link");
    let received = game.received().len();

    // The first flow is the link's first stream after CONNECT. A one-byte flow ID leaves room for
    // a message over 1,200 bytes in a session datagram this side's QUIC still sends.
    link.send_raw(&[&[4][..], &[7; crate::endpoint::peer::MESSAGE + 1]].concat());
    timeout(STEP, async {
        while site.host.counters.dropped(FlowDrop::Oversized) == 0 {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("dropped and counted");
    assert_eq!(game.received().len(), received);
}

#[tokio::test]
async fn forwards_on_ipv6_leave_the_same_ipv4_port_to_others() {
    let (caller_key, host_key) = (key(), key());
    let site = Site::new(&host_key, &[&caller_key], Vec::new()).await;
    let caller = site.caller(&caller_key).await;
    let any_v6 = SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0));
    // Another test can hold the IPv4 port of one try, but not of every try.
    let (mut tcp_free, mut udp_free) = (false, false);
    for _ in 0..10 {
        let tcp = TcpForward::bind(
            any_v6,
            caller.target(&host_key, "ssh"),
            caller.links.clone(),
            caller.counters.clone(),
            caller.descriptors.clone(),
        )
        .await
        .expect("listener");
        tcp_free |=
            std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, tcp.address().port())).is_ok();
        let udp = UdpForward::bind(
            any_v6,
            caller.target(&host_key, "game"),
            caller.links.clone(),
            caller.counters.clone(),
            caller.descriptors.clone(),
        )
        .await
        .expect("socket");
        udp_free |=
            std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, udp.address().port())).is_ok();
        if tcp_free && udp_free {
            return;
        }
    }
    panic!("the IPv4 port is taken too: TCP free {tcp_free}, UDP free {udp_free}");
}

#[tokio::test]
async fn backends_are_dialed_by_name() {
    let (caller_key, host_key) = (key(), key());
    // Both listen on IPv4 alone, whatever order the resolver answers in.
    let tcp = TcpBackend::start(b"tcp:").await;
    let udp = UdpBackend::start(Ipv4Addr::LOCALHOST.into(), b"udp:").await;
    let game = PeerService {
        tcp: Some(format!("localhost:{}", tcp.address.port())),
        udp: Some(format!("localhost:{}", udp.address.port())),
        ..service("game", None, None, &[])
    };
    let site = Site::new(&host_key, &[&caller_key], vec![game]).await;
    let caller = site.caller(&caller_key).await;

    let forward = caller.forward_tcp(&host_key, "game").await;
    let answer = tcp_exchange(forward.address(), b"hello").await;
    assert_eq!(answer.expect("answer"), b"tcp:hello");
    let forward = caller.forward_udp(&host_key, "game").await;
    let client = UdpClient::new(forward.address()).await;
    assert_eq!(client.exchange(b"hello").await, b"udp:hello");
}
