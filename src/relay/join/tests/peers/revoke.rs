//! Permissions withdrawn while two Endpoints exchange real bytes, call each other and host a
//! Visitor. Each change ends exactly what it no longer allows.

use tokio::net::TcpStream;

use super::*;

const APP: &str = "app.example.test";

/// `home` hosts Visitors on [`APP`] and links for `home_callers`. `laptop` hosts for `home`.
fn policy(
    home: &GeneratedEndpointIdentity,
    laptop: &GeneratedEndpointIdentity,
    home_callers: &[&GeneratedEndpointIdentity],
) -> Vec<(RelayTunnelConfig, PeerPolicy)> {
    vec![
        tunnel("home", Some(APP), &[home], Some(home_callers)),
        tunnel("laptop", None, &[laptop], Some(&[home])),
    ]
}

/// A local TCP connection through a Forward to an echoing backend.
struct Echo(TcpStream);

impl Echo {
    async fn connect(forward: SocketAddr) -> Self {
        Self(TcpStream::connect(forward).await.expect("Forward"))
    }

    /// Send `bytes` and require them back.
    async fn round(&mut self, bytes: &[u8]) {
        self.0.write_all(bytes).await.expect("sent");
        let mut back = vec![0; bytes.len()];
        timeout(STEP, self.0.read_exact(&mut back))
            .await
            .expect("echoed in time")
            .expect("echoed");
        assert_eq!(back, bytes);
    }

    /// Require the connection to end within `within`, without more bytes.
    async fn ends(&mut self, within: Duration) {
        let mut byte = [0; 1];
        match timeout(within, self.0.read(&mut byte)).await {
            Ok(Ok(0) | Err(_)) => {}
            Ok(Ok(_)) => panic!("bytes after the end"),
            Err(_) => panic!("still open"),
        }
    }
}

/// Two Endpoints that call each other through one Relay, with `home` hosting a Visitor too.
struct Pair {
    relay: Harness,
    home: Node,
    laptop: Node,
    home_key: GeneratedEndpointIdentity,
    laptop_key: GeneratedEndpointIdentity,
    ssh: TcpBackend,
    game: TcpBackend,
    db: TcpBackend,
}

impl Pair {
    /// `home` serves `ssh` to laptop alone and `game` to any caller over TCP and `udp`. `laptop`
    /// serves `db` to home.
    async fn start(timing: PeerTiming, udp: Option<SocketAddr>) -> Self {
        let (home_key, laptop_key) = (key(), key());
        let relay = Harness::new(&policy(&home_key, &laptop_key, &[&laptop_key]));
        let (ssh, game, db) = (
            TcpBackend::echoing().await,
            TcpBackend::echoing().await,
            TcpBackend::echoing().await,
        );
        let setup = |services| Setup {
            services,
            timing,
            ..Setup::default()
        };
        let mut home = Node::with(
            &home_key,
            setup(vec![
                service("ssh", Some(ssh.address), None, &[&laptop_key]),
                service("game", Some(game.address), udp, &[]),
            ]),
        );
        let mut laptop = Node::with(
            &laptop_key,
            setup(vec![service("db", Some(db.address), None, &[&home_key])]),
        );
        home.join(&relay, "relay.example.test", BOTH).await;
        laptop.join(&relay, "relay.example.test", PEER).await;
        Self {
            relay,
            home,
            laptop,
            home_key,
            laptop_key,
            ssh,
            game,
            db,
        }
    }

    /// Home's Services as `services` says, for the next flows and the ones open now.
    fn home_serves(&self, services: Vec<PeerService>) {
        self.home.services.replace(services);
    }
}

#[tokio::test]
async fn revoking_a_caller_on_the_relay_ends_its_link_and_leaves_the_other_work() {
    // Production check timing: a link the Relay cut off would take over six seconds to notice
    // on its own, so ending sooner shows the Relay ended it.
    let mut pair = Pair::start(PeerTiming::default(), None).await;
    let to_ssh = pair.laptop.forward_tcp(&pair.home_key, "ssh").await;
    let to_db = pair.home.forward_tcp(&pair.laptop_key, "db").await;
    let mut ssh = Echo::connect(to_ssh.address()).await;
    let mut db = Echo::connect(to_db.address()).await;
    ssh.round(b"ssh before").await;
    db.round(b"db before").await;
    pair.home.visited(&pair.relay, APP, b"Visitor before").await;

    pair.relay
        .replace(&policy(&pair.home_key, &pair.laptop_key, &[]))
        .await;

    ssh.ends(Duration::from_secs(2)).await;
    db.round(b"db after").await;
    pair.home.visited(&pair.relay, APP, b"Visitor after").await;
    assert_eq!(
        pair.laptop.link(&pair.home_key).await.err(),
        Some(LinkError::Refused(LinkRefusal::Unavailable))
    );
    assert_eq!(pair.laptop.counters.retired_undersized(), 0);
    assert_eq!(pair.ssh.accepted(), 1);
    assert_eq!(pair.db.accepted(), 1);
}

#[tokio::test]
async fn revoking_one_service_ends_only_its_flows() {
    let udp = UdpBackend::start(Ipv4Addr::LOCALHOST.into(), b"game:").await;
    let mut pair = Pair::start(PeerTiming::default(), Some(udp.address)).await;
    let to_ssh = pair.laptop.forward_tcp(&pair.home_key, "ssh").await;
    let to_game = pair.laptop.forward_tcp(&pair.home_key, "game").await;
    let to_game_udp = pair.laptop.forward_udp(&pair.home_key, "game").await;
    let to_db = pair.home.forward_tcp(&pair.laptop_key, "db").await;
    let (mut ssh, mut game, mut db) = (
        Echo::connect(to_ssh.address()).await,
        Echo::connect(to_game.address()).await,
        Echo::connect(to_db.address()).await,
    );
    let player = UdpClient::new(to_game_udp.address()).await;
    ssh.round(b"ssh before").await;
    game.round(b"game before").await;
    db.round(b"db before").await;
    assert_eq!(player.exchange(b"ping").await, b"game:ping");
    let link = pair.laptop.link(&pair.home_key).await.expect("one link");

    // Laptop may no longer use ssh. The game stays open to anyone.
    pair.home_serves(vec![
        service("ssh", Some(pair.ssh.address), None, &[&pair.home_key]),
        service("game", Some(pair.game.address), Some(udp.address), &[]),
    ]);

    ssh.ends(STEP).await;
    game.round(b"game after").await;
    assert_eq!(player.exchange(b"pong").await, b"game:pong");
    db.round(b"db after").await;
    pair.home.visited(&pair.relay, APP, b"Visitor after").await;
    assert_eq!(link.health(), Health::Ready, "the link stays");
    let mut again = Echo::connect(to_ssh.address()).await;
    again.ends(STEP).await;
    assert_eq!(pair.ssh.accepted(), 1, "no backend contact once revoked");
    assert_eq!(pair.home.counters.refused(Refusal::Revoked), 1);
    assert_eq!(pair.home.counters.refused(Refusal::Denied), 1);

    // No Service admits laptop any more, so the link closes, and the game with it.
    pair.home_serves(vec![service(
        "ssh",
        Some(pair.ssh.address),
        None,
        &[&pair.home_key],
    )]);
    reaches(&link, Health::Retired, STEP).await;
    game.ends(STEP).await;
    db.round(b"db last").await;
    pair.home.visited(&pair.relay, APP, b"Visitor last").await;
}

#[tokio::test]
async fn a_service_that_moves_backend_keeps_the_flows_it_has() {
    let pair = Pair::start(PeerTiming::default(), None).await;
    let to_ssh = pair.laptop.forward_tcp(&pair.home_key, "ssh").await;
    let mut before = Echo::connect(to_ssh.address()).await;
    before.round(b"old backend").await;
    let moved = TcpBackend::echoing().await;

    pair.home_serves(vec![
        service("ssh", Some(moved.address), None, &[&pair.laptop_key]),
        service("game", Some(pair.game.address), None, &[]),
    ]);

    before.round(b"still the old backend").await;
    let mut after = Echo::connect(to_ssh.address()).await;
    after.round(b"the new backend").await;
    assert_eq!((pair.ssh.accepted(), moved.accepted()), (1, 1));
    assert_eq!(pair.home.counters.refused(Refusal::Revoked), 0);
}

#[tokio::test]
async fn removing_a_transport_ends_only_its_flows() {
    let udp = UdpBackend::start(Ipv4Addr::LOCALHOST.into(), b"game:").await;
    let pair = Pair::start(PeerTiming::default(), Some(udp.address)).await;
    let to_game = pair.laptop.forward_tcp(&pair.home_key, "game").await;
    let to_game_udp = pair.laptop.forward_udp(&pair.home_key, "game").await;
    let mut game = Echo::connect(to_game.address()).await;
    let player = UdpClient::new(to_game_udp.address()).await;
    game.round(b"tcp before").await;
    assert_eq!(player.exchange(b"udp before").await, b"game:udp before");

    pair.home_serves(vec![
        service("ssh", Some(pair.ssh.address), None, &[&pair.laptop_key]),
        service("game", Some(pair.game.address), None, &[]),
    ]);

    timeout(STEP, async {
        while to_game_udp.conversations() != 0 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the UDP flow ends");
    game.round(b"tcp after").await;
    let delivered = udp.received().len();
    player.send(b"udp after").await;
    assert_eq!(player.reply(BRIEF * 2).await, None);
    assert_eq!(
        udp.received().len(),
        delivered,
        "nothing reaches the backend"
    );
    assert_eq!(pair.db.accepted(), 0);
}

/// A backend that leaves a new connection without an answer, with the connections that fill its
/// queue of unaccepted ones. Only Linux does that. macOS resets the connection.
#[cfg(target_os = "linux")]
async fn unanswering() -> (TcpListener, Vec<TcpStream>) {
    let socket = tokio::net::TcpSocket::new_v4().expect("socket");
    socket.bind(localhost()).expect("bound");
    let listener = socket.listen(1).expect("listening");
    let address = listener.local_addr().expect("address");
    let mut queued = Vec::new();
    // Loopback answers at once while there is room, so a whole second without one is a full queue.
    let full = Duration::from_secs(1);
    while let Ok(connected) = timeout(full, TcpStream::connect(address)).await {
        queued.push(connected.expect("queued"));
    }
    (listener, queued)
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn revoking_a_service_ends_a_flow_still_waiting_for_its_backend() {
    let pair = Pair::start(PeerTiming::default(), None).await;
    let (backend, queued) = unanswering().await;
    let serving = |callers: &[&GeneratedEndpointIdentity]| {
        let address = backend.local_addr().expect("address");
        pair.home_serves(vec![
            service("ssh", Some(address), None, callers),
            service("game", Some(pair.game.address), None, &[]),
        ]);
    };
    serving(&[&pair.laptop_key]);
    let to_ssh = pair.laptop.forward_tcp(&pair.home_key, "ssh").await;
    let to_game = pair.laptop.forward_tcp(&pair.home_key, "game").await;
    let mut game = Echo::connect(to_game.address()).await;
    game.round(b"game before").await;
    let descriptors = pair.home.descriptors.available_permits();
    let mut waiting = Echo::connect(to_ssh.address()).await;
    waiting.0.write_all(b"secret").await.expect("sent");
    // Home takes a descriptor once it authorized the flow, in the same step as it dials.
    timeout(STEP, async {
        while pair.home.descriptors.available_permits() == descriptors {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("home dials the backend");

    serving(&[&pair.home_key]);

    // Well before the five seconds a backend has to answer.
    waiting.ends(Duration::from_secs(1)).await;
    assert_eq!(pair.home.counters.refused(Refusal::Revoked), 1);
    assert_eq!(pair.home.descriptors.available_permits(), descriptors);
    game.round(b"game after").await;
    let mut again = Echo::connect(to_game.address()).await;
    again.round(b"another game").await;
    // With room again, the backend finds only the connections that filled its queue.
    let filled = queued.len();
    drop(queued);
    let mut accepted = 0;
    while let Ok(connection) = timeout(BRIEF, backend.accept()).await {
        let mut received = Vec::new();
        let (mut connection, _) = connection.expect("accepted");
        let _ = connection.read_to_end(&mut received).await;
        assert_eq!(received, b"");
        accepted += 1;
    }
    assert_eq!(accepted, filled);
}

#[tokio::test]
async fn racing_tcp_and_udp_flows_with_caller_withdrawal_and_immediate_regrant() {
    let (home_key, laptop_key, friend_key) = (key(), key(), key());
    let relay = Harness::new(&policy(&home_key, &laptop_key, &[&laptop_key, &friend_key]));

    let ssh_tcp = TcpBackend::echoing().await;
    let game_tcp = TcpBackend::echoing().await;
    let game_udp = UdpBackend::start(Ipv4Addr::LOCALHOST.into(), b"game:").await;
    let secret_tcp = TcpBackend::echoing().await;
    let secret_udp = UdpBackend::start(Ipv4Addr::LOCALHOST.into(), b"secret:").await;
    let db_tcp = TcpBackend::echoing().await;
    let db_udp = UdpBackend::start(Ipv4Addr::LOCALHOST.into(), b"db:").await;

    let setup = |services| Setup {
        services,
        timing: PeerTiming::default(),
        ..Setup::default()
    };
    let mut home = Node::with(
        &home_key,
        setup(vec![
            service(
                "ssh",
                Some(ssh_tcp.address),
                None,
                &[&laptop_key, &friend_key],
            ),
            service(
                "game",
                Some(game_tcp.address),
                Some(game_udp.address),
                &[&laptop_key, &friend_key],
            ),
            // Permitted for friend, denied to laptop by Service allow-peers.
            service(
                "secret",
                Some(secret_tcp.address),
                Some(secret_udp.address),
                &[&friend_key],
            ),
        ]),
    );
    let mut laptop = Node::with(
        &laptop_key,
        setup(vec![service(
            "db",
            Some(db_tcp.address),
            Some(db_udp.address),
            &[&home_key],
        )]),
    );
    let mut friend = Node::with(&friend_key, setup(vec![]));

    home.join(&relay, "relay.example.test", BOTH).await;
    laptop.join(&relay, "relay.example.test", PEER).await;
    friend.join(&relay, "relay.example.test", NONE).await;

    let laptop_ssh_fwd = laptop.forward_tcp(&home_key, "ssh").await;
    let laptop_game_tcp_fwd = laptop.forward_tcp(&home_key, "game").await;
    let laptop_game_udp_fwd = laptop.forward_udp(&home_key, "game").await;
    let laptop_secret_tcp_fwd = laptop.forward_tcp(&home_key, "secret").await;
    let laptop_secret_udp_fwd = laptop.forward_udp(&home_key, "secret").await;

    let friend_ssh_fwd = friend.forward_tcp(&home_key, "ssh").await;
    let friend_secret_tcp_fwd = friend.forward_tcp(&home_key, "secret").await;
    let friend_secret_udp_fwd = friend.forward_udp(&home_key, "secret").await;

    let reverse_db_tcp_fwd = home.forward_tcp(&laptop_key, "db").await;
    let reverse_db_udp_fwd = home.forward_udp(&laptop_key, "db").await;

    // Establish permitted Flows for laptop, friend, reverse direction, and Visitor.
    let mut laptop_ssh = Echo::connect(laptop_ssh_fwd.address()).await;
    let mut laptop_game_tcp = Echo::connect(laptop_game_tcp_fwd.address()).await;
    let laptop_game_udp = UdpClient::new(laptop_game_udp_fwd.address()).await;
    laptop_ssh.round(b"laptop ssh before").await;
    laptop_game_tcp.round(b"laptop game before").await;
    assert_eq!(laptop_game_udp.exchange(b"ping").await, b"game:ping");

    let laptop_caller_link = laptop.link(&home_key).await.expect("laptop link");
    let laptop_hosted_link = home.hosted().await;

    // Verify Service allow-peers denies laptop -> secret even while laptop has a Caller grant.
    let mut denied_tcp = Echo::connect(laptop_secret_tcp_fwd.address()).await;
    denied_tcp.ends(STEP).await;
    let denied_udp = UdpClient::new(laptop_secret_udp_fwd.address()).await;
    denied_udp.send(b"nope").await;
    assert_eq!(denied_udp.reply(BRIEF * 2).await, None);
    assert_eq!(secret_tcp.accepted(), 0);
    assert_eq!(secret_udp.received().len(), 0);

    // Friend on the same host reaches both ssh and secret (TCP + UDP).
    let mut friend_ssh = Echo::connect(friend_ssh_fwd.address()).await;
    let mut friend_secret_tcp = Echo::connect(friend_secret_tcp_fwd.address()).await;
    let friend_secret_udp = UdpClient::new(friend_secret_udp_fwd.address()).await;
    friend_ssh.round(b"friend ssh before").await;
    friend_secret_tcp.round(b"friend secret before").await;
    assert_eq!(
        friend_secret_udp.exchange(b"friend-u").await,
        b"secret:friend-u"
    );
    let _friend_hosted_link = home.hosted().await;

    // Reverse direction home -> laptop/db (TCP + UDP) and Visitor on home.
    let mut reverse_db_tcp = Echo::connect(reverse_db_tcp_fwd.address()).await;
    let reverse_db_udp = UdpClient::new(reverse_db_udp_fwd.address()).await;
    reverse_db_tcp.round(b"db before").await;
    assert_eq!(reverse_db_udp.exchange(b"db-u").await, b"db:db-u");
    home.visited(&relay, APP, b"Visitor before").await;

    // Race new TCP and fresh UDP Flow opens from laptop against withdrawing laptop's Caller grant
    // on home. Use bounded readiness channels so both racers have started fresh Flow attempts
    // before withdrawal begins, and a racer panic cannot hang the test.
    let ssh_addr = laptop_ssh_fwd.address();
    let game_udp_addr = laptop_game_udp_fwd.address();
    let (tcp_ready_tx, tcp_ready_rx) = tokio::sync::oneshot::channel();
    let (udp_ready_tx, udp_ready_rx) = tokio::sync::oneshot::channel();
    let keep_racing = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let tcp_racer = tokio::spawn({
        let keep_racing = keep_racing.clone();
        async move {
            let mut sockets = Vec::new();
            let mut first = TcpStream::connect(ssh_addr).await.expect("raced tcp");
            let _ = first.write_all(b"race-open").await;
            sockets.push(Echo(first));
            let _ = tcp_ready_tx.send(());
            while (keep_racing.load(std::sync::atomic::Ordering::Relaxed) || sockets.len() < 2)
                && sockets.len() < 12
            {
                if let Ok(mut stream) = TcpStream::connect(ssh_addr).await {
                    let _ = stream.write_all(b"race").await;
                    sockets.push(Echo(stream));
                }
                sleep(Duration::from_millis(2)).await;
            }
            sockets
        }
    });
    let udp_racer = tokio::spawn({
        let keep_racing = keep_racing.clone();
        async move {
            // Fresh UDP source port opens a brand new UDP Flow conversation.
            let mut clients = Vec::new();
            let first = UdpClient::new(game_udp_addr).await;
            first.send(b"race-udp-open").await;
            clients.push(first);
            let _ = udp_ready_tx.send(());
            while (keep_racing.load(std::sync::atomic::Ordering::Relaxed) || clients.len() < 2)
                && clients.len() < 8
            {
                let fresh = UdpClient::new(game_udp_addr).await;
                fresh.send(b"race-udp-fresh").await;
                clients.push(fresh);
                sleep(Duration::from_millis(2)).await;
            }
            clients
        }
    });

    timeout(STEP, tcp_ready_rx)
        .await
        .expect("tcp racer starts in time")
        .expect("tcp racer did not panic");
    timeout(STEP, udp_ready_rx)
        .await
        .expect("udp racer starts in time")
        .expect("udp racer did not panic");
    relay
        .replace(&policy(&home_key, &laptop_key, &[&friend_key]))
        .await;
    keep_racing.store(false, std::sync::atomic::Ordering::Relaxed);

    // Both endpoints retire laptop's link promptly and end established TCP and UDP forwarding.
    reaches(&laptop_caller_link, Health::Retired, Duration::from_secs(2)).await;
    reaches(&laptop_hosted_link, Health::Retired, Duration::from_secs(2)).await;
    laptop_ssh.ends(Duration::from_secs(2)).await;
    laptop_game_tcp.ends(Duration::from_secs(2)).await;
    timeout(Duration::from_secs(2), async {
        while laptop_game_udp_fwd.conversations() != 0 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("laptop UDP conversation ends");

    let mut raced_sockets = tcp_racer.await.expect("tcp racer");
    let raced_udp_clients = udp_racer.await.expect("udp racer");
    assert!(
        raced_sockets.len() >= 2,
        "TCP racer opened new Flows before and during withdrawal"
    );
    assert!(
        raced_udp_clients.len() >= 2,
        "UDP racer opened fresh UDP conversations before and during withdrawal"
    );
    for sock in &mut raced_sockets {
        // Every raced TCP socket must close promptly (draining at most pre-withdrawal bytes).
        timeout(Duration::from_secs(2), async {
            let mut buf = [0u8; 64];
            loop {
                match sock.0.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        })
        .await
        .expect("raced TCP socket closes after withdrawal");
    }

    // After withdrawal, new TCP and UDP Flows (including from every raced UDP client) cannot reach
    // home's backends.
    let ssh_after_withdraw = ssh_tcp.accepted();
    let game_udp_after_withdraw = game_udp.received().len();
    let mut blocked_ssh = Echo::connect(laptop_ssh_fwd.address()).await;
    blocked_ssh.ends(Duration::from_secs(2)).await;
    for raced_udp_client in &raced_udp_clients {
        raced_udp_client.send(b"after-withdraw-raced").await;
        while let Some(reply) = raced_udp_client.reply(BRIEF * 2).await {
            assert_ne!(
                reply, b"game:after-withdraw-raced",
                "post-withdrawal probe must never be answered"
            );
        }
    }
    let blocked_udp = UdpClient::new(laptop_game_udp_fwd.address()).await;
    blocked_udp.send(b"after-withdraw").await;
    assert_eq!(blocked_udp.reply(BRIEF * 2).await, None);
    assert_eq!(ssh_tcp.accepted(), ssh_after_withdraw);
    assert_eq!(game_udp.received().len(), game_udp_after_withdraw);
    assert_eq!(
        laptop.link(&home_key).await.err(),
        Some(LinkError::Refused(LinkRefusal::Unavailable))
    );

    // Other caller on the same host, reverse direction, and Visitor all keep working.
    friend_ssh.round(b"friend ssh after").await;
    friend_secret_tcp.round(b"friend secret after").await;
    assert_eq!(
        friend_secret_udp.exchange(b"friend-u2").await,
        b"secret:friend-u2"
    );
    reverse_db_tcp.round(b"db after").await;
    assert_eq!(reverse_db_udp.exchange(b"db-u2").await, b"db:db-u2");
    home.visited(&relay, APP, b"Visitor after").await;

    // Reapply the identical Caller grant, establish a new link, then immediately withdraw and
    // reapply back-to-back without waiting for the old link to settle first.
    relay
        .replace(&policy(&home_key, &laptop_key, &[&laptop_key, &friend_key]))
        .await;
    let mut laptop_ssh_new = Echo::connect(laptop_ssh_fwd.address()).await;
    laptop_ssh_new.round(b"laptop ssh regranted").await;
    let laptop_game_udp_new = UdpClient::new(laptop_game_udp_fwd.address()).await;
    assert_eq!(
        laptop_game_udp_new.exchange(b"regranted-u").await,
        b"game:regranted-u"
    );
    let regranted_caller_link = laptop.link(&home_key).await.expect("regranted link");
    let regranted_hosted_link = home.hosted().await;

    // Back-to-back withdraw + immediate identical regrant: old link and Flows still retire.
    relay
        .replace(&policy(&home_key, &laptop_key, &[&friend_key]))
        .await;
    relay
        .replace(&policy(&home_key, &laptop_key, &[&laptop_key, &friend_key]))
        .await;
    reaches(
        &regranted_caller_link,
        Health::Retired,
        Duration::from_secs(2),
    )
    .await;
    reaches(
        &regranted_hosted_link,
        Health::Retired,
        Duration::from_secs(2),
    )
    .await;
    laptop_ssh_new.ends(Duration::from_secs(2)).await;

    // Fresh Flows work on a new link, while Service allow-peers still denies laptop -> secret.
    let mut laptop_ssh_final = Echo::connect(laptop_ssh_fwd.address()).await;
    laptop_ssh_final.round(b"laptop ssh final").await;
    let mut still_denied_tcp = Echo::connect(laptop_secret_tcp_fwd.address()).await;
    still_denied_tcp.ends(STEP).await;
    assert_eq!(
        secret_tcp.accepted(),
        1,
        "only friend ever reached secret_tcp"
    );
}
