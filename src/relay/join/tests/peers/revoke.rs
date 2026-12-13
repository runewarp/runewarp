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
    assert_eq!(
        pair.laptop
            .counters
            .retired_undersized
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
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
