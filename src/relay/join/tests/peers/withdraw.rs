//! An Endpoint withdraws one connection while it calls and hosts on it: nothing new starts, empty
//! links close at once and admitted flows finish, until the graceful deadline cuts them.

use tokio::net::TcpStream;

use super::*;
use crate::OrderlyShutdown;
use crate::endpoint::run_tunnel;
use crate::tunnel::{UnconfirmedDrain, WithdrawalOutcome};

const APP: &str = "app.example.test";

/// A local TCP connection through a Forward to an echoing backend.
struct Echo(TcpStream);

impl Echo {
    async fn connect(forward: &TcpForward) -> Self {
        let mut echo = Self(
            TcpStream::connect(forward.address())
                .await
                .expect("Forward"),
        );
        echo.round(b"first").await;
        echo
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

/// `home` hosts `ssh` for laptop and a Visitor, and calls `db` on laptop, all on one connection.
struct World {
    relay: Harness,
    home: Node,
    laptop: Node,
    home_key: GeneratedEndpointIdentity,
    laptop_key: GeneratedEndpointIdentity,
    _backends: [TcpBackend; 2],
}

/// How home's connection ended.
type Ended = tokio::task::JoinHandle<(Option<WithdrawalOutcome>, Instant)>;

impl World {
    async fn start() -> Self {
        let (home_key, laptop_key) = (key(), key());
        let relay = Harness::new(&[
            tunnel("home", Some(APP), &[&home_key], Some(&[&laptop_key])),
            tunnel("laptop", None, &[&laptop_key], Some(&[&home_key])),
        ]);
        let (ssh, db) = (TcpBackend::echoing().await, TcpBackend::echoing().await);
        let node = |key, services| {
            let timing = PeerTiming::default();
            Node::with(
                key,
                Setup {
                    services,
                    timing,
                    ..Setup::default()
                },
            )
        };
        let mut home = node(
            &home_key,
            vec![service("ssh", Some(ssh.address), None, &[&laptop_key])],
        );
        let mut laptop = node(
            &laptop_key,
            vec![service("db", Some(db.address), None, &[&home_key])],
        );
        home.join(&relay, "relay.example.test", BOTH).await;
        laptop.join(&relay, "relay.example.test", PEER).await;
        Self {
            relay,
            home,
            laptop,
            home_key,
            laptop_key,
            _backends: [ssh, db],
        }
    }

    /// Run home's connection as a process does until `shutdown` ends it.
    fn run_home(&mut self, shutdown: &OrderlyShutdown) -> Ended {
        let (mut peer, guard, hosting) = self.home.joined.pop().expect("joined");
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            let outcome = run_tunnel(&mut peer.tunnel, &shutdown, |_, _| {}).await;
            drop((guard, hosting));
            (outcome.expect("withdrawn"), Instant::now())
        })
    }

    /// Wait until the Relay places nothing more on home's connection.
    async fn placement_sealed(&self) -> Instant {
        let connection = self
            .relay
            .router
            .connections_of(&self.home_key.endpoint_identity)
            .await
            .pop()
            .expect("joined");
        timeout(STEP, async {
            while connection.accepts_peers() || connection.accepts_visitors() {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the Relay seals placement");
        Instant::now()
    }
}

fn graceful(duration: Duration) -> OrderlyShutdown {
    OrderlyShutdown::new(duration, Duration::ZERO)
}

#[tokio::test]
async fn a_withdrawal_closes_empty_links_and_lets_admitted_flows_finish() {
    let mut world = World::start().await;
    let to_ssh = world.laptop.forward_tcp(&world.home_key, "ssh").await;
    let mut admitted = Echo::connect(&to_ssh).await;
    // Home's own call is over, so its link stands empty.
    let empty = world.home.link(&world.laptop_key).await.expect("a link");
    let hosted_empty = world.laptop.hosted().await;
    let busy = world.home.hosted().await;
    assert_eq!((empty.open_flows(), busy.open_flows()), (0, 1));
    let shutdown = graceful(Duration::from_secs(30));
    let ended = world.run_home(&shutdown);

    let started = Instant::now();
    let _ = shutdown.begin_graceful();

    let sealed = world.placement_sealed().await - started;
    // Long before the 60 seconds an empty link may otherwise idle.
    reaches(&empty, Health::Retired, STEP).await;
    reaches(&hosted_empty, Health::Retired, STEP).await;
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(sealed < Duration::from_secs(1), "{sealed:?}");
    // Neither end starts anything new on the connection.
    Echo(TcpStream::connect(to_ssh.address()).await.expect("local"))
        .ends()
        .await;
    assert!(world.home.link(&world.laptop_key).await.is_err());
    assert!(world.relay.visitor_route(APP).await.is_none());

    // The admitted flow goes on for as long as it likes within the grace.
    sleep(Duration::from_millis(500)).await;
    admitted.round(b"still here").await;
    assert_eq!(busy.open_flows(), 1);
    assert!(!ended.is_finished());
    drop(admitted);

    let (outcome, at) = timeout(STEP, ended).await.expect("ends").expect("task");
    assert_eq!(outcome, Some(WithdrawalOutcome::Confirmed));
    assert!(at - started >= Duration::from_millis(500), "after the flow");
    world.relay.settled(1).await;
}

#[tokio::test]
async fn the_graceful_deadline_cuts_what_is_left() {
    let mut world = World::start().await;
    let to_ssh = world.laptop.forward_tcp(&world.home_key, "ssh").await;
    let mut admitted = Echo::connect(&to_ssh).await;
    let shutdown = graceful(Duration::from_millis(600));
    let ended = world.run_home(&shutdown);
    let started = Instant::now();
    let _ = shutdown.begin_graceful();
    sleep(Duration::from_millis(300)).await;
    admitted.round(b"within the grace").await;
    // Asking again starts no new grace.
    let _ = shutdown.begin_graceful();

    admitted.ends().await;

    let (outcome, at) = timeout(STEP, ended).await.expect("ends").expect("task");
    let deadline = WithdrawalOutcome::Unconfirmed(UnconfirmedDrain::Deadline);
    assert_eq!(outcome, Some(deadline));
    let taken = at - started;
    assert!(taken >= Duration::from_millis(600), "{taken:?}");
    assert!(taken < Duration::from_millis(900), "{taken:?}");
}

#[tokio::test]
async fn a_fast_shutdown_ends_a_withdrawal_at_once() {
    let mut world = World::start().await;
    let to_ssh = world.laptop.forward_tcp(&world.home_key, "ssh").await;
    let mut admitted = Echo::connect(&to_ssh).await;
    let shutdown = graceful(Duration::from_secs(30));
    let ended = world.run_home(&shutdown);
    let _ = shutdown.begin_graceful();
    world.placement_sealed().await;
    admitted.round(b"within the grace").await;

    let escalated = Instant::now();
    let _ = shutdown.begin_fast();

    let (outcome, at) = timeout(STEP, ended).await.expect("ends").expect("task");
    let fast = WithdrawalOutcome::Unconfirmed(UnconfirmedDrain::FastShutdown);
    assert_eq!(outcome, Some(fast));
    assert!(at - escalated < Duration::from_secs(1));
    admitted.ends().await;
}

#[tokio::test]
async fn new_flows_move_to_another_relay_once_one_address_withdraws() {
    let mut world = World::start().await;
    let other = Harness::new(&[tunnel(
        "home",
        None,
        &[&world.home_key],
        Some(&[&world.laptop_key]),
    )]);
    let to_ssh = world.laptop.forward_tcp(&world.home_key, "ssh").await;
    Echo::connect(&to_ssh).await;
    let shutdown = graceful(Duration::from_secs(30));
    let ended = world.run_home(&shutdown);
    world.home.join(&other, "other.example.test", PEER).await;
    world.laptop.join(&other, "other.example.test", NONE).await;

    let _ = shutdown.begin_graceful();
    let (outcome, _) = timeout(STEP, ended).await.expect("ends").expect("task");

    assert_eq!(outcome, Some(WithdrawalOutcome::Confirmed));
    Echo::connect(&to_ssh).await;
    assert_eq!(other.router.in_flight_visitor_count(), 2);
}
