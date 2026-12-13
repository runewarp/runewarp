//! An Endpoint withdraws one connection while it calls and hosts on it: nothing new starts, empty
//! links close at once and admitted flows finish, until the graceful deadline cuts them.

use super::path::{Shape, ShapedPath};
use super::*;
use crate::endpoint::run_tunnel;
use crate::tunnel::{UnconfirmedDrain, WithdrawalOutcome};

const APP: &str = "app.example.test";

/// `home` hosts `ssh` for laptop and a Visitor, and calls `db` on laptop, all on one connection.
struct World {
    relay: Harness,
    home: Node,
    laptop: Node,
    home_key: GeneratedEndpointIdentity,
    laptop_key: GeneratedEndpointIdentity,
    _backends: [TcpBackend; 2],
    _paths: Vec<ShapedPath>,
}

/// How home's connection ended.
type Ended = tokio::task::JoinHandle<(Option<WithdrawalOutcome>, Instant)>;

impl World {
    async fn start() -> Self {
        Self::over(None).await
    }

    /// With a shaped path to each Endpoint, whose losses follow the seed.
    async fn over(shape: Option<(Shape, u64)>) -> Self {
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
        let mut paths = Vec::new();
        for (node, offer) in [(&mut home, BOTH), (&mut laptop, PEER)] {
            let Some((shape, seed)) = shape else {
                node.join(&relay, "relay.example.test", offer).await;
                continue;
            };
            let path = ShapedPath::to(relay.address, shape, 2 * seed + paths.len() as u64).await;
            node.join_at(&relay, path.address, "relay.example.test", offer)
                .await;
            carries_links(&node.own_side(&relay)).await;
            let relay_side = relay.relay_side_from(&node.key, path.inside).await;
            carries_links(&relay_side).await;
            paths.push(path);
        }
        Self {
            relay,
            home,
            laptop,
            home_key,
            laptop_key,
            _backends: [ssh, db],
            _paths: paths,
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
    let mut admitted = Echo::open(&to_ssh).await;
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
    Echo::connect(&to_ssh).await.refuses().await;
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
    let mut admitted = Echo::open(&to_ssh).await;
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
    let mut admitted = Echo::open(&to_ssh).await;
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
    Echo::open(&to_ssh).await;
    let shutdown = graceful(Duration::from_secs(30));
    let ended = world.run_home(&shutdown);
    world.home.join(&other, "other.example.test", PEER).await;
    world.laptop.join(&other, "other.example.test", NONE).await;

    let _ = shutdown.begin_graceful();
    let (outcome, _) = timeout(STEP, ended).await.expect("ends").expect("task");

    assert_eq!(outcome, Some(WithdrawalOutcome::Confirmed));
    Echo::open(&to_ssh).await;
    assert_eq!(other.router.in_flight_visitor_count(), 2);
}

/// How often each withdrawal is repeated, and how long its flows stay after it began.
const REPEATS: usize = 20;
const HELD: Duration = Duration::from_millis(500);

/// A long, narrow path that loses 1% at random.
const FAR: Shape = Shape {
    bits_per_second: 20_000_000,
    queue: Duration::from_millis(25),
    delay: Duration::from_millis(25),
    loss_per_thousand: 10,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "eighty withdrawals, about three minutes; run alone with --ignored --nocapture"]
async fn records_when_a_withdrawal_seals_placement_and_when_it_completes() {
    println!(
        "path\tflows\tsealed_ms_p50_p95_max\tempty_link_closed_ms_p50_p95_max\tcompleted_ms_p50_p95_max\tconfirmed"
    );
    for (name, shape) in [("loopback", None), ("far", Some(FAR))] {
        for flows in [0, 8] {
            let mut times: [Vec<Duration>; 3] = Default::default();
            let mut confirmed = 0;
            for run in 0..REPEATS {
                let mut world = World::over(shape.map(|shape| (shape, run as u64))).await;
                let empty = set_up(&world.home, &world.laptop_key).await;
                let to_ssh = world.laptop.forward_tcp(&world.home_key, "ssh").await;
                if flows > 0 {
                    set_up(&world.laptop, &world.home_key).await;
                }
                let mut held = Vec::new();
                for _ in 0..flows {
                    held.push(Echo::open(&to_ssh).await);
                }
                let shutdown = graceful(Duration::from_secs(30));
                let ended = world.run_home(&shutdown);

                let started = Instant::now();
                let _ = shutdown.begin_graceful();
                let (sealed, closed) = tokio::join!(world.placement_sealed(), async {
                    reaches(&empty, Health::Retired, STEP).await;
                    Instant::now()
                });
                times[0].push(sealed - started);
                times[1].push(closed - started);
                // Completion counts from the end of the last flow, or from the start without any.
                let mut last = started;
                if flows > 0 {
                    sleep(HELD.saturating_sub(started.elapsed())).await;
                    last = Instant::now();
                    drop(held);
                }
                let (outcome, at) = timeout(2 * STEP, ended).await.expect("ends").expect("task");
                confirmed += usize::from(outcome == Some(WithdrawalOutcome::Confirmed));
                times[2].push(at - last);
            }
            let [sealed, closed, completed] = times.map(milliseconds);
            println!("{name}\t{flows}\t{sealed}\t{closed}\t{completed}\t{confirmed}/{REPEATS}");
        }
    }
}

/// A link, however many setups the path loses first.
async fn set_up(from: &Node, to: &GeneratedEndpointIdentity) -> Arc<PeerLink> {
    for _ in 0..5 {
        if let Ok(link) = from.link(to).await {
            return link;
        }
    }
    panic!("no link");
}

/// The median, the 95th percentile and the largest of `times`.
fn milliseconds(mut times: Vec<Duration>) -> String {
    times.sort();
    let at = |share: usize| times[(times.len() - 1) * share / 100].as_secs_f64() * 1_000.0;
    format!("{:.1}/{:.1}/{:.1}", at(50), at(95), at(100))
}
