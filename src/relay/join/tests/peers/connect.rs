//! One-shot calls through several assigned Relay addresses, beside a daemon under the same key.

use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use serde_json::json;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::{sleep_until, timeout_at};

use super::*;
use crate::endpoint::connect::{Call, CallError, CallRelays, Dial, Joined, call};
use crate::endpoint::peer::{REFUSED, Selected};
use crate::tunnel::{LINK_PACKET, LinkRefusal};

/// How each address behaves for the call.
enum Behind {
    Relay(usize),
    /// A Relay that takes this long to find out that its way to the caller carries link packets, or
    /// never does.
    Unsure(usize, Option<Duration>),
    /// Nothing listens: the dial fails at once.
    Refused,
    /// Packets vanish: the dial waits for its deadline.
    Silent,
}

/// Three Relays, a home Endpoint serving `ssh` on each, and the one-shot caller's dials.
struct World {
    relays: Vec<Harness>,
    home: GeneratedEndpointIdentity,
    laptop: GeneratedEndpointIdentity,
    ssh: TcpBackend,
    hosts: Vec<Node>,
}

impl World {
    /// `home` hosts on the Relays at `hosted` only.
    async fn start(hosted: &[usize]) -> Self {
        let (home, laptop) = (key(), key());
        let relays: Vec<Harness> = (0..3)
            .map(|_| {
                Harness::new(&[
                    tunnel("home", None, &[&home], Some(&[&laptop])),
                    tunnel("laptop", None, &[&laptop], Some(&[&home])),
                ])
            })
            .collect();
        let ssh = TcpBackend::echoing().await;
        let mut host = Node::new(
            &home,
            vec![service("ssh", Some(ssh.address), None, &[&laptop])],
        );
        for index in hosted {
            host.join(&relays[*index], &format!("r{index}.test"), PEER)
                .await;
        }
        Self {
            relays,
            home,
            laptop,
            ssh,
            hosts: vec![host],
        }
    }

    fn pin(&self) -> watch::Receiver<Selected> {
        watch::channel(Selected::Key(self.home.endpoint_identity.clone())).1
    }

    fn caller(&self) -> Arc<PeerAuthenticator> {
        Arc::new(PeerAuthenticator::caller(
            SharedEndpoint::new(credentials(&self.laptop), LinkTransport::default())
                .expect("endpoint"),
            PeerTiming {
                checks: QUICK,
                ..PeerTiming::default()
            },
            Arc::new(PeerCounters::default()),
        ))
    }
}

/// Dials the World's Relays as the laptop key, counting dials and connections held at once.
struct Dialer<'a> {
    world: &'a World,
    behind: Vec<(RelayAddress, Behind)>,
    /// Each address dialed, with how many of this caller's connections were open then.
    dials: StdMutex<Vec<(RelayAddress, usize)>>,
    open: Arc<AtomicUsize>,
    most_open: Arc<AtomicUsize>,
}

impl<'a> Dialer<'a> {
    fn new(world: &'a World, behind: Vec<(&str, Behind)>) -> Self {
        Self {
            world,
            behind: behind
                .into_iter()
                .map(|(name, behind)| (address(name), behind))
                .collect(),
            dials: StdMutex::default(),
            open: Arc::default(),
            most_open: Arc::default(),
        }
    }

    fn dials(&self) -> Vec<String> {
        let dials = self.dials.lock().expect("dials");
        dials
            .iter()
            .map(|(address, _)| address.hostname().as_str().to_owned())
            .collect()
    }

    fn open_at_dials(&self) -> Vec<usize> {
        let dials = self.dials.lock().expect("dials");
        dials.iter().map(|(_, open)| *open).collect()
    }
}

/// Closes its connection when dropped.
struct Held {
    peer: Peer,
    open: Arc<AtomicUsize>,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.peer.tunnel.close();
        self.peer._quic.close(0_u8.into(), b"");
        self.open.fetch_sub(1, SeqCst);
    }
}

impl Dial for Dialer<'_> {
    async fn dial(&self, address: &RelayAddress, deadline: Instant) -> Option<Joined> {
        let open = self.open.load(SeqCst);
        self.dials
            .lock()
            .expect("dials")
            .push((address.clone(), open));
        let (_, behind) = self.behind.iter().find(|(known, _)| known == address)?;
        let relay = match behind {
            Behind::Relay(index) | Behind::Unsure(index, _) => &self.world.relays[*index],
            Behind::Refused => return None,
            Behind::Silent => {
                sleep_until(deadline).await;
                return None;
            }
        };
        let peer = timeout_at(deadline, relay.try_join(&self.world.laptop, NONE))
            .await
            .ok()?
            .ok()?;
        if let Behind::Unsure(_, finds_out) = behind {
            let side = relay.relay_side(&self.world.laptop, &peer._quic).await;
            side.limit_packets(LINK_PACKET - 1);
            if let Some(after) = *finds_out {
                tokio::spawn(async move {
                    sleep(after).await;
                    side.limit_packets(usize::MAX);
                });
            }
        }
        let open = self.open.fetch_add(1, SeqCst) + 1;
        self.most_open.fetch_max(open, SeqCst);
        let (generation, contexts) = (peer.tunnel.relay_generation(), peer.tunnel.contexts());
        let held = Held {
            peer,
            open: self.open.clone(),
        };
        Some(Joined::new(generation, contexts, Box::new(held)))
    }
}

/// Run `call` and its stdio flow: send `request`, half-close and read the answer.
pub(super) async fn talk(call: Call, request: &[u8]) -> Vec<u8> {
    let listener = TcpListener::bind(localhost())
        .await
        .expect("stdio stand-in");
    let mut stdio = TcpStream::connect(listener.local_addr().expect("address"))
        .await
        .expect("connect");
    let (inner, _) = listener.accept().await.expect("accept");
    let (reader, writer) = inner.into_split();
    let proxying = tokio::spawn(call.proxy(reader, writer));
    stdio.write_all(request).await.expect("sent");
    stdio.shutdown().await.expect("half-closed");
    let mut answer = Vec::new();
    timeout(STEP, stdio.read_to_end(&mut answer))
        .await
        .expect("answered")
        .expect("read");
    proxying
        .await
        .expect("proxy")
        .expect("the flow ends cleanly");
    answer
}

fn assigned(names: &[&str]) -> Arc<CallRelays> {
    CallRelays::new(names.iter().map(|name| address(name)).collect())
}

fn empty() -> serde_json::Value {
    json!({"joined": [], "visitor": [], "peer": []})
}

#[tokio::test]
async fn a_call_dials_the_first_address_that_works_and_stops() {
    let world = World::start(&[1, 2]).await;
    let dialer = Dialer::new(
        &world,
        vec![
            ("c.test", Behind::Refused),
            ("a.test", Behind::Relay(1)),
            ("b.test", Behind::Relay(2)),
        ],
    );
    let report = assigned(&["c.test", "a.test", "b.test"]);

    let opened = call(report.clone(), world.pin(), "ssh", &dialer, world.caller())
        .await
        .expect("a flow");

    assert_eq!(dialer.dials(), ["c.test", "a.test"], "in the given order");
    assert_eq!(*opened.address(), address("a.test"));
    let generation = world.relays[1].generation.to_string();
    assert_eq!(
        report.reported(),
        json!({
            "a.test:443": {"joined": [generation], "visitor": [], "peer": []},
            "b.test:443": empty(),
            "c.test:443": empty(),
        })
    );
    assert_eq!(talk(opened, b"one flow").await, b"one flow");
    assert_eq!(dialer.most_open.load(SeqCst), 1);
    assert_eq!(dialer.open.load(SeqCst), 0, "closed with its flow");
    assert_eq!(
        report.reported(),
        json!({"a.test:443": empty(), "b.test:443": empty(), "c.test:443": empty()})
    );
    assert_eq!(world.ssh.accepted(), 1);
}

#[tokio::test]
async fn no_address_or_none_that_works_ends_the_call_at_once() {
    let world = World::start(&[1]).await;
    let none = Dialer::new(&world, Vec::new());
    let started = Instant::now();
    let failed = call(assigned(&[]), world.pin(), "ssh", &none, world.caller()).await;
    assert_eq!(failed.err(), Some(CallError::Exhausted(None)));
    assert!(none.dials().is_empty());

    let refusing = Dialer::new(
        &world,
        vec![("b.test", Behind::Refused), ("a.test", Behind::Refused)],
    );
    let report = assigned(&["b.test", "a.test"]);
    let failed = call(
        report.clone(),
        world.pin(),
        "ssh",
        &refusing,
        world.caller(),
    )
    .await;
    assert_eq!(failed.err(), Some(CallError::Exhausted(None)));
    assert_eq!(
        refusing.dials(),
        ["b.test", "a.test"],
        "each once, in order"
    );
    assert!(started.elapsed() < BRIEF, "no wait for the budget");
    assert_eq!(
        report.reported(),
        json!({"a.test:443": empty(), "b.test:443": empty()})
    );
}

#[tokio::test]
async fn a_failed_link_closes_its_connection_before_the_next_address() {
    // Home is not on the first Relay, so the link there is unavailable.
    let world = World::start(&[2]).await;
    let dialer = Dialer::new(
        &world,
        vec![("a.test", Behind::Relay(1)), ("b.test", Behind::Relay(2))],
    );

    let opened = call(
        assigned(&["a.test", "b.test"]),
        world.pin(),
        "ssh",
        &dialer,
        world.caller(),
    )
    .await
    .expect("a flow");

    assert_eq!(dialer.dials(), ["a.test", "b.test"]);
    assert_eq!(dialer.open_at_dials(), [0, 0], "never two at once");
    world.relays[1].settled(0).await;
    assert_eq!(talk(opened, b"fallback").await, b"fallback");
}

#[tokio::test]
async fn an_exhausted_call_names_the_most_telling_reason() {
    // Both Relays answer, and home is on neither.
    let world = World::start(&[]).await;
    let dialer = Dialer::new(
        &world,
        vec![
            ("a.test", Behind::Relay(1)),
            ("b.test", Behind::Relay(2)),
            ("c.test", Behind::Refused),
        ],
    );
    let failed = call(
        assigned(&["a.test", "b.test", "c.test"]),
        world.pin(),
        "ssh",
        &dialer,
        world.caller(),
    )
    .await;
    assert_eq!(
        failed.err(),
        Some(CallError::Exhausted(Some(LinkRefusal::Unavailable)))
    );
    assert_eq!(dialer.dials(), ["a.test", "b.test", "c.test"]);
}

/// Each side of a fresh connection finds out on its own which packets its direction carries.
#[tokio::test]
async fn a_call_waits_for_the_relay_to_find_the_path_size_too() {
    let world = World::start(&[1]).await;
    let found_late = Behind::Unsure(1, Some(Duration::from_millis(400)));
    let dialer = Dialer::new(&world, vec![("a.test", found_late)]);
    let opened = call(
        assigned(&["a.test"]),
        world.pin(),
        "ssh",
        &dialer,
        world.caller(),
    )
    .await
    .expect("a flow");
    assert_eq!(talk(opened, b"patience").await, b"patience");

    // A path that really is too small still says so, and still leaves the next address its half.
    let dialer = Dialer::new(
        &world,
        vec![
            ("a.test", Behind::Unsure(1, None)),
            ("b.test", Behind::Refused),
        ],
    );
    let failed = call(
        assigned(&["a.test", "b.test"]),
        world.pin(),
        "ssh",
        &dialer,
        world.caller(),
    )
    .await;
    assert_eq!(
        failed.err(),
        Some(CallError::Exhausted(Some(LinkRefusal::TooSmall)))
    );
    assert_eq!(dialer.dials(), ["a.test", "b.test"]);
}

/// Once the Relay knows the path size, what it refuses for next is the reason that stands.
#[tokio::test]
async fn a_path_size_found_late_never_hides_the_real_reason() {
    let mut world = World::start(&[1]).await;
    let mut home = world.hosts.remove(0);
    let found_late = Behind::Unsure(1, Some(Duration::from_millis(400)));
    let dialer = Dialer::new(&world, vec![("a.test", found_late)]);
    let report = assigned(&["a.test"]);
    let failed = call(report, world.pin(), "ssh", &dialer, world.caller());
    let (failed, ()) = tokio::join!(failed, async {
        // Home leaves while the Relay still looks for the size.
        while dialer.open.load(SeqCst) == 0 {
            sleep(Duration::from_millis(1)).await;
        }
        sleep(Duration::from_millis(200)).await;
        home.leave(&world.relays[1]);
    });
    assert_eq!(
        failed.err(),
        Some(CallError::Exhausted(Some(LinkRefusal::Unavailable)))
    );
}

#[tokio::test]
async fn an_attempt_with_another_address_after_it_gets_half_the_budget() {
    let world = World::start(&[1]).await;
    let dialer = Dialer::new(
        &world,
        vec![("a.test", Behind::Silent), ("b.test", Behind::Relay(1))],
    );
    let started = Instant::now();

    let opened = call(
        assigned(&["a.test", "b.test"]),
        world.pin(),
        "ssh",
        &dialer,
        world.caller(),
    )
    .await
    .expect("a flow");

    let taken = started.elapsed();
    assert!(taken >= LINK_SETUP_BUDGET / 2, "{taken:?}");
    assert!(taken < LINK_SETUP_BUDGET, "{taken:?}");
    assert_eq!(dialer.dials(), ["a.test", "b.test"]);
    drop(opened);

    // Alone, the silent address takes the whole budget, which ends the call.
    let alone = Dialer::new(&world, vec![("a.test", Behind::Silent)]);
    let started = Instant::now();
    let failed = call(
        assigned(&["a.test"]),
        world.pin(),
        "ssh",
        &alone,
        world.caller(),
    )
    .await;
    assert_eq!(failed.err(), Some(CallError::Exhausted(None)));
    let taken = started.elapsed();
    assert!(
        taken >= LINK_SETUP_BUDGET && taken < LINK_SETUP_BUDGET + BRIEF,
        "{taken:?}"
    );
}

#[tokio::test]
async fn an_address_removed_mid_attempt_is_abandoned_and_a_removed_one_skipped() {
    let world = World::start(&[1]).await;
    let dialer = Dialer::new(
        &world,
        vec![
            ("a.test", Behind::Silent),
            ("gone.test", Behind::Relay(1)),
            ("b.test", Behind::Relay(1)),
        ],
    );
    let relays = assigned(&["a.test", "gone.test", "b.test"]);
    let started = Instant::now();
    let removal = async {
        sleep(Duration::from_millis(200)).await;
        relays.assign(vec![address("b.test"), address("new.test")]);
    };

    let (opened, ()) = tokio::join!(
        call(relays.clone(), world.pin(), "ssh", &dialer, world.caller(),),
        removal
    );

    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(dialer.dials(), ["a.test", "b.test"]);
    let opened = opened.expect("a flow");
    let generation = world.relays[1].generation.to_string();
    assert_eq!(
        relays.reported(),
        json!({
            "b.test:443": {"joined": [generation], "visitor": [], "peer": []},
            "new.test:443": empty(),
        }),
        "the report follows the assignment"
    );
    assert_eq!(talk(opened, b"after removal").await, b"after removal");
}

#[tokio::test]
async fn a_changed_pin_ends_the_call_without_another_dial() {
    let world = World::start(&[1]).await;
    let dialer = Dialer::new(
        &world,
        vec![("a.test", Behind::Silent), ("b.test", Behind::Relay(1))],
    );
    let (pin, pinned) = watch::channel(Selected::Key(world.home.endpoint_identity.clone()));
    let change = async {
        sleep(Duration::from_millis(200)).await;
        pin.send_replace(Selected::Unresolved);
    };

    let (changed, ()) = tokio::join!(
        call(
            assigned(&["a.test", "b.test"]),
            pinned,
            "ssh",
            &dialer,
            world.caller(),
        ),
        change
    );

    assert_eq!(changed.err(), Some(CallError::PinChanged));
    assert_eq!(dialer.dials(), ["a.test"]);
}

#[tokio::test]
async fn another_key_answering_ends_the_call_without_another_dial() {
    let mut world = World::start(&[1]).await;
    let mut impostor = Node::with(
        &world.home,
        Setup {
            services: vec![service("ssh", Some(world.ssh.address), None, &[])],
            inner: Some(key()),
            ..Setup::default()
        },
    );
    impostor.join(&world.relays[0], "r0.test", PEER).await;
    world.hosts.push(impostor);
    let dialer = Dialer::new(
        &world,
        vec![("x.test", Behind::Relay(0)), ("b.test", Behind::Relay(1))],
    );

    let mismatched = call(
        assigned(&["x.test", "b.test"]),
        world.pin(),
        "ssh",
        &dialer,
        world.caller(),
    )
    .await;

    assert_eq!(mismatched.err(), Some(CallError::Mismatch));
    assert_eq!(dialer.dials(), ["x.test"]);
}

#[tokio::test]
async fn a_refused_service_is_never_tried_elsewhere() {
    let world = World::start(&[1, 2]).await;
    let dialer = Dialer::new(
        &world,
        vec![("a.test", Behind::Relay(1)), ("b.test", Behind::Relay(2))],
    );

    let opened = call(
        assigned(&["a.test", "b.test"]),
        world.pin(),
        "nope",
        &dialer,
        world.caller(),
    )
    .await
    .expect("the flow left before any answer");

    assert_eq!(dialer.dials(), ["a.test"]);
    assert_eq!(opened.reset_code().await, Some(REFUSED));
}

#[tokio::test]
async fn a_call_that_began_to_open_its_flow_is_never_tried_elsewhere() {
    let mut world = World::start(&[2]).await;
    // Home on this Relay gives the link's session its stream and no flow another.
    let mut stuck = Node::with(
        &world.home,
        Setup {
            services: vec![service("ssh", Some(world.ssh.address), None, &[])],
            transport: LinkTransport {
                caller_streams: 1,
                ..LinkTransport::default()
            },
            ..Setup::default()
        },
    );
    stuck.join(&world.relays[1], "r1.test", PEER).await;
    world.hosts.push(stuck);
    let dialer = Dialer::new(
        &world,
        vec![("a.test", Behind::Relay(1)), ("b.test", Behind::Relay(2))],
    );
    let relays = assigned(&["a.test", "b.test"]);
    let removal = async {
        // The link is ready by then.
        sleep(Duration::from_secs(1)).await;
        relays.assign(vec![address("b.test")]);
    };
    let started = Instant::now();

    let (opened, ()) = tokio::join!(
        timeout(
            2 * LINK_SETUP_BUDGET,
            call(relays.clone(), world.pin(), "ssh", &dialer, world.caller()),
        ),
        removal
    );

    let outcome = opened.expect("within the one budget");
    assert_eq!(
        outcome.err(),
        Some(CallError::Exhausted(Some(LinkRefusal::Timeout)))
    );
    assert!(started.elapsed() < LINK_SETUP_BUDGET + BRIEF);
    assert_eq!(dialer.dials(), ["a.test"]);
    assert_eq!(world.ssh.accepted(), 0);
}

#[tokio::test]
async fn a_call_beside_a_daemon_under_the_same_key_leaves_its_coverage_alone() {
    let world = World::start(&[0, 1, 2]).await;
    let db = TcpBackend::echoing().await;
    let mut daemon = Node::new(
        &world.laptop,
        vec![service("db", Some(db.address), None, &[&world.home])],
    );
    for (index, relay) in world.relays.iter().enumerate() {
        daemon.join(relay, &format!("r{index}.test"), PEER).await;
    }
    let coverage = daemon.relays.reported();
    let dialer = Dialer::new(
        &world,
        vec![("r1.test", Behind::Relay(1)), ("r2.test", Behind::Relay(2))],
    );

    let opened = call(
        assigned(&["r1.test", "r2.test"]),
        world.pin(),
        "ssh",
        &dialer,
        world.caller(),
    )
    .await
    .expect("a flow");
    let laptop = &world.laptop.endpoint_identity;
    assert_eq!(world.relays[1].router.connections_of(laptop).await.len(), 2);
    assert_eq!(talk(opened, b"one-shot").await, b"one-shot");

    world.relays[1].settled(2).await;
    assert_eq!(world.relays[1].router.connections_of(laptop).await.len(), 1);
    assert_eq!(daemon.relays.reported(), coverage);
    // Home still reaches the daemon's own Service.
    let to_db = world.hosts[0].forward_tcp(&world.laptop, "db").await;
    let answer = tcp_exchange(to_db.address(), b"db").await.expect("db");
    assert_eq!(answer, b"db");
    assert_eq!(db.accepted(), 1);
}
