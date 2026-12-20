//! Relay addresses that leave an assignment, and those that come back.

use super::*;
use crate::endpoint::MAX_ADDRESS_WORKERS;

/// Two Relays. `home` serves `ssh` on both, and `laptop` calls it.
struct World {
    relays: [ManagedRelay; 2],
    laptop: Daemon,
    control: Fixture,
    home_key: GeneratedEndpointIdentity,
    to_ssh: TcpForward,
    _home: (Daemon, Fixture, TcpBackend),
}

impl World {
    async fn start(assigned_first: &[&str]) -> Self {
        let (home_key, laptop_key) = (key(), key());
        let policy = [granted("home", None, &[&home_key], Some(&[&laptop_key]))];
        let relays = [
            ManagedRelay::start(&policy).await,
            ManagedRelay::start(&policy).await,
        ];
        let network = Network::default();
        network.serve("a.test", &[&relays[0].harness]);
        network.serve("b.test", &[&relays[1].harness]);
        let ssh = TcpBackend::echoing().await;
        let (home_control, control) = (Fixture::speaking().await, Fixture::speaking().await);
        home_control.publish(&assigned(&["a.test", "b.test"], &[]).to_string());
        control.publish(&assigned(assigned_first, &[("home", &home_key)]).to_string());
        let hosting = Local::hosting(vec![offered("ssh", &ssh, &[&laptop_key])], false);
        let home = Daemon::start(&home_key, &home_control, &network, hosting).await;
        let mut calling = Local::calling(&["home"]);
        calling.pins = vec![("home".to_owned(), home_key.endpoint_identity.clone())];
        let laptop = Daemon::start(&laptop_key, &control, &network, calling).await;
        let to_ssh = laptop.forward("home", "ssh").await;
        Echo::soon(&to_ssh).await;
        Self {
            relays,
            laptop,
            control,
            home_key,
            to_ssh,
            _home: (home, home_control, ssh),
        }
    }

    /// Assign exactly `relays` to laptop and wait until it applied that.
    async fn assign(&self, relays: &[&str]) {
        let input = assigned(relays, &[("home", &self.home_key)]);
        let revision = self.control.publish(&format!("{input:#}"));
        self.laptop.session().applied(&revision).await;
    }

    /// Wait until the links through each Relay are charged as `legs`.
    async fn carries(&self, legs: [usize; 2]) {
        let in_flight = || {
            let [a, b] = &self.relays;
            [a, b].map(|relay| relay.harness.router.in_flight_visitor_count())
        };
        timeout(STEP, async {
            while in_flight() != legs {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("expected {legs:?}, still {:?}", in_flight()));
    }
}

#[tokio::test]
async fn a_retiring_address_keeps_its_flows_takes_no_calls_and_comes_back_undialed() {
    let world = World::start(&["a.test"]).await;
    let mut on_a = Echo::open(&world.to_ssh).await;
    world.carries([2, 0]).await;

    world.assign(&["b.test"]).await;
    // The link on a.test is open and fast, yet the next call goes to the assigned address.
    let mut on_b = Echo::soon(&world.to_ssh).await;
    world.carries([2, 2]).await;
    on_a.round(b"retiring").await;

    world.assign(&["a.test"]).await;
    let mut back_on_a = Echo::soon(&world.to_ssh).await;
    for echo in [&mut on_a, &mut on_b, &mut back_on_a] {
        echo.round(b"all three").await;
    }
    world.carries([2, 2]).await;
    let dialed = world.laptop.dialed();
    assert_eq!(dialed, [address("a.test"), address("b.test")]);
}

#[tokio::test]
async fn the_longest_retiring_address_closes_to_stay_within_the_worker_limit() {
    let half = MAX_ADDRESS_WORKERS / 2;
    let world = World::start(&["a.test"]).await;
    let mut oldest = Echo::open(&world.to_ssh).await;
    world.assign(&["b.test"]).await;
    let mut next = Echo::soon(&world.to_ssh).await;
    let fillers: Vec<String> = (0..MAX_ADDRESS_WORKERS)
        .map(|index| format!("{FILLER}-{index}.test"))
        .collect();
    let names = |range: std::ops::Range<usize>| -> Vec<&str> {
        fillers[range].iter().map(String::as_str).collect()
    };

    // a.test and b.test retire in turn, and the fillers take every other place.
    world.assign(&names(0..half)).await;
    world.assign(&names(half..MAX_ADDRESS_WORKERS - 2)).await;
    assert_eq!(world.laptop.view.worker_count(), MAX_ADDRESS_WORKERS);
    oldest.round(b"just fits").await;

    let mut one_more = names(half..MAX_ADDRESS_WORKERS - 2);
    one_more.push(&fillers[MAX_ADDRESS_WORKERS - 1]);
    world.assign(&one_more).await;
    world.carries([0, 2]).await;
    oldest.ends().await;
    next.round(b"unharmed").await;
    assert_eq!(world.laptop.view.worker_count(), MAX_ADDRESS_WORKERS);

    // The closed address needs a new connection. The one that is still retiring does not.
    let dials = world.laptop.dialed().len();
    world.assign(&["a.test", "b.test"]).await;
    Echo::soon(&world.to_ssh).await;
    next.round(b"re-adopted").await;
    let dialed = world.laptop.dialed()[dials..].to_vec();
    assert_eq!(dialed, [address("a.test")]);
}

#[tokio::test]
async fn leaving_a_key_ends_its_links_over_retiring_addresses_too() {
    let world = World::start(&["a.test"]).await;
    let mut on_a = Echo::open(&world.to_ssh).await;
    world.assign(&["b.test"]).await;
    let mut on_b = Echo::soon(&world.to_ssh).await;
    world.carries([2, 2]).await;

    let mut rebound = Local::calling(&["home"]);
    rebound.pins = vec![("home".to_owned(), key().endpoint_identity)];
    world
        .laptop
        .forwarding
        .reload(rebound.config())
        .expect("valid");

    on_a.ends().await;
    on_b.ends().await;
    world.carries([0, 0]).await;
}
