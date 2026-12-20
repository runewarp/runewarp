//! A Managed drain: placement stops at once, revocation goes on, and each connection ends with
//! its work or at the one deadline.

use super::*;

/// `home` serves `ssh` to laptop, and `idle` hosts but is never called.
struct World {
    relay: ManagedRelay,
    home_control: Fixture,
    idle_control: Fixture,
    to_ssh: TcpForward,
    laptop_key: GeneratedEndpointIdentity,
    policy: Vec<Value>,
    revoked: Vec<Value>,
    _daemons: [Daemon; 3],
    _controls: [Fixture; 1],
    _ssh: TcpBackend,
}

impl World {
    async fn start(grace: u64) -> Self {
        let (home_key, laptop_key, idle_key) = (key(), key(), key());
        let grants = |callers| {
            vec![
                granted("home", Some(APP), &[&home_key], Some(callers)),
                granted("idle", None, &[&idle_key], Some(&[&laptop_key])),
            ]
        };
        let (policy, revoked) = (grants(&[&laptop_key]), grants(&[]));
        let limits = RelayAdmissionLimits::default();
        let relay = ManagedRelay::with(&policy, limits, graceful(grace)).await;
        let network = Network::default();
        network.serve("r.test", &[&relay.harness]);
        let ssh = TcpBackend::echoing().await;
        let [home_control, laptop_control, idle_control] = [
            Fixture::speaking().await,
            Fixture::speaking().await,
            Fixture::speaking().await,
        ];
        for control in [&home_control, &laptop_control, &idle_control] {
            let peers = [("home", &home_key), ("idle", &idle_key)];
            control.publish(&assigned(&["r.test"], &peers).to_string());
        }
        let hosting = || Local::hosting(vec![offered("ssh", &ssh, &[&laptop_key])], false);
        let mut home = hosting();
        home.visitors = true;
        let home = Daemon::start(&home_key, &home_control, &network, home).await;
        let idle = Daemon::start(&idle_key, &idle_control, &network, hosting()).await;
        let mut calling = Local::calling(&["home", "idle"]);
        calling.pins = vec![
            ("home".to_owned(), home_key.endpoint_identity.clone()),
            ("idle".to_owned(), idle_key.endpoint_identity.clone()),
        ];
        let laptop = Daemon::start(&laptop_key, &laptop_control, &network, calling).await;
        let to_ssh = laptop.forward("home", "ssh").await;
        Echo::soon(&to_ssh).await;
        let tunnels = json!({"home": 1, "idle": 1});
        relay.reports("rev-1", false, tunnels, 2).await;
        Self {
            relay,
            home_control,
            idle_control,
            to_ssh,
            laptop_key,
            policy,
            revoked,
            _daemons: [home, idle, laptop],
            _controls: [laptop_control],
            _ssh: ssh,
        }
    }

    async fn ended(&mut self) -> Instant {
        timeout(2 * STEP, &mut self.relay.ended)
            .await
            .expect("the drain ends")
            .expect("task")
    }
}

#[tokio::test]
async fn a_drain_ends_idle_connections_at_once_and_the_rest_at_its_one_deadline() {
    let mut world = World::start(4).await;
    let mut echo = Echo::open(&world.to_ssh).await;

    let started = Instant::now();
    let drained = world.relay.drain(&world.policy).await;

    assert!(world.relay.harness.visitor_route(APP).await.is_none());
    // Nothing holds idle's connection, so it is gone long before the deadline.
    let held = json!({"home": 1, "idle": 0});
    world.relay.reports(&drained, true, held, 2).await;
    let idle = json!({"revision": "rev-1", "relays": {"r.test:443": empty()}});
    hosting_reports(&world.idle_control, 0, idle).await;
    assert!(started.elapsed() < Duration::from_secs(3));
    // Home is not told before its own work ends, so its link still takes flows.
    Echo::open(&world.to_ssh).await;
    let home = joined(&world.relay.harness, BOTH);
    let home = json!({"revision": "rev-1", "relays": {"r.test:443": home}});
    hosting_reports(&world.home_control, 0, home).await;

    // Neither asking again nor an input without the drain moves the deadline or reopens.
    world.relay.drain(&world.policy).await;
    let last = world.relay.apply(&world.policy).await;
    echo.round(b"within the grace").await;
    let laptop = world.relay.harness.try_join(&world.laptop_key, NONE).await;
    assert!(laptop.is_err(), "nothing joins a draining Relay");
    let taken = world.ended().await - started;
    assert!(taken >= Duration::from_secs(4), "{taken:?}");
    assert!(taken < Duration::from_secs(5), "{taken:?}");
    echo.ends().await;
    let gone = json!({"home": 0, "idle": 0});
    world.relay.reports(&last, true, gone, 0).await;
}

#[tokio::test]
async fn a_revocation_during_a_drain_ends_the_work_and_the_drain_with_it() {
    let mut world = World::start(60).await;
    let mut echo = Echo::open(&world.to_ssh).await;
    let drained = world.relay.drain(&world.policy).await;
    let held = json!({"home": 1, "idle": 0});
    world.relay.reports(&drained, true, held, 2).await;

    let started = Instant::now();
    let revoked = world.relay.drain(&world.revoked).await;

    echo.ends().await;
    let taken = world.ended().await - started;
    assert!(taken < Duration::from_secs(1), "{taken:?}");
    let gone = json!({"home": 0, "idle": 0});
    world.relay.reports(&revoked, true, gone, 0).await;
}

#[tokio::test]
async fn a_fast_shutdown_ends_a_drain_at_once() {
    let mut world = World::start(60).await;
    let mut echo = Echo::open(&world.to_ssh).await;
    world.relay.drain(&world.policy).await;
    echo.round(b"within the grace").await;

    // A second graceful request changes nothing either.
    let _ = world.relay.shutdown.begin_graceful();
    sleep(BRIEF).await;
    assert!(!world.relay.ended.is_finished());
    let escalated = Instant::now();
    let _ = world.relay.shutdown.begin_fast();

    let taken = world.ended().await - escalated;
    assert!(taken < Duration::from_secs(1), "{taken:?}");
    echo.ends().await;
}
