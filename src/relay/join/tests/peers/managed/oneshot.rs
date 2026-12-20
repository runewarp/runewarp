//! A one-shot call in its own Managed session, beside a daemon under the same key.

use tokio::time::timeout_at;

use super::super::connect::talk;
use super::*;
use crate::endpoint::connect::{self, Call, CallError, Dial, Joined};
use crate::endpoint::peer::TargetName;

/// A `connect` process: the shipping call and, in Managed mode, its own session.
pub(super) struct OneShot {
    call: connect::OneShot,
    dial: Dialer,
    authenticator: Arc<PeerAuthenticator>,
    _session: Option<Session>,
}

impl OneShot {
    /// A Managed call to `target` that takes its input only from its own session with `control`.
    fn start(
        key: &GeneratedEndpointIdentity,
        control: &Fixture,
        network: &Network,
        target: &str,
    ) -> Self {
        let target = TargetName::parse(target).expect("target");
        let (call, role) = connect::OneShot::new(target, Vec::new(), Vec::new(), true);
        let session = control.session(ManagedSessionRole::Endpoint(
            crate::EndpointSessionRole::Caller,
        ));
        let role = role.expect("a Managed call has a role");
        Self::with(key, network, call, Some(Session::start(session, role)))
    }

    /// A process that has all its input from a Static `connect` config.
    pub(super) fn configured(
        key: &GeneratedEndpointIdentity,
        network: &Network,
        config: &EndpointConfig,
    ) -> Self {
        let (call, role) = connect::OneShot::configured(config).expect("connect");
        assert!(role.is_none(), "a Static call has no session");
        Self::with(key, network, call, None)
    }

    fn with(
        key: &GeneratedEndpointIdentity,
        network: &Network,
        call: connect::OneShot,
        session: Option<Session>,
    ) -> Self {
        let endpoint =
            SharedEndpoint::new(credentials(key), LinkTransport::default()).expect("endpoint");
        let caller = PeerAuthenticator::caller(endpoint, PeerTiming::default(), Arc::default());
        Self {
            call,
            dial: Dialer {
                key: key.clone(),
                network: network.clone(),
                dialed: StdMutex::default(),
            },
            authenticator: Arc::new(caller),
            _session: session,
        }
    }

    /// Wait for this process's own input, then open its one flow.
    pub(super) async fn call(&self) -> Result<Call, CallError> {
        self.call.call(&self.dial, self.authenticator.clone()).await
    }

    pub(super) fn dialed(&self) -> Vec<RelayAddress> {
        self.dial.dialed.lock().expect("dialed").clone()
    }
}

/// Joins through `network` as `key`, offering to host nothing.
struct Dialer {
    key: GeneratedEndpointIdentity,
    network: Network,
    dialed: StdMutex<Vec<RelayAddress>>,
}

/// Closes its connection when dropped.
struct Held(Peer);

impl Drop for Held {
    fn drop(&mut self) {
        self.0.tunnel.close();
    }
}

impl Dial for Dialer {
    async fn dial(&self, address: &RelayAddress, deadline: Instant) -> Option<Joined> {
        self.dialed.lock().expect("dialed").push(address.clone());
        let relay = self.network.behind(address, None)?;
        let joining = relay.try_join(&self.key, NONE);
        let peer = timeout_at(deadline, joining).await.ok()?.ok()?;
        let (generation, contexts) = (peer.tunnel.relay_generation(), peer.tunnel.contexts());
        Some(Joined::new(generation, contexts, Box::new(Held(peer))))
    }
}

/// Two Relays, a home that serves `ssh` on both, and a laptop daemon that hosts `db`.
struct World {
    relays: [ManagedRelay; 2],
    network: Network,
    control: Fixture,
    daemon: Daemon,
    home_key: GeneratedEndpointIdentity,
    laptop_key: GeneratedEndpointIdentity,
    _home: (Daemon, Fixture),
    _backends: [TcpBackend; 2],
}

impl World {
    async fn start() -> Self {
        let (home_key, laptop_key) = (key(), key());
        let policy = [
            granted("home", None, &[&home_key], Some(&[&laptop_key])),
            granted("laptop", None, &[&laptop_key], Some(&[&home_key])),
        ];
        let relays = [
            ManagedRelay::start(&policy).await,
            ManagedRelay::start(&policy).await,
        ];
        let network = Network::default();
        network.serve("a.test", &[&relays[0].harness]);
        network.serve("b.test", &[&relays[1].harness]);
        let backends = [TcpBackend::echoing().await, TcpBackend::echoing().await];
        let ssh = offered("ssh", &backends[0], &[&laptop_key]);
        let db = offered("db", &backends[1], &[&home_key]);
        let home_control = Fixture::speaking().await;
        home_control.publish(&assigned(&["a.test", "b.test"], &[]).to_string());
        let hosting = Local::hosting(vec![ssh], false);
        let home = Daemon::start(&home_key, &home_control, &network, hosting).await;
        let control = Fixture::speaking().await;
        let input = assigned(&["gone.test", "b.test", "a.test"], &[("home", &home_key)]);
        control.publish(&input.to_string());
        let hosting = Local::hosting(vec![db], false);
        let daemon = Daemon::start(&laptop_key, &control, &network, hosting).await;
        let world = Self {
            relays,
            network,
            control,
            daemon,
            home_key,
            laptop_key,
            _home: (home, home_control),
            _backends: backends,
        };
        hosting_reports(&world.control, 0, world.daemon_report("rev-1")).await;
        for relay in &world.relays {
            let tunnels = json!({"home": 1, "laptop": 1});
            relay.reports("rev-1", false, tunnels, 0).await;
        }
        world
    }

    fn daemon_report(&self, revision: &str) -> Value {
        let [a, b] = &self.relays;
        json!({"revision": revision, "relays": {
            "gone.test:443": empty(),
            "a.test:443": joined(&a.harness, PEER),
            "b.test:443": joined(&b.harness, PEER),
        }})
    }

    fn one_shot(&self) -> OneShot {
        OneShot::start(&self.laptop_key, &self.control, &self.network, "home/ssh")
    }
}

#[tokio::test]
async fn a_call_and_a_daemon_under_one_key_report_apart() {
    let world = World::start().await;
    let one_shot = world.one_shot();
    let called = one_shot.call().await.expect("a flow");

    // In Control's order, past the address that failed and never to the last one.
    assert_eq!(one_shot.dialed(), [address("gone.test"), address("b.test")]);
    let [_, b] = &world.relays;
    let relays = json!({
        "gone.test:443": empty(),
        "b.test:443": joined(&b.harness, NONE),
        "a.test:443": empty(),
    });
    reports(
        &world.control,
        1,
        json!({"revision": "rev-1", "relays": relays}),
    )
    .await;
    // A call takes no place in laptop's Tunnel.
    let tunnels = json!({"home": 1, "laptop": 1});
    b.reports("rev-1", false, tunnels.clone(), 2).await;

    // A later revision reaches both sessions. The call keeps its connection and dials nothing.
    let input = assigned(&["b.test", "new.test"], &[("home", &world.home_key)]);
    let revision = world.control.publish(&input.to_string());
    let relays = json!({"b.test:443": joined(&b.harness, NONE), "new.test:443": empty()});
    let body = json!({"revision": revision, "relays": relays});
    reports(&world.control, 1, body).await;
    let relays = json!({"b.test:443": joined(&b.harness, PEER), "new.test:443": empty()});
    let daemon = json!({"revision": revision, "relays": relays});
    hosting_reports(&world.control, 0, daemon.clone()).await;
    assert_eq!(one_shot.dialed().len(), 2);

    drop(called);
    let relays = json!({"b.test:443": empty(), "new.test:443": empty()});
    let body = json!({"revision": revision, "relays": relays});
    reports(&world.control, 1, body).await;
    drop(one_shot);
    b.reports("rev-1", false, tunnels, 0).await;

    // The daemon's coverage never moved, and the two sessions never spoke for each other.
    hosting_reports(&world.control, 0, daemon).await;
    let states = world.control.states();
    let daemon_session = states[0].session_id();
    for state in &states {
        assert_eq!(state.connection == 0, state.session_id() == daemon_session);
        let body = state.body.as_ref().expect("a document");
        for relay in body["relays"].as_object().expect("relays").values() {
            if state.connection == 1 {
                assert_eq!(
                    (&relay["visitor"], &relay["peer"]),
                    (&json!([]), &json!([]))
                );
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_call_gives_up_on_a_control_server_that_sends_no_input() {
    let target = TargetName::parse("home/ssh").expect("target");
    // Its role never applies anything, as when Control is away.
    let (call, _role) = connect::OneShot::new(target, Vec::new(), Vec::new(), true);
    let laptop = key();
    let one_shot = OneShot::with(&laptop, &Network::default(), call, None);
    let started = Instant::now();
    assert_eq!(one_shot.call().await.err(), Some(CallError::NoInput));
    assert_eq!(started.elapsed().as_secs(), 60);
    assert!(one_shot.dialed().is_empty());
}

#[tokio::test]
async fn a_call_waits_for_its_own_input_and_then_for_nothing() {
    let world = World::start().await;
    let daemon_dials = world.daemon.dialed().len();
    world.control.go_down();
    let one_shot = world.one_shot();
    let calling = one_shot.call();
    tokio::pin!(calling);
    // What the daemon beside it knows is no input for this process.
    assert!(timeout(4 * BRIEF, &mut calling).await.is_err());
    assert!(one_shot.dialed().is_empty());

    world.control.hold_state();
    world.control.come_back();
    // Its first report still waits for an answer, and two of three addresses are unused.
    let called = timeout(2 * STEP, calling).await.expect("input arrives");
    let called = called.expect("a flow");
    assert_eq!(one_shot.dialed(), [address("gone.test"), address("b.test")]);
    assert_eq!(talk(called, b"unreported").await, b"unreported");
    // The daemon kept its connections. How often it retried the address that never answers
    // depends on how long Control was away.
    for dialed in &world.daemon.dialed()[daemon_dials..] {
        assert_eq!(*dialed, address("gone.test"));
    }
}
