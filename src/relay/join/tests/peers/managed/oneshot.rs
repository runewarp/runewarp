//! A one-shot call in its own Managed session, beside a daemon under the same key.

use tokio::sync::watch;
use tokio::time::timeout_at;

use super::super::connect::talk;
use super::*;
use crate::endpoint::connect::{Call, CallError, CallRelays, Dial, Joined, call};
use crate::endpoint::peer::{Bindings, Retire, Services};

/// Nothing here outlives the call, so leaving a key ends no other links.
struct NoLinks;

impl Retire for NoLinks {
    fn retire(&self, _key: &EndpointIdentity) {}
}

struct CallRole {
    relays: Arc<CallRelays>,
    bindings: Arc<Bindings>,
    /// Set by the first revision this process applied.
    fresh: watch::Sender<bool>,
}

impl RoleAdapter for CallRole {
    type Input = SharedEndpointInput;

    fn parse_input(
        input: &str,
        limits: &ManagedSessionLimits,
    ) -> Result<SharedEndpointInput, InputError> {
        parse_shared_endpoint_input(input, limits)
    }

    async fn apply(&mut self, input: SharedEndpointInput) -> Result<(), ApplyError> {
        self.relays.assign(input.relays);
        self.bindings.apply_managed(input.peers);
        self.fresh.send_replace(true);
        Ok(())
    }

    fn role_state(&self) -> Option<Arc<dyn RoleState>> {
        Some(self.relays.clone())
    }
}

/// A `connect` process: one session, one target, and no daemon beside it in this process.
pub(super) struct OneShot {
    key: GeneratedEndpointIdentity,
    network: Network,
    relays: Arc<CallRelays>,
    bindings: Arc<Bindings>,
    fresh: watch::Receiver<bool>,
    dialed: StdMutex<Vec<RelayAddress>>,
    _session: Option<Session>,
}

impl OneShot {
    fn start(
        key: &GeneratedEndpointIdentity,
        control: &Fixture,
        network: &Network,
        name: &str,
    ) -> Self {
        let (applied, fresh) = watch::channel(false);
        let mut one_shot = Self::with(key, network, Vec::new(), Vec::new(), alias(name), fresh);
        let role = CallRole {
            relays: one_shot.relays.clone(),
            bindings: one_shot.bindings.clone(),
            fresh: applied,
        };
        let session = control.session(ManagedSessionRole::Endpoint);
        one_shot._session = Some(Session::start(session, role));
        one_shot
    }

    /// A process that has all its input from a Static `connect` config.
    pub(super) fn configured(
        key: &GeneratedEndpointIdentity,
        network: &Network,
        config: &EndpointConfig,
    ) -> Self {
        let peer = config.peers.call.as_ref().expect("connect").peer.clone();
        let (_, fresh) = watch::channel(true);
        let (relays, pins) = (config.relay_addresses.clone(), config.peers.pins.clone());
        Self::with(key, network, relays, pins, peer, fresh)
    }

    fn with(
        key: &GeneratedEndpointIdentity,
        network: &Network,
        relays: Vec<RelayAddress>,
        pins: Vec<(String, EndpointIdentity)>,
        peer: PeerName,
        fresh: watch::Receiver<bool>,
    ) -> Self {
        let services = Services::new(Vec::new(), Arc::new(Semaphore::new(1)));
        let bindings = Bindings::start(pins, Vec::new(), &[peer], services, Arc::new(NoLinks));
        Self {
            key: key.clone(),
            network: network.clone(),
            relays: CallRelays::new(relays),
            bindings: Arc::new(bindings),
            fresh,
            dialed: StdMutex::default(),
            _session: None,
        }
    }

    /// Wait for input from this process's own session, then call `service` on the name.
    async fn call(&self, name: &str, service: &str) -> Result<Call, CallError> {
        self.call_peer(&alias(name), service).await
    }

    /// Call what its config names.
    pub(super) async fn call_configured(&self, config: &EndpointConfig) -> Result<Call, CallError> {
        let target = config.peers.call.as_ref().expect("connect");
        self.call_peer(&target.peer, &target.service).await
    }

    async fn call_peer(&self, peer: &PeerName, service: &str) -> Result<Call, CallError> {
        let mut fresh = self.fresh.clone();
        fresh.wait_for(|fresh| *fresh).await.expect("session runs");
        let endpoint = SharedEndpoint::new(credentials(&self.key), LinkTransport::default())
            .expect("endpoint");
        let caller = PeerAuthenticator::caller(endpoint, PeerTiming::default(), Arc::default());
        let pin = self.bindings.target(peer, service);
        let pin = pin.expect("configured").binding;
        call(self.relays.clone(), pin, service, self, Arc::new(caller)).await
    }

    pub(super) fn dialed(&self) -> Vec<RelayAddress> {
        self.dialed.lock().expect("dialed").clone()
    }
}

/// Closes its connection when dropped.
struct Held(Peer);

impl Drop for Held {
    fn drop(&mut self) {
        self.0.tunnel.close();
    }
}

impl Dial for OneShot {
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
        reports(&world.control, 0, world.daemon_report("rev-1")).await;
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
        OneShot::start(&self.laptop_key, &self.control, &self.network, "home")
    }
}

#[tokio::test]
async fn a_call_and_a_daemon_under_one_key_report_apart() {
    let world = World::start().await;
    let one_shot = world.one_shot();
    let called = one_shot.call("home", "ssh").await.expect("a flow");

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
    reports(&world.control, 0, daemon.clone()).await;
    assert_eq!(one_shot.dialed().len(), 2);

    drop(called);
    let relays = json!({"b.test:443": empty(), "new.test:443": empty()});
    let body = json!({"revision": revision, "relays": relays});
    reports(&world.control, 1, body).await;
    drop(one_shot);
    b.reports("rev-1", false, tunnels, 0).await;

    // The daemon's coverage never moved, and the two sessions never spoke for each other.
    reports(&world.control, 0, daemon).await;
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

#[tokio::test]
async fn a_call_waits_for_its_own_input_and_then_for_nothing() {
    let world = World::start().await;
    let daemon_dials = world.daemon.dialed().len();
    world.control.go_down();
    let one_shot = world.one_shot();
    let calling = one_shot.call("home", "ssh");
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
