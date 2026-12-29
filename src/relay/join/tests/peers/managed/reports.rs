//! What each role reports while its Services, grants and Relay runtimes change.

use super::*;
use crate::managed_session::contract::fixtures;
use crate::relay::tunnel_router::TunnelRouteOutcome;

/// `home` hosts `ssh` for laptop and takes Visitors at one address, behind which any number of
/// Relays may stand. `laptop` only calls.
struct World {
    home: Daemon,
    laptop: Daemon,
    home_control: Fixture,
    laptop_control: Fixture,
    home_key: GeneratedEndpointIdentity,
    laptop_key: GeneratedEndpointIdentity,
    ssh: TcpBackend,
    to_ssh: TcpForward,
}

impl World {
    async fn behind(relays: &[&ManagedRelay], keys: [GeneratedEndpointIdentity; 2]) -> Self {
        let [home_key, laptop_key] = keys;
        let network = Network::default();
        let harnesses: Vec<_> = relays.iter().map(|relay| &relay.harness).collect();
        network.serve("r.test", &harnesses);
        let ssh = TcpBackend::echoing().await;
        let (home_control, laptop_control) = (Fixture::speaking().await, Fixture::speaking().await);
        home_control.publish(&assigned(&["r.test"], &[]).to_string());
        laptop_control.publish(&assigned(&["r.test"], &[("home", &home_key)]).to_string());
        let hosting = Local::hosting(vec![offered("ssh", &ssh, &[&laptop_key])], true);
        let home = Daemon::start(&home_key, &home_control, &network, hosting).await;
        let mut calling = Local::calling(&["home"]);
        calling.pins = vec![("home".to_owned(), home_key.endpoint_identity.clone())];
        let laptop = Daemon::start(&laptop_key, &laptop_control, &network, calling).await;
        let to_ssh = laptop.forward("home", "ssh").await;
        Echo::soon(&to_ssh).await;
        Self {
            home,
            laptop,
            home_control,
            laptop_control,
            home_key,
            laptop_key,
            ssh,
            to_ssh,
        }
    }

    async fn home_reports(&self, relay: Value) {
        let body = json!({"revision": "rev-1", "relays": {"r.test:443": relay}});
        hosting_reports(&self.home_control, 0, body).await;
    }
}

fn policy([home, laptop]: &[GeneratedEndpointIdentity; 2]) -> Vec<Value> {
    vec![granted("home", Some(APP), &[home], Some(&[laptop]))]
}

#[tokio::test]
async fn a_daemon_reports_what_both_its_services_and_its_grants_allow() {
    let keys = [key(), key()];
    let relay = ManagedRelay::start(&policy(&keys)).await;
    let world = World::behind(&[&relay], keys).await;
    let harness = &relay.harness;
    let mut echo = Echo::open(&world.to_ssh).await;
    world.home_reports(joined(harness, BOTH)).await;
    let ssh = |callers: &[&GeneratedEndpointIdentity]| offered("ssh", &world.ssh, callers);

    // Its Visitor Service goes, then its peer Service too, and the flow with that.
    let only_peers = Local::hosting(vec![ssh(&[&world.laptop_key])], false);
    let reloaded = world.home.forwarding.reload(only_peers.config());
    reloaded.expect("valid");
    world.home_reports(joined(harness, PEER)).await;
    echo.round(b"unharmed").await;
    let nobody = Local::hosting(vec![ssh(&[])], true);
    world
        .home
        .forwarding
        .reload(nobody.config())
        .expect("valid");
    world.home_reports(joined(harness, VISITOR)).await;
    echo.ends().await;

    // A config that names an unknown caller changes no part of this.
    let mut unknown = Local::hosting(vec![ssh(&[&world.laptop_key])], false);
    unknown.services[0].allow = Some(vec![alias("stranger")]);
    assert!(world.home.forwarding.reload(unknown.config()).is_err());
    assert_eq!(world.home.forwarding.offer(), VISITOR);

    let all = Local::hosting(vec![ssh(&[&world.laptop_key])], true);
    world.home.forwarding.reload(all.config()).expect("valid");
    world.home_reports(joined(harness, BOTH)).await;
    Echo::soon(&world.to_ssh).await;

    // The Relay closes home to Visitors, then to peers as well, which leaves it no role at all.
    let (home, laptop) = (&world.home_key, &world.laptop_key);
    relay
        .apply(&[granted("home", None, &[home], Some(&[laptop]))])
        .await;
    world.home_reports(joined(harness, PEER)).await;
    let revision = relay.apply(&[]).await;
    world.home_reports(empty()).await;
    relay.reports(&revision, false, json!({}), 0).await;
}

#[tokio::test]
async fn a_replacement_overlaps_the_draining_relay_until_that_closes() {
    let keys = [key(), key()];
    let limits = RelayAdmissionLimits::default();
    let old = ManagedRelay::with(&policy(&keys), limits, graceful(3)).await;
    let new = ManagedRelay::start(&policy(&keys)).await;
    let mut world = World::behind(&[&old, &new], keys).await;
    let mut echo = Echo::open(&world.to_ssh).await;
    world.home_reports(joined(&old.harness, BOTH)).await;

    let tunnels = policy(&[world.home_key.clone(), world.laptop_key.clone()]);
    let replacement = new.harness.generation.to_string();
    let input = json!({"tunnels": tunnels, "replacement_generation": replacement});
    let hinted = old.control.publish(&input.to_string());
    old.session.applied(&hinted).await;

    // Both runtimes count for the one address, sorted, and each Relay counts its own member.
    let mut generations = [old.harness.generation.to_string(), replacement.clone()];
    generations.sort();
    let overlap = json!({"joined": generations, "visitor": generations, "peer": generations});
    world.home_reports(overlap).await;
    let both = json!({"joined": generations, "visitor": [], "peer": []});
    let relays = json!({"r.test:443": both});
    hosting_reports(
        &world.laptop_control,
        0,
        json!({"revision": "rev-1", "relays": relays}),
    )
    .await;
    new.reports("rev-1", false, json!({"home": 1}), 0).await;

    let drained = old.drain(&tunnels).await;
    // The link holds the old connections open, and Visitors already land on the replacement.
    let held = json!({"home": 1});
    old.reports(&drained, true, held, 2).await;
    assert!(old.harness.visitor_route(APP).await.is_none());
    world.home.visited(&new.harness, b"visitor").await;
    echo.round(b"still on the old one").await;

    old.reports(&drained, true, json!({"home": 0}), 0).await;
    echo.ends().await;
    world.home_reports(joined(&new.harness, BOTH)).await;
    Echo::soon(&world.to_ssh).await;
    new.reports("rev-1", false, json!({"home": 1}), 2).await;
    for daemon in [&world.home, &world.laptop] {
        assert_eq!(daemon.dialed().len(), 2, "one primary and one candidate");
        assert_eq!(
            daemon.view.assignment_convergence(),
            crate::EndpointAssignmentConvergence::Converged
        );
    }
}

#[tokio::test]
async fn a_forward_never_falls_through_from_its_pin_to_the_directory() {
    let [home_key, laptop_key] = [key(), key()];
    let shadowed = key();
    let relay = ManagedRelay::start(&[
        granted("home", None, &[&home_key], Some(&[&laptop_key])),
        granted("shadowed", None, &[&shadowed], Some(&[&laptop_key])),
    ])
    .await;
    let network = Network::default();
    network.serve("r.test", &[&relay.harness]);
    let (ssh, hidden) = (TcpBackend::echoing().await, TcpBackend::echoing().await);
    let control = Fixture::speaking().await;
    control.publish(&assigned(&["r.test"], &[("home", &shadowed)]).to_string());
    let host = |key: &GeneratedEndpointIdentity, backend| {
        let hosting = Local::hosting(vec![offered("ssh", backend, &[&laptop_key])], false);
        let (key, control, network) = (key.clone(), &control, &network);
        async move { Daemon::start(&key, control, network, hosting).await }
    };
    let _hosts = (host(&home_key, &ssh).await, host(&shadowed, &hidden).await);
    let mut pinned = Local::calling(&["home"]);
    pinned.pins = vec![("home".to_owned(), home_key.endpoint_identity.clone())];
    let laptop = Daemon::start(&laptop_key, &control, &network, pinned.clone()).await;
    let to_home = laptop.forward("home", "ssh").await;
    let mut echo = Echo::soon(&to_home).await;

    // The pin goes, in a reload that also adds a Service.
    let db = TcpBackend::echoing().await;
    let mut unpinned = Local::calling(&["home"]);
    unpinned.services = vec![offered("db", &db, &[&home_key])];
    laptop.forwarding.reload(unpinned.config()).expect("valid");
    echo.ends().await;
    Echo::connect(&to_home).await.refuses().await;
    assert_eq!(laptop.forwarding.offer(), PEER);

    // Later revisions do not wake it either, with the same key or none.
    for peers in [&[][..], &[("home", &shadowed)]] {
        let revision = control.publish(&assigned(&["r.test"], peers).to_string());
        laptop.session().applied(&revision).await;
        Echo::connect(&to_home).await.refuses().await;
    }
    assert_eq!(hidden.accepted(), 0);

    laptop.forwarding.reload(pinned.config()).expect("valid");
    Echo::soon(&to_home).await;
    assert_eq!(hidden.accepted(), 0);

    // A restarted process without the local pin still refuses the Forward and never falls back to
    // Control's directory; only an explicit local rebind selects a key.
    drop(laptop);
    let calling = Local::calling(&["home"]);
    let laptop = Daemon::start(&laptop_key, &control, &network, calling).await;
    // Wait until the restarted daemon has received Control's directory snapshot and converged on
    // the Relay so refusal proves the directory was ignored rather than not yet applied.
    laptop.session().applied("rev-3").await;
    timeout(STEP, async {
        while laptop.view.assignment_convergence()
            != crate::EndpointAssignmentConvergence::Converged
        {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("restarted daemon converges");
    let to_home = laptop.forward("home", "ssh").await;
    Echo::connect(&to_home).await.refuses().await;
    assert_eq!(hidden.accepted(), 0);

    let mut rebound = Local::calling(&["home"]);
    rebound.pins = vec![("home".to_owned(), shadowed.endpoint_identity.clone())];
    laptop.forwarding.reload(rebound.config()).expect("valid");
    Echo::soon(&to_home).await;
    assert_eq!(hidden.accepted(), 1);
}

#[tokio::test]
async fn a_withdrawing_daemon_stays_joined_but_hosts_nothing() {
    let keys = [key(), key()];
    let relay = ManagedRelay::start(&policy(&keys)).await;
    let world = World::behind(&[&relay], keys).await;
    let mut echo = Echo::open(&world.to_ssh).await;
    world.home_reports(joined(&relay.harness, BOTH)).await;

    let _ = world.home.shutdown.begin(crate::ShutdownMode::Graceful);

    world.home_reports(joined(&relay.harness, NONE)).await;
    assert!(relay.harness.visitor_route(APP).await.is_none());
    Echo::connect(&world.to_ssh).await.refuses().await;
    echo.round(b"admitted before").await;
    // Its member still counts, and so does its link, until the flow is over.
    relay.reports("rev-1", false, json!({"home": 1}), 2).await;
    drop(echo);
    relay.reports("rev-1", false, json!({"home": 0}), 0).await;
    world.home_reports(empty()).await;
}

#[tokio::test]
async fn each_address_reports_the_roles_its_own_relay_grants() {
    let [home, laptop] = [key(), key()];
    let visited = ManagedRelay::start(&[granted("home", Some(APP), &[&home], None)]).await;
    let called = ManagedRelay::start(&[granted("home", None, &[&home], Some(&[&laptop]))]).await;
    let network = Network::default();
    network.serve("v.test", &[&visited.harness]);
    network.serve("p.test", &[&called.harness]);
    let ssh = TcpBackend::echoing().await;
    let control = Fixture::speaking().await;
    control.publish(&assigned(&["v.test", "p.test", "down.test"], &[]).to_string());
    let hosting = Local::hosting(vec![offered("ssh", &ssh, &[&laptop])], true);
    let daemon = Daemon::start(&home, &control, &network, hosting).await;

    let relays = json!({
        "down.test:443": empty(),
        "p.test:443": joined(&called.harness, PEER),
        "v.test:443": joined(&visited.harness, VISITOR),
    });
    hosting_reports(&control, 0, json!({"revision": "rev-1", "relays": relays})).await;
    assert_eq!(
        daemon.view.assignment_convergence(),
        crate::EndpointAssignmentConvergence::PartiallyConverged
    );
    for relay in [&visited, &called] {
        relay.reports("rev-1", false, json!({"home": 1}), 0).await;
    }
}

#[tokio::test]
async fn a_relay_reports_the_documents_of_the_contract() {
    let [home_key, laptop_key] = [key(), key()];
    let tunnels = [
        granted("tun-home", Some(APP), &[&home_key], Some(&[&laptop_key])),
        granted("tun-laptop", None, &[&laptop_key], Some(&[])),
    ];
    let limits = RelayAdmissionLimits::default();
    let relay = ManagedRelay::with(&tunnels, limits, graceful(1)).await;
    let rev_seq1 = relay
        .control
        .publish(&json!({"tunnels": tunnels, "change_seq": 42}).to_string());
    relay.session.applied(&rev_seq1).await;
    let world = World::behind(&[&relay], [home_key, laptop_key]).await;
    // The files as written, but for what only a running process knows.
    let documented = async |name: &str, revision: &str| {
        let mut body = fixtures::json(name);
        body["revision"] = json!(revision);
        body["generation"] = json!(relay.harness.generation.to_string());
        reports(&relay.control, 0, body).await;
    };

    // One link, charged on both its legs, beside one Visitor.
    let echo = Echo::open(&world.to_ssh).await;
    let hostname = crate::PublicHostname::try_from(APP).expect("valid hostname");
    let source = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let router = &relay.harness.router;
    let permit = (relay.harness.admission)
        .try_admit_active_routed_stream()
        .unwrap_or_else(|rejection| panic!("{:?}", rejection.limit));
    let TunnelRouteOutcome::Connected(route) =
        router.route_tunnel_connection(&hostname, source).await
    else {
        panic!("a placeable host");
    };
    let visitor = router
        .register_active_visitor_work(&hostname, source, route, permit)
        .expect("still authorized");
    documented("relay-state.json", &rev_seq1).await;

    drop((echo, visitor));
    let drained = relay
        .control
        .publish(&json!({"tunnels": tunnels, "drain": true, "change_seq": 43}).to_string());
    relay.session.applied(&drained).await;
    // The idle link ends with the drain.
    documented("relay-state-drained.json", &drained).await;
}
