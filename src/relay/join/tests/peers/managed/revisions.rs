//! What a revision changes, what a bad one leaves alone, and what an outage does not touch.

use super::*;

/// `home` hosts `ssh` for laptop and takes Visitors. `laptop` only calls. Each of the three has
/// its own Control session.
struct World {
    relay: ManagedRelay,
    home: Daemon,
    laptop: Daemon,
    home_control: Fixture,
    laptop_control: Fixture,
    home_key: GeneratedEndpointIdentity,
    laptop_key: GeneratedEndpointIdentity,
    to_ssh: TcpForward,
    _ssh: TcpBackend,
}

impl World {
    async fn start() -> Self {
        let (home_key, laptop_key) = (key(), key());
        let relay = ManagedRelay::start(&both(&home_key, &laptop_key)).await;
        let network = Network::default();
        network.serve("r.test", &[&relay.harness]);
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
        let world = Self {
            relay,
            home,
            laptop,
            home_control,
            laptop_control,
            home_key,
            laptop_key,
            to_ssh,
            _ssh: ssh,
        };
        world.home_reports("rev-1", BOTH).await;
        world.laptop_reports("rev-1").await;
        // Both paths may still be growing to what a link needs.
        Echo::soon(&world.to_ssh).await;
        world
    }

    fn policy(&self) -> [Value; 2] {
        both(&self.home_key, &self.laptop_key)
    }

    async fn home_reports(&self, revision: &str, hosts: Availability) {
        let relays = json!({"r.test:443": joined(&self.relay.harness, hosts)});
        let body = json!({"revision": revision, "relays": relays});
        hosting_reports(&self.home_control, 0, body).await;
    }

    async fn laptop_reports(&self, revision: &str) {
        let relays = json!({"r.test:443": joined(&self.relay.harness, NONE)});
        let body = json!({"revision": revision, "relays": relays});
        hosting_reports(&self.laptop_control, 0, body).await;
    }
}

fn both(home: &GeneratedEndpointIdentity, laptop: &GeneratedEndpointIdentity) -> [Value; 2] {
    [
        granted("home", Some(APP), &[home], Some(&[laptop])),
        granted("laptop", None, &[laptop], Some(&[home])),
    ]
}

#[tokio::test]
async fn revisions_set_up_a_call_and_every_role_reports_it() {
    let mut world = World::start().await;
    let mut echo = Echo::open(&world.to_ssh).await;
    // Laptop only calls, so its Tunnel stays unoccupied. The link is charged on both its legs.
    let tunnels = json!({"home": 1, "laptop": 0});
    let relay = &world.relay;
    relay.reports("rev-1", false, tunnels.clone(), 2).await;
    world.home.visited(&relay.harness, b"visitor").await;
    assert_eq!(
        world.laptop.view.assignment_convergence(),
        crate::EndpointAssignmentConvergence::Converged
    );

    // Taking the only address away ends nothing, but it is no longer reported or chosen.
    let revision = world
        .laptop_control
        .publish(&assigned(&[], &[("home", &world.home_key)]).to_string());
    hosting_reports(
        &world.laptop_control,
        0,
        json!({"revision": revision, "relays": {}}),
    )
    .await;
    echo.round(b"still flowing").await;
    Echo::connect(&world.to_ssh).await.refuses().await;
    echo.round(b"and on").await;
    world.relay.reports("rev-1", false, tunnels, 2).await;
}

#[tokio::test]
async fn a_bad_revision_changes_nothing_and_never_undoes_a_revocation() {
    let world = World::start().await;
    let mut echo = Echo::open(&world.to_ssh).await;
    let relay = &world.relay;
    let publish = |tunnels: &[Value]| {
        let input = json!({"tunnels": tunnels}).to_string();
        relay.control.publish(&input)
    };
    let twice = granted("again", None, &[&world.home_key], None);
    let [home, laptop] = world.policy();

    // The home key cannot host for two Tunnels, and the second input names no Tunnel at all.
    let bad = publish(&[home.clone(), twice.clone()]);
    relay.session.rejected(&bad).await;
    let bad = relay.control.publish(r#"{"tunnels": [{}]}"#);
    relay.session.rejected(&bad).await;
    echo.round(b"unharmed").await;
    let tunnels = json!({"home": 1, "laptop": 0});
    relay.reports("rev-1", false, tunnels.clone(), 2).await;

    // Laptop may no longer call home.
    let closed = granted("home", Some(APP), &[&world.home_key], Some(&[]));
    let revoked = relay.apply(&[closed, laptop.clone()]).await;
    echo.ends().await;
    relay.reports(&revoked, false, tunnels.clone(), 0).await;
    let bad = publish(&[home.clone(), twice]);
    relay.session.rejected(&bad).await;
    Echo::connect(&world.to_ssh).await.refuses().await;
    relay.reports(&revoked, false, tunnels.clone(), 0).await;

    // The next good revision takes effect on the open connections.
    relay.apply(&[home, laptop]).await;
    Echo::soon(&world.to_ssh).await;
}

#[tokio::test]
async fn a_bad_endpoint_revision_keeps_the_assignment_and_directory_changes_never_move_a_forward() {
    let world = World::start().await;
    let mut echo = Echo::open(&world.to_ssh).await;
    let other = key();
    // Invalid Relay address beside a directory change: rejected, keeping the running assignment.
    let bad = world
        .laptop_control
        .publish(&assigned(&["not an address"], &[("home", &other)]).to_string());
    world.laptop.session().rejected(&bad).await;
    echo.round(b"unharmed").await;
    Echo::open(&world.to_ssh).await;
    world.laptop_reports("rev-1").await;

    // A valid revision that moves `home` in Control's directory never moves a persistent Forward.
    let moved = world
        .laptop_control
        .publish(&assigned(&["r.test"], &[("home", &other)]).to_string());
    world.laptop.session().applied(&moved).await;
    echo.round(b"still pinned").await;
    Echo::open(&world.to_ssh).await;
    world.laptop_reports(&moved).await;
}

#[tokio::test]
async fn a_key_that_moves_to_another_tunnel_takes_its_grants_from_there() {
    let mut world = World::start().await;
    let mut echo = Echo::open(&world.to_ssh).await;
    let (home_key, laptop_key) = (world.home_key.clone(), world.laptop_key.clone());
    let spare = key();
    let laptop = granted("laptop", None, &[&laptop_key], Some(&[&home_key]));

    // The same Tunnel under a new ID: nothing that its key may do changed.
    let renamed = granted("renamed", Some(APP), &[&home_key], Some(&[&laptop_key]));
    let revision = world.relay.apply(&[renamed, laptop.clone()]).await;
    echo.round(b"same grants").await;
    let tunnels = json!({"renamed": 1, "laptop": 0});
    world.relay.reports(&revision, false, tunnels, 2).await;

    // Its key moves to a Tunnel that laptop may not call. The old Tunnel keeps its grant.
    let revision = world
        .relay
        .apply(&[
            granted("renamed", Some(APP), &[&spare], Some(&[&laptop_key])),
            granted("closed", None, &[&home_key], Some(&[&spare])),
            laptop.clone(),
        ])
        .await;
    echo.ends().await;
    Echo::connect(&world.to_ssh).await.refuses().await;
    assert!(world.relay.harness.visitor_route(APP).await.is_none());
    let tunnels = json!({"renamed": 0, "closed": 1, "laptop": 0});
    world.relay.reports(&revision, false, tunnels, 0).await;
    world.home_reports("rev-1", PEER).await;

    // Back again, on the connection it always had.
    world.relay.apply(&world.policy()).await;
    world.home_reports("rev-1", BOTH).await;
    Echo::open(&world.to_ssh).await;
    let relay = world.relay.harness.clone();
    world.home.visited(&relay, b"visitor").await;
    assert_eq!(world.home.dialed().len(), 1);
}

#[tokio::test]
async fn revisions_apply_while_state_writes_wait() {
    let world = World::start().await;
    let mut echo = Echo::open(&world.to_ssh).await;
    let relay = &world.relay;
    let tunnels = json!({"home": 1, "laptop": 0});
    relay.reports("rev-1", false, tunnels.clone(), 2).await;
    relay.control.hold_state();
    let closed = granted("home", Some(APP), &[&world.home_key], Some(&[]));
    let [home, laptop] = world.policy();
    let sent = relay.control.states().len();

    // Each takes effect without waiting for an answer to a report.
    relay.apply(&[closed.clone(), laptop.clone()]).await;
    echo.ends().await;
    relay.apply(&[home, laptop.clone()]).await;
    let mut echo = Echo::soon(&world.to_ssh).await;
    let last = relay.apply(&[closed, laptop]).await;
    echo.ends().await;
    // One report at a time: only the one that got no answer went out.
    assert!(relay.control.states().len() <= sent + 1);

    relay.control.release_state();
    relay.reports(&last, false, tunnels, 0).await;
    let states = relay.control.states();
    let revisions: Vec<_> = states[sent..]
        .iter()
        .filter_map(|state| state.body.as_ref()?["revision"].as_str())
        .collect();
    assert!(revisions.len() <= 3, "coalesced: {revisions:?}");
}

#[tokio::test]
async fn an_outage_keeps_the_last_policy_and_each_new_session_reports_for_itself() {
    let world = World::start().await;
    let mut echo = Echo::open(&world.to_ssh).await;
    let controls = [
        &world.relay.control,
        &world.home_control,
        &world.laptop_control,
    ];
    for control in controls {
        control.go_down();
    }
    let before: Vec<usize> = controls.map(|control| control.states().len()).into();
    sleep(Duration::from_millis(500)).await;
    echo.round(b"without Control").await;
    Echo::open(&world.to_ssh).await;
    // What happens meanwhile is in the next report, which is a whole document.
    drop(echo);

    for control in controls {
        control.come_back();
    }

    let tunnels = json!({"home": 1, "laptop": 0});
    report(&world.relay.control, 1, |state| state["tunnels"] == tunnels).await;
    let relays = json!({"r.test:443": joined(&world.relay.harness, BOTH)});
    let body = json!({"revision": "rev-1", "relays": relays});
    hosting_reports(&world.home_control, 1, body).await;
    let relays = json!({"r.test:443": joined(&world.relay.harness, NONE)});
    let body = json!({"revision": "rev-1", "relays": relays});
    hosting_reports(&world.laptop_control, 1, body).await;
    for (control, before) in controls.iter().zip(before) {
        let states = control.states();
        let old = states[0].session_id().expect("a session ID").to_owned();
        for state in &states[before..] {
            assert_eq!(state.connection, 1, "nothing more from the ended session");
            assert_ne!(state.session_id(), Some(&*old));
        }
    }
    assert_eq!(
        (world.home.dialed().len(), world.laptop.dialed().len()),
        (1, 1)
    );
    Echo::open(&world.to_ssh).await;
}

#[tokio::test]
async fn an_input_over_a_limit_ends_its_session_and_keeps_the_last_policy() {
    let world = World::start().await;
    let mut echo = Echo::open(&world.to_ssh).await;
    let spread = |input: &Value| serde_json::to_string_pretty(input).expect("JSON");
    let over = |session: &Session, revision: &str| {
        let events = session.events.lock().expect("events");
        let named = |event: &ManagedSessionEvent| match event {
            ManagedSessionEvent::Applied { revision: seen }
            | ManagedSessionEvent::Rejected { revision: seen } => seen == revision,
            _ => false,
        };
        let ended = |event| matches!(event, &ManagedSessionEvent::Reconnecting { .. });
        assert!(!events.iter().any(named), "{events:?}");
        events.iter().any(ended)
    };
    let until_over = async |session: &Session, revision: &str| {
        let ends = async {
            while !over(session, revision) {
                sleep(Duration::from_millis(5)).await;
            }
        };
        timeout(STEP, ends).await.expect("the session ends");
    };

    // Both inputs would also take away what the flow needs.
    let callers: Vec<_> = (0..257).map(|_| key()).collect();
    let callers: Vec<_> = callers.iter().collect();
    let crowded = granted("home", Some(APP), &[&world.home_key], Some(&callers));
    let relay = &world.relay;
    let revision = (relay.control).publish(&spread(&json!({"tunnels": [crowded]})));
    until_over(&relay.session, &revision).await;

    let other = key().endpoint_identity.to_string();
    let mut directory = assigned(&[], &[]);
    directory["peers"] = (0..4_096)
        .map(|index| (format!("n{index}"), json!(other)))
        .chain([("home".to_owned(), json!(other))])
        .collect::<serde_json::Map<_, _>>()
        .into();
    let revision = world.laptop_control.publish(&spread(&directory));
    until_over(world.laptop.session(), &revision).await;

    echo.round(b"unharmed").await;
    Echo::open(&world.to_ssh).await;

    // Both sessions come back for the next input.
    let closed = granted("home", Some(APP), &[&world.home_key], Some(&[]));
    relay.apply(&[closed]).await;
    echo.ends().await;
    let last = world
        .laptop_control
        .publish(&assigned(&["r.test"], &[]).to_string());
    world.laptop.session().applied(&last).await;
}

#[tokio::test]
async fn a_directory_that_names_a_caller_admits_nobody() {
    let world = World::start().await;
    let ssh = TcpBackend::echoing().await;
    let host = |callers: &[&GeneratedEndpointIdentity]| {
        Local::hosting(vec![offered("ssh", &ssh, callers)], false).config()
    };
    let reload = |local| world.home.forwarding.reload(local).expect("valid");
    let stranger = key();

    // The Relay lets laptop call, and Control tells home its name. Home's own config does not.
    let named = assigned(&["r.test"], &[("laptop", &world.laptop_key)]);
    let revision = world.home_control.publish(&named.to_string());
    world.home.session().applied(&revision).await;
    for callers in [&[][..], &[&stranger]] {
        reload(host(callers));
        Echo::connect(&world.to_ssh).await.refuses().await;
    }
    // Nor may it use that name for a caller.
    let mut by_name = host(&[]);
    by_name.services[0].allow = Some(vec![alias("laptop")]);
    assert!(world.home.forwarding.reload(by_name).is_err());
    Echo::connect(&world.to_ssh).await.refuses().await;
    assert_eq!(ssh.accepted(), 0);

    reload(host(&[&world.laptop_key]));
    Echo::soon(&world.to_ssh).await;
    // The Relay's grant is as necessary: the names on both sides replace neither.
    let [_, laptop] = world.policy();
    let closed = granted("home", None, &[&world.home_key], Some(&[]));
    world.relay.apply(&[closed, laptop]).await;
    let accepted = ssh.accepted();
    Echo::connect(&world.to_ssh).await.refuses().await;
    assert_eq!(ssh.accepted(), accepted);
}

async fn wait_visitor_report_and_spacing(
    control: &Fixture,
    router: &crate::relay::tunnel_router::TunnelRouter,
    session: usize,
    expected_seq: u64,
    states_before: usize,
) {
    timeout(2 * STEP, async {
        loop {
            let states = control.states();
            if states.len() > states_before
                && let Some(latest) = states
                    .iter()
                    .rfind(|state| state.connection == session)
                    .and_then(|state| state.body.as_ref())
                && latest["completed_change_seq"] == json!(expected_seq)
                && latest["visitors"] == json!(router.in_flight_visitor_count())
            {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("visitor registration must be reported before waiting past spacing");
    sleep(Duration::from_millis(1100)).await;
}

#[tokio::test]
async fn withdrawal_waits_for_visitor_and_pending_link_cleanup_independently() {
    use crate::relay::tunnel_router::TunnelRouteOutcome;

    let world = World::start().await;
    let relay = &world.relay;
    let router = &relay.harness.router;
    let [home, laptop] = world.policy();
    let keep_host = "keep.example.test";
    let initial_home = json!({
        "id": "home",
        "visitor_hostnames": [APP, keep_host],
        "allow_hosts": [world.home_key.endpoint_identity.to_string()],
        "allow_peers": [world.laptop_key.endpoint_identity.to_string()],
    });
    let withdrawn_home = json!({
        "id": "home",
        "visitor_hostnames": [keep_host],
        "allow_hosts": [world.home_key.endpoint_identity.to_string()],
        "allow_peers": [],
    });
    let app_hostname = crate::PublicHostname::try_from(APP).expect("app hostname");
    let source = IpAddr::V4(Ipv4Addr::LOCALHOST);

    let rev1 = relay.control.publish(
        &json!({
            "tunnels": [initial_home.clone(), laptop.clone()],
            "change_seq": 1,
        })
        .to_string(),
    );
    relay.session.applied(&rev1).await;
    report(&relay.control, 0, |state| {
        state["revision"] == json!(rev1) && state["completed_change_seq"] == json!(1)
    })
    .await;

    // Case 1: release active Visitor first while pending link setup remains held.
    let states_before_1 = relay.control.states().len();
    let permit_1 = relay
        .harness
        .admission
        .try_admit_active_routed_stream()
        .expect("app permit 1");
    let TunnelRouteOutcome::Connected(route_1) =
        router.route_tunnel_connection(&app_hostname, source).await
    else {
        panic!("APP must route before first withdrawal");
    };
    let held_visitor_1 = router
        .register_active_visitor_work(&app_hostname, source, route_1, permit_1)
        .expect("APP visitor 1 registers");
    let held_pending_link_1 = router
        .reserve_pending_link_work(
            world.laptop_key.endpoint_identity.clone(),
            world.home_key.endpoint_identity.clone(),
        )
        .expect("pending link 1 reserves");

    // Visitor registration triggers a state report; wait for that report and then wait past the 1s
    // state-request spacing so reporting is immediately eligible when seq 2 runs.
    wait_visitor_report_and_spacing(&relay.control, router, 0, 1, states_before_1).await;

    let rev2 = relay.control.publish(
        &json!({
            "tunnels": [withdrawn_home.clone(), laptop.clone()],
            "change_seq": 2,
        })
        .to_string(),
    );
    timeout(STEP, async {
        while relay.harness.visitor_route(APP).await.is_some() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("first withdrawal swaps snapshot");

    // Dropping only the Visitor guard must NOT allow completed_change_seq=2 while pending link holds.
    drop(held_visitor_1);
    sleep(Duration::from_millis(150)).await;
    assert!(
        !relay.control.states().iter().any(|seen| {
            seen.body
                .as_ref()
                .and_then(|body| body.get("completed_change_seq"))
                == Some(&json!(2))
        }),
        "must not report completed_change_seq=2 while pending link cleanup is still held"
    );

    drop(held_pending_link_1);
    report(&relay.control, 0, |state| {
        state["revision"] == json!(rev2) && state["completed_change_seq"] == json!(2)
    })
    .await;

    // Regrant (seq 3).
    let rev3 = relay.control.publish(
        &json!({
            "tunnels": [initial_home, laptop.clone()],
            "change_seq": 3,
        })
        .to_string(),
    );
    relay.session.applied(&rev3).await;
    report(&relay.control, 0, |state| {
        state["revision"] == json!(rev3) && state["completed_change_seq"] == json!(3)
    })
    .await;

    // Case 2: release pending link first while active Visitor remains held.
    let states_before_2 = relay.control.states().len();
    let permit_2 = relay
        .harness
        .admission
        .try_admit_active_routed_stream()
        .expect("app permit 2");
    let TunnelRouteOutcome::Connected(route_2) =
        router.route_tunnel_connection(&app_hostname, source).await
    else {
        panic!("APP must route before second withdrawal");
    };
    let held_visitor_2 = router
        .register_active_visitor_work(&app_hostname, source, route_2, permit_2)
        .expect("APP visitor 2 registers");
    let held_pending_link_2 = router
        .reserve_pending_link_work(
            world.laptop_key.endpoint_identity.clone(),
            world.home_key.endpoint_identity.clone(),
        )
        .expect("pending link 2 reserves");

    // Wait for Visitor registration's state report, then wait past the 1s spacing before seq 4.
    wait_visitor_report_and_spacing(&relay.control, router, 0, 3, states_before_2).await;

    let rev4 = relay.control.publish(
        &json!({
            "tunnels": [withdrawn_home, laptop],
            "change_seq": 4,
        })
        .to_string(),
    );
    timeout(STEP, async {
        while relay.harness.visitor_route(APP).await.is_some() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("second withdrawal swaps snapshot");

    // Dropping only the pending link guard must NOT allow completed_change_seq=4 while Visitor holds.
    drop(held_pending_link_2);
    sleep(Duration::from_millis(150)).await;
    assert!(
        !relay.control.states().iter().any(|seen| {
            seen.body
                .as_ref()
                .and_then(|body| body.get("completed_change_seq"))
                == Some(&json!(4))
        }),
        "must not report completed_change_seq=4 while active Visitor cleanup is still held"
    );

    drop(held_visitor_2);
    report(&relay.control, 0, |state| {
        state["revision"] == json!(rev4) && state["completed_change_seq"] == json!(4)
    })
    .await;
    let _ = home;
}

#[tokio::test]
async fn disconnect_during_apply_cleanup_never_orphans_pools_or_certifies_premature_completion() {
    use crate::relay::tunnel_router::TunnelRouteOutcome;

    let world = World::start().await;
    let relay = &world.relay;
    let router = &relay.harness.router;
    let [home, laptop] = world.policy();
    let keep_host = "keep.example.test";

    // Establish seq 1 with both APP and keep_host plus laptop's caller grant.
    let initial_home = json!({
        "id": "home",
        "visitor_hostnames": [APP, keep_host],
        "allow_hosts": [world.home_key.endpoint_identity.to_string()],
        "allow_peers": [world.laptop_key.endpoint_identity.to_string()],
    });
    let rev1 = relay.control.publish(
        &json!({
            "tunnels": [initial_home.clone(), laptop.clone()],
            "change_seq": 1,
        })
        .to_string(),
    );
    relay.session.applied(&rev1).await;
    report(&relay.control, 0, |state| {
        state["revision"] == json!(rev1) && state["completed_change_seq"] == json!(1)
    })
    .await;

    // Hold real affected active Visitor work on APP and a pending link setup for laptop -> home,
    // plus an unrelated active Visitor on keep_host that must survive.
    let states_before = relay.control.states().len();
    let app_hostname = crate::PublicHostname::try_from(APP).expect("app hostname");
    let keep_hostname = crate::PublicHostname::try_from(keep_host).expect("keep hostname");
    let source = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let permit_app = relay
        .harness
        .admission
        .try_admit_active_routed_stream()
        .expect("app permit");
    let TunnelRouteOutcome::Connected(app_route) =
        router.route_tunnel_connection(&app_hostname, source).await
    else {
        panic!("APP must route before withdrawal");
    };
    let held_visitor = router
        .register_active_visitor_work(&app_hostname, source, app_route, permit_app)
        .expect("APP visitor registers");

    let permit_keep = relay
        .harness
        .admission
        .try_admit_active_routed_stream()
        .expect("keep permit");
    let TunnelRouteOutcome::Connected(keep_route) =
        router.route_tunnel_connection(&keep_hostname, source).await
    else {
        panic!("keep_host must route before withdrawal");
    };
    let unrelated_visitor = router
        .register_active_visitor_work(&keep_hostname, source, keep_route, permit_keep)
        .expect("keep_host visitor registers");

    let held_pending_link = router
        .reserve_pending_link_work(
            world.laptop_key.endpoint_identity.clone(),
            world.home_key.endpoint_identity.clone(),
        )
        .expect("pending link reserves");

    // Wait for both Visitor registrations to be reported, then wait past the 1s state-request
    // spacing so reporting on connection 0 is immediately eligible before publishing seq 2.
    wait_visitor_report_and_spacing(&relay.control, router, 0, 1, states_before).await;

    // Push seq 2 withdrawing APP and laptop's caller grant with `drain: true`, an irreversible
    // post-cleanup effect unique to seq 2's on_committed callback so reconnect can prove the
    // disconnected commit actually finished via UninterruptibleCommit handoff.
    let withdrawn_home = json!({
        "id": "home",
        "visitor_hostnames": [keep_host],
        "allow_hosts": [world.home_key.endpoint_identity.to_string()],
        "allow_peers": [],
    });
    let _rev2 = relay.control.publish(
        &json!({
            "tunnels": [withdrawn_home.clone(), laptop.clone()],
            "drain": true,
            "change_seq": 2,
        })
        .to_string(),
    );

    // Wait until commit_authorization has swapped the snapshot (blocking new APP work) and is
    // awaiting release of held_visitor + held_pending_link.
    timeout(STEP, async {
        while relay.harness.visitor_route(APP).await.is_some() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("withdrawal snapshot must block new APP routing while waiting on held work");

    // No premature completion on connection 0 while affected forwarding is held (reporting is eligible).
    sleep(Duration::from_millis(150)).await;
    assert!(
        !relay.control.states().iter().any(|seen| {
            seen.body
                .as_ref()
                .and_then(|body| body.get("completed_change_seq"))
                == Some(&json!(2))
        }),
        "must not report completed_change_seq=2 while affected work is still held"
    );

    // Disconnect Control MID-APPLY (during wait_work_released) and immediately publish an
    // identical regrant (seq 3, `drain: false`) so connection 1 receives it on reconnect while the
    // old cancelled work is STILL held.
    relay.control.end_downlinks();
    let rev3 = relay.control.publish(
        &json!({
            "tunnels": [initial_home, laptop],
            "drain": false,
            "change_seq": 3,
        })
        .to_string(),
    );

    // Wait until connection 1 has connected and started applying rev3 while the old cancelled work
    // from seq 2 is still held.
    relay
        .session
        .sees(ManagedSessionEvent::Applying {
            revision: rev3.clone(),
        })
        .await;

    // Release ONLY held_visitor while held_pending_link stays held: seq 2's handed-off commit must
    // keep holding commit_lock, so APP stays unroutable (regrant rev3 has not swapped yet), drain
    // has not started yet, and connection 1 cannot certify completion.
    drop(held_visitor);
    sleep(Duration::from_millis(150)).await;
    assert!(
        relay.harness.visitor_route(APP).await.is_none(),
        "withdrawn APP must remain unroutable while regrant waits behind disconnected commit cleanup"
    );
    assert!(
        router.admits_new_visitor_work(),
        "seq 2 post-cleanup drain must not fire before pending link cleanup finishes"
    );
    assert!(
        !relay.control.states().iter().any(|seen| {
            seen.connection >= 1
                && seen
                    .body
                    .as_ref()
                    .and_then(|body| body.get("completed_change_seq"))
                    .is_some()
        }),
        "reconnect must not certify completion while pending link from disconnected apply is still held: {:?}",
        relay.control.states()
    );

    // Release held_pending_link: seq 2's handed-off commit finishes its post-cleanup callback
    // (starting irreversible drain) and releases commit_lock, then connection 1 applies seq 3
    // (drain: false) and reports completed_change_seq=3 with draining=true and surviving pools.
    drop(held_pending_link);

    let final_report = report(&relay.control, 1, |state| {
        state["revision"] == json!(rev3) && state["completed_change_seq"] == json!(3)
    })
    .await;
    assert_eq!(
        final_report["draining"],
        json!(true),
        "disconnected seq 2 commit handoff must complete its irreversible post-cleanup drain before seq 3 runs"
    );
    assert!(
        !router.admits_new_visitor_work(),
        "disconnected seq 2 commit handoff must seal new visitor placement"
    );
    assert_eq!(
        final_report["tunnels"],
        json!({"home": 1, "laptop": 0}),
        "surviving Tunnel pool members must not be orphaned across disconnect during apply"
    );
    assert_eq!(
        final_report["visitors"],
        json!(1),
        "unrelated keep_host Visitor must remain active"
    );
    drop(unrelated_visitor);
    let _ = home;
}
