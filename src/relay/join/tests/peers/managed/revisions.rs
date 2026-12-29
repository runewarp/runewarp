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

    // Push seq 2 withdrawing APP and laptop's caller grant while keeping keep_host and home's Tunnel.
    let withdrawn_home = json!({
        "id": "home",
        "visitor_hostnames": [keep_host],
        "allow_hosts": [world.home_key.endpoint_identity.to_string()],
        "allow_peers": [],
    });
    let _rev2 = relay.control.publish(
        &json!({
            "tunnels": [withdrawn_home.clone(), laptop.clone()],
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

    // No premature completion on connection 0 while affected forwarding is held.
    sleep(Duration::from_millis(120)).await;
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
    // identical regrant (seq 3) so connection 1 receives it on reconnect while the old cancelled
    // work is STILL held!
    relay.control.end_downlinks();
    let rev3 = relay.control.publish(
        &json!({
            "tunnels": [initial_home, laptop],
            "change_seq": 3,
        })
        .to_string(),
    );

    // Wait until connection 1 has ACTUALLY connected and started applying rev3 while the old
    // cancelled work from seq 2 is STILL held!
    relay
        .session
        .sees(ManagedSessionEvent::Applying {
            revision: rev3.clone(),
        })
        .await;
    sleep(Duration::from_millis(200)).await;
    assert!(
        !relay.control.states().iter().any(|seen| {
            seen.connection >= 1
                && seen
                    .body
                    .as_ref()
                    .and_then(|body| body.get("completed_change_seq"))
                    .is_some()
        }),
        "reconnect must not certify completion while cancelled work from disconnected apply is still held: {:?}",
        relay.control.states()
    );

    // Release the held affected work; now the disconnected commit finishes cleanly, releases the
    // commit lock, and connection 1 completes seq 3 with surviving pools intact.
    drop(held_visitor);
    drop(held_pending_link);

    let final_report = report(&relay.control, 1, |state| {
        state["revision"] == json!(rev3) && state["completed_change_seq"] == json!(3)
    })
    .await;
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
