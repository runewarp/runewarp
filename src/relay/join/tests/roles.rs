//! Hosting, calling and both at once on one kind of connection.

use super::*;

#[tokio::test]
async fn a_caller_sharing_the_hosts_key_never_receives_its_work() {
    let (shared, other) = (key(), key());
    let harness = Harness::new(&[tunnel(
        "home",
        Some("home.example.test"),
        &[&shared],
        Some(&[&shared, &other]),
    )]);
    let mut host = harness.join(&shared, BOTH).await;
    // A one-shot `connect` and a daemon with only Forwards look alike to the Relay.
    let mut one_shot = harness.join(&shared, NONE).await;
    let mut forwards = harness.join(&shared, NONE).await;
    assert_eq!(one_shot.tunnel.availability(), NONE);

    // More placements than connections, so round robin would reach every candidate.
    for round in 0..6_u8 {
        harness
            .visitor_reaches("home.example.test", &mut host, &[round; 3])
            .await;
        harness.link_reaches(&other, &shared, &host).await;
    }
    one_shot.receives_nothing().await;
    forwards.receives_nothing().await;

    // Still nothing while the host is away, though the callers hold credit-free sessions.
    host.tunnel.close();
    harness.settled(2).await;
    assert!(harness.visitor_route("home.example.test").await.is_none());
    assert!(!harness.links_to(&other, &shared).await);
    one_shot.receives_nothing().await;
    forwards.receives_nothing().await;

    let mut back = harness.join(&shared, BOTH).await;
    harness
        .visitor_reaches("home.example.test", &mut back, b"back")
        .await;
    harness.link_reaches(&other, &shared, &back).await;

    // Callers leave without disturbing the host.
    one_shot.tunnel.close();
    forwards.tunnel.close();
    harness.settled(1).await;
    harness
        .visitor_reaches("home.example.test", &mut back, b"still")
        .await;
}

#[tokio::test]
async fn one_connection_hosts_visitors_and_links_while_it_calls() {
    let (home, laptop) = (key(), key());
    let harness = Harness::new(&[
        tunnel(
            "home",
            Some("home.example.test"),
            &[&home],
            Some(&[&laptop]),
        ),
        tunnel("laptop", None, &[&laptop], Some(&[&home])),
    ]);
    let mut home_peer = harness.join(&home, BOTH).await;
    let mut laptop_peer = harness.join(&laptop, BOTH).await;
    assert_eq!(home_peer.tunnel.availability(), BOTH);
    assert_eq!(
        laptop_peer.tunnel.availability(),
        PEER,
        "a peer-only Tunnel grants no Visitors"
    );

    harness.link_reaches(&laptop, &home, &home_peer).await;
    harness.link_reaches(&home, &laptop, &laptop_peer).await;
    harness
        .visitor_reaches("home.example.test", &mut home_peer, b"visitor")
        .await;
    laptop_peer.receives_nothing().await;
    assert_eq!(harness.router.active_connection_count().await, 2);
}

#[tokio::test]
async fn permission_in_one_direction_grants_nothing_in_the_other() {
    let (home, laptop, stranger) = (key(), key(), key());
    let harness = Harness::new(&[
        tunnel("home", None, &[&home], Some(&[&laptop])),
        tunnel("laptop", None, &[&laptop], Some(&[])),
    ]);
    let home_peer = harness.join(&home, PEER).await;
    let _laptop_peer = harness.join(&laptop, PEER).await;
    harness.link_reaches(&laptop, &home, &home_peer).await;
    assert!(!harness.links_to(&home, &laptop).await, "denied");
    assert!(!harness.links_to(&home, &home).await, "hosting is no call");
    assert!(!harness.links_to(&laptop, &stranger).await, "unknown");
    assert!(!harness.links_to(&stranger, &home).await, "unknown caller");
}

#[tokio::test]
async fn an_offer_is_narrowed_to_what_the_key_may_host() {
    let (web, peers, caller) = (key(), key(), key());
    let harness = Harness::new(&[
        tunnel("web", Some("web.example.test"), &[&web], None),
        tunnel("peers", None, &[&peers], Some(&[&caller])),
    ]);
    let mut web_host = harness.join(&web, BOTH).await;
    let mut peer_host = harness.join(&peers, BOTH).await;
    let mut caller_peer = harness.join(&caller, BOTH).await;
    assert_eq!(web_host.tunnel.availability(), VISITOR);
    assert_eq!(peer_host.tunnel.availability(), PEER);
    assert_eq!(caller_peer.tunnel.availability(), NONE);

    assert!(!harness.links_to(&caller, &web).await, "peers are disabled");
    harness.link_reaches(&caller, &peers, &peer_host).await;
    harness
        .visitor_reaches("web.example.test", &mut web_host, b"web")
        .await;
    peer_host.receives_nothing().await;
    caller_peer.receives_nothing().await;
}

#[tokio::test]
async fn links_reach_only_the_exact_key() {
    let (first, second, caller) = (key(), key(), key());
    let harness = Harness::new(&[tunnel("shared", None, &[&first, &second], Some(&[&caller]))]);
    let mut first_host = harness.join(&first, PEER).await;
    let second_host = harness.join(&second, PEER).await;
    for _ in 0..4 {
        harness.link_reaches(&caller, &second, &second_host).await;
    }
    first_host.receives_nothing().await;

    second_host.tunnel.close();
    harness.settled(1).await;
    assert!(
        !harness.links_to(&caller, &second).await,
        "another key on the same Tunnel is no substitute"
    );
}

#[tokio::test]
async fn endpoint_instances_with_one_key_share_its_links() {
    let (home, caller) = (key(), key());
    let harness = Harness::new(&[tunnel("home", None, &[&home], Some(&[&caller]))]);
    let first = harness.join(&home, PEER).await;
    let second = harness.join(&home, PEER).await;
    let (first_offers, second_offers) = (first.tunnel.contexts(), second.tunnel.contexts());
    let mut received = [0; 2];
    for _ in 0..4 {
        let connection = harness
            .router
            .select_host(&caller.endpoint_identity, &home.endpoint_identity)
            .await
            .expect("a placeable host")
            .connection();
        let contexts = connection.contexts();
        let (opened, ()) = tokio::join!(contexts.open(STEP), async {
            let (instance, offer) = timeout(STEP, async {
                tokio::select! {
                    offer = first_offers.next_offer() => (0, offer),
                    offer = second_offers.next_offer() => (1, offer),
                }
            })
            .await
            .expect("the offer arrives");
            assert!(offer.expect("host connected").accept().is_some());
            received[instance] += 1;
        });
        assert!(opened.is_ok());
    }
    assert_eq!(received, [2, 2]);

    // The other instance takes every link once one leaves.
    first.tunnel.close();
    harness.settled(1).await;
    harness.link_reaches(&caller, &home, &second).await;
}

#[tokio::test]
async fn a_key_with_no_usable_role_is_refused() {
    let (host, stranger) = (key(), key());
    let harness = Harness::new(&[tunnel(
        "home",
        Some("home.example.test"),
        &[&host],
        Some(&[]),
    )]);
    assert!(
        matches!(
            harness.refused(&stranger, BOTH).await,
            JoinRefusal::Handshake
        ),
        "an ungranted key does not authenticate"
    );
    // This key hosts, but the connection neither offers that nor may call.
    assert!(matches!(
        harness.refused(&host, NONE).await,
        JoinRefusal::Unauthorized
    ));
    harness.settled(0).await;
}

#[tokio::test]
async fn reports_count_hosts_once_joined_and_never_callers() {
    let (host, caller) = (key(), key());
    let harness = Harness::new(&[
        tunnel(
            "home",
            Some("home.example.test"),
            &[&host],
            Some(&[&caller, &host]),
        ),
        tunnel("empty", None, &[], Some(&[&caller])),
    ]);
    let counts = async || harness.router.reported_tunnel_connections().await;
    let reported = |home| vec![("home".to_owned(), home), ("empty".to_owned(), 0)];
    let _caller = harness.join(&caller, NONE).await;
    let _one_shot = harness.join(&host, NONE).await;
    assert_eq!(counts().await, reported(0));
    let _host = harness.join(&host, PEER).await;
    timeout(STEP, async {
        while counts().await != reported(1) {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the joined host is reported");
}

#[tokio::test]
async fn shutdown_ends_callers_and_hosts_alike() {
    let (host, caller) = (key(), key());
    let harness = Harness::new(&[tunnel("home", None, &[&host], Some(&[&caller]))]);
    let host_peer = harness.join(&host, PEER).await;
    let caller_peer = harness.join(&caller, NONE).await;
    harness.router.stop_accepting_new_work();
    assert!(matches!(
        harness.refused(&caller, NONE).await,
        JoinRefusal::ShuttingDown
    ));
    timeout(STEP, harness.router.shutdown_connections(STEP))
        .await
        .expect("orderly shutdown finishes");
    host_peer.closed().await;
    caller_peer.closed().await;
}
