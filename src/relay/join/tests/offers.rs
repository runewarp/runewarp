//! A joined connection offers again when what its Endpoint hosts changes live. A role it gains is
//! placed only once the Relay admits it, under the grants and limits a first offer meets. A role
//! it drops is gone at once.

use super::*;

const APP: &str = "app.example.test";

/// `home` hosts Visitors on [`APP`] and links for `laptop`, and may call `laptop`.
fn policy(
    home: &GeneratedEndpointIdentity,
    laptop: &GeneratedEndpointIdentity,
) -> Vec<(RelayTunnelConfig, PeerPolicy)> {
    vec![
        tunnel("home", Some(APP), &[home], Some(&[laptop])),
        tunnel("laptop", None, &[laptop], Some(&[home])),
    ]
}

#[tokio::test]
async fn a_gained_role_takes_work_only_once_admitted() {
    let (home, laptop) = (key(), key());
    let relay = Harness::new(&policy(&home, &laptop));
    let mut home_peer = relay.join_ready(&home, VISITOR).await;
    let laptop_peer = relay.join_ready(&laptop, PEER).await;
    laptop_peer.cannot_reach(&home).await;

    // A peer Service appeared on home.
    assert_eq!(
        home_peer
            .tunnel
            .hosting()
            .reoffer(BOTH)
            .await
            .expect("admitted"),
        BOTH
    );

    laptop_peer.reaches(&home, &home_peer).await;
    relay
        .visitor_reaches(APP, &mut home_peer, b"still a Visitor host")
        .await;
}

#[tokio::test]
async fn an_offer_gains_only_what_its_key_is_granted() {
    let (home, laptop) = (key(), key());
    // Home's Tunnel takes no Visitors.
    let relay = Harness::new(&[
        tunnel("home", None, &[&home], Some(&[&laptop])),
        tunnel("laptop", None, &[&laptop], Some(&[&home])),
    ]);
    // A daemon that started with Forwards alone.
    let home_peer = relay.join_ready(&home, NONE).await;
    let laptop_peer = relay.join_ready(&laptop, PEER).await;

    assert_eq!(
        home_peer
            .tunnel
            .hosting()
            .reoffer(VISITOR)
            .await
            .expect("answered"),
        NONE
    );
    assert!(relay.visitor_route(APP).await.is_none());
    laptop_peer.cannot_reach(&home).await;

    assert_eq!(
        home_peer
            .tunnel
            .hosting()
            .reoffer(BOTH)
            .await
            .expect("answered"),
        PEER
    );
    laptop_peer.reaches(&home, &home_peer).await;
    assert_eq!(home_peer.tunnel.availability(), PEER);
}

#[tokio::test]
async fn a_dropped_role_leaves_at_once_and_calls_go_on() {
    let (home, laptop) = (key(), key());
    let relay = Harness::new(&policy(&home, &laptop));
    let home_peer = relay.join_ready(&home, BOTH).await;
    let laptop_peer = relay.join_ready(&laptop, PEER).await;
    laptop_peer.reaches(&home, &home_peer).await;

    // Home's last Service went. Its Forwards still call laptop.
    assert_eq!(
        home_peer
            .tunnel
            .hosting()
            .reoffer(NONE)
            .await
            .expect("answered"),
        NONE
    );

    laptop_peer.cannot_reach(&home).await;
    assert!(relay.visitor_route(APP).await.is_none());
    home_peer.reaches(&laptop, &laptop_peer).await;
    relay.settled(2).await;
}

#[tokio::test]
async fn a_host_with_no_role_left_and_no_call_grant_closes() {
    let (home, laptop) = (key(), key());
    let relay = Harness::new(&[tunnel("home", Some(APP), &[&home], Some(&[&laptop]))]);
    let home_peer = relay.join_ready(&home, BOTH).await;

    assert!(home_peer.tunnel.hosting().reoffer(NONE).await.is_err());
    home_peer.closed().await;
}

#[tokio::test]
async fn a_caller_gains_a_hosting_role_only_while_its_tunnel_has_room() {
    let (home, laptop) = (key(), key());
    let relay = Harness::limited(
        &policy(&home, &laptop),
        RelayAdmissionLimits {
            max_tunnel_connections_per_tunnel: 1,
            ..RelayAdmissionLimits::default()
        },
    );
    let mut hosting = relay.join_ready(&home, VISITOR).await;
    // A second process under the same key that only calls, like a one-shot `connect`.
    let calling = relay.join_ready(&home, NONE).await;
    let laptop_peer = relay.join_ready(&laptop, PEER).await;

    assert_eq!(
        calling
            .tunnel
            .hosting()
            .reoffer(PEER)
            .await
            .expect("answered"),
        NONE
    );
    laptop_peer.cannot_reach(&home).await;
    calling.reaches(&laptop, &laptop_peer).await;

    // Room opens once the host leaves its Tunnel.
    assert_eq!(
        hosting
            .tunnel
            .hosting()
            .reoffer(NONE)
            .await
            .expect("answered"),
        NONE
    );
    assert_eq!(
        calling
            .tunnel
            .hosting()
            .reoffer(PEER)
            .await
            .expect("answered"),
        PEER
    );
    laptop_peer.reaches(&home, &calling).await;
    hosting.receives_nothing().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn callers_that_offer_at_once_share_the_room_there_is() {
    let (home, laptop) = (key(), key());
    let relay = Harness::limited(
        &policy(&home, &laptop),
        RelayAdmissionLimits {
            max_tunnel_connections_per_tunnel: 2,
            ..RelayAdmissionLimits::default()
        },
    );
    let callers =
        futures_util::future::join_all((0..24).map(|_| relay.join_ready(&home, NONE))).await;

    let offer = async |offer| {
        let offers = callers.iter().map(|caller| {
            let hosting = caller.tunnel.hosting();
            tokio::spawn(async move { hosting.reoffer(offer).await.expect("answered") })
        });
        let answers = futures_util::future::join_all(offers).await;
        let hosts = answers
            .into_iter()
            .filter(|answer| *answer.as_ref().expect("task") == PEER);
        hosts.count()
    };
    for _ in 0..40 {
        assert_eq!(offer(PEER).await, 2);
        let counts = relay.router.reported_tunnel_connections().await;
        assert_eq!(counts[0], ("home".to_owned(), 2));
        assert_eq!(offer(NONE).await, 0);
    }
    relay.settled(callers.len()).await;
}

#[tokio::test]
async fn the_relay_reports_a_host_that_comes_and_goes_by_its_offers() {
    let (home, laptop) = (key(), key());
    let relay = Harness::new(&policy(&home, &laptop));
    let peer = relay.join_ready(&home, NONE).await;
    let changed = relay.router.reported_state_changed();
    // Whatever joining announced is over.
    while timeout(BRIEF, changed.notified()).await.is_ok() {}

    for (offer, hosts) in [(PEER, 1), (NONE, 0)] {
        let answer = peer.tunnel.hosting().reoffer(offer).await;
        assert_eq!(answer.expect("answered"), offer);

        timeout(STEP, changed.notified())
            .await
            .expect("a change to report");
        let counts = relay.router.reported_tunnel_connections().await;
        assert_eq!(counts[0], ("home".to_owned(), hosts));
    }
}

#[tokio::test]
async fn visitor_credit_follows_the_visitor_role() {
    let (home, laptop) = (key(), key());
    let relay = Harness::new(&policy(&home, &laptop));
    // Home starts with a peer Service alone and reserves nothing for Visitors.
    let mut home_peer = relay.join_ready(&home, PEER).await;
    sleep(BRIEF).await;
    assert_eq!(home_peer.tunnel.visitor_credit_counts(), (0, 0));

    assert_eq!(
        home_peer
            .tunnel
            .hosting()
            .reoffer(BOTH)
            .await
            .expect("admitted"),
        BOTH
    );
    relay.visitor_reaches(APP, &mut home_peer, b"first").await;

    // The role goes and takes its idle credit with it, and comes back.
    assert_eq!(
        home_peer
            .tunnel
            .hosting()
            .reoffer(PEER)
            .await
            .expect("admitted"),
        PEER
    );
    timeout(STEP, async {
        while home_peer.tunnel.visitor_credit_counts() != (0, 0) {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("idle credit returns");
    assert_eq!(
        home_peer
            .tunnel
            .hosting()
            .reoffer(VISITOR)
            .await
            .expect("admitted"),
        VISITOR
    );
    relay.visitor_reaches(APP, &mut home_peer, b"again").await;
}

/// Wait for `peer` to learn that it hosts exactly `expected`.
async fn hosts(peer: &Peer, expected: Availability) {
    let mut availability = peer.tunnel.hosting().availability();
    let learned = availability.wait_for(|now| *now == expected);
    timeout(STEP, learned)
        .await
        .unwrap_or_else(|_| panic!("the Endpoint learns it hosts {expected:?}"))
        .expect("connected");
}

#[tokio::test]
async fn a_host_learns_which_role_a_policy_change_took() {
    let (home, laptop) = (key(), key());
    let relay = Harness::new(&policy(&home, &laptop));
    let home_peer = relay.join_ready(&home, BOTH).await;

    // No one may call home any more.
    let mut closed_to_peers = policy(&home, &laptop);
    closed_to_peers[0].1 = None;
    relay.replace(&closed_to_peers).await;
    hosts(&home_peer, VISITOR).await;

    // It keeps its call on laptop alone, and reserves nothing for Visitors.
    relay.replace(&policy(&home, &laptop)[1..]).await;
    hosts(&home_peer, NONE).await;
    assert_eq!(home_peer.tunnel.visitor_credit_counts(), (0, 0));
    let laptop_peer = relay.join_ready(&laptop, PEER).await;
    home_peer.reaches(&laptop, &laptop_peer).await;
}

#[tokio::test]
async fn a_following_host_takes_up_each_role_as_it_is_granted_or_hosted() {
    let (home, laptop) = (key(), key());
    let relay = Harness::new(&policy(&home, &laptop)[1..]);
    // Home runs both kinds of Service, but the Relay grants it only its call on laptop so far.
    let mut home_peer = relay.join_ready(&home, BOTH).await;
    let laptop_peer = relay.join_ready(&laptop, PEER).await;
    assert_eq!(home_peer.tunnel.availability(), NONE);
    let hosted = tokio::sync::watch::Sender::new(BOTH);
    let following = tokio::spawn({
        let (hosting, hosted) = (home_peer.tunnel.hosting(), hosted.subscribe());
        async move { hosting.follow(hosted).await }
    });

    relay.replace(&policy(&home, &laptop)).await;
    hosts(&home_peer, BOTH).await;
    laptop_peer.reaches(&home, &home_peer).await;
    relay.visitor_reaches(APP, &mut home_peer, b"granted").await;

    // Its callers go and come back before the Relay has told it of either.
    let mut closed_to_peers = policy(&home, &laptop);
    closed_to_peers[0].1 = None;
    let mut availability = home_peer.tunnel.hosting().availability();
    relay.replace(&closed_to_peers).await;
    relay.replace(&policy(&home, &laptop)).await;
    timeout(STEP, availability.changed())
        .await
        .expect("it learns that the role went")
        .expect("connected");
    hosts(&home_peer, BOTH).await;
    laptop_peer.reaches(&home, &home_peer).await;

    // Its peer Service goes and comes back.
    hosted.send_replace(VISITOR);
    hosts(&home_peer, VISITOR).await;
    laptop_peer.cannot_reach(&home).await;
    hosted.send_replace(BOTH);
    hosts(&home_peer, BOTH).await;
    laptop_peer.reaches(&home, &home_peer).await;

    // Following ends with the connection.
    home_peer.tunnel.close();
    timeout(STEP, following)
        .await
        .expect("it ends")
        .expect("task");
}
