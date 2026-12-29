//! A policy change ends the links and the setups it no longer allows, on both legs and in the same
//! step, and leaves everything else running.

use super::*;

/// `home` hosts for `home_callers`, and `laptop` hosts for `home`.
fn mutual(
    home: &GeneratedEndpointIdentity,
    laptop: &GeneratedEndpointIdentity,
    home_callers: &[&GeneratedEndpointIdentity],
) -> Vec<(RelayTunnelConfig, PeerPolicy)> {
    vec![
        tunnel("home", None, &[home], Some(home_callers)),
        tunnel("laptop", None, &[laptop], Some(&[home])),
    ]
}

/// Wait until the Relay holds `links` links and no setup.
async fn holds(relay: &Harness, links: usize) {
    timeout(STEP, async {
        while relay.admission.links_held() != (links, 0) {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("still {:?}", relay.admission.links_held()));
}

async fn ended(context: &mut DatagramContext) {
    assert_eq!(
        timeout(STEP, context.recv())
            .await
            .expect("the context ends"),
        None
    );
}

#[tokio::test]
async fn a_revoked_caller_loses_both_legs_of_its_links_and_nothing_else() {
    let (home, laptop) = (key(), key());
    let relay = Harness::new(&mutual(&home, &laptop, &[&laptop]));
    let home_peer = relay.join_ready(&home, PEER).await;
    let laptop_peer = relay.join_ready(&laptop, PEER).await;
    let (mut called, mut hosted) = linked(
        &laptop_peer.tunnel.contexts(),
        &home,
        &home_peer.tunnel.contexts(),
    )
    .await;
    let (mut back, mut back_hosted) = linked(
        &home_peer.tunnel.contexts(),
        &laptop,
        &laptop_peer.tunnel.contexts(),
    )
    .await;
    exchange(&mut called, &mut hosted).await;
    holds(&relay, 2).await;

    relay.replace(&mutual(&home, &laptop, &[])).await;

    // Both mappings are gone, and the link's charge with them, once the policy is in place.
    assert_eq!(relay.admission.links_held(), (1, 0));
    ended(&mut called).await;
    ended(&mut hosted).await;
    assert_eq!(called.send(b"late"), Err(DatagramDrop::Retired));
    // The call the other way needs no permission from this one.
    exchange(&mut back, &mut back_hosted).await;
    laptop_peer.cannot_reach(&home).await;
    holds(&relay, 1).await;
}

#[tokio::test]
async fn a_caller_left_with_no_role_loses_its_links_in_the_same_step() {
    let (home, laptop) = (key(), key());
    let policy =
        |callers: &[&GeneratedEndpointIdentity]| [tunnel("home", None, &[&home], Some(callers))];
    let relay = Harness::new(&policy(&[&laptop]));
    let home_peer = relay.join_ready(&home, PEER).await;
    // Laptop only calls, and nobody else lets it.
    let laptop_peer = relay.join_ready(&laptop, NONE).await;
    let (mut called, mut hosted) = linked(
        &laptop_peer.tunnel.contexts(),
        &home,
        &home_peer.tunnel.contexts(),
    )
    .await;
    exchange(&mut called, &mut hosted).await;
    let home_pool = relay.router.pools_and_authorization().await.0[0].clone();

    // Stop the change where it has closed laptop and is about to rebuild the pools.
    let rebuilding = home_pool.hold_members().await;
    let next = policy(&[]);
    let mut replacing = std::pin::pin!(relay.replace(&next));
    tokio::select! {
        biased;
        () = &mut replacing => panic!("the pools are held"),
        () = std::future::ready(()) => {}
    }
    // No other task ran yet, so this is the change's own doing and not the closed connection's.
    assert_eq!(relay.admission.links_held(), (0, 0));

    // Laptop's close may take it out of its pool before the change gets there.
    timeout(STEP, async {
        while relay.router.callers().connection_count().await != 0 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("laptop leaves its pool");
    drop(rebuilding);
    replacing.await;

    ended(&mut hosted).await;
    laptop_peer.closed().await;
    // Each leg's charge goes once that leg has retired.
    timeout(STEP, async {
        while relay.router.in_flight_visitor_count() != 0 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("nothing stays charged");
}

#[tokio::test]
async fn a_revoked_caller_loses_a_setup_its_host_has_yet_to_answer() {
    let (home, laptop) = (key(), key());
    let relay = Harness::new(&mutual(&home, &laptop, &[&laptop]));
    let home_peer = relay.join_ready(&home, PEER).await;
    let laptop_peer = relay.join_ready(&laptop, PEER).await;
    let started = Instant::now();
    let opening = tokio::spawn({
        let (caller, home) = (laptop_peer.tunnel.contexts(), home.clone());
        async move { open(&caller, &home, LINK_SETUP_BUDGET).await }
    });
    let offer = timeout(STEP, home_peer.tunnel.contexts().next_offer())
        .await
        .expect("the offer arrives")
        .expect("host connected");
    assert_eq!(relay.admission.links_held(), (1, 1));

    relay.replace(&mutual(&home, &laptop, &[])).await;

    // Pending setup reservations and host offer work must be released before commit returns.
    assert_eq!(relay.admission.links_held(), (0, 0));
    assert_eq!(
        opening.await.expect("open").err(),
        Some(LinkRefusal::Unavailable),
        "the same answer as for any target the caller may not reach"
    );
    assert!(started.elapsed() < LINK_SETUP_BUDGET / 2, "not a timeout");
    // The host's answer comes too late to make a link, whichever arrives first.
    if let Some(mut late) = offer.accept() {
        ended(&mut late).await;
    }
    assert_eq!(relay.admission.links_held(), (0, 0));
    // What it held is free again.
    relay.replace(&mutual(&home, &laptop, &[&laptop])).await;
    laptop_peer.reaches(&home, &home_peer).await;
}

#[tokio::test]
async fn a_host_that_moves_keeps_only_the_links_its_new_tunnel_allows() {
    let (home, laptop) = (key(), key());
    let relay = Harness::new(&mutual(&home, &laptop, &[&laptop]));
    let home_peer = relay.join_ready(&home, PEER).await;
    let laptop_peer = relay.join_ready(&laptop, PEER).await;
    let (mut called, mut hosted) = linked(
        &laptop_peer.tunnel.contexts(),
        &home,
        &home_peer.tunnel.contexts(),
    )
    .await;

    // Another Tunnel ID that still lets laptop call.
    relay
        .replace(&[
            tunnel("moved", None, &[&home], Some(&[&laptop])),
            tunnel("laptop", None, &[&laptop], Some(&[&home])),
        ])
        .await;
    exchange(&mut called, &mut hosted).await;

    // And one that does not.
    relay
        .replace(&[
            tunnel("closed", None, &[&home], Some(&[])),
            tunnel("laptop", None, &[&laptop], Some(&[&home])),
        ])
        .await;
    ended(&mut called).await;
    ended(&mut hosted).await;
    holds(&relay, 0).await;
}

#[tokio::test]
async fn an_invalid_policy_keeps_every_link_and_grant() {
    let (home, laptop) = (key(), key());
    let relay = Harness::new(&mutual(&home, &laptop, &[&laptop]));
    let home_peer = relay.join_ready(&home, PEER).await;
    let laptop_peer = relay.join_ready(&laptop, PEER).await;
    let (mut called, mut hosted) = linked(
        &laptop_peer.tunnel.contexts(),
        &home,
        &home_peer.tunnel.contexts(),
    )
    .await;

    // It would revoke laptop, but one key cannot host in two Tunnels.
    let invalid = [
        tunnel("home", None, &[&home], Some(&[])),
        tunnel("laptop", None, &[&laptop, &home], Some(&[&home])),
    ];
    assert!(
        relay
            .router
            .replace_shared_authorization(&relay_hostname(), &invalid)
            .await
            .is_err()
    );

    exchange(&mut called, &mut hosted).await;
    assert_eq!(relay.admission.links_held(), (1, 0));
    laptop_peer.reaches(&home, &home_peer).await;
}

#[tokio::test]
async fn revoking_and_immediately_regranting_rejects_old_pending_setup_and_admits_new_link() {
    let (home, laptop) = (key(), key());
    let relay = Harness::new(&mutual(&home, &laptop, &[&laptop]));
    let home_peer = relay.join_ready(&home, PEER).await;
    let laptop_peer = relay.join_ready(&laptop, PEER).await;

    let old_open = tokio::spawn({
        let (caller, home) = (laptop_peer.tunnel.contexts(), home.clone());
        async move { open(&caller, &home, LINK_SETUP_BUDGET).await }
    });
    let old_offer = timeout(STEP, home_peer.tunnel.contexts().next_offer())
        .await
        .expect("old offer arrives")
        .expect("host connected");
    assert_eq!(relay.admission.links_held(), (1, 1));

    // Withdraw the directed Caller grant and immediately reapply the identical grant.
    relay.replace(&mutual(&home, &laptop, &[])).await;
    assert_eq!(
        relay.admission.links_held(),
        (0, 0),
        "pending setup permits released before withdrawal commit returns"
    );
    relay.replace(&mutual(&home, &laptop, &[&laptop])).await;

    assert_eq!(
        old_open.await.expect("old open finishes").err(),
        Some(LinkRefusal::Unavailable),
        "old pending request must stay rejected after immediate identical regrant"
    );
    if let Some(mut late) = old_offer.accept() {
        ended(&mut late).await;
    }
    assert_eq!(relay.admission.links_held(), (0, 0));

    // A fresh request under the reapplied grant succeeds cleanly.
    let (mut fresh_called, mut fresh_hosted) = linked(
        &laptop_peer.tunnel.contexts(),
        &home,
        &home_peer.tunnel.contexts(),
    )
    .await;
    exchange(&mut fresh_called, &mut fresh_hosted).await;
    holds(&relay, 1).await;
}

#[tokio::test]
async fn revoking_one_caller_preserves_other_caller_reverse_direction_and_drain() {
    let (home, laptop, friend) = (key(), key(), key());
    let relay = Harness::new(&mutual(&home, &laptop, &[&laptop, &friend]));
    let home_peer = relay.join_ready(&home, PEER).await;
    let laptop_peer = relay.join_ready(&laptop, PEER).await;
    let friend_peer = relay.join_ready(&friend, NONE).await;

    // Committed links: laptop -> home, friend -> home, and reverse home -> laptop.
    let (mut laptop_called, mut laptop_hosted) = linked(
        &laptop_peer.tunnel.contexts(),
        &home,
        &home_peer.tunnel.contexts(),
    )
    .await;
    let (mut friend_called, mut friend_hosted) = linked(
        &friend_peer.tunnel.contexts(),
        &home,
        &home_peer.tunnel.contexts(),
    )
    .await;
    let (mut reverse_called, mut reverse_hosted) = linked(
        &home_peer.tunnel.contexts(),
        &laptop,
        &laptop_peer.tunnel.contexts(),
    )
    .await;
    exchange(&mut laptop_called, &mut laptop_hosted).await;
    exchange(&mut friend_called, &mut friend_hosted).await;
    exchange(&mut reverse_called, &mut reverse_hosted).await;

    // Plus a pending setup from laptop -> home held unanswered at the host.
    let pending_laptop = tokio::spawn({
        let (caller, home) = (laptop_peer.tunnel.contexts(), home.clone());
        async move { open(&caller, &home, LINK_SETUP_BUDGET).await }
    });
    let pending_offer = timeout(STEP, home_peer.tunnel.contexts().next_offer())
        .await
        .expect("pending offer arrives")
        .expect("host connected");
    assert_eq!(relay.admission.links_held(), (4, 1));

    // Withdraw only laptop -> home; keep friend -> home and home -> laptop.
    relay.replace(&mutual(&home, &laptop, &[&friend])).await;

    // Immediately on return: laptop's committed link and pending setup are both gone,
    // while friend -> home and home -> laptop remain intact.
    assert_eq!(relay.admission.links_held(), (2, 0));
    assert_eq!(
        pending_laptop.await.expect("pending open finishes").err(),
        Some(LinkRefusal::Unavailable)
    );
    if let Some(mut late) = pending_offer.accept() {
        ended(&mut late).await;
    }
    ended(&mut laptop_called).await;
    ended(&mut laptop_hosted).await;
    assert_eq!(laptop_called.send(b"late"), Err(DatagramDrop::Retired));
    assert_eq!(laptop_hosted.send(b"late"), Err(DatagramDrop::Retired));

    // Other caller on the same host and authorized reverse direction stay live.
    exchange(&mut friend_called, &mut friend_hosted).await;
    exchange(&mut reverse_called, &mut reverse_hosted).await;
    laptop_peer.cannot_reach(&home).await;

    // Graceful placement withdrawal on the surviving caller still confirms via drain once its link closes.
    drop(friend_called);
    drop(friend_hosted);
    let withdrawal = timeout(STEP, friend_peer.tunnel.withdrawal())
        .await
        .expect("withdraw completes");
    assert_eq!(withdrawal, crate::tunnel::WithdrawalOutcome::Confirmed);
    holds(&relay, 1).await;
}

#[tokio::test]
async fn accepted_uncommitted_offer_is_cancelled_and_rejected_across_immediate_regrant() {
    let (home, laptop) = (key(), key());
    let relay = Harness::new(&mutual(&home, &laptop, &[&laptop]));
    let home_peer = relay.join_ready(&home, PEER).await;
    let laptop_peer = relay.join_ready(&laptop, PEER).await;

    // Deterministically pause Setup right after host acceptance, before Setup::commit.
    let (reached, _resume) = relay.router.pause_next_link_commit();
    let opening = tokio::spawn({
        let (caller, home) = (laptop_peer.tunnel.contexts(), home.clone());
        async move { open(&caller, &home, LINK_SETUP_BUDGET).await }
    });
    let offer = timeout(STEP, home_peer.tunnel.contexts().next_offer())
        .await
        .expect("offer arrives")
        .expect("host connected");
    let mut host_ctx = offer.accept().expect("host accepts offer");
    timeout(STEP, reached)
        .await
        .expect("setup reaches accepted-but-uncommitted commit boundary")
        .expect("pause signaled");
    assert_eq!(relay.admission.links_held(), (1, 1));

    // Withdraw and immediately reapply the identical grant while Setup is paused at commit.
    relay.replace(&mutual(&home, &laptop, &[])).await;
    assert_eq!(
        relay.admission.links_held(),
        (0, 0),
        "accepted-but-uncommitted setup must release before withdrawal commit returns"
    );
    relay.replace(&mutual(&home, &laptop, &[&laptop])).await;

    assert_eq!(
        opening.await.expect("opening task").err(),
        Some(LinkRefusal::Unavailable),
        "old accepted-but-uncommitted setup must not resurrect on identical regrant"
    );
    ended(&mut host_ctx).await;
    assert_eq!(relay.admission.links_held(), (0, 0));

    // A fresh link under the reapplied grant succeeds cleanly.
    let (mut called, mut hosted) = linked(
        &laptop_peer.tunnel.contexts(),
        &home,
        &home_peer.tunnel.contexts(),
    )
    .await;
    exchange(&mut called, &mut hosted).await;
    holds(&relay, 1).await;
}

#[tokio::test]
async fn unrelated_authorization_change_preserves_unaffected_pending_admission() {
    let (home, laptop, friend) = (key(), key(), key());
    let relay = Harness::new(&mutual(&home, &laptop, &[&laptop, &friend]));
    let home_peer = relay.join_ready(&home, PEER).await;
    let _laptop_peer = relay.join_ready(&laptop, PEER).await;
    let friend_peer = relay.join_ready(&friend, NONE).await;

    // Pause friend's admission between pool lookup and pending reservation.
    let (reached, resume) = relay.router.pause_next_link_admit();
    let friend_open = tokio::spawn({
        let (caller, home) = (friend_peer.tunnel.contexts(), home.clone());
        async move { open(&caller, &home, LINK_SETUP_BUDGET).await }
    });
    timeout(STEP, reached)
        .await
        .expect("friend reaches admit pause")
        .expect("pause signaled");

    // Revoke laptop while keeping friend authorized.
    relay.replace(&mutual(&home, &laptop, &[&friend])).await;
    let _ = resume.send(());

    let offer = timeout(STEP, home_peer.tunnel.contexts().next_offer())
        .await
        .expect("friend offer still arrives")
        .expect("host connected");
    let mut friend_hosted = offer.accept().expect("host accepts friend");
    let mut friend_called = friend_open
        .await
        .expect("friend open task")
        .expect("unaffected friend link still opens");
    exchange(&mut friend_called, &mut friend_hosted).await;
    holds(&relay, 1).await;
}
