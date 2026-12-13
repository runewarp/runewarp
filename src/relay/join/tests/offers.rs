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
        home_peer.tunnel.reoffer(BOTH).await.expect("admitted"),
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
        home_peer.tunnel.reoffer(VISITOR).await.expect("answered"),
        NONE
    );
    assert!(relay.visitor_route(APP).await.is_none());
    laptop_peer.cannot_reach(&home).await;

    assert_eq!(
        home_peer.tunnel.reoffer(BOTH).await.expect("answered"),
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
        home_peer.tunnel.reoffer(NONE).await.expect("answered"),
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

    assert!(home_peer.tunnel.reoffer(NONE).await.is_err());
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

    assert_eq!(calling.tunnel.reoffer(PEER).await.expect("answered"), NONE);
    laptop_peer.cannot_reach(&home).await;
    calling.reaches(&laptop, &laptop_peer).await;

    // Room opens once the host leaves its Tunnel.
    assert_eq!(hosting.tunnel.reoffer(NONE).await.expect("answered"), NONE);
    assert_eq!(calling.tunnel.reoffer(PEER).await.expect("answered"), PEER);
    laptop_peer.reaches(&home, &calling).await;
    hosting.receives_nothing().await;
}
