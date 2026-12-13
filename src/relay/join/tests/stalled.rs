//! Joins that stop part way hold their establishment permit, and nothing else they could use.

use super::*;

fn one_at_a_time() -> RelayAdmissionLimits {
    RelayAdmissionLimits {
        max_pending_handshakes: 1,
        ..RelayAdmissionLimits::default()
    }
}

fn deadline(milliseconds: u64) -> TunnelTiming {
    TunnelTiming {
        initial_state_deadline: Duration::from_millis(milliseconds),
        ..TunnelTiming::default()
    }
}

#[tokio::test]
async fn a_peer_that_never_joins_holds_the_permit_until_the_deadline() {
    let host = key();
    let harness = Harness::with(
        &[tunnel("home", Some("home.example.test"), &[&host], None)],
        one_at_a_time(),
        deadline(1_000),
    );
    let (_quic, connection) = harness.dial(&host, None).await.expect("handshake");
    let stalled = RawJoin::connect(connection, &relay_hostname()).await;
    assert_eq!(
        saturated(harness.refused(&host, VISITOR).await),
        AdmissionLimit::Handshakes
    );
    assert!(harness.visitor_route("home.example.test").await.is_none());
    assert_eq!(harness.router.active_connection_count().await, 0);

    assert!(matches!(
        harness.refusal().await,
        JoinRefusal::Failed(TunnelError::InitialStateTimeout)
    ));
    stalled.closed().await;
    let mut joined = harness.join(&host, VISITOR).await;
    harness
        .visitor_reaches("home.example.test", &mut joined, b"recovered")
        .await;
}

#[tokio::test]
async fn an_unwritten_acknowledgement_keeps_the_connection_unjoined() {
    let (host, caller) = (key(), key());
    let harness = Harness::with(
        &[tunnel(
            "home",
            Some("home.example.test"),
            &[&host],
            Some(&[&caller]),
        )],
        one_at_a_time(),
        deadline(1_000),
    );
    let caller_peer = harness.join(&caller, NONE).await;
    let (_quic, stalled) = unread_acknowledgement(&harness, &host, BOTH).await;

    assert!(harness.visitor_route("home.example.test").await.is_none());
    caller_peer.cannot_reach(&host).await;
    assert_eq!(
        harness.router.reported_tunnel_connections().await,
        [("home".to_owned(), 0)]
    );
    assert_eq!(
        saturated(harness.refused(&host, BOTH).await),
        AdmissionLimit::Handshakes,
        "the permit covers the acknowledgement"
    );

    assert!(matches!(
        harness.refusal().await,
        JoinRefusal::Failed(TunnelError::InitialStateTimeout)
    ));
    stalled.closed().await;
    harness.settled(1).await;
    let mut joined = harness.join(&host, BOTH).await;
    harness
        .visitor_reaches("home.example.test", &mut joined, b"recovered")
        .await;
}

#[tokio::test]
async fn revoking_hosting_before_the_acknowledgement_ends_the_join() {
    let (host, other) = (key(), key());
    let policy = |host| [tunnel("home", Some("home.example.test"), &[host], None)];
    let harness = Harness::new(&policy(&host));
    let (_quic, stalled) = unread_acknowledgement(&harness, &host, VISITOR).await;
    harness.replace(&policy(&other)).await;
    assert!(matches!(
        harness.refusal().await,
        JoinRefusal::Failed(TunnelError::Transport(_))
    ));
    stalled.closed().await;
    harness.settled(0).await;
}

#[tokio::test]
async fn narrowing_a_grant_before_the_acknowledgement_narrows_placement() {
    let (host, caller) = (key(), key());
    let policy = |callers: Option<&[&GeneratedEndpointIdentity]>| {
        [tunnel("home", Some("home.example.test"), &[&host], callers)]
    };
    let harness = Harness::new(&policy(Some(&[&caller])));
    let (_quic, mut stalled) = unread_acknowledgement(&harness, &host, BOTH).await;
    harness.replace(&policy(None)).await;
    stalled.read_acknowledgement().await;
    timeout(STEP, async {
        while harness.visitor_route("home.example.test").await.is_none() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("still a joined Visitor host");
    assert!(matches!(
        harness.refused(&caller, NONE).await,
        JoinRefusal::Handshake
    ));
}
