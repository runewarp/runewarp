//! Candidate attempts and the replacement hint an Endpoint follows on its primary connection.

use super::*;
use crate::tunnel::{RelayTunnelEvents, ReplacementHint};

fn hint(generation: Option<RelayRuntimeGeneration>) -> ReplacementHint {
    ReplacementHint {
        generation,
        exhausted: false,
    }
}

fn hinted(relay: RelayRuntimeGeneration, hint: RelayRuntimeGeneration) -> ControlMessage {
    ControlMessage::Snapshot(TunnelEventState {
        relay_generation: relay,
        replacement_generation: Some(hint),
    })
}

async fn establish_candidate(
    endpoint_connection: quinn::Connection,
    budget: Arc<Semaphore>,
    expected: RelayRuntimeGeneration,
) -> Result<EndpointTunnel, TunnelError> {
    EndpointTunnel::establish_candidate_with_timing(
        endpoint_connection,
        &relay_hostname(),
        budget,
        expected,
        fast_timing(),
    )
    .await
}

async fn wait_for_hint(
    current: &mut tokio::sync::watch::Receiver<ReplacementHint>,
    expected: ReplacementHint,
) {
    timeout(STEP, current.wait_for(|current| *current == expected))
        .await
        .expect("hint arrives")
        .expect("Endpoint follows control");
}

#[tokio::test]
async fn a_candidate_offers_credit_only_once_released() {
    let fixture = Fixture::new().expect("fixture");
    let generation = RelayRuntimeGeneration::generate();
    let budget = Arc::new(Semaphore::new(4));
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let (relay, endpoint) = tokio::join!(
        RelayTunnel::establish_with_timing(
            relay_connection,
            relay_hostname(),
            generation,
            fast_timing(),
        ),
        establish_candidate(endpoint_connection, budget.clone(), generation),
    );
    let relay = relay.expect("relay establishes");
    let mut endpoint = endpoint.expect("candidate passes the generation check");
    assert_eq!(endpoint.relay_generation(), generation);

    // Until joining releases it, the Relay cannot place a Visitor on the candidate.
    assert!(
        relay
            .open_tunnel_stream(Duration::from_millis(200))
            .await
            .is_err()
    );
    assert_eq!(budget.available_permits(), 4);
    // Credit does not gate Visitor associations: a candidate can be given one at once, and it
    // waits for the join.
    assert!(relay.accepts_associations());

    endpoint.release_credit();
    let _visitor = relay
        .open_tunnel_stream(STEP)
        .await
        .expect("released credit admits a Visitor");
    assert!(budget.available_permits() < 4);
}

#[tokio::test]
async fn a_candidate_on_another_generation_closes_with_code_zero_before_any_credit() {
    let fixture = Fixture::new().expect("fixture");
    let reached = RelayRuntimeGeneration::generate();
    let expected = RelayRuntimeGeneration::generate();
    let budget = Arc::new(Semaphore::new(4));
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let endpoint = tokio::spawn({
        let budget = budget.clone();
        async move { establish_candidate(endpoint_connection, budget, expected).await }
    });
    let mut relay = RawRelay::accept(relay_connection.clone()).await;
    relay.control.send(&current(reached)).await;

    let error = timeout(STEP, endpoint)
        .await
        .expect("candidate ends")
        .expect("task")
        .err()
        .expect("wrong generation fails the candidate");
    assert!(error.is_wrong_generation(), "{error:?}");
    let closed = timeout(STEP, relay.session.closed())
        .await
        .expect("Endpoint closes");
    assert_eq!(session_code(&closed), Some(0), "{closed:?}");
    assert!(
        relay_connection.open_bi().await.is_err(),
        "no Visitor credit"
    );
    assert_eq!(budget.available_permits(), 4, "no credit was reserved");
}

#[tokio::test]
async fn the_replacement_hint_follows_snapshots_and_ignores_the_own_generation() {
    let fixture = Fixture::new().expect("fixture");
    let generation = RelayRuntimeGeneration::generate();
    let replacement = RelayRuntimeGeneration::generate();
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let (mut relay, endpoint) = endpoint_against_raw_relay(
        relay_connection,
        endpoint_connection,
        &hinted(generation, generation),
    )
    .await;
    let mut current = endpoint.replacement_hint();
    assert_eq!(*current.borrow(), ReplacementHint::default());

    relay.control.send(&hinted(generation, replacement)).await;
    wait_for_hint(&mut current, hint(Some(replacement))).await;
    relay.control.send(&self::current(generation)).await;
    wait_for_hint(&mut current, hint(None)).await;
}

#[tokio::test]
async fn drain_keeps_the_last_replacement_hint() {
    let fixture = Fixture::new().expect("fixture");
    let generation = RelayRuntimeGeneration::generate();
    let replacement = RelayRuntimeGeneration::generate();
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let (mut relay, endpoint) = endpoint_against_raw_relay(
        relay_connection,
        endpoint_connection,
        &hinted(generation, replacement),
    )
    .await;
    let current = endpoint.replacement_hint();
    relay.control.send(&ControlMessage::Drain).await;
    // The drained Endpoint closes with code 0 once it holds no Visitors.
    let closed = timeout(STEP, relay.session.closed())
        .await
        .expect("drained Endpoint closes");
    assert_eq!(session_code(&closed), Some(0), "{closed:?}");
    assert_eq!(*current.borrow(), hint(Some(replacement)));
}

#[tokio::test]
async fn a_published_hint_reaches_the_endpoint_and_a_cleared_one_withdraws_it() {
    let fixture = Fixture::new().expect("fixture");
    let generation = RelayRuntimeGeneration::generate();
    let replacement = RelayRuntimeGeneration::generate();
    let events = RelayTunnelEvents::new(generation);
    let (_relay, endpoint) = establish_pair(&fixture, events.clone(), no_credit()).await;
    let mut current = endpoint.replacement_hint();

    events.set_replacement_generation(Some(replacement));
    wait_for_hint(&mut current, hint(Some(replacement))).await;
    events.set_replacement_generation(None);
    wait_for_hint(&mut current, ReplacementHint::default()).await;
}
