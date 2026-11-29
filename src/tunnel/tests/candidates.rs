//! Candidate attempts and the replacement hint a Client follows on its primary connection.

use tokio::sync::oneshot;

use super::*;
use crate::tunnel::{RelayTunnelEvents, ReplacementHint};

fn hint_state(
    generation: Option<RelayRuntimeGeneration>,
    interruptions: u64,
    paused: bool,
) -> ReplacementHint {
    ReplacementHint {
        generation,
        interruptions,
        paused,
    }
}

fn hinted(relay: RelayRuntimeGeneration, hint: RelayRuntimeGeneration) -> Bytes {
    TunnelEventState {
        relay_generation: relay,
        replacement_generation: Some(hint),
    }
    .encode_sse()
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
    hint: &mut tokio::sync::watch::Receiver<ReplacementHint>,
    expected: ReplacementHint,
) {
    timeout(STEP, hint.wait_for(|current| *current == expected))
        .await
        .expect("hint arrives")
        .expect("client follows events");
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
    let relay = relay.expect("server establishes");
    let mut endpoint = endpoint.expect("candidate passes the generation check");
    assert_eq!(endpoint.relay_generation(), generation);

    // Until joining releases it, the Server cannot place a Visitor on the candidate.
    assert!(
        relay
            .open_tunnel_stream(Duration::from_millis(200))
            .await
            .is_err()
    );
    assert_eq!(budget.available_permits(), 4);

    endpoint.release_credit();
    let _visitor = relay
        .open_tunnel_stream(STEP)
        .await
        .expect("released credit admits a Visitor");
    assert!(budget.available_permits() < 4);
}

#[tokio::test]
async fn a_candidate_on_another_generation_closes_with_h3_no_error_before_the_session() {
    let fixture = Fixture::new().expect("fixture");
    let reached = RelayRuntimeGeneration::generate();
    let expected = RelayRuntimeGeneration::generate();
    let snapshot = TunnelEventState::current(reached).encode_sse();
    let budget = Arc::new(Semaphore::new(4));
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let fake_relay = tokio::spawn(async move {
        let mut connection = raw_relay(relay_connection.clone()).await;
        let (_, mut stream) = accept_raw_request(&mut connection).await;
        respond_events(&mut stream, &snapshot).await;
        // The Client must close instead of opening the WebTransport session.
        let next_request = connection.accept().await.unwrap_or(None).is_some();
        (next_request, relay_connection.closed().await)
    });

    let error = establish_candidate(endpoint_connection, budget.clone(), expected)
        .await
        .err()
        .expect("wrong generation fails the candidate");

    assert!(error.is_wrong_generation(), "{error:?}");
    let (next_request, closed) = timeout(STEP, fake_relay)
        .await
        .expect("Client closes")
        .expect("fake server task");
    assert!(!next_request, "no request may follow a wrong generation");
    assert_eq!(
        application_close_code(&closed),
        Some(Code::H3_NO_ERROR.value())
    );
    assert_eq!(budget.available_permits(), 4, "no credit was reserved");
}

#[tokio::test]
async fn the_replacement_hint_follows_snapshots_and_ignores_the_own_generation() {
    let fixture = Fixture::new().expect("fixture");
    let generation = RelayRuntimeGeneration::generate();
    let replacement = RelayRuntimeGeneration::generate();
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let fake_relay = tokio::spawn(async move {
        let mut connection = raw_relay(relay_connection).await;
        let (_, mut stream) = accept_raw_request(&mut connection).await;
        respond_events(&mut stream, &hinted(generation, generation)).await;
        let session = accept_raw_session(&mut connection).await;
        let _ = release_rx.await;
        stream
            .send_data(hinted(generation, replacement))
            .await
            .expect("hint sent");
        (connection, stream, session)
    });

    let endpoint = EndpointTunnel::establish_with_timing(
        endpoint_connection,
        &relay_hostname(),
        no_credit(),
        fast_timing(),
    )
    .await
    .expect("gate passes");
    let mut hint = endpoint.replacement_hint();
    assert_eq!(*hint.borrow(), ReplacementHint::default());

    release_tx.send(()).expect("fake server waits");
    wait_for_hint(&mut hint, hint_state(Some(replacement), 0, false)).await;
    let _relay = fake_relay.await.expect("fake server task");
}

#[tokio::test]
async fn an_interrupted_subscription_pauses_the_hint_until_resubscribed() {
    let fixture = Fixture::new().expect("fixture");
    let generation = RelayRuntimeGeneration::generate();
    let replacement = RelayRuntimeGeneration::generate();
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let fake_relay = tokio::spawn(async move {
        let mut connection = raw_relay(relay_connection).await;
        let (_, mut first) = accept_raw_request(&mut connection).await;
        respond_events(&mut first, &hinted(generation, replacement)).await;
        let session = accept_raw_session(&mut connection).await;
        first.finish().await.expect("first subscription ends");
        // Hold the resubscription until the test has observed the pause.
        let (_, mut second) = accept_raw_request(&mut connection).await;
        let _ = release_rx.await;
        respond_events(&mut second, &hinted(generation, replacement)).await;
        (connection, second, session)
    });

    let endpoint = EndpointTunnel::establish_with_timing(
        endpoint_connection,
        &relay_hostname(),
        no_credit(),
        fast_timing(),
    )
    .await
    .expect("gate passes");
    let mut hint = endpoint.replacement_hint();
    wait_for_hint(&mut hint, hint_state(Some(replacement), 0, false)).await;

    wait_for_hint(&mut hint, hint_state(None, 1, true)).await;
    release_tx.send(()).expect("fake server waits");
    wait_for_hint(&mut hint, hint_state(Some(replacement), 1, false)).await;
    let _relay = fake_relay.await.expect("fake server task");
    assert!(
        timeout(Duration::from_millis(100), endpoint.closed())
            .await
            .is_err(),
        "an interrupted subscription keeps the connection"
    );
}

#[tokio::test]
async fn goaway_keeps_the_last_hint_without_resubscribing() {
    let fixture = Fixture::new().expect("fixture");
    let generation = RelayRuntimeGeneration::generate();
    let replacement = RelayRuntimeGeneration::generate();
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let fake_relay = tokio::spawn(async move {
        let mut connection = raw_relay(relay_connection).await;
        let (_, mut stream) = accept_raw_request(&mut connection).await;
        respond_events(&mut stream, &hinted(generation, replacement)).await;
        let session = accept_raw_session(&mut connection).await;
        connection.shutdown(0).await.expect("GOAWAY sent");
        // Let GOAWAY arrive before the subscription ends.
        sleep(Duration::from_millis(50)).await;
        stream.finish().await.expect("subscription ends");
        let resubscribed = timeout(Duration::from_millis(300), connection.accept())
            .await
            .is_ok_and(|request| request.is_ok_and(|request| request.is_some()));
        (resubscribed, connection, session)
    });

    let endpoint = EndpointTunnel::establish_with_timing(
        endpoint_connection,
        &relay_hostname(),
        no_credit(),
        fast_timing(),
    )
    .await
    .expect("gate passes");
    let hint = endpoint.replacement_hint();

    let (resubscribed, _connection, _session) = timeout(STEP, fake_relay)
        .await
        .expect("fake server finishes")
        .expect("fake server task");
    assert!(!resubscribed, "GOAWAY forbids resubscription");
    assert_eq!(*hint.borrow(), hint_state(Some(replacement), 0, false));
}

#[tokio::test]
async fn a_published_hint_reaches_the_endpoint_and_a_cleared_one_withdraws_it() {
    let fixture = Fixture::new().expect("fixture");
    let generation = RelayRuntimeGeneration::generate();
    let replacement = RelayRuntimeGeneration::generate();
    let events = RelayTunnelEvents::new(generation);
    let (_relay, endpoint) = establish_pair(&fixture, events.clone(), no_credit()).await;
    let mut hint = endpoint.replacement_hint();

    events.set_replacement_generation(Some(replacement));
    wait_for_hint(&mut hint, hint_state(Some(replacement), 0, false)).await;
    events.set_replacement_generation(None);
    wait_for_hint(&mut hint, ReplacementHint::default()).await;
}

#[tokio::test]
async fn a_failed_subscription_pauses_replacement_before_the_resubscribe_delay() {
    let fixture = Fixture::new().expect("fixture");
    let generation = RelayRuntimeGeneration::generate();
    let replacement = RelayRuntimeGeneration::generate();
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let fake_relay = tokio::spawn(async move {
        let mut connection = raw_relay(relay_connection).await;
        let (_, mut stream) = accept_raw_request(&mut connection).await;
        respond_events(&mut stream, &hinted(generation, replacement)).await;
        let session = accept_raw_session(&mut connection).await;
        stream.finish().await.expect("subscription ends");
        (connection, stream, session)
    });

    let endpoint = EndpointTunnel::establish_with_timing(
        endpoint_connection,
        &relay_hostname(),
        no_credit(),
        TunnelTiming {
            resubscribe_delay: Duration::from_secs(30),
            ..fast_timing()
        },
    )
    .await
    .expect("gate passes");
    let mut hint = endpoint.replacement_hint();

    // The hint stands, in case GOAWAY ended the subscription, but replacement pauses at once.
    wait_for_hint(&mut hint, hint_state(Some(replacement), 0, true)).await;
    let _relay = fake_relay.await.expect("fake server task");
}
