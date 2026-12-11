//! Control-stream snapshots: replacement hints and latest-only delivery under backpressure.

use crate::tunnel::RelayTunnelEvents;

use super::*;

fn hinted(relay: RelayRuntimeGeneration, hint: RelayRuntimeGeneration) -> ControlMessage {
    ControlMessage::Snapshot(TunnelEventState {
        relay_generation: relay,
        replacement_generation: Some(hint),
    })
}

#[tokio::test]
async fn relay_writes_a_new_full_snapshot_whenever_the_published_hint_changes() {
    let fixture = Fixture::new().expect("fixture");
    let generation = RelayRuntimeGeneration::generate();
    let replacement = RelayRuntimeGeneration::generate();
    let events = RelayTunnelEvents::new(generation);
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let (relay, (mut endpoint, first)) = tokio::join!(
        RelayTunnel::establish_with_timing(
            relay_connection,
            relay_hostname(),
            events.clone(),
            fast_timing(),
        ),
        RawEndpoint::joined(endpoint_connection),
    );
    let _relay = relay.expect("Relay");
    assert_eq!(first, TunnelEventState::current(generation));

    events.set_replacement_generation(Some(replacement));
    assert_eq!(
        endpoint.control.read_message().await,
        hinted(generation, replacement)
    );
    events.set_replacement_generation(None);
    assert_eq!(endpoint.control.read_message().await, current(generation));
}

#[tokio::test]
async fn a_blocked_control_stream_receives_only_the_latest_snapshot() {
    let fixture = Fixture::new().expect("fixture");
    let generation = RelayRuntimeGeneration::generate();
    let events = RelayTunnelEvents::new(generation);
    // A tiny Endpoint stream receive window lets a few snapshots fill the control stream's flow
    // control while nothing reads it.
    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window(512_u32.into());
    let mut endpoint_config = make_endpoint_tunnel_h3_config(
        {
            let mut roots = RootCertStore::empty();
            roots
                .add(
                    certificate_chain_from_pem(fixture.relay_certificate_pem.as_bytes())
                        .expect("relay certificate")
                        .remove(0),
                )
                .expect("root");
            roots
        },
        certificate_chain_from_pem(fixture.endpoint_certificate_pem.as_bytes()).expect("chain"),
        private_key_from_pem(fixture.endpoint_key_pem.as_bytes()).expect("key"),
    )
    .expect("endpoint config");
    endpoint_config.transport_config(Arc::new(transport));
    let (relay_connection, endpoint_connection) = fixture
        .connect_with(endpoint_config)
        .await
        .expect("handshake");
    let (relay, mut endpoint) = tokio::join!(
        RelayTunnel::establish_with_timing(
            relay_connection,
            relay_hostname(),
            events.clone(),
            fast_timing(),
        ),
        RawEndpoint::connect(endpoint_connection),
    );
    let relay = relay.expect("Relay");

    // Publish hints, unread, until a control write stays blocked.
    let blocked = timeout(STEP, async {
        loop {
            let before = relay.control_writes();
            events.set_replacement_generation(Some(RelayRuntimeGeneration::generate()));
            sleep(Duration::from_millis(50)).await;
            if relay.control_writes() == before {
                return before;
            }
        }
    })
    .await
    .expect("the control stream fills");
    let latest: Vec<_> = (0..3).map(|_| RelayRuntimeGeneration::generate()).collect();
    for hint in &latest {
        events.set_replacement_generation(Some(*hint));
        sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        relay.control_writes(),
        blocked,
        "the write is still blocked"
    );

    let mut received = Vec::new();
    while let Ok(ControlRead::Message(message)) = timeout(
        Duration::from_millis(300),
        read_control(&mut endpoint.control.recv, &mut endpoint.control.line),
    )
    .await
    {
        received.push(message);
    }
    assert_eq!(received.last(), Some(&hinted(generation, latest[2])));
    for skipped in &latest[..2] {
        assert!(
            !received.contains(&hinted(generation, *skipped)),
            "superseded snapshots are never written"
        );
    }
    assert_eq!(
        received.len(),
        blocked + 2,
        "every completed write, the blocked one, then only the latest"
    );
}

#[tokio::test]
async fn endpoint_tolerates_hints_and_keeps_its_connection() {
    let fixture = Fixture::new().expect("fixture");
    let generation = RelayRuntimeGeneration::generate();
    let replacement = RelayRuntimeGeneration::generate();
    let events = RelayTunnelEvents::new(generation);
    let (_relay, endpoint) = establish_pair(&fixture, events.clone(), no_credit()).await;
    let mut state = endpoint.event_state();

    events.set_replacement_generation(Some(replacement));
    timeout(
        STEP,
        state.wait_for(|state| state.replacement_generation == Some(replacement)),
    )
    .await
    .expect("hint arrives")
    .expect("endpoint follows control");

    assert_eq!(endpoint.relay_generation(), generation);
    assert!(
        timeout(Duration::from_millis(200), endpoint.closed())
            .await
            .is_err()
    );
}
