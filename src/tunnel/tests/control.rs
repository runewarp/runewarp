//! The Tunnel control stream after establishment: failures close with code 1, unknown lines and
//! silence keep the connection, and the first Endpoint stream must be the control stream.

use super::*;
use crate::tunnel::control::{KIND_VISITOR_TCP, MAX_CONTROL_LINE};

/// How a test peer breaks the control stream it writes.
#[derive(Clone, Debug)]
enum Violation {
    Fin,
    Reset,
    Malformed,
    Truncated,
    TooLong,
    Message(ControlMessage),
}

async fn violate(control: &mut RawControl, violation: &Violation) {
    match violation {
        Violation::Fin => control.send.finish().expect("FIN"),
        Violation::Reset => control.send.reset(0).expect("reset"),
        Violation::Malformed => control.write(b"{\"type\":\n").await,
        Violation::Truncated => {
            control.write(b"{\"type\":\"drain\"}").await;
            control.send.finish().expect("FIN");
        }
        Violation::TooLong => control.write(&vec![b' '; MAX_CONTROL_LINE]).await,
        Violation::Message(message) => control.send(message).await,
    }
}

const SHARED_VIOLATIONS: [Violation; 5] = [
    Violation::Fin,
    Violation::Reset,
    Violation::Malformed,
    Violation::Truncated,
    Violation::TooLong,
];

#[tokio::test]
async fn relay_closes_with_code_one_when_the_endpoint_breaks_the_control_stream() {
    let fixture = Fixture::new().expect("fixture");
    let snapshot = current(RelayRuntimeGeneration::generate());
    for violation in SHARED_VIOLATIONS.into_iter().chain([
        Violation::Message(snapshot),
        Violation::Message(ControlMessage::Drain),
        // Only the Relay opens associations.
        Violation::Message(ControlMessage::AssociationOpen {
            context: 1,
            hostname: crate::PublicHostname::try_from("app.example.test").expect("hostname"),
        }),
    ]) {
        let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
        let (relay, (mut endpoint, _)) = tokio::join!(
            RelayTunnel::establish_with_timing(
                relay_connection,
                relay_hostname(),
                RelayRuntimeGeneration::generate(),
                fast_timing(),
            ),
            RawEndpoint::joined(endpoint_connection),
        );
        let relay = relay.expect("Relay");
        violate(&mut endpoint.control, &violation).await;
        let closed = timeout(STEP, endpoint.session.closed())
            .await
            .expect("Relay closes");
        assert_eq!(session_code(&closed), Some(1), "{violation:?}: {closed:?}");
        assert!(!relay.accepts_visitors());
    }
}

#[tokio::test]
async fn endpoint_closes_with_code_one_when_the_relay_breaks_the_control_stream() {
    let fixture = Fixture::new().expect("fixture");
    for violation in SHARED_VIOLATIONS.into_iter().chain([
        Violation::Message(ControlMessage::Withdraw),
        // Only the Endpoint rejects associations.
        Violation::Message(ControlMessage::AssociationReject {
            context: 1,
            reason: crate::tunnel::control::AssociationRejectReason::NoService,
        }),
    ]) {
        let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
        let (mut relay, endpoint) = endpoint_against_raw_relay(
            relay_connection,
            endpoint_connection,
            &current(RelayRuntimeGeneration::generate()),
        )
        .await;
        violate(&mut relay.control, &violation).await;
        let closed = timeout(STEP, relay.session.closed())
            .await
            .expect("Endpoint closes");
        assert_eq!(session_code(&closed), Some(1), "{violation:?}: {closed:?}");
        drop(endpoint);
    }
}

#[tokio::test]
async fn unknown_lines_and_silence_keep_the_connection_on_both_peers() {
    let fixture = Fixture::new().expect("fixture");
    let unknown = b"{\"type\":\"future\",\"field\":[1,2]}\n";
    // Well past both test deadlines.
    let quiet = fast_timing().initial_state_deadline * 2;

    let (relay, mut endpoint) = {
        let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
        let (relay, (endpoint, _)) = tokio::join!(
            RelayTunnel::establish_with_timing(
                relay_connection,
                relay_hostname(),
                RelayRuntimeGeneration::generate(),
                fast_timing(),
            ),
            RawEndpoint::joined(endpoint_connection),
        );
        (relay.expect("Relay"), endpoint)
    };
    endpoint.control.write(unknown).await;
    assert!(timeout(quiet, relay.closed()).await.is_err());
    assert!(relay.accepts_visitors());

    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let generation = RelayRuntimeGeneration::generate();
    let (mut raw_relay, endpoint) =
        endpoint_against_raw_relay(relay_connection, endpoint_connection, &current(generation))
            .await;
    raw_relay.control.write(unknown).await;
    assert!(timeout(quiet, endpoint.closed()).await.is_err());
    assert_eq!(endpoint.relay_generation(), generation);
}

#[tokio::test]
async fn relay_closes_with_code_one_when_the_first_endpoint_stream_is_not_control() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let relay = tokio::spawn(RelayTunnel::establish_with_timing(
        relay_connection,
        relay_hostname(),
        RelayRuntimeGeneration::generate(),
        fast_timing(),
    ));
    let session = timeout(
        STEP,
        web_transport_quinn::Session::connect(
            endpoint_connection,
            tunnel_url(RELAY_NAME, TUNNEL_PATH),
        ),
    )
    .await
    .expect("CONNECT answered")
    .expect("session");
    let (mut send, _recv) = session.open_bi().await.expect("stream");
    send.write_all(&kind_prefix(KIND_VISITOR_TCP))
        .await
        .expect("kind");
    assert!(matches!(
        timeout(STEP, relay)
            .await
            .expect("Relay ends")
            .expect("task"),
        Err(TunnelError::Incompatible("first-stream-not-control"))
    ));
    let closed = timeout(STEP, session.closed()).await.expect("closed");
    assert_eq!(session_code(&closed), Some(1), "{closed:?}");
}

#[tokio::test]
async fn stalled_streams_never_block_saturation_recovery_or_drain() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let budget = Arc::new(Semaphore::new(3));
    let endpoint = tokio::spawn({
        let budget = budget.clone();
        async move {
            EndpointTunnel::establish_with_timing(
                endpoint_connection,
                &relay_hostname(),
                budget,
                fast_timing(),
            )
            .await
        }
    });
    let mut relay = RawRelay::accept(relay_connection.clone()).await;
    relay
        .control
        .send(&current(RelayRuntimeGeneration::generate()))
        .await;
    let mut endpoint = timeout(STEP, endpoint)
        .await
        .expect("established")
        .expect("task")
        .expect("Endpoint");

    // A stalled WebTransport header, and a complete header with a stalled kind.
    let (mut stalled_header, _header_recv) =
        relay_connection.open_bi().await.expect("stream credit");
    stalled_header
        .write_all(&[0x40])
        .await
        .expect("partial header");
    let (_stalled_kind, _kind_recv) = relay.session.open_bi().await.expect("stream credit");

    let open_visitor = |session: web_transport_quinn::Session| async move {
        let (mut send, recv) = session.open_bi().await.expect("Visitor credit");
        send.write_all(&kind_prefix(KIND_VISITOR_TCP))
            .await
            .expect("kind");
        (send, recv)
    };
    let (mut first_send, _first_recv) = timeout(STEP, open_visitor(relay.session.clone()))
        .await
        .expect("the last slot admits a Visitor");
    let mut first = timeout(STEP, endpoint.accept_tunnel_stream())
        .await
        .expect("delivered")
        .expect("open");

    // Saturated: the stalls hold the other slots.
    assert!(
        timeout(
            Duration::from_millis(200),
            open_visitor(relay.session.clone())
        )
        .await
        .is_err()
    );

    // One completion admits exactly one replacement.
    first_send.finish().expect("Relay FIN");
    first
        .read_to_end(&mut Vec::new())
        .await
        .expect("Endpoint EOF");
    first.shutdown().await.expect("Endpoint FIN");
    drop(first);
    let (mut second_send, _second_recv) = timeout(STEP, open_visitor(relay.session.clone()))
        .await
        .expect("one replacement");
    let mut second = timeout(STEP, endpoint.accept_tunnel_stream())
        .await
        .expect("delivered")
        .expect("open");
    assert!(
        timeout(
            Duration::from_millis(300),
            open_visitor(relay.session.clone())
        )
        .await
        .is_err(),
        "exactly one replacement"
    );
    assert_eq!(endpoint.guard_rejections(), 0);

    // Neither stall holds up drain: once the active Visitor ends, the Endpoint closes.
    relay.control.send(&ControlMessage::Drain).await;
    second_send.finish().expect("Relay FIN");
    second
        .read_to_end(&mut Vec::new())
        .await
        .expect("Endpoint EOF");
    second.shutdown().await.expect("Endpoint FIN");
    drop(second);
    let closed = timeout(STEP, relay.session.closed())
        .await
        .expect("drain is not blocked");
    assert_eq!(session_code(&closed), Some(0), "{closed:?}");
}
