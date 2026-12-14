//! Placement withdrawal: commit on receipt, quiescence, `drain` confirmation, protocol failures
//! and the Relay's backstop close.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use super::*;
use crate::tunnel::{OpenTunnelStreamError, ProtocolFailure, UnconfirmedDrain, WithdrawalOutcome};

const WITHDRAW: &[u8] = b"{\"type\":\"withdraw\"}\n";

async fn pair(permits: usize) -> (Fixture, RelayTunnel, EndpointTunnel) {
    let fixture = Fixture::new().expect("fixture");
    let (relay, endpoint) = establish_pair(
        &fixture,
        RelayRuntimeGeneration::generate(),
        Arc::new(Semaphore::new(permits)),
    )
    .await;
    (fixture, relay, endpoint)
}

/// A production Relay and a raw Endpoint that has read the first snapshot.
async fn relay_with_raw_endpoint(fixture: &Fixture) -> (RelayTunnel, RawEndpoint) {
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
}

/// A production Endpoint and a raw Relay that sent the first snapshot.
async fn endpoint_with_raw_relay(fixture: &Fixture) -> (RawRelay, EndpointTunnel) {
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    endpoint_against_raw_relay(
        relay_connection,
        endpoint_connection,
        &current(RelayRuntimeGeneration::generate()),
    )
    .await
}

async fn wait_until_withdrawn(relay: &RelayTunnel) {
    timeout(STEP, async {
        while relay.accepts_visitors() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("withdrawal commits");
}

/// One open Visitor whose halves both peers still hold.
async fn active_visitor(
    relay: &RelayTunnel,
    endpoint: &mut EndpointTunnel,
) -> (
    super::super::RelayTunnelStream,
    super::super::EndpointTunnelStream,
) {
    let remote = relay.open_tunnel_stream(STEP).await.expect("Visitor");
    let local = timeout(STEP, endpoint.accept_tunnel_stream())
        .await
        .expect("assignment arrives")
        .expect("connection open");
    (remote, local)
}

/// Finish one Visitor in both directions and drop both peers' halves.
async fn finish_visitor(
    mut remote: super::super::RelayTunnelStream,
    mut local: super::super::EndpointTunnelStream,
) {
    local.write_all(b"done").await.expect("Endpoint bytes");
    local.shutdown().await.expect("Endpoint FIN");
    let mut received = Vec::new();
    remote.read_to_end(&mut received).await.expect("Relay EOF");
    assert_eq!(received, b"done");
    remote.shutdown().await.expect("Relay FIN");
    local
        .read_to_end(&mut Vec::new())
        .await
        .expect("Endpoint EOF");
    drop((remote, local));
}

#[tokio::test]
async fn a_complete_withdraw_line_commits_on_receipt() {
    let fixture = Fixture::new().expect("fixture");
    let (relay, mut endpoint) = relay_with_raw_endpoint(&fixture).await;

    // A partial line commits nothing.
    endpoint
        .control
        .write(&WITHDRAW[..WITHDRAW.len() - 1])
        .await;
    sleep(Duration::from_millis(50)).await;
    assert!(relay.accepts_visitors());

    endpoint.control.write(b"\n").await;
    wait_until_withdrawn(&relay).await;
    assert_eq!(
        relay.open_tunnel_stream(STEP).await.err(),
        Some(OpenTunnelStreamError::Closed)
    );
    // Withdrawal quiescence is immediate with no Visitors: `drain` follows.
    assert_eq!(endpoint.control.read_message().await, ControlMessage::Drain);
}

#[tokio::test]
async fn confirmation_waits_for_an_active_visitor_and_pending_opens_end() {
    let (_fixture, relay, mut endpoint) = pair(1).await;
    let (remote, local) = active_visitor(&relay, &mut endpoint).await;
    // With the only permit active, this open waits for credit and is not committed work.
    let pending = relay.open_tunnel_stream(STEP);
    tokio::pin!(pending);
    assert!(
        timeout(Duration::from_millis(50), &mut pending)
            .await
            .is_err()
    );

    let withdrawal = tokio::spawn(endpoint.withdrawal());
    assert_eq!(
        timeout(STEP, pending)
            .await
            .expect("pending open ends")
            .err(),
        Some(OpenTunnelStreamError::Closed)
    );
    sleep(Duration::from_millis(100)).await;
    assert!(
        !endpoint.withdrawal_confirmed(),
        "an active Visitor keeps the connection from quiescence"
    );

    finish_visitor(remote, local).await;
    assert_eq!(
        timeout(STEP, withdrawal)
            .await
            .expect("withdrawal finishes")
            .expect("task"),
        WithdrawalOutcome::Confirmed
    );
}

#[tokio::test]
async fn relay_closes_a_quiescent_connection_the_endpoint_leaves_open() {
    let fixture = Fixture::new().expect("fixture");
    let (relay, mut endpoint) = relay_with_raw_endpoint(&fixture).await;
    endpoint.control.write(WITHDRAW).await;
    assert_eq!(endpoint.control.read_message().await, ControlMessage::Drain);
    let drained_at = Instant::now();

    let closed = timeout(STEP, endpoint.session.closed())
        .await
        .expect("Relay enforces the close");
    let elapsed = drained_at.elapsed();
    assert!(
        elapsed >= fast_timing().post_quiescence_close - Duration::from_millis(50),
        "closed too early: {elapsed:?}"
    );
    assert_eq!(session_code(&closed), Some(0), "{closed:?}");
    drop(relay);
}

#[tokio::test]
async fn the_backstop_runs_even_when_the_endpoint_stops_reading() {
    let fixture = Fixture::new().expect("fixture");
    let (relay, mut endpoint) = relay_with_raw_endpoint(&fixture).await;
    // Never read `drain`: the backstop starts when it is queued, not when it is written.
    endpoint.control.write(WITHDRAW).await;
    let closed = timeout(STEP, relay.closed())
        .await
        .expect("Relay closes without the Endpoint reading");
    assert!(clean_close(&closed), "{closed:?}");
}

#[tokio::test]
async fn a_second_withdraw_is_a_protocol_failure() {
    let fixture = Fixture::new().expect("fixture");
    let (_relay, mut endpoint) = relay_with_raw_endpoint(&fixture).await;
    endpoint.control.write(WITHDRAW).await;
    endpoint.control.write(WITHDRAW).await;
    let closed = timeout(STEP, endpoint.session.closed())
        .await
        .expect("Relay closes");
    assert_eq!(session_code(&closed), Some(1), "{closed:?}");
}

#[tokio::test]
async fn the_endpoint_sends_exactly_one_withdraw() {
    let fixture = Fixture::new().expect("fixture");
    let (mut relay, endpoint) = endpoint_with_raw_relay(&fixture).await;
    let first = tokio::spawn(endpoint.withdrawal());
    let second = tokio::spawn(endpoint.withdrawal());
    assert_eq!(relay.control.read_message().await, ControlMessage::Withdraw);
    assert!(
        timeout(
            Duration::from_millis(100),
            read_control(&mut relay.control.recv, &mut relay.control.line)
        )
        .await
        .is_err(),
        "no second withdraw"
    );
    relay.control.send(&ControlMessage::Drain).await;
    for withdrawal in [first, second] {
        assert_eq!(
            timeout(STEP, withdrawal)
                .await
                .expect("finishes")
                .expect("task"),
            WithdrawalOutcome::Confirmed
        );
    }
    let closed = timeout(STEP, relay.session.closed())
        .await
        .expect("Endpoint closes");
    assert_eq!(session_code(&closed), Some(0), "{closed:?}");
}

#[tokio::test]
async fn drain_confirms_a_withdrawal_whenever_it_arrives() {
    let fixture = Fixture::new().expect("fixture");

    // `drain` before the withdrawal: nothing is sent and the withdrawal confirms at once.
    let (mut relay, endpoint) = endpoint_with_raw_relay(&fixture).await;
    relay.control.send(&ControlMessage::Drain).await;
    // A drain with no withdrawal is an ordinary drain: the idle Endpoint closes with code 0.
    let closed = timeout(STEP, relay.session.closed())
        .await
        .expect("drained Endpoint closes");
    assert_eq!(session_code(&closed), Some(0), "{closed:?}");
    assert!(
        !endpoint.withdrawal_confirmed(),
        "no withdrawal was started"
    );
    assert_eq!(
        timeout(STEP, endpoint.withdrawal())
            .await
            .expect("finishes"),
        WithdrawalOutcome::Confirmed
    );
    assert!(
        matches!(
            relay.control.read().await,
            ControlRead::Ended | ControlRead::Failed
        ),
        "no withdraw follows drain"
    );

    // `drain` racing the `withdraw` write.
    let (mut relay, endpoint) = endpoint_with_raw_relay(&fixture).await;
    let (_, withdrawal) = tokio::join!(
        relay.control.send(&ControlMessage::Drain),
        endpoint.withdrawal()
    );
    assert_eq!(withdrawal, WithdrawalOutcome::Confirmed);

    // `drain` after the `withdraw`.
    let (mut relay, endpoint) = endpoint_with_raw_relay(&fixture).await;
    let withdrawal = tokio::spawn(endpoint.withdrawal());
    assert_eq!(relay.control.read_message().await, ControlMessage::Withdraw);
    relay.control.send(&ControlMessage::Drain).await;
    assert_eq!(
        timeout(STEP, withdrawal)
            .await
            .expect("finishes")
            .expect("task"),
        WithdrawalOutcome::Confirmed
    );
}

#[tokio::test]
async fn control_violations_during_withdrawal_are_protocol_failures() {
    let fixture = Fixture::new().expect("fixture");

    // The Relay breaks the protocol: the Endpoint closes with code 1.
    let (mut relay, endpoint) = endpoint_with_raw_relay(&fixture).await;
    let withdrawal = tokio::spawn(endpoint.withdrawal());
    assert_eq!(relay.control.read_message().await, ControlMessage::Withdraw);
    relay.control.send(&ControlMessage::Withdraw).await;
    assert_eq!(
        timeout(STEP, withdrawal)
            .await
            .expect("finishes")
            .expect("task"),
        WithdrawalOutcome::ProtocolFailure(ProtocolFailure::Relay("unexpected-control-message"))
    );
    let closed = timeout(STEP, relay.session.closed())
        .await
        .expect("Endpoint closes");
    assert_eq!(session_code(&closed), Some(1), "{closed:?}");

    // Ending the control stream on a live session breaks it too.
    let (mut relay, endpoint) = endpoint_with_raw_relay(&fixture).await;
    let withdrawal = tokio::spawn(endpoint.withdrawal());
    assert_eq!(relay.control.read_message().await, ControlMessage::Withdraw);
    relay.control.send.finish().expect("control FIN");
    assert_eq!(
        timeout(STEP, withdrawal)
            .await
            .expect("finishes")
            .expect("task"),
        WithdrawalOutcome::ProtocolFailure(ProtocolFailure::Relay("control-stream-ended"))
    );

    // No peer acts on a received code: a Relay close with code 1 is connection loss.
    let (mut relay, endpoint) = endpoint_with_raw_relay(&fixture).await;
    let withdrawal = tokio::spawn(endpoint.withdrawal());
    assert_eq!(relay.control.read_message().await, ControlMessage::Withdraw);
    relay.session.close(1, b"protocol error");
    assert_eq!(
        timeout(STEP, withdrawal)
            .await
            .expect("finishes")
            .expect("task"),
        WithdrawalOutcome::Unconfirmed(UnconfirmedDrain::ConnectionLost)
    );
}

#[tokio::test]
async fn withdrawal_releases_idle_credit_and_confirms_after_local_visitors_finish() {
    let budget = Arc::new(Semaphore::new(8));
    let fixture = Fixture::new().expect("fixture");
    let (relay, mut endpoint) =
        establish_pair(&fixture, RelayRuntimeGeneration::generate(), budget.clone()).await;
    let (remote, local) = active_visitor(&relay, &mut endpoint).await;
    timeout(STEP, async {
        while endpoint.visitor_credit_counts() != (1, 7) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("credit converges");

    // Withdrawal stops replenishment, but offered credit stays reserved until `drain` confirms:
    // a Visitor the Relay commits first must still find its permit, even if a sibling is waiting
    // on the budget and `withdraw` has not been sent yet.
    let withdrawal = endpoint.withdrawal();
    let mut sibling = Box::pin(budget.clone().acquire_owned());
    assert!(
        timeout(Duration::from_millis(50), &mut sibling)
            .await
            .is_err()
    );
    assert_eq!(endpoint.visitor_credit_counts(), (1, 7));
    let (second_remote, second_local) = active_visitor(&relay, &mut endpoint).await;
    assert_eq!(endpoint.guard_rejections(), 0);
    assert_eq!(endpoint.visitor_credit_counts(), (2, 6));
    drop(sibling);

    let withdrawal = tokio::spawn(withdrawal);
    wait_until_withdrawn(&relay).await;
    assert!(!withdrawal.is_finished());

    finish_visitor(second_remote, second_local).await;
    finish_visitor(remote, local).await;
    let outcome = timeout(STEP, withdrawal)
        .await
        .expect("withdrawal finishes")
        .expect("task");
    assert_eq!(outcome, WithdrawalOutcome::Confirmed);
    // The Endpoint closes right after `drain`, well before the Relay's backstop close.
    timeout(fast_timing().post_quiescence_close / 2, relay.closed())
        .await
        .expect("the Endpoint closes the connection");
    assert_eq!(budget.available_permits(), 8);
}

#[tokio::test]
async fn a_received_confirmation_is_recorded_before_local_visitors_finish() {
    let (_fixture, relay, mut endpoint) = pair(4).await;
    let (mut remote, mut local) = active_visitor(&relay, &mut endpoint).await;
    // The Relay-side Visitor ends while the Endpoint handler still holds its lease.
    local.shutdown().await.expect("Endpoint FIN");
    remote
        .read_to_end(&mut Vec::new())
        .await
        .expect("Relay EOF");
    remote.shutdown().await.expect("Relay FIN");
    drop(remote);

    let withdrawal = tokio::spawn(endpoint.withdrawal());
    timeout(STEP, async {
        while !endpoint.withdrawal_confirmed() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("`drain` is recorded at once");
    assert!(
        !withdrawal.is_finished(),
        "the local lease is still draining"
    );

    local
        .read_to_end(&mut Vec::new())
        .await
        .expect("Endpoint EOF");
    drop(local);
    assert_eq!(
        timeout(STEP, withdrawal)
            .await
            .expect("finishes")
            .expect("task"),
        WithdrawalOutcome::Confirmed
    );
}

#[tokio::test]
async fn revocation_during_withdrawal_leaves_the_drain_unconfirmed() {
    let (_fixture, relay, mut endpoint) = pair(4).await;
    let (_remote, _local) = active_visitor(&relay, &mut endpoint).await;
    let withdrawal = tokio::spawn(endpoint.withdrawal());
    wait_until_withdrawn(&relay).await;

    relay.close(b"authorization revoked");
    let outcome = timeout(STEP, withdrawal)
        .await
        .expect("withdrawal finishes")
        .expect("task");
    assert_eq!(
        outcome,
        WithdrawalOutcome::Unconfirmed(UnconfirmedDrain::ConnectionLost)
    );
}
