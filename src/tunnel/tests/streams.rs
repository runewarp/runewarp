//! WebTransport Visitor carrier tests: assignment, replenishment, limits, abort, load, and shutdown.

use std::sync::Arc;
use std::time::Duration;

use futures_util::FutureExt;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};

use super::{Fixture, STEP, establish_pair, fast_timing, relay_hostname};
use crate::tunnel::events::RelayRuntimeGeneration;
use crate::tunnel::{EndpointTunnel, OpenTunnelStreamError, RelayTunnel};

fn budget(permits: usize) -> Arc<Semaphore> {
    Arc::new(Semaphore::new(permits))
}

async fn stream_pair(permits: usize) -> (Fixture, RelayTunnel, EndpointTunnel) {
    let fixture = Fixture::new().expect("fixture");
    let (relay, endpoint) = establish_pair(
        &fixture,
        RelayRuntimeGeneration::generate(),
        budget(permits),
    )
    .await;
    (fixture, relay, endpoint)
}

#[tokio::test]
async fn assignment_delivers_initial_bytes_without_an_endpoint_round_trip_and_half_closes() {
    let (_fixture, relay, mut endpoint) = stream_pair(4).await;

    let mut relay_stream = relay
        .open_tunnel_stream(STEP)
        .await
        .expect("a stream is assigned");
    relay_stream
        .write_all(b"framing+client-hello")
        .await
        .expect("initial bytes sent");
    relay_stream.flush().await.expect("initial bytes flushed");
    let mut endpoint_stream = timeout(STEP, endpoint.accept_tunnel_stream())
        .await
        .expect("assignment arrives")
        .expect("connection open");

    let mut initial = [0_u8; 20];
    endpoint_stream
        .read_exact(&mut initial)
        .await
        .expect("initial bytes arrive");
    assert_eq!(&initial, b"framing+client-hello");

    endpoint_stream
        .write_all(b"server-hello")
        .await
        .expect("Endpoint bytes sent");
    endpoint_stream.shutdown().await.expect("Endpoint FIN");
    let mut from_endpoint = Vec::new();
    relay_stream
        .read_to_end(&mut from_endpoint)
        .await
        .expect("Relay reads to Endpoint FIN");
    assert_eq!(from_endpoint, b"server-hello");

    // The Relay direction stays open after the Endpoint's FIN.
    relay_stream
        .write_all(b"late")
        .await
        .expect("Relay bytes after half-close");
    relay_stream.shutdown().await.expect("Relay FIN");
    let mut from_relay = Vec::new();
    endpoint_stream
        .read_to_end(&mut from_relay)
        .await
        .expect("Endpoint reads to Relay FIN");
    assert_eq!(from_relay, b"late");
}

#[tokio::test]
async fn the_endpoint_budget_bounds_streams_and_released_streams_are_replenished() {
    let (_fixture, relay, mut endpoint) = stream_pair(2).await;

    let first = relay.open_tunnel_stream(STEP).await.expect("first stream");
    let _second = relay.open_tunnel_stream(STEP).await.expect("second stream");
    assert_eq!(
        relay
            .open_tunnel_stream(Duration::from_millis(200))
            .await
            .err(),
        Some(OpenTunnelStreamError::TimedOut)
    );

    // Releasing one Tunnel stream on both sides returns its permit to the budget.
    let endpoint_first = endpoint.accept_tunnel_stream().await.expect("first stream");
    drop((first, endpoint_first));

    relay
        .open_tunnel_stream(STEP)
        .await
        .expect("a replenished stream is assigned");
}

#[tokio::test]
async fn dropping_a_half_without_shutdown_resets_only_that_stream() {
    let (_fixture, relay, mut endpoint) = stream_pair(4).await;

    let relay_stream = relay.open_tunnel_stream(STEP).await.expect("first stream");
    let mut endpoint_stream = endpoint.accept_tunnel_stream().await.expect("first stream");
    let (_relay_read, mut relay_write) = relay_stream.into_split();
    relay_write.write_all(b"partial").await.expect("sent");
    relay_write.flush().await.expect("flushed");
    drop(relay_write);

    let mut received = Vec::new();
    let result = timeout(STEP, endpoint_stream.read_to_end(&mut received))
        .await
        .expect("the Endpoint observes the end");
    assert!(
        result.is_err(),
        "an aborted Visitor must not look like a clean end; read {received:?}"
    );

    // Other streams and the connection are unaffected.
    let mut other = relay.open_tunnel_stream(STEP).await.expect("next stream");
    other.write_all(b"ok").await.expect("sent");
    other.flush().await.expect("flushed");
    let mut other_endpoint = endpoint.accept_tunnel_stream().await.expect("next stream");
    let mut ok = [0_u8; 2];
    other_endpoint.read_exact(&mut ok).await.expect("received");
    assert_eq!(&ok, b"ok");
}

#[tokio::test]
async fn large_transfers_survive_a_slow_reader_in_both_directions() {
    const SIZE: usize = 8 * 1024 * 1024;
    let (_fixture, relay, mut endpoint) = stream_pair(4).await;
    let payload: Vec<u8> = (0..SIZE).map(|index| (index % 251) as u8).collect();
    let expected = Sha256::digest(&payload);

    let relay_stream = relay.open_tunnel_stream(STEP).await.expect("stream");
    let endpoint_stream = endpoint.accept_tunnel_stream().await.expect("stream");
    let (mut relay_read, mut relay_write) = relay_stream.into_split();
    let (mut endpoint_read, mut endpoint_write) = endpoint_stream.into_split();

    let to_endpoint = payload.clone();
    let relay_sends = tokio::spawn(async move {
        relay_write
            .write_all(&to_endpoint)
            .await
            .expect("Relay sends");
        relay_write.shutdown().await.expect("Relay FIN");
    });
    let to_relay = payload.clone();
    let endpoint_sends = tokio::spawn(async move {
        endpoint_write
            .write_all(&to_relay)
            .await
            .expect("Endpoint sends");
        endpoint_write.shutdown().await.expect("Endpoint FIN");
    });
    // The Endpoint reads slowly, in small pieces.
    let endpoint_reads = tokio::spawn(async move {
        let mut received = Vec::with_capacity(SIZE);
        let mut buffer = [0_u8; 16 * 1024];
        loop {
            let read = endpoint_read
                .read(&mut buffer)
                .await
                .expect("Endpoint reads");
            if read == 0 {
                return received;
            }
            received.extend_from_slice(&buffer[..read]);
            if received.len() % (512 * 1024) < buffer.len() {
                sleep(Duration::from_millis(5)).await;
            }
        }
    });
    let mut relay_received = Vec::with_capacity(SIZE);
    timeout(
        Duration::from_secs(30),
        relay_read.read_to_end(&mut relay_received),
    )
    .await
    .expect("Relay receives everything")
    .expect("Relay reads");

    let endpoint_received = timeout(Duration::from_secs(30), endpoint_reads)
        .await
        .expect("Endpoint receives everything")
        .expect("Endpoint reader task");
    timeout(STEP, relay_sends)
        .await
        .expect("Relay send finishes")
        .expect("Relay send task");
    timeout(STEP, endpoint_sends)
        .await
        .expect("Endpoint send finishes")
        .expect("Endpoint send task");
    assert_eq!(Sha256::digest(&endpoint_received), expected);
    assert_eq!(Sha256::digest(&relay_received), expected);
}

#[tokio::test]
async fn shutdown_seals_placement_and_lets_open_tunnel_streams_finish() {
    let (_fixture, relay, mut endpoint) = stream_pair(8).await;
    let relay = Arc::new(relay);
    let mut relay_stream = relay.open_tunnel_stream(STEP).await.expect("stream");
    let mut endpoint_stream = endpoint.accept_tunnel_stream().await.expect("stream");

    let shutdown = tokio::spawn({
        let relay = relay.clone();
        async move { relay.shutdown(STEP).await }
    });
    timeout(STEP, async {
        while relay.open_tunnel_stream(STEP).await.err() != Some(OpenTunnelStreamError::Closed) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("shutdown seals new Visitor opens");

    // The already-placed Visitor still completes in both directions.
    endpoint_stream.write_all(b"still").await.expect("sent");
    endpoint_stream.shutdown().await.expect("Endpoint FIN");
    let mut received = Vec::new();
    relay_stream
        .read_to_end(&mut received)
        .await
        .expect("Relay reads");
    assert_eq!(received, b"still");
    relay_stream.shutdown().await.expect("Relay FIN");
    let mut tail = Vec::new();
    endpoint_stream
        .read_to_end(&mut tail)
        .await
        .expect("Endpoint reads");
    drop((relay_stream, endpoint_stream));

    timeout(STEP, shutdown)
        .await
        .expect("shutdown finishes once the Tunnel stream ends")
        .expect("shutdown task");
}

#[tokio::test]
async fn graceful_shutdown_waits_for_the_endpoint_to_consume_the_final_tail() {
    let (_fixture, relay, mut endpoint) = stream_pair(1).await;
    let mut remote = relay.open_tunnel_stream(STEP).await.expect("Visitor");
    let mut local = endpoint.accept_tunnel_stream().await.expect("handoff");
    local.shutdown().await.expect("Endpoint half-close");
    remote
        .read_to_end(&mut Vec::new())
        .await
        .expect("Endpoint FIN");
    remote.write_all(b"tail").await.expect("final bytes");
    remote.shutdown().await.expect("Relay FIN enqueued");
    drop(remote);
    let shutdown = relay.shutdown(STEP);
    tokio::pin!(shutdown);
    assert!(
        timeout(Duration::from_millis(20), &mut shutdown)
            .await
            .is_err(),
        "local completion must not terminate the Endpoint's unread direction"
    );
    let mut tail = Vec::new();
    local
        .read_to_end(&mut tail)
        .await
        .expect("tail and FIN survive drain");
    assert_eq!(tail, b"tail");
    drop(local);
    timeout(STEP, shutdown)
        .await
        .expect("peer completion finishes shutdown");
}

#[tokio::test]
async fn graceful_shutdown_retains_visitors_queued_for_application_acceptance() {
    let (_fixture, relay, mut endpoint) = stream_pair(8).await;
    for index in 0..8 {
        let mut remote = relay.open_tunnel_stream(STEP).await.expect("Visitor");
        remote.write_all(&[index]).await.expect("tail");
        remote.shutdown().await.expect("Relay FIN");
    }
    // The intake task has reserved every handler, but the application has accepted none.
    wait_for_credit(&endpoint, 8, 0).await;
    let shutdown = relay.shutdown(STEP);
    tokio::pin!(shutdown);
    assert!(
        timeout(Duration::from_millis(20), &mut shutdown)
            .await
            .is_err()
    );
    let mut received = Vec::new();
    for _ in 0..8 {
        let mut stream = endpoint
            .accept_tunnel_stream()
            .await
            .expect("queued Visitor");
        let mut tail = Vec::new();
        stream.read_to_end(&mut tail).await.expect("tail and FIN");
        assert_eq!(tail.len(), 1);
        received.extend(tail);
    }
    received.sort_unstable();
    assert_eq!(received, (0..8).collect::<Vec<_>>());
    timeout(STEP, shutdown)
        .await
        .expect("queue drains without prolonging shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drain_releases_idle_credit_for_a_sibling_before_the_endpoint_finishes_its_tail() {
    use crate::tunnel::MAX_IDLE_VISITOR_CREDIT;

    timeout(Duration::from_secs(15), async {
        // Cover a full idle reserve, a pending refill, and a refill released during shutdown.
        for (total, race_refill) in [
            (MAX_IDLE_VISITOR_CREDIT + 1, false),
            (MAX_IDLE_VISITOR_CREDIT, false),
            (MAX_IDLE_VISITOR_CREDIT + 1, true),
        ] {
            let fixture = Fixture::new().expect("fixture");
            let permits = budget(total);
            let refill =
                race_refill.then(|| permits.clone().try_acquire_owned().expect("held refill"));
            let (relay, mut endpoint) = establish_pair(
                &fixture,
                RelayRuntimeGeneration::generate(),
                permits.clone(),
            )
            .await;
            wait_for_credit(&endpoint, 0, MAX_IDLE_VISITOR_CREDIT).await;
            let mut remote = relay.open_tunnel_stream(STEP).await.expect("Visitor");
            let mut local = endpoint.accept_tunnel_stream().await.expect("handoff");
            wait_for_credit(&endpoint, 1, total - 1 - usize::from(race_refill)).await;
            assert_eq!(permits.available_permits(), 0);
            local.shutdown().await.expect("Endpoint FIN");
            remote
                .read_to_end(&mut Vec::new())
                .await
                .expect("Relay EOF");
            remote.write_all(b"final tail").await.expect("tail");
            remote.shutdown().await.expect("Relay FIN enqueued");
            drop(remote);

            let relay = Arc::new(relay);
            let shutdown = tokio::spawn({
                let relay = relay.clone();
                async move { relay.shutdown(STEP).await }
            });
            // Make the pending refill ready while shutdown and the drain exchange run on other threads.
            drop(refill);
            // A retained Endpoint lease keeps the session alive while drain releases only idle credit.
            wait_for_credit(&endpoint, 1, 0).await;
            // This exact count also detects an uncancelled refill reserving a released permit.
            assert_eq!(permits.available_permits(), total - 1);
            assert!(!shutdown.is_finished());
            assert!(endpoint.closed().now_or_never().is_none());

            let (sibling_relay, mut sibling_endpoint) = establish_pair(
                &fixture,
                RelayRuntimeGeneration::generate(),
                permits.clone(),
            )
            .await;
            wait_for_credit(&sibling_endpoint, 0, total - 1).await;
            let mut sibling_remote = sibling_relay
                .open_tunnel_stream(STEP)
                .await
                .expect("reclaimed credit");
            sibling_remote
                .write_all(b"sibling")
                .await
                .expect("sibling bytes");
            sibling_remote.shutdown().await.expect("sibling FIN");
            let mut sibling_local = sibling_endpoint
                .accept_tunnel_stream()
                .await
                .expect("sibling Visitor");
            let mut bytes = Vec::new();
            sibling_local
                .read_to_end(&mut bytes)
                .await
                .expect("sibling EOF");
            assert_eq!(bytes, b"sibling");
            assert_eq!(
                endpoint.visitor_credit_counts(),
                (1, 0),
                "drained connection never refills"
            );

            let mut tail = Vec::new();
            local
                .read_to_end(&mut tail)
                .await
                .expect("original tail and FIN survive drain");
            assert_eq!(tail, b"final tail");
            let (read, write) = local.into_split();
            drop(read);
            assert_eq!(
                endpoint.visitor_credit_counts(),
                (1, 0),
                "last half retains the active lease"
            );
            drop(write);
            timeout(STEP, shutdown)
                .await
                .expect("completion ack closes Tunnel")
                .expect("shutdown task");
            wait_for_credit(&endpoint, 0, 0).await;
            sibling_endpoint.close();
            drop((sibling_local, sibling_remote));
            timeout(STEP, async {
                while permits.available_permits() != total {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("all permits recover with both Endpoint handles retained");
            assert_eq!(endpoint.guard_rejections(), 0);
            assert_eq!(sibling_endpoint.guard_rejections(), 0);
        }
    })
    .await
    .expect("bounded idle-credit reclamation and final-tail completion");
}

#[tokio::test]
async fn graceful_shutdown_deadline_still_resets_an_endpoint_retaining_a_visitor() {
    let (_fixture, relay, mut endpoint) = stream_pair(1).await;
    let mut remote = relay.open_tunnel_stream(STEP).await.expect("Visitor");
    let mut local = endpoint.accept_tunnel_stream().await.expect("handoff");
    local.shutdown().await.expect("Endpoint FIN");
    remote
        .read_to_end(&mut Vec::new())
        .await
        .expect("Relay EOF");
    remote.shutdown().await.expect("Relay FIN");
    drop(remote);
    timeout(STEP, relay.shutdown(Duration::from_millis(20)))
        .await
        .expect("original deadline remains bounded");
    timeout(STEP, endpoint.closed())
        .await
        .expect("the deadline closes the retained connection");
    // Both FINs arrived before the close, so the retained Visitor ends instead of hanging.
    timeout(STEP, local.read_to_end(&mut Vec::new()))
        .await
        .expect("the retained Visitor ends")
        .expect("its FIN was delivered");
}

#[tokio::test]
async fn a_closed_connection_opens_no_tunnel_streams() {
    let (_fixture, relay, endpoint) = stream_pair(4).await;
    drop(endpoint);
    timeout(STEP, async {
        while relay
            .open_tunnel_stream(Duration::from_millis(50))
            .await
            .err()
            != Some(OpenTunnelStreamError::Closed)
        {}
    })
    .await
    .expect("the Relay observes the closed connection");
}

#[tokio::test]
async fn visitors_use_relay_opened_webtransport_streams_with_permit_backed_credit() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let raw_relay = relay_connection.clone();
    let permits = budget(2);
    let hostname = relay_hostname();
    let (relay, endpoint) = tokio::join!(
        RelayTunnel::establish_with_timing(
            relay_connection,
            relay_hostname(),
            RelayRuntimeGeneration::generate(),
            fast_timing()
        ),
        EndpointTunnel::establish_with_timing(
            endpoint_connection,
            &hostname,
            permits.clone(),
            fast_timing()
        ),
    );
    let _relay = relay.expect("Relay");
    let mut endpoint = endpoint.expect("Endpoint");
    // Session 0 is the Endpoint's CONNECT stream. A raw WebTransport prefix and kind 0x01 prove
    // the carrier independently of the Relay adapter and need no Endpoint exchange.
    let (mut send, _recv) = timeout(STEP, raw_relay.open_bi())
        .await
        .expect("permit-backed QUIC credit")
        .expect("open");
    send.write_all(&[0x40, 0x41, 0, 0x01, b'v'])
        .await
        .expect("WT prefix, kind and Visitor byte");
    let mut visitor = timeout(STEP, endpoint.accept_tunnel_stream())
        .await
        .expect("delivery")
        .expect("Visitor");
    assert_eq!(visitor.read_u8().await.expect("Visitor byte"), b'v');
    assert_eq!(
        permits.available_permits(),
        0,
        "idle and active each reserve capacity"
    );
}

async fn wait_for_credit(endpoint: &EndpointTunnel, active: usize, idle: usize) {
    timeout(STEP, async {
        while endpoint.visitor_credit_counts() != (active, idle) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("permit ownership converges");
}

#[tokio::test]
async fn a_full_idle_credit_burst_and_concurrency_up_to_the_aggregate_budget_have_no_resets() {
    use crate::tunnel::MAX_IDLE_VISITOR_CREDIT;
    timeout(Duration::from_secs(10), async {
        let (_fixture, relay, mut endpoint) = stream_pair(1024).await;
        wait_for_credit(&endpoint, 0, MAX_IDLE_VISITOR_CREDIT).await;
        let mut relays = Vec::new();
        // Deliberately leave application acceptance unpolled throughout the first T opens.
        for _ in 0..MAX_IDLE_VISITOR_CREDIT {
            let mut stream = relay.open_tunnel_stream(STEP).await.expect("burst credit");
            stream.write_all(b"v").await.expect("Visitor byte");
            stream.flush().await.expect("flush");
            relays.push(stream);
        }
        let mut endpoints = Vec::new();
        for _ in 0..MAX_IDLE_VISITOR_CREDIT {
            let mut stream = endpoint
                .accept_tunnel_stream()
                .await
                .expect("burst Visitor");
            assert_eq!(stream.read_u8().await.expect("not reset"), b'v');
            endpoints.push(stream);
        }
        for index in MAX_IDLE_VISITOR_CREDIT..1024 {
            let stream = match relay.open_tunnel_stream(STEP).await {
                Ok(stream) => stream,
                Err(error) => panic!(
                    "Visitor {}: {error:?}; Endpoint active+idle={:?}, guard resets={}",
                    index + 1,
                    endpoint.visitor_credit_counts(),
                    endpoint.guard_rejections()
                ),
            };
            relays.push(stream);
            endpoints.push(
                endpoint
                    .accept_tunnel_stream()
                    .await
                    .expect("Visitor beyond T"),
            );
        }
        wait_for_credit(&endpoint, 1024, 0).await;
        assert_eq!(endpoint.guard_rejections(), 0);
        assert_eq!(
            relay
                .open_tunnel_stream(Duration::from_millis(20))
                .await
                .err(),
            Some(OpenTunnelStreamError::TimedOut)
        );
        drop((relays, endpoints));
        wait_for_credit(&endpoint, 0, MAX_IDLE_VISITOR_CREDIT).await;
        assert_eq!(endpoint.guard_rejections(), 0);
    })
    .await
    .expect("bounded burst and capacity test");
}

#[tokio::test]
async fn finished_visitors_release_handlers_before_replacement_work_under_normal_load() {
    let (_fixture, relay, mut endpoint) = stream_pair(2).await;
    // Complete both directions, retaining the read half after the write half finishes, as the
    // production proxy does. Its handler releases the completed stream before awaiting more work.
    for _ in 0..32 {
        let mut remote = relay
            .open_tunnel_stream(STEP)
            .await
            .expect("Visitor credit");
        let stream = endpoint.accept_tunnel_stream().await.expect("Visitor");
        let (mut read, mut write) = stream.into_split();
        remote.shutdown().await.expect("Relay FIN");
        let mut bytes = Vec::new();
        read.read_to_end(&mut bytes).await.expect("Endpoint EOF");
        write.shutdown().await.expect("Endpoint FIN");
        drop(write);
        assert_eq!(
            endpoint.visitor_credit_counts().0,
            1,
            "read half retains handler permit"
        );
        remote.read_to_end(&mut bytes).await.expect("Relay EOF");
        drop((read, remote));
    }
    wait_for_credit(&endpoint, 0, 2).await;
    assert_eq!(endpoint.guard_rejections(), 0);
}

#[tokio::test]
async fn credit_exhaustion_waits_until_both_handler_halves_release_and_recovers() {
    let (_fixture, relay, mut endpoint) = stream_pair(1).await;
    let first = relay.open_tunnel_stream(STEP).await.expect("first credit");
    let (read, write) = endpoint
        .accept_tunnel_stream()
        .await
        .expect("first Visitor")
        .into_split();
    let next = relay.open_tunnel_stream(STEP);
    tokio::pin!(next);
    assert!(
        timeout(Duration::from_millis(20), &mut next).await.is_err(),
        "waits at budget"
    );
    drop(read);
    assert!(
        timeout(Duration::from_millis(20), &mut next).await.is_err(),
        "one half still owns permit"
    );
    drop((write, first));
    let next = timeout(STEP, next)
        .await
        .expect("release wakes open")
        .expect("credit restored");
    let local = endpoint
        .accept_tunnel_stream()
        .await
        .expect("replacement Visitor");
    wait_for_credit(&endpoint, 1, 0).await;
    drop((next, local));
    wait_for_credit(&endpoint, 0, 1).await;
    assert_eq!(endpoint.guard_rejections(), 0);
}

#[tokio::test]
async fn two_connections_share_the_budget_and_quiet_connections_hold_at_most_t_permits() {
    use crate::tunnel::MAX_IDLE_VISITOR_CREDIT;
    let fixture = Fixture::new().expect("fixture");
    let permits = budget(MAX_IDLE_VISITOR_CREDIT + 2);
    let (_first_relay, first_endpoint) = establish_pair(
        &fixture,
        RelayRuntimeGeneration::generate(),
        permits.clone(),
    )
    .await;
    wait_for_credit(&first_endpoint, 0, MAX_IDLE_VISITOR_CREDIT).await;
    let (second_relay, mut second_endpoint) = establish_pair(
        &fixture,
        RelayRuntimeGeneration::generate(),
        permits.clone(),
    )
    .await;
    wait_for_credit(&second_endpoint, 0, 2).await;
    assert_eq!(permits.available_permits(), 0);
    let first = second_relay
        .open_tunnel_stream(STEP)
        .await
        .expect("second connection credit");
    let local = second_endpoint
        .accept_tunnel_stream()
        .await
        .expect("Visitor");
    wait_for_credit(&second_endpoint, 1, 1).await;
    let second = second_relay
        .open_tunnel_stream(STEP)
        .await
        .expect("remaining credit");
    assert_eq!(
        second_relay
            .open_tunnel_stream(Duration::from_millis(20))
            .await
            .err(),
        Some(OpenTunnelStreamError::TimedOut)
    );
    drop(first_endpoint);
    let second_local = second_endpoint
        .accept_tunnel_stream()
        .await
        .expect("second Visitor");
    wait_for_credit(&second_endpoint, 2, MAX_IDLE_VISITOR_CREDIT).await;
    assert_eq!(second_endpoint.guard_rejections(), 0);
    drop((first, second, local, second_local));
}

#[tokio::test]
async fn credit_gauges_follow_offer_assignment_release_and_idle_stop() {
    let fixture = Fixture::new().expect("fixture");
    let (_relay, endpoint) = fixture.connect().await.expect("handshake");
    let gauges = crate::metrics::CreditGauges::default();
    let credits =
        crate::tunnel::credit::VisitorCredits::new(endpoint, budget(4), None, gauges.clone());
    for _ in 0..3 {
        credits.offer(
            credits
                .budget()
                .acquire_owned()
                .await
                .expect("reserved permit"),
        );
    }
    assert_eq!((gauges.available.get(), gauges.active.get()), (3, 0));
    let first = credits.assign().expect("idle credit");
    let second = credits.assign().expect("idle credit");
    assert_eq!((gauges.available.get(), gauges.active.get()), (1, 2));
    drop(first);
    assert_eq!((gauges.available.get(), gauges.active.get()), (1, 1));
    credits.stop_idle();
    assert_eq!((gauges.available.get(), gauges.active.get()), (0, 1));
    drop(second);
    assert_eq!((gauges.available.get(), gauges.active.get()), (0, 0));
}

#[tokio::test]
async fn exhausted_budget_counts_a_saturated_rejection() {
    use crate::metrics::test_support::sample;
    let fixture = Fixture::new().expect("fixture");
    let (_relay, endpoint) = fixture.connect().await.expect("handshake");
    let metrics = crate::metrics::EndpointMetrics::new(false);
    let credits = crate::tunnel::credit::VisitorCredits::new(
        endpoint,
        budget(1),
        None,
        metrics.credit_gauges(),
    );
    let held = credits.assign().expect("the only permit");
    assert!(credits.assign().is_none(), "the budget is exhausted");
    drop(held);
    let text = metrics.render();
    assert_eq!(
        sample(
            &text,
            r#"runewarp_endpoint_visitors_rejected_total{reason="saturated"}"#
        ),
        Some(1.0)
    );
    assert_eq!(
        sample(&text, "runewarp_endpoint_visitors_handled_total"),
        Some(1.0)
    );
}

#[tokio::test]
async fn explicit_reserved_credit_eight_to_nine_is_advertised_without_extra_capacity() {
    let fixture = Fixture::new().expect("fixture");
    let (relay, endpoint) = fixture.connect().await.expect("handshake");
    // No H3 driver: this isolates Quinn's explicit application credit updates.
    let credits = crate::tunnel::credit::VisitorCredits::new(
        endpoint,
        budget(9),
        None,
        crate::metrics::CreditGauges::default(),
    );
    for _ in 0..8 {
        credits.offer(
            credits
                .budget()
                .acquire_owned()
                .await
                .expect("reserved permit"),
        );
    }
    let mut streams = Vec::new();
    for _ in 0..8 {
        streams.push(
            timeout(STEP, relay.open_bi())
                .await
                .expect("eight credits")
                .expect("stream"),
        );
    }
    credits.offer(
        credits
            .budget()
            .acquire_owned()
            .await
            .expect("ninth permit"),
    );
    streams.push(
        timeout(Duration::from_millis(200), relay.open_bi())
            .await
            .expect("ninth reserved credit advertised")
            .expect("stream"),
    );
    assert!(
        timeout(Duration::from_millis(20), relay.open_bi())
            .await
            .is_err(),
        "no tenth credit without a permit"
    );
}

#[tokio::test]
async fn finished_transport_credit_is_guarded_until_the_handler_releases_its_permit() {
    let (_fixture, relay, mut endpoint) = stream_pair(1).await;
    let mut remote = relay.open_tunnel_stream(STEP).await.expect("first credit");
    let mut local = endpoint
        .accept_tunnel_stream()
        .await
        .expect("first Visitor");
    remote.shutdown().await.expect("Relay FIN");
    local
        .read_to_end(&mut Vec::new())
        .await
        .expect("Endpoint EOF");
    local.shutdown().await.expect("Endpoint FIN");
    remote
        .read_to_end(&mut Vec::new())
        .await
        .expect("Relay EOF");
    // Quinn can free FIN/ACK/EOF transport state while the handler retains both handles.
    let mut excess = relay
        .open_tunnel_stream(STEP)
        .await
        .expect("irrevocable replacement credit");
    assert!(
        timeout(STEP, excess.read_u8())
            .await
            .expect("guard resets promptly")
            .is_err()
    );
    assert!(
        timeout(Duration::from_millis(20), endpoint.accept_tunnel_stream())
            .await
            .is_err(),
        "guard never hands excess work to a handler"
    );
    assert_eq!(endpoint.guard_rejections(), 1);
    assert_eq!(endpoint.visitor_credit_counts(), (1, 0));
    drop((remote, local, excess));
    let next = relay
        .open_tunnel_stream(STEP)
        .await
        .expect("credit recovers");
    let local = endpoint.accept_tunnel_stream().await.expect("next Visitor");
    drop((next, local));
    wait_for_credit(&endpoint, 0, 1).await;
}

#[tokio::test]
async fn wrong_stale_and_truncated_prefixes_never_reach_visitor_handlers() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let raw = relay_connection.clone();
    let hostname = relay_hostname();
    let (relay, endpoint) = tokio::join!(
        RelayTunnel::establish(
            relay_connection,
            relay_hostname(),
            RelayRuntimeGeneration::generate()
        ),
        EndpointTunnel::establish(endpoint_connection, &hostname, budget(4)),
    );
    let relay = relay.expect("Relay");
    let mut endpoint = endpoint.expect("Endpoint");
    wait_for_credit(&endpoint, 0, 4).await;
    // Bad WebTransport headers: the crate drops the stream with STOP_SENDING and FIN, before any
    // permit or handler.
    for (prefix, finish) in [
        (&[0x40, 0x41, 4][..], false),       // session 4 does not exist
        (&[0x40, 0x41, 0x40, 4][..], false), // session 4, two-byte varint
        (&[0x40, 0x41][..], true),           // FIN before the session ID
        (&[0x40, 0x41, 0x40][..], true),     // truncated session ID
        (&[0x40][..], true),                 // truncated stream type
    ] {
        let (mut send, mut recv) = timeout(STEP, raw.open_bi())
            .await
            .expect("credit")
            .expect("stream");
        send.write_all(prefix).await.expect("prefix");
        if finish {
            send.finish().expect("FIN");
        }
        let read = timeout(STEP, recv.read_chunk(1, false))
            .await
            .expect("invalid prefix rejected");
        assert!(!matches!(read, Ok(Some(_))), "{prefix:x?}: no data");
        let stopped = timeout(STEP, send.stopped())
            .await
            .expect("send stopped")
            .expect("stop result");
        // A fully ACKed FIN may win the race with STOP_SENDING.
        assert!(finish || stopped.is_some(), "{prefix:x?}: STOP_SENDING");
    }
    assert_eq!(endpoint.visitor_credit_counts(), (0, 4));
    // Valid headers with a kind other than Visitor TCP take a permit, then reset that stream only.
    for kind in [0x00, 0x02] {
        let (mut send, mut recv) = timeout(STEP, raw.open_bi())
            .await
            .expect("credit")
            .expect("stream");
        send.write_all(&[0x40, 0x41, 0, kind, b'x'])
            .await
            .expect("prefix and kind");
        let read = timeout(STEP, recv.read_chunk(1, false))
            .await
            .expect("wrong kind rejected");
        assert!(
            matches!(read, Err(quinn::ReadError::Reset(_))),
            "kind {kind}: reset, got {read:?}"
        );
        wait_for_credit(&endpoint, 0, 4).await;
    }
    assert!(
        timeout(Duration::from_millis(20), endpoint.accept_tunnel_stream())
            .await
            .is_err()
    );
    let _remote = relay
        .open_tunnel_stream(STEP)
        .await
        .expect("valid session still works");
    let _local = endpoint
        .accept_tunnel_stream()
        .await
        .expect("valid Visitor");
    assert_eq!(endpoint.guard_rejections(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_completion_drop_and_replenishment_preserve_capacity_without_resets() {
    // Normal load has handler headroom even while finished transports await application Drop.
    concurrent_completion(64, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn saturated_completion_replenishes_without_resets_after_handlers_release() {
    // Exhaust the budget, but release each round's handlers before replacement work starts.
    concurrent_completion(32, true).await;
}

async fn concurrent_completion(permits: usize, release_barrier: bool) {
    timeout(Duration::from_secs(20), async {
        let (_fixture, relay, mut endpoint) = stream_pair(permits).await;
        let barrier = release_barrier.then(|| Arc::new(tokio::sync::Barrier::new(64)));
        let relay = Arc::new(relay);
        let mut remote_tasks = tokio::task::JoinSet::new();
        for worker in 0..32 {
            let relay = relay.clone();
            let barrier = barrier.clone();
            remote_tasks.spawn(async move {
                for iteration in 0..32 {
                    let mut stream = relay
                        .open_tunnel_stream(STEP)
                        .await
                        .expect("concurrent credit");
                    stream
                        .write_all(&[worker, iteration])
                        .await
                        .expect("request");
                    stream.shutdown().await.expect("Relay FIN");
                    let mut response = Vec::new();
                    stream.read_to_end(&mut response).await.expect("Relay EOF");
                    assert_eq!(response, [worker, iteration]);
                    if let Some(barrier) = &barrier {
                        barrier.wait().await;
                    }
                    tokio::task::yield_now().await;
                }
            });
        }
        let mut handlers = tokio::task::JoinSet::new();
        for _ in 0..1024 {
            let stream = loop {
                tokio::select! {
                    stream = endpoint.accept_tunnel_stream() => break stream.expect("Visitor handoff"),
                    result = remote_tasks.join_next(), if !remote_tasks.is_empty() => {
                        if let Some(Err(error)) = result {
                            panic!("Relay worker failed: {error}; active+idle={:?}, guard resets={}", endpoint.visitor_credit_counts(), endpoint.guard_rejections());
                        }
                    }
                }
            };
            let barrier = barrier.clone();
            handlers.spawn(async move {
                let (mut read, mut write) = stream.into_split();
                let mut request = Vec::new();
                read.read_to_end(&mut request).await.expect("Endpoint EOF");
                write.write_all(&request).await.expect("response");
                write.shutdown().await.expect("Endpoint FIN");
                // Exercise both final-half orders while Quinn's driver runs on other threads.
                if request[0] % 2 == 0 {
                    drop(read);
                    tokio::task::yield_now().await;
                    drop(write);
                } else {
                    drop(write);
                    tokio::task::yield_now().await;
                    drop(read);
                }
                if let Some(barrier) = &barrier {
                    barrier.wait().await;
                }
            });
        }
        while let Some(result) = handlers.join_next().await {
            result.expect("handler");
        }
        while let Some(result) = remote_tasks.join_next().await {
            result.expect("Relay worker");
        }
        wait_for_credit(&endpoint, 0, permits).await;
        assert_eq!(endpoint.guard_rejections(), 0);
    })
    .await
    .expect("bounded concurrent stress");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connection_loss_releases_idle_and_active_permits_across_shared_connections() {
    let fixture = Fixture::new().expect("fixture");
    let permits = budget(512);
    let (relay, mut endpoint) = establish_pair(
        &fixture,
        RelayRuntimeGeneration::generate(),
        permits.clone(),
    )
    .await;
    let (other_relay, mut other_endpoint) = establish_pair(
        &fixture,
        RelayRuntimeGeneration::generate(),
        permits.clone(),
    )
    .await;
    let mut remotes = Vec::new();
    let mut locals = Vec::new();
    for index in 0..64 {
        let (relay, endpoint) = if index % 2 == 0 {
            (&relay, &mut endpoint)
        } else {
            (&other_relay, &mut other_endpoint)
        };
        remotes.push(relay.open_tunnel_stream(STEP).await.expect("credit"));
        locals.push(endpoint.accept_tunnel_stream().await.expect("Visitor"));
    }
    relay.close(b"connection loss");
    other_endpoint.close();
    timeout(STEP, endpoint.closed()).await.expect("remote loss");
    timeout(STEP, other_relay.closed())
        .await
        .expect("local close");
    for local in &mut locals {
        assert!(
            timeout(STEP, local.read_u8())
                .await
                .expect("Visitor terminated")
                .is_err()
        );
    }
    drop((locals, remotes));
    timeout(STEP, async {
        while permits.available_permits() != 512 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("all idle and active capacity returned with Endpoint handles retained");
    assert_eq!(endpoint.guard_rejections(), 0);
    assert_eq!(other_endpoint.guard_rejections(), 0);
}

#[tokio::test]
async fn zero_effective_budget_establishes_signaling_without_visitor_credit() {
    let (_fixture, relay, endpoint) = stream_pair(0).await;
    assert_eq!(endpoint.visitor_credit_counts(), (0, 0));
    assert_eq!(
        relay
            .open_tunnel_stream(Duration::from_millis(50))
            .await
            .err(),
        Some(OpenTunnelStreamError::TimedOut)
    );
    assert_eq!(endpoint.visitor_credit_counts(), (0, 0));
    assert_eq!(endpoint.guard_rejections(), 0);
}

/// The Relay's default `stream_open_timeout`.
const OPEN_DEADLINE: Duration = Duration::from_secs(5);
/// Single-release recovery must land well inside [`OPEN_DEADLINE`].
const PROMPT_RECOVERY: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug)]
enum SingleRelease {
    Fin,
    RelayAbort,
    EndpointAbort,
}

/// Fill `permits` Visitors on one connection, retaining their handlers.
async fn fill_budget(
    relay: &RelayTunnel,
    endpoint: &mut EndpointTunnel,
    permits: usize,
) -> (
    Vec<crate::tunnel::RelayTunnelStream>,
    Vec<crate::tunnel::EndpointTunnelStream>,
) {
    use crate::tunnel::MAX_IDLE_VISITOR_CREDIT;
    wait_for_credit(endpoint, 0, permits.min(MAX_IDLE_VISITOR_CREDIT)).await;
    let mut relays = Vec::new();
    let mut endpoints = Vec::new();
    for _ in 0..permits {
        let mut stream = relay.open_tunnel_stream(STEP).await.expect("fill credit");
        stream.write_all(b"v").await.expect("Visitor byte");
        stream.flush().await.expect("flush");
        relays.push(stream);
        let mut local = endpoint.accept_tunnel_stream().await.expect("Visitor");
        assert_eq!(local.read_u8().await.expect("not reset"), b'v');
        endpoints.push(local);
    }
    wait_for_credit(endpoint, permits, 0).await;
    (relays, endpoints)
}

async fn release_one(
    mut remote: crate::tunnel::RelayTunnelStream,
    local: crate::tunnel::EndpointTunnelStream,
    release: SingleRelease,
) {
    let mut bytes = Vec::new();
    match release {
        SingleRelease::Fin => {
            let (mut read, mut write) = local.into_split();
            remote.shutdown().await.expect("Relay FIN");
            read.read_to_end(&mut bytes).await.expect("Endpoint EOF");
            write.shutdown().await.expect("Endpoint FIN");
            remote.read_to_end(&mut bytes).await.expect("Relay EOF");
        }
        SingleRelease::RelayAbort => {
            drop(remote);
            let mut local = local;
            assert!(local.read_to_end(&mut bytes).await.is_err(), "Relay reset");
        }
        SingleRelease::EndpointAbort => {
            drop(local);
            assert!(
                remote.read_to_end(&mut bytes).await.is_err(),
                "Endpoint reset"
            );
        }
    }
}

/// At a full budget, one completion or abort admits exactly one waiting Visitor through the
/// production Endpoint path well before the open deadline. Quinn batches replacement
/// MAX_STREAMS at budget / 8, so this needs the Endpoint's re-advertise window from budget 8.
async fn single_release_admits_exactly_one_replacement(permits: usize, release: SingleRelease) {
    let (_fixture, relay, mut endpoint) = stream_pair(permits).await;
    let (mut relays, mut endpoints) = fill_budget(&relay, &mut endpoint, permits).await;
    // Two Visitors already wait at capacity when one releases.
    let first = relay.open_tunnel_stream(OPEN_DEADLINE);
    let second = relay.open_tunnel_stream(OPEN_DEADLINE);
    tokio::pin!(first, second);
    assert!(
        timeout(Duration::from_millis(50), &mut first)
            .await
            .is_err()
    );
    assert!(
        timeout(Duration::from_millis(50), &mut second)
            .await
            .is_err()
    );
    let remote = relays.pop().expect("filled");
    let local = endpoints.pop().expect("filled");
    release_one(remote, local, release).await;

    let started = tokio::time::Instant::now();
    let (opened, waiting) = match futures_util::future::select(first, second).await {
        futures_util::future::Either::Left(done) => done,
        futures_util::future::Either::Right(done) => done,
    };
    let mut next = match opened {
        Ok(stream) => stream,
        Err(error) => panic!(
            "budget {permits} {release:?}: {error:?} after {:?}; Endpoint active+idle={:?}, guard resets={}",
            started.elapsed(),
            endpoint.visitor_credit_counts(),
            endpoint.guard_rejections()
        ),
    };
    let elapsed = started.elapsed();
    assert!(
        elapsed < PROMPT_RECOVERY,
        "budget {permits} {release:?}: replacement took {elapsed:?}"
    );
    next.write_all(b"replacement").await.expect("Relay bytes");
    next.flush().await.expect("flush");
    let mut local = timeout(STEP, endpoint.accept_tunnel_stream())
        .await
        .expect("replacement handoff")
        .expect("connection open");
    let mut request = [0_u8; 11];
    local.read_exact(&mut request).await.expect("not reset");
    assert_eq!(&request, b"replacement");

    // Several re-advertise periods pass without admitting the other waiting Visitor.
    assert!(
        timeout(Duration::from_millis(350), waiting).await.is_err(),
        "budget {permits} {release:?}: exactly one replacement"
    );

    local.write_all(b"reply").await.expect("Endpoint bytes");
    local.shutdown().await.expect("Endpoint FIN");
    let mut reply = Vec::new();
    next.read_to_end(&mut reply)
        .await
        .expect("Relay reads to FIN");
    assert_eq!(reply, b"reply");
    next.write_all(b"tail")
        .await
        .expect("Relay bytes after half-close");
    next.shutdown().await.expect("Relay FIN");
    let mut tail = Vec::new();
    local
        .read_to_end(&mut tail)
        .await
        .expect("Endpoint reads to FIN");
    assert_eq!(tail, b"tail");
    assert_eq!(endpoint.guard_rejections(), 0);
    assert_eq!(endpoint.visitor_credit_counts(), (permits, 0));
}

macro_rules! single_release_matrix {
    ($($name:ident: $permits:expr, $release:expr;)*) => {$(
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn $name() {
            timeout(
                Duration::from_secs(20),
                single_release_admits_exactly_one_replacement($permits, $release),
            )
            .await
            .expect("bounded single-release recovery");
        }
    )*};
}

single_release_matrix! {
    single_fin_at_budget_8_admits_one_replacement: 8, SingleRelease::Fin;
    single_relay_abort_at_budget_8_admits_one_replacement: 8, SingleRelease::RelayAbort;
    single_endpoint_abort_at_budget_8_admits_one_replacement: 8, SingleRelease::EndpointAbort;
    single_fin_at_budget_256_admits_one_replacement: 256, SingleRelease::Fin;
    single_relay_abort_at_budget_256_admits_one_replacement: 256, SingleRelease::RelayAbort;
    single_endpoint_abort_at_budget_256_admits_one_replacement: 256, SingleRelease::EndpointAbort;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn readvertised_credit_cannot_pass_the_guard_while_a_handler_retains_its_permit() {
    let (_fixture, relay, mut endpoint) = stream_pair(8).await;
    let (mut relays, mut endpoints) = fill_budget(&relay, &mut endpoint, 8).await;
    // One release opens the re-advertise window; its replacement refills the budget.
    let (remote, local) = (relays.pop(), endpoints.pop());
    release_one(
        remote.expect("filled"),
        local.expect("filled"),
        SingleRelease::Fin,
    )
    .await;
    let replacement = relay.open_tunnel_stream(STEP).await.expect("replacement");
    let replacement_local = endpoint.accept_tunnel_stream().await.expect("handoff");
    wait_for_credit(&endpoint, 8, 0).await;

    // Finish one transport while its handler retains both handles and its permit.
    let mut remote = relays.pop().expect("filled");
    let mut local = endpoints.pop().expect("filled");
    remote.shutdown().await.expect("Relay FIN");
    local
        .read_to_end(&mut Vec::new())
        .await
        .expect("Endpoint EOF");
    local.shutdown().await.expect("Endpoint FIN");
    remote
        .read_to_end(&mut Vec::new())
        .await
        .expect("Relay EOF");

    // Below Quinn's batching threshold only a re-advertise sends this transport credit...
    let mut excess = relay
        .open_tunnel_stream(STEP)
        .await
        .expect("re-advertised credit for the finished transport");
    // ...and the no-wait guard still rejects the arrival, as no permit is free.
    assert!(
        timeout(STEP, excess.read_u8())
            .await
            .expect("guard resets promptly")
            .is_err()
    );
    assert!(
        timeout(Duration::from_millis(20), endpoint.accept_tunnel_stream())
            .await
            .is_err(),
        "guard never hands excess work to a handler"
    );
    assert_eq!(endpoint.guard_rejections(), 1);
    assert_eq!(endpoint.visitor_credit_counts(), (8, 0));
    drop((remote, local, excess, replacement, replacement_local));
}

/// Fill a budget of 8, release one Visitor and wait for a periodic re-advertise after the
/// immediate one, returning the retained Visitors.
async fn readvertising_pair() -> (
    Fixture,
    RelayTunnel,
    EndpointTunnel,
    Vec<crate::tunnel::RelayTunnelStream>,
    Vec<crate::tunnel::EndpointTunnelStream>,
) {
    let (fixture, relay, mut endpoint) = stream_pair(8).await;
    let (mut relays, mut endpoints) = fill_budget(&relay, &mut endpoint, 8).await;
    assert_eq!(
        endpoint.readvertisements(),
        0,
        "no release, no re-advertise"
    );
    let (remote, local) = (relays.pop(), endpoints.pop());
    release_one(
        remote.expect("filled"),
        local.expect("filled"),
        SingleRelease::Fin,
    )
    .await;
    timeout(STEP, async {
        while endpoint.readvertisements() < 2 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("periodic re-advertise follows the release");
    (fixture, relay, endpoint, relays, endpoints)
}

/// Assert no re-advertise across several periods, including one more permit release.
async fn assert_no_readvertise(
    endpoint: &EndpointTunnel,
    relays: &mut Vec<crate::tunnel::RelayTunnelStream>,
    endpoints: &mut Vec<crate::tunnel::EndpointTunnelStream>,
) {
    let stopped = endpoint.readvertisements();
    sleep(Duration::from_millis(350)).await;
    drop((relays.pop(), endpoints.pop()));
    sleep(Duration::from_millis(350)).await;
    assert_eq!(endpoint.readvertisements(), stopped);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn placement_withdrawal_stops_readvertising() {
    let (_fixture, _relay, endpoint, mut relays, mut endpoints) = readvertising_pair().await;
    // Calling withdrawal stops replenishment at once; its request future need not run.
    let _withdrawal = endpoint.withdrawal();
    assert_no_readvertise(&endpoint, &mut relays, &mut endpoints).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drain_stops_readvertising() {
    let (_fixture, relay, endpoint, mut relays, mut endpoints) = readvertising_pair().await;
    wait_for_credit(&endpoint, 7, 1).await;
    // The Relay sends drain once its own Visitors finish; Endpoint handlers keep their permits.
    relays.clear();
    let relay = Arc::new(relay);
    let shutdown = tokio::spawn({
        let relay = relay.clone();
        async move { relay.shutdown(STEP).await }
    });
    // drain releases the replenished idle permit.
    wait_for_credit(&endpoint, 7, 0).await;
    assert_no_readvertise(&endpoint, &mut relays, &mut endpoints).await;
    drop((relays, endpoints));
    timeout(STEP, shutdown)
        .await
        .expect("drained Tunnel closes")
        .expect("shutdown task");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn close_stops_readvertising() {
    let (_fixture, _relay, mut endpoint, mut relays, mut endpoints) = readvertising_pair().await;
    // Observe from close itself, not from session cleanup.
    endpoint.close();
    assert_no_readvertise(&endpoint, &mut relays, &mut endpoints).await;
    timeout(STEP, endpoint.session_observer_stopped_for_test())
        .await
        .expect("session task ends on close");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn readvertising_is_rate_bounded_under_churn_and_absent_without_releases() {
    let (_fixture, relay, mut endpoint) = stream_pair(8).await;
    wait_for_credit(&endpoint, 0, 8).await;
    sleep(Duration::from_millis(350)).await;
    assert_eq!(
        endpoint.readvertisements(),
        0,
        "quiet connections stay idle"
    );

    // Complete Visitors back to back; each completion releases a permit.
    let started = tokio::time::Instant::now();
    let mut releases = 0;
    while started.elapsed() < Duration::from_secs(1) {
        let mut remote = relay.open_tunnel_stream(STEP).await.expect("credit");
        let local = endpoint.accept_tunnel_stream().await.expect("Visitor");
        remote.write_all(b"v").await.expect("Visitor byte");
        release_one(remote, local, SingleRelease::Fin).await;
        releases += 1;
    }
    let elapsed = started.elapsed();
    let readvertised = endpoint.readvertisements();
    // One re-advertise per started period, however many releases landed in it.
    let bound = (elapsed.as_millis() / 100) as usize + 1;
    assert!(
        releases > 2 * bound,
        "churn outpaces the period: {releases} releases"
    );
    assert!(
        (bound / 2..=bound).contains(&readvertised),
        "{readvertised} re-advertises for {releases} releases in {elapsed:?}"
    );
}

#[tokio::test]
async fn the_readvertise_window_spaces_repeats_and_closes_after_the_idle_timeout() {
    use crate::tunnel::credit::{READVERTISE_PERIOD, READVERTISE_WINDOW};
    let fixture = Fixture::new().expect("fixture");
    let (_relay, endpoint) = fixture.connect().await.expect("handshake");
    let credits = crate::tunnel::credit::VisitorCredits::new(
        endpoint,
        budget(1),
        None,
        crate::metrics::CreditGauges::default(),
    );
    let now = tokio::time::Instant::now();
    assert_eq!(credits.next_readvertise(now), None, "never released");
    assert!(!credits.readvertise_at(now));

    let permit = credits.assign().expect("the only permit");
    let before = tokio::time::Instant::now();
    drop(permit);
    let after = tokio::time::Instant::now();
    let count = || {
        credits
            .readvertisements
            .load(std::sync::atomic::Ordering::Relaxed)
    };
    assert_eq!(count(), 1, "release re-advertises at once");
    let next = credits.next_readvertise(after).expect("window open");
    assert!(before + READVERTISE_PERIOD <= next && next <= after + READVERTISE_PERIOD);
    assert!(!credits.readvertise_at(next - Duration::from_millis(1)));
    assert!(credits.readvertise_at(next));
    assert!(!credits.readvertise_at(next + READVERTISE_PERIOD / 2));
    let late = before + READVERTISE_WINDOW - READVERTISE_PERIOD;
    assert!(credits.readvertise_at(late), "still within the window");
    assert_eq!(count(), 3);
    assert_eq!(credits.next_readvertise(after + READVERTISE_WINDOW), None);
    assert!(!credits.readvertise_at(after + READVERTISE_WINDOW));
    assert_eq!(count(), 3);
}
