//! Datagram contexts on a real Tunnel connection: announcements on the control stream, the ID
//! namespace, counted drops, retirement and replacement at exhaustion.

use super::*;
use crate::tunnel::LinkRefusal;
use crate::tunnel::context::ContextMessage;
use crate::tunnel::datagrams::{
    ContextOffer, Contexts, DatagramContext, DatagramDrop, OpenContextError,
};

/// The Relay's offer of `context` for [`Contexts::open`].
fn offer_line(context: u64) -> ContextMessage {
    ContextMessage::Offer {
        context,
        caller: EndpointIdentity::from_subject_public_key_info(b"caller"),
    }
}

fn reject_line(context: u64) -> ContextMessage {
    ContextMessage::Reject {
        context,
        reason: LinkRefusal::Unavailable,
    }
}

async fn pair() -> (Fixture, RelayTunnel, EndpointTunnel) {
    let fixture = Fixture::new().expect("fixture");
    let (relay, endpoint) = establish_pair(
        &fixture,
        RelayRuntimeGeneration::generate(),
        Arc::new(Semaphore::new(8)),
    )
    .await;
    (fixture, relay, endpoint)
}

/// One context both peers hold live.
pub(super) async fn context(
    relay: &RelayTunnel,
    endpoint: &EndpointTunnel,
) -> (DatagramContext, DatagramContext) {
    let (relay, endpoint) = (relay.contexts(), endpoint.contexts());
    let (remote, local) = tokio::join!(relay.open(STEP), async {
        timeout(STEP, endpoint.next_offer())
            .await
            .expect("offer arrives")
            .expect("connection open")
            .accept()
            .expect("still offered")
    });
    (remote.expect("context opens"), local)
}

/// Send until one packet arrives: the pacer and the path may drop any single datagram.
pub(super) async fn delivers(from: &DatagramContext, to: &mut DatagramContext, packet: &[u8]) {
    timeout(STEP, async {
        loop {
            let _ = from.send(packet);
            if let Ok(received) = timeout(Duration::from_millis(50), to.recv()).await {
                assert_eq!(received.as_deref(), Some(packet));
                return;
            }
        }
    })
    .await
    .expect("a datagram arrives");
}

#[tokio::test]
async fn contexts_carry_packets_both_ways_beside_a_visitor() {
    let (_fixture, relay, mut endpoint) = pair().await;
    let (mut first, mut first_local) = context(&relay, &endpoint).await;
    let (mut second, mut second_local) = context(&relay, &endpoint).await;

    delivers(&first, &mut first_local, b"to the first").await;
    delivers(&second, &mut second_local, b"to the second").await;
    delivers(&first_local, &mut first, b"from the first").await;
    delivers(&second_local, &mut second, b"from the second").await;

    let mut remote = relay.open_tunnel_stream(STEP).await.expect("Visitor");
    let mut local = endpoint.accept_tunnel_stream().await.expect("assignment");
    tokio::io::AsyncWriteExt::write_all(&mut remote, b"visitor")
        .await
        .expect("write");
    let mut bytes = [0; 7];
    tokio::io::AsyncReadExt::read_exact(&mut local, &mut bytes)
        .await
        .expect("read");
    assert_eq!(&bytes, b"visitor");
}

/// Send `datagram` from a raw peer until `contexts` counts one more drop for `reason`.
async fn drops(
    raw: &web_transport_quinn::Session,
    datagram: &'static [u8],
    contexts: &Contexts,
    reason: DatagramDrop,
) {
    let before = contexts.dropped(reason);
    timeout(STEP, async {
        while contexts.dropped(reason) == before {
            raw.send_datagram(datagram.into()).expect("datagram sent");
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{datagram:?} is dropped as {reason:?}"));
}

async fn endpoint_with_raw_relay(fixture: &Fixture) -> (RawRelay, EndpointTunnel) {
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    endpoint_against_raw_relay(
        relay_connection,
        endpoint_connection,
        &current(RelayRuntimeGeneration::generate()),
    )
    .await
}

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

async fn next_offer(endpoint: &EndpointTunnel) -> ContextOffer {
    timeout(STEP, endpoint.contexts().next_offer())
        .await
        .expect("offer arrives")
        .expect("connection open")
}

#[tokio::test]
async fn the_endpoint_counts_and_drops_every_datagram_without_a_live_context() {
    let fixture = Fixture::new().expect("fixture");
    let (mut relay, endpoint) = endpoint_with_raw_relay(&fixture).await;
    let contexts = endpoint.contexts();

    relay
        .control
        .send(&ControlMessage::Context(offer_line(1)))
        .await;
    let offer = next_offer(&endpoint).await;
    drops(
        &relay.session,
        b"\x01pending",
        &contexts,
        DatagramDrop::Pending,
    )
    .await;
    drop(offer);
    assert_eq!(
        relay.control.read_message().await,
        ControlMessage::Context(reject_line(1))
    );
    drops(
        &relay.session,
        b"\x01refused",
        &contexts,
        DatagramDrop::Retired,
    )
    .await;

    // The Relay may skip IDs. A skipped one is spent, like a refused one.
    relay
        .control
        .send(&ControlMessage::Context(offer_line(5)))
        .await;
    let mut live = next_offer(&endpoint).await.accept().expect("offered");
    assert_eq!(
        relay.control.read_message().await,
        ControlMessage::Context(ContextMessage::Accept { context: 5 })
    );
    drops(
        &relay.session,
        b"\x03skipped",
        &contexts,
        DatagramDrop::Retired,
    )
    .await;
    drops(
        &relay.session,
        b"\x06unknown",
        &contexts,
        DatagramDrop::Unknown,
    )
    .await;
    drops(
        &relay.session,
        b"\x00reserved",
        &contexts,
        DatagramDrop::Malformed,
    )
    .await;
    drops(&relay.session, b"\x40", &contexts, DatagramDrop::Malformed).await;

    // None of it reached the live context, which still works.
    relay
        .session
        .send_datagram(b"\x05live"[..].into())
        .expect("sent");
    assert_eq!(
        timeout(STEP, live.recv())
            .await
            .expect("arrives")
            .as_deref(),
        Some(&b"live"[..])
    );

    relay
        .control
        .write(b"{\"type\":\"close\",\"context\":5}\n")
        .await;
    assert_eq!(timeout(STEP, live.recv()).await.expect("ends"), None);
    assert_eq!(live.send(b"late"), Err(DatagramDrop::Retired));
    drops(
        &relay.session,
        b"\x05closed",
        &contexts,
        DatagramDrop::Retired,
    )
    .await;
}

#[tokio::test]
async fn an_announced_context_is_never_offered_again() {
    for reused in [1, 4] {
        let fixture = Fixture::new().expect("fixture");
        let (mut relay, endpoint) = endpoint_with_raw_relay(&fixture).await;
        relay
            .control
            .send(&ControlMessage::Context(offer_line(4)))
            .await;
        next_offer(&endpoint).await;
        relay
            .control
            .send(&ControlMessage::Context(offer_line(reused)))
            .await;
        wait_for_code(&relay.session, 1).await;
    }
}

#[tokio::test]
async fn an_offer_that_crosses_withdrawal_is_refused_and_spends_its_id() {
    let fixture = Fixture::new().expect("fixture");
    let (mut relay, endpoint) = endpoint_with_raw_relay(&fixture).await;
    relay
        .control
        .send(&ControlMessage::Context(offer_line(1)))
        .await;
    let unanswered = next_offer(&endpoint).await;
    let withdrawal = tokio::spawn(endpoint.withdrawal());
    assert!(unanswered.accept().is_none(), "withdrawal refused it");
    relay
        .control
        .send(&ControlMessage::Context(offer_line(2)))
        .await;

    let mut answers = vec![
        relay.control.read_message().await,
        relay.control.read_message().await,
        relay.control.read_message().await,
    ];
    answers.retain(|answer| *answer != ControlMessage::Withdraw);
    assert_eq!(
        answers,
        [1, 2].map(|id| ControlMessage::Context(reject_line(id)))
    );
    drops(
        &relay.session,
        b"\x02late",
        &endpoint.contexts(),
        DatagramDrop::Retired,
    )
    .await;
    relay.control.send(&ControlMessage::Drain).await;
    withdrawal.await.expect("withdrawal finishes");
}

#[tokio::test]
async fn the_relay_spends_an_id_on_every_refused_and_expired_offer() {
    let fixture = Fixture::new().expect("fixture");
    let (relay, mut endpoint) = relay_with_raw_endpoint(&fixture).await;
    let contexts = relay.contexts();
    let message = |message| ControlMessage::Context(message);

    // Expired: the Endpoint hears the close, and its late answer changes nothing.
    assert_eq!(
        contexts.open(Duration::from_millis(50)).await.err(),
        Some(OpenContextError::TimedOut)
    );
    assert_eq!(
        endpoint.control.read_message().await,
        message(offer_line(1))
    );
    assert_eq!(
        endpoint.control.read_message().await,
        message(ContextMessage::Close { context: 1 })
    );
    endpoint
        .control
        .send(&message(ContextMessage::Accept { context: 1 }))
        .await;

    // Refused.
    let refused = tokio::spawn({
        let contexts = contexts.clone();
        async move { contexts.open(STEP).await.err() }
    });
    assert_eq!(
        endpoint.control.read_message().await,
        message(offer_line(2))
    );
    drops(
        &endpoint.session,
        b"\x02early",
        &contexts,
        DatagramDrop::Pending,
    )
    .await;
    endpoint.control.send(&message(reject_line(2))).await;
    assert_eq!(
        refused.await.expect("task"),
        Some(OpenContextError::Rejected(LinkRefusal::Unavailable))
    );
    drops(
        &endpoint.session,
        b"\x01late",
        &contexts,
        DatagramDrop::Retired,
    )
    .await;
    drops(
        &endpoint.session,
        b"\x02late",
        &contexts,
        DatagramDrop::Retired,
    )
    .await;

    // Accepted, on an ID of its own.
    let opening = tokio::spawn({
        let contexts = contexts.clone();
        async move { contexts.open(STEP).await }
    });
    assert_eq!(
        endpoint.control.read_message().await,
        message(offer_line(3))
    );
    endpoint
        .control
        .send(&message(ContextMessage::Accept { context: 3 }))
        .await;
    let mut live = opening.await.expect("task").expect("context opens");
    endpoint
        .session
        .send_datagram(b"\x03live"[..].into())
        .expect("sent");
    assert_eq!(
        timeout(STEP, live.recv())
            .await
            .expect("arrives")
            .as_deref(),
        Some(&b"live"[..])
    );

    // Dropping the context closes it on the wire.
    drop(live);
    assert_eq!(
        endpoint.control.read_message().await,
        message(ContextMessage::Close { context: 3 })
    );
    drops(
        &endpoint.session,
        b"\x03late",
        &contexts,
        DatagramDrop::Retired,
    )
    .await;
}

#[tokio::test]
async fn an_answer_to_an_id_never_offered_breaks_the_protocol() {
    for line in [
        &b"{\"type\":\"accept\",\"context\":1}\n"[..],
        b"{\"type\":\"reject\",\"context\":1,\"reason\":\"busy\"}\n",
        b"{\"type\":\"close\",\"context\":1}\n",
        b"{\"type\":\"opened\",\"request\":1,\"context\":1}\n",
        b"{\"type\":\"accept\",\"context\":0}\n",
    ] {
        let fixture = Fixture::new().expect("fixture");
        let (_relay, mut endpoint) = relay_with_raw_endpoint(&fixture).await;
        endpoint.control.write(line).await;
        wait_for_code(&endpoint.session, 1).await;
    }
    for line in [
        &b"{\"type\":\"close\",\"context\":1}\n"[..],
        b"{\"type\":\"accept\",\"context\":1}\n",
    ] {
        let fixture = Fixture::new().expect("fixture");
        let (mut relay, _endpoint) = endpoint_with_raw_relay(&fixture).await;
        relay.control.write(line).await;
        wait_for_code(&relay.session, 1).await;
    }
}

#[tokio::test]
async fn either_side_closes_a_context_without_touching_another() {
    let (_fixture, relay, endpoint) = pair().await;
    let (mut kept, mut kept_local) = context(&relay, &endpoint).await;
    let (first, mut first_local) = context(&relay, &endpoint).await;
    let (mut second, second_local) = context(&relay, &endpoint).await;

    drop(first);
    assert_eq!(timeout(STEP, first_local.recv()).await.expect("ends"), None);
    drop(second_local);
    assert_eq!(timeout(STEP, second.recv()).await.expect("ends"), None);

    delivers(&kept, &mut kept_local, b"still here").await;
    delivers(&kept_local, &mut kept, b"and back").await;

    // Connection loss ends what is left, on both sides.
    endpoint.close();
    assert_eq!(timeout(STEP, kept.recv()).await.expect("ends"), None);
    assert_eq!(timeout(STEP, kept_local.recv()).await.expect("ends"), None);
    assert!(endpoint.contexts().next_offer().await.is_none());
    assert_eq!(
        relay.contexts().open(STEP).await.err(),
        Some(OpenContextError::Closed)
    );
}

#[tokio::test]
async fn a_packet_goes_whole_or_not_at_all() {
    let (_fixture, relay, endpoint) = pair().await;
    let (remote, mut local) = context(&relay, &endpoint).await;

    let largest = vec![7; relay.contexts().max_packet()];
    assert!(largest.len() >= 1_100, "{}", largest.len());
    delivers(&remote, &mut local, &largest).await;

    let over = vec![7; relay.contexts().max_packet() + 1];
    assert_eq!(remote.send(&over), Err(DatagramDrop::Oversized));
    assert_eq!(relay.contexts().dropped(DatagramDrop::Oversized), 1);
    assert!(
        timeout(Duration::from_millis(50), local.recv())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn every_context_on_a_connection_spends_the_same_rate() {
    let (_fixture, relay, endpoint) = pair().await;
    let (first, mut first_local) = context(&relay, &endpoint).await;
    let (second, mut second_local) = context(&relay, &endpoint).await;

    // With the clock stopped only the 8 KiB burst may go out, whichever context asks.
    tokio::time::pause();
    let refused = (0..20)
        .map(|n| if n % 2 == 0 { &first } else { &second })
        .filter(|context| context.send(&[7; 1_000]) == Err(DatagramDrop::Excess))
        .count();
    tokio::time::resume();
    assert_eq!(refused, 12);
    assert_eq!(relay.contexts().dropped(DatagramDrop::Excess), 12);

    for local in [&mut first_local, &mut second_local] {
        for _ in 0..4 {
            assert!(
                timeout(STEP, local.recv())
                    .await
                    .expect("arrives")
                    .is_some()
            );
        }
    }
    // The Endpoint paces its own sends.
    first_local
        .send(b"reply")
        .expect("the other direction has its own rate");
}

#[tokio::test]
async fn an_unread_context_drops_only_its_own_packets() {
    let (_fixture, relay, endpoint) = pair().await;
    let (unread, mut unread_local) = context(&relay, &endpoint).await;
    let (busy, mut busy_local) = context(&relay, &endpoint).await;

    timeout(STEP, async {
        while endpoint.contexts().dropped(DatagramDrop::Overrun) == 0 {
            let _ = unread.send(b"unread");
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the unread context fills");
    delivers(&busy, &mut busy_local, b"read").await;

    let mut held = 0;
    while let Ok(Some(_)) = timeout(Duration::from_millis(50), unread_local.recv()).await {
        held += 1;
    }
    assert_eq!(held, 64);
}

#[tokio::test]
async fn unanswered_offers_are_bounded_and_their_places_come_back() {
    let fixture = Fixture::new().expect("fixture");
    let (relay, mut endpoint) = relay_with_raw_endpoint(&fixture).await;
    let contexts = relay.contexts();
    let mut opens = Vec::new();
    for _ in 0..1_024 {
        let mut open = Box::pin(async { contexts.open(STEP).await });
        assert!(futures_util::poll!(&mut open).is_pending());
        opens.push(open);
    }
    assert_eq!(
        contexts.open(STEP).await.err(),
        Some(OpenContextError::Busy)
    );

    // Giving up returns every place once its close is written.
    for id in 1..=1_024 {
        assert_eq!(
            endpoint.control.read_message().await,
            ControlMessage::Context(offer_line(id))
        );
    }
    drop(opens);
    for _ in 0..1_024 {
        assert!(matches!(
            endpoint.control.read_message().await,
            ControlMessage::Context(ContextMessage::Close { .. })
        ));
    }
    assert_eq!(
        contexts.open(Duration::from_millis(50)).await.err(),
        Some(OpenContextError::TimedOut)
    );

    // An Endpoint does not trust the Relay to keep that bound.
    let fixture = Fixture::new().expect("fixture");
    let (mut relay, _endpoint) = endpoint_with_raw_relay(&fixture).await;
    for id in 1..=1_025 {
        relay
            .control
            .send(&ControlMessage::Context(offer_line(id)))
            .await;
    }
    wait_for_code(&relay.session, 1).await;
}

#[tokio::test]
async fn an_exhausted_connection_is_replaced_while_its_contexts_finish() {
    let fixture = Fixture::new().expect("fixture");
    let generation = RelayRuntimeGeneration::generate();
    let budget = Arc::new(Semaphore::new(8));
    let (old_relay, old_endpoint) = establish_pair(&fixture, generation, budget.clone()).await;
    let (mut kept, mut kept_local) = context(&old_relay, &old_endpoint).await;

    // The namespace is 2^30 - 1 IDs, so jump to its last one.
    old_relay.contexts().spend_ids_through(1_073_741_822);
    let exhausted = old_endpoint.contexts();
    let mut exhausted = Box::pin(exhausted.exhausted());
    assert!(futures_util::poll!(&mut exhausted).is_pending());
    let (mut last, mut last_local) = context(&old_relay, &old_endpoint).await;
    delivers(&last, &mut last_local, b"the widest ID").await;
    assert_eq!(
        old_relay.contexts().open(STEP).await.err(),
        Some(OpenContextError::Exhausted)
    );

    // The Endpoint learns it from the last offer, joins a replacement and withdraws.
    timeout(STEP, exhausted)
        .await
        .expect("the Endpoint notices");
    let (new_relay, new_endpoint) = establish_pair(&fixture, generation, budget).await;
    let withdrawal = tokio::spawn(old_endpoint.withdrawal());

    // New contexts have the new connection's own namespace; old ones keep working until they end.
    let (first, mut first_local) = context(&new_relay, &new_endpoint).await;
    assert_eq!((kept.id(), first.id(), last.id()), (1, 1, 1_073_741_823));
    delivers(&first, &mut first_local, b"new").await;
    delivers(&kept, &mut kept_local, b"old").await;
    delivers(&last_local, &mut last, b"old, last ID").await;
    assert!(!old_endpoint.withdrawal_confirmed());

    drop((last, last_local, kept_local));
    assert_eq!(timeout(STEP, kept.recv()).await.expect("ends"), None);
    assert_eq!(
        timeout(STEP, withdrawal)
            .await
            .expect("drains")
            .expect("task"),
        crate::tunnel::WithdrawalOutcome::Confirmed
    );
    delivers(&first, &mut first_local, b"still new").await;
}

#[tokio::test]
async fn an_expired_last_offer_still_tells_the_endpoint() {
    let fixture = Fixture::new().expect("fixture");
    let (relay, mut endpoint) = relay_with_raw_endpoint(&fixture).await;
    let contexts = relay.contexts();
    contexts.spend_ids_through(1_073_741_821);
    // Both offers end before the writer runs. Only the last one is still announced.
    for _ in 0..2 {
        let mut open = Box::pin(contexts.open(STEP));
        assert!(futures_util::poll!(&mut open).is_pending());
    }
    for expected in [
        offer_line(1_073_741_823),
        ContextMessage::Close {
            context: 1_073_741_823,
        },
    ] {
        assert_eq!(
            endpoint.control.read_message().await,
            ControlMessage::Context(expected)
        );
    }
}

#[tokio::test]
async fn drain_waits_for_live_contexts_and_withdrawal_ends_unanswered_offers() {
    let (_fixture, relay, endpoint) = pair().await;
    let (mut remote, local) = context(&relay, &endpoint).await;
    let contexts = relay.contexts();
    let unanswered = tokio::spawn(async move { contexts.open(STEP).await.err() });
    let offer = next_offer(&endpoint).await;

    let withdrawal = tokio::spawn(endpoint.withdrawal());
    assert!(matches!(
        unanswered.await.expect("task"),
        Some(OpenContextError::Rejected(_) | OpenContextError::Closed)
    ));
    assert!(offer.accept().is_none());
    timeout(STEP, async {
        while relay.accepts_visitors() {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("placement seals");
    assert_eq!(
        relay.contexts().open(STEP).await.err(),
        Some(OpenContextError::Closed)
    );
    sleep(Duration::from_millis(50)).await;
    assert!(!endpoint.withdrawal_confirmed(), "a context is still live");

    drop(local);
    assert_eq!(timeout(STEP, remote.recv()).await.expect("ends"), None);
    assert_eq!(
        timeout(STEP, withdrawal)
            .await
            .expect("drains")
            .expect("task"),
        crate::tunnel::WithdrawalOutcome::Confirmed
    );
}
