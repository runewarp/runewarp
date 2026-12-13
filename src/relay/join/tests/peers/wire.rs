//! What a Relay, or anything on the path, can do to the packets of a live link: lose, cut, pad,
//! change, repeat, hold back or send back full-size packets. None of it makes a check count, and
//! none of it undoes a link's state.

use std::sync::Mutex as SyncMutex;

use bytes::Bytes;

use super::checks::{Pair, SLACK, leaves, next_proof};
use super::*;
use crate::endpoint::peer::CheckDrop;
use crate::tunnel::LINK_PACKET;

/// How a full-size packet is changed on its way to the caller.
#[derive(Clone, Copy, Debug)]
enum Mangle {
    /// Its padding is taken off, which leaves a shorter QUIC packet that would still decrypt.
    Strip,
    Cut,
    Extend,
    /// One byte of the QUIC packet inside changes.
    Tamper,
}

impl Mangle {
    fn apply(self, wire: Bytes) -> Bytes {
        let mut packet = wire.to_vec();
        match self {
            Self::Strip if packet[0] & 0x40 == 0 => {
                let padding = usize::from(packet[0]);
                return wire.slice(1..LINK_PACKET - padding);
            }
            Self::Strip => {}
            Self::Cut => packet.truncate(LINK_PACKET - 1),
            Self::Extend => packet.push(0),
            Self::Tamper => packet[600] ^= 1,
        }
        Bytes::from(packet)
    }
}

#[tokio::test]
async fn a_full_size_packet_changed_on_the_way_never_proves_anything() {
    for mangle in [Mangle::Strip, Mangle::Cut, Mangle::Extend, Mangle::Tamper] {
        let mut pair = Pair::new(QUICK).await;
        let (_forward, _held) = pair.held_flow().await;
        let link = pair.caller.link(&pair.host_key).await.expect("the link");
        let hosted = pair.host.hosted().await;
        next_proof(&hosted).await;

        // From now on, every full-size packet to the caller is changed: the host's challenges
        // among them, but none of the small packets that keep the connection up.
        let answered = link.check_tally().answered;
        pair.caller
            .endpoint
            .test_hooks()
            .intercept(Some(move |wire: Bytes| match wire.len() {
                LINK_PACKET => vec![mangle.apply(wire)],
                _ => vec![wire],
            }));

        // The host finds its direction unproven, the caller hears so, and both retire.
        leaves(
            &hosted,
            Health::Ready,
            QUICK.interval + QUICK.unanswered + SLACK,
        )
        .await;
        timeout(QUICK.recovery + STEP, link.retired())
            .await
            .unwrap_or_else(|_| panic!("{mangle:?}: still {:?}", link.health()));
        reaches(&hosted, Health::Retired, STEP).await;
        assert_eq!(
            link.check_tally().answered,
            answered,
            "{mangle:?}: answered a challenge"
        );
        let rejected = pair.caller.endpoint.rejected();
        match mangle {
            // QUIC itself drops a packet that fails authentication.
            Mangle::Tamper => assert_eq!(rejected, 0),
            _ => assert!(rejected > 0, "{mangle:?}"),
        }
        assert_eq!(pair.ssh.accepted(), 1);
    }
}

/// Wait until both ends proved their own direction twice more.
async fn proven_twice_more(link: &PeerLink, hosted: &PeerLink) {
    for _ in 0..2 {
        next_proof(link).await;
        next_proof(hosted).await;
    }
}

#[tokio::test]
async fn a_packet_delivered_twice_is_answered_once() {
    let mut pair = Pair::new(QUICK).await;
    let (_forward, _held) = pair.held_flow().await;
    let link = pair.caller.link(&pair.host_key).await.expect("the link");
    let hosted = pair.host.hosted().await;
    pair.caller
        .endpoint
        .test_hooks()
        .intercept(Some(|wire: Bytes| vec![wire.clone(), wire]));
    let (sent, answered) = (hosted.check_tally().challenges, link.check_tally().answered);
    proven_twice_more(&link, &hosted).await;

    // QUIC drops every second copy, so each challenge is answered once at most.
    let (sent, answered) = (
        hosted.check_tally().challenges - sent,
        link.check_tally().answered - answered,
    );
    assert!(
        answered >= 2 && answered <= sent,
        "{answered} answers to {sent}"
    );
    assert_eq!(link.health(), Health::Ready);
    assert_eq!(hosted.health(), Health::Ready);
    assert_eq!(pair.caller.counters.checks_dropped(CheckDrop::Stale), 0);
}

#[tokio::test]
async fn a_challenge_held_back_behind_a_newer_one_is_not_answered_and_undoes_nothing() {
    let mut pair = Pair::new(QUICK).await;
    let (_forward, _held) = pair.held_flow().await;
    let link = pair.caller.link(&pair.host_key).await.expect("the link");
    let hosted = pair.host.hosted().await;
    next_proof(&hosted).await;

    // The next full-size packet, the host's next challenge, arrives only after the one after it.
    let held = Arc::new(SyncMutex::new(None::<Option<Bytes>>));
    pair.caller.endpoint.test_hooks().intercept(Some({
        let held = held.clone();
        move |wire: Bytes| {
            let mut held = held.lock().expect("held");
            match (wire.len(), held.as_mut()) {
                (LINK_PACKET, None) => {
                    *held = Some(Some(wire));
                    vec![]
                }
                (LINK_PACKET, Some(waiting)) => {
                    [Some(wire), waiting.take()].into_iter().flatten().collect()
                }
                _ => vec![wire],
            }
        }
    }));

    // The host recovers once its challenge goes unanswered, and proves itself again with a newer
    // one, which the caller answers. The older one arrives after it and is dropped as stale.
    timeout(STEP, async {
        while pair.caller.counters.checks_dropped(CheckDrop::Stale) == 0 {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the held challenge arrives and is dropped");
    assert_eq!(pair.caller.counters.checks_dropped(CheckDrop::Stale), 1);
    reaches(&hosted, Health::Ready, QUICK.recovery).await;
    reaches(&link, Health::Ready, QUICK.recovery).await;
    proven_twice_more(&link, &hosted).await;
    assert_eq!(pair.caller.counters.checks_dropped(CheckDrop::Stale), 1);
    assert_eq!(hosted.check_tally().recoveries, 1);
    assert_eq!(pair.ssh.accepted(), 1);
}

#[tokio::test]
async fn a_packet_sent_back_to_its_sender_is_dropped() {
    let mut pair = Pair::new(QUICK).await;
    let (_forward, _held) = pair.held_flow().await;
    let link = pair.caller.link(&pair.host_key).await.expect("the link");
    let hosted = pair.host.hosted().await;
    let wire = pair.caller.endpoint.test_hooks();
    wire.record();
    next_proof(&link).await;
    let own: Vec<Bytes> = wire.sent();
    assert!(own.iter().any(|packet| packet.len() == LINK_PACKET));

    // Every packet the caller sent, its challenges among them, comes back to it again and again.
    wire.intercept(Some(move |arrived: Bytes| {
        let mut packets = own.clone();
        packets.push(arrived);
        packets
    }));
    let (sent, answered) = (hosted.check_tally().challenges, link.check_tally().answered);
    proven_twice_more(&link, &hosted).await;
    let (sent, answered) = (
        hosted.check_tally().challenges - sent,
        link.check_tally().answered - answered,
    );
    assert!(answered <= sent, "{answered} answers to {sent}");
    assert_eq!(link.health(), Health::Ready);
    assert_eq!(hosted.health(), Health::Ready);
    assert_eq!(pair.caller.endpoint.rejected(), 0);
    assert_eq!(
        pair.caller.counters.checks_dropped(CheckDrop::Stale),
        0,
        "only QUIC saw them"
    );
}
