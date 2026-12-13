//! Which replica a link goes to, and what happens when that one does not answer.

use super::link_wire::{accept_line, close_line, closed, failed, open_line};
use super::*;

/// One key with two joined instances, and a caller.
struct Replicas {
    harness: Harness,
    host_key: GeneratedEndpointIdentity,
    caller_key: GeneratedEndpointIdentity,
    caller: RawPeer,
    hosts: [Option<RawPeer>; 2],
}

impl Replicas {
    async fn new() -> Self {
        let (host_key, caller_key) = (key(), key());
        let harness = Harness::new(&[tunnel("home", None, &[&host_key], Some(&[&caller_key]))]);
        let caller = harness.join_raw(&caller_key, NONE).await;
        let first = harness.join_raw(&host_key, PEER).await;
        let second = harness.join_raw(&host_key, PEER).await;
        Self {
            harness,
            host_key,
            caller_key,
            caller,
            hosts: [Some(first), Some(second)],
        }
    }

    async fn open(&mut self, request: u64, timeout_ms: u64) {
        let open = open_line(request, &self.host_key, timeout_ms);
        self.caller.wire.send(&open).await;
    }

    fn host(&mut self, index: usize) -> &mut RawPeer {
        self.hosts[index].as_mut().expect("still joined")
    }

    /// The instance that gets the next offer, which must name `context`.
    async fn offered(&mut self) -> (usize, u64) {
        let [first, second] = &mut self.hosts;
        let (index, offer) = tokio::select! {
            offer = first.as_mut().expect("joined").wire.line() => (0, offer),
            offer = second.as_mut().expect("joined").wire.line() => (1, offer),
        };
        let context = offer
            .strip_prefix(r#"{"type":"offer","context":"#)
            .and_then(|rest| rest.split(',').next())
            .and_then(|context| context.parse().ok());
        (
            index,
            context.unwrap_or_else(|| panic!("an offer: {offer}")),
        )
    }
}

fn opened(request: u64, context: u64) -> String {
    format!(r#"{{"type":"opened","request":{request},"context":{context}}}"#)
}

#[tokio::test]
async fn simultaneous_links_spread_over_the_replicas() {
    let mut replicas = Replicas::new().await;
    let mut offers = [0; 2];
    for request in 1..=6 {
        replicas.open(request, 5_000).await;
        let (host, _) = replicas.offered().await;
        offers[host] += 1;
    }
    assert_eq!(offers, [3, 3], "an unanswered offer is load too");
}

#[tokio::test]
async fn the_least_loaded_replica_takes_the_next_link() {
    let mut replicas = Replicas::new().await;
    let mut taken = Vec::new();
    for request in 1..=4 {
        replicas.open(request, 5_000).await;
        let (host, context) = replicas.offered().await;
        replicas.host(host).wire.send(&accept_line(context)).await;
        assert_eq!(replicas.caller.wire.line().await, opened(request, request));
        taken.push((request, host));
    }
    // Both links on the first replica end, so it takes the next two.
    for (request, host) in taken {
        if host == 0 {
            replicas.caller.wire.send(&close_line(request)).await;
            assert!(replicas.host(0).wire.line().await.contains("\"close\""));
        }
    }
    for request in 5..=6 {
        replicas.open(request, 5_000).await;
        assert_eq!(replicas.offered().await.0, 0);
    }
}

#[tokio::test]
async fn a_silent_replica_leaves_half_the_time_to_one_other() {
    let mut replicas = Replicas::new().await;
    let started = Instant::now();
    replicas.open(1, 1_000).await;
    let (silent, lost) = replicas.offered().await;
    let other = 1 - silent;
    let offer = replicas.host(other).wire.line().await;
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(490) && waited < Duration::from_millis(990),
        "{waited:?}"
    );
    assert!(offer.contains(r#""offer","context":1,"#));
    // The first offer is over before anyone can use it.
    assert_eq!(replicas.host(silent).wire.line().await, closed(lost));
    replicas.host(silent).wire.send(&accept_line(lost)).await;
    replicas.host(other).wire.send(&accept_line(1)).await;
    assert_eq!(replicas.caller.wire.line().await, opened(1, 1));
    replicas.caller.wire.send_datagram(b"\x01once");
    assert!(replicas.host(other).wire.datagram(STEP).await.is_some());
    assert_eq!(replicas.host(silent).wire.datagram(BRIEF).await, None);
}

#[tokio::test]
async fn a_replica_that_timed_out_comes_last_until_it_sends_something() {
    let mut replicas = Replicas::new().await;
    replicas.open(1, 300).await;
    let (silent, lost) = replicas.offered().await;
    assert_eq!(replicas.host(silent).wire.line().await, closed(lost));
    let (other, context) = replicas.offered().await;
    assert_eq!(other, 1 - silent);
    replicas.host(other).wire.send(&accept_line(context)).await;
    assert_eq!(replicas.caller.wire.line().await, opened(1, 1));
    // The other is busier, yet it takes everything. It has no untried alternative, so it gets
    // the whole time.
    for request in 2..=3 {
        replicas.open(request, 200).await;
        assert_eq!(replicas.offered().await, (other, request));
        sleep(Duration::from_millis(120)).await;
        replicas.host(other).wire.send(&accept_line(request)).await;
        assert_eq!(replicas.caller.wire.line().await, opened(request, request));
    }
    // Any line will do.
    replicas.host(silent).wire.send(&accept_line(lost)).await;
    let relay_side = replicas.host(silent).relay_side.clone();
    timeout(STEP, async {
        while relay_side.is_suspect() {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("fresh traffic clears it");
    replicas.open(4, 5_000).await;
    assert_eq!(replicas.offered().await.0, silent);
}

#[tokio::test]
async fn a_suspect_replica_is_still_better_than_none() {
    let mut replicas = Replicas::new().await;
    drop(replicas.hosts[1].take());
    replicas.harness.settled(2).await;
    for request in 1..=2 {
        replicas.open(request, 50).await;
        assert_eq!(
            replicas.caller.wire.line().await,
            failed(request, "timeout")
        );
        let host = replicas.host(0);
        assert!(host.wire.line().await.contains("\"offer\""));
        assert!(host.wire.line().await.contains("\"close\""));
    }
    replicas.open(3, 5_000).await;
    assert!(replicas.host(0).wire.line().await.contains("\"offer\""));
    replicas.host(0).wire.send(&accept_line(3)).await;
    assert_eq!(replicas.caller.wire.line().await, opened(3, 1));
}

#[tokio::test]
async fn two_silent_replicas_time_out_within_the_one_deadline() {
    let mut replicas = Replicas::new().await;
    let started = Instant::now();
    replicas.open(1, 300).await;
    assert_eq!(replicas.caller.wire.line().await, failed(1, "timeout"));
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(290) && waited < Duration::from_millis(900),
        "{waited:?}"
    );
    for host in 0..2 {
        assert!(replicas.host(host).wire.line().await.contains("\"offer\""));
        assert_eq!(replicas.host(host).wire.line().await, closed(1));
    }
}

#[tokio::test]
async fn a_refusal_is_not_tried_on_the_other_replica() {
    let mut replicas = Replicas::new().await;
    for (request, reason) in [(1, "busy"), (2, "unavailable"), (3, "timeout")] {
        replicas.open(request, 5_000).await;
        let (host, context) = replicas.offered().await;
        let reject =
            format!("{{\"type\":\"reject\",\"context\":{context},\"reason\":\"{reason}\"}}\n");
        replicas.host(host).wire.send(&reject).await;
        assert_eq!(replicas.caller.wire.line().await, failed(request, reason));
        assert!(
            timeout(BRIEF, replicas.offered()).await.is_err(),
            "{reason}"
        );
    }
}

#[tokio::test]
async fn the_second_replica_is_offered_nothing_once_the_grant_is_gone() {
    let mut replicas = Replicas::new().await;
    replicas.open(1, 400).await;
    let (silent, _) = replicas.offered().await;
    // The caller keeps its connection through a grant on another Tunnel.
    let (stranger, elsewhere) = (key(), key());
    replicas
        .harness
        .replace(&[
            tunnel("home", None, &[&replicas.host_key], Some(&[&stranger])),
            tunnel("else", None, &[&elsewhere], Some(&[&replicas.caller_key])),
        ])
        .await;
    assert_eq!(replicas.caller.wire.line().await, failed(1, "unavailable"));
    assert!(
        timeout(BRIEF, replicas.host(1 - silent).wire.line())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn the_relay_caps_what_a_caller_asks_for() {
    let mut replicas = Replicas::new().await;
    let started = Instant::now();
    replicas.open(1, 3_600_000).await;
    let early = timeout(Duration::from_secs(4), replicas.caller.wire.line()).await;
    assert!(early.is_err());
    assert_eq!(replicas.caller.wire.line().await, failed(1, "timeout"));
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(4_900) && waited < Duration::from_secs(7),
        "{waited:?}"
    );
}

#[tokio::test]
async fn a_replica_that_cannot_carry_a_link_is_passed_over() {
    let mut replicas = Replicas::new().await;
    let last = (1 << 30) - 1;
    replicas.host(0).relay_side.spend_ids_through(last);
    for request in 1..=3 {
        replicas.open(request, 400).await;
        assert_eq!(replicas.offered().await, (1, request), "no context left");
        // Past half the time: there is no other replica to keep it for.
        sleep(Duration::from_millis(250)).await;
        replicas.host(1).wire.send(&accept_line(request)).await;
        assert_eq!(replicas.caller.wire.line().await, opened(request, request));
    }

    let mut replicas = Replicas::new().await;
    replicas.host(0).relay_side.limit_packets(LINK_PACKET - 1);
    for request in 1..=3 {
        replicas.open(request, 5_000).await;
        assert_eq!(replicas.offered().await, (1, request), "path too small");
        replicas.host(1).wire.send(&accept_line(request)).await;
        assert_eq!(replicas.caller.wire.line().await, opened(request, request));
    }
}

#[tokio::test]
async fn a_suspect_replica_is_better_than_one_that_cannot_carry_a_link() {
    for spent in [true, false] {
        let mut replicas = Replicas::new().await;
        let narrow = replicas.host(0).relay_side.clone();
        narrow.limit_packets(LINK_PACKET - 1);
        // The other is the only choice, and lets this one time out.
        replicas.open(1, 50).await;
        assert_eq!(replicas.offered().await, (1, 1));
        assert_eq!(replicas.host(1).wire.line().await, closed(1));
        assert_eq!(replicas.caller.wire.line().await, failed(1, "timeout"));
        if spent {
            narrow.limit_packets(usize::MAX);
            narrow.spend_ids_through((1 << 30) - 1);
        }
        // More links than replicas, so taking turns would reach the first one.
        for request in 2..=4 {
            replicas.open(request, 5_000).await;
            assert_eq!(replicas.offered().await, (1, request), "spent: {spent}");
        }
    }
}
