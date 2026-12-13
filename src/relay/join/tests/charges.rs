//! What a Relay reports as in flight: each Visitor, and each of a link's two legs until it
//! retires. Once a drain sealed placement, zero is final.

use super::*;

/// A Relay where `laptop` only calls and `home` hosts links and Visitors.
async fn caller_and_host() -> (Harness, GeneratedEndpointIdentity, Peer, Peer) {
    let (home, laptop) = (key(), key());
    let relay = Harness::new(&policy(&home, &[&laptop]));
    let host = relay.join_ready(&home, BOTH).await;
    let caller = relay.join_ready(&laptop, NONE).await;
    (relay, home, host, caller)
}

fn policy(
    home: &GeneratedEndpointIdentity,
    callers: &[&GeneratedEndpointIdentity],
) -> Vec<(RelayTunnelConfig, PeerPolicy)> {
    vec![tunnel(
        "home",
        Some("home.example.test"),
        &[home],
        Some(callers),
    )]
}

/// Wait until the Relay reports `count`, looking only when it says that something changed.
async fn reports(relay: &Harness, count: usize) {
    let changed = relay.router.reported_state_changed();
    timeout(STEP, async {
        while relay.router.in_flight_visitor_count() != count {
            changed.notified().await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "expected {count}, still {}",
            relay.router.in_flight_visitor_count()
        )
    });
}

#[tokio::test]
async fn each_leg_of_a_link_is_charged_once_until_it_retires() {
    let (relay, home, host, caller) = caller_and_host().await;
    let (calls, hosts) = (caller.tunnel.contexts(), host.tunnel.contexts());

    let (first, first_hosted) = linked(&calls, &home, &hosts).await;
    reports(&relay, 2).await;
    let (second, second_hosted) = linked(&calls, &home, &hosts).await;
    reports(&relay, 4).await;

    // Either end may go first, and both ends going charges nothing twice.
    drop(first);
    reports(&relay, 2).await;
    drop(first_hosted);
    drop(second_hosted);
    reports(&relay, 0).await;
    drop(second);
    let (_third, _third_hosted) = linked(&calls, &home, &hosts).await;
    reports(&relay, 2).await;
}

#[tokio::test]
async fn losing_either_connection_returns_both_charges() {
    let (relay, home, host, caller) = caller_and_host().await;
    let _link = linked(&caller.tunnel.contexts(), &home, &host.tunnel.contexts()).await;
    reports(&relay, 2).await;
    caller.tunnel.close();
    reports(&relay, 0).await;
    relay.settled(1).await;
}

#[tokio::test]
async fn a_draining_relay_refuses_links_at_once_and_still_revokes() {
    let (relay, home, host, caller) = caller_and_host().await;
    let (calls, hosts) = (caller.tunnel.contexts(), host.tunnel.contexts());
    let (mut called, mut hosted) = linked(&calls, &home, &hosts).await;
    reports(&relay, 2).await;

    relay.router.stop_accepting_new_work();

    // Refused without asking the host, while the established link goes on.
    assert_eq!(
        open(&calls, &home, STEP).await.err(),
        Some(LinkRefusal::Unavailable)
    );
    assert!(timeout(BRIEF, hosts.next_offer()).await.is_err());
    exchange(&mut called, &mut hosted).await;
    assert_eq!(relay.router.in_flight_visitor_count(), 2);
    assert!(relay.router.has_outstanding_visitor_work());

    // A drained connection still obeys the next policy.
    relay.replace(&policy(&home, &[])).await;
    reports(&relay, 0).await;
    assert_eq!(called.recv().await, None);
    timeout(STEP, relay.router.wait_quiescent())
        .await
        .expect("quiescent");
}

/// Race drains against links that are being set up. Whatever the drain finds, the first zero the
/// Relay reports after it is the last word: no link opens later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_commits_after_a_drained_zero() {
    const LINKS: usize = 16;
    for round in 0..2 * LINKS {
        let (relay, home, host, caller) = caller_and_host().await;
        let (calls, hosts) = (caller.tunnel.contexts(), host.tunnel.contexts());
        let accepting = tokio::spawn(async move {
            let mut links = Vec::new();
            while let Some(offer) = hosts.next_offer().await {
                links.extend(offer.accept());
            }
            links
        });
        let opening: Vec<_> = (0..LINKS)
            .map(|_| {
                let (calls, home) = (calls.clone(), home.endpoint_identity.clone());
                tokio::spawn(async move { calls.open_link(&home, Instant::now() + STEP).await })
            })
            .collect();
        // Each drain falls among the commits, after one more of them than the last.
        let after = round % LINKS;
        timeout(STEP, async {
            while relay.router.in_flight_visitor_count() < 2 * after {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("links open");
        relay.router.stop_accepting_new_work();
        let at_seal = relay.router.in_flight_visitor_count();
        let mut opened = Vec::new();
        for open in opening {
            opened.extend(open.await.expect("task").ok());
        }
        // Everything that opened was already charged when the drain sealed placement.
        assert_eq!(opened.len() * 2, at_seal, "round {round}");
        assert_eq!(relay.router.in_flight_visitor_count(), at_seal);
        drop(opened);
        reports(&relay, 0).await;
        accepting.abort();
    }
}
