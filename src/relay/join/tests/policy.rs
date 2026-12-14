//! Policy changes around and during a join.

use super::*;

/// A valid offer in hand, before the Relay decides on it.
async fn offered(
    harness: &Harness,
    key: &GeneratedEndpointIdentity,
    offer: Availability,
) -> (
    crate::tunnel::JoiningTunnel,
    tokio::task::JoinHandle<Result<EndpointTunnel, TunnelError>>,
) {
    let (relay, endpoint) = crate::tunnel::test_support::connect_quic(key).await;
    let generation = harness.generation;
    let endpoint = tokio::spawn(async move {
        EndpointTunnel::join_with_timing(
            endpoint,
            &relay_hostname(),
            Arc::new(Semaphore::new(8)),
            offer,
            Some(generation),
            TunnelTiming::default(),
        )
        .await
    });
    let joining = timeout(
        STEP,
        RelayTunnel::accept_join_with_timing(
            relay,
            relay_hostname(),
            generation,
            TunnelTiming::default(),
        ),
    )
    .await
    .expect("the offer arrives")
    .expect("valid join");
    (joining, endpoint)
}

async fn ended<T>(task: tokio::task::JoinHandle<T>) -> T {
    timeout(STEP, task).await.expect("finishes").expect("task")
}

#[tokio::test]
async fn the_policy_current_at_admission_decides() {
    let (host, other, caller) = (key(), key(), key());
    let both = |hosts: &[&GeneratedEndpointIdentity]| {
        [tunnel(
            "home",
            Some("home.example.test"),
            hosts,
            Some(&[&caller]),
        )]
    };
    let harness = Harness::new(&both(&[&host]));

    // Revoked after the handshake and the offer.
    let (joining, endpoint) = offered(&harness, &host, BOTH).await;
    harness.replace(&both(&[&other])).await;
    assert!(matches!(
        harness.router.join(joining).await,
        Err(JoinRefusal::Unauthorized)
    ));
    assert!(ended(endpoint).await.is_err(), "never ready");
    harness.settled(0).await;

    // Narrowed after the offer.
    harness.replace(&both(&[&host])).await;
    let (joining, endpoint) = offered(&harness, &host, BOTH).await;
    harness
        .replace(&[tunnel("home", Some("home.example.test"), &[&host], None)])
        .await;
    harness.router.join(joining).await.expect("still hosts");
    let endpoint = ended(endpoint).await.expect("joins");
    assert_eq!(endpoint.availability(), VISITOR);
    // The same policy admits no caller either.
    assert!(matches!(
        harness.refused(&caller, NONE).await,
        JoinRefusal::Handshake
    ));
}

#[tokio::test]
async fn a_commit_waits_for_an_admission_in_progress_and_then_revokes_it() {
    let (host, other) = (key(), key());
    let policy = |host| [tunnel("home", Some("home.example.test"), &[host], None)];
    let harness = Harness::new(&policy(&host));
    let (joining, endpoint) = offered(&harness, &host, VISITOR).await;
    let (reached, resume) = harness.router.pause_next_registration();
    let joining = tokio::spawn({
        let router = harness.router.clone();
        async move { router.join(joining).await }
    });
    reached.await.expect("admission chose its Tunnel");
    let commit = tokio::spawn({
        let router = harness.router.clone();
        let next = policy(&other);
        async move {
            router
                .replace_shared_authorization(&relay_hostname(), &next)
                .await
                .expect("valid policy");
        }
    });
    sleep(Duration::from_millis(50)).await;
    assert!(!commit.is_finished(), "the commit waits for the member");
    resume.send(()).expect("resume");
    ended(commit).await;

    let _ = ended(joining).await;
    match ended(endpoint).await {
        Err(_) => {}
        // The acknowledgement can win the race. The revocation still ends the connection.
        Ok(endpoint) => {
            timeout(STEP, endpoint.closed()).await.expect("revoked");
        }
    }
    assert!(harness.visitor_route("home.example.test").await.is_none());
    harness.settled(0).await;
}

#[tokio::test]
async fn losing_hosting_keeps_an_authorized_call_on_the_same_connection() {
    let (dual, target, other) = (key(), key(), key());
    let policy = |hosts: &[&GeneratedEndpointIdentity], callers: &[&GeneratedEndpointIdentity]| {
        [
            tunnel("dual", Some("dual.example.test"), hosts, Some(&[&target])),
            tunnel("target", None, &[&target], Some(callers)),
        ]
    };
    let harness = Harness::new(&policy(&[&dual], &[&dual]));
    let mut dual_peer = harness.join(&dual, BOTH).await;
    let target_peer = harness.join(&target, PEER).await;
    harness
        .visitor_reaches("dual.example.test", &mut dual_peer, b"before")
        .await;

    harness.replace(&policy(&[&other], &[&dual])).await;
    assert!(harness.visitor_route("dual.example.test").await.is_none());
    target_peer.cannot_reach(&dual).await;
    dual_peer.receives_nothing().await;
    dual_peer.reaches(&target, &target_peer).await;

    // Granted again: the open connection stays a caller until it offers afresh.
    harness.replace(&policy(&[&dual], &[&dual])).await;
    assert!(harness.visitor_route("dual.example.test").await.is_none());
    dual_peer.receives_nothing().await;
    let mut fresh = harness.join(&dual, BOTH).await;
    harness
        .visitor_reaches("dual.example.test", &mut fresh, b"after")
        .await;

    // Losing the call too ends the caller, and only the caller.
    harness.replace(&policy(&[&dual], &[])).await;
    dual_peer.closed().await;
    harness
        .visitor_reaches("dual.example.test", &mut fresh, b"unharmed")
        .await;
    target_peer.reaches(&dual, &fresh).await;
}

#[tokio::test]
async fn policy_changes_move_a_connection_in_and_out_of_the_connected_tunnels() {
    use crate::metrics::test_support::sample;

    let (dual, target) = (key(), key());
    let policy = |dual_hosts: &[&GeneratedEndpointIdentity]| {
        [
            tunnel("dual", None, dual_hosts, Some(&[&target])),
            tunnel("target", None, &[&target], Some(&[&dual])),
        ]
    };
    let harness = Harness::new(&policy(&[&dual]));
    let counts = async |connections: f64, tunnels: f64, dual_hosts: usize| {
        timeout(STEP, async {
            loop {
                let text = harness.router.metrics().render();
                let live = sample(&text, "runewarp_relay_tunnel_connections");
                let connected = sample(&text, "runewarp_relay_tunnels_connected");
                let reported = harness.router.reported_tunnel_connections().await;
                if (live, connected) == (Some(connections), Some(tunnels))
                    && reported[0] == ("dual".to_owned(), dual_hosts)
                {
                    return;
                }
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "want {connections} live and {tunnels} connected:\n{}",
                harness.router.metrics().render()
            )
        });
    };
    let dual_peer = harness.join(&dual, PEER).await;
    counts(1.0, 1.0, 1).await;
    for _ in 0..3 {
        // Losing the grant to host leaves the same connection a caller.
        harness.replace(&policy(&[])).await;
        counts(1.0, 0.0, 0).await;
        // Granted again, it hosts once it offers afresh.
        harness.replace(&policy(&[&dual])).await;
        counts(1.0, 0.0, 0).await;
        let offered = dual_peer.tunnel.hosting().reoffer(PEER).await;
        assert_eq!(offered.expect("answered"), PEER);
        counts(1.0, 1.0, 1).await;
    }
    dual_peer.tunnel.close();
    counts(0.0, 0.0, 0).await;
}

#[tokio::test]
async fn revoking_one_callers_grant_leaves_the_host_and_other_callers() {
    let (host, first, second) = (key(), key(), key());
    let policy =
        |callers: &[&GeneratedEndpointIdentity]| [tunnel("home", None, &[&host], Some(callers))];
    let harness = Harness::new(&policy(&[&first, &second]));
    let host_peer = harness.join(&host, PEER).await;
    let first_peer = harness.join(&first, NONE).await;
    let second_peer = harness.join(&second, NONE).await;
    harness.replace(&policy(&[&second])).await;
    first_peer.closed().await;
    harness.settled(2).await;
    assert!(matches!(
        harness.refused(&first, NONE).await,
        JoinRefusal::Handshake
    ));
    second_peer.reaches(&host, &host_peer).await;
}

#[tokio::test]
async fn an_invalid_replacement_keeps_the_prior_policy() {
    let (host, caller) = (key(), key());
    let valid = tunnel("home", None, &[&host], Some(&[&caller]));
    let harness = Harness::new(std::slice::from_ref(&valid));
    let host_peer = harness.join(&host, PEER).await;
    let caller_peer = harness.join(&caller, NONE).await;
    let mut oversized = valid.clone();
    oversized.1 = Some(
        (0..257_usize)
            .map(|seed| EndpointIdentity::from_subject_public_key_info(&seed.to_be_bytes()))
            .collect(),
    );
    let duplicate_host = [
        valid.clone(),
        tunnel("again", None, &[&host], Some(&[&caller])),
    ];
    for invalid in [&[oversized][..], &duplicate_host] {
        assert!(
            harness
                .router
                .replace_shared_authorization(&relay_hostname(), invalid)
                .await
                .is_err()
        );
        caller_peer.reaches(&host, &host_peer).await;
    }
}
