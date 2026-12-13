//! Shared session limits across roles: refusal without eviction, release and readmission.

use super::*;
use crate::fd_capacity::{RelaySockets, relay_capacity};
use crate::relay::tunnel_router::ActiveVisitorWork;

#[test]
fn the_default_limits_cover_every_role() {
    let limits = RelayAdmissionLimits::default();
    assert_eq!(limits.max_tunnel_connections, 4_096);
    assert_eq!(limits.max_tunnel_connections_per_identity, 64);
    assert_eq!(limits.max_tunnel_connections_per_tunnel, 256);
}

#[tokio::test]
async fn hosts_and_callers_share_the_relay_session_limit() {
    let (host, caller, late) = (key(), key(), key());
    let harness = Harness::limited(
        &[tunnel(
            "home",
            Some("home.example.test"),
            &[&host, &late],
            Some(&[&caller, &late]),
        )],
        RelayAdmissionLimits {
            max_tunnel_connections: 2,
            ..RelayAdmissionLimits::default()
        },
    );
    let mut host_peer = harness.join(&host, BOTH).await;
    let caller_peer = harness.join(&caller, NONE).await;
    for offer in [BOTH, NONE] {
        assert_eq!(
            saturated(harness.refused(&late, offer).await),
            AdmissionLimit::TunnelConnectionsGlobal
        );
    }
    // Nobody gave way.
    harness
        .visitor_reaches("home.example.test", &mut host_peer, b"kept")
        .await;
    caller_peer.reaches(&host, &host_peer).await;
    assert_eq!(harness.router.active_connection_count().await, 2);

    // A caller's slot admits a host, and a host's slot admits a caller.
    caller_peer.tunnel.close();
    harness.settled(1).await;
    let late_host = harness.join(&late, BOTH).await;
    host_peer.tunnel.close();
    harness.settled(1).await;
    let caller_peer = harness.join(&caller, NONE).await;
    caller_peer.reaches(&late, &late_host).await;
}

#[tokio::test]
async fn roles_of_one_key_share_its_limit() {
    let (shared, other) = (key(), key());
    let harness = Harness::limited(
        &[tunnel(
            "home",
            None,
            &[&shared, &other],
            Some(&[&shared, &other]),
        )],
        RelayAdmissionLimits {
            max_tunnel_connections_per_identity: 2,
            ..RelayAdmissionLimits::default()
        },
    );
    let host = harness.join(&shared, PEER).await;
    let one_shot = harness.join(&shared, NONE).await;
    for offer in [PEER, NONE] {
        assert_eq!(
            saturated(harness.refused(&shared, offer).await),
            AdmissionLimit::TunnelConnectionsPerIdentity
        );
    }
    let other_peer = harness.join(&other, PEER).await;
    other_peer.reaches(&shared, &host).await;

    one_shot.tunnel.close();
    harness.settled(2).await;
    harness.join(&shared, PEER).await;
}

#[tokio::test]
async fn a_joined_replacement_takes_its_own_slot() {
    let (host, caller) = (key(), key());
    let harness = Harness::limited(
        &[tunnel(
            "home",
            Some("home.example.test"),
            &[&host],
            Some(&[&caller]),
        )],
        RelayAdmissionLimits {
            max_tunnel_connections: 2,
            ..RelayAdmissionLimits::default()
        },
    );
    let old = harness.join(&host, BOTH).await;
    let mut replacement = harness.join(&host, BOTH).await;
    assert_eq!(
        saturated(harness.refused(&caller, NONE).await),
        AdmissionLimit::TunnelConnectionsGlobal,
        "the overlap is charged twice"
    );
    old.tunnel.close();
    harness.settled(1).await;
    harness.join(&caller, NONE).await;
    harness
        .visitor_reaches("home.example.test", &mut replacement, b"took over")
        .await;
}

#[tokio::test]
async fn a_full_tunnel_refuses_hosts_but_not_callers() {
    let (first, second, dual) = (key(), key(), key());
    let harness = Harness::limited(
        &[tunnel(
            "home",
            Some("home.example.test"),
            &[&first, &second, &dual],
            Some(&[&dual]),
        )],
        RelayAdmissionLimits {
            max_tunnel_connections_per_tunnel: 1,
            ..RelayAdmissionLimits::default()
        },
    );
    let mut host = harness.join(&first, BOTH).await;
    assert_eq!(
        saturated(harness.refused(&second, BOTH).await),
        AdmissionLimit::TunnelConnectionsPerTunnel
    );
    // This key also calls. It keeps that role and is told it hosts nothing.
    let mut calling = harness.join(&dual, BOTH).await;
    assert_eq!(calling.tunnel.availability(), NONE);
    calling.reaches(&first, &host).await;
    harness
        .visitor_reaches("home.example.test", &mut host, b"kept")
        .await;
    calling.receives_nothing().await;

    // The caller held no host place, so the next host gets the one that frees up.
    host.tunnel.close();
    harness.settled(1).await;
    let mut next = harness.join(&second, BOTH).await;
    harness
        .visitor_reaches("home.example.test", &mut next, b"next")
        .await;
}

#[tokio::test]
async fn a_failed_join_returns_its_slot() {
    let (host, caller) = (key(), key());
    let harness = Harness::limited(
        &[tunnel("home", None, &[&host], Some(&[&caller]))],
        RelayAdmissionLimits {
            max_tunnel_connections: 1,
            ..RelayAdmissionLimits::default()
        },
    );
    for _ in 0..3 {
        // Refused for want of a role, then gone before its acknowledgement.
        assert!(matches!(
            harness.refused(&host, NONE).await,
            JoinRefusal::Unauthorized
        ));
        drop(unread_acknowledgement(&harness, &host, PEER).await);
        assert!(matches!(harness.refusal().await, JoinRefusal::Failed(_)));
        harness.settled(0).await;
    }
    harness.join(&caller, NONE).await;
}

#[tokio::test]
async fn grants_reserve_nothing() {
    let callers: Vec<_> = (0..256_usize)
        .map(|seed| EndpointIdentity::from_subject_public_key_info(&seed.to_be_bytes()))
        .collect();
    let outsider = key();
    // As many grants as the Relay takes, all absent, and one session to share.
    let mut tunnels: Vec<_> = (0..64)
        .map(|index| {
            let mut tunnel = tunnel(&format!("tunnel-{index}"), None, &[], None);
            tunnel.1 = Some(callers.clone());
            tunnel
        })
        .collect();
    tunnels[0].0.authorized_endpoint_identities = vec![outsider.endpoint_identity.clone()];
    let harness = Harness::limited(
        &tunnels,
        RelayAdmissionLimits {
            max_tunnel_connections: 1,
            max_tunnel_connections_per_tunnel: 1,
            ..RelayAdmissionLimits::default()
        },
    );
    harness.join(&outsider, PEER).await;
}

/// One Visitor proxied to `host` under the Relay's descriptor allowance. It holds its descriptor
/// until dropped.
struct PlacedVisitor {
    _work: ActiveVisitorWork,
    visitor: crate::tunnel::RelayTunnelStream,
    received: crate::tunnel::EndpointTunnelStream,
}

impl PlacedVisitor {
    async fn place(harness: &Harness, host: &mut Peer) -> Result<Self, AdmissionLimit> {
        let permit = harness
            .admission
            .try_admit_active_routed_stream()
            .map_err(|rejection| rejection.limit)?;
        let hostname = PublicHostname::try_from("home.example.test").expect("valid hostname");
        let source = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let TunnelRouteOutcome::Connected(route) = harness
            .router
            .route_tunnel_connection(&hostname, source)
            .await
        else {
            panic!("a placeable host");
        };
        let connection = route.connection();
        let work = harness
            .router
            .register_active_visitor_work(&hostname, source, route, permit)
            .expect("still authorized");
        let visitor = connection.open_tunnel_stream(STEP).await.expect("credit");
        let received = timeout(STEP, host.tunnel.accept_tunnel_stream())
            .await
            .expect("the Visitor arrives")
            .expect("host connected");
        let mut placed = Self {
            _work: work,
            visitor,
            received,
        };
        placed.exchange().await;
        Ok(placed)
    }

    async fn exchange(&mut self) {
        self.visitor.write_all(b"bytes").await.expect("write");
        let mut bytes = [0; 5];
        timeout(STEP, self.received.read_exact(&mut bytes))
            .await
            .expect("bytes arrive")
            .expect("read");
        assert_eq!(&bytes, b"bytes");
    }
}

#[tokio::test]
async fn spent_descriptors_refuse_visitors_and_links_while_joins_continue() {
    let (host, caller) = (key(), key());
    let defaults = RelayAdmissionLimits::default();
    // What startup leaves Visitor sockets with two descriptors above its reserve.
    let sockets = relay_capacity(
        RelaySockets {
            pending_visitors: defaults.max_pending_visitors,
            pending_stream_opens: defaults.max_pending_stream_opens,
            active_routed_streams: defaults.max_active_routed_streams,
            http_redirect_connections: 0,
        },
        514,
        512,
    );
    assert_eq!(sockets.active_routed_streams, 2);
    let harness = Harness::limited(
        &[tunnel(
            "home",
            Some("home.example.test"),
            &[&host],
            Some(&[&caller]),
        )],
        RelayAdmissionLimits {
            max_pending_visitors: sockets.pending_visitors,
            max_pending_stream_opens: sockets.pending_stream_opens,
            max_active_routed_streams: sockets.active_routed_streams,
            ..defaults
        },
    );
    let mut host_peer = harness.join(&host, BOTH).await;
    let mut first = PlacedVisitor::place(&harness, &mut host_peer)
        .await
        .unwrap_or_else(|limit| panic!("{limit:?}"));
    let second = PlacedVisitor::place(&harness, &mut host_peer)
        .await
        .unwrap_or_else(|limit| panic!("{limit:?}"));
    assert_eq!(
        PlacedVisitor::place(&harness, &mut host_peer).await.err(),
        Some(AdmissionLimit::ActiveRoutedStreams)
    );
    first.exchange().await;

    // Sessions share the Relay's UDP socket, so joins need no descriptor. Link setups share the
    // Visitors' stream-open permits and never take the last one.
    assert!(sockets.pending_stream_opens <= 1);
    let caller_peer = harness.join(&caller, NONE).await;
    assert_eq!(
        open(&caller_peer.tunnel.contexts(), &host, STEP)
            .await
            .err(),
        Some(LinkRefusal::Busy)
    );

    drop(second);
    let mut readmitted = PlacedVisitor::place(&harness, &mut host_peer)
        .await
        .unwrap_or_else(|limit| panic!("{limit:?}"));
    readmitted.exchange().await;
    first.exchange().await;
}
