//! Static Authorization replacement: the commit a Static Relay runs on config reload.

use std::io;
use std::net::{IpAddr, Ipv4Addr};

use super::tests::{TunnelConnectionFixture, generate_test_endpoint_identity};
use super::{
    ActiveVisitorWork, AuthorizationChangeSummary, QuicPlacementError, StaticAuthorizationChange,
    TunnelRegistrationOutcome, TunnelRouteOutcome, TunnelRouter, VisitorRefusal,
};
use crate::relay::admission::{RelayAdmissionLimits, RelayAdmissionPolicy};
use crate::{
    EndpointIdentity, GeneratedEndpointIdentity, PublicHostname, PublicHostnamePattern,
    RelayHostname, RelayTunnelConfig, VisitorProtocols,
};

const RELAY_HOSTNAME: &str = "tunnel.example.test";
const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn relay_hostname() -> RelayHostname {
    RelayHostname::try_from(RELAY_HOSTNAME).unwrap()
}

fn hostname(value: &str) -> PublicHostname {
    PublicHostname::try_from(value).unwrap()
}

fn tunnel(patterns: &[&str], identities: &[&GeneratedEndpointIdentity]) -> RelayTunnelConfig {
    RelayTunnelConfig {
        id: None,
        public_hostnames: patterns
            .iter()
            .map(|pattern| PublicHostnamePattern::try_from(*pattern).unwrap())
            .collect(),
        authorized_endpoint_identities: identities
            .iter()
            .map(|identity| identity.endpoint_identity.clone())
            .collect(),
        http_redirect: true,
        visitor_networks: None,
        visitor_protocols: Default::default(),
    }
}

async fn replace(
    router: &TunnelRouter,
    tunnels: &[RelayTunnelConfig],
) -> io::Result<StaticAuthorizationChange> {
    router
        .replace_static_authorization(&relay_hostname(), tunnels)
        .await
}

/// Register one Tunnel connection for `identity`. Hold the fixture to keep its peer alive.
async fn connect(
    router: &TunnelRouter,
    identity: &GeneratedEndpointIdentity,
) -> io::Result<TunnelConnectionFixture> {
    let fixture = TunnelConnectionFixture::connect(identity).await?;
    match router.register(fixture.relay_connection.clone()).await {
        TunnelRegistrationOutcome::Registered => Ok(fixture),
        _ => Err(io::Error::other("test connection must register")),
    }
}

/// The Endpoint identity serving `name`, or why it cannot be routed.
async fn route(router: &TunnelRouter, name: &str) -> Result<EndpointIdentity, &'static str> {
    match router
        .route_tunnel_connection(&hostname(name), LOCALHOST)
        .await
    {
        TunnelRouteOutcome::Connected(route) => Ok(route.endpoint_identity().clone()),
        TunnelRouteOutcome::Refused(VisitorRefusal::UnauthorizedHostname) => Err("unauthorized"),
        TunnelRouteOutcome::Refused(VisitorRefusal::ProtocolNotAllowed) => {
            Err("protocol not allowed")
        }
        TunnelRouteOutcome::Refused(VisitorRefusal::SourceNotAllowed) => Err("source not allowed"),
        TunnelRouteOutcome::NoActiveTunnelConnection => Err("no active tunnel connection"),
        TunnelRouteOutcome::ShuttingDown => Err("shutting down"),
    }
}

/// Place one Visitor on `name`, holding its admission until the returned work drops.
async fn place(
    router: &TunnelRouter,
    policy: &RelayAdmissionPolicy,
    name: &str,
) -> ActiveVisitorWork {
    let TunnelRouteOutcome::Connected(route) = router
        .route_tunnel_connection(&hostname(name), LOCALHOST)
        .await
    else {
        panic!("{name} must route to a connected Tunnel");
    };
    let permit = policy
        .try_admit_active_routed_stream()
        .expect("test Visitor is admitted");
    router
        .register_active_visitor_work(&hostname(name), LOCALHOST, route, permit)
        .unwrap_or_else(|_| panic!("{name} placement registers"))
}

fn policy() -> RelayAdmissionPolicy {
    RelayAdmissionPolicy::new(RelayAdmissionLimits::for_test())
}

fn applied(change: StaticAuthorizationChange) -> AuthorizationChangeSummary {
    match change {
        StaticAuthorizationChange::Applied(summary) => summary,
        StaticAuthorizationChange::Unchanged => panic!("expected an applied change"),
    }
}

#[tokio::test]
async fn a_static_replacement_rehomes_surviving_connections_and_keeps_their_visitors()
-> io::Result<()> {
    let app = generate_test_endpoint_identity()?;
    let api = generate_test_endpoint_identity()?;
    let router = TunnelRouter::configured(
        &relay_hostname(),
        &[
            tunnel(&["app.example.test"], &[&app]),
            tunnel(&["api.example.test"], &[&api]),
        ],
    )?;
    let _app = connect(&router, &app).await?;
    let _api = connect(&router, &api).await?;
    let policy = policy();
    let api_visitor = place(&router, &policy, "api.example.test").await;

    // Drop the first Tunnel, so the surviving one moves from index 1 to 0, and add a hostname.
    let summary = applied(
        replace(
            &router,
            &[tunnel(&["api.example.test", "new.example.test"], &[&api])],
        )
        .await?,
    );

    assert_eq!(summary.connections_closed, 1);
    assert_eq!(summary.streams_reset, 0);
    assert_eq!(
        router.active_stream_count(),
        1,
        "the api Visitor keeps running"
    );
    assert_eq!(
        route(&router, "api.example.test").await,
        Ok(api.endpoint_identity.clone())
    );
    assert_eq!(
        route(&router, "new.example.test").await,
        Ok(api.endpoint_identity.clone())
    );
    assert_eq!(
        route(&router, "app.example.test").await,
        Err("unauthorized")
    );
    drop(api_visitor);
    assert_eq!(router.active_stream_count(), 0);
    Ok(())
}

#[tokio::test]
async fn an_equivalent_static_candidate_commits_nothing() -> io::Result<()> {
    let app = generate_test_endpoint_identity()?;
    let router = TunnelRouter::configured(
        &relay_hostname(),
        &[tunnel(&["app.example.test", "api.example.test"], &[&app])],
    )?;
    let _app = connect(&router, &app).await?;
    let TunnelRouteOutcome::Connected(pending) = router
        .route_tunnel_connection(&hostname("app.example.test"), LOCALHOST)
        .await
    else {
        panic!("app must route");
    };

    // Same grants in another order, written with different case.
    let change = replace(
        &router,
        &[tunnel(&["API.example.test", "app.example.test"], &[&app])],
    )
    .await?;

    assert_eq!(change, StaticAuthorizationChange::Unchanged);
    // Nothing was published, so a Visitor between route selection and placement still lands.
    let permit = policy()
        .try_admit_active_routed_stream()
        .expect("test Visitor is admitted");
    assert!(
        router
            .register_active_visitor_work(&hostname("app.example.test"), LOCALHOST, pending, permit)
            .is_ok()
    );
    Ok(())
}

#[tokio::test]
async fn reordered_tunnels_and_visitor_networks_are_unchanged() -> io::Result<()> {
    let app = generate_test_endpoint_identity()?;
    let api = generate_test_endpoint_identity()?;
    let networks = |cidrs: &[&str]| {
        Some(
            cidrs
                .iter()
                .map(|cidr| cidr.parse().unwrap())
                .collect::<Vec<_>>(),
        )
    };
    let app_tunnel = |cidrs: &[&str]| RelayTunnelConfig {
        visitor_networks: networks(cidrs),
        ..tunnel(&["app.example.test"], &[&app])
    };
    let api_tunnel = tunnel(&["api.example.test"], &[&api]);
    let router = TunnelRouter::configured(
        &relay_hostname(),
        &[
            app_tunnel(&["10.0.0.0/8", "192.0.2.0/24"]),
            api_tunnel.clone(),
        ],
    )?;

    // The same Tunnels in another order, with their networks reordered and repeated.
    let change = replace(
        &router,
        &[
            api_tunnel,
            app_tunnel(&["192.0.2.0/24", "10.0.0.0/8", "10.0.0.0/8"]),
        ],
    )
    .await?;

    assert_eq!(change, StaticAuthorizationChange::Unchanged);
    Ok(())
}

#[tokio::test]
async fn a_reload_that_only_changes_visitor_protocols_applies_to_new_and_live_visitors()
-> io::Result<()> {
    let app = generate_test_endpoint_identity()?;
    let with = |visitor_protocols| {
        [RelayTunnelConfig {
            visitor_protocols,
            ..tunnel(&["app.example.test"], &[&app])
        }]
    };
    let router = TunnelRouter::configured(&relay_hostname(), &with(VisitorProtocols::Tls))?;
    let _app = connect(&router, &app).await?;
    let refusal =
        || match router.place_visitor_quic(&hostname("app.example.test"), LOCALHOST, 1_200) {
            Err(QuicPlacementError::Refused(refusal)) => Some(refusal),
            _ => None,
        };
    assert_eq!(refusal(), Some(VisitorRefusal::ProtocolNotAllowed));

    // Adding QUIC leaves the TCP Visitor alone.
    let (summary, reset) = reset_names(
        &router,
        &["app.example.test"],
        &with(VisitorProtocols::TlsAndQuic),
    )
    .await?;
    assert_eq!((summary.streams_reset, reset), (0, Vec::new()));
    assert_eq!(refusal(), None);

    // Removing TLS resets it and refuses the next one.
    let (_, reset) = reset_names(
        &router,
        &["app.example.test"],
        &with(VisitorProtocols::Quic),
    )
    .await?;
    assert_eq!(reset, ["app.example.test"]);
    assert_eq!(
        route(&router, "app.example.test").await,
        Err("protocol not allowed")
    );
    Ok(())
}

#[tokio::test]
async fn a_managed_router_rejects_a_static_replacement() -> io::Result<()> {
    let router = TunnelRouter::empty_managed();
    let app = generate_test_endpoint_identity()?;

    let error = replace(&router, &[tunnel(&["app.example.test"], &[&app])])
        .await
        .expect_err("Managed authorization comes from Control");

    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(
        !router
            .authorization()
            .current()
            .authorizes_endpoint_identity(&app.endpoint_identity)
    );
    Ok(())
}

#[tokio::test]
async fn removing_an_identity_closes_its_connections_and_refuses_it_afterwards() -> io::Result<()> {
    let kept = generate_test_endpoint_identity()?;
    let removed = generate_test_endpoint_identity()?;
    let router = TunnelRouter::configured(
        &relay_hostname(),
        &[tunnel(&["app.example.test"], &[&kept, &removed])],
    )?;
    let _kept = connect(&router, &kept).await?;
    let removed_connection = connect(&router, &removed).await?;
    let policy = policy();
    let mut visitors = Vec::new();
    for _ in 0..2 {
        visitors.push(place(&router, &policy, "app.example.test").await);
    }

    let summary = applied(replace(&router, &[tunnel(&["app.example.test"], &[&kept])]).await?);

    assert_eq!(summary.identities_removed, 1);
    assert_eq!(summary.connections_closed, 1);
    assert_eq!(
        summary.streams_reset, 1,
        "only the removed identity's Visitor resets"
    );
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        removed_connection.relay_connection.closed(),
    )
    .await
    .expect("the removed identity's connection closes");
    // Handshake admission reads the same snapshot.
    assert!(
        !router
            .authorization()
            .current()
            .authorizes_endpoint_identity(&removed.endpoint_identity)
    );
    let fresh = TunnelConnectionFixture::connect(&removed).await?;
    assert!(matches!(
        router.register(fresh.relay_connection.clone()).await,
        TunnelRegistrationOutcome::Unmapped
    ));
    assert_eq!(
        route(&router, "app.example.test").await,
        Ok(kept.endpoint_identity.clone())
    );
    Ok(())
}

/// Hold one placed Visitor per name and report which were reset by a replacement.
async fn reset_names(
    router: &TunnelRouter,
    names: &[&str],
    tunnels: &[RelayTunnelConfig],
) -> io::Result<(AuthorizationChangeSummary, Vec<String>)> {
    let policy = policy();
    let mut placed = Vec::new();
    for name in names {
        let work = place(router, &policy, name).await;
        placed.push((
            name.to_string(),
            tokio::spawn(work.run(std::future::pending::<()>())),
        ));
    }
    let summary = applied(replace(router, tunnels).await?);
    let mut reset = Vec::new();
    for (name, mut task) in placed {
        // Pending work only ends by reset.
        match tokio::time::timeout(std::time::Duration::from_millis(100), &mut task).await {
            Ok(_) => reset.push(name),
            Err(_) => task.abort(),
        }
    }
    Ok((summary, reset))
}

#[tokio::test]
async fn adding_an_exact_hostname_under_a_wildcard_moves_only_that_hostname() -> io::Result<()> {
    let wildcard = generate_test_endpoint_identity()?;
    let exact = generate_test_endpoint_identity()?;
    let router = TunnelRouter::configured(
        &relay_hostname(),
        &[tunnel(&["*.example.test"], &[&wildcard])],
    )?;
    let _wildcard = connect(&router, &wildcard).await?;

    // The exact Tunnel's Endpoint is offline.
    let (summary, reset) = reset_names(
        &router,
        &["app.example.test", "other.example.test"],
        &[
            tunnel(&["*.example.test"], &[&wildcard]),
            tunnel(&["app.example.test"], &[&exact]),
        ],
    )
    .await?;

    assert_eq!(summary.hostname_patterns_added, 1);
    assert_eq!(summary.identities_added, 1);
    assert_eq!(reset, ["app.example.test"]);
    assert_eq!(
        route(&router, "app.example.test").await,
        Err("no active tunnel connection"),
        "an offline exact-match Tunnel never falls back to the wildcard"
    );
    assert_eq!(
        route(&router, "other.example.test").await,
        Ok(wildcard.endpoint_identity.clone())
    );

    let _exact = connect(&router, &exact).await?;
    assert_eq!(
        route(&router, "app.example.test").await,
        Ok(exact.endpoint_identity.clone())
    );
    Ok(())
}

#[tokio::test]
async fn removing_an_exact_hostname_under_a_wildcard_falls_back_and_resets_its_visitors()
-> io::Result<()> {
    let wildcard = generate_test_endpoint_identity()?;
    let exact = generate_test_endpoint_identity()?;
    let router = TunnelRouter::configured(
        &relay_hostname(),
        &[
            tunnel(&["*.example.test"], &[&wildcard]),
            tunnel(&["app.example.test", "api.other.test"], &[&exact]),
        ],
    )?;
    let _wildcard = connect(&router, &wildcard).await?;
    let _exact = connect(&router, &exact).await?;

    let (summary, reset) = reset_names(
        &router,
        &["app.example.test", "api.other.test", "www.example.test"],
        &[
            tunnel(&["*.example.test"], &[&wildcard]),
            tunnel(&["api.other.test"], &[&exact]),
        ],
    )
    .await?;

    assert_eq!(summary.hostname_patterns_removed, 1);
    assert_eq!(summary.connections_closed, 0);
    assert_eq!(reset, ["app.example.test"]);
    assert_eq!(
        route(&router, "app.example.test").await,
        Ok(wildcard.endpoint_identity.clone())
    );
    Ok(())
}

#[tokio::test]
async fn an_http_redirect_only_change_touches_no_connections() -> io::Result<()> {
    let app = generate_test_endpoint_identity()?;
    let router =
        TunnelRouter::configured(&relay_hostname(), &[tunnel(&["app.example.test"], &[&app])])?;
    let _app = connect(&router, &app).await?;
    let mut redirect_off = tunnel(&["app.example.test"], &[&app]);
    redirect_off.http_redirect = false;

    let (summary, reset) = reset_names(&router, &["app.example.test"], &[redirect_off]).await?;

    assert_eq!(summary, AuthorizationChangeSummary::default());
    assert!(reset.is_empty());
    assert_eq!(
        route(&router, "app.example.test").await,
        Ok(app.endpoint_identity.clone())
    );
    Ok(())
}

#[tokio::test]
async fn a_merged_pool_over_the_cap_keeps_its_connections_and_refuses_new_ones_until_under_it()
-> io::Result<()> {
    use crate::metrics::RelayMetrics;
    use crate::relay::admission::{AdmissionLimit, AdmissionRejection, TunnelConnectionAdmission};

    let first = generate_test_endpoint_identity()?;
    let second = generate_test_endpoint_identity()?;
    let limits = RelayAdmissionLimits {
        max_tunnel_connections: 8,
        max_tunnel_connections_per_tunnel: 1,
        max_tunnel_connections_per_identity: 8,
        ..RelayAdmissionLimits::for_test()
    };
    let router = TunnelRouter::from_authorization_with_admission(
        crate::RelayAuthorization::from_static_tunnels(
            &relay_hostname(),
            &[
                tunnel(&["app.example.test"], &[&first]),
                tunnel(&["api.example.test"], &[&second]),
            ],
        )?,
        TunnelConnectionAdmission::new(limits),
        RelayMetrics::for_test(),
    )?;
    let first_connection = connect(&router, &first).await?;
    let second_connection = connect(&router, &second).await?;

    let summary = applied(
        replace(
            &router,
            &[tunnel(
                &["app.example.test", "api.example.test"],
                &[&first, &second],
            )],
        )
        .await?,
    );

    assert_eq!(summary.connections_closed, 0);
    assert_eq!(router.active_connection_count().await, 2);
    let newest = TunnelConnectionFixture::connect(&second).await?;
    assert!(matches!(
        router.register(newest.relay_connection.clone()).await,
        TunnelRegistrationOutcome::Rejected(AdmissionRejection {
            limit: AdmissionLimit::TunnelConnectionsPerTunnel,
            active_work: 2,
        })
    ));

    // One close leaves the pool at the cap, still refusing; the next brings it under.
    let wait_for = |count| {
        let router = router.clone();
        async move {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
            while router.active_connection_count().await != count {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "closed member leaves the pool"
                );
                tokio::task::yield_now().await;
            }
        }
    };
    first_connection.relay_connection.close(b"test");
    wait_for(1).await;
    let at_cap = TunnelConnectionFixture::connect(&second).await?;
    assert!(matches!(
        router.register(at_cap.relay_connection.clone()).await,
        TunnelRegistrationOutcome::Rejected(_)
    ));
    second_connection.relay_connection.close(b"test");
    wait_for(0).await;
    let under_cap = TunnelConnectionFixture::connect(&second).await?;
    assert!(matches!(
        router.register(under_cap.relay_connection.clone()).await,
        TunnelRegistrationOutcome::Registered
    ));
    Ok(())
}

#[tokio::test]
async fn a_registration_paused_across_a_commit_lands_in_the_live_pool() -> io::Result<()> {
    let app = generate_test_endpoint_identity()?;
    let api = generate_test_endpoint_identity()?;
    let router = TunnelRouter::configured(
        &relay_hostname(),
        &[
            tunnel(&["app.example.test"], &[&app]),
            tunnel(&["api.example.test"], &[&api]),
        ],
    )?;
    let (reached, resume) = router.pause_next_registration();
    let fixture = TunnelConnectionFixture::connect(&api).await?;
    let registering = tokio::spawn({
        let router = router.clone();
        let connection = fixture.relay_connection.clone();
        async move { router.register(connection).await }
    });
    reached.await.expect("registration reaches its pause point");

    // The commit replaces every Static pool while the registration is paused after choosing one.
    let committing = tokio::spawn({
        let router = router.clone();
        let tunnels = [tunnel(&["api.example.test"], &[&api])];
        async move { replace(&router, &tunnels).await }
    });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    resume.send(()).expect("registration waits to resume");

    assert!(matches!(
        registering.await.expect("registration joins"),
        TunnelRegistrationOutcome::Registered
    ));
    committing.await.expect("commit joins")?;
    assert_eq!(
        route(&router, "api.example.test").await,
        Ok(api.endpoint_identity.clone()),
        "the connection must not be stranded in a detached pool"
    );
    Ok(())
}
