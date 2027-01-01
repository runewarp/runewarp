//! Static Authorization replacement: the commit a Static Relay runs on config reload.

use std::io;
use std::net::{IpAddr, Ipv4Addr};

use super::tests::{TunnelConnectionFixture, generate_test_endpoint_identity};
use super::{
    ActiveVisitorWork, AuthorizationChangeSummary, StaticAuthorizationChange,
    TunnelRegistrationOutcome, TunnelRouteOutcome, TunnelRouter,
};
use crate::relay::admission::{RelayAdmissionLimits, RelayAdmissionPolicy};
use crate::{
    EndpointIdentity, GeneratedEndpointIdentity, PublicHostname, PublicHostnamePattern,
    RelayHostname, RelayTunnelConfig,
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
    }
}

async fn replace(
    router: &TunnelRouter,
    tunnels: &[RelayTunnelConfig],
) -> io::Result<StaticAuthorizationChange> {
    router
        .replace_static_authorization(
            &relay_hostname(),
            &crate::relay::authorization::without_peers(tunnels),
        )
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
        TunnelRouteOutcome::Unauthorized => Err("unauthorized"),
        TunnelRouteOutcome::PendingLimit { .. } => Err("pending limit"),
        TunnelRouteOutcome::Superseded => Err("superseded"),
        TunnelRouteOutcome::NoActiveTunnelConnection => Err("no active tunnel connection"),
        TunnelRouteOutcome::SourceNotAllowed => Err("source not allowed"),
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
        let work = place(&router, &policy, "app.example.test").await;
        visitors.push(tokio::spawn(work.run(std::future::pending::<()>())));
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
    for visitor in visitors {
        visitor.abort();
    }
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
    use crate::relay::admission::{AdmissionLimit, AdmissionRejection};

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
        &RelayAdmissionPolicy::new(limits),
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

async fn reserve(router: &TunnelRouter, name: &str) -> super::VisitorRoute {
    let TunnelRouteOutcome::Connected(route) = router
        .route_tunnel_connection(&hostname(name), LOCALHOST)
        .await
    else {
        panic!("{name} must have room for a pending Visitor");
    };
    route
}

#[tokio::test]
async fn pending_visitors_follow_current_grants_across_static_and_managed_replacement()
-> io::Result<()> {
    use crate::relay::authorization::without_peers;
    const A: &str = "a.example.test";
    const B: &str = "b.example.test";
    const C: &str = "c.example.test";
    let a = generate_test_endpoint_identity()?;
    let b = generate_test_endpoint_identity()?;
    let c = generate_test_endpoint_identity()?;
    for managed in [false, true] {
        let named = |mut config: RelayTunnelConfig, id| {
            config.id = managed.then(|| crate::TunnelId::parse(id).expect("test ID"));
            config
        };
        let first = named(tunnel(&[A], &[&a]), "first");
        let second = named(tunnel(&[B], &[&b]), "second");
        let other = named(tunnel(&[C], &[&c]), "other");
        let merged = named(tunnel(&[A, B], &[&a, &b]), "replacement");
        let initial = [first.clone(), second.clone(), other.clone()];
        let (router, policy) = limited_router(&initial)?;
        let _a = connect(&router, &a).await?;
        let _b = connect(&router, &b).await?;
        let _c = connect(&router, &c).await?;
        let apply = async |configs: &[RelayTunnelConfig]| -> io::Result<()> {
            if managed {
                router
                    .replace_authorization(&relay_hostname(), &without_peers(configs))
                    .await?;
            } else {
                applied(replace(&router, configs).await?);
            }
            Ok(())
        };
        let pending_a = reserve(&router, A).await;
        let mut pending_b = reserve(&router, B).await;
        // New indices, new Managed ID, two surviving waits against a limit of one.
        apply(&[other.clone(), merged.clone()]).await?;
        assert!(matches!(
            router
                .route_tunnel_connection(&hostname(A), LOCALHOST)
                .await,
            TunnelRouteOutcome::PendingLimit {
                active_work: 2,
                limit: 1
            }
        ));
        drop(reserve(&router, C).await);
        pending_b
            .run_pending(async {})
            .await
            .expect("still authorized");
        apply(&[other.clone(), second, first]).await?;
        assert_eq!(route(&router, A).await, Err("pending limit"));
        assert_eq!(route(&router, B).await, Err("pending limit"));
        drop(reserve(&router, C).await);
        apply(&[merged, other]).await?;
        let permit = policy
            .try_admit_active_routed_stream()
            .expect("active capacity");
        let (reason, stale) = router
            .register_active_visitor_work(&hostname(A), LOCALHOST, pending_a, permit)
            .err()
            .expect("old snapshot");
        assert_eq!(reason, super::VisitorWorkRejection::Unauthorized);
        drop(stale);
        assert_eq!(route(&router, A).await, Err("pending limit"));
        drop(pending_b);
        drop(reserve(&router, A).await);
    }
    Ok(())
}

fn limited_router(
    configs: &[RelayTunnelConfig],
) -> io::Result<(TunnelRouter, RelayAdmissionPolicy)> {
    let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits {
        max_pending_stream_opens: 4,
        ..Default::default()
    });
    let router = TunnelRouter::from_authorization_with_admission(
        crate::RelayAuthorization::from_shared_tunnels(
            &relay_hostname(),
            &crate::relay::authorization::without_peers(configs),
        )?,
        &policy,
        crate::metrics::RelayMetrics::new("test", false, policy.metrics_gauges()),
    )?;
    Ok((router, policy))
}

#[tokio::test]
async fn offline_visitor_tunnels_count_but_link_only_tunnels_do_not() -> io::Result<()> {
    let app = generate_test_endpoint_identity()?;
    let other = generate_test_endpoint_identity()?;
    let name = "app.example.test";
    let single = tunnel(&[name, "alias.example.test"], &[&app]);
    let (router, _) = limited_router(std::slice::from_ref(&single))?;
    let _app = connect(&router, &app).await?;
    let wait = reserve(&router, name).await;
    let alias = reserve(&router, "alias.example.test").await;
    let check_metrics = || {
        let text = router.metrics().render();
        assert!(!text.contains(r#"limit="pending_stream_open_per_tunnel""#));
        assert_eq!(
            crate::metrics::test_support::sample(
                &text,
                r#"runewarp_relay_admission_limit{limit="pending_stream_open"}"#
            ),
            Some(4.)
        );
    };
    check_metrics();
    replace(
        &router,
        &[tunnel(&["offline.example.test"], &[&other]), single.clone()],
    )
    .await?;
    check_metrics();
    assert_eq!(route(&router, name).await, Err("pending limit"));
    drop(alias);
    assert_eq!(route(&router, name).await, Err("pending limit"));
    router
        .replace_static_authorization(
            &relay_hostname(),
            &[
                (single, None),
                (
                    tunnel(&[], &[&other]),
                    Some(vec![app.endpoint_identity.clone()]),
                ),
            ],
        )
        .await?;
    check_metrics();
    let mut waits = vec![wait];
    for _ in 1..4 {
        waits.push(reserve(&router, name).await);
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_last_pending_slot_survives_races_and_releases_on_every_exit() -> io::Result<()> {
    let a = generate_test_endpoint_identity()?;
    let b = generate_test_endpoint_identity()?;
    let name = "app.example.test";
    let (router, policy) = limited_router(&[
        tunnel(&[name], &[&a]),
        tunnel(&["other.example.test"], &[&b]),
    ])?;
    let _app = connect(&router, &a).await?;
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(16));
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let barrier = barrier.clone();
        let router = router.clone();
        tasks.spawn(async move {
            barrier.wait().await;
            router
                .route_tunnel_connection(&hostname(name), LOCALHOST)
                .await
        });
    }
    let mut winners = Vec::new();
    while let Some(result) = tasks.join_next().await {
        match result.expect("race task") {
            TunnelRouteOutcome::Connected(route) => winners.push(route),
            TunnelRouteOutcome::PendingLimit {
                active_work: 1,
                limit: 1,
            } => (),
            _ => panic!("unexpected route outcome"),
        }
    }
    assert_eq!(winners.len(), 1);
    drop(winners);
    let route = reserve(&router, name).await;
    drop(async move { drop(route) });
    let mut route = reserve(&router, name).await;
    let (started, waiting) = tokio::sync::oneshot::channel();
    let cancelled = tokio::spawn(async move {
        route
            .run_pending(async {
                started.send(()).expect("waiting for open");
                std::future::pending::<()>().await
            })
            .await
    });
    waiting.await.expect("open started");
    cancelled.abort();
    assert!(cancelled.await.expect_err("aborted").is_cancelled());
    let mut route = reserve(&router, name).await;
    let panicked =
        tokio::spawn(async move { route.run_pending(async { panic!("test open panic") }).await });
    assert!(panicked.await.expect_err("panicked").is_panic());
    let active = place(&router, &policy, name).await;
    let pending = reserve(&router, name).await;
    router.stop_accepting_new_work();
    let permit = policy
        .try_admit_active_routed_stream()
        .expect("active capacity");
    let (reason, pending) = router
        .register_active_visitor_work(&hostname(name), LOCALHOST, pending, permit)
        .err()
        .expect("sealed");
    assert_eq!(reason, super::VisitorWorkRejection::ShuttingDown);
    drop(active);
    assert!(router.has_outstanding_visitor_work());
    drop(pending);
    assert!(!router.has_outstanding_visitor_work());
    Ok(())
}

#[tokio::test]
async fn revoked_cleanup_can_hold_global_capacity_without_blocking_fresh_routing() -> io::Result<()>
{
    use std::time::Duration;
    use tokio::time::timeout;
    let app = generate_test_endpoint_identity()?;
    let a = generate_test_endpoint_identity()?;
    let b = generate_test_endpoint_identity()?;
    let name = "app.example.test";
    let initial = [
        tunnel(&[name], &[&app]),
        tunnel(&["a.example.test"], &[&a]),
        tunnel(&["b.example.test"], &[&b]),
    ];
    let (router, policy) = limited_router(&initial)?;
    let _app = connect(&router, &app).await?;
    let _a = connect(&router, &a).await?;
    let _b = connect(&router, &b).await?;
    let _link = policy.try_admit_link().expect("link setup");
    let source = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let TunnelRouteOutcome::Connected(mut old) = router
        .route_tunnel_connection(&hostname(name), source)
        .await
    else {
        panic!("old grant")
    };
    let old_permit = policy.try_admit_pending_stream_open().expect("old wait");
    let commit = tokio::spawn({
        let router = router.clone();
        let mut narrowed = initial.clone();
        narrowed[0].visitor_networks = Some(vec!["127.0.0.1/32".parse().expect("CIDR")]);
        async move { replace(&router, &narrowed).await }
    });
    timeout(Duration::from_secs(2), async {
        old.run_pending(std::future::pending::<()>())
            .await
            .expect_err("source revoked");
        // Hold the cancelled route and permit across the swap, like a paused socket close.
        let _fresh = reserve(&router, name).await;
        let _fresh_permit = policy.try_admit_pending_stream_open().expect("new grant");
        assert!(matches!(
            router
                .route_tunnel_connection(&hostname(name), source)
                .await,
            TunnelRouteOutcome::SourceNotAllowed
        ));
        let _first = reserve(&router, "a.example.test").await;
        let _first_permit = policy
            .try_admit_pending_stream_open()
            .expect("unrelated progress");
        let second = reserve(&router, "b.example.test").await;
        assert!(policy.try_admit_pending_stream_open().is_err());
        drop(second);
        assert!(!commit.is_finished());
        drop(old_permit);
        drop(old);
        commit.await.expect("commit task")?;
        assert_eq!(route(&router, name).await, Err("pending limit"));
        let _second = reserve(&router, "b.example.test").await;
        let _second_permit = policy
            .try_admit_pending_stream_open()
            .expect("margin restored");
        replace(&router, &initial).await?;
        assert!(matches!(
            router
                .route_tunnel_connection(&hostname(name), source)
                .await,
            TunnelRouteOutcome::PendingLimit { .. }
        ));
        Ok::<_, io::Error>(())
    })
    .await
    .expect("routing and withdrawal must progress")?;
    assert!(matches!(
        router
            .route_tunnel_connection(&hostname(name), source)
            .await,
        TunnelRouteOutcome::Connected(_)
    ));
    Ok(())
}
