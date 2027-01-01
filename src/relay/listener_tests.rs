//! Real sockets exercise shared admission across independently bound addresses.
use super::*;
use crate::{Endpoint, EndpointConnectConfig, RelayTunnelConfig};
use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

async fn fixture(
    limits: RelayAdmissionLimits,
) -> Result<(Relay, quinn::ClientConfig), Box<dyn std::error::Error>> {
    let (relay, [app, ..]) = routes(limits).await?;
    Ok((relay, app))
}

async fn routes(
    limits: RelayAdmissionLimits,
) -> Result<(Relay, [quinn::ClientConfig; 4]), Box<dyn std::error::Error>> {
    let hostname = RelayHostname::try_from("tunnel.example.test").expect("literal hostname");
    let cert = rcgen::generate_simple_self_signed(vec![hostname.to_string()])?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone())?;
    let route = |name: &'static str| -> Result<_, Box<dyn std::error::Error>> {
        use rustls::pki_types::pem::PemObject;
        let identity = crate::generate_endpoint_identity()?;
        let config = crate::make_endpoint_tunnel_h3_config(
            roots.clone(),
            rustls::pki_types::CertificateDer::pem_slice_iter(identity.certificate_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()?,
            rustls::pki_types::PrivateKeyDer::from_pem_slice(identity.private_key_pem.as_bytes())?,
        )?;
        Ok((
            RelayTunnelConfig {
                id: None,
                public_hostnames: vec![
                    crate::PublicHostname::try_from(name)
                        .expect("literal hostname")
                        .into(),
                ],
                authorized_endpoint_identities: vec![identity.endpoint_identity],
                http_redirect: true,
                visitor_networks: None,
            },
            config,
        ))
    };
    let (app, app_config) = route("app.example.test")?;
    let (mut busy, busy_config) = route("busy.example.test")?;
    let (alias, sibling_config) = route("alias.example.test")?;
    busy.public_hostnames.extend(alias.public_hostnames);
    busy.authorized_endpoint_identities
        .extend(alias.authorized_endpoint_identities);
    let (other, other_config) = route("other.example.test")?;
    let authorization = RelayAuthorization::from_static_tunnels(&hostname, &[app, busy, other])?;
    let visitor_bind_addrs: Vec<SocketAddr> = vec!["127.0.0.1:0".parse()?, "[::1]:0".parse()?];
    let tunnel_connection_bind_addrs: Vec<SocketAddr> =
        vec!["127.0.0.1:0".parse()?, "[::1]:0".parse()?];
    let visitor_targets = visitor_bind_addrs
        .iter()
        .copied()
        .map(crate::listener_socket::ListenerBindTarget::explicit)
        .collect();
    let tunnel_targets = tunnel_connection_bind_addrs
        .iter()
        .copied()
        .map(crate::listener_socket::ListenerBindTarget::explicit)
        .collect();
    let relay = Relay::bind_with_admission_limits_and_proxy(
        RelayBindConfig {
            visitor_bind_addrs,
            tunnel_connection_bind_addrs,
            readiness_bind_addrs: Vec::new(),
            metrics_bind_addrs: Vec::new(),
            relay_hostname: hostname,
            authorization: authorization.clone(),
            visitor_tls_config: None,
            quic_server_config: crate::make_relay_tunnel_h3_config(
                vec![cert.cert.der().clone()],
                PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
                Arc::new(authorization),
            )?,
            admission: RelayAdmission::Static,
            transport_keys: crate::RelayTransportKeys::generate(),
        },
        visitor_targets,
        tunnel_targets,
        limits,
        None,
        vec![],
        None,
        crate::RelayRuntimeGeneration::generate(),
        None,
    )
    .await?;
    Ok((
        relay,
        [app_config, busy_config, sibling_config, other_config],
    ))
}

async fn connect(
    config: quinn::ClientConfig,
    address: SocketAddr,
    backend: SocketAddr,
) -> Result<Endpoint, crate::EndpointConnectError> {
    Endpoint::connect(EndpointConnectConfig {
        local_bind_addr: if address.is_ipv4() {
            "127.0.0.1:0"
        } else {
            "[::1]:0"
        }
        .parse()
        .expect("literal"),
        relay_addr: address,
        server_name: "tunnel.example.test".to_owned(),
        backend_address: backend.to_string(),
        quic_client_config: config,
    })
    .await
}

async fn visitor(address: SocketAddr) -> io::Result<TcpStream> {
    let config = crate::crypto::client_config_builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let mut tls = rustls::ClientConnection::new(
        Arc::new(config),
        ServerName::try_from("app.example.test").expect("literal hostname"),
    )
    .map_err(io::Error::other)?;
    let mut hello = Vec::new();
    tls.write_tls(&mut hello)?;
    let mut stream = TcpStream::connect(address).await?;
    stream.write_all(&hello).await?;
    Ok(stream)
}

#[tokio::test]
async fn visitor_capacity_is_shared_across_visitor_listeners()
-> Result<(), Box<dyn std::error::Error>> {
    let (relay, config) = fixture(RelayAdmissionLimits {
        max_active_routed_streams: 1,
        ..RelayAdmissionLimits::default()
    })
    .await?;
    let publics = relay.visitor_addrs()?;
    let tunnels = relay.tunnel_addrs()?;
    let shutdown = OrderlyShutdown::new(Duration::from_secs(2), Duration::ZERO);
    let trigger = shutdown.clone();
    let relay_task = tokio::spawn(async move { relay.run_with_shutdown(&shutdown).await });
    let backend = TcpListener::bind("127.0.0.1:0").await?;
    let endpoint = connect(config, tunnels[1], backend.local_addr()?).await?;
    let endpoint_task = tokio::spawn(endpoint.run());
    let mut first = visitor(publics[0]).await?;
    let (mut forwarded, _) = timeout(Duration::from_secs(2), backend.accept()).await??;
    let mut byte = [0];
    // Observing forwarded bytes proves that the first Visitor holds active capacity.
    timeout(Duration::from_secs(2), forwarded.read_exact(&mut byte)).await??;
    let mut second = visitor(publics[1]).await?;
    assert!(matches!(
        timeout(Duration::from_secs(2), second.read(&mut byte)).await?,
        Ok(0) | Err(_)
    ));
    forwarded.write_all(b"ok").await?;
    let mut reply = [0; 2];
    timeout(Duration::from_secs(2), first.read_exact(&mut reply)).await??;
    assert_eq!(&reply, b"ok");
    trigger.begin_graceful();
    drop(first);
    drop(forwarded);
    timeout(Duration::from_secs(2), relay_task).await???;
    let _ = timeout(Duration::from_secs(2), endpoint_task).await??;
    Ok(())
}

#[tokio::test]
async fn tunnel_connection_limits_are_shared_across_udp_listeners()
-> Result<(), Box<dyn std::error::Error>> {
    for limit in [
        AdmissionLimit::TunnelConnectionsGlobal,
        AdmissionLimit::TunnelConnectionsPerTunnel,
        AdmissionLimit::TunnelConnectionsPerIdentity,
    ] {
        let mut limits = RelayAdmissionLimits::default();
        match limit {
            AdmissionLimit::TunnelConnectionsGlobal => limits.max_tunnel_connections = 1,
            AdmissionLimit::TunnelConnectionsPerTunnel => {
                limits.max_tunnel_connections_per_tunnel = 1
            }
            AdmissionLimit::TunnelConnectionsPerIdentity => {
                limits.max_tunnel_connections_per_identity = 1
            }
            _ => unreachable!(),
        }
        let (relay, config) = fixture(limits).await?;
        let publics = relay.visitor_addrs()?;
        let tunnels = relay.tunnel_addrs()?;
        let shutdown = OrderlyShutdown::new(Duration::ZERO, Duration::ZERO);
        let trigger = shutdown.clone();
        let relay_task = tokio::spawn(async move { relay.run_with_shutdown(&shutdown).await });
        let backend = TcpListener::bind("127.0.0.1:0").await?;
        let first = connect(config.clone(), tunnels[0], backend.local_addr()?).await?;
        let first_task = tokio::spawn(first.run());
        let mut visitor = visitor(publics[1]).await?;
        let (mut forwarded, _) = timeout(Duration::from_secs(2), backend.accept()).await??;
        let mut byte = [0];
        timeout(Duration::from_secs(2), forwarded.read_exact(&mut byte)).await??;
        // The first connection is registered and serving before we attempt the sibling.
        if let Ok(second) = timeout(
            Duration::from_secs(2),
            connect(config, tunnels[1], backend.local_addr()?),
        )
        .await?
        {
            assert!(
                timeout(Duration::from_secs(2), second.run())
                    .await?
                    .is_err(),
                "{limit:?} must reject the second connection"
            );
        }
        forwarded.write_all(b"x").await?;
        timeout(Duration::from_secs(2), visitor.read_exact(&mut byte)).await??;
        assert_eq!(byte, *b"x", "{limit:?} must preserve the first connection");
        trigger.begin_fast();
        timeout(Duration::from_secs(2), relay_task).await???;
        let _ = timeout(Duration::from_secs(2), first_task).await??;
    }
    Ok(())
}

#[tokio::test]
async fn graceful_shutdown_finishes_visitors_on_every_listener()
-> Result<(), Box<dyn std::error::Error>> {
    let (relay, config) = fixture(RelayAdmissionLimits::default()).await?;
    let publics = relay.visitor_addrs()?;
    let tunnels = relay.tunnel_addrs()?;
    let shutdown = OrderlyShutdown::new(Duration::from_secs(2), Duration::ZERO);
    let trigger = shutdown.clone();
    let relay_task = tokio::spawn(async move { relay.run_with_shutdown(&shutdown).await });
    let backend = TcpListener::bind("127.0.0.1:0").await?;
    let mut endpoints = Vec::new();
    let mut visitors = Vec::new();
    let mut backends = Vec::new();
    for (public, tunnel) in publics.into_iter().zip(tunnels) {
        let endpoint = connect(config.clone(), tunnel, backend.local_addr()?).await?;
        endpoints.push(tokio::spawn(endpoint.run()));
        visitors.push(visitor(public).await?);
        let (mut forwarded, _) = timeout(Duration::from_secs(2), backend.accept()).await??;
        timeout(Duration::from_secs(2), forwarded.read_exact(&mut [0])).await??;
        backends.push(forwarded);
    }
    trigger.begin_graceful();
    for (mut visitor, mut backend) in visitors.into_iter().zip(backends) {
        visitor.shutdown().await?;
        timeout(Duration::from_secs(2), backend.read_to_end(&mut Vec::new())).await??;
        backend.write_all(b"final tail").await?;
        backend.shutdown().await?;
        let mut response = Vec::new();
        timeout(Duration::from_secs(2), visitor.read_to_end(&mut response)).await??;
        assert_eq!(response, b"final tail");
    }
    timeout(Duration::from_secs(2), relay_task).await???;
    for endpoint in endpoints {
        let _ = timeout(Duration::from_secs(2), endpoint).await??;
    }
    Ok(())
}

async fn fixture_with_listeners(
    visitor_bind_addrs: Vec<SocketAddr>,
    tunnel_connection_bind_addrs: Vec<SocketAddr>,
    readiness_bind_addrs: Vec<SocketAddr>,
    metrics_bind_addrs: Vec<SocketAddr>,
    http_redirect_bind_addrs: Vec<SocketAddr>,
    admission: RelayAdmission,
) -> Result<(Relay, quinn::ClientConfig), Box<dyn std::error::Error>> {
    let hostname = RelayHostname::try_from("tunnel.example.test").expect("literal hostname");
    let identity = crate::generate_endpoint_identity()?;
    let cert = rcgen::generate_simple_self_signed(vec![hostname.to_string()])?;
    let authorization = match admission {
        RelayAdmission::Static => RelayAuthorization::from_static_tunnels(
            &hostname,
            &[RelayTunnelConfig {
                id: None,
                public_hostnames: vec![
                    crate::PublicHostname::try_from("app.example.test")
                        .expect("literal hostname")
                        .into(),
                ],
                authorized_endpoint_identities: vec![identity.endpoint_identity],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?,
        RelayAdmission::Managed => RelayAuthorization::empty_managed(),
    };
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone())?;
    use rustls::pki_types::pem::PemObject;
    let endpoint_config = crate::make_endpoint_tunnel_h3_config(
        roots,
        rustls::pki_types::CertificateDer::pem_slice_iter(identity.certificate_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()?,
        rustls::pki_types::PrivateKeyDer::from_pem_slice(identity.private_key_pem.as_bytes())?,
    )?;
    let http_redirect = (!http_redirect_bind_addrs.is_empty()).then_some(HttpRedirectSettings {
        bind_addrs: http_redirect_bind_addrs,
        https_port: 443,
    });
    let relay = Relay::bind_with_proxy_and_certificate(
        RelayBindConfig {
            visitor_bind_addrs,
            tunnel_connection_bind_addrs,
            readiness_bind_addrs,
            metrics_bind_addrs,
            relay_hostname: hostname,
            authorization: authorization.clone(),
            visitor_tls_config: None,
            quic_server_config: crate::make_relay_tunnel_h3_config(
                vec![cert.cert.der().clone()],
                PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
                Arc::new(authorization),
            )?,
            admission,
            transport_keys: crate::RelayTransportKeys::generate(),
        },
        None,
        vec![],
        None,
        crate::RelayRuntimeGeneration::generate(),
        http_redirect,
    )
    .await?;
    Ok((relay, endpoint_config))
}

fn pick_unused_tcp_port() -> io::Result<u16> {
    let listener = std::net::TcpListener::bind("0.0.0.0:0")?;
    Ok(listener.local_addr()?.port())
}

fn pick_unused_udp_port() -> io::Result<u16> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
    Ok(socket.local_addr()?.port())
}

#[tokio::test]
async fn explicit_ipv4_and_ipv6_wildcard_pair_binds_on_same_port()
-> Result<(), Box<dyn std::error::Error>> {
    // Retry a few times in case a parallel test grabs an ephemeral port between probe and bind.
    let mut last_err = None;
    for _ in 0..5 {
        let visitor_port = pick_unused_tcp_port()?;
        let tunnel_port = pick_unused_udp_port()?;
        let readiness_port = pick_unused_tcp_port()?;
        let metrics_port = pick_unused_tcp_port()?;
        let redirect_port = pick_unused_tcp_port()?;
        match fixture_with_listeners(
            vec![
                SocketAddr::from(([0, 0, 0, 0], visitor_port)),
                SocketAddr::from(([0u16; 8], visitor_port)),
            ],
            vec![
                SocketAddr::from(([0, 0, 0, 0], tunnel_port)),
                SocketAddr::from(([0u16; 8], tunnel_port)),
            ],
            vec![
                SocketAddr::from(([0, 0, 0, 0], readiness_port)),
                SocketAddr::from(([0u16; 8], readiness_port)),
            ],
            vec![
                SocketAddr::from(([0, 0, 0, 0], metrics_port)),
                SocketAddr::from(([0u16; 8], metrics_port)),
            ],
            vec![
                SocketAddr::from(([0, 0, 0, 0], redirect_port)),
                SocketAddr::from(([0u16; 8], redirect_port)),
            ],
            RelayAdmission::Static,
        )
        .await
        {
            Ok((relay, _)) => {
                assert_eq!(relay.visitor_addrs()?.len(), 2);
                assert_eq!(relay.tunnel_addrs()?.len(), 2);
                assert_eq!(relay.readiness_addrs().len(), 2);
                assert_eq!(relay.metrics_addrs().len(), 2);
                assert_eq!(relay.http_redirect_addrs().len(), 2);
                return Ok(());
            }
            Err(error) => {
                last_err = Some(error);
            }
        }
    }
    Err(last_err.expect("loop ran at least once"))
}

#[tokio::test]
async fn lone_ipv6_listeners_refuse_ipv4_connections() -> Result<(), Box<dyn std::error::Error>> {
    // A refused IPv4 connection proves nothing when an unrelated listener may own the same port
    // number on IPv4, so own the IPv4 side of every TCP port before the Relay binds.
    let hold_ipv4_port = || std::net::TcpListener::bind("0.0.0.0:0");
    let ipv6_beside = |held: &std::net::TcpListener| -> io::Result<Vec<SocketAddr>> {
        Ok(vec![SocketAddr::from((
            [0u16; 8],
            held.local_addr()?.port(),
        ))])
    };
    let visitor_held = hold_ipv4_port()?;
    let readiness_held = hold_ipv4_port()?;
    let metrics_held = hold_ipv4_port()?;
    let redirect_held = hold_ipv4_port()?;

    let (relay, endpoint_config) = fixture_with_listeners(
        ipv6_beside(&visitor_held)?,
        vec!["[::]:0".parse()?],
        ipv6_beside(&readiness_held)?,
        ipv6_beside(&metrics_held)?,
        ipv6_beside(&redirect_held)?,
        RelayAdmission::Static,
    )
    .await?;
    let tunnel_port = relay.tunnel_addr()?.port();
    // A metrics bind failure is not fatal, so check for it here.
    assert_eq!(relay.metrics_addrs(), ipv6_beside(&metrics_held)?);

    let shutdown = OrderlyShutdown::new(Duration::from_secs(2), Duration::ZERO);
    let trigger = shutdown.clone();
    let relay_task = tokio::spawn(async move { relay.run_with_shutdown(&shutdown).await });

    // Every TCP listener must leave its port free on IPv4 and accept on [::1] beside an IPv4
    // listener. A dual-stack listener fails the Relay bind above on Linux. macOS allows that
    // order but refuses a later IPv4 wildcard bind, so bind each held port again.
    for (name, held) in [
        ("visitor", visitor_held),
        ("readiness", readiness_held),
        ("metrics", metrics_held),
        ("http-redirect", redirect_held),
    ] {
        let v4_addr = held.local_addr()?;
        drop(held);
        let _ipv4_listener = std::net::TcpListener::bind(v4_addr)
            .map_err(|err| format!("{name} lone IPv6 listener must not claim {v4_addr}: {err}"))?;

        let v6_addr = SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], v4_addr.port()));
        let v6_stream = timeout(Duration::from_secs(2), TcpStream::connect(v6_addr))
            .await?
            .map_err(|err| format!("{name} listener should accept IPv6 {v6_addr}: {err}"))?;
        drop(v6_stream);
    }

    // Tunnel UDP listener must accept QUIC on [::1] and refuse/ignore IPv4 on 127.0.0.1.
    let backend = TcpListener::bind("127.0.0.1:0").await?;
    let v6_tunnel = SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], tunnel_port));
    let v4_tunnel = SocketAddr::from(([127, 0, 0, 1], tunnel_port));

    let v6_endpoint = timeout(
        Duration::from_secs(2),
        connect(endpoint_config.clone(), v6_tunnel, backend.local_addr()?),
    )
    .await??;
    drop(v6_endpoint);

    // An IPv4 QUIC handshake to 127.0.0.1:<tunnel_port> must NOT succeed against a lone IPv6 socket.
    let v4_attempt = timeout(
        Duration::from_millis(500),
        connect(endpoint_config, v4_tunnel, backend.local_addr()?),
    )
    .await;
    assert!(
        !matches!(v4_attempt, Ok(Ok(_))),
        "tunnel lone IPv6 listener must not accept IPv4 QUIC connection on {v4_tunnel}"
    );

    trigger.begin_fast();
    timeout(Duration::from_secs(2), relay_task).await???;
    Ok(())
}

#[tokio::test]
async fn managed_readiness_reservation_blocks_competing_bind_and_refuses_ipv4_when_ready()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::managed_session::{RelayManagedInput, RoleAdapter as _};

    // A refused IPv4 connection proves nothing when an unrelated listener may own the same port
    // number on IPv4, so own the IPv4 side of the readiness port before the Relay binds.
    let readiness_held = std::net::TcpListener::bind("0.0.0.0:0")?;
    let v4_addr = readiness_held.local_addr()?;
    let readiness_port = v4_addr.port();
    let readiness_bind_addr = SocketAddr::from(([0u16; 8], readiness_port));

    let (relay, _) = fixture_with_listeners(
        vec!["[::]:0".parse()?],
        vec!["[::]:0".parse()?],
        vec![readiness_bind_addr],
        Vec::new(),
        Vec::new(),
        RelayAdmission::Managed,
    )
    .await?;
    assert_eq!(relay.readiness_addr(), Some(readiness_bind_addr));

    // Before first Managed apply, readiness holds an unlistened reservation without SO_REUSEADDR,
    // so a competing reuse-enabled bind on the same address must fail.
    let competing_wildcard = crate::listener_socket::bind_tcp_listener(
        readiness_bind_addr,
        crate::listener_socket::DEFAULT_TCP_BACKLOG,
    );
    assert!(
        competing_wildcard.is_err(),
        "managed readiness reservation must block a competing reuse-enabled bind on the same address"
    );

    let v6_addr = SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], readiness_port));
    assert!(
        !matches!(
            timeout(Duration::from_millis(200), TcpStream::connect(v6_addr)).await,
            Ok(Ok(_))
        ),
        "managed readiness must stay Unready before first apply"
    );

    let mut adapter = relay.authorization_adapter();
    adapter
        .apply(RelayManagedInput {
            tunnels: Vec::new(),
            replacement_generation: None,
            drain: false,
            change_seq: None,
        })
        .await?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if let Ok(stream) = TcpStream::connect(v6_addr).await {
            drop(stream);
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for managed readiness listener on {v6_addr}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // A dual-stack listener fails the Relay bind above on Linux. macOS allows that order but
    // refuses a later IPv4 wildcard bind, so release and rebind the held port once listening.
    drop(readiness_held);
    let _ipv4_listener = std::net::TcpListener::bind(v4_addr).map_err(|err| {
        format!("lone IPv6 managed readiness listener must not claim {v4_addr}: {err}")
    })?;

    let v6_stream = timeout(Duration::from_secs(2), TcpStream::connect(v6_addr))
        .await?
        .map_err(|err| format!("managed readiness listener should accept IPv6 {v6_addr}: {err}"))?;
    drop(v6_stream);
    Ok(())
}

#[tokio::test]
async fn full_active_pool_blocks_a_fresh_visitor_on_an_independent_tunnel()
-> Result<(), Box<dyn std::error::Error>> {
    full_pool(AdmissionLimit::ActiveRoutedStreams).await
}

#[tokio::test]
async fn full_pending_pool_blocks_a_fresh_visitor_on_an_independent_tunnel()
-> Result<(), Box<dyn std::error::Error>> {
    full_pool(AdmissionLimit::PendingStreamOpens).await
}

async fn full_pool(limit: AdmissionLimit) -> Result<(), Box<dyn std::error::Error>> {
    let pending = limit == AdmissionLimit::PendingStreamOpens;
    let (relay, [healthy, busy, ..]) = routes(RelayAdmissionLimits {
        max_active_routed_streams: if pending { 3 } else { 2 },
        max_pending_stream_opens: if pending { 1 } else { 2 },
        ..Default::default()
    })
    .await?;
    let public = relay.visitor_addr()?;
    let tunnel = relay.tunnel_addr()?;
    let metrics = relay.metrics();
    let shutdown = OrderlyShutdown::new(Duration::ZERO, Duration::ZERO);
    let trigger = shutdown.clone();
    let task = tokio::spawn(async move { relay.run_with_shutdown(&shutdown).await });
    let _endpoints =
        echo_endpoints(tunnel, [(healthy, 8), (busy, if pending { 1 } else { 8 })]).await?;
    use crate::capacity_benchmark::{connect_visitor, hello_for};
    let healthy = hello_for("app.example.test")?;
    let busy = hello_for("busy.example.test")?;
    timeout(Duration::from_secs(4), async {
        let (mut held, ..) = connect_visitor(public, healthy.clone(), 1).await?;
        let (load, ..) = connect_visitor(public, busy.clone(), 2).await?;
        let occupancy = |name| {
            crate::metrics::test_support::sample(
                &metrics.render(),
                &format!(r#"runewarp_relay_admission_in_use{{limit="{name}"}}"#),
            )
        };
        let waiter = if pending {
            let task = tokio::spawn(connect_visitor(public, busy.clone(), 4));
            while occupancy("pending_stream_open") != Some(1.) {
                assert!(!task.is_finished(), "busy Visitor must wait for credit");
                tokio::task::yield_now().await;
            }
            // With only one slot, even another Visitor on the same Tunnel hits the global limit.
            let err = connect_visitor(public, busy, 5)
                .await
                .expect_err("full pending pool");
            assert!(matches!(
                err.kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
            ));
            Some(task)
        } else {
            None
        };
        assert_eq!(occupancy("active_routed_stream"), Some(2.));
        assert_eq!(occupancy("pending_stream_open"), Some(f64::from(pending)));
        let mut refused = visitor(public).await?;
        let read = refused.read(&mut [0]).await;
        assert!(
            matches!(read, Ok(0))
                || matches!(read, Err(e) if e.kind() == io::ErrorKind::ConnectionReset)
        );
        held.write_all(b"still here").await?;
        let mut reply = [0; 10];
        held.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"still here");
        drop(load);
        if let Some(waiter) = waiter {
            // Releasing the busy stream lets the pending Visitor complete its echo.
            waiter.await??;
        }
        while occupancy("active_routed_stream") != Some(1.) {
            tokio::task::yield_now().await;
        }
        connect_visitor(public, healthy, 3).await?;
        for (reason, count) in [
            ("active_routed_stream", f64::from(!pending)),
            ("pending_stream_open", if pending { 2. } else { 0. }),
            ("pending_stream_open_per_tunnel", 0.),
            ("visitor_global", 0.),
            ("visitor_source", 0.),
        ] {
            assert_eq!(
                crate::metrics::test_support::sample(
                    &metrics.render(),
                    &format!(
                        r#"runewarp_relay_visitors_rejected_total{{reason="admission_{reason}"}}"#
                    )
                ),
                Some(count),
                "{reason}"
            );
        }
        Ok::<_, io::Error>(())
    })
    .await??;
    trigger.begin_fast();
    timeout(Duration::from_secs(2), task).await???;
    Ok(())
}

async fn echo_endpoints(
    tunnel: SocketAddr,
    members: impl IntoIterator<Item = (quinn::ClientConfig, usize)>,
) -> Result<tokio::task::JoinSet<()>, Box<dyn std::error::Error>> {
    let mut endpoints = tokio::task::JoinSet::new();
    for (config, credits) in members {
        let backend = TcpListener::bind("127.0.0.1:0").await?;
        use crate::endpoint::{
            EndpointStreamBudget, EndpointStreamLimits, LiveServices, RoutedEndpointConnectConfig,
            ServicesSnapshot, TerminationTlsConfigs,
        };
        let endpoint = Endpoint::connect_with_services(RoutedEndpointConnectConfig {
            local_bind_addr: "127.0.0.1:0".parse()?,
            relay_addr: tunnel,
            server_name: "tunnel.example.test".into(),
            services: LiveServices::new(ServicesSnapshot::new(
                vec![crate::ServiceConfig {
                    name: "echo".into(),
                    public_hostnames: None,
                    backend_address: backend.local_addr()?.to_string(),
                    tls_mode: crate::EndpointTlsMode::Passthrough,
                    proxy_protocol: None,
                    certificate: None,
                }],
                TerminationTlsConfigs::empty(),
            )),
            quic_client_config: config,
            stream_budget: Arc::new(EndpointStreamBudget::new(EndpointStreamLimits {
                max_stream_handlers: credits,
                ..Default::default()
            })),
            expected_generation: None,
        })
        .await?;
        endpoints.spawn(async move {
            let _ = endpoint.run().await;
        });
        endpoints.spawn(async move {
            while let Ok((mut stream, _)) = backend.accept().await {
                tokio::spawn(async move {
                    let (mut reader, mut writer) = stream.split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
        });
    }
    Ok(endpoints)
}

#[tokio::test]
async fn busy_members_share_one_pending_limit_across_names_and_listeners()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::capacity_benchmark::{connect_visitor, hello_for};
    let (relay, [a, busy, sibling, b]) = routes(RelayAdmissionLimits {
        max_pending_stream_opens: 6,
        ..Default::default()
    })
    .await?;
    let public = relay.visitor_addrs()?;
    let tunnel = relay.tunnel_addr()?;
    let metrics = relay.metrics();
    let shutdown = OrderlyShutdown::new(Duration::ZERO, Duration::ZERO);
    let trigger = shutdown.clone();
    let task = tokio::spawn(async move { relay.run_with_shutdown(&shutdown).await });
    let _endpoints = echo_endpoints(tunnel, [(a, 8), (b, 8), (busy, 1), (sibling, 1)]).await?;
    let a = hello_for("app.example.test")?;
    let b = hello_for("other.example.test")?;
    let names = [
        hello_for("busy.example.test")?,
        hello_for("alias.example.test")?,
    ];
    timeout(Duration::from_secs(4), async {
        let (mut held, ..) = connect_visitor(public[0], a.clone(), 0).await?;
        let first = connect_visitor(public[0], names[0].clone(), 1).await?;
        let second = connect_visitor(public[1], names[1].clone(), 2).await?;
        let sample = |key: &str| crate::metrics::test_support::sample(&metrics.render(), key);
        let drops = |name| {
            sample(&format!(
                r#"runewarp_relay_visitors_rejected_total{{reason="admission_{name}"}}"#
            ))
        };
        // Four offers leave room for both probes even without isolation. Wait for
        // each decision before offering the next, then return both busy credits.
        let mut waiters = Vec::new();
        for i in 0..4 {
            waiters.push(tokio::spawn(connect_visitor(
                public[i % 2],
                names[i % 2].clone(),
                i + 3,
            )));
            while sample(r#"runewarp_relay_admission_in_use{limit="pending_stream_open"}"#)
                .expect("pending gauge")
                + drops("pending_stream_open_per_tunnel").expect("per-Tunnel counter")
                < (i + 1) as f64
            {
                tokio::task::yield_now().await;
            }
        }
        tokio::try_join!(
            connect_visitor(public[0], a, 7),
            connect_visitor(public[1], b, 8)
        )?;
        held.write_all(b"still here").await?;
        let mut reply = [0; 10];
        held.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"still here");
        drop((first, second));
        let mut echoes = 0;
        for (index, waiter) in waiters.into_iter().enumerate() {
            match waiter.await? {
                Ok(_) => echoes += 1,
                Err(err) => {
                    assert_eq!(index, 3);
                    assert!(matches!(
                        err.kind(),
                        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                    ));
                }
            }
        }
        connect_visitor(public[0], names[0].clone(), 9).await?;
        for reason in [
            "visitor_global",
            "visitor_source",
            "pending_stream_open",
            "active_routed_stream",
        ] {
            assert_eq!(drops(reason), Some(0.), "{reason}");
        }
        assert_eq!(echoes, 3);
        assert_eq!(drops("pending_stream_open_per_tunnel"), Some(1.));
        Ok::<_, io::Error>(())
    })
    .await??;
    trigger.begin_fast();
    timeout(Duration::from_secs(2), task).await???;
    Ok(())
}

#[tokio::test]
async fn one_busy_tunnel_leaves_room_beside_links_but_two_can_fill_global_capacity()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::capacity_benchmark::{connect_visitor, hello_for};
    let (relay, [a, busy, _, b]) = routes(RelayAdmissionLimits {
        max_pending_stream_opens: 6,
        ..Default::default()
    })
    .await?;
    let public = relay.visitor_addr()?;
    let tunnel = relay.tunnel_addr()?;
    let metrics = relay.metrics();
    let policy = relay.admission_policy.clone();
    let shutdown = OrderlyShutdown::new(Duration::ZERO, Duration::ZERO);
    let trigger = shutdown.clone();
    let task = tokio::spawn(async move { relay.run_with_shutdown(&shutdown).await });
    let _endpoints = echo_endpoints(tunnel, [(a, 1), (b, 8), (busy, 1)]).await?;
    let a = hello_for("app.example.test")?;
    let b = hello_for("other.example.test")?;
    let busy = hello_for("busy.example.test")?;
    timeout(Duration::from_secs(4), async {
        let load = connect_visitor(public, busy.clone(), 0).await?;
        let link = policy.try_admit_link().expect("one setup");
        assert!(policy.try_admit_link().is_none());
        let mut waits = tokio::task::JoinSet::new();
        let pending = || {
            crate::metrics::test_support::sample(
                &metrics.render(),
                r#"runewarp_relay_admission_in_use{limit="pending_stream_open"}"#,
            )
        };
        for i in 1..=3 {
            let hello = busy.clone();
            waits.spawn(async move { connect_visitor(public, hello, i).await.map(drop) });
        }
        while pending() != Some(4.) {
            tokio::task::yield_now().await;
        }
        let (second, _) = tokio::try_join!(
            connect_visitor(public, a.clone(), 4),
            connect_visitor(public, b.clone(), 5)
        )?;
        drop(link);
        for i in 6..=8 {
            let hello = a.clone();
            waits.spawn(async move { connect_visitor(public, hello, i).await.map(drop) });
        }
        while pending() != Some(6.) {
            tokio::task::yield_now().await;
        }
        let err = connect_visitor(public, b.clone(), 9)
            .await
            .expect_err("global saturation");
        assert!(matches!(
            err.kind(),
            io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
        ));
        drop((load, second));
        while let Some(result) = waits.join_next().await {
            result??;
        }
        connect_visitor(public, b, 10).await?;
        for (name, count) in [
            ("pending_stream_open", 1.),
            ("pending_stream_open_per_tunnel", 0.),
        ] {
            assert_eq!(
                crate::metrics::test_support::sample(
                    &metrics.render(),
                    &format!(
                        r#"runewarp_relay_visitors_rejected_total{{reason="admission_{name}"}}"#
                    )
                ),
                Some(count)
            );
        }
        Ok::<_, io::Error>(())
    })
    .await??;
    trigger.begin_fast();
    timeout(Duration::from_secs(2), task).await???;
    Ok(())
}
