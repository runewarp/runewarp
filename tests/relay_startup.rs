use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use common::generate_endpoint_identity;
use rcgen::generate_simple_self_signed;
use runewarp::{
    PreparedEndpoint, PreparedRelay, RelayHostname, RoleAdapter,
    generate_self_signed_relay_certificate, load_endpoint_config, load_relay_config,
};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls_acme::CertCache;

use rustls_acme::caches::DirCache;
use tempfile::tempdir;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

mod common;

fn write_relay_cert(
    dir: &std::path::Path,
    hostname: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let hostname = RelayHostname::try_from(hostname).map_err(|e| e.to_string())?;
    generate_self_signed_relay_certificate(
        &dir.join("relay.crt"),
        &dir.join("relay.key"),
        &hostname,
    )?;
    Ok(())
}

#[tokio::test]
async fn a_late_bind_failure_releases_every_earlier_listener()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    write_relay_cert(&directory.path().join("relay-cert"), "tunnel.example.test")?;
    let path = directory.path().join("relay.toml");
    fs::write(
        &path,
        r#"
hostname = "tunnel.example.test"
cert-file = "relay-cert/relay.crt"
key-file = "relay-cert/relay.key"
[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"]
"#,
    )?;
    let settings = load_relay_config(&path)?;
    for failed_transport in ["Visitor", "Tunnel", "readiness"] {
        let public = std::net::TcpListener::bind("127.0.0.1:0")?;
        let public_address = public.local_addr()?;
        let tunnel = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let tunnel_address = tunnel.local_addr()?;
        let occupied_tcp = std::net::TcpListener::bind("127.0.0.1:0")?;
        let occupied_udp = std::net::UdpSocket::bind("127.0.0.1:0")?;
        drop(public);
        drop(tunnel);
        let mut settings = settings.clone();
        let publics = if failed_transport == "Visitor" {
            vec![public_address, occupied_tcp.local_addr()?]
        } else {
            vec![public_address]
        };
        let tunnels = if failed_transport == "Tunnel" {
            vec![tunnel_address, occupied_udp.local_addr()?]
        } else {
            vec![tunnel_address]
        };
        if failed_transport == "readiness" {
            settings.readiness_bind_addresses = vec![occupied_tcp.local_addr()?];
        }
        let error = match PreparedRelay::bind_listeners(&settings, publics, tunnels).await {
            Ok(_) => panic!("{failed_transport} bind should fail"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("failed to bind "), "{error}");
        std::net::TcpListener::bind(public_address)?;
        // A failed startup must not retain a prior UDP listener in a detached driver.
        std::net::UdpSocket::bind(tunnel_address)?;
    }
    Ok(())
}

#[tokio::test]
async fn listeners_share_routes_and_tunnel_pools() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    write_relay_cert(&directory.path().join("relay-cert"), "tunnel.example.test")?;
    let identity = generate_endpoint_identity()?;
    fs::write(
        directory.path().join("endpoint.key"),
        &identity.private_key_pem,
    )?;
    let backend_one = spawn_tls_backend(vec!["app.example.test".to_owned()], *b"one!").await;
    let backend_two = spawn_tls_backend(vec!["app.example.test".to_owned()], *b"two!").await;
    fs::write(
        directory.path().join("relay.toml"),
        format!(
            r#"
hostname = "tunnel.example.test"
cert-file = "relay-cert/relay.crt"
key-file = "relay-cert/relay.key"
visitor-listeners = ["127.0.0.1:0", "[::1]:0"]
tunnel-listeners = ["127.0.0.1:0", "[::1]:0"]
[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["{}"]
"#,
            identity.endpoint_identity
        ),
    )?;
    let settings = load_relay_config(&directory.path().join("relay.toml"))?;
    let runtime = runewarp::RelayRuntime::prepare_listeners(
        &settings,
        settings.visitor_bind_addresses.clone(),
        settings.tunnel_connection_bind_addresses.clone(),
        runewarp::RelayRuntimeGeneration::generate(),
    )
    .await?;
    let public_addresses = runtime.visitor_addrs()?;
    let tunnel_addresses = runtime.tunnel_addrs()?;
    let shutdown = runtime.shutdown();
    let relay_task = tokio::spawn(runtime.run());
    let mut endpoints = Vec::new();
    for (index, (tunnel_address, backend)) in tunnel_addresses
        .iter()
        .zip([&backend_one, &backend_two])
        .enumerate()
    {
        let path = directory.path().join(format!("endpoint-{index}.toml"));
        fs::write(
            &path,
            format!(
                r#"
relays = ["tunnel.example.test"]
ca-file = "relay-cert/relay.crt"
identity-key = "endpoint.key"
[[serve]]
backend = "{}"
"#,
                backend.0
            ),
        )?;
        let config = load_endpoint_config(&path)?;
        let bind_address = if tunnel_address.is_ipv4() {
            "127.0.0.1:0"
        } else {
            "[::1]:0"
        }
        .parse()?;
        let endpoint = timeout(
            Duration::from_secs(2),
            PreparedEndpoint::connect_to(&config, bind_address, *tunnel_address),
        )
        .await??;
        endpoints.push(tokio::spawn(endpoint.run()));
        // A connection accepted on either Tunnel listener serves both Visitor listeners.
        // Observe both pool members without depending on registration order or placement ties.
        for address in &public_addresses {
            timeout(Duration::from_secs(2), async {
                let mut seen_one = false;
                let mut seen_two = false;
                loop {
                    let response = request_tls_response_with_roots(
                        *address,
                        &[backend_one.1.clone(), backend_two.1.clone()],
                        "app.example.test",
                    )
                    .await?;
                    seen_one |= response == *b"one!";
                    seen_two |= response == *b"two!";
                    if seen_one && (index == 0 || seen_two) {
                        return Ok::<(), io::Error>(());
                    }
                }
            })
            .await??;
        }
    }
    shutdown.begin_graceful();
    timeout(Duration::from_secs(2), relay_task).await???;
    for endpoint in endpoints {
        let _ = timeout(Duration::from_secs(2), endpoint).await??;
    }
    backend_one.2.abort();
    backend_two.2.abort();
    Ok(())
}

#[tokio::test]
async fn runtime_binds_all_configured_listeners_and_releases_them_on_shutdown()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    write_relay_cert(&directory.path().join("relay-cert"), "tunnel.example.test")?;
    let path = directory.path().join("config.toml");
    fs::write(
        &path,
        r#"
hostname = "tunnel.example.test"
cert-file = "relay-cert/relay.crt"
key-file = "relay-cert/relay.key"
visitor-listeners = ["127.0.0.1:0", "[::1]:0"]
tunnel-listeners = ["127.0.0.1:0", "[::1]:0"]
[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"]
"#,
    )?;
    let settings = load_relay_config(&path)?;
    let runtime = runewarp::RelayRuntime::prepare_listeners(
        &settings,
        settings.visitor_bind_addresses.clone(),
        settings.tunnel_connection_bind_addresses.clone(),
        runewarp::RelayRuntimeGeneration::generate(),
    )
    .await?;
    let public_addresses = runtime.visitor_addrs()?;
    let tunnel_addresses = runtime.tunnel_addrs()?;
    assert_eq!(public_addresses.len(), 2);
    assert_eq!(tunnel_addresses.len(), 2);
    let shutdown = runtime.shutdown();
    let task = tokio::spawn(runtime.run());
    for address in &public_addresses {
        TcpStream::connect(address).await?;
    }
    shutdown.begin_graceful();
    timeout(Duration::from_secs(2), task).await???;
    for address in public_addresses {
        std::net::TcpListener::bind(address)?;
    }
    for address in tunnel_addresses {
        std::net::UdpSocket::bind(address)?;
    }
    Ok(())
}

#[tokio::test]
async fn runtime_with_acme_options_rejects_a_manual_certificate_config()
-> Result<(), Box<dyn std::error::Error>> {
    struct UnusedRoute;
    impl runewarp::relay_certificate::ChallengeRouteObserver for UnusedRoute {
        fn observe(
            &self,
            _request: runewarp::relay_certificate::ChallengeRouteRequest,
        ) -> futures_util::future::BoxFuture<
            '_,
            io::Result<runewarp::relay_certificate::ConsumedChallengeRoute>,
        > {
            Box::pin(async { Err(io::Error::other("no ACME work runs in this test")) })
        }
    }
    let directory = tempdir()?;
    write_relay_cert(&directory.path().join("relay-cert"), "tunnel.example.test")?;
    let path = directory.path().join("config.toml");
    fs::write(
        &path,
        r#"
hostname = "tunnel.example.test"
cert-file = "relay-cert/relay.crt"
key-file = "relay-cert/relay.key"
visitor-listeners = ["127.0.0.1:0"]
tunnel-listeners = ["127.0.0.1:0"]
[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"]
"#,
    )?;
    let settings = load_relay_config(&path)?;
    let validation = runewarp::relay_certificate::CertificateValidation::new(
        "tunnel.example.test".try_into().expect("relay hostname"),
        Arc::new(RootCertStore::empty()),
        Duration::from_secs(3_600),
        Duration::from_secs(60),
    )?;
    let endpoint = rustls::ClientConfig::builder()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    let options = runewarp::relay_certificate::RelayAcmeOptions::new(
        validation,
        "https://acme.invalid/directory",
        Arc::new(endpoint),
        Arc::new(UnusedRoute),
    )?;
    let error = match runewarp::RelayRuntime::prepare_listeners_with_acme(
        &settings,
        settings.visitor_bind_addresses.clone(),
        settings.tunnel_connection_bind_addresses.clone(),
        options,
        runewarp::RelayRuntimeGeneration::generate(),
    )
    .await
    {
        Ok(_) => panic!("manual certificate config accepted ACME options"),
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("ACME controller requires Relay ACME configuration"),
        "{error}"
    );
    Ok(())
}

#[tokio::test]
async fn prepared_relay_binds_the_existing_runtime_from_validated_settings() {
    let tempdir = tempdir().unwrap();
    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
hostname = "tunnel.example.test"

cert-file = "relay-cert/relay.crt"
key-file = "relay-cert/relay.key"

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"]
"#,
    )
    .unwrap();

    let settings = load_relay_config(&tempdir.path().join("config.toml")).unwrap();
    let relay = PreparedRelay::bind(&settings, localhost(0), localhost(0))
        .await
        .unwrap();

    assert_ne!(relay.visitor_addr().unwrap().port(), 0);
    assert_ne!(relay.tunnel_addr().unwrap().port(), 0);
}

#[tokio::test]
async fn prepared_relay_binds_listener_addresses_loaded_from_settings() {
    let tempdir = tempdir().unwrap();
    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
hostname = "tunnel.example.test"
cert-file = "relay-cert/relay.crt"
key-file = "relay-cert/relay.key"
visitor-listeners = ["127.0.0.1:0"]
tunnel-listeners = ["127.0.0.1:0"]

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"]
"#,
    )
    .unwrap();

    let settings = load_relay_config(&tempdir.path().join("config.toml")).unwrap();
    let relay = PreparedRelay::bind_listeners(
        &settings,
        settings.visitor_bind_addresses.clone(),
        settings.tunnel_connection_bind_addresses.clone(),
    )
    .await
    .unwrap();

    assert!(relay.visitor_addr().unwrap().ip().is_loopback());
    assert!(relay.tunnel_addr().unwrap().ip().is_loopback());
}

#[tokio::test]
async fn prepared_relay_binds_readiness_listener_when_enabled() {
    let tempdir = tempdir().unwrap();
    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
hostname = "tunnel.example.test"
cert-file = "relay-cert/relay.crt"
key-file = "relay-cert/relay.key"
visitor-listeners = ["127.0.0.1:0"]
tunnel-listeners = ["127.0.0.1:0"]
readiness-listeners = ["127.0.0.1:0"]

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"]
"#,
    )
    .unwrap();

    let settings = load_relay_config(&tempdir.path().join("config.toml")).unwrap();
    let relay = PreparedRelay::bind_listeners(
        &settings,
        settings.visitor_bind_addresses.clone(),
        settings.tunnel_connection_bind_addresses.clone(),
    )
    .await
    .unwrap();

    let readiness_addr = relay
        .readiness_addr()
        .expect("readiness listener should bind");
    assert!(readiness_addr.ip().is_loopback());
    TcpStream::connect(readiness_addr).await.unwrap();
}

#[tokio::test]
async fn managed_prepared_relay_binds_empty_auth_and_defers_readiness_until_first_apply() {
    let tempdir = tempdir().unwrap();
    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();
    common::write_relay_identity_key(&tempdir.path().join("relay-identity/relay.key"));
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
control = "control.example.test"

hostname = "tunnel.example.test"
cert-file = "relay-cert/relay.crt"
key-file = "relay-cert/relay.key"
identity-key = "relay-identity/relay.key"
visitor-listeners = ["127.0.0.1:0"]
tunnel-listeners = ["127.0.0.1:0"]
readiness-listeners = ["127.0.0.1:0"]
"#,
    )
    .unwrap();

    let settings = load_relay_config(&tempdir.path().join("config.toml")).unwrap();
    assert!(settings.tunnels.is_empty());
    let relay = PreparedRelay::bind_listeners(
        &settings,
        settings.visitor_bind_addresses.clone(),
        settings.tunnel_connection_bind_addresses.clone(),
    )
    .await
    .expect("managed Relay must bind with empty authorization");

    let readiness_addr = relay
        .readiness_addr()
        .expect("managed Relay must bind the readiness listener");
    if let Ok(Ok(_)) = timeout(
        Duration::from_millis(100),
        TcpStream::connect(readiness_addr),
    )
    .await
    {
        panic!("readiness must stay Unready before the first successful apply");
    }

    let mut adapter = relay
        .authorization_adapter()
        .expect("managed Relay exposes an authorization adapter");
    adapter
        .apply(runewarp::RelayManagedInput {
            tunnels: vec![],
            replacement_generation: None,
            drain: false,
        })
        .await
        .expect("empty Tunnel collection remains a valid first apply");

    let opened = timeout(Duration::from_secs(2), async {
        loop {
            if TcpStream::connect(readiness_addr).await.is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        opened.is_ok(),
        "first successful apply must make readiness available"
    );
}

#[tokio::test]
async fn prepared_relay_fails_startup_when_readiness_bind_address_is_in_use() {
    let tempdir = tempdir().unwrap();
    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();
    let readiness_listener = TcpListener::bind(localhost(0)).await.unwrap();
    let readiness_addr = readiness_listener.local_addr().unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        format!(
            r#"
hostname = "tunnel.example.test"
cert-file = "relay-cert/relay.crt"
key-file = "relay-cert/relay.key"
readiness-listeners = ["{readiness_addr}"]

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"]
"#
        ),
    )
    .unwrap();

    let settings = load_relay_config(&tempdir.path().join("config.toml")).unwrap();
    let error = match PreparedRelay::bind(&settings, localhost(0), localhost(0)).await {
        Ok(_) => panic!("expected readiness bind failure"),
        Err(error) => error,
    };

    assert!(
        error
            .to_string()
            .contains("failed to bind readiness-listeners")
    );
}

#[tokio::test]
async fn multi_listener_readiness_shares_gate_and_late_bind_failure_releases_earlier_probes() {
    let tempdir = tempdir().unwrap();
    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();
    common::write_relay_identity_key(&tempdir.path().join("relay-identity/identity.key"));

    // 1. Two readiness listeners share the Managed readiness gate.
    fs::write(
        tempdir.path().join("managed-multi-ready.toml"),
        r#"
control = "control.example.test"
hostname = "tunnel.example.test"
cert-file = "relay-cert/relay.crt"
key-file = "relay-cert/relay.key"
identity-key = "relay-identity/identity.key"
visitor-listeners = ["127.0.0.1:0"]
tunnel-listeners = ["127.0.0.1:0"]
readiness-listeners = ["127.0.0.1:0", "[::1]:0"]
"#,
    )
    .unwrap();
    let settings = load_relay_config(&tempdir.path().join("managed-multi-ready.toml")).unwrap();
    let relay = PreparedRelay::bind_listeners(
        &settings,
        settings.visitor_bind_addresses.clone(),
        settings.tunnel_connection_bind_addresses.clone(),
    )
    .await
    .unwrap();
    let readiness_addrs = relay.readiness_addrs();
    assert_eq!(readiness_addrs.len(), 2);
    for addr in &readiness_addrs {
        assert!(
            timeout(Duration::from_millis(80), TcpStream::connect(*addr))
                .await
                .is_err()
                || TcpStream::connect(*addr).await.is_err(),
            "readiness listener {addr} must stay Unready before first apply"
        );
    }

    let mut adapter = relay.authorization_adapter().unwrap();
    adapter
        .apply(runewarp::RelayManagedInput {
            tunnels: vec![],
            replacement_generation: None,
            drain: false,
        })
        .await
        .unwrap();
    for addr in &readiness_addrs {
        timeout(Duration::from_secs(2), async {
            loop {
                if TcpStream::connect(*addr).await.is_ok() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("readiness listener {addr} did not open after first apply"));
    }
    drop(relay);

    // 2. Second readiness listener bind failure is fatal and releases the first readiness listener.
    let first_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let first_addr = first_probe.local_addr().unwrap();
    drop(first_probe);
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_addr = occupied.local_addr().unwrap();

    let mut failing_settings = settings;
    failing_settings.readiness_bind_addresses = vec![first_addr, occupied_addr];
    let error = match PreparedRelay::bind(&failing_settings, localhost(0), localhost(0)).await {
        Ok(_) => panic!("expected second readiness listener bind failure"),
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("failed to bind readiness-listeners"),
        "{error}"
    );
    // The first readiness listener reservation must have been released.
    std::net::TcpListener::bind(first_addr)
        .expect("first readiness listener must be released after second listener bind failure");
}

#[tokio::test]
async fn prepared_relay_accepts_an_expired_pinned_endpoint_identity_certificate() {
    let tempdir = tempdir().unwrap();
    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();

    let (endpoint_identity, certificate_pem, private_key_pem) =
        common::expired_endpoint_identity_material();
    let certificate_der = CertificateDer::from_pem_slice(certificate_pem.as_bytes()).unwrap();
    let (_, certificate) = x509_parser::parse_x509_certificate(certificate_der.as_ref()).unwrap();
    assert!(
        certificate.validity().not_after.to_datetime() < OffsetDateTime::now_utc(),
        "test certificate must already be expired"
    );

    fs::write(tempdir.path().join("endpoint.key"), private_key_pem).unwrap();

    fs::write(
        tempdir.path().join("relay.toml"),
        format!(
            r#"
hostname = "tunnel.example.test"

cert-file = "relay-cert/relay.crt"
key-file = "relay-cert/relay.key"

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["{endpoint_identity}"]
"#
        ),
    )
    .unwrap();

    let backend = spawn_tls_backend(vec!["app.example.test".to_owned()], *b"pong").await;

    fs::write(
        tempdir.path().join("endpoint.toml"),
        r#"
relays = ["tunnel.example.test"]
ca-file = "relay-cert/relay.crt"
identity-key = "endpoint.key"

[[serve]]
backend = "__BACKEND_ADDRESS__"
"#
        .replace("__BACKEND_ADDRESS__", &backend.0.to_string()),
    )
    .unwrap();

    let relay_settings = load_relay_config(&tempdir.path().join("relay.toml")).unwrap();
    let relay = PreparedRelay::bind(&relay_settings, localhost(0), localhost(0))
        .await
        .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    let endpoint_settings = load_endpoint_config(&tempdir.path().join("endpoint.toml")).unwrap();
    let endpoint = PreparedEndpoint::connect_to(&endpoint_settings, localhost(0), tunnel_addr)
        .await
        .unwrap();
    let endpoint_task = tokio::spawn(endpoint.run());

    let app_response = request_tls_response(visitor_addr, &backend.1, "app.example.test")
        .await
        .unwrap();
    assert_eq!(app_response, *b"pong");

    backend.2.abort();
    relay_task.abort();
    endpoint_task.abort();
    let _ = backend.2.await;
    let _ = relay_task.await;
    let _ = endpoint_task.await;
}

fn localhost(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

#[tokio::test]
async fn prepared_relay_drops_public_tls_addressed_to_the_relay_hostname() {
    let tempdir = tempdir().unwrap();
    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();

    let endpoint_identity = generate_endpoint_identity().unwrap();
    fs::write(
        tempdir.path().join("endpoint.key"),
        endpoint_identity.private_key_pem,
    )
    .unwrap();

    fs::write(
        tempdir.path().join("relay.toml"),
        format!(
            r#"
hostname = "tunnel.example.test"

cert-file = "relay-cert/relay.crt"
key-file = "relay-cert/relay.key"

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["{}"]
"#,
            endpoint_identity.endpoint_identity
        ),
    )
    .unwrap();

    let backend = spawn_tls_backend(
        vec![
            "app.example.test".to_owned(),
            "tunnel.example.test".to_owned(),
        ],
        *b"pong",
    )
    .await;

    fs::write(
        tempdir.path().join("endpoint.toml"),
        r#"
relays = ["tunnel.example.test"]
ca-file = "relay-cert/relay.crt"
identity-key = "endpoint.key"

[[serve]]
backend = "__BACKEND_ADDRESS__"
"#
        .replace("__BACKEND_ADDRESS__", &backend.0.to_string()),
    )
    .unwrap();

    let relay_settings = load_relay_config(&tempdir.path().join("relay.toml")).unwrap();
    let relay = PreparedRelay::bind(&relay_settings, localhost(0), localhost(0))
        .await
        .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    let endpoint_settings = load_endpoint_config(&tempdir.path().join("endpoint.toml")).unwrap();
    let endpoint = PreparedEndpoint::connect_to(&endpoint_settings, localhost(0), tunnel_addr)
        .await
        .unwrap();
    let endpoint_task = tokio::spawn(endpoint.run());

    let app_response = request_tls_response(visitor_addr, &backend.1, "app.example.test")
        .await
        .unwrap();
    assert_eq!(app_response, *b"pong");

    let relay_hostname_result = timeout(
        Duration::from_secs(1),
        request_tls_response(visitor_addr, &backend.1, "tunnel.example.test"),
    )
    .await;
    assert!(matches!(relay_hostname_result, Ok(Err(_))));

    backend.2.abort();
    relay_task.abort();
    endpoint_task.abort();
    let _ = backend.2.await;
    let _ = relay_task.await;
    let _ = endpoint_task.await;
}

#[tokio::test]
async fn prepared_relay_drops_public_tls_for_unconfigured_public_hostnames() {
    let tempdir = tempdir().unwrap();
    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();

    let endpoint_identity = generate_endpoint_identity().unwrap();
    fs::write(
        tempdir.path().join("endpoint.key"),
        endpoint_identity.private_key_pem,
    )
    .unwrap();

    fs::write(
        tempdir.path().join("relay.toml"),
        format!(
            r#"
hostname = "tunnel.example.test"

cert-file = "relay-cert/relay.crt"
key-file = "relay-cert/relay.key"

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["{}"]
"#,
            endpoint_identity.endpoint_identity
        ),
    )
    .unwrap();

    let backend = spawn_tls_backend(
        vec![
            "app.example.test".to_owned(),
            "other.example.test".to_owned(),
        ],
        *b"pong",
    )
    .await;

    fs::write(
        tempdir.path().join("endpoint.toml"),
        r#"
relays = ["tunnel.example.test"]
ca-file = "relay-cert/relay.crt"
identity-key = "endpoint.key"

[[serve]]
backend = "__BACKEND_ADDRESS__"
"#
        .replace("__BACKEND_ADDRESS__", &backend.0.to_string()),
    )
    .unwrap();

    let relay_settings = load_relay_config(&tempdir.path().join("relay.toml")).unwrap();
    let relay = PreparedRelay::bind(&relay_settings, localhost(0), localhost(0))
        .await
        .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    let endpoint_settings = load_endpoint_config(&tempdir.path().join("endpoint.toml")).unwrap();
    let endpoint = PreparedEndpoint::connect_to(&endpoint_settings, localhost(0), tunnel_addr)
        .await
        .unwrap();
    let endpoint_task = tokio::spawn(endpoint.run());

    let app_response = request_tls_response(visitor_addr, &backend.1, "app.example.test")
        .await
        .unwrap();
    assert_eq!(app_response, *b"pong");

    let unknown_hostname_result = timeout(
        Duration::from_secs(1),
        request_tls_response(visitor_addr, &backend.1, "other.example.test"),
    )
    .await;
    assert!(matches!(unknown_hostname_result, Ok(Err(_))));

    backend.2.abort();
    relay_task.abort();
    endpoint_task.abort();
    let _ = backend.2.await;
    let _ = relay_task.await;
    let _ = endpoint_task.await;
}

#[tokio::test]
async fn prepared_endpoint_routes_mirrored_public_hostnames_to_matching_services() {
    let tempdir = tempdir().unwrap();
    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();

    let endpoint_identity = generate_endpoint_identity().unwrap();
    fs::write(
        tempdir.path().join("endpoint.key"),
        endpoint_identity.private_key_pem,
    )
    .unwrap();

    let app_backend = spawn_tls_backend(vec!["app.example.test".to_owned()], *b"app!").await;
    let api_backend = spawn_tls_backend(vec!["api.example.test".to_owned()], *b"api!").await;

    fs::write(
        tempdir.path().join("relay.toml"),
        format!(
            r#"
hostname = "tunnel.example.test"

cert-file = "relay-cert/relay.crt"
key-file = "relay-cert/relay.key"

[[tunnel]]
hostnames = ["app.example.test", "api.example.test"]
authorized-identities = ["{}"]
"#,
            endpoint_identity.endpoint_identity
        ),
    )
    .unwrap();

    fs::write(
        tempdir.path().join("endpoint.toml"),
        format!(
            r#"
relays = ["tunnel.example.test"]
ca-file = "relay-cert/relay.crt"
identity-key = "endpoint.key"

[[serve]]
hostnames = ["app.example.test"]
backend = "{}"

[[serve]]
hostnames = ["api.example.test"]
backend = "{}"
"#,
            app_backend.0, api_backend.0
        ),
    )
    .unwrap();

    let relay_settings = load_relay_config(&tempdir.path().join("relay.toml")).unwrap();
    let relay = PreparedRelay::bind(&relay_settings, localhost(0), localhost(0))
        .await
        .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    let endpoint_settings = load_endpoint_config(&tempdir.path().join("endpoint.toml")).unwrap();
    let endpoint = PreparedEndpoint::connect_to(&endpoint_settings, localhost(0), tunnel_addr)
        .await
        .unwrap();
    let endpoint_task = tokio::spawn(endpoint.run());

    let app_response = request_tls_response(visitor_addr, &app_backend.1, "app.example.test")
        .await
        .unwrap();
    assert_eq!(app_response, *b"app!");

    let api_response = request_tls_response(visitor_addr, &api_backend.1, "api.example.test")
        .await
        .unwrap();
    assert_eq!(api_response, *b"api!");

    app_backend.2.abort();
    api_backend.2.abort();
    relay_task.abort();
    endpoint_task.abort();
    let _ = app_backend.2.await;
    let _ = api_backend.2.await;
    let _ = relay_task.await;
    let _ = endpoint_task.await;
}

#[tokio::test]
async fn prepared_endpoint_rejects_streams_without_a_matching_service() {
    let tempdir = tempdir().unwrap();
    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();

    let endpoint_identity = generate_endpoint_identity().unwrap();
    fs::write(
        tempdir.path().join("endpoint.key"),
        endpoint_identity.private_key_pem,
    )
    .unwrap();

    let backend = spawn_tls_backend(
        vec!["app.example.test".to_owned(), "api.example.test".to_owned()],
        *b"pong",
    )
    .await;

    fs::write(
        tempdir.path().join("relay.toml"),
        format!(
            r#"
hostname = "tunnel.example.test"

cert-file = "relay-cert/relay.crt"
key-file = "relay-cert/relay.key"

[[tunnel]]
hostnames = ["app.example.test", "api.example.test"]
authorized-identities = ["{}"]
"#,
            endpoint_identity.endpoint_identity
        ),
    )
    .unwrap();

    fs::write(
        tempdir.path().join("endpoint.toml"),
        format!(
            r#"
relays = ["tunnel.example.test"]
ca-file = "relay-cert/relay.crt"
identity-key = "endpoint.key"

[[serve]]
hostnames = ["app.example.test"]
backend = "{}"
"#,
            backend.0
        ),
    )
    .unwrap();

    let relay_settings = load_relay_config(&tempdir.path().join("relay.toml")).unwrap();
    let relay = PreparedRelay::bind(&relay_settings, localhost(0), localhost(0))
        .await
        .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    let endpoint_settings = load_endpoint_config(&tempdir.path().join("endpoint.toml")).unwrap();
    let endpoint = PreparedEndpoint::connect_to(&endpoint_settings, localhost(0), tunnel_addr)
        .await
        .unwrap();
    let endpoint_task = tokio::spawn(endpoint.run());

    let app_response = request_tls_response(visitor_addr, &backend.1, "app.example.test")
        .await
        .unwrap();
    assert_eq!(app_response, *b"pong");

    let api_result = timeout(
        Duration::from_secs(1),
        request_tls_response(visitor_addr, &backend.1, "api.example.test"),
    )
    .await;
    assert!(matches!(api_result, Ok(Err(_))));

    backend.2.abort();
    relay_task.abort();
    endpoint_task.abort();
    let _ = backend.2.await;
    let _ = relay_task.await;
    let _ = endpoint_task.await;
}

#[tokio::test]
async fn prepared_relay_routes_different_public_hostnames_to_different_tunnels() {
    let tempdir = tempdir().unwrap();
    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();

    let app_endpoint_identity = generate_endpoint_identity().unwrap();
    fs::create_dir(tempdir.path().join("endpoint-app")).unwrap();
    fs::write(
        tempdir.path().join("endpoint-app/endpoint.key"),
        app_endpoint_identity.private_key_pem,
    )
    .unwrap();

    let api_endpoint_identity = generate_endpoint_identity().unwrap();
    fs::create_dir(tempdir.path().join("endpoint-api")).unwrap();
    fs::write(
        tempdir.path().join("endpoint-api/endpoint.key"),
        api_endpoint_identity.private_key_pem,
    )
    .unwrap();

    let app_backend = spawn_tls_backend(vec!["app.example.test".to_owned()], *b"app!").await;
    let api_backend = spawn_tls_backend(vec!["api.example.test".to_owned()], *b"api!").await;

    fs::write(
        tempdir.path().join("relay.toml"),
        format!(
            r#"
hostname = "tunnel.example.test"

cert-file = "relay-cert/relay.crt"
key-file = "relay-cert/relay.key"

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["{}"]

[[tunnel]]
hostnames = ["api.example.test"]
authorized-identities = ["{}"]
"#,
            app_endpoint_identity.endpoint_identity, api_endpoint_identity.endpoint_identity
        ),
    )
    .unwrap();

    fs::write(
        tempdir.path().join("endpoint-app.toml"),
        format!(
            r#"
relays = ["tunnel.example.test"]
ca-file = "relay-cert/relay.crt"
identity-key = "endpoint-app/endpoint.key"

[[serve]]
backend = "{}"
"#,
            app_backend.0
        ),
    )
    .unwrap();
    fs::write(
        tempdir.path().join("endpoint-api.toml"),
        format!(
            r#"
relays = ["tunnel.example.test"]
ca-file = "relay-cert/relay.crt"
identity-key = "endpoint-api/endpoint.key"

[[serve]]
backend = "{}"
"#,
            api_backend.0
        ),
    )
    .unwrap();

    let relay_settings = load_relay_config(&tempdir.path().join("relay.toml")).unwrap();
    let relay = PreparedRelay::bind(&relay_settings, localhost(0), localhost(0))
        .await
        .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    let app_endpoint_settings =
        load_endpoint_config(&tempdir.path().join("endpoint-app.toml")).unwrap();
    let app_endpoint =
        PreparedEndpoint::connect_to(&app_endpoint_settings, localhost(0), tunnel_addr)
            .await
            .unwrap();
    let app_endpoint_task = tokio::spawn(app_endpoint.run());

    let api_endpoint_settings =
        load_endpoint_config(&tempdir.path().join("endpoint-api.toml")).unwrap();
    let api_endpoint =
        PreparedEndpoint::connect_to(&api_endpoint_settings, localhost(0), tunnel_addr)
            .await
            .unwrap();
    let api_endpoint_task = tokio::spawn(api_endpoint.run());

    let app_response = request_tls_response(visitor_addr, &app_backend.1, "app.example.test")
        .await
        .unwrap();
    assert_eq!(app_response, *b"app!");

    let api_response = request_tls_response(visitor_addr, &api_backend.1, "api.example.test")
        .await
        .unwrap();
    assert_eq!(api_response, *b"api!");

    app_backend.2.abort();
    api_backend.2.abort();
    relay_task.abort();
    app_endpoint_task.abort();
    api_endpoint_task.abort();
    let _ = app_backend.2.await;
    let _ = api_backend.2.await;
    let _ = relay_task.await;
    let _ = app_endpoint_task.await;
    let _ = api_endpoint_task.await;
}

#[tokio::test]
async fn pooling_same_tunnel_endpoints_does_not_disrupt_other_tunnels() {
    let tempdir = tempdir().unwrap();
    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();

    let app_endpoint_identity = generate_endpoint_identity().unwrap();
    fs::create_dir(tempdir.path().join("endpoint-app")).unwrap();
    fs::write(
        tempdir.path().join("endpoint-app/endpoint.key"),
        app_endpoint_identity.private_key_pem,
    )
    .unwrap();

    let api_endpoint_identity = generate_endpoint_identity().unwrap();
    fs::create_dir(tempdir.path().join("endpoint-api")).unwrap();
    fs::write(
        tempdir.path().join("endpoint-api/endpoint.key"),
        api_endpoint_identity.private_key_pem,
    )
    .unwrap();

    let app_backend_one = spawn_tls_backend(vec!["app.example.test".to_owned()], *b"one!").await;
    let app_backend_two = spawn_tls_backend(vec!["app.example.test".to_owned()], *b"two!").await;
    let api_backend = spawn_tls_backend(vec!["api.example.test".to_owned()], *b"api!").await;

    fs::write(
        tempdir.path().join("relay.toml"),
        format!(
            r#"
hostname = "tunnel.example.test"

cert-file = "relay-cert/relay.crt"
key-file = "relay-cert/relay.key"

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["{}"]

[[tunnel]]
hostnames = ["api.example.test"]
authorized-identities = ["{}"]
"#,
            app_endpoint_identity.endpoint_identity, api_endpoint_identity.endpoint_identity
        ),
    )
    .unwrap();

    fs::write(
        tempdir.path().join("endpoint-app-one.toml"),
        format!(
            r#"
relays = ["tunnel.example.test"]
ca-file = "relay-cert/relay.crt"
identity-key = "endpoint-app/endpoint.key"

[[serve]]
backend = "{}"
"#,
            app_backend_one.0
        ),
    )
    .unwrap();
    fs::write(
        tempdir.path().join("endpoint-app-two.toml"),
        format!(
            r#"
relays = ["tunnel.example.test"]
ca-file = "relay-cert/relay.crt"
identity-key = "endpoint-app/endpoint.key"

[[serve]]
backend = "{}"
"#,
            app_backend_two.0
        ),
    )
    .unwrap();
    fs::write(
        tempdir.path().join("endpoint-api.toml"),
        format!(
            r#"
relays = ["tunnel.example.test"]
ca-file = "relay-cert/relay.crt"
identity-key = "endpoint-api/endpoint.key"

[[serve]]
backend = "{}"
"#,
            api_backend.0
        ),
    )
    .unwrap();

    let relay_settings = load_relay_config(&tempdir.path().join("relay.toml")).unwrap();
    let relay = PreparedRelay::bind(&relay_settings, localhost(0), localhost(0))
        .await
        .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    let app_endpoint_one_settings =
        load_endpoint_config(&tempdir.path().join("endpoint-app-one.toml")).unwrap();
    let app_endpoint_one =
        PreparedEndpoint::connect_to(&app_endpoint_one_settings, localhost(0), tunnel_addr)
            .await
            .unwrap();
    let app_endpoint_one_task = tokio::spawn(app_endpoint_one.run());

    let api_endpoint_settings =
        load_endpoint_config(&tempdir.path().join("endpoint-api.toml")).unwrap();
    let api_endpoint =
        PreparedEndpoint::connect_to(&api_endpoint_settings, localhost(0), tunnel_addr)
            .await
            .unwrap();
    let api_endpoint_task = tokio::spawn(api_endpoint.run());

    let first_app_response =
        request_tls_response(visitor_addr, &app_backend_one.1, "app.example.test")
            .await
            .unwrap();
    assert_eq!(first_app_response, *b"one!");
    let first_api_response = request_tls_response(visitor_addr, &api_backend.1, "api.example.test")
        .await
        .unwrap();
    assert_eq!(first_api_response, *b"api!");

    let app_endpoint_two_settings =
        load_endpoint_config(&tempdir.path().join("endpoint-app-two.toml")).unwrap();
    let app_endpoint_two =
        PreparedEndpoint::connect_to(&app_endpoint_two_settings, localhost(0), tunnel_addr)
            .await
            .unwrap();
    let app_endpoint_two_task = tokio::spawn(app_endpoint_two.run());

    let pooled_app_response = timeout(Duration::from_secs(1), async {
        loop {
            match request_tls_response(visitor_addr, &app_backend_two.1, "app.example.test").await {
                Ok(response) => return response,
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    })
    .await
    .expect("timed out waiting for the second app pool member to serve traffic");
    assert_eq!(pooled_app_response, *b"two!");

    let rotated_app_response =
        request_tls_response(visitor_addr, &app_backend_one.1, "app.example.test")
            .await
            .unwrap();
    assert_eq!(rotated_app_response, *b"one!");

    let second_api_response =
        request_tls_response(visitor_addr, &api_backend.1, "api.example.test")
            .await
            .unwrap();
    assert_eq!(second_api_response, *b"api!");

    app_backend_one.2.abort();
    app_backend_two.2.abort();
    api_backend.2.abort();
    relay_task.abort();
    app_endpoint_one_task.abort();
    app_endpoint_two_task.abort();
    api_endpoint_task.abort();
    let _ = app_backend_one.2.await;
    let _ = app_backend_two.2.await;
    let _ = api_backend.2.await;
    let _ = relay_task.await;
    let _ = app_endpoint_one_task.await;
    let _ = app_endpoint_two_task.await;
    let _ = api_endpoint_task.await;
}

#[tokio::test]
async fn different_authorized_endpoint_identities_can_share_the_same_tunnel_pool() {
    let tempdir = tempdir().unwrap();
    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();

    let first_endpoint_identity = generate_endpoint_identity().unwrap();
    fs::create_dir(tempdir.path().join("endpoint-one")).unwrap();
    fs::write(
        tempdir.path().join("endpoint-one/endpoint.key"),
        first_endpoint_identity.private_key_pem,
    )
    .unwrap();

    let second_endpoint_identity = generate_endpoint_identity().unwrap();
    fs::create_dir(tempdir.path().join("endpoint-two")).unwrap();
    fs::write(
        tempdir.path().join("endpoint-two/endpoint.key"),
        second_endpoint_identity.private_key_pem,
    )
    .unwrap();

    let app_backend_one = spawn_tls_backend(vec!["app.example.test".to_owned()], *b"one!").await;
    let app_backend_two = spawn_tls_backend(vec!["app.example.test".to_owned()], *b"two!").await;

    fs::write(
        tempdir.path().join("relay.toml"),
        format!(
            r#"
hostname = "tunnel.example.test"

cert-file = "relay-cert/relay.crt"
key-file = "relay-cert/relay.key"

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["{}", "{}"]
"#,
            first_endpoint_identity.endpoint_identity, second_endpoint_identity.endpoint_identity
        ),
    )
    .unwrap();

    fs::write(
        tempdir.path().join("endpoint-one.toml"),
        format!(
            r#"
relays = ["tunnel.example.test"]
ca-file = "relay-cert/relay.crt"
identity-key = "endpoint-one/endpoint.key"

[[serve]]
backend = "{}"
"#,
            app_backend_one.0
        ),
    )
    .unwrap();
    fs::write(
        tempdir.path().join("endpoint-two.toml"),
        format!(
            r#"
relays = ["tunnel.example.test"]
ca-file = "relay-cert/relay.crt"
identity-key = "endpoint-two/endpoint.key"

[[serve]]
backend = "{}"
"#,
            app_backend_two.0
        ),
    )
    .unwrap();

    let relay_settings = load_relay_config(&tempdir.path().join("relay.toml")).unwrap();
    let relay = PreparedRelay::bind(&relay_settings, localhost(0), localhost(0))
        .await
        .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    let endpoint_one_settings =
        load_endpoint_config(&tempdir.path().join("endpoint-one.toml")).unwrap();
    let endpoint_one =
        PreparedEndpoint::connect_to(&endpoint_one_settings, localhost(0), tunnel_addr)
            .await
            .unwrap();
    let endpoint_one_task = tokio::spawn(endpoint_one.run());

    let first_response = request_tls_response(visitor_addr, &app_backend_one.1, "app.example.test")
        .await
        .unwrap();
    assert_eq!(first_response, *b"one!");

    let endpoint_two_settings =
        load_endpoint_config(&tempdir.path().join("endpoint-two.toml")).unwrap();
    let endpoint_two =
        PreparedEndpoint::connect_to(&endpoint_two_settings, localhost(0), tunnel_addr)
            .await
            .unwrap();
    let endpoint_two_task = tokio::spawn(endpoint_two.run());

    let pooled_response = timeout(Duration::from_secs(1), async {
        loop {
            match request_tls_response(visitor_addr, &app_backend_two.1, "app.example.test").await {
                Ok(response) => return response,
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    })
    .await
    .expect("timed out waiting for the second authorized identity to join the tunnel pool");
    assert_eq!(pooled_response, *b"two!");

    let rotated_response =
        request_tls_response(visitor_addr, &app_backend_one.1, "app.example.test")
            .await
            .unwrap();
    assert_eq!(rotated_response, *b"one!");

    app_backend_one.2.abort();
    app_backend_two.2.abort();
    relay_task.abort();
    endpoint_one_task.abort();
    endpoint_two_task.abort();
    let _ = app_backend_one.2.await;
    let _ = app_backend_two.2.await;
    let _ = relay_task.await;
    let _ = endpoint_one_task.await;
    let _ = endpoint_two_task.await;
}

#[tokio::test]
async fn prepared_relay_rejects_an_untrusted_endpoint_identity_before_serving_public_tls() {
    let tempdir = tempdir().unwrap();
    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();

    let trusted_endpoint_identity = generate_endpoint_identity().unwrap();
    let untrusted_endpoint_identity = generate_endpoint_identity().unwrap();
    fs::write(
        tempdir.path().join("endpoint.key"),
        untrusted_endpoint_identity.private_key_pem,
    )
    .unwrap();

    fs::write(
        tempdir.path().join("relay.toml"),
        format!(
            r#"
hostname = "tunnel.example.test"

cert-file = "relay-cert/relay.crt"
key-file = "relay-cert/relay.key"

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["{}"]
"#,
            trusted_endpoint_identity.endpoint_identity
        ),
    )
    .unwrap();

    let backend = spawn_tls_backend(vec!["app.example.test".to_owned()], *b"pong").await;

    fs::write(
        tempdir.path().join("endpoint.toml"),
        r#"
relays = ["tunnel.example.test"]
ca-file = "relay-cert/relay.crt"
identity-key = "endpoint.key"

[[serve]]
backend = "__BACKEND_ADDRESS__"
"#
        .replace("__BACKEND_ADDRESS__", &backend.0.to_string()),
    )
    .unwrap();

    let relay_settings = load_relay_config(&tempdir.path().join("relay.toml")).unwrap();
    let relay = PreparedRelay::bind(&relay_settings, localhost(0), localhost(0))
        .await
        .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    let endpoint_settings = load_endpoint_config(&tempdir.path().join("endpoint.toml")).unwrap();
    let endpoint =
        PreparedEndpoint::connect_to(&endpoint_settings, localhost(0), tunnel_addr).await;
    let endpoint_task = endpoint.ok().map(|endpoint| tokio::spawn(endpoint.run()));

    let visitor_result = timeout(
        Duration::from_secs(1),
        request_tls_response(visitor_addr, &backend.1, "app.example.test"),
    )
    .await;
    assert!(
        matches!(visitor_result, Ok(Err(_))),
        "an untrusted endpoint identity must never become the active tunnel"
    );

    backend.2.abort();
    relay_task.abort();
    if let Some(endpoint_task) = endpoint_task {
        endpoint_task.abort();
        let _ = endpoint_task.await;
    }
    let _ = backend.2.await;
    let _ = relay_task.await;
}

#[tokio::test]
async fn prepared_relay_binds_acme_settings_without_cached_tls_material() {
    let tempdir = tempdir().unwrap();
    fs::create_dir(tempdir.path().join("acme-state")).unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
hostname = "tunnel.example.test"

[acme]
email = "admin@example.test"
state-dir = "acme-state"

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"]
"#,
    )
    .unwrap();

    let settings = load_relay_config(&tempdir.path().join("config.toml")).unwrap();
    let relay = PreparedRelay::bind(&settings, localhost(0), localhost(0))
        .await
        .unwrap();

    assert_ne!(relay.visitor_addr().unwrap().port(), 0);
    assert_ne!(relay.tunnel_addr().unwrap().port(), 0);
}

#[tokio::test]
async fn prepared_relay_loads_cached_acme_certificates_from_state_directory() {
    let tempdir = tempdir().unwrap();
    fs::create_dir(tempdir.path().join("acme-state")).unwrap();
    let cached_relay_cert =
        generate_simple_self_signed(vec!["tunnel.example.test".to_owned()]).unwrap();
    let cached_relay_pem = format!(
        "{}\n{}",
        cached_relay_cert.signing_key.serialize_pem(),
        cached_relay_cert.cert.pem()
    );
    DirCache::new(tempdir.path().join("acme-state"))
        .store_cert(
            &["tunnel.example.test".to_owned()],
            "https://localhost:1/directory",
            cached_relay_pem.as_bytes(),
        )
        .await
        .unwrap();

    let endpoint_identity = generate_endpoint_identity().unwrap();
    fs::write(
        tempdir.path().join("endpoint.key"),
        endpoint_identity.private_key_pem,
    )
    .unwrap();
    fs::write(
        tempdir.path().join("relay-ca.pem"),
        cached_relay_cert.cert.pem(),
    )
    .unwrap();
    fs::write(
        tempdir.path().join("relay.toml"),
        format!(
            r#"
hostname = "tunnel.example.test"

[acme]
email = "admin@example.test"
state-dir = "acme-state"

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["{}"]
"#,
            endpoint_identity.endpoint_identity
        ),
    )
    .unwrap();
    fs::write(
        tempdir.path().join("endpoint.toml"),
        r#"
relays = ["tunnel.example.test"]
ca-file = "relay-ca.pem"
identity-key = "endpoint.key"

[[serve]]
backend = "127.0.0.1:1"
"#,
    )
    .unwrap();

    let relay_settings = load_relay_config(&tempdir.path().join("relay.toml")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            tempdir.path().join("acme-state"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
    }
    let mut roots = RootCertStore::empty();
    roots.add(cached_relay_cert.cert.der().clone()).unwrap();
    let validation = runewarp::relay_certificate::CertificateValidation::new(
        "tunnel.example.test".try_into().unwrap(),
        Arc::new(roots),
        Duration::from_secs(3600),
        Duration::from_secs(60),
    )
    .unwrap();
    let endpoint_tls = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth(),
    );
    let mut options = runewarp::relay_certificate::RelayAcmeOptions::new(
        validation,
        "https://localhost:1/directory",
        endpoint_tls,
        Arc::new(
            runewarp::relay_certificate::TcpChallengeRoute::at(localhost(1), "unavailable-route")
                .unwrap(),
        ),
    )
    .unwrap();
    options.request_ownership_on_start = true;
    let relay = PreparedRelay::bind_listeners_with_acme(
        &relay_settings,
        vec![localhost(0)],
        vec![localhost(0)],
        options,
        runewarp::RelayRuntimeGeneration::generate(),
    )
    .await
    .unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    let endpoint_settings = load_endpoint_config(&tempdir.path().join("endpoint.toml")).unwrap();
    let endpoint = timeout(Duration::from_secs(3), async {
        loop {
            match PreparedEndpoint::connect_to(&endpoint_settings, localhost(0), tunnel_addr).await
            {
                Ok(endpoint) => return endpoint,
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    })
    .await
    .expect("timed out waiting for the cached ACME certificate to load");

    assert_ne!(endpoint.local_addr().unwrap().port(), 0);

    relay_task.abort();
    let _ = relay_task.await;
}

async fn spawn_tls_backend(
    server_names: Vec<String>,
    response: [u8; 4],
) -> (
    SocketAddr,
    CertificateDer<'static>,
    tokio::task::JoinHandle<()>,
) {
    let certified_key = generate_simple_self_signed(server_names).unwrap();
    let certificate = CertificateDer::from(certified_key.cert);
    let private_key =
        rustls::pki_types::PrivatePkcs8KeyDer::from(certified_key.signing_key.serialize_der())
            .into();
    let listener = TcpListener::bind(localhost(0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], private_key)
            .unwrap(),
    ));

    let task = tokio::spawn(async move {
        loop {
            let (tcp_stream, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let mut tls_stream = acceptor.accept(tcp_stream).await.unwrap();
                let mut request = [0_u8; 4];
                tls_stream.read_exact(&mut request).await.unwrap();
                assert_eq!(&request, b"ping");
                tls_stream.write_all(&response).await.unwrap();
                tls_stream.shutdown().await.unwrap();
            });
        }
    });

    (addr, certificate, task)
}

async fn request_tls_response(
    visitor_addr: SocketAddr,
    backend_cert: &CertificateDer<'static>,
    server_name: &str,
) -> io::Result<[u8; 4]> {
    request_tls_response_with_roots(
        visitor_addr,
        std::slice::from_ref(backend_cert),
        server_name,
    )
    .await
}

async fn request_tls_response_with_roots(
    visitor_addr: SocketAddr,
    backend_certs: &[CertificateDer<'static>],
    server_name: &str,
) -> io::Result<[u8; 4]> {
    let mut roots = RootCertStore::empty();
    for certificate in backend_certs {
        roots.add(certificate.clone()).map_err(io::Error::other)?;
    }
    let connector = TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));
    let tcp_stream = TcpStream::connect(visitor_addr).await?;
    let mut tls_stream = connector
        .connect(
            ServerName::try_from(server_name.to_owned()).map_err(io::Error::other)?,
            tcp_stream,
        )
        .await
        .map_err(io::Error::other)?;
    tls_stream.write_all(b"ping").await?;

    let mut response = [0_u8; 4];
    tls_stream.read_exact(&mut response).await?;
    Ok(response)
}
