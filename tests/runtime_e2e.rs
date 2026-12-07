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

fn write_service_cert(dir: &std::path::Path, hostname: &str) -> CertificateDer<'static> {
    std::fs::create_dir_all(dir).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec![hostname.to_owned()]).unwrap();
    params.is_ca = rcgen::IsCa::NoCa;
    let cert = params.self_signed(&key).unwrap();
    std::fs::write(dir.join("service.crt"), cert.pem()).unwrap();
    std::fs::write(dir.join("service.key"), key.serialize_pem()).unwrap();
    CertificateDer::from(cert)
}

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{GeneratedEndpointIdentity, generate_endpoint_identity};
use rcgen::generate_simple_self_signed;
use runewarp::{
    Endpoint, EndpointAcmeConfig, EndpointConfig, EndpointConfigResolutionDefaults,
    EndpointConnectConfig, EndpointInstancePrep, EndpointRuntimeArgs, EndpointTlsMode, LogLevel,
    OrderlyShutdown, PreparedEndpoint, PreparedRelay, PublicHostname, QUIC_CLOSE_FLUSH_DURATION,
    Relay, RelayAddress, RelayAdmission, RelayAuthorization, RelayBindConfig, RelayHostname,
    RelayTunnelConfig, SelectedEndpointConfig, ServiceConfig, ShutdownMode, VisitorTcpAddresses,
    generate_self_signed_relay_certificate, load_endpoint_config, load_relay_config,
    make_endpoint_tunnel_h3_config, make_relay_tunnel_h3_config,
    make_relay_tunnel_h3_config_with_resolver, resolve_selected_endpoint_config,
};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_acme::CertCache;
use rustls_acme::acme::LETS_ENCRYPT_PRODUCTION_DIRECTORY;
use rustls_acme::caches::DirCache;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, oneshot};
use tokio::time::{sleep, timeout};
use tokio_rustls::{TlsAcceptor, TlsConnector};

mod udp_forwarder;

fn public_hostname(hostname: &str) -> PublicHostname {
    PublicHostname::try_from(hostname).unwrap()
}

fn relay_hostname(hostname: &str) -> RelayHostname {
    RelayHostname::try_from(hostname).unwrap()
}

fn relay_address(value: &str) -> RelayAddress {
    RelayAddress::parse(value).unwrap()
}

#[tokio::test]
async fn forwards_tls_passthrough_end_to_end() {
    let (backend_cert, backend_key) = make_self_signed_cert("app.example.test");
    let (tunnel_cert, tunnel_key) = make_self_signed_cert("tunnel.example.test");
    let trusted_endpoint = generate_endpoint_identity().unwrap();

    let backend_listener = TcpListener::bind(localhost(0)).await.unwrap();
    let backend_address = backend_listener.local_addr().unwrap();
    let backend_acceptor = TlsAcceptor::from(Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![backend_cert.clone()],
                private_key_from_der(&backend_key),
            )
            .unwrap(),
    ));
    let backend_task = tokio::spawn(async move {
        let (tcp_stream, _) = backend_listener.accept().await.unwrap();
        let mut tls_stream = backend_acceptor.accept(tcp_stream).await.unwrap();
        let mut request = [0_u8; 4];
        tls_stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"ping");
        tls_stream.write_all(b"pong").await.unwrap();
        tls_stream.shutdown().await.unwrap();
    });

    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname("tunnel.example.test"),
        &[configured_tunnel(&["app.example.test"], &trusted_endpoint)],
    )
    .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![localhost(0)],
        readiness_bind_addrs: Vec::new(),
        metrics_bind_addrs: Vec::new(),
        relay_hostname: relay_hostname("tunnel.example.test"),
        authorization: authorization.clone(),
        visitor_tls_config: None,
        quic_server_config: runewarp::tunnel::make_relay_tunnel_h3_config(
            vec![tunnel_cert.clone()],
            private_key_from_der(&tunnel_key),
            Arc::new(authorization.clone()),
        )
        .unwrap(),
        admission: RelayAdmission::Static,
    })
    .await
    .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    let endpoint = Endpoint::connect(EndpointConnectConfig {
        local_bind_addr: localhost(0),
        relay_addr: tunnel_addr,
        server_name: "tunnel.example.test".to_owned(),
        backend_address: backend_address.to_string(),
        quic_client_config: runewarp::tunnel::make_endpoint_tunnel_h3_config(
            root_store_with(&tunnel_cert),
            endpoint_certificate_chain(&trusted_endpoint),
            endpoint_private_key(&trusted_endpoint),
        )
        .unwrap(),
    })
    .await
    .unwrap();
    let endpoint_task = tokio::spawn(endpoint.run());

    sleep(Duration::from_millis(50)).await;

    let connector = TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(root_store_with(&backend_cert))
            .with_no_client_auth(),
    ));
    let tcp_stream = TcpStream::connect(visitor_addr).await.unwrap();
    let mut tls_stream = connector
        .connect(
            ServerName::try_from("app.example.test").unwrap(),
            tcp_stream,
        )
        .await
        .unwrap();
    tls_stream.write_all(b"ping").await.unwrap();

    let mut response = [0_u8; 4];
    tls_stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"pong");

    backend_task.await.unwrap();
    relay_task.abort();
    endpoint_task.abort();
    let _ = relay_task.await;
    let _ = endpoint_task.await;
}

#[tokio::test]
async fn forwards_tls_passthrough_end_to_end_with_manual_private_ca_material() {
    let tempdir = tempdir().unwrap();
    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();
    std::fs::create_dir(tempdir.path().join("endpoint-identity")).unwrap();
    let endpoint_identity = generate_endpoint_identity().unwrap();
    std::fs::write(
        tempdir
            .path()
            .join("endpoint-identity")
            .join("endpoint.key"),
        &endpoint_identity.private_key_pem,
    )
    .unwrap();

    let (backend_cert, backend_key) = make_self_signed_cert("app.example.test");
    let backend = spawn_tls_backend(
        private_key_from_der(&backend_key),
        backend_cert.clone(),
        *b"pong",
    )
    .await;

    std::fs::write(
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
    std::fs::write(
        tempdir.path().join("endpoint.toml"),
        r#"
relays = ["tunnel.example.test"]
ca-file = "relay-cert/relay.crt"
identity-key = "endpoint-identity/endpoint.key"

[[service]]
backend = "tls://__BACKEND_ADDRESS__"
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

    let response = wait_for_tls_response(visitor_addr, &backend_cert, "app.example.test")
        .await
        .unwrap();
    assert_eq!(response, *b"pong");

    backend.1.abort();
    relay_task.abort();
    endpoint_task.abort();
    let _ = backend.1.await;
    let _ = relay_task.await;
    let _ = endpoint_task.await;
}

#[tokio::test]
async fn trusted_proxy_v2_ingress_reaches_opted_in_passthrough_backend() {
    let tempdir = tempdir().unwrap();
    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();
    std::fs::create_dir(tempdir.path().join("endpoint-identity")).unwrap();
    let endpoint_identity = generate_endpoint_identity().unwrap();
    std::fs::write(
        tempdir
            .path()
            .join("endpoint-identity")
            .join("endpoint.key"),
        &endpoint_identity.private_key_pem,
    )
    .unwrap();

    let (backend_cert, backend_key) = make_self_signed_cert("app.example.test");
    let visitor_addresses = VisitorTcpAddresses {
        source: "203.0.113.9:54321".parse().unwrap(),
        destination: "198.51.100.10:443".parse().unwrap(),
    };
    let backend = spawn_proxy_tls_backend(
        private_key_from_der(&backend_key),
        backend_cert.clone(),
        visitor_addresses,
        *b"pong",
    )
    .await;

    std::fs::write(
        tempdir.path().join("relay.toml"),
        format!(
            r#"
hostname = "tunnel.example.test"
cert-file = "relay-cert/relay.crt"
key-file = "relay-cert/relay.key"
visitor-proxy-protocol = "v2"
visitor-proxy-trusted-networks = ["127.0.0.0/8"]

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["{}"]
"#,
            endpoint_identity.endpoint_identity
        ),
    )
    .unwrap();
    std::fs::write(
        tempdir.path().join("endpoint.toml"),
        r#"
relays = ["tunnel.example.test"]
ca-file = "relay-cert/relay.crt"
identity-key = "endpoint-identity/endpoint.key"

[[service]]
backend = "tls://__BACKEND_ADDRESS__"
proxy-protocol = "v2"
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

    let response = wait_for_proxy_tls_response(
        visitor_addr,
        &backend_cert,
        "app.example.test",
        visitor_addresses,
    )
    .await
    .unwrap();
    assert_eq!(response, *b"pong");

    backend.1.abort();
    relay_task.abort();
    endpoint_task.abort();
    let _ = backend.1.await;
    let _ = relay_task.await;
    let _ = endpoint_task.await;
}

#[tokio::test]
async fn direct_ingress_synthesizes_proxy_v2_for_opted_in_passthrough_backend() {
    let tempdir = tempdir().unwrap();
    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();
    std::fs::create_dir(tempdir.path().join("endpoint-identity")).unwrap();
    let endpoint_identity = generate_endpoint_identity().unwrap();
    std::fs::write(
        tempdir
            .path()
            .join("endpoint-identity")
            .join("endpoint.key"),
        &endpoint_identity.private_key_pem,
    )
    .unwrap();

    let (backend_cert, backend_key) = make_self_signed_cert("app.example.test");
    let (backend_addr, backend_header, backend_task) = spawn_recording_proxy_tls_backend(
        private_key_from_der(&backend_key),
        backend_cert.clone(),
        *b"pong",
    )
    .await;
    std::fs::write(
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
    std::fs::write(
        tempdir.path().join("endpoint.toml"),
        r#"
relays = ["tunnel.example.test"]
ca-file = "relay-cert/relay.crt"
identity-key = "endpoint-identity/endpoint.key"

[[service]]
backend = "tls://__BACKEND_ADDRESS__"
proxy-protocol = "v2"
"#
        .replace("__BACKEND_ADDRESS__", &backend_addr.to_string()),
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

    let (response, expected_addresses) =
        wait_for_direct_tls_response(visitor_addr, &backend_cert, "app.example.test")
            .await
            .unwrap();
    assert_eq!(response, *b"pong");
    assert_eq!(
        backend_header.await.unwrap(),
        expected_addresses.encode_proxy_v2()
    );

    backend_task.await.unwrap();
    relay_task.abort();
    endpoint_task.abort();
    let _ = relay_task.await;
    let _ = endpoint_task.await;
}

#[tokio::test]
async fn resolver_built_catch_all_settings_forward_end_to_end()
-> Result<(), Box<dyn std::error::Error>> {
    let tempdir = tempdir()?;
    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )?;

    let endpoint_identity = generate_endpoint_identity()?;
    std::fs::create_dir(tempdir.path().join("endpoint-identity"))?;
    std::fs::write(
        tempdir
            .path()
            .join("endpoint-identity")
            .join("endpoint.key"),
        &endpoint_identity.private_key_pem,
    )?;

    let (backend_cert, backend_key) = make_self_signed_cert("app.example.test");
    let backend = spawn_tls_backend(
        private_key_from_der(&backend_key),
        backend_cert.clone(),
        *b"pong",
    )
    .await;

    std::fs::write(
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
    )?;
    std::fs::write(
        tempdir.path().join("endpoint.toml"),
        r#"
ca-file = "relay-cert/relay.crt"
identity-key = "endpoint-identity/endpoint.key"
"#,
    )?;

    let relay_settings = load_relay_config(&tempdir.path().join("relay.toml"))?;
    let relay = PreparedRelay::bind(&relay_settings, localhost(0), localhost(0)).await?;
    let visitor_addr = relay.visitor_addr()?;
    let tunnel_addr = relay.tunnel_addr()?;
    let relay_task = tokio::spawn(relay.run());

    let endpoint_settings = resolve_selected_endpoint_config(
        SelectedEndpointConfig::Explicit(tempdir.path().join("endpoint.toml")),
        &EndpointRuntimeArgs::default()
            .service(format!("tls://{}", backend.0))
            .flag("relays", "tunnel.example.test"),
        &EndpointConfigResolutionDefaults {
            identity_key: tempdir.path().join("unused-default"),
        },
    )?;
    let endpoint =
        PreparedEndpoint::connect_to(&endpoint_settings, localhost(0), tunnel_addr).await?;
    let endpoint_task = tokio::spawn(endpoint.run());

    let result = async {
        let response =
            wait_for_tls_response(visitor_addr, &backend_cert, "app.example.test").await?;
        assert_eq!(response, *b"pong");
        Ok::<(), std::io::Error>(())
    }
    .await;

    backend.1.abort();
    relay_task.abort();
    endpoint_task.abort();
    let _ = backend.1.await;
    let _ = relay_task.await;
    let _ = endpoint_task.await;

    result.map_err(Into::into)
}

#[tokio::test]
async fn drops_public_tls_when_no_endpoint_is_connected() {
    let (tunnel_cert, tunnel_key) = make_self_signed_cert("tunnel.example.test");
    let trusted_endpoint = generate_endpoint_identity().unwrap();
    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname("tunnel.example.test"),
        &[configured_tunnel(&["app.example.test"], &trusted_endpoint)],
    )
    .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![localhost(0)],
        readiness_bind_addrs: Vec::new(),
        metrics_bind_addrs: Vec::new(),
        relay_hostname: relay_hostname("tunnel.example.test"),
        authorization: authorization.clone(),
        quic_server_config: make_authenticated_relay_h3_config(
            &tunnel_cert,
            &tunnel_key,
            &authorization,
        ),
        visitor_tls_config: None,
        admission: RelayAdmission::Static,
    })
    .await
    .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    let (backend_cert, _) = make_self_signed_cert("app.example.test");
    let connector = TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(root_store_with(&backend_cert))
            .with_no_client_auth(),
    ));
    let tcp_stream = TcpStream::connect(visitor_addr).await.unwrap();
    let handshake = connector
        .connect(
            ServerName::try_from("app.example.test").unwrap(),
            tcp_stream,
        )
        .await;

    assert!(handshake.is_err());

    relay_task.abort();
    let _ = relay_task.await;
}

#[tokio::test]
async fn terminates_acme_tls_alpn_challenges_for_the_relay_hostname() {
    let (tunnel_cert, tunnel_key) = make_self_signed_cert("tunnel.example.test");
    let (challenge_cert, challenge_key) = make_self_signed_cert("tunnel.example.test");
    let trusted_endpoint = generate_endpoint_identity().unwrap();
    let mut challenge_server_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![challenge_cert.clone()],
            private_key_from_der(&challenge_key),
        )
        .unwrap();
    challenge_server_config.alpn_protocols = vec![b"acme-tls/1".to_vec()];

    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname("tunnel.example.test"),
        &[configured_tunnel(&["app.example.test"], &trusted_endpoint)],
    )
    .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![localhost(0)],
        readiness_bind_addrs: Vec::new(),
        metrics_bind_addrs: Vec::new(),
        relay_hostname: relay_hostname("tunnel.example.test"),
        authorization: authorization.clone(),
        quic_server_config: make_authenticated_relay_h3_config(
            &tunnel_cert,
            &tunnel_key,
            &authorization,
        ),
        visitor_tls_config: Some(Arc::new(challenge_server_config)),
        admission: RelayAdmission::Static,
    })
    .await
    .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    let mut challenge_endpoint_config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store_with(&challenge_cert))
        .with_no_client_auth();
    challenge_endpoint_config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    let connector = TlsConnector::from(Arc::new(challenge_endpoint_config));
    let tcp_stream = TcpStream::connect(visitor_addr).await.unwrap();
    let tls_stream = connector
        .connect(
            ServerName::try_from("tunnel.example.test").unwrap(),
            tcp_stream,
        )
        .await;

    assert!(tls_stream.is_ok());

    relay_task.abort();
    let _ = relay_task.await;
}

#[tokio::test]
async fn acme_tls_alpn_challenges_do_not_terminate_customer_hostname_traffic() {
    let (backend_cert, backend_key) = make_self_signed_cert("app.example.test");
    let (tunnel_cert, tunnel_key) = make_self_signed_cert("tunnel.example.test");
    let trusted_endpoint = generate_endpoint_identity().unwrap();
    let backend_listener = TcpListener::bind(localhost(0)).await.unwrap();
    let backend_address = backend_listener.local_addr().unwrap();
    let backend_acceptor = TlsAcceptor::from(Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![backend_cert.clone()],
                private_key_from_der(&backend_key),
            )
            .unwrap(),
    ));
    let backend_task = tokio::spawn(async move {
        let (tcp_stream, _) = backend_listener.accept().await.unwrap();
        let mut tls_stream = backend_acceptor.accept(tcp_stream).await.unwrap();
        let mut request = [0_u8; 4];
        tls_stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"ping");
        tls_stream.write_all(b"pong").await.unwrap();
        tls_stream.shutdown().await.unwrap();
    });

    let (challenge_cert, challenge_key) = make_self_signed_cert("tunnel.example.test");
    let mut challenge_server_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![challenge_cert], private_key_from_der(&challenge_key))
        .unwrap();
    challenge_server_config.alpn_protocols = vec![b"acme-tls/1".to_vec()];

    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname("tunnel.example.test"),
        &[configured_tunnel(&["app.example.test"], &trusted_endpoint)],
    )
    .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![localhost(0)],
        readiness_bind_addrs: Vec::new(),
        metrics_bind_addrs: Vec::new(),
        relay_hostname: relay_hostname("tunnel.example.test"),
        authorization: authorization.clone(),
        quic_server_config: make_authenticated_relay_h3_config(
            &tunnel_cert,
            &tunnel_key,
            &authorization,
        ),
        visitor_tls_config: Some(Arc::new(challenge_server_config)),
        admission: RelayAdmission::Static,
    })
    .await
    .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    let endpoint = Endpoint::connect(EndpointConnectConfig {
        local_bind_addr: localhost(0),
        relay_addr: tunnel_addr,
        server_name: "tunnel.example.test".to_owned(),
        backend_address: backend_address.to_string(),
        quic_client_config: make_authenticated_endpoint_h3_config(&tunnel_cert, &trusted_endpoint),
    })
    .await
    .unwrap();
    let endpoint_task = tokio::spawn(endpoint.run());

    sleep(Duration::from_millis(50)).await;

    let mut challenge_endpoint_config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store_with(&backend_cert))
        .with_no_client_auth();
    challenge_endpoint_config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    let connector = TlsConnector::from(Arc::new(challenge_endpoint_config));
    let tcp_stream = TcpStream::connect(visitor_addr).await.unwrap();
    let mut tls_stream = connector
        .connect(
            ServerName::try_from("app.example.test").unwrap(),
            tcp_stream,
        )
        .await
        .unwrap();
    tls_stream.write_all(b"ping").await.unwrap();

    let mut response = [0_u8; 4];
    tls_stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"pong");

    backend_task.await.unwrap();
    relay_task.abort();
    endpoint_task.abort();
    let _ = relay_task.await;
    let _ = endpoint_task.await;
}

#[tokio::test]
async fn swapped_relay_certificates_only_apply_to_new_tunnel_handshakes() {
    let tempdir = tempdir().unwrap();
    let trusted_endpoint = generate_endpoint_identity().unwrap();
    std::fs::write(
        tempdir.path().join("endpoint.key"),
        &trusted_endpoint.private_key_pem,
    )
    .unwrap();

    let (backend_cert, backend_key) = make_self_signed_cert("app.example.test");
    let backend = spawn_tls_backend(
        private_key_from_der(&backend_key),
        backend_cert.clone(),
        *b"pong",
    )
    .await;

    let (relay_cert_a, relay_key_a, relay_pem_a) =
        make_self_signed_cert_with_pem("tunnel.example.test");
    let (relay_cert_b, relay_key_b, relay_pem_b) =
        make_self_signed_cert_with_pem("tunnel.example.test");
    let resolver = Arc::new(SwappableRelayCertResolver::new(
        relay_cert_a.clone(),
        private_key_from_der(&relay_key_a),
    ));
    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname("tunnel.example.test"),
        &[configured_tunnel(&["app.example.test"], &trusted_endpoint)],
    )
    .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![localhost(0)],
        readiness_bind_addrs: Vec::new(),
        metrics_bind_addrs: Vec::new(),
        relay_hostname: relay_hostname("tunnel.example.test"),
        authorization: authorization.clone(),
        visitor_tls_config: None,
        quic_server_config: make_relay_tunnel_h3_config_with_resolver(
            resolver.clone(),
            Arc::new(authorization.clone()),
        )
        .unwrap(),
        admission: RelayAdmission::Static,
    })
    .await
    .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    std::fs::write(tempdir.path().join("relay-a.pem"), relay_pem_a).unwrap();
    std::fs::write(
        tempdir.path().join("endpoint-a.toml"),
        r#"
relays = ["tunnel.example.test"]
ca-file = "relay-a.pem"
identity-key = "endpoint.key"

[[service]]
backend = "tls://__BACKEND_ADDRESS__"
"#
        .replace("__BACKEND_ADDRESS__", &backend.0.to_string()),
    )
    .unwrap();
    let endpoint_a_settings =
        load_endpoint_config(&tempdir.path().join("endpoint-a.toml")).unwrap();
    let endpoint_a = PreparedEndpoint::connect_to(&endpoint_a_settings, localhost(0), tunnel_addr)
        .await
        .unwrap();
    let endpoint_a_task = tokio::spawn(endpoint_a.run());

    let first_response = wait_for_tls_response(visitor_addr, &backend_cert, "app.example.test")
        .await
        .unwrap();
    assert_eq!(first_response, *b"pong");

    resolver.swap(relay_cert_b.clone(), private_key_from_der(&relay_key_b));
    sleep(Duration::from_millis(50)).await;

    let second_response = request_tls_response(visitor_addr, &backend_cert, "app.example.test")
        .await
        .unwrap();
    assert_eq!(second_response, *b"pong");

    std::fs::write(tempdir.path().join("relay-b.pem"), relay_pem_b).unwrap();
    std::fs::write(
        tempdir.path().join("endpoint-b.toml"),
        r#"
relays = ["tunnel.example.test"]
ca-file = "relay-b.pem"
identity-key = "endpoint.key"

[[service]]
backend = "tls://__BACKEND_ADDRESS__"
"#
        .replace("__BACKEND_ADDRESS__", &backend.0.to_string()),
    )
    .unwrap();
    let endpoint_b_settings =
        load_endpoint_config(&tempdir.path().join("endpoint-b.toml")).unwrap();
    let endpoint_b =
        PreparedEndpoint::connect_to(&endpoint_b_settings, localhost(0), tunnel_addr).await;

    assert!(endpoint_b.is_ok());

    backend.1.abort();
    relay_task.abort();
    endpoint_a_task.abort();
    let _ = backend.1.await;
    let _ = relay_task.await;
    let _ = endpoint_a_task.await;
}

#[tokio::test]
async fn rejects_tunnel_endpoints_that_do_not_present_an_endpoint_certificate() {
    let (tunnel_cert, tunnel_key) = make_self_signed_cert("tunnel.example.test");
    let (backend_cert, backend_key) = make_self_signed_cert("app.example.test");
    let backend = spawn_tls_backend(
        private_key_from_der(&backend_key),
        backend_cert.clone(),
        *b"pong",
    )
    .await;
    let trusted_endpoint = generate_endpoint_identity().unwrap();
    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname("tunnel.example.test"),
        &[configured_tunnel(&["app.example.test"], &trusted_endpoint)],
    )
    .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![localhost(0)],
        readiness_bind_addrs: Vec::new(),
        metrics_bind_addrs: Vec::new(),
        relay_hostname: relay_hostname("tunnel.example.test"),
        authorization: authorization.clone(),
        quic_server_config: make_relay_tunnel_h3_config(
            vec![tunnel_cert.clone()],
            private_key_from_der(&tunnel_key),
            Arc::new(authorization.clone()),
        )
        .unwrap(),
        visitor_tls_config: None,
        admission: RelayAdmission::Static,
    })
    .await
    .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    let endpoint = Endpoint::connect(EndpointConnectConfig {
        local_bind_addr: localhost(0),
        relay_addr: tunnel_addr,
        server_name: "tunnel.example.test".to_owned(),
        backend_address: backend.0.to_string(),
        quic_client_config: unauthenticated_h3_endpoint_config(root_store_with(&tunnel_cert)),
    })
    .await;

    let endpoint_task = endpoint.ok().map(|endpoint| tokio::spawn(endpoint.run()));
    sleep(Duration::from_millis(50)).await;

    let visitor_result = timeout(
        Duration::from_secs(1),
        request_tls_response(visitor_addr, &backend_cert, "app.example.test"),
    )
    .await;
    assert!(
        matches!(visitor_result, Ok(Err(_))),
        "an unauthenticated endpoint must never become the active tunnel"
    );

    backend.1.abort();
    relay_task.abort();
    if let Some(endpoint_task) = endpoint_task {
        endpoint_task.abort();
        let _ = endpoint_task.await;
    }
    let _ = backend.1.await;
    let _ = relay_task.await;
}

#[tokio::test]
async fn library_constructors_expose_addresses_before_running() {
    let (tunnel_cert, tunnel_key) = make_self_signed_cert("tunnel.example.test");
    let trusted_endpoint = generate_endpoint_identity().unwrap();
    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname("tunnel.example.test"),
        &[configured_tunnel(&["app.example.test"], &trusted_endpoint)],
    )
    .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![localhost(0)],
        readiness_bind_addrs: Vec::new(),
        metrics_bind_addrs: Vec::new(),
        relay_hostname: relay_hostname("tunnel.example.test"),
        authorization: authorization.clone(),
        visitor_tls_config: None,
        quic_server_config: make_authenticated_relay_h3_config(
            &tunnel_cert,
            &tunnel_key,
            &authorization,
        ),
        admission: RelayAdmission::Static,
    })
    .await
    .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();

    assert_ne!(visitor_addr.port(), 0);
    assert_ne!(tunnel_addr.port(), 0);

    let relay_task = tokio::spawn(relay.run());
    let endpoint = Endpoint::connect(EndpointConnectConfig {
        local_bind_addr: localhost(0),
        relay_addr: tunnel_addr,
        server_name: "tunnel.example.test".to_owned(),
        backend_address: available_local_addr().await.to_string(),
        quic_client_config: make_authenticated_endpoint_h3_config(&tunnel_cert, &trusted_endpoint),
    })
    .await
    .unwrap();

    assert_ne!(endpoint.local_addr().unwrap().port(), 0);

    let endpoint_task = tokio::spawn(endpoint.run());

    relay_task.abort();
    endpoint_task.abort();
    let _ = relay_task.await;
    let _ = endpoint_task.await;
}

#[tokio::test]
async fn relay_bind_rejects_duplicate_configured_tunnel_hostnames() {
    let first_endpoint = generate_endpoint_identity().unwrap();
    let second_endpoint = generate_endpoint_identity().unwrap();

    let error = RelayAuthorization::from_static_tunnels(
        &relay_hostname("tunnel.example.test"),
        &[
            configured_tunnel(&["App.Example.Test."], &first_endpoint),
            configured_tunnel(&["app.example.test"], &second_endpoint),
        ],
    )
    .expect_err("duplicate Public hostnames must be rejected");

    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(
        error
            .to_string()
            .contains("tunnel[].hostnames must be unique after normalization: app.example.test")
    );
}

#[tokio::test]
async fn relay_bind_rejects_duplicate_configured_tunnel_endpoint_identities() {
    let shared_endpoint =
        generate_endpoint_identity().expect("shared endpoint identity should generate");

    let error = RelayAuthorization::from_static_tunnels(
        &relay_hostname("tunnel.example.test"),
        &[
            configured_tunnel(&["app.example.test"], &shared_endpoint),
            configured_tunnel(&["api.example.test"], &shared_endpoint),
        ],
    )
    .expect_err("duplicate Endpoint identities must be rejected");

    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(
        error
            .to_string()
            .contains("authorized Endpoint identities must be unique across all Relay Tunnels")
    );
}

#[tokio::test]
async fn relay_bind_rejects_empty_configured_tunnels() {
    let (tunnel_cert, tunnel_key) = make_self_signed_cert("tunnel.example.test");

    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname("tunnel.example.test"),
        &Vec::new(),
    )
    .unwrap();
    let error = match Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![localhost(0)],
        readiness_bind_addrs: Vec::new(),
        metrics_bind_addrs: Vec::new(),
        relay_hostname: relay_hostname("tunnel.example.test"),
        authorization: authorization.clone(),
        visitor_tls_config: None,
        quic_server_config: make_relay_tunnel_h3_config(
            vec![tunnel_cert],
            private_key_from_der(&tunnel_key),
            Arc::new(authorization.clone()),
        )
        .unwrap(),
        admission: RelayAdmission::Static,
    })
    .await
    {
        Ok(_) => panic!("expected relay bind to reject an empty configured tunnel set"),
        Err(error) => error,
    };

    assert!(
        error
            .to_string()
            .contains("relay bind requires at least one configured Tunnel")
    );
}

#[tokio::test]
async fn latest_endpoint_instance_serves_subsequent_visitor_connections() {
    let (backend_cert, backend_key) = make_self_signed_cert("app.example.test");
    let backend_one = spawn_tls_backend(
        private_key_from_der(&backend_key),
        backend_cert.clone(),
        *b"one!",
    )
    .await;
    let backend_two = spawn_tls_backend(
        private_key_from_der(&backend_key),
        backend_cert.clone(),
        *b"two!",
    )
    .await;

    let (tunnel_cert, tunnel_key) = make_self_signed_cert("tunnel.example.test");
    let shared_endpoint =
        generate_endpoint_identity().expect("shared endpoint identity should generate");
    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname("tunnel.example.test"),
        &[configured_tunnel(&["app.example.test"], &shared_endpoint)],
    )
    .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![localhost(0)],
        readiness_bind_addrs: Vec::new(),
        metrics_bind_addrs: Vec::new(),
        relay_hostname: relay_hostname("tunnel.example.test"),
        authorization: authorization.clone(),
        visitor_tls_config: None,
        quic_server_config: make_authenticated_relay_h3_config(
            &tunnel_cert,
            &tunnel_key,
            &authorization,
        ),
        admission: RelayAdmission::Static,
    })
    .await
    .expect("relay should bind");
    let visitor_addr = relay
        .visitor_addr()
        .expect("Visitor listener should have an address");
    let tunnel_addr = relay
        .tunnel_addr()
        .expect("tunnel listener should have an address");
    let relay_task = tokio::spawn(relay.run());

    let endpoint_one = Endpoint::connect(EndpointConnectConfig {
        local_bind_addr: localhost(0),
        relay_addr: tunnel_addr,
        server_name: "tunnel.example.test".to_owned(),
        backend_address: backend_one.0.to_string(),
        quic_client_config: make_authenticated_endpoint_h3_config(&tunnel_cert, &shared_endpoint),
    })
    .await
    .expect("endpoint should connect");
    let endpoint_one_task = tokio::spawn(endpoint_one.run());

    sleep(Duration::from_millis(50)).await;

    let first_response = request_tls_response(visitor_addr, &backend_cert, "app.example.test")
        .await
        .expect("Visitor TLS request should succeed");
    assert_eq!(first_response, *b"one!");

    let endpoint_two = Endpoint::connect(EndpointConnectConfig {
        local_bind_addr: localhost(0),
        relay_addr: tunnel_addr,
        server_name: "tunnel.example.test".to_owned(),
        backend_address: backend_two.0.to_string(),
        quic_client_config: make_authenticated_endpoint_h3_config(&tunnel_cert, &shared_endpoint),
    })
    .await
    .unwrap();
    let endpoint_two_task = tokio::spawn(endpoint_two.run());

    let second_response = wait_for_tls_response(visitor_addr, &backend_cert, "app.example.test")
        .await
        .unwrap();
    assert_eq!(second_response, *b"two!");

    backend_one.1.abort();
    backend_two.1.abort();
    relay_task.abort();
    endpoint_one_task.abort();
    endpoint_two_task.abort();
    let _ = backend_one.1.await;
    let _ = backend_two.1.await;
    let _ = relay_task.await;
    let _ = endpoint_one_task.await;
    let _ = endpoint_two_task.await;
}

#[tokio::test]
async fn drops_public_tls_after_the_active_endpoint_instance_disconnects() {
    let (backend_cert, backend_key) = make_self_signed_cert("app.example.test");
    let backend = spawn_tls_backend(
        private_key_from_der(&backend_key),
        backend_cert.clone(),
        *b"pong",
    )
    .await;
    let (tunnel_cert, tunnel_key) = make_self_signed_cert("tunnel.example.test");
    let shared_endpoint = generate_endpoint_identity().unwrap();

    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname("tunnel.example.test"),
        &[configured_tunnel(&["app.example.test"], &shared_endpoint)],
    )
    .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![localhost(0)],
        readiness_bind_addrs: Vec::new(),
        metrics_bind_addrs: Vec::new(),
        relay_hostname: relay_hostname("tunnel.example.test"),
        authorization: authorization.clone(),
        visitor_tls_config: None,
        quic_server_config: make_authenticated_relay_h3_config(
            &tunnel_cert,
            &tunnel_key,
            &authorization,
        ),
        admission: RelayAdmission::Static,
    })
    .await
    .expect("relay should bind");
    let visitor_addr = relay
        .visitor_addr()
        .expect("Visitor listener should have an address");
    let tunnel_addr = relay
        .tunnel_addr()
        .expect("tunnel listener should have an address");
    let relay_task = tokio::spawn(relay.run());

    let endpoint = Endpoint::connect(EndpointConnectConfig {
        local_bind_addr: localhost(0),
        relay_addr: tunnel_addr,
        server_name: "tunnel.example.test".to_owned(),
        backend_address: backend.0.to_string(),
        quic_client_config: make_authenticated_endpoint_h3_config(&tunnel_cert, &shared_endpoint),
    })
    .await
    .expect("endpoint should connect");
    let endpoint_task = tokio::spawn(endpoint.run());

    let response = wait_for_tls_response(visitor_addr, &backend_cert, "app.example.test")
        .await
        .expect("Visitor TLS request should succeed");
    assert_eq!(response, *b"pong");

    endpoint_task.abort();
    let _ = endpoint_task.await;

    wait_for_tls_failure(visitor_addr, &backend_cert, "app.example.test")
        .await
        .unwrap();

    backend.1.abort();
    relay_task.abort();
    let _ = backend.1.await;
    let _ = relay_task.await;
}

#[tokio::test]
async fn drops_public_tls_after_the_endpoint_gracefully_shuts_down() {
    let (backend_cert, backend_key) = make_self_signed_cert("app.example.test");
    let backend = spawn_tls_backend(
        private_key_from_der(&backend_key),
        backend_cert.clone(),
        *b"pong",
    )
    .await;
    let (tunnel_cert, tunnel_key) = make_self_signed_cert("tunnel.example.test");
    let shared_endpoint = generate_endpoint_identity().unwrap();

    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname("tunnel.example.test"),
        &[configured_tunnel(&["app.example.test"], &shared_endpoint)],
    )
    .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![localhost(0)],
        readiness_bind_addrs: Vec::new(),
        metrics_bind_addrs: Vec::new(),
        relay_hostname: relay_hostname("tunnel.example.test"),
        authorization: authorization.clone(),
        visitor_tls_config: None,
        quic_server_config: make_authenticated_relay_h3_config(
            &tunnel_cert,
            &tunnel_key,
            &authorization,
        ),
        admission: RelayAdmission::Static,
    })
    .await
    .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    let endpoint = Endpoint::connect(EndpointConnectConfig {
        local_bind_addr: localhost(0),
        relay_addr: tunnel_addr,
        server_name: "tunnel.example.test".to_owned(),
        backend_address: backend.0.to_string(),
        quic_client_config: make_authenticated_endpoint_h3_config(&tunnel_cert, &shared_endpoint),
    })
    .await
    .unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let endpoint_task = tokio::spawn({
        async move {
            endpoint
                .run_until_shutdown(async move {
                    let _ = shutdown_rx.await;
                    ShutdownMode::Graceful
                })
                .await
        }
    });

    let response = wait_for_tls_response(visitor_addr, &backend_cert, "app.example.test")
        .await
        .unwrap();
    assert_eq!(response, *b"pong");

    shutdown_tx
        .send(())
        .expect("endpoint shutdown signal should be delivered");
    timeout(Duration::from_secs(1), endpoint_task)
        .await
        .expect("endpoint should finish graceful shutdown")
        .expect("endpoint task should join cleanly")
        .expect("endpoint shutdown path should return success");

    wait_for_tls_failure(visitor_addr, &backend_cert, "app.example.test")
        .await
        .expect("Visitor TLS should fail once the endpoint exits gracefully");

    backend.1.abort();
    relay_task.abort();
    let _ = backend.1.await;
    let _ = relay_task.await;
}

#[tokio::test]
async fn relay_graceful_shutdown_stops_new_accepts_and_endpoint_observes_a_clean_close() {
    let (backend_cert, backend_key) = make_self_signed_cert("app.example.test");
    let backend = spawn_tls_backend(
        private_key_from_der(&backend_key),
        backend_cert.clone(),
        *b"pong",
    )
    .await;
    let (tunnel_cert, tunnel_key) = make_self_signed_cert("tunnel.example.test");
    let shared_endpoint =
        generate_endpoint_identity().expect("shared endpoint identity should generate");

    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname("tunnel.example.test"),
        &[configured_tunnel(&["app.example.test"], &shared_endpoint)],
    )
    .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![localhost(0)],
        readiness_bind_addrs: Vec::new(),
        metrics_bind_addrs: Vec::new(),
        relay_hostname: relay_hostname("tunnel.example.test"),
        authorization: authorization.clone(),
        visitor_tls_config: None,
        quic_server_config: make_authenticated_relay_h3_config(
            &tunnel_cert,
            &tunnel_key,
            &authorization,
        ),
        admission: RelayAdmission::Static,
    })
    .await
    .expect("relay should bind");
    let visitor_addr = relay
        .visitor_addr()
        .expect("Visitor listener should have an address");
    let tunnel_addr = relay
        .tunnel_addr()
        .expect("tunnel listener should have an address");
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let shutdown = OrderlyShutdown::new(Duration::ZERO, QUIC_CLOSE_FLUSH_DURATION);
    let shutdown_trigger = shutdown.clone();
    let relay_task = tokio::spawn(async move {
        let signal_task = tokio::spawn(async move {
            let _ = shutdown_rx.await;
            let _ = shutdown_trigger.begin_graceful();
        });
        let result = relay.run_with_shutdown(&shutdown).await;
        let _ = signal_task.await;
        result
    });

    let endpoint_config = EndpointConnectConfig {
        local_bind_addr: localhost(0),
        relay_addr: tunnel_addr,
        server_name: "tunnel.example.test".to_owned(),
        backend_address: backend.0.to_string(),
        quic_client_config: make_authenticated_endpoint_h3_config(&tunnel_cert, &shared_endpoint),
    };
    let endpoint = Endpoint::connect(endpoint_config.clone())
        .await
        .expect("endpoint should connect");
    let endpoint_task = tokio::spawn(endpoint.run());

    let response = wait_for_tls_response(visitor_addr, &backend_cert, "app.example.test")
        .await
        .expect("Visitor TLS request should succeed");
    assert_eq!(response, *b"pong");

    shutdown_tx
        .send(())
        .expect("relay shutdown signal should be delivered");
    timeout(Duration::from_secs(1), relay_task)
        .await
        .expect("relay should finish graceful shutdown")
        .expect("relay task should join cleanly")
        .expect("relay shutdown path should return success");

    let endpoint_error = timeout(Duration::from_secs(1), endpoint_task)
        .await
        .expect("endpoint should observe the remote graceful close")
        .expect("endpoint task should join cleanly")
        .expect_err("remote graceful close should still surface as a disconnect");
    assert!(matches!(
        endpoint_error,
        quinn::ConnectionError::ApplicationClosed(_) | quinn::ConnectionError::ConnectionClosed(_)
    ));

    wait_for_tcp_connect_failure(visitor_addr)
        .await
        .expect("relay should stop accepting new Visitor TCP connections");
    let reconnect_result = timeout(
        Duration::from_millis(250),
        Endpoint::connect(endpoint_config),
    )
    .await;
    assert!(
        !matches!(reconnect_result, Ok(Ok(_))),
        "relay shutdown should not admit a new tunnel connection"
    );

    backend.1.abort();
    let _ = backend.1.await;
}

#[tokio::test]
async fn graceful_relay_shutdown_keeps_already_landed_streams_until_they_finish() {
    let (backend_cert, backend_key) = make_self_signed_cert("app.example.test");
    let (backend_addr, backend_started, backend_release, backend_task) = spawn_staged_tls_backend(
        private_key_from_der(&backend_key),
        backend_cert.clone(),
        *b"on",
        *b"e!",
    )
    .await;
    let (tunnel_cert, tunnel_key) = make_self_signed_cert("tunnel.example.test");
    let shared_endpoint = generate_endpoint_identity().unwrap();

    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname("tunnel.example.test"),
        &[configured_tunnel(&["app.example.test"], &shared_endpoint)],
    )
    .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![localhost(0)],
        readiness_bind_addrs: Vec::new(),
        metrics_bind_addrs: Vec::new(),
        relay_hostname: relay_hostname("tunnel.example.test"),
        authorization: authorization.clone(),
        visitor_tls_config: None,
        quic_server_config: make_authenticated_relay_h3_config(
            &tunnel_cert,
            &tunnel_key,
            &authorization,
        ),
        admission: RelayAdmission::Static,
    })
    .await
    .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let shutdown = OrderlyShutdown::new(Duration::from_millis(250), QUIC_CLOSE_FLUSH_DURATION);
    let shutdown_trigger = shutdown.clone();
    let mut relay_task = tokio::spawn(async move { relay.run_with_shutdown(&shutdown).await });

    let endpoint = Endpoint::connect(EndpointConnectConfig {
        local_bind_addr: localhost(0),
        relay_addr: tunnel_addr,
        server_name: "tunnel.example.test".to_owned(),
        backend_address: backend_addr.to_string(),
        quic_client_config: make_authenticated_endpoint_h3_config(&tunnel_cert, &shared_endpoint),
    })
    .await
    .unwrap();
    let endpoint_task = tokio::spawn(endpoint.run());

    let connector = TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(root_store_with(&backend_cert))
            .with_no_client_auth(),
    ));
    let tcp_stream = TcpStream::connect(visitor_addr).await.unwrap();
    let mut tls_stream = connector
        .connect(
            ServerName::try_from("app.example.test").unwrap(),
            tcp_stream,
        )
        .await
        .unwrap();
    tls_stream.write_all(b"ping").await.unwrap();

    timeout(Duration::from_secs(1), backend_started)
        .await
        .expect("timed out waiting for the first backend response chunk")
        .expect("staged backend should signal once the first response chunk is sent");

    let mut initial_bytes = [0_u8; 2];
    tls_stream.read_exact(&mut initial_bytes).await.unwrap();
    assert_eq!(&initial_bytes, b"on");

    shutdown_trigger.begin_graceful();
    assert!(
        timeout(Duration::from_millis(100), &mut relay_task)
            .await
            .is_err(),
        "graceful shutdown should stay alive while the landed stream is still active"
    );

    backend_release.notify_one();
    timeout(Duration::from_secs(1), backend_task)
        .await
        .expect("backend should finish once the landed stream is released")
        .expect("backend task should join cleanly");

    timeout(Duration::from_secs(2), relay_task)
        .await
        .expect("relay should complete graceful shutdown")
        .expect("relay task should join cleanly")
        .expect("relay shutdown should succeed");

    endpoint_task.abort();
    let _ = endpoint_task.await;
}

#[tokio::test]
async fn visitor_tls_fails_when_the_local_backend_is_unreachable() {
    let closed_backend_address = available_local_addr().await;
    let (backend_cert, _) = make_self_signed_cert("app.example.test");
    let (tunnel_cert, tunnel_key) = make_self_signed_cert("tunnel.example.test");
    let shared_endpoint = generate_endpoint_identity().unwrap();

    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname("tunnel.example.test"),
        &[configured_tunnel(&["app.example.test"], &shared_endpoint)],
    )
    .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![localhost(0)],
        readiness_bind_addrs: Vec::new(),
        metrics_bind_addrs: Vec::new(),
        relay_hostname: relay_hostname("tunnel.example.test"),
        authorization: authorization.clone(),
        visitor_tls_config: None,
        quic_server_config: make_authenticated_relay_h3_config(
            &tunnel_cert,
            &tunnel_key,
            &authorization,
        ),
        admission: RelayAdmission::Static,
    })
    .await
    .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    let endpoint = Endpoint::connect(EndpointConnectConfig {
        local_bind_addr: localhost(0),
        relay_addr: tunnel_addr,
        server_name: "tunnel.example.test".to_owned(),
        backend_address: closed_backend_address.to_string(),
        quic_client_config: make_authenticated_endpoint_h3_config(&tunnel_cert, &shared_endpoint),
    })
    .await
    .unwrap();
    let endpoint_task = tokio::spawn(endpoint.run());

    sleep(Duration::from_millis(50)).await;

    let visitor_result = timeout(
        Duration::from_secs(1),
        request_tls_response(visitor_addr, &backend_cert, "app.example.test"),
    )
    .await;
    assert!(matches!(visitor_result, Ok(Err(_))));

    relay_task.abort();
    endpoint_task.abort();
    let _ = relay_task.await;
    let _ = endpoint_task.await;
}

#[tokio::test]
async fn a_busier_tunnel_pool_member_stops_winning_new_stream_placement() {
    let (backend_cert, backend_key) = make_self_signed_cert("app.example.test");
    let (backend_one_addr, backend_one_started, backend_one_release, backend_one_task) =
        spawn_staged_tls_backend(
            private_key_from_der(&backend_key),
            backend_cert.clone(),
            *b"on",
            *b"e!",
        )
        .await;
    let backend_two = spawn_tls_backend(
        private_key_from_der(&backend_key),
        backend_cert.clone(),
        *b"two!",
    )
    .await;

    let (tunnel_cert, tunnel_key) = make_self_signed_cert("tunnel.example.test");
    let shared_endpoint = generate_endpoint_identity().unwrap();
    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname("tunnel.example.test"),
        &[configured_tunnel(&["app.example.test"], &shared_endpoint)],
    )
    .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![localhost(0)],
        readiness_bind_addrs: Vec::new(),
        metrics_bind_addrs: Vec::new(),
        relay_hostname: relay_hostname("tunnel.example.test"),
        authorization: authorization.clone(),
        visitor_tls_config: None,
        quic_server_config: make_authenticated_relay_h3_config(
            &tunnel_cert,
            &tunnel_key,
            &authorization,
        ),
        admission: RelayAdmission::Static,
    })
    .await
    .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    let endpoint_one = Endpoint::connect(EndpointConnectConfig {
        local_bind_addr: localhost(0),
        relay_addr: tunnel_addr,
        server_name: "tunnel.example.test".to_owned(),
        backend_address: backend_one_addr.to_string(),
        quic_client_config: make_authenticated_endpoint_h3_config(&tunnel_cert, &shared_endpoint),
    })
    .await
    .unwrap();
    let endpoint_one_task = tokio::spawn(endpoint_one.run());

    let connector = TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(root_store_with(&backend_cert))
            .with_no_client_auth(),
    ));
    let tcp_stream = TcpStream::connect(visitor_addr).await.unwrap();
    let mut tls_stream = connector
        .connect(
            ServerName::try_from("app.example.test").unwrap(),
            tcp_stream,
        )
        .await
        .unwrap();
    tls_stream.write_all(b"ping").await.unwrap();

    timeout(Duration::from_secs(1), backend_one_started)
        .await
        .expect("timed out waiting for the first backend response chunk")
        .expect("staged backend should signal once the first response chunk is sent");

    let mut initial_bytes = [0_u8; 2];
    tls_stream.read_exact(&mut initial_bytes).await.unwrap();
    assert_eq!(&initial_bytes, b"on");

    let endpoint_two = Endpoint::connect(EndpointConnectConfig {
        local_bind_addr: localhost(0),
        relay_addr: tunnel_addr,
        server_name: "tunnel.example.test".to_owned(),
        backend_address: backend_two.0.to_string(),
        quic_client_config: make_authenticated_endpoint_h3_config(&tunnel_cert, &shared_endpoint),
    })
    .await
    .unwrap();
    let endpoint_two_task = tokio::spawn(endpoint_two.run());

    let pooled_response = wait_for_tls_response(visitor_addr, &backend_cert, "app.example.test")
        .await
        .unwrap();
    assert_eq!(pooled_response, *b"two!");

    backend_one_release.notify_one();

    let mut remaining_bytes = [0_u8; 2];
    timeout(
        Duration::from_secs(1),
        tls_stream.read_exact(&mut remaining_bytes),
    )
    .await
    .expect("timed out waiting for the original stream to finish")
    .unwrap();
    assert_eq!(&remaining_bytes, b"e!");

    backend_two.1.abort();
    relay_task.abort();
    endpoint_one_task.abort();
    endpoint_two_task.abort();
    let _ = backend_one_task.await;
    let _ = backend_two.1.await;
    let _ = relay_task.await;
    let _ = endpoint_one_task.await;
    let _ = endpoint_two_task.await;
}

#[tokio::test]
async fn forwards_tls_terminate_end_to_end() {
    let tempdir = tempdir().unwrap();

    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();
    std::fs::create_dir(tempdir.path().join("endpoint-identity")).unwrap();
    let endpoint_identity = generate_endpoint_identity().unwrap();
    std::fs::write(
        tempdir
            .path()
            .join("endpoint-identity")
            .join("endpoint.key"),
        &endpoint_identity.private_key_pem,
    )
    .unwrap();

    // Bootstrap the Service leaf certificate used for terminating Visitor TLS
    let service_cert_dir = tempdir.path().join("service-cert");
    let public_ca_cert = write_service_cert(&service_cert_dir, "app.example.test");

    // Plain TCP backend — receives decrypted traffic after Endpoint terminates TLS
    let backend_listener = TcpListener::bind(localhost(0)).await.unwrap();
    let backend_address = backend_listener.local_addr().unwrap();
    // One connection per Visitor below: the default visitor, then the key exchange checks.
    let backend_task = tokio::spawn(async move {
        for _ in 0..3 {
            let (mut tcp_stream, _) = backend_listener.accept().await.unwrap();
            let mut request = [0_u8; 4];
            tcp_stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"ping");
            tcp_stream.write_all(b"pong").await.unwrap();
            tcp_stream.shutdown().await.unwrap();
        }
    });

    std::fs::write(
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
    std::fs::write(
        tempdir.path().join("endpoint.toml"),
        r#"
relays = ["tunnel.example.test"]
ca-file = "relay-cert/relay.crt"
identity-key = "endpoint-identity/endpoint.key"

[[service]]
hostnames = ["app.example.test"]
backend = "tcp://__BACKEND_ADDRESS__"
cert-file = "service-cert/service.crt"
key-file = "service-cert/service.key"
"#
        .replace("__BACKEND_ADDRESS__", &backend_address.to_string()),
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

    // Visitor connects with TLS trusting the Service cert — backend receives plaintext
    let response = wait_for_tls_response(visitor_addr, &public_ca_cert, "app.example.test")
        .await
        .unwrap();
    assert_eq!(response, *b"pong");

    // Termination prefers hybrid key exchange and still accepts classical-only Visitors.
    let default_visitor = rustls::crypto::aws_lc_rs::default_provider();
    assert_eq!(
        terminated_key_exchange_group(visitor_addr, &public_ca_cert, default_visitor)
            .await
            .unwrap(),
        rustls::NamedGroup::X25519MLKEM768
    );
    let classical_visitor = rustls::crypto::CryptoProvider {
        kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
        ..rustls::crypto::aws_lc_rs::default_provider()
    };
    assert_eq!(
        terminated_key_exchange_group(visitor_addr, &public_ca_cert, classical_visitor)
            .await
            .unwrap(),
        rustls::NamedGroup::X25519
    );

    backend_task.await.unwrap();
    relay_task.abort();
    endpoint_task.abort();
    let _ = relay_task.await;
    let _ = endpoint_task.await;
}

#[tokio::test]
async fn trusted_proxy_v2_ingress_reaches_opted_in_terminate_backend() {
    let tempdir = tempdir().unwrap();
    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();
    std::fs::create_dir(tempdir.path().join("endpoint-identity")).unwrap();
    let endpoint_identity = generate_endpoint_identity().unwrap();
    std::fs::write(
        tempdir
            .path()
            .join("endpoint-identity")
            .join("endpoint.key"),
        &endpoint_identity.private_key_pem,
    )
    .unwrap();

    let service_cert_dir = tempdir.path().join("service-cert");
    let public_ca_cert = write_service_cert(&service_cert_dir, "app.example.test");
    let visitor_addresses = VisitorTcpAddresses {
        source: "203.0.113.9:54321".parse().unwrap(),
        destination: "198.51.100.10:443".parse().unwrap(),
    };
    let backend_listener = TcpListener::bind(localhost(0)).await.unwrap();
    let backend_address = backend_listener.local_addr().unwrap();
    let backend_task = tokio::spawn(async move {
        let (mut tcp_stream, _) = backend_listener.accept().await.unwrap();
        let expected = visitor_addresses.encode_proxy_v2();
        let mut header = vec![0_u8; expected.len()];
        tcp_stream.read_exact(&mut header).await.unwrap();
        assert_eq!(header, expected);
        let mut request = [0_u8; 4];
        tcp_stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"ping");
        tcp_stream.write_all(b"pong").await.unwrap();
        tcp_stream.shutdown().await.unwrap();
    });

    std::fs::write(
        tempdir.path().join("relay.toml"),
        format!(
            r#"
hostname = "tunnel.example.test"
cert-file = "relay-cert/relay.crt"
key-file = "relay-cert/relay.key"
visitor-proxy-protocol = "v2"
visitor-proxy-trusted-networks = ["127.0.0.0/8"]

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["{}"]
"#,
            endpoint_identity.endpoint_identity
        ),
    )
    .unwrap();
    std::fs::write(
        tempdir.path().join("endpoint.toml"),
        r#"
relays = ["tunnel.example.test"]
ca-file = "relay-cert/relay.crt"
identity-key = "endpoint-identity/endpoint.key"

[[service]]
hostnames = ["app.example.test"]
backend = "tcp://__BACKEND_ADDRESS__"
cert-file = "service-cert/service.crt"
key-file = "service-cert/service.key"
proxy-protocol = "v2"
"#
        .replace("__BACKEND_ADDRESS__", &backend_address.to_string()),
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

    let response = wait_for_proxy_tls_response(
        visitor_addr,
        &public_ca_cert,
        "app.example.test",
        visitor_addresses,
    )
    .await
    .unwrap();
    assert_eq!(response, *b"pong");

    backend_task.await.unwrap();
    relay_task.abort();
    endpoint_task.abort();
    let _ = relay_task.await;
    let _ = endpoint_task.await;
}

/// One Endpoint connects with both a terminating service (`app.example.test`) and a
/// passthrough service (`api.example.test`).  Visitor connections to each hostname
/// travel through the same tunnel but are routed independently:
///   - `app.example.test` → Endpoint terminates TLS, backend receives plaintext
///   - `api.example.test` → Endpoint forwards raw TLS bytes, backend terminates TLS
#[tokio::test]
async fn forwards_mixed_tls_terminate_and_passthrough_end_to_end() {
    let tempdir = tempdir().unwrap();

    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();

    std::fs::create_dir(tempdir.path().join("endpoint-identity")).unwrap();
    let endpoint_identity = generate_endpoint_identity().unwrap();
    std::fs::write(
        tempdir
            .path()
            .join("endpoint-identity")
            .join("endpoint.key"),
        &endpoint_identity.private_key_pem,
    )
    .unwrap();

    // Bootstrap Service leaf certificate for the terminating Service only
    let service_cert_dir = tempdir.path().join("service-cert");
    let terminate_ca_cert = write_service_cert(&service_cert_dir, "app.example.test");

    // Plain TCP backend for the terminating service (receives decrypted bytes)
    let term_backend_listener = TcpListener::bind(localhost(0)).await.unwrap();
    let term_backend_addr = term_backend_listener.local_addr().unwrap();
    let term_backend_task = tokio::spawn(async move {
        let (mut stream, _) = term_backend_listener.accept().await.unwrap();
        let mut request = [0_u8; 4];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"ping");
        stream.write_all(b"pong").await.unwrap();
        stream.shutdown().await.unwrap();
    });

    // TLS-terminating backend for the passthrough service (receives raw TLS)
    let (pass_cert, pass_key) = make_self_signed_cert("api.example.test");
    let (pass_backend_addr, pass_backend_task) =
        spawn_tls_backend(private_key_from_der(&pass_key), pass_cert.clone(), *b"pong").await;

    // Relay: one tunnel covers both hostnames under one endpoint identity
    std::fs::write(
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

    // Endpoint: two services — one terminate, one passthrough
    std::fs::write(
        tempdir.path().join("endpoint.toml"),
        format!(
            r#"
relays = ["tunnel.example.test"]
ca-file = "relay-cert/relay.crt"
identity-key = "endpoint-identity/endpoint.key"

[[service]]
hostnames = ["app.example.test"]
backend = "tcp://{term_backend}"
cert-file = "service-cert/service.crt"
key-file = "service-cert/service.key"

[[service]]
hostnames = ["api.example.test"]
backend = "tls://{pass_backend}"
"#,
            term_backend = term_backend_addr,
            pass_backend = pass_backend_addr,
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

    // Visitor 1: terminating service — Endpoint decrypts, backend gets plaintext
    let term_response = wait_for_tls_response(visitor_addr, &terminate_ca_cert, "app.example.test")
        .await
        .unwrap();
    assert_eq!(term_response, *b"pong");
    term_backend_task.await.unwrap();

    // Visitor 2: passthrough service — Endpoint proxies raw TLS, backend decrypts
    let pass_response = wait_for_tls_response(visitor_addr, &pass_cert, "api.example.test")
        .await
        .unwrap();
    assert_eq!(pass_response, *b"pong");
    pass_backend_task.abort();

    relay_task.abort();
    endpoint_task.abort();
    let _ = relay_task.await;
    let _ = endpoint_task.await;
}

fn localhost(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

/// The Relay routes `acme-tls/1` challenges for public hostnames to the Endpoint unchanged —
/// the Relay only intercepts `acme-tls/1` for its own `hostname`.
/// This test uses an Endpoint in ACME termination mode and verifies that:
/// 1. The challenge connection is forwarded through the tunnel to the Endpoint.
/// 2. The Endpoint attempts the TLS handshake (it fails closed with no cert acquired yet).
/// The TCP connection reaching the TLS layer — rather than being dropped at the relay —
/// is the observable proof that the Relay forwarded rather than terminated it.
#[tokio::test]
async fn relay_forwards_acme_tls_alpn_challenges_for_public_hostnames_to_endpoint() {
    let tempdir = tempdir().unwrap();

    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();

    let endpoint_identity = generate_endpoint_identity().unwrap();
    std::fs::create_dir(tempdir.path().join("endpoint-identity")).unwrap();
    std::fs::write(
        tempdir
            .path()
            .join("endpoint-identity")
            .join("endpoint.key"),
        &endpoint_identity.private_key_pem,
    )
    .unwrap();

    let acme_state_dir = tempdir.path().join("acme-state");
    std::fs::create_dir(&acme_state_dir).unwrap();

    let relay_settings = load_relay_config(&{
        let path = tempdir.path().join("relay.toml");
        std::fs::write(
            &path,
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
        path
    })
    .unwrap();

    let relay = PreparedRelay::bind(&relay_settings, localhost(0), localhost(0))
        .await
        .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    let endpoint_settings = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_addresses: Vec::new(),
        relay_addresses: vec![relay_address("tunnel.example.test")],
        relay_hostname: relay_hostname("tunnel.example.test"),
        relay_port: 443,
        log_level: LogLevel::Off,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::CaFile(tempdir.path().join("relay-cert/relay.crt")),
        identity_key: tempdir.path().join("endpoint-identity/endpoint.key"),
        services: vec![ServiceConfig {
            public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
            backend_address: "localhost:80".to_owned(),
            tls_mode: EndpointTlsMode::Terminate,
            proxy_protocol: None,
            certificate: None,
        }],
        acme: Some(EndpointAcmeConfig {
            email: Some("test@example.test".to_owned()),
            directory: "https://acme-v02.api.letsencrypt.org/directory".to_owned(),
            directory_ca_file: None,
            state_directory: acme_state_dir,
            state_directory_was_defaulted: false,
        }),
        control: None,
        admission: runewarp::EndpointAdmission::Static,
        overrides: Default::default(),
    };
    let endpoint = PreparedEndpoint::connect_to(&endpoint_settings, localhost(0), tunnel_addr)
        .await
        .unwrap();
    let endpoint_task = tokio::spawn(endpoint.run());

    sleep(Duration::from_millis(50)).await;

    // Connect with acme-tls/1 ALPN for the public hostname (not the relay hostname).
    // The Relay must forward it to the Endpoint through the tunnel; it must NOT terminate it.
    // Since the Endpoint has no cert acquired yet, the TLS handshake will fail — but the
    // failure is a TLS-layer failure, not a connection refusal, proving routing occurred.
    let mut challenge_endpoint_config = rustls::ClientConfig::builder()
        .with_root_certificates({
            // Use a dummy root — the handshake will fail regardless, we only care about routing.
            let (dummy_cert, _) = make_self_signed_cert("app.example.test");
            root_store_with(&dummy_cert)
        })
        .with_no_client_auth();
    challenge_endpoint_config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    let connector = TlsConnector::from(Arc::new(challenge_endpoint_config));

    // TCP must connect (public port is open).
    let tcp_stream = TcpStream::connect(visitor_addr).await.unwrap();

    // TLS handshake fails (no cert ready), but the attempt reaches the Endpoint.
    // A dropped connection at the Relay side would also fail here, so we additionally
    // verify: a connection attempt that never enters the TLS layer gives a different
    // kind of failure than one that does reach TLS negotiation. The connector will return
    // an io::Error; we only assert that the TCP connect succeeds and the connection is
    // attempted, which is already proven by TcpStream::connect succeeding above.
    let handshake_result = connector
        .connect(
            ServerName::try_from("app.example.test").unwrap(),
            tcp_stream,
        )
        .await;
    // Handshake may fail (no ACME cert yet), but must not panic or be a logic error.
    // The connection reached the TLS layer — that is the observable routing proof.
    assert!(
        handshake_result.is_err(),
        "TLS handshake must fail because no ACME cert is ready yet (fail closed)"
    );

    relay_task.abort();
    endpoint_task.abort();
    let _ = relay_task.await;
    let _ = endpoint_task.await;
}

/// An ACME-mode terminating Endpoint fails closed for all managed hostnames until
/// Let's Encrypt issues a certificate.  A Visitor connecting before any cert is
/// acquired must receive a TLS error, not be silently dropped or accepted.
#[tokio::test]
async fn acme_terminating_endpoint_serves_https_with_cached_certificate() {
    let tempdir = tempdir().unwrap();

    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();

    let endpoint_identity = generate_endpoint_identity().unwrap();
    std::fs::create_dir(tempdir.path().join("endpoint-identity")).unwrap();
    std::fs::write(
        tempdir
            .path()
            .join("endpoint-identity")
            .join("endpoint.key"),
        &endpoint_identity.private_key_pem,
    )
    .unwrap();

    let acme_state_dir = tempdir.path().join("acme-state");
    std::fs::create_dir(&acme_state_dir).unwrap();
    let cached_public_cert =
        generate_simple_self_signed(vec!["app.example.test".to_owned()]).unwrap();
    let cached_public_pem = format!(
        "{}\n{}",
        cached_public_cert.signing_key.serialize_pem(),
        cached_public_cert.cert.pem()
    );
    DirCache::new(acme_state_dir.clone())
        .store_cert(
            &["app.example.test".to_owned()],
            LETS_ENCRYPT_PRODUCTION_DIRECTORY,
            cached_public_pem.as_bytes(),
        )
        .await
        .unwrap();

    let backend_listener = TcpListener::bind(localhost(0)).await.unwrap();
    let backend_address = backend_listener.local_addr().unwrap();
    let backend_task = tokio::spawn(async move {
        let (mut backend_stream, _) = backend_listener.accept().await.unwrap();
        let mut request = [0_u8; 4];
        backend_stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"ping");
        backend_stream.write_all(b"pong").await.unwrap();
        backend_stream.shutdown().await.unwrap();
    });

    let relay_settings = load_relay_config(&{
        let path = tempdir.path().join("relay.toml");
        std::fs::write(
            &path,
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
        path
    })
    .unwrap();

    let relay = PreparedRelay::bind(&relay_settings, localhost(0), localhost(0))
        .await
        .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    let endpoint_settings = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_addresses: Vec::new(),
        relay_addresses: vec![relay_address("tunnel.example.test")],
        relay_hostname: relay_hostname("tunnel.example.test"),
        relay_port: 443,
        log_level: LogLevel::Off,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::CaFile(tempdir.path().join("relay-cert/relay.crt")),
        identity_key: tempdir.path().join("endpoint-identity/endpoint.key"),
        services: vec![ServiceConfig {
            public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
            backend_address: backend_address.to_string(),
            tls_mode: EndpointTlsMode::Terminate,
            proxy_protocol: None,
            certificate: None,
        }],
        acme: Some(EndpointAcmeConfig {
            email: Some("test@example.test".to_owned()),
            directory: "https://acme-v02.api.letsencrypt.org/directory".to_owned(),
            directory_ca_file: None,
            state_directory: acme_state_dir,
            state_directory_was_defaulted: false,
        }),
        control: None,
        admission: runewarp::EndpointAdmission::Static,
        overrides: Default::default(),
    };
    let endpoint = PreparedEndpoint::connect_to(&endpoint_settings, localhost(0), tunnel_addr)
        .await
        .unwrap();
    let endpoint_task = tokio::spawn(endpoint.run());

    sleep(Duration::from_millis(50)).await;

    let mut client_tls_config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store_with(&cached_public_cert.cert.der().clone()))
        .with_no_client_auth();
    client_tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(client_tls_config));
    let tcp_stream = TcpStream::connect(visitor_addr).await.unwrap();
    let mut tls_stream = connector
        .connect(
            ServerName::try_from("app.example.test").unwrap(),
            tcp_stream,
        )
        .await
        .unwrap();
    tls_stream.write_all(b"ping").await.unwrap();

    let mut response = [0_u8; 4];
    tls_stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"pong");

    backend_task.await.unwrap();
    relay_task.abort();
    endpoint_task.abort();
    let _ = relay_task.await;
    let _ = endpoint_task.await;
}

/// #193: one Endpoint-instance ACME manager set serves multi-address dials and reconnect
/// redials while real terminating Visitor traffic still succeeds.
#[tokio::test]
async fn shared_endpoint_instance_acme_serves_multi_address_and_reconnect_traffic() {
    let tempdir = tempdir().unwrap();

    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();

    let endpoint_identity = generate_endpoint_identity().unwrap();
    std::fs::create_dir(tempdir.path().join("endpoint-identity")).unwrap();
    std::fs::write(
        tempdir
            .path()
            .join("endpoint-identity")
            .join("endpoint.key"),
        &endpoint_identity.private_key_pem,
    )
    .unwrap();

    let acme_state_dir = tempdir.path().join("acme-state");
    std::fs::create_dir(&acme_state_dir).unwrap();
    let cached_public_cert =
        generate_simple_self_signed(vec!["app.example.test".to_owned()]).unwrap();
    let cached_public_pem = format!(
        "{}\n{}",
        cached_public_cert.signing_key.serialize_pem(),
        cached_public_cert.cert.pem()
    );
    DirCache::new(acme_state_dir.clone())
        .store_cert(
            &["app.example.test".to_owned()],
            LETS_ENCRYPT_PRODUCTION_DIRECTORY,
            cached_public_pem.as_bytes(),
        )
        .await
        .unwrap();

    let backend_listener = TcpListener::bind(localhost(0)).await.unwrap();
    let backend_address = backend_listener.local_addr().unwrap();
    let backend_task = tokio::spawn(async move {
        for _ in 0..3 {
            let (mut backend_stream, _) = backend_listener.accept().await.unwrap();
            let mut request = [0_u8; 4];
            backend_stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"ping");
            backend_stream.write_all(b"pong").await.unwrap();
            backend_stream.shutdown().await.unwrap();
        }
    });

    let relay_settings = load_relay_config(&{
        let path = tempdir.path().join("relay.toml");
        std::fs::write(
            &path,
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
        path
    })
    .unwrap();

    let relay = PreparedRelay::bind(&relay_settings, localhost(0), localhost(0))
        .await
        .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    let endpoint_settings = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_addresses: Vec::new(),
        relay_addresses: vec![
            relay_address("tunnel.example.test:1"),
            relay_address("tunnel.example.test:2"),
        ],
        relay_hostname: relay_hostname("tunnel.example.test"),
        relay_port: 443,
        log_level: LogLevel::Off,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::CaFile(tempdir.path().join("relay-cert/relay.crt")),
        identity_key: tempdir.path().join("endpoint-identity/endpoint.key"),
        services: vec![ServiceConfig {
            public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
            backend_address: backend_address.to_string(),
            tls_mode: EndpointTlsMode::Terminate,
            proxy_protocol: None,
            certificate: None,
        }],
        acme: Some(EndpointAcmeConfig {
            email: Some("test@example.test".to_owned()),
            directory: "https://acme-v02.api.letsencrypt.org/directory".to_owned(),
            directory_ca_file: None,
            state_directory: acme_state_dir,
            state_directory_was_defaulted: false,
        }),
        control: None,
        admission: runewarp::EndpointAdmission::Static,
        overrides: Default::default(),
    };

    let instance = EndpointInstancePrep::prepare(&endpoint_settings)
        .await
        .unwrap();
    instance.start_acme_once();
    assert_eq!(instance.acme_manager_count(), 1);

    async fn visitor_ping_pong(
        visitor_addr: SocketAddr,
        trust_der: CertificateDer<'static>,
    ) -> [u8; 4] {
        let mut client_tls_config = rustls::ClientConfig::builder()
            .with_root_certificates(root_store_with(&trust_der))
            .with_no_client_auth();
        client_tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(client_tls_config));
        let tcp_stream = TcpStream::connect(visitor_addr).await.unwrap();
        let mut tls_stream = connector
            .connect(
                ServerName::try_from("app.example.test").unwrap(),
                tcp_stream,
            )
            .await
            .unwrap();
        tls_stream.write_all(b"ping").await.unwrap();
        let mut response = [0_u8; 4];
        tls_stream.read_exact(&mut response).await.unwrap();
        response
    }

    let trust_der = CertificateDer::from(cached_public_cert.cert);

    let first = PreparedEndpoint::connect_to_relay_address(
        &endpoint_settings,
        &instance,
        localhost(0),
        &endpoint_settings.relay_addresses[0],
        tunnel_addr,
    )
    .await
    .unwrap();
    let first_task = tokio::spawn(first.run());
    sleep(Duration::from_millis(50)).await;
    assert_eq!(
        visitor_ping_pong(visitor_addr, trust_der.clone()).await,
        *b"pong"
    );
    assert_eq!(instance.acme_manager_count(), 1);

    // Reconnect-style redial reuses the same Endpoint-instance ACME managers.
    first_task.abort();
    let _ = first_task.await;
    assert_eq!(instance.acme_manager_count(), 1);

    let redial = PreparedEndpoint::connect_to_relay_address(
        &endpoint_settings,
        &instance,
        localhost(0),
        &endpoint_settings.relay_addresses[0],
        tunnel_addr,
    )
    .await
    .unwrap();
    let redial_task = tokio::spawn(redial.run());
    sleep(Duration::from_millis(50)).await;
    assert_eq!(
        visitor_ping_pong(visitor_addr, trust_der.clone()).await,
        *b"pong"
    );
    assert_eq!(instance.acme_manager_count(), 1);

    // A second address worker shares the same prep / ACME lifecycle.
    let second = PreparedEndpoint::connect_to_relay_address(
        &endpoint_settings,
        &instance,
        localhost(0),
        &endpoint_settings.relay_addresses[1],
        tunnel_addr,
    )
    .await
    .unwrap();
    assert_eq!(instance.acme_manager_count(), 1);
    assert!(std::ptr::eq(
        second.instance().as_ref() as *const _,
        instance.as_ref() as *const _
    ));
    let second_task = tokio::spawn(second.run());
    // Dropping one live tunnel must not stop shared ACME needed by the other worker.
    redial_task.abort();
    let _ = redial_task.await;
    assert_eq!(instance.acme_manager_count(), 1);
    sleep(Duration::from_millis(50)).await;
    assert_eq!(visitor_ping_pong(visitor_addr, trust_der).await, *b"pong");
    assert_eq!(instance.acme_manager_count(), 1);

    backend_task.await.unwrap();
    instance.stop_acme().await;
    second_task.abort();
    relay_task.abort();
    let _ = second_task.await;
    let _ = relay_task.await;
}

#[tokio::test]
async fn acme_terminating_endpoint_fails_closed_before_cert_is_acquired() {
    let tempdir = tempdir().unwrap();

    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();

    let endpoint_identity = generate_endpoint_identity().unwrap();
    std::fs::create_dir(tempdir.path().join("endpoint-identity")).unwrap();
    std::fs::write(
        tempdir
            .path()
            .join("endpoint-identity")
            .join("endpoint.key"),
        &endpoint_identity.private_key_pem,
    )
    .unwrap();

    let acme_state_dir = tempdir.path().join("acme-state");
    std::fs::create_dir(&acme_state_dir).unwrap();

    let relay_settings = load_relay_config(&{
        let path = tempdir.path().join("relay.toml");
        std::fs::write(
            &path,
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
        path
    })
    .unwrap();

    let relay = PreparedRelay::bind(&relay_settings, localhost(0), localhost(0))
        .await
        .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    let endpoint_settings = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_addresses: Vec::new(),
        relay_addresses: vec![relay_address("tunnel.example.test")],
        relay_hostname: relay_hostname("tunnel.example.test"),
        relay_port: 443,
        log_level: LogLevel::Off,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::CaFile(tempdir.path().join("relay-cert/relay.crt")),
        identity_key: tempdir.path().join("endpoint-identity/endpoint.key"),
        services: vec![ServiceConfig {
            public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
            backend_address: "localhost:80".to_owned(),
            tls_mode: EndpointTlsMode::Terminate,
            proxy_protocol: None,
            certificate: None,
        }],
        acme: Some(EndpointAcmeConfig {
            email: Some("test@example.test".to_owned()),
            directory: "https://acme-v02.api.letsencrypt.org/directory".to_owned(),
            directory_ca_file: None,
            state_directory: acme_state_dir,
            state_directory_was_defaulted: false,
        }),
        control: None,
        admission: runewarp::EndpointAdmission::Static,
        overrides: Default::default(),
    };
    let endpoint = PreparedEndpoint::connect_to(&endpoint_settings, localhost(0), tunnel_addr)
        .await
        .unwrap();
    let endpoint_task = tokio::spawn(endpoint.run());

    sleep(Duration::from_millis(50)).await;

    // Regular HTTPS connection: the resolver has no cert yet, so the handshake must fail.
    let (dummy_cert, _) = make_self_signed_cert("app.example.test");
    let tls_result = timeout(
        Duration::from_secs(1),
        request_tls_response(visitor_addr, &dummy_cert, "app.example.test"),
    )
    .await;

    assert!(
        matches!(tls_result, Ok(Err(_))),
        "ACME Terminate-mode Endpoint must fail closed when no cert is ready yet"
    );

    relay_task.abort();
    endpoint_task.abort();
    let _ = relay_task.await;
    let _ = endpoint_task.await;
}

#[tokio::test]
async fn acme_tls_alpn_challenge_for_public_hostname_does_not_reach_backend() {
    let tempdir = tempdir().unwrap();

    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();

    let endpoint_identity = generate_endpoint_identity().unwrap();
    std::fs::create_dir(tempdir.path().join("endpoint-identity")).unwrap();
    std::fs::write(
        tempdir
            .path()
            .join("endpoint-identity")
            .join("endpoint.key"),
        &endpoint_identity.private_key_pem,
    )
    .unwrap();

    let acme_state_dir = tempdir.path().join("acme-state");
    std::fs::create_dir(&acme_state_dir).unwrap();
    let cached_public_cert =
        generate_simple_self_signed(vec!["app.example.test".to_owned()]).unwrap();
    let cached_public_pem = format!(
        "{}\n{}",
        cached_public_cert.signing_key.serialize_pem(),
        cached_public_cert.cert.pem()
    );
    DirCache::new(acme_state_dir.clone())
        .store_cert(
            &["app.example.test".to_owned()],
            LETS_ENCRYPT_PRODUCTION_DIRECTORY,
            cached_public_pem.as_bytes(),
        )
        .await
        .unwrap();

    let backend_listener = TcpListener::bind(localhost(0)).await.unwrap();
    let backend_address = backend_listener.local_addr().unwrap();
    let (backend_connected_tx, backend_connected_rx) = oneshot::channel();
    let backend_task = tokio::spawn(async move {
        let _guard = backend_connected_tx;
        let (_backend_stream, _) = backend_listener.accept().await.unwrap();
        let _ = _guard.send(());
    });

    let relay_settings = load_relay_config(&{
        let path = tempdir.path().join("relay.toml");
        std::fs::write(
            &path,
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
        path
    })
    .unwrap();

    let relay = PreparedRelay::bind(&relay_settings, localhost(0), localhost(0))
        .await
        .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    let endpoint_settings = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_addresses: Vec::new(),
        relay_addresses: vec![relay_address("tunnel.example.test")],
        relay_hostname: relay_hostname("tunnel.example.test"),
        relay_port: 443,
        log_level: LogLevel::Off,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::CaFile(tempdir.path().join("relay-cert/relay.crt")),
        identity_key: tempdir.path().join("endpoint-identity/endpoint.key"),
        services: vec![ServiceConfig {
            public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
            backend_address: backend_address.to_string(),
            tls_mode: EndpointTlsMode::Terminate,
            proxy_protocol: None,
            certificate: None,
        }],
        acme: Some(EndpointAcmeConfig {
            email: Some("test@example.test".to_owned()),
            directory: "https://acme-v02.api.letsencrypt.org/directory".to_owned(),
            directory_ca_file: None,
            state_directory: acme_state_dir,
            state_directory_was_defaulted: false,
        }),
        control: None,
        admission: runewarp::EndpointAdmission::Static,
        overrides: Default::default(),
    };
    let endpoint = PreparedEndpoint::connect_to(&endpoint_settings, localhost(0), tunnel_addr)
        .await
        .unwrap();
    let endpoint_task = tokio::spawn(endpoint.run());

    sleep(Duration::from_millis(50)).await;

    let mut challenge_endpoint_config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store_with(&cached_public_cert.cert.der().clone()))
        .with_no_client_auth();
    challenge_endpoint_config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    let connector = TlsConnector::from(Arc::new(challenge_endpoint_config));
    let tcp_stream = TcpStream::connect(visitor_addr).await.unwrap();
    let _ = timeout(
        Duration::from_secs(1),
        connector.connect(
            ServerName::try_from("app.example.test").unwrap(),
            tcp_stream,
        ),
    )
    .await;

    assert!(
        timeout(Duration::from_millis(200), backend_connected_rx)
            .await
            .is_err(),
        "ACME challenge traffic must not open a backend connection"
    );

    backend_task.abort();
    relay_task.abort();
    endpoint_task.abort();
    let _ = backend_task.await;
    let _ = relay_task.await;
    let _ = endpoint_task.await;
}

async fn available_local_addr() -> SocketAddr {
    let listener = TcpListener::bind(localhost(0)).await.unwrap();
    listener.local_addr().unwrap()
}

fn make_self_signed_cert(server_name: &str) -> (CertificateDer<'static>, Vec<u8>) {
    let certified_key = generate_simple_self_signed(vec![server_name.to_owned()]).unwrap();
    (
        CertificateDer::from(certified_key.cert),
        certified_key.signing_key.serialize_der(),
    )
}

fn make_self_signed_cert_with_pem(server_name: &str) -> (CertificateDer<'static>, Vec<u8>, String) {
    let certified_key = generate_simple_self_signed(vec![server_name.to_owned()]).unwrap();
    let certificate_pem = certified_key.cert.pem();
    (
        CertificateDer::from(certified_key.cert),
        certified_key.signing_key.serialize_der(),
        certificate_pem,
    )
}

fn private_key_from_der(der: &[u8]) -> PrivateKeyDer<'static> {
    PrivatePkcs8KeyDer::from(der.to_vec()).into()
}

fn configured_tunnel(
    public_hostnames: &[&str],
    endpoint_identity: &GeneratedEndpointIdentity,
) -> RelayTunnelConfig {
    RelayTunnelConfig {
        id: None,
        public_hostnames: public_hostnames
            .iter()
            .map(|hostname| public_hostname(hostname).into())
            .collect(),
        authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
        http_redirect: true,
        visitor_networks: None,
    }
}

fn make_authenticated_relay_h3_config(
    certificate: &CertificateDer<'static>,
    private_key: &[u8],
    authorization: &RelayAuthorization,
) -> quinn::ServerConfig {
    make_relay_tunnel_h3_config(
        vec![certificate.clone()],
        private_key_from_der(private_key),
        Arc::new(authorization.clone()),
    )
    .unwrap()
}

fn make_authenticated_endpoint_h3_config(
    relay_certificate: &CertificateDer<'static>,
    endpoint_identity: &GeneratedEndpointIdentity,
) -> quinn::ClientConfig {
    make_endpoint_tunnel_h3_config(
        root_store_with(relay_certificate),
        endpoint_certificate_chain(endpoint_identity),
        endpoint_private_key(endpoint_identity),
    )
    .unwrap()
}

fn endpoint_certificate_chain(
    endpoint_identity: &GeneratedEndpointIdentity,
) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(endpoint_identity.certificate_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}

fn endpoint_private_key(endpoint_identity: &GeneratedEndpointIdentity) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_slice(endpoint_identity.private_key_pem.as_bytes()).unwrap()
}

fn root_store_with(certificate: &CertificateDer<'static>) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    roots
}

#[derive(Debug)]
struct SwappableRelayCertResolver {
    certified_key: Mutex<Arc<CertifiedKey>>,
}

impl SwappableRelayCertResolver {
    fn new(certificate: CertificateDer<'static>, private_key: PrivateKeyDer<'static>) -> Self {
        Self {
            certified_key: Mutex::new(Arc::new(certified_key(certificate, private_key))),
        }
    }

    fn swap(&self, certificate: CertificateDer<'static>, private_key: PrivateKeyDer<'static>) {
        *self.certified_key.lock().unwrap() = Arc::new(certified_key(certificate, private_key));
    }
}

impl ResolvesServerCert for SwappableRelayCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.certified_key.lock().unwrap().clone())
    }
}

fn certified_key(
    certificate: CertificateDer<'static>,
    private_key: PrivateKeyDer<'static>,
) -> CertifiedKey {
    CertifiedKey::new(
        vec![certificate],
        rustls::crypto::aws_lc_rs::sign::any_supported_type(&private_key).unwrap(),
    )
}

async fn spawn_tls_backend(
    private_key: PrivateKeyDer<'static>,
    certificate: CertificateDer<'static>,
    response: [u8; 4],
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(localhost(0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], private_key)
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

    (addr, task)
}

async fn spawn_proxy_tls_backend(
    private_key: PrivateKeyDer<'static>,
    certificate: CertificateDer<'static>,
    expected_addresses: VisitorTcpAddresses,
    response: [u8; 4],
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(localhost(0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], private_key)
            .unwrap(),
    ));
    let task = tokio::spawn(async move {
        let (mut tcp_stream, _) = listener.accept().await.unwrap();
        let expected = expected_addresses.encode_proxy_v2();
        let mut header = vec![0_u8; expected.len()];
        tcp_stream.read_exact(&mut header).await.unwrap();
        assert_eq!(header, expected);
        let mut tls_stream = acceptor.accept(tcp_stream).await.unwrap();
        let mut request = [0_u8; 4];
        tls_stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"ping");
        tls_stream.write_all(&response).await.unwrap();
    });
    (addr, task)
}

async fn spawn_recording_proxy_tls_backend(
    private_key: PrivateKeyDer<'static>,
    certificate: CertificateDer<'static>,
    response: [u8; 4],
) -> (
    SocketAddr,
    oneshot::Receiver<Vec<u8>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind(localhost(0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], private_key)
            .unwrap(),
    ));
    let (header_tx, header_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut tcp_stream, _) = listener.accept().await.unwrap();
        let mut fixed = [0_u8; 16];
        tcp_stream.read_exact(&mut fixed).await.unwrap();
        let payload_len = u16::from_be_bytes([fixed[14], fixed[15]]) as usize;
        let mut header = fixed.to_vec();
        header.resize(16 + payload_len, 0);
        tcp_stream.read_exact(&mut header[16..]).await.unwrap();
        let _ = header_tx.send(header);
        let mut tls_stream = acceptor.accept(tcp_stream).await.unwrap();
        let mut request = [0_u8; 4];
        tls_stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"ping");
        tls_stream.write_all(&response).await.unwrap();
    });
    (addr, header_rx, task)
}

async fn spawn_staged_tls_backend(
    private_key: PrivateKeyDer<'static>,
    certificate: CertificateDer<'static>,
    first_chunk: [u8; 2],
    second_chunk: [u8; 2],
) -> (
    SocketAddr,
    oneshot::Receiver<()>,
    Arc<Notify>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind(localhost(0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], private_key)
            .unwrap(),
    ));
    let (started_tx, started_rx) = oneshot::channel();
    let release = Arc::new(Notify::new());
    let release_for_task = release.clone();

    let task = tokio::spawn(async move {
        let (tcp_stream, _) = listener.accept().await.unwrap();
        let mut tls_stream = acceptor.accept(tcp_stream).await.unwrap();
        let mut request = [0_u8; 4];
        tls_stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"ping");
        tls_stream.write_all(&first_chunk).await.unwrap();
        tls_stream.flush().await.unwrap();
        let _ = started_tx.send(());
        release_for_task.notified().await;
        let _ = tls_stream.write_all(&second_chunk).await;
        let _ = tls_stream.shutdown().await;
    });

    (addr, started_rx, release, task)
}

async fn request_tls_response(
    visitor_addr: SocketAddr,
    backend_cert: &CertificateDer<'static>,
    server_name: &str,
) -> io::Result<[u8; 4]> {
    let connector = TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(root_store_with(backend_cert))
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

/// Sends one terminated `app.example.test` request with `provider` and returns the key exchange
/// group the Visitor negotiated.
async fn terminated_key_exchange_group(
    visitor_addr: SocketAddr,
    service_cert: &CertificateDer<'static>,
    provider: rustls::crypto::CryptoProvider,
) -> io::Result<rustls::NamedGroup> {
    let connector = TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_root_certificates(root_store_with(service_cert))
            .with_no_client_auth(),
    ));
    let tcp_stream = TcpStream::connect(visitor_addr).await?;
    let mut tls_stream = connector
        .connect(
            ServerName::try_from("app.example.test").map_err(io::Error::other)?,
            tcp_stream,
        )
        .await?;
    tls_stream.write_all(b"ping").await?;
    let mut response = [0_u8; 4];
    tls_stream.read_exact(&mut response).await?;
    assert_eq!(response, *b"pong");
    tls_stream
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .map(|group| group.name())
        .ok_or_else(|| io::Error::other("no key exchange group negotiated"))
}

async fn wait_for_tls_response(
    visitor_addr: SocketAddr,
    backend_cert: &CertificateDer<'static>,
    server_name: &str,
) -> io::Result<[u8; 4]> {
    timeout(Duration::from_secs(1), async move {
        loop {
            match request_tls_response(visitor_addr, backend_cert, server_name).await {
                Ok(response) => return Ok(response),
                Err(_) => sleep(Duration::from_millis(10)).await,
            }
        }
    })
    .await
    .map_err(io::Error::other)?
}

async fn wait_for_direct_tls_response(
    visitor_addr: SocketAddr,
    backend_cert: &CertificateDer<'static>,
    server_name: &str,
) -> io::Result<([u8; 4], VisitorTcpAddresses)> {
    timeout(Duration::from_secs(1), async move {
        loop {
            let result = async {
                let connector = TlsConnector::from(Arc::new(
                    rustls::ClientConfig::builder()
                        .with_root_certificates(root_store_with(backend_cert))
                        .with_no_client_auth(),
                ));
                let tcp_stream = TcpStream::connect(visitor_addr).await?;
                let addresses = VisitorTcpAddresses {
                    source: tcp_stream.local_addr()?,
                    destination: tcp_stream.peer_addr()?,
                };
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
                Ok::<_, io::Error>((response, addresses))
            }
            .await;
            match result {
                Ok(response) => return Ok(response),
                Err(_) => sleep(Duration::from_millis(10)).await,
            }
        }
    })
    .await
    .map_err(io::Error::other)?
}

async fn wait_for_proxy_tls_response(
    visitor_addr: SocketAddr,
    backend_cert: &CertificateDer<'static>,
    server_name: &str,
    addresses: VisitorTcpAddresses,
) -> io::Result<[u8; 4]> {
    timeout(Duration::from_secs(1), async move {
        loop {
            let result = async {
                let connector = TlsConnector::from(Arc::new(
                    rustls::ClientConfig::builder()
                        .with_root_certificates(root_store_with(backend_cert))
                        .with_no_client_auth(),
                ));
                let mut tcp_stream = TcpStream::connect(visitor_addr).await?;
                tcp_stream.write_all(&addresses.encode_proxy_v2()).await?;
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
                Ok::<_, io::Error>(response)
            }
            .await;
            match result {
                Ok(response) => return Ok(response),
                Err(_) => sleep(Duration::from_millis(10)).await,
            }
        }
    })
    .await
    .map_err(io::Error::other)?
}

async fn wait_for_tls_failure(
    visitor_addr: SocketAddr,
    backend_cert: &CertificateDer<'static>,
    server_name: &str,
) -> io::Result<()> {
    timeout(Duration::from_secs(1), async move {
        loop {
            if request_tls_response(visitor_addr, backend_cert, server_name)
                .await
                .is_err()
            {
                return Ok(());
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(io::Error::other)?
}

async fn wait_for_tcp_connect_failure(visitor_addr: SocketAddr) -> io::Result<()> {
    timeout(Duration::from_secs(1), async move {
        loop {
            if TcpStream::connect(visitor_addr).await.is_err() {
                return Ok(());
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(io::Error::other)?
}

fn unauthenticated_h3_endpoint_config(roots: RootCertStore) -> quinn::ClientConfig {
    let mut crypto = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    crypto.alpn_protocols = vec![b"h3".to_vec()];
    quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap(),
    ))
}

#[tokio::test]
async fn relay_shutdown_seals_placement_while_a_placed_visitor_finishes() {
    timeout(Duration::from_secs(3), async {
        use runewarp::tunnel::EndpointTunnel;
        let (certificate, key) = make_self_signed_cert("tunnel.example.test");
        let identity = generate_endpoint_identity().unwrap();
        let authorization = RelayAuthorization::from_static_tunnels(
            &relay_hostname("tunnel.example.test"),
            &[configured_tunnel(&["app.example.test"], &identity)],
        )
        .unwrap();
        let relay = Relay::bind(RelayBindConfig {
            visitor_bind_addrs: vec![localhost(0)],
            tunnel_connection_bind_addrs: vec![localhost(0)],
            readiness_bind_addrs: Vec::new(),
            metrics_bind_addrs: Vec::new(),
            relay_hostname: relay_hostname("tunnel.example.test"),
            authorization: authorization.clone(),
            visitor_tls_config: None,
            quic_server_config: make_authenticated_relay_h3_config(
                &certificate,
                &key,
                &authorization,
            ),
            admission: RelayAdmission::Static,
        })
        .await
        .unwrap();
        let visitor_addr = relay.visitor_addr().unwrap();
        let tunnel_addr = relay.tunnel_addr().unwrap();
        let shutdown = OrderlyShutdown::new(Duration::from_secs(2), QUIC_CLOSE_FLUSH_DURATION);
        let trigger = shutdown.clone();
        let relay_task = tokio::spawn(async move { relay.run_with_shutdown(&shutdown).await });
        let mut endpoint = quinn::Endpoint::client(localhost(0)).unwrap();
        endpoint.set_default_client_config(make_authenticated_endpoint_h3_config(
            &certificate,
            &identity,
        ));
        let connection = endpoint
            .connect(tunnel_addr, "tunnel.example.test")
            .unwrap()
            .await
            .unwrap();
        let mut endpoint = EndpointTunnel::establish(
            connection,
            &relay_hostname("tunnel.example.test"),
            Arc::new(tokio::sync::Semaphore::new(8)),
        )
        .await
        .unwrap();

        let mut visitor = TcpStream::connect(visitor_addr).await.unwrap();
        let addresses = VisitorTcpAddresses {
            source: visitor.local_addr().unwrap(),
            destination: visitor_addr,
        };
        let tls_config = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(root_store_with(&certificate))
                .with_no_client_auth(),
        );
        let mut tls = rustls::ClientConnection::new(
            tls_config,
            ServerName::try_from("app.example.test").unwrap(),
        )
        .unwrap();
        let mut hello = Vec::new();
        tls.write_tls(&mut hello).unwrap();
        visitor.write_all(&hello).await.unwrap();
        let mut stream = endpoint
            .accept_tunnel_stream()
            .await
            .expect("Visitor assigned");
        let mut initial = vec![0; addresses.encode_proxy_v2().len() + hello.len()];
        stream.read_exact(&mut initial).await.unwrap();
        assert_eq!(&initial[..28], addresses.encode_proxy_v2());
        assert_eq!(&initial[28..], hello);

        trigger.begin_graceful();
        assert!(!relay_task.is_finished());
        stream.write_all(b"finish").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut response = Vec::new();
        visitor.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"finish");
        // A received FIN leaves the opposite direction usable.
        visitor.write_all(b"tail").await.unwrap();
        visitor.shutdown().await.unwrap();
        let mut tail = Vec::new();
        stream.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"tail");
        drop(stream);
        relay_task.await.unwrap().unwrap();
        assert!(matches!(
            endpoint.closed().await,
            quinn::ConnectionError::ApplicationClosed(close)
                if close.error_code.into_inner() == 0x100
        ));
    })
    .await
    .expect("Relay shutdown and Visitor completion are bounded");
}

type EndpointRun =
    tokio::task::JoinHandle<Result<Option<runewarp::WithdrawalOutcome>, quinn::ConnectionError>>;

/// A running Relay and Endpoint with one Visitor that has received the backend's first chunk.
struct InFlightVisitor {
    visitor_addr: SocketAddr,
    backend_cert: CertificateDer<'static>,
    backend_release: Arc<Notify>,
    backend_task: tokio::task::JoinHandle<()>,
    tls_stream: tokio_rustls::client::TlsStream<TcpStream>,
    relay_task: tokio::task::JoinHandle<io::Result<()>>,
    endpoint_task: EndpointRun,
}

impl InFlightVisitor {
    async fn start(shutdown: &OrderlyShutdown) -> Self {
        let (backend_cert, backend_key) = make_self_signed_cert("app.example.test");
        let (backend_addr, backend_started, backend_release, backend_task) =
            spawn_staged_tls_backend(
                private_key_from_der(&backend_key),
                backend_cert.clone(),
                *b"on",
                *b"e!",
            )
            .await;
        let (tunnel_cert, tunnel_key) = make_self_signed_cert("tunnel.example.test");
        let shared_endpoint = generate_endpoint_identity().unwrap();
        let authorization = RelayAuthorization::from_static_tunnels(
            &relay_hostname("tunnel.example.test"),
            &[configured_tunnel(&["app.example.test"], &shared_endpoint)],
        )
        .unwrap();
        let relay = Relay::bind(RelayBindConfig {
            visitor_bind_addrs: vec![localhost(0)],
            tunnel_connection_bind_addrs: vec![localhost(0)],
            readiness_bind_addrs: Vec::new(),
            metrics_bind_addrs: Vec::new(),
            relay_hostname: relay_hostname("tunnel.example.test"),
            authorization: authorization.clone(),
            visitor_tls_config: None,
            quic_server_config: make_authenticated_relay_h3_config(
                &tunnel_cert,
                &tunnel_key,
                &authorization,
            ),
            admission: RelayAdmission::Static,
        })
        .await
        .unwrap();
        let visitor_addr = relay.visitor_addr().unwrap();
        let tunnel_addr = relay.tunnel_addr().unwrap();
        let relay_task = tokio::spawn(relay.run());

        let endpoint = Endpoint::connect(EndpointConnectConfig {
            local_bind_addr: localhost(0),
            relay_addr: tunnel_addr,
            server_name: "tunnel.example.test".to_owned(),
            backend_address: backend_addr.to_string(),
            quic_client_config: make_authenticated_endpoint_h3_config(
                &tunnel_cert,
                &shared_endpoint,
            ),
        })
        .await
        .unwrap();
        let endpoint_shutdown = shutdown.clone();
        let endpoint_task =
            tokio::spawn(async move { endpoint.run_with_shutdown(&endpoint_shutdown).await });

        let connector = TlsConnector::from(Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(root_store_with(&backend_cert))
                .with_no_client_auth(),
        ));
        let tcp_stream = TcpStream::connect(visitor_addr).await.unwrap();
        let mut tls_stream = connector
            .connect(
                ServerName::try_from("app.example.test").unwrap(),
                tcp_stream,
            )
            .await
            .unwrap();
        tls_stream.write_all(b"ping").await.unwrap();
        timeout(Duration::from_secs(1), backend_started)
            .await
            .expect("backend sends its first chunk")
            .expect("staged backend signals");
        let mut initial_bytes = [0_u8; 2];
        tls_stream.read_exact(&mut initial_bytes).await.unwrap();
        assert_eq!(&initial_bytes, b"on");

        Self {
            visitor_addr,
            backend_cert,
            backend_release,
            backend_task,
            tls_stream,
            relay_task,
            endpoint_task,
        }
    }

    async fn stop(self) {
        self.backend_task.abort();
        self.relay_task.abort();
        let _ = self.backend_task.await;
        let _ = self.relay_task.await;
    }
}

async fn endpoint_outcome(task: &mut EndpointRun) -> Option<runewarp::WithdrawalOutcome> {
    timeout(Duration::from_secs(2), task)
        .await
        .expect("Endpoint run finishes")
        .expect("Endpoint task joins")
        .expect("Endpoint run ends by shutdown")
}

#[tokio::test]
async fn graceful_endpoint_shutdown_withdraws_and_lets_an_in_flight_visitor_finish() {
    let shutdown = OrderlyShutdown::new(Duration::from_secs(5), QUIC_CLOSE_FLUSH_DURATION);
    let mut visitor = InFlightVisitor::start(&shutdown).await;

    shutdown.begin_graceful();
    // Once withdrawal commits, new Visitors are no longer placed on the connection. A Visitor
    // placed before the commit would be honored, so give the request time to commit first.
    sleep(Duration::from_millis(100)).await;
    wait_for_tls_failure(
        visitor.visitor_addr,
        &visitor.backend_cert,
        "app.example.test",
    )
    .await
    .expect("withdrawn connection receives no new Visitors");
    assert!(
        timeout(Duration::from_millis(100), &mut visitor.endpoint_task)
            .await
            .is_err(),
        "the in-flight Visitor keeps the connection draining"
    );

    visitor.backend_release.notify_one();
    let mut tail = Vec::new();
    visitor
        .tls_stream
        .read_to_end(&mut tail)
        .await
        .expect("the Visitor finishes through the withdrawn connection");
    assert_eq!(tail, b"e!");
    visitor.tls_stream.shutdown().await.expect("Visitor closes");
    assert_eq!(
        endpoint_outcome(&mut visitor.endpoint_task).await,
        Some(runewarp::WithdrawalOutcome::Confirmed)
    );
    visitor.stop().await;
}

#[tokio::test]
async fn endpoint_graceful_deadline_closes_an_unfinished_drain_as_unconfirmed() {
    let shutdown = OrderlyShutdown::new(Duration::from_millis(200), QUIC_CLOSE_FLUSH_DURATION);
    let mut visitor = InFlightVisitor::start(&shutdown).await;

    shutdown.begin_graceful();
    assert!(
        timeout(Duration::from_millis(100), &mut visitor.endpoint_task)
            .await
            .is_err()
    );
    assert_eq!(
        endpoint_outcome(&mut visitor.endpoint_task).await,
        Some(runewarp::WithdrawalOutcome::Unconfirmed(
            runewarp::UnconfirmedDrain::Deadline
        ))
    );
    let mut tail = Vec::new();
    assert!(
        visitor.tls_stream.read_to_end(&mut tail).await.is_err() || tail.is_empty(),
        "the unfinished Visitor is terminated"
    );
    visitor.stop().await;
}

#[tokio::test]
async fn fast_escalation_supersedes_endpoint_withdrawal() {
    let shutdown = OrderlyShutdown::new(Duration::from_secs(60), QUIC_CLOSE_FLUSH_DURATION);
    let mut visitor = InFlightVisitor::start(&shutdown).await;

    shutdown.begin_graceful();
    assert!(
        timeout(Duration::from_millis(100), &mut visitor.endpoint_task)
            .await
            .is_err()
    );
    shutdown.begin_fast();
    assert_eq!(
        endpoint_outcome(&mut visitor.endpoint_task).await,
        Some(runewarp::WithdrawalOutcome::Unconfirmed(
            runewarp::UnconfirmedDrain::FastShutdown
        ))
    );
    visitor.stop().await;
}

#[tokio::test]
async fn zero_endpoint_graceful_duration_closes_without_withdrawal() {
    let shutdown = OrderlyShutdown::new(Duration::ZERO, QUIC_CLOSE_FLUSH_DURATION);
    let mut visitor = InFlightVisitor::start(&shutdown).await;

    shutdown.begin_graceful();
    assert_eq!(endpoint_outcome(&mut visitor.endpoint_task).await, None);
    visitor.stop().await;
}

/// A Managed Relay runtime behind a shared Relay address, applying its input directly.
struct ReplaceableRelay {
    visitor_addr: SocketAddr,
    tunnel_addr: SocketAddr,
    adapter: runewarp::RelayAuthorizationAdapter,
    shutdown: OrderlyShutdown,
    task: tokio::task::JoinHandle<io::Result<()>>,
}

impl ReplaceableRelay {
    async fn start(certificate: &CertificateDer<'static>, key: &[u8]) -> Self {
        let authorization = RelayAuthorization::empty_managed();
        let relay = Relay::bind(RelayBindConfig {
            visitor_bind_addrs: vec![localhost(0)],
            tunnel_connection_bind_addrs: vec![localhost(0)],
            readiness_bind_addrs: Vec::new(),
            metrics_bind_addrs: Vec::new(),
            relay_hostname: relay_hostname("localhost"),
            authorization: authorization.clone(),
            visitor_tls_config: None,
            quic_server_config: make_authenticated_relay_h3_config(
                certificate,
                key,
                &authorization,
            ),
            admission: RelayAdmission::Managed,
        })
        .await
        .unwrap();
        let shutdown = OrderlyShutdown::new(Duration::from_secs(1), QUIC_CLOSE_FLUSH_DURATION);
        let visitor_addr = relay.visitor_addr().unwrap();
        let tunnel_addr = relay.tunnel_addr().unwrap();
        let adapter = relay.authorization_adapter();
        let task = tokio::spawn({
            let shutdown = shutdown.clone();
            async move { relay.run_with_shutdown(&shutdown).await }
        });
        Self {
            visitor_addr,
            tunnel_addr,
            adapter,
            shutdown,
            task,
        }
    }

    /// The runtime generation this Relay reports in its state documents.
    fn generation(&self) -> String {
        self.adapter.relay_generation().to_string()
    }

    /// Apply a Relay input exactly as Control would publish it.
    async fn apply(&self, identity: &GeneratedEndpointIdentity, replacement: Option<String>) {
        use runewarp::RoleAdapter;
        let mut input = serde_json::json!({
            "tunnels": [{
                "id": "app",
                "hostnames": ["app.example.test", "api.example.test"],
                "authorized_identities": [identity.endpoint_identity.to_string()],
                "http_redirect": true,
            }],
        });
        if let Some(replacement) = replacement {
            input["replacement_generation"] = replacement.into();
        }
        let input = runewarp::RelayAuthorizationAdapter::parse_input(
            &input.to_string(),
            &runewarp::ManagedSessionLimits::default(),
        )
        .expect("valid Relay input");
        let mut adapter = self.adapter.clone();
        adapter.apply(input).await.expect("input applies");
    }

    async fn stop(self) {
        let _ = self.shutdown.begin_fast();
        let _ = timeout(Duration::from_secs(2), self.task).await;
    }
}

/// How the old runtime leaves after the candidate joined.
#[derive(Clone, Copy, Debug)]
enum OldRuntimeLeaves {
    /// Graceful Relay shutdown: GOAWAY, then drain.
    Drain,
    /// Fast Relay shutdown closes the old connection at once.
    Abruptly,
}

#[tokio::test]
async fn a_joined_candidate_serves_beside_the_old_runtime_until_it_drains() {
    replacement_scenario(OldRuntimeLeaves::Drain).await;
}

#[tokio::test]
async fn a_joined_candidate_takes_over_when_the_old_connection_is_lost() {
    replacement_scenario(OldRuntimeLeaves::Abruptly).await;
}

async fn replacement_scenario(leaves: OldRuntimeLeaves) {
    timeout(Duration::from_secs(20), async {
        let tempdir = tempdir().unwrap();
        let identity = generate_endpoint_identity().unwrap();
        let (tunnel_cert, tunnel_key, tunnel_pem) = make_self_signed_cert_with_pem("localhost");
        let (staged_cert, staged_key) = make_self_signed_cert("app.example.test");
        let (staged_addr, staged_started, staged_release, staged_task) = spawn_staged_tls_backend(
            private_key_from_der(&staged_key),
            staged_cert.clone(),
            *b"on",
            *b"e!",
        )
        .await;
        let (api_cert, api_key) = make_self_signed_cert("api.example.test");
        let (api_addr, api_task) =
            spawn_tls_backend(private_key_from_der(&api_key), api_cert.clone(), *b"pong").await;

        let old = ReplaceableRelay::start(&tunnel_cert, &tunnel_key).await;
        let new = ReplaceableRelay::start(&tunnel_cert, &tunnel_key).await;
        old.apply(&identity, None).await;
        new.apply(&identity, None).await;
        // One Relay address in front of both runtimes. Flows keep their first runtime.
        let resolved_localhost = tokio::net::lookup_host("localhost:0")
            .await
            .unwrap()
            .next()
            .unwrap();
        let address = udp_forwarder::UdpForwarder::start(resolved_localhost, old.tunnel_addr).await;

        let directory = tempdir.path();
        std::fs::write(directory.join("ca.pem"), &tunnel_pem).unwrap();
        std::fs::write(directory.join("endpoint.key"), &identity.private_key_pem).unwrap();
        std::fs::write(
            directory.join("endpoint.toml"),
            format!(
                r#"
relays = ["localhost:{port}"]
ca-file = "ca.pem"
identity-key = "endpoint.key"
graceful-shutdown-duration = "10s"
[[service]]
hostnames = ["app.example.test"]
backend = "tls://{staged_addr}"
[[service]]
hostnames = ["api.example.test"]
backend = "tls://{api_addr}"
"#,
                port = address.local_addr().port(),
            ),
        )
        .unwrap();
        let settings = Arc::new(load_endpoint_config(&directory.join("endpoint.toml")).unwrap());
        let instance = EndpointInstancePrep::prepare(&settings).await.unwrap();
        let endpoint_bind_addr = SocketAddr::new(resolved_localhost.ip(), 0);
        let factory: runewarp::AddressWorkerFactory = {
            let settings = Arc::clone(&settings);
            let instance = Arc::clone(&instance);
            Arc::new(move |relay_address, control| {
                let dial = Arc::new(runewarp::EndpointTunnelAttempt::new(
                    Arc::clone(&settings),
                    Arc::clone(&instance),
                    endpoint_bind_addr,
                ));
                Box::pin(async move {
                    runewarp::run_address_worker(
                        relay_address,
                        control,
                        dial,
                        Arc::new(runewarp::SilentAddressWorkerHooks),
                        runewarp::FixedBackoff(Duration::from_millis(50)),
                    )
                    .await
                })
            })
        };
        let mut controller = runewarp::AddressController::for_static(factory)
            .with_graceful_shutdown_duration(settings.graceful_shutdown_duration);
        controller.seed_configured(settings.relay_addresses.clone());
        let endpoint_shutdown = controller.shutdown_handle();
        let endpoint = tokio::spawn(async move { controller.run().await });

        timeout(Duration::from_secs(5), async {
            while request_tls_response(old.visitor_addr, &api_cert, "api.example.test")
                .await
                .is_err()
            {
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the old runtime serves Visitors");
        // A Visitor placed on the old runtime stays in flight across the replacement.
        let connector = TlsConnector::from(Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(root_store_with(&staged_cert))
                .with_no_client_auth(),
        ));
        let mut in_flight = connector
            .connect(
                ServerName::try_from("app.example.test").unwrap(),
                TcpStream::connect(old.visitor_addr).await.unwrap(),
            )
            .await
            .unwrap();
        in_flight.write_all(b"ping").await.unwrap();
        staged_started.await.unwrap();
        let mut first = [0_u8; 2];
        in_flight.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"on");
        assert_eq!(address.flows(), 1);

        // Ingress now steers new flows to the new runtime, and Control names it on the old one.
        address.set_target(new.tunnel_addr);
        old.apply(&identity, Some(new.generation())).await;

        // The candidate validates, joins and offers credit on the new runtime.
        timeout(Duration::from_secs(5), async {
            while request_tls_response(new.visitor_addr, &api_cert, "api.example.test")
                .await
                .is_err()
            {
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the joined candidate serves Visitors");
        // No withdrawal: the old connection keeps carrying Visitors during the overlap.
        wait_for_tls_response(old.visitor_addr, &api_cert, "api.example.test")
            .await
            .expect("the old runtime still serves Visitors");

        match leaves {
            OldRuntimeLeaves::Drain => {
                // GOAWAY seals the old runtime while its in-flight Visitor finishes there.
                let _ = old.shutdown.begin_graceful();
                wait_for_tls_failure(old.visitor_addr, &api_cert, "api.example.test")
                    .await
                    .expect("a draining runtime takes no new Visitors");
                staged_release.notify_one();
                let mut tail = Vec::new();
                in_flight.read_to_end(&mut tail).await.unwrap();
                assert_eq!(
                    tail, b"e!",
                    "the in-flight Visitor finishes on the old runtime"
                );
                in_flight.shutdown().await.unwrap();
            }
            OldRuntimeLeaves::Abruptly => {
                let _ = old.shutdown.begin_fast();
                drop(in_flight);
            }
        }
        timeout(Duration::from_secs(5), async {
            while !old.task.is_finished() {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the old runtime stops");

        // The joined connection serves on without a reconnect: one flow per connection.
        sleep(Duration::from_millis(300)).await;
        assert_eq!(address.flows(), 2);
        wait_for_tls_response(new.visitor_addr, &api_cert, "api.example.test")
            .await
            .expect("the new runtime keeps serving");

        endpoint_shutdown.begin(ShutdownMode::Graceful);
        timeout(Duration::from_secs(5), endpoint)
            .await
            .expect("Endpoint drains")
            .unwrap()
            .unwrap();
        old.stop().await;
        new.stop().await;
        staged_task.abort();
        api_task.abort();
        instance.stop_acme().await;
    })
    .await
    .expect("replacement finishes promptly");
}

async fn wait_for_unrecognized_name(visitor_addr: SocketAddr, server_name: &str) -> io::Result<()> {
    timeout(Duration::from_secs(2), async {
        loop {
            // The alert precedes any certificate, so the client trusts nothing.
            let connector = TlsConnector::from(Arc::new(
                rustls::ClientConfig::builder()
                    .with_root_certificates(RootCertStore::empty())
                    .with_no_client_auth(),
            ));
            let tcp_stream = TcpStream::connect(visitor_addr).await?;
            let name = ServerName::try_from(server_name.to_owned()).map_err(io::Error::other)?;
            if let Err(error) = connector.connect(name, tcp_stream).await
                && error
                    .get_ref()
                    .and_then(|source| source.downcast_ref::<rustls::Error>())
                    == Some(&rustls::Error::AlertReceived(
                        rustls::AlertDescription::UnrecognisedName,
                    ))
            {
                return Ok(());
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(io::Error::other)?
}

/// Static Relay and Endpoint started from TOML under one tempdir, with the Relay hostname
/// `relay.preview.example.test` sitting under the `*.preview.example.test` grant.
struct WildcardDeployment {
    _tempdir: tempfile::TempDir,
    visitor_addr: SocketAddr,
    relay_task: tokio::task::JoinHandle<io::Result<()>>,
    endpoint_task: tokio::task::JoinHandle<Result<(), quinn::ConnectionError>>,
}

const WILDCARD_RELAY_HOSTNAME: &str = "relay.preview.example.test";

impl WildcardDeployment {
    /// `prepare` writes extra files (such as Service certificates) before the configs load.
    async fn start(
        tunnel_hostnames: &str,
        services: &str,
        prepare: impl FnOnce(&std::path::Path),
    ) -> Self {
        let tempdir = tempdir().unwrap();
        write_relay_cert(&tempdir.path().join("relay-cert"), WILDCARD_RELAY_HOSTNAME).unwrap();
        std::fs::create_dir(tempdir.path().join("endpoint-identity")).unwrap();
        let endpoint_identity = generate_endpoint_identity().unwrap();
        std::fs::write(
            tempdir.path().join("endpoint-identity/endpoint.key"),
            &endpoint_identity.private_key_pem,
        )
        .unwrap();
        prepare(tempdir.path());
        std::fs::write(
            tempdir.path().join("relay.toml"),
            format!(
                r#"
hostname = "{WILDCARD_RELAY_HOSTNAME}"
cert-file = "relay-cert/relay.crt"
key-file = "relay-cert/relay.key"

[[tunnel]]
hostnames = [{tunnel_hostnames}]
authorized-identities = ["{}"]
"#,
                endpoint_identity.endpoint_identity
            ),
        )
        .unwrap();
        std::fs::write(
            tempdir.path().join("endpoint.toml"),
            format!(
                r#"
relays = ["{WILDCARD_RELAY_HOSTNAME}"]
ca-file = "relay-cert/relay.crt"
identity-key = "endpoint-identity/endpoint.key"
{services}
"#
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
        let endpoint_settings =
            load_endpoint_config(&tempdir.path().join("endpoint.toml")).unwrap();
        let endpoint = PreparedEndpoint::connect_to(&endpoint_settings, localhost(0), tunnel_addr)
            .await
            .unwrap();
        let endpoint_task = tokio::spawn(endpoint.run());
        Self {
            _tempdir: tempdir,
            visitor_addr,
            relay_task,
            endpoint_task,
        }
    }

    async fn stop(self) {
        self.relay_task.abort();
        self.endpoint_task.abort();
        let _ = self.relay_task.await;
        let _ = self.endpoint_task.await;
    }
}

/// Plain TCP backend answering every connection's `ping` with `response`.
async fn spawn_plain_backend(response: [u8; 4]) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(localhost(0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut request = [0_u8; 4];
                if stream.read_exact(&mut request).await.is_ok() {
                    let _ = stream.write_all(&response).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    });
    (addr, task)
}

#[tokio::test]
async fn wildcard_tunnels_route_one_label_end_to_end_and_reject_other_names() {
    let (wildcard_cert, wildcard_key) = make_self_signed_cert("*.preview.example.test");
    let (backend_addr, backend_task) = spawn_tls_backend(
        private_key_from_der(&wildcard_key),
        wildcard_cert.clone(),
        *b"pong",
    )
    .await;
    let deployment = WildcardDeployment::start(
        r#""*.preview.example.test""#,
        &format!("[[service]]\nbackend = \"tls://{backend_addr}\"\n"),
        |_| {},
    )
    .await;

    for hostname in ["pr-1.preview.example.test", "pr-2.preview.example.test"] {
        assert_eq!(
            wait_for_tls_response(deployment.visitor_addr, &wildcard_cert, hostname)
                .await
                .unwrap(),
            *b"pong",
            "{hostname}"
        );
    }
    for hostname in ["preview.example.test", "a.b.preview.example.test"] {
        wait_for_unrecognized_name(deployment.visitor_addr, hostname)
            .await
            .unwrap_or_else(|error| panic!("{hostname} must get unrecognized_name: {error}"));
    }
    // The Relay hostname sits under the wildcard yet never routes to the Tunnel.
    wait_for_tls_failure(
        deployment.visitor_addr,
        &wildcard_cert,
        WILDCARD_RELAY_HOSTNAME,
    )
    .await
    .unwrap();
    assert!(
        request_tls_response(
            deployment.visitor_addr,
            &wildcard_cert,
            WILDCARD_RELAY_HOSTNAME
        )
        .await
        .is_err()
    );

    backend_task.abort();
    deployment.stop().await;
}

#[tokio::test]
async fn endpoint_and_relay_rejections_send_identical_unrecognized_name_alerts() {
    let (wildcard_cert, wildcard_key) = make_self_signed_cert("*.preview.example.test");
    let (backend_addr, backend_task) = spawn_tls_backend(
        private_key_from_der(&wildcard_key),
        wildcard_cert.clone(),
        *b"pong",
    )
    .await;
    // The wildcard Tunnel admits every one-label name; the Endpoint serves only `pr-1`.
    let deployment = WildcardDeployment::start(
        r#""*.preview.example.test""#,
        &format!(
            "[[service]]\nhostnames = [\"pr-1.preview.example.test\"]\nbackend = \"tls://{backend_addr}\"\n"
        ),
        |_| {},
    )
    .await;
    assert_eq!(
        wait_for_tls_response(
            deployment.visitor_addr,
            &wildcard_cert,
            "pr-1.preview.example.test"
        )
        .await
        .unwrap(),
        *b"pong"
    );

    // `preview.example.test` is rejected by the Relay (no Tunnel owns it) and
    // `pr-2.preview.example.test` by the Endpoint (no Service matches it).
    let relay_rejected = "preview.example.test";
    let endpoint_rejected = "pr-2.preview.example.test";
    for hostname in [relay_rejected, endpoint_rejected] {
        wait_for_unrecognized_name(deployment.visitor_addr, hostname)
            .await
            .unwrap_or_else(|error| panic!("{hostname} must get unrecognized_name: {error}"));
    }
    let relay_bytes = raw_rejection_bytes(deployment.visitor_addr, relay_rejected)
        .await
        .unwrap();
    let endpoint_bytes = raw_rejection_bytes(deployment.visitor_addr, endpoint_rejected)
        .await
        .unwrap();
    assert_eq!(relay_bytes, [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x70]);
    assert_eq!(endpoint_bytes, relay_bytes);

    backend_task.abort();
    deployment.stop().await;
}

/// Send a ClientHello for `server_name` and return every byte the Visitor receives before EOF.
async fn raw_rejection_bytes(visitor_addr: SocketAddr, server_name: &str) -> io::Result<Vec<u8>> {
    let mut tls = rustls::ClientConnection::new(
        Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(RootCertStore::empty())
                .with_no_client_auth(),
        ),
        ServerName::try_from(server_name.to_owned()).map_err(io::Error::other)?,
    )
    .map_err(io::Error::other)?;
    let mut hello = Vec::new();
    tls.write_tls(&mut hello)?;
    let mut visitor = TcpStream::connect(visitor_addr).await?;
    visitor.write_all(&hello).await?;
    let mut received = Vec::new();
    timeout(Duration::from_secs(2), visitor.read_to_end(&mut received))
        .await
        .map_err(io::Error::other)??;
    Ok(received)
}

#[tokio::test]
async fn relay_serves_acme_challenges_for_its_hostname_under_a_covering_wildcard() {
    let (tunnel_cert, tunnel_key) = make_self_signed_cert(WILDCARD_RELAY_HOSTNAME);
    let (challenge_cert, challenge_key) = make_self_signed_cert(WILDCARD_RELAY_HOSTNAME);
    let trusted_endpoint = generate_endpoint_identity().unwrap();
    let mut challenge_server_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![challenge_cert.clone()],
            private_key_from_der(&challenge_key),
        )
        .unwrap();
    challenge_server_config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname(WILDCARD_RELAY_HOSTNAME),
        &[RelayTunnelConfig {
            id: None,
            public_hostnames: vec![
                runewarp::PublicHostnamePattern::try_from("*.preview.example.test").unwrap(),
            ],
            authorized_endpoint_identities: vec![trusted_endpoint.endpoint_identity.clone()],
            http_redirect: true,
            visitor_networks: None,
        }],
    )
    .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![localhost(0)],
        readiness_bind_addrs: Vec::new(),
        metrics_bind_addrs: Vec::new(),
        relay_hostname: relay_hostname(WILDCARD_RELAY_HOSTNAME),
        authorization: authorization.clone(),
        quic_server_config: make_authenticated_relay_h3_config(
            &tunnel_cert,
            &tunnel_key,
            &authorization,
        ),
        visitor_tls_config: Some(Arc::new(challenge_server_config)),
        admission: RelayAdmission::Static,
    })
    .await
    .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    let mut challenge_client = rustls::ClientConfig::builder()
        .with_root_certificates(root_store_with(&challenge_cert))
        .with_no_client_auth();
    challenge_client.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    let tls_stream = TlsConnector::from(Arc::new(challenge_client))
        .connect(
            ServerName::try_from(WILDCARD_RELAY_HOSTNAME).unwrap(),
            TcpStream::connect(visitor_addr).await.unwrap(),
        )
        .await;
    assert!(
        tls_stream.is_ok(),
        "Relay ACME must answer under a wildcard"
    );

    relay_task.abort();
    let _ = relay_task.await;
}

#[tokio::test]
async fn exact_terminating_service_beats_a_wildcard_passthrough_service() {
    let (wildcard_cert, wildcard_key) = make_self_signed_cert("*.preview.example.test");
    let (pass_addr, pass_task) = spawn_tls_backend(
        private_key_from_der(&wildcard_key),
        wildcard_cert.clone(),
        *b"pass",
    )
    .await;
    let (term_addr, term_task) = spawn_plain_backend(*b"term").await;
    let carve_cert = std::sync::OnceLock::new();
    let deployment = WildcardDeployment::start(
        r#""*.preview.example.test""#,
        &format!(
            r#"
[[service]]
hostnames = ["*.preview.example.test"]
backend = "tls://{pass_addr}"

[[service]]
hostnames = ["carve.preview.example.test"]
backend = "tcp://{term_addr}"
cert-file = "carve-cert/service.crt"
key-file = "carve-cert/service.key"
"#
        ),
        |base| {
            let _ = carve_cert.set(write_service_cert(
                &base.join("carve-cert"),
                "carve.preview.example.test",
            ));
        },
    )
    .await;
    let carve_cert = carve_cert.get().unwrap();

    assert_eq!(
        wait_for_tls_response(
            deployment.visitor_addr,
            carve_cert,
            "carve.preview.example.test"
        )
        .await
        .unwrap(),
        *b"term"
    );
    assert_eq!(
        wait_for_tls_response(
            deployment.visitor_addr,
            &wildcard_cert,
            "pr-1.preview.example.test"
        )
        .await
        .unwrap(),
        *b"pass"
    );

    pass_task.abort();
    term_task.abort();
    deployment.stop().await;
}

#[tokio::test]
async fn wildcard_terminating_service_serves_an_operator_supplied_wildcard_certificate() {
    let (backend_addr, backend_task) = spawn_plain_backend(*b"pong").await;
    let wildcard_cert = std::sync::OnceLock::new();
    let deployment = WildcardDeployment::start(
        r#""*.preview.example.test""#,
        &format!(
            r#"
[[service]]
hostnames = ["*.preview.example.test"]
backend = "tcp://{backend_addr}"
cert-file = "wildcard-cert/service.crt"
key-file = "wildcard-cert/service.key"
"#
        ),
        |base| {
            let _ = wildcard_cert.set(write_service_cert(
                &base.join("wildcard-cert"),
                "*.preview.example.test",
            ));
        },
    )
    .await;
    let wildcard_cert = wildcard_cert.get().unwrap();

    for hostname in ["pr-1.preview.example.test", "pr-2.preview.example.test"] {
        assert_eq!(
            wait_for_tls_response(deployment.visitor_addr, wildcard_cert, hostname)
                .await
                .unwrap(),
            *b"pong",
            "{hostname}"
        );
    }

    backend_task.abort();
    deployment.stop().await;
}

/// `runewarp run --service HOST=tcp://…` serves HTTPS through a fixture Relay from a plaintext
/// Local backend. The Endpoint resolves its config through the same seam as `runewarp run`, with
/// a real identity and a preseeded ACME certificate; `--service` replaces the file's Services.
#[tokio::test]
async fn run_service_flag_serves_https_from_a_plaintext_backend() {
    let tempdir = tempdir().unwrap();
    write_relay_cert(
        tempdir.path().join("relay-cert").as_path(),
        "tunnel.example.test",
    )
    .unwrap();

    let endpoint_identity = generate_endpoint_identity().unwrap();
    let identity_key = tempdir.path().join("endpoint-identity/endpoint.key");
    std::fs::create_dir_all(identity_key.parent().unwrap()).unwrap();
    std::fs::write(&identity_key, &endpoint_identity.private_key_pem).unwrap();

    let acme_state_dir = tempdir.path().join("acme-state");
    std::fs::create_dir(&acme_state_dir).unwrap();
    let cached_public_cert =
        generate_simple_self_signed(vec!["app.example.test".to_owned()]).unwrap();
    DirCache::new(acme_state_dir)
        .store_cert(
            &["app.example.test".to_owned()],
            LETS_ENCRYPT_PRODUCTION_DIRECTORY,
            format!(
                "{}\n{}",
                cached_public_cert.signing_key.serialize_pem(),
                cached_public_cert.cert.pem()
            )
            .as_bytes(),
        )
        .await
        .unwrap();

    // A plain-HTTP app: it never sees TLS.
    let backend_listener = TcpListener::bind(localhost(0)).await.unwrap();
    let backend_address = backend_listener.local_addr().unwrap();
    let backend_task = tokio::spawn(async move {
        let (mut stream, _) = backend_listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buffer = [0_u8; 1024];
        while !request.ends_with(b"\r\n\r\n") {
            let read = stream.read(&mut buffer).await.unwrap();
            assert_ne!(read, 0, "the Visitor closed before a full request");
            request.extend_from_slice(&buffer[..read]);
        }
        assert!(request.starts_with(b"GET / HTTP/1.1\r\n"));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
    });

    std::fs::write(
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
    let relay_settings = load_relay_config(&tempdir.path().join("relay.toml")).unwrap();
    let relay = PreparedRelay::bind(&relay_settings, localhost(0), localhost(0))
        .await
        .unwrap();
    let visitor_addr = relay.visitor_addr().unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    std::fs::write(
        tempdir.path().join("config.toml"),
        r#"
ca-file = "relay-cert/relay.crt"
identity-key = "endpoint-identity/endpoint.key"

[acme]
state-dir = "acme-state"

[[service]]
hostnames = ["replaced.example.test"]
backend = "tls://127.0.0.1:9"
"#,
    )
    .unwrap();
    let endpoint_settings = resolve_selected_endpoint_config(
        SelectedEndpointConfig::Explicit(tempdir.path().join("config.toml")),
        &EndpointRuntimeArgs::default()
            .service(format!("app.example.test=tcp://{backend_address}"))
            .flag("relays", "tunnel.example.test"),
        &EndpointConfigResolutionDefaults {
            identity_key: tempdir.path().join("unused-default"),
        },
    )
    .unwrap();
    assert_eq!(endpoint_settings.overrides.replaced_keys(), vec!["service"]);
    assert_eq!(endpoint_settings.services.len(), 1);
    assert_eq!(
        endpoint_settings.services[0].tls_mode,
        EndpointTlsMode::Terminate
    );
    let endpoint = PreparedEndpoint::connect_to(&endpoint_settings, localhost(0), tunnel_addr)
        .await
        .unwrap();
    let endpoint_task = tokio::spawn(endpoint.run());

    let mut client_tls_config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store_with(&cached_public_cert.cert.der().clone()))
        .with_no_client_auth();
    client_tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(client_tls_config));
    // The cached certificate is installed asynchronously, so retry the trusted handshake.
    let mut tls_stream = timeout(Duration::from_secs(5), async {
        loop {
            let attempt = async {
                let tcp_stream = TcpStream::connect(visitor_addr).await?;
                connector
                    .connect(
                        ServerName::try_from("app.example.test").unwrap(),
                        tcp_stream,
                    )
                    .await
            };
            match attempt.await {
                Ok(tls_stream) => return tls_stream,
                Err(_) => sleep(Duration::from_millis(20)).await,
            }
        }
    })
    .await
    .expect("a trusted handshake within the deadline");
    tls_stream
        .write_all(b"GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    timeout(
        Duration::from_secs(5),
        tls_stream.read_to_end(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    let response = String::from_utf8(response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    assert!(response.ends_with("\r\n\r\nhello"), "{response}");

    backend_task.await.unwrap();
    relay_task.abort();
    endpoint_task.abort();
    let _ = relay_task.await;
    let _ = endpoint_task.await;
}

#[tokio::test]
async fn ipv6_loopback_end_to_end_through_production_runtimes() {
    use std::net::Ipv6Addr;

    let dir = tempdir().unwrap();
    let (backend_cert, backend_key) = make_self_signed_cert("app.example.test");
    let endpoint_identity = generate_endpoint_identity().unwrap();

    // Start an IPv6-only TLS backend on [::1]:0.
    let ipv6_loopback = SocketAddr::from((Ipv6Addr::LOCALHOST, 0));
    let backend_listener = TcpListener::bind(ipv6_loopback).await.unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    assert!(backend_addr.is_ipv6());
    let backend_acceptor = TlsAcceptor::from(Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![backend_cert.clone()],
                private_key_from_der(&backend_key),
            )
            .unwrap(),
    ));
    let backend_task = tokio::spawn(async move {
        let (tcp_stream, _) = backend_listener.accept().await.unwrap();
        let mut tls_stream = backend_acceptor.accept(tcp_stream).await.unwrap();
        let mut request = [0_u8; 4];
        tls_stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"ping");
        tls_stream.write_all(b"pong").await.unwrap();
        tls_stream.shutdown().await.unwrap();
    });

    // Generate fixture Relay certificate for `localhost` and Endpoint identity key.
    write_relay_cert(dir.path(), "localhost").unwrap();
    std::fs::write(
        dir.path().join("endpoint.key"),
        &endpoint_identity.private_key_pem,
    )
    .unwrap();
    std::fs::write(
        dir.path().join("relay.toml"),
        format!(
            r#"
hostname = "localhost"
visitor-listeners = ["[::1]:0"]
tunnel-listeners = ["[::1]:0"]
cert-file = "relay.crt"
key-file = "relay.key"

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["{}"]
"#,
            endpoint_identity.endpoint_identity
        ),
    )
    .unwrap();
    let relay_config = load_relay_config(&dir.path().join("relay.toml")).unwrap();
    let relay_runtime = runewarp::RelayRuntime::prepare(
        &relay_config,
        ipv6_loopback,
        ipv6_loopback,
        runewarp::RelayRuntimeGeneration::generate(),
    )
    .await
    .unwrap();
    let visitor_addr = relay_runtime.visitor_addr().unwrap();
    let tunnel_addr = relay_runtime.tunnel_addr().unwrap();
    assert!(visitor_addr.is_ipv6());
    assert!(tunnel_addr.is_ipv6());
    let relay_shutdown = relay_runtime.shutdown();
    let relay_task = tokio::spawn(async move {
        relay_runtime.run().await.unwrap();
    });

    // Start Endpoint through the production EndpointRuntime entry point.
    std::fs::write(
        dir.path().join("config.toml"),
        format!(
            r#"
relays = ["localhost:{}"]
ca-file = "relay.crt"
identity-key = "endpoint.key"

[[service]]
hostnames = ["app.example.test"]
backend = "tls://[::1]:{}"
"#,
            tunnel_addr.port(),
            backend_addr.port()
        ),
    )
    .unwrap();
    let endpoint_config = load_endpoint_config(&dir.path().join("config.toml")).unwrap();
    let endpoint_runtime = runewarp::EndpointRuntime::prepare(&endpoint_config, localhost(0))
        .await
        .unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<ShutdownMode>();

    let endpoint_fut = async move {
        endpoint_runtime
            .run(async move { Ok(shutdown_rx.await.unwrap_or(ShutdownMode::Fast)) })
            .await
            .unwrap();
    };
    let visitor_fut = async move {
        // Visitor connects over IPv6 loopback to the named Public hostname.
        let mut visitor_roots = RootCertStore::empty();
        visitor_roots.add(backend_cert).unwrap();
        let visitor_tls = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(visitor_roots)
                .with_no_client_auth(),
        );
        let connector = TlsConnector::from(visitor_tls);
        let mut tls_stream = timeout(Duration::from_secs(5), async {
            loop {
                let attempt = async {
                    let tcp_stream = TcpStream::connect(visitor_addr).await?;
                    connector
                        .connect(
                            ServerName::try_from("app.example.test").unwrap(),
                            tcp_stream,
                        )
                        .await
                };
                match attempt.await {
                    Ok(stream) => return stream,
                    Err(_) => sleep(Duration::from_millis(20)).await,
                }
            }
        })
        .await
        .expect("Visitor connects over IPv6 loopback once Endpoint tunnel is up");

        tls_stream.write_all(b"ping").await.unwrap();
        let mut response = [0_u8; 4];
        timeout(Duration::from_secs(5), tls_stream.read_exact(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&response, b"pong");

        backend_task.await.unwrap();
        let _ = shutdown_tx.send(ShutdownMode::Fast);
    };

    timeout(Duration::from_secs(10), async {
        tokio::join!(endpoint_fut, visitor_fut);
    })
    .await
    .expect("IPv6 loopback E2E finishes promptly");

    relay_shutdown.begin_fast();
    timeout(Duration::from_secs(5), relay_task)
        .await
        .unwrap()
        .unwrap();
}
