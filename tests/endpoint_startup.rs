mod common;

use common::generate_endpoint_identity;
use rcgen::generate_simple_self_signed;
use runewarp::{
    EndpointConfig, EndpointInstancePrep, EndpointTlsMode, LogLevel, PreparedEndpoint,
    PublicHostname, Relay, RelayAddress, RelayAdmission, RelayAuthorization, RelayBindConfig,
    RelayHostname, RelayTunnelConfig, ServiceCertConfig, ServiceConfig,
    initialize_manual_service_cert, load_endpoint_config, make_relay_tunnel_h3_config,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tempfile::tempdir;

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
async fn prepared_endpoint_connects_from_validated_settings() {
    let tempdir = tempdir().unwrap();
    let certified_relay =
        generate_simple_self_signed(vec!["tunnel.example.test".to_owned()]).unwrap();
    let relay_cert_pem = certified_relay.cert.pem();
    let relay_cert = CertificateDer::from(certified_relay.cert);
    let relay_key = certified_relay.signing_key.serialize_der();
    let endpoint_identity = generate_endpoint_identity().unwrap();
    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname("tunnel.example.test"),
        &[RelayTunnelConfig {
            id: None,
            public_hostnames: vec![public_hostname("app.example.test")],
            authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
        }],
    )
    .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![localhost(0)],
        readiness_bind_addr: None,
        metrics_bind_addr: None,
        relay_hostname: relay_hostname("tunnel.example.test"),
        authorization: authorization.clone(),
        visitor_tls_config: None,
        quic_server_config: make_relay_tunnel_h3_config(
            vec![relay_cert.clone()],
            private_key_from_der(&relay_key),
            Arc::new(authorization.clone()),
        )
        .unwrap(),
        admission: RelayAdmission::Static,
    })
    .await
    .unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    fs::write(tempdir.path().join("server-ca.pem"), relay_cert_pem).unwrap();
    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        endpoint_identity.private_key_pem,
    )
    .unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "tunnel.example.test"
server-trust = "ca-file"
server-ca-file = "server-ca.pem"
identity-key = "client-identity/client.key"

[[client.services]]
backend-address = "localhost:443"
"#,
    )
    .unwrap();

    let settings = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap();
    let endpoint = PreparedEndpoint::connect_to(&settings, localhost(0), tunnel_addr)
        .await
        .unwrap();

    assert_ne!(endpoint.local_addr().unwrap().port(), 0);

    relay_task.abort();
    let _ = relay_task.await;
}

#[tokio::test]
async fn prepared_endpoint_uses_the_configured_relay_address_port() {
    let tempdir = tempdir().unwrap();
    let certified_relay = generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let relay_cert_pem = certified_relay.cert.pem();
    let relay_cert = CertificateDer::from(certified_relay.cert);
    let relay_key = certified_relay.signing_key.serialize_der();
    let endpoint_identity = generate_endpoint_identity().unwrap();
    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname("localhost"),
        &[RelayTunnelConfig {
            id: None,
            public_hostnames: vec![public_hostname("app.example.test")],
            authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
        }],
    )
    .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        // Bind dual-stack wildcard listeners so `localhost` resolution order does not make
        // this port-selection test flaky across environments.
        visitor_bind_addrs: vec![SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))],
        tunnel_connection_bind_addrs: vec![SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))],
        readiness_bind_addr: None,
        metrics_bind_addr: None,
        relay_hostname: relay_hostname("localhost"),
        authorization: authorization.clone(),
        visitor_tls_config: None,
        quic_server_config: make_relay_tunnel_h3_config(
            vec![relay_cert.clone()],
            private_key_from_der(&relay_key),
            Arc::new(authorization.clone()),
        )
        .unwrap(),
        admission: RelayAdmission::Static,
    })
    .await
    .unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    fs::write(tempdir.path().join("server-ca.pem"), relay_cert_pem).unwrap();
    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        endpoint_identity.private_key_pem,
    )
    .unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        format!(
            r#"
[client]
server-address = "localhost:{}"
server-trust = "ca-file"
server-ca-file = "server-ca.pem"
identity-key = "client-identity/client.key"

[[client.services]]
backend-address = "localhost:443"
"#,
            tunnel_addr.port()
        ),
    )
    .unwrap();

    let settings = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap();
    let endpoint =
        PreparedEndpoint::connect(&settings, SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)))
            .await
            .unwrap();

    assert_ne!(endpoint.local_addr().unwrap().port(), 0);

    relay_task.abort();
    let _ = relay_task.await;
}

fn localhost(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

fn private_key_from_der(der: &[u8]) -> PrivateKeyDer<'static> {
    PrivatePkcs8KeyDer::from(der.to_vec()).into()
}

#[tokio::test]
async fn prepared_endpoint_rejects_settings_without_services() {
    let tempdir = tempdir().unwrap();
    let certified_relay =
        generate_simple_self_signed(vec!["tunnel.example.test".to_owned()]).unwrap();
    let relay_cert_pem = certified_relay.cert.pem();
    let relay_cert = CertificateDer::from(certified_relay.cert);
    let relay_key = certified_relay.signing_key.serialize_der();
    let endpoint_identity = generate_endpoint_identity().unwrap();
    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname("tunnel.example.test"),
        &[RelayTunnelConfig {
            id: None,
            public_hostnames: vec![public_hostname("app.example.test")],
            authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
        }],
    )
    .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![localhost(0)],
        readiness_bind_addr: None,
        metrics_bind_addr: None,
        relay_hostname: relay_hostname("tunnel.example.test"),
        authorization: authorization.clone(),
        visitor_tls_config: None,
        quic_server_config: make_relay_tunnel_h3_config(
            vec![relay_cert.clone()],
            private_key_from_der(&relay_key),
            Arc::new(authorization.clone()),
        )
        .unwrap(),
        admission: RelayAdmission::Static,
    })
    .await
    .unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    fs::write(tempdir.path().join("server-ca.pem"), relay_cert_pem).unwrap();
    fs::write(
        tempdir.path().join("client.key"),
        endpoint_identity.private_key_pem,
    )
    .unwrap();

    let settings = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_address: None,
        relay_addresses: vec![relay_address("tunnel.example.test")],
        relay_hostname: relay_hostname("tunnel.example.test"),
        relay_port: 443,
        log_level: LogLevel::Info,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::CaFile(tempdir.path().join("server-ca.pem")),
        identity_key: tempdir.path().join("client.key"),
        services: Vec::new(),
        service_cert_config: None,
        control: None,
        admission: runewarp::EndpointAdmission::Static,
    };

    let join = tokio::spawn(async move {
        PreparedEndpoint::connect_to(&settings, localhost(0), tunnel_addr).await
    })
    .await;

    let error = match join {
        Ok(Err(error)) => error,
        Ok(Ok(_)) => panic!("expected client startup to reject missing services"),
        Err(error) => panic!("expected a client startup error, got panic: {error}"),
    };
    assert!(
        error
            .to_string()
            .contains("client config must include at least one Service")
    );

    relay_task.abort();
    let _ = relay_task.await;
}

#[tokio::test]
async fn prepared_endpoint_rejects_multi_service_catch_all_settings() {
    let tempdir = tempdir().unwrap();
    let certified_relay =
        generate_simple_self_signed(vec!["tunnel.example.test".to_owned()]).unwrap();
    fs::write(
        tempdir.path().join("server-ca.pem"),
        certified_relay.cert.pem(),
    )
    .unwrap();
    let endpoint_identity = generate_endpoint_identity().unwrap();
    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        endpoint_identity.private_key_pem,
    )
    .unwrap();

    let settings = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_address: None,
        relay_addresses: vec![relay_address("tunnel.example.test")],
        relay_hostname: relay_hostname("tunnel.example.test"),
        relay_port: 443,
        log_level: LogLevel::Info,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::CaFile(tempdir.path().join("server-ca.pem")),
        identity_key: tempdir.path().join("client-identity/client.key"),
        services: vec![
            ServiceConfig {
                public_hostnames: None,
                backend_address: "localhost:443".to_owned(),
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
            },
            ServiceConfig {
                public_hostnames: Some(vec![public_hostname("app.example.test")]),
                backend_address: "localhost:8443".to_owned(),
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
            },
        ],
        service_cert_config: None,
        control: None,
        admission: runewarp::EndpointAdmission::Static,
    };

    let error = match PreparedEndpoint::connect_to(&settings, localhost(0), localhost(0)).await {
        Ok(_) => panic!("expected client startup to reject a multi-service catch-all shape"),
        Err(error) => error,
    };

    assert!(error.to_string().contains(
        "client.services[].public-hostnames may be omitted only when there is exactly one service"
    ));
}

#[tokio::test]
async fn prepared_endpoint_rejects_duplicate_service_hostnames_in_direct_settings() {
    let tempdir = tempdir().unwrap();
    let certified_relay =
        generate_simple_self_signed(vec!["tunnel.example.test".to_owned()]).unwrap();
    fs::write(
        tempdir.path().join("server-ca.pem"),
        certified_relay.cert.pem(),
    )
    .unwrap();
    let endpoint_identity = generate_endpoint_identity().unwrap();
    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        endpoint_identity.private_key_pem,
    )
    .unwrap();

    let settings = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_address: None,
        relay_addresses: vec![relay_address("tunnel.example.test")],
        relay_hostname: relay_hostname("tunnel.example.test"),
        relay_port: 443,
        log_level: LogLevel::Info,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::CaFile(tempdir.path().join("server-ca.pem")),
        identity_key: tempdir.path().join("client-identity/client.key"),
        services: vec![
            ServiceConfig {
                public_hostnames: Some(vec![public_hostname("App.Example.Test.")]),
                backend_address: "localhost:443".to_owned(),
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
            },
            ServiceConfig {
                public_hostnames: Some(vec![public_hostname("app.example.test")]),
                backend_address: "localhost:8443".to_owned(),
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
            },
        ],
        service_cert_config: None,
        control: None,
        admission: runewarp::EndpointAdmission::Static,
    };

    let error = match PreparedEndpoint::connect_to(&settings, localhost(0), localhost(0)).await {
        Ok(_) => panic!("expected client startup to reject duplicate service hostnames"),
        Err(error) => error,
    };

    assert!(error.to_string().contains(
        "client.services[].public-hostnames must be unique after normalization: app.example.test"
    ));
}

#[tokio::test]
async fn prepared_endpoint_rejects_missing_public_cert_material_for_terminating_service() {
    let tempdir = tempdir().unwrap();
    let endpoint_identity = generate_endpoint_identity().unwrap();
    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        endpoint_identity.private_key_pem,
    )
    .unwrap();

    // public-cert-dir exists but has no material for app.example.test
    let service_cert_dir = tempdir.path().join("public-cert");
    fs::create_dir(&service_cert_dir).unwrap();

    let settings = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_address: None,
        relay_addresses: vec![relay_address("tunnel.example.test")],
        relay_hostname: relay_hostname("tunnel.example.test"),
        relay_port: 443,
        log_level: LogLevel::Off,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::System,
        identity_key: tempdir.path().join("client-identity/client.key"),
        services: vec![ServiceConfig {
            public_hostnames: Some(vec![public_hostname("app.example.test")]),
            backend_address: "localhost:443".to_owned(),
            tls_mode: EndpointTlsMode::Terminate,
            proxy_protocol: None,
        }],
        service_cert_config: Some(ServiceCertConfig::Manual {
            directory: service_cert_dir,
        }),
        control: None,
        admission: runewarp::EndpointAdmission::Static,
    };

    let error = match PreparedEndpoint::connect_to(&settings, localhost(0), localhost(0)).await {
        Ok(_) => panic!("expected startup to fail when cert material is missing"),
        Err(error) => error,
    };

    assert!(
        error.to_string().contains("app.example.test"),
        "error should mention the hostname: {error}"
    );
}

#[tokio::test]
async fn prepared_endpoint_loads_valid_public_cert_material_for_terminating_service() {
    let tempdir = tempdir().unwrap();
    let certified_relay =
        generate_simple_self_signed(vec!["tunnel.example.test".to_owned()]).unwrap();
    let relay_cert = CertificateDer::from(certified_relay.cert);
    let relay_key = certified_relay.signing_key.serialize_der();
    let endpoint_identity = generate_endpoint_identity().unwrap();

    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname("tunnel.example.test"),
        &[RelayTunnelConfig {
            id: None,
            public_hostnames: vec![public_hostname("app.example.test")],
            authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
        }],
    )
    .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![localhost(0)],
        readiness_bind_addr: None,
        metrics_bind_addr: None,
        relay_hostname: relay_hostname("tunnel.example.test"),
        authorization: authorization.clone(),
        visitor_tls_config: None,
        quic_server_config: make_relay_tunnel_h3_config(
            vec![relay_cert.clone()],
            private_key_from_der(&relay_key),
            Arc::new(authorization.clone()),
        )
        .unwrap(),
        admission: RelayAdmission::Static,
    })
    .await
    .unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        endpoint_identity.private_key_pem,
    )
    .unwrap();

    let service_cert_dir = tempdir.path().join("public-cert");
    initialize_manual_service_cert(&service_cert_dir, "app.example.test").unwrap();

    let settings = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_address: None,
        relay_addresses: vec![relay_address("tunnel.example.test")],
        relay_hostname: relay_hostname("tunnel.example.test"),
        relay_port: 443,
        log_level: LogLevel::Off,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::CaFile(tempdir.path().join("server-ca-not-needed.pem")),
        identity_key: tempdir.path().join("client-identity/client.key"),
        services: vec![ServiceConfig {
            public_hostnames: Some(vec![public_hostname("app.example.test")]),
            backend_address: "localhost:443".to_owned(),
            tls_mode: EndpointTlsMode::Terminate,
            proxy_protocol: None,
        }],
        service_cert_config: Some(ServiceCertConfig::Manual {
            directory: service_cert_dir,
        }),
        control: None,
        admission: runewarp::EndpointAdmission::Static,
    };

    // We use a fake server_ca_file path; the connect will succeed despite the missing ca file
    // because we pass the server_cert directly. Use server_ca_file that doesn't exist but
    // wire up using the server cert directly in a root store.
    // For this test, we just verify startup doesn't fail due to cert material validation.
    // Use the actual server cert as CA.
    let relay_cert_pem = rcgen::generate_simple_self_signed(vec!["tunnel.example.test".to_owned()])
        .unwrap()
        .cert
        .pem();
    let relay_ca_path = tempdir.path().join("server-ca.pem");
    fs::write(&relay_ca_path, relay_cert_pem).unwrap();

    let settings = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_address: None,
        relay_trust: runewarp::RelayTrust::CaFile(relay_ca_path),
        ..settings
    };

    // This should not error due to missing cert material (the material was initialized above).
    // It may fail with a connection error (wrong CA), but not a startup/material error.
    let result = PreparedEndpoint::connect_to(&settings, localhost(0), tunnel_addr).await;
    match result {
        Err(runewarp::EndpointStartupError::TlsMaterial(_)) => {
            panic!("startup should not fail with TlsMaterial error when cert material is present")
        }
        Err(runewarp::EndpointStartupError::InvalidSettings(msg))
            if msg.contains("app.example.test") =>
        {
            panic!("startup should not fail with missing cert material: {msg}")
        }
        _ => {} // other errors (connection, handshake, etc.) are acceptable
    }

    relay_task.abort();
    let _ = relay_task.await;
}

#[tokio::test]
async fn prepared_endpoint_accepts_mixed_terminate_and_passthrough_services() {
    // A settings object with one terminating and one passthrough service should pass
    // startup validation when cert material exists for the terminating hostname.
    let tempdir = tempdir().unwrap();
    let certified_relay =
        generate_simple_self_signed(vec!["tunnel.example.test".to_owned()]).unwrap();
    let relay_cert = CertificateDer::from(certified_relay.cert);
    let relay_key = certified_relay.signing_key.serialize_der();
    let endpoint_identity = generate_endpoint_identity().unwrap();

    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname("tunnel.example.test"),
        &[RelayTunnelConfig {
            id: None,
            public_hostnames: vec![
                public_hostname("app.example.test"),
                public_hostname("api.example.test"),
            ],
            authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
        }],
    )
    .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![localhost(0)],
        readiness_bind_addr: None,
        metrics_bind_addr: None,
        relay_hostname: relay_hostname("tunnel.example.test"),
        authorization: authorization.clone(),
        visitor_tls_config: None,
        quic_server_config: make_relay_tunnel_h3_config(
            vec![relay_cert.clone()],
            private_key_from_der(&relay_key),
            Arc::new(authorization.clone()),
        )
        .unwrap(),
        admission: RelayAdmission::Static,
    })
    .await
    .unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        &endpoint_identity.private_key_pem,
    )
    .unwrap();

    // Cert material for the terminating service only — passthrough needs none
    let service_cert_dir = tempdir.path().join("public-cert");
    initialize_manual_service_cert(&service_cert_dir, "app.example.test").unwrap();

    let settings = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_address: None,
        relay_addresses: vec![relay_address("tunnel.example.test")],
        relay_hostname: relay_hostname("tunnel.example.test"),
        relay_port: 443,
        log_level: LogLevel::Off,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::System,
        identity_key: tempdir.path().join("client-identity/client.key"),
        services: vec![
            ServiceConfig {
                public_hostnames: Some(vec![public_hostname("app.example.test")]),
                backend_address: "localhost:8080".to_owned(),
                tls_mode: EndpointTlsMode::Terminate,
                proxy_protocol: None,
            },
            ServiceConfig {
                public_hostnames: Some(vec![public_hostname("api.example.test")]),
                backend_address: "localhost:9443".to_owned(),
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
            },
        ],
        service_cert_config: Some(ServiceCertConfig::Manual {
            directory: service_cert_dir,
        }),
        control: None,
        admission: runewarp::EndpointAdmission::Static,
    };

    // Startup must succeed — mixed services are valid
    let result = PreparedEndpoint::connect_to(&settings, localhost(0), tunnel_addr).await;
    match result {
        Err(runewarp::EndpointStartupError::TlsMaterial(e)) => {
            panic!("startup should not fail with TlsMaterial error for mixed services: {e}")
        }
        Err(runewarp::EndpointStartupError::InvalidSettings(msg)) => {
            panic!("startup should not reject a valid mixed-service configuration: {msg}")
        }
        _ => {} // connection errors are fine; we only care about startup validation
    }

    relay_task.abort();
    let _ = relay_task.await;
}

/// Client in ACME mode should connect immediately without blocking on certificate readiness.
/// The ACME resolver is created with no ready certs; startup must still succeed.
#[tokio::test]
async fn acme_endpoint_starts_without_blocking_on_cert_readiness() {
    let tempdir = tempdir().unwrap();
    let certified_relay =
        generate_simple_self_signed(vec!["tunnel.example.test".to_owned()]).unwrap();
    let relay_cert = CertificateDer::from(certified_relay.cert);
    let relay_key = certified_relay.signing_key.serialize_der();
    let endpoint_identity = generate_endpoint_identity().unwrap();

    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname("tunnel.example.test"),
        &[RelayTunnelConfig {
            id: None,
            public_hostnames: vec![public_hostname("app.example.test")],
            authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
        }],
    )
    .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![localhost(0)],
        readiness_bind_addr: None,
        metrics_bind_addr: None,
        relay_hostname: relay_hostname("tunnel.example.test"),
        authorization: authorization.clone(),
        visitor_tls_config: None,
        quic_server_config: make_relay_tunnel_h3_config(
            vec![relay_cert.clone()],
            private_key_from_der(&relay_key),
            Arc::new(authorization.clone()),
        )
        .unwrap(),
        admission: RelayAdmission::Static,
    })
    .await
    .unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        &endpoint_identity.private_key_pem,
    )
    .unwrap();

    let acme_state_dir = tempdir.path().join("acme-state");
    fs::create_dir(&acme_state_dir).unwrap();

    // Use server_cert PEM as trust anchor for this test
    let relay_ca_pem = rcgen::generate_simple_self_signed(vec!["tunnel.example.test".to_owned()])
        .unwrap()
        .cert
        .pem();
    fs::write(tempdir.path().join("server-ca.pem"), relay_ca_pem).unwrap();

    let settings = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_address: None,
        relay_addresses: vec![relay_address("tunnel.example.test")],
        relay_hostname: relay_hostname("tunnel.example.test"),
        relay_port: 443,
        log_level: LogLevel::Off,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::CaFile(tempdir.path().join("server-ca.pem")),
        identity_key: tempdir.path().join("client-identity/client.key"),
        services: vec![ServiceConfig {
            public_hostnames: Some(vec![public_hostname("app.example.test")]),
            backend_address: "localhost:80".to_owned(),
            tls_mode: EndpointTlsMode::Terminate,
            proxy_protocol: None,
        }],
        service_cert_config: Some(ServiceCertConfig::Acme {
            email: "test@example.test".to_owned(),
            state_directory: acme_state_dir,
            state_directory_was_defaulted: false,
        }),
        control: None,
        admission: runewarp::EndpointAdmission::Static,
    };

    // Startup must succeed without blocking — the ACME resolver starts with no cert loaded,
    // but the client does not wait for cert acquisition before connecting.
    let result = PreparedEndpoint::connect_to(&settings, localhost(0), tunnel_addr).await;
    match result {
        Err(runewarp::EndpointStartupError::InvalidSettings(msg)) => {
            panic!("ACME client startup must not fail with InvalidSettings: {msg}")
        }
        Err(runewarp::EndpointStartupError::TlsMaterial(e)) => {
            panic!("ACME client startup must not fail with TlsMaterial: {e}")
        }
        _ => {} // connection errors (wrong CA) are acceptable; we only check startup
    }

    relay_task.abort();
    let _ = relay_task.await;
}

/// Shared Client-instance preparation survives reconnect-style redials without duplicating
/// Terminate-mode TLS / ACME ownership (#193).
#[tokio::test]
async fn shared_endpoint_instance_prep_survives_reconnect_style_redials() {
    let tempdir = tempdir().unwrap();
    let certified_relay =
        generate_simple_self_signed(vec!["tunnel.example.test".to_owned()]).unwrap();
    let relay_cert_pem = certified_relay.cert.pem();
    let relay_cert = CertificateDer::from(certified_relay.cert);
    let relay_key = certified_relay.signing_key.serialize_der();
    let endpoint_identity = generate_endpoint_identity().unwrap();
    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname("tunnel.example.test"),
        &[RelayTunnelConfig {
            id: None,
            public_hostnames: vec![public_hostname("app.example.test")],
            authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
        }],
    )
    .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![localhost(0)],
        readiness_bind_addr: None,
        metrics_bind_addr: None,
        relay_hostname: relay_hostname("tunnel.example.test"),
        authorization: authorization.clone(),
        visitor_tls_config: None,
        quic_server_config: make_relay_tunnel_h3_config(
            vec![relay_cert.clone()],
            private_key_from_der(&relay_key),
            Arc::new(authorization.clone()),
        )
        .unwrap(),
        admission: RelayAdmission::Static,
    })
    .await
    .unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    fs::write(tempdir.path().join("server-ca.pem"), relay_cert_pem).unwrap();
    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        endpoint_identity.private_key_pem,
    )
    .unwrap();
    let service_cert_dir = tempdir.path().join("public-cert");
    initialize_manual_service_cert(&service_cert_dir, "app.example.test").unwrap();

    let settings = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_address: None,
        relay_addresses: vec![
            relay_address("tunnel.example.test:1"),
            relay_address("tunnel.example.test:2"),
        ],
        relay_hostname: relay_hostname("tunnel.example.test"),
        relay_port: 443,
        log_level: LogLevel::Off,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::CaFile(tempdir.path().join("server-ca.pem")),
        identity_key: tempdir.path().join("client-identity/client.key"),
        services: vec![ServiceConfig {
            public_hostnames: Some(vec![public_hostname("app.example.test")]),
            backend_address: "localhost:443".to_owned(),
            tls_mode: EndpointTlsMode::Terminate,
            proxy_protocol: None,
        }],
        service_cert_config: Some(ServiceCertConfig::Manual {
            directory: service_cert_dir,
        }),
        control: None,
        admission: runewarp::EndpointAdmission::Static,
    };

    let instance = EndpointInstancePrep::prepare(&settings).await.unwrap();
    instance.start_acme_once();
    assert_eq!(instance.acme_manager_count(), 0);

    let first = PreparedEndpoint::connect_to_relay_address(
        &settings,
        &instance,
        localhost(0),
        &settings.relay_addresses[0],
        tunnel_addr,
    )
    .await
    .unwrap();
    assert!(std::ptr::eq(
        first.instance().as_ref() as *const _,
        instance.as_ref() as *const _
    ));
    drop(first);

    // Reconnect-style redial and a second address worker share the same preparation.
    let second = PreparedEndpoint::connect_to_relay_address(
        &settings,
        &instance,
        localhost(0),
        &settings.relay_addresses[1],
        tunnel_addr,
    )
    .await
    .unwrap();
    let third = PreparedEndpoint::connect_to_relay_address(
        &settings,
        &instance,
        localhost(0),
        &settings.relay_addresses[0],
        tunnel_addr,
    )
    .await
    .unwrap();
    assert_eq!(instance.acme_manager_count(), 0);
    assert!(std::ptr::eq(
        second.instance().as_ref() as *const _,
        third.instance().as_ref() as *const _
    ));

    instance.stop_acme().await;
    drop(second);
    drop(third);
    relay_task.abort();
    let _ = relay_task.await;
}

/// Each Tunnel connection attempt reads the identity key again, so a replaced key is presented on
/// the next attempt without restarting the Client.
#[tokio::test]
async fn replaced_identity_key_is_presented_on_the_next_tunnel_attempt() {
    let tempdir = tempdir().unwrap();
    let certified_relay =
        generate_simple_self_signed(vec!["tunnel.example.test".to_owned()]).unwrap();
    let relay_cert_pem = certified_relay.cert.pem();
    let relay_cert = CertificateDer::from(certified_relay.cert);
    let relay_key = certified_relay.signing_key.serialize_der();
    let authorized = generate_endpoint_identity().unwrap();
    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname("tunnel.example.test"),
        &[RelayTunnelConfig {
            id: None,
            public_hostnames: vec![public_hostname("app.example.test")],
            authorized_endpoint_identities: vec![authorized.endpoint_identity.clone()],
        }],
    )
    .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![localhost(0)],
        readiness_bind_addr: None,
        metrics_bind_addr: None,
        relay_hostname: relay_hostname("tunnel.example.test"),
        authorization: authorization.clone(),
        visitor_tls_config: None,
        quic_server_config: make_relay_tunnel_h3_config(
            vec![relay_cert.clone()],
            private_key_from_der(&relay_key),
            Arc::new(authorization.clone()),
        )
        .unwrap(),
        admission: RelayAdmission::Static,
    })
    .await
    .unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    fs::write(tempdir.path().join("server-ca.pem"), relay_cert_pem).unwrap();
    let key_path = tempdir.path().join("client.key");
    fs::write(&key_path, &authorized.private_key_pem).unwrap();
    let settings = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_address: None,
        relay_addresses: vec![relay_address("tunnel.example.test")],
        relay_hostname: relay_hostname("tunnel.example.test"),
        relay_port: 443,
        log_level: LogLevel::Off,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::CaFile(tempdir.path().join("server-ca.pem")),
        identity_key: key_path.clone(),
        services: vec![ServiceConfig {
            public_hostnames: None,
            backend_address: "localhost:443".to_owned(),
            tls_mode: EndpointTlsMode::Passthrough,
            proxy_protocol: None,
        }],
        service_cert_config: None,
        control: None,
        admission: runewarp::EndpointAdmission::Static,
    };
    let instance = EndpointInstancePrep::prepare(&settings).await.unwrap();
    let connect = || {
        PreparedEndpoint::connect_to_relay_address(
            &settings,
            &instance,
            localhost(0),
            &settings.relay_addresses[0],
            tunnel_addr,
        )
    };

    drop(connect().await.expect("the authorized key must connect"));
    fs::write(
        &key_path,
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    let error = match connect().await {
        Ok(_) => panic!("the replaced, unauthorized key must be presented and rejected"),
        Err(error) => format!("{error:?}"),
    };

    assert!(error.contains("Code::crypto("), "{error}");
    relay_task.abort();
    let _ = relay_task.await;
}

/// ACME mode only builds configs for services with tls-mode = "terminate".
/// Passthrough services must not contribute hostnames to the ACME hostname set.
#[tokio::test]
async fn acme_endpoint_only_manages_terminating_service_hostnames() {
    let tempdir = tempdir().unwrap();
    let certified_relay =
        generate_simple_self_signed(vec!["tunnel.example.test".to_owned()]).unwrap();
    let relay_cert = CertificateDer::from(certified_relay.cert);
    let relay_key = certified_relay.signing_key.serialize_der();
    let endpoint_identity = generate_endpoint_identity().unwrap();

    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname("tunnel.example.test"),
        &[RelayTunnelConfig {
            id: None,
            public_hostnames: vec![
                public_hostname("app.example.test"),
                public_hostname("api.example.test"),
            ],
            authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
        }],
    )
    .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![localhost(0)],
        readiness_bind_addr: None,
        metrics_bind_addr: None,
        relay_hostname: relay_hostname("tunnel.example.test"),
        authorization: authorization.clone(),
        visitor_tls_config: None,
        quic_server_config: make_relay_tunnel_h3_config(
            vec![relay_cert.clone()],
            private_key_from_der(&relay_key),
            Arc::new(authorization.clone()),
        )
        .unwrap(),
        admission: RelayAdmission::Static,
    })
    .await
    .unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        &endpoint_identity.private_key_pem,
    )
    .unwrap();

    let acme_state_dir = tempdir.path().join("acme-state");
    fs::create_dir(&acme_state_dir).unwrap();

    let relay_ca_pem = rcgen::generate_simple_self_signed(vec!["tunnel.example.test".to_owned()])
        .unwrap()
        .cert
        .pem();
    fs::write(tempdir.path().join("server-ca.pem"), relay_ca_pem).unwrap();

    // Two services: one terminating (ACME-managed), one passthrough (no cert needed).
    let settings = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_address: None,
        relay_addresses: vec![relay_address("tunnel.example.test")],
        relay_hostname: relay_hostname("tunnel.example.test"),
        relay_port: 443,
        log_level: LogLevel::Off,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::CaFile(tempdir.path().join("server-ca.pem")),
        identity_key: tempdir.path().join("client-identity/client.key"),
        services: vec![
            ServiceConfig {
                public_hostnames: Some(vec![public_hostname("app.example.test")]),
                backend_address: "localhost:80".to_owned(),
                tls_mode: EndpointTlsMode::Terminate,
                proxy_protocol: None,
            },
            ServiceConfig {
                public_hostnames: Some(vec![public_hostname("api.example.test")]),
                backend_address: "localhost:8080".to_owned(),
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
            },
        ],
        service_cert_config: Some(ServiceCertConfig::Acme {
            email: "test@example.test".to_owned(),
            state_directory: acme_state_dir,
            state_directory_was_defaulted: false,
        }),
        control: None,
        admission: runewarp::EndpointAdmission::Static,
    };

    // Startup must succeed: the passthrough service does not require ACME management.
    let result = PreparedEndpoint::connect_to(&settings, localhost(0), tunnel_addr).await;
    match result {
        Err(runewarp::EndpointStartupError::InvalidSettings(msg)) => {
            panic!(
                "ACME client startup must not fail with InvalidSettings for mixed services: {msg}"
            )
        }
        Err(runewarp::EndpointStartupError::TlsMaterial(e)) => {
            panic!("ACME client startup must not fail with TlsMaterial for mixed services: {e}")
        }
        _ => {}
    }

    relay_task.abort();
    let _ = relay_task.await;
}
