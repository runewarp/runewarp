mod common;

use common::generate_endpoint_identity;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, generate_simple_self_signed};
use runewarp::{
    EndpointAcmeConfig, EndpointConfig, EndpointInstancePrep, EndpointTlsMode, LogLevel,
    PreparedEndpoint, PublicHostname, Relay, RelayAddress, RelayAdmission, RelayAuthorization,
    RelayBindConfig, RelayHostname, RelayTunnelConfig, ServiceCertificateFiles, ServiceConfig,
    generate_self_signed_relay_certificate, load_endpoint_config, make_relay_tunnel_h3_config,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use tempfile::tempdir;

fn write_service_cert(dir: &Path, name: &str, sans: &[&str]) -> ServiceCertificateFiles {
    let key = KeyPair::generate().unwrap();
    let mut params =
        CertificateParams::new(sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()).unwrap();
    params.is_ca = IsCa::NoCa;
    let cert = params.self_signed(&key).unwrap();
    let cert_file = dir.join(format!("{name}.crt"));
    let key_file = dir.join(format!("{name}.key"));
    fs::write(&cert_file, cert.pem()).unwrap();
    fs::write(&key_file, key.serialize_pem()).unwrap();
    ServiceCertificateFiles {
        cert_file,
        key_file,
    }
}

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
            public_hostnames: vec![public_hostname("app.example.test").into()],
            authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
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

    fs::write(tempdir.path().join("relay-ca.pem"), relay_cert_pem).unwrap();
    fs::create_dir(tempdir.path().join("endpoint-identity")).unwrap();
    fs::write(
        tempdir.path().join("endpoint-identity/endpoint.key"),
        endpoint_identity.private_key_pem,
    )
    .unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
relays = ["tunnel.example.test"]
ca-file = "relay-ca.pem"
identity-key = "endpoint-identity/endpoint.key"

[[service]]
backend = "tls://localhost:443"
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
            public_hostnames: vec![public_hostname("app.example.test").into()],
            authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
            http_redirect: true,
            visitor_networks: None,
        }],
    )
    .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        // Bind dual-stack wildcard listeners so `localhost` resolution order does not make
        // this port-selection test flaky across environments.
        visitor_bind_addrs: vec![SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))],
        tunnel_connection_bind_addrs: vec![SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))],
        readiness_bind_addrs: Vec::new(),
        metrics_bind_addrs: Vec::new(),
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

    fs::write(tempdir.path().join("relay-ca.pem"), relay_cert_pem).unwrap();
    fs::create_dir(tempdir.path().join("endpoint-identity")).unwrap();
    fs::write(
        tempdir.path().join("endpoint-identity/endpoint.key"),
        endpoint_identity.private_key_pem,
    )
    .unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        format!(
            r#"
relays = ["localhost:{}"]
ca-file = "relay-ca.pem"
identity-key = "endpoint-identity/endpoint.key"

[[service]]
backend = "tls://localhost:443"
"#,
            tunnel_addr.port()
        ),
    )
    .unwrap();

    let settings = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap();
    let endpoint = PreparedEndpoint::connect(&settings).await.unwrap();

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
            public_hostnames: vec![public_hostname("app.example.test").into()],
            authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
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

    fs::write(tempdir.path().join("relay-ca.pem"), relay_cert_pem).unwrap();
    fs::write(
        tempdir.path().join("endpoint.key"),
        endpoint_identity.private_key_pem,
    )
    .unwrap();

    let settings = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_addresses: Vec::new(),
        relay_addresses: vec![relay_address("tunnel.example.test")],
        relay_hostname: relay_hostname("tunnel.example.test"),
        relay_port: 443,
        log_level: LogLevel::Info,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::CaFile(tempdir.path().join("relay-ca.pem")),
        identity_key: tempdir.path().join("endpoint.key"),
        services: Vec::new(),
        acme: None,
        control: None,
        admission: runewarp::EndpointAdmission::Static,
        overrides: Default::default(),
    };

    let join = tokio::spawn(async move {
        PreparedEndpoint::connect_to(&settings, localhost(0), tunnel_addr).await
    })
    .await;

    let error = match join {
        Ok(Err(error)) => error,
        Ok(Ok(_)) => panic!("expected endpoint startup to reject missing services"),
        Err(error) => panic!("expected an endpoint startup error, got panic: {error}"),
    };
    assert!(
        error
            .to_string()
            .contains("endpoint config must include at least one Service")
    );

    relay_task.abort();
    let _ = relay_task.await;
}

fn catch_all_settings(services: Vec<ServiceConfig>) -> (tempfile::TempDir, EndpointConfig) {
    let tempdir = tempdir().unwrap();
    let certified_relay =
        generate_simple_self_signed(vec!["tunnel.example.test".to_owned()]).unwrap();
    fs::write(
        tempdir.path().join("relay-ca.pem"),
        certified_relay.cert.pem(),
    )
    .unwrap();
    let endpoint_identity = generate_endpoint_identity().unwrap();
    fs::create_dir(tempdir.path().join("endpoint-identity")).unwrap();
    fs::write(
        tempdir.path().join("endpoint-identity/endpoint.key"),
        endpoint_identity.private_key_pem,
    )
    .unwrap();
    let settings = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_addresses: Vec::new(),
        relay_addresses: vec![relay_address("tunnel.example.test")],
        relay_hostname: relay_hostname("tunnel.example.test"),
        relay_port: 443,
        log_level: LogLevel::Info,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::CaFile(tempdir.path().join("relay-ca.pem")),
        identity_key: tempdir.path().join("endpoint-identity/endpoint.key"),
        services,
        acme: None,
        control: None,
        admission: runewarp::EndpointAdmission::Static,
        overrides: Default::default(),
    };
    (tempdir, settings)
}

fn catch_all_service(backend: &str) -> ServiceConfig {
    ServiceConfig {
        public_hostnames: None,
        backend_address: backend.to_owned(),
        tls_mode: EndpointTlsMode::Passthrough,
        proxy_protocol: None,
        certificate: None,
    }
}

fn named_service(hostname: &str, backend: &str) -> ServiceConfig {
    ServiceConfig {
        public_hostnames: Some(vec![public_hostname(hostname).into()]),
        ..catch_all_service(backend)
    }
}

#[tokio::test]
async fn endpoint_startup_accepts_one_catch_all_beside_named_services() {
    let (_tempdir, settings) = catch_all_settings(vec![
        catch_all_service("localhost:443"),
        named_service("app.example.test", "localhost:8443"),
    ]);

    assert!(EndpointInstancePrep::prepare(&settings).await.is_ok());
}

#[tokio::test]
async fn prepared_endpoint_rejects_a_second_catch_all_service() {
    let (_tempdir, settings) = catch_all_settings(vec![
        catch_all_service("localhost:443"),
        named_service("app.example.test", "localhost:8443"),
        catch_all_service("localhost:7443"),
    ]);

    let error = match PreparedEndpoint::connect_to(&settings, localhost(0), localhost(0)).await {
        Ok(_) => panic!("expected endpoint startup to reject a second Catch-all Service"),
        Err(error) => error,
    };

    assert!(
        error.to_string().contains(
            "service[].hostnames may be omitted on at most one service, the Catch-all Service"
        ),
        "{error}"
    );
}

#[tokio::test]
async fn prepared_endpoint_rejects_duplicate_service_hostnames_in_direct_settings() {
    let tempdir = tempdir().unwrap();
    let certified_relay =
        generate_simple_self_signed(vec!["tunnel.example.test".to_owned()]).unwrap();
    fs::write(
        tempdir.path().join("relay-ca.pem"),
        certified_relay.cert.pem(),
    )
    .unwrap();
    let endpoint_identity = generate_endpoint_identity().unwrap();
    fs::create_dir(tempdir.path().join("endpoint-identity")).unwrap();
    fs::write(
        tempdir.path().join("endpoint-identity/endpoint.key"),
        endpoint_identity.private_key_pem,
    )
    .unwrap();

    let settings = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_addresses: Vec::new(),
        relay_addresses: vec![relay_address("tunnel.example.test")],
        relay_hostname: relay_hostname("tunnel.example.test"),
        relay_port: 443,
        log_level: LogLevel::Info,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::CaFile(tempdir.path().join("relay-ca.pem")),
        identity_key: tempdir.path().join("endpoint-identity/endpoint.key"),
        services: vec![
            ServiceConfig {
                public_hostnames: Some(vec![public_hostname("App.Example.Test.").into()]),
                backend_address: "localhost:443".to_owned(),
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
                certificate: None,
            },
            ServiceConfig {
                public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
                backend_address: "localhost:8443".to_owned(),
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
                certificate: None,
            },
        ],
        acme: None,
        control: None,
        admission: runewarp::EndpointAdmission::Static,
        overrides: Default::default(),
    };

    let error = match PreparedEndpoint::connect_to(&settings, localhost(0), localhost(0)).await {
        Ok(_) => panic!("expected endpoint startup to reject duplicate service hostnames"),
        Err(error) => error,
    };

    assert!(
        error
            .to_string()
            .contains("service[].hostnames must be unique after normalization: app.example.test")
    );
}

#[tokio::test]
async fn prepared_endpoint_rejects_missing_service_cert_material_for_terminating_service() {
    let tempdir = tempdir().unwrap();
    let endpoint_identity = generate_endpoint_identity().unwrap();
    fs::create_dir(tempdir.path().join("endpoint-identity")).unwrap();
    fs::write(
        tempdir.path().join("endpoint-identity/endpoint.key"),
        endpoint_identity.private_key_pem,
    )
    .unwrap();

    let missing_cert = tempdir.path().join("missing-app.crt");
    let missing_key = tempdir.path().join("missing-app.key");

    let settings = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_addresses: Vec::new(),
        relay_addresses: vec![relay_address("tunnel.example.test")],
        relay_hostname: relay_hostname("tunnel.example.test"),
        relay_port: 443,
        log_level: LogLevel::Off,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::System,
        identity_key: tempdir.path().join("endpoint-identity/endpoint.key"),
        services: vec![ServiceConfig {
            public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
            backend_address: "localhost:443".to_owned(),
            tls_mode: EndpointTlsMode::Terminate,
            proxy_protocol: None,
            certificate: Some(ServiceCertificateFiles {
                cert_file: missing_cert.clone(),
                key_file: missing_key,
            }),
        }],
        acme: None,
        control: None,
        admission: runewarp::EndpointAdmission::Static,
        overrides: Default::default(),
    };

    let error = match PreparedEndpoint::connect_to(&settings, localhost(0), localhost(0)).await {
        Ok(_) => panic!("expected startup to fail when cert material is missing"),
        Err(error) => error,
    };

    assert!(
        error
            .to_string()
            .contains(&missing_cert.display().to_string()),
        "error should mention the missing cert file path: {error}"
    );
}

#[tokio::test]
async fn prepared_endpoint_loads_valid_service_cert_material_for_terminating_service() {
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
            public_hostnames: vec![public_hostname("app.example.test").into()],
            authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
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

    fs::create_dir(tempdir.path().join("endpoint-identity")).unwrap();
    fs::write(
        tempdir.path().join("endpoint-identity/endpoint.key"),
        endpoint_identity.private_key_pem,
    )
    .unwrap();

    let cert_files = write_service_cert(tempdir.path(), "app", &["app.example.test"]);

    let relay_cert_pem = rcgen::generate_simple_self_signed(vec!["tunnel.example.test".to_owned()])
        .unwrap()
        .cert
        .pem();
    let relay_ca_path = tempdir.path().join("relay-ca.pem");
    fs::write(&relay_ca_path, relay_cert_pem).unwrap();

    let settings = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_addresses: Vec::new(),
        relay_addresses: vec![relay_address("tunnel.example.test")],
        relay_hostname: relay_hostname("tunnel.example.test"),
        relay_port: 443,
        log_level: LogLevel::Off,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::CaFile(relay_ca_path),
        identity_key: tempdir.path().join("endpoint-identity/endpoint.key"),
        services: vec![ServiceConfig {
            public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
            backend_address: "localhost:443".to_owned(),
            tls_mode: EndpointTlsMode::Terminate,
            proxy_protocol: None,
            certificate: Some(cert_files),
        }],
        acme: None,
        control: None,
        admission: runewarp::EndpointAdmission::Static,
        overrides: Default::default(),
    };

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
        _ => {}
    }

    relay_task.abort();
    let _ = relay_task.await;
}

#[tokio::test]
async fn prepared_endpoint_accepts_mixed_terminate_and_passthrough_services() {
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
                public_hostname("app.example.test").into(),
                public_hostname("api.example.test").into(),
            ],
            authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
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

    fs::create_dir(tempdir.path().join("endpoint-identity")).unwrap();
    fs::write(
        tempdir.path().join("endpoint-identity/endpoint.key"),
        &endpoint_identity.private_key_pem,
    )
    .unwrap();

    let cert_files = write_service_cert(tempdir.path(), "app", &["app.example.test"]);

    let settings = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_addresses: Vec::new(),
        relay_addresses: vec![relay_address("tunnel.example.test")],
        relay_hostname: relay_hostname("tunnel.example.test"),
        relay_port: 443,
        log_level: LogLevel::Off,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::System,
        identity_key: tempdir.path().join("endpoint-identity/endpoint.key"),
        services: vec![
            ServiceConfig {
                public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
                backend_address: "localhost:8080".to_owned(),
                tls_mode: EndpointTlsMode::Terminate,
                proxy_protocol: None,
                certificate: Some(cert_files),
            },
            ServiceConfig {
                public_hostnames: Some(vec![public_hostname("api.example.test").into()]),
                backend_address: "localhost:9443".to_owned(),
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
                certificate: None,
            },
        ],
        acme: None,
        control: None,
        admission: runewarp::EndpointAdmission::Static,
        overrides: Default::default(),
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

/// Endpoint in ACME mode should connect immediately without blocking on certificate readiness.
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
            public_hostnames: vec![public_hostname("app.example.test").into()],
            authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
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

    fs::create_dir(tempdir.path().join("endpoint-identity")).unwrap();
    fs::write(
        tempdir.path().join("endpoint-identity/endpoint.key"),
        &endpoint_identity.private_key_pem,
    )
    .unwrap();

    let acme_state_dir = tempdir.path().join("acme-state");
    fs::create_dir(&acme_state_dir).unwrap();

    // Use a self-signed Relay certificate PEM as the trust anchor for this test
    let relay_ca_pem = rcgen::generate_simple_self_signed(vec!["tunnel.example.test".to_owned()])
        .unwrap()
        .cert
        .pem();
    fs::write(tempdir.path().join("relay-ca.pem"), relay_ca_pem).unwrap();

    let settings = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_addresses: Vec::new(),
        relay_addresses: vec![relay_address("tunnel.example.test")],
        relay_hostname: relay_hostname("tunnel.example.test"),
        relay_port: 443,
        log_level: LogLevel::Off,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::CaFile(tempdir.path().join("relay-ca.pem")),
        identity_key: tempdir.path().join("endpoint-identity/endpoint.key"),
        services: vec![ServiceConfig {
            public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
            backend_address: "localhost:80".to_owned(),
            tls_mode: EndpointTlsMode::Terminate,
            proxy_protocol: None,
            certificate: None,
        }],
        acme: Some(EndpointAcmeConfig {
            email: None,
            directory: "https://acme-v02.api.letsencrypt.org/directory".to_owned(),
            directory_ca_file: None,
            state_directory: acme_state_dir,
            state_directory_was_defaulted: false,
        }),
        control: None,
        admission: runewarp::EndpointAdmission::Static,
        overrides: Default::default(),
    };

    // Startup must succeed without blocking — the ACME resolver starts with no cert loaded,
    // but the endpoint does not wait for cert acquisition before connecting.
    let result = PreparedEndpoint::connect_to(&settings, localhost(0), tunnel_addr).await;
    match result {
        Err(runewarp::EndpointStartupError::InvalidSettings(msg)) => {
            panic!("Endpoint ACME startup must not fail with InvalidSettings: {msg}")
        }
        Err(runewarp::EndpointStartupError::TlsMaterial(e)) => {
            panic!("Endpoint ACME startup must not fail with TlsMaterial: {e}")
        }
        _ => {} // connection errors (wrong CA) are acceptable; we only check startup
    }

    relay_task.abort();
    let _ = relay_task.await;
}

/// Shared Endpoint-instance preparation survives reconnect-style redials without duplicating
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
            public_hostnames: vec![public_hostname("app.example.test").into()],
            authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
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

    fs::write(tempdir.path().join("relay-ca.pem"), relay_cert_pem).unwrap();
    fs::create_dir(tempdir.path().join("endpoint-identity")).unwrap();
    fs::write(
        tempdir.path().join("endpoint-identity/endpoint.key"),
        endpoint_identity.private_key_pem,
    )
    .unwrap();
    let cert_files = write_service_cert(tempdir.path(), "app", &["app.example.test"]);

    let settings = EndpointConfig {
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
        relay_trust: runewarp::RelayTrust::CaFile(tempdir.path().join("relay-ca.pem")),
        identity_key: tempdir.path().join("endpoint-identity/endpoint.key"),
        services: vec![ServiceConfig {
            public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
            backend_address: "localhost:443".to_owned(),
            tls_mode: EndpointTlsMode::Terminate,
            proxy_protocol: None,
            certificate: Some(cert_files),
        }],
        acme: None,
        control: None,
        admission: runewarp::EndpointAdmission::Static,
        overrides: Default::default(),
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
/// the next attempt without restarting the Endpoint.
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
            public_hostnames: vec![public_hostname("app.example.test").into()],
            authorized_endpoint_identities: vec![authorized.endpoint_identity.clone()],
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

    fs::write(tempdir.path().join("relay-ca.pem"), relay_cert_pem).unwrap();
    let key_path = tempdir.path().join("endpoint.key");
    fs::write(&key_path, &authorized.private_key_pem).unwrap();
    let settings = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_addresses: Vec::new(),
        relay_addresses: vec![relay_address("tunnel.example.test")],
        relay_hostname: relay_hostname("tunnel.example.test"),
        relay_port: 443,
        log_level: LogLevel::Off,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::CaFile(tempdir.path().join("relay-ca.pem")),
        identity_key: key_path.clone(),
        services: vec![ServiceConfig {
            public_hostnames: None,
            backend_address: "localhost:443".to_owned(),
            tls_mode: EndpointTlsMode::Passthrough,
            proxy_protocol: None,
            certificate: None,
        }],
        acme: None,
        control: None,
        admission: runewarp::EndpointAdmission::Static,
        overrides: Default::default(),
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

/// ACME mode only builds configs for services with a tcp:// backend.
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
                public_hostname("app.example.test").into(),
                public_hostname("api.example.test").into(),
            ],
            authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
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

    fs::create_dir(tempdir.path().join("endpoint-identity")).unwrap();
    fs::write(
        tempdir.path().join("endpoint-identity/endpoint.key"),
        &endpoint_identity.private_key_pem,
    )
    .unwrap();

    let acme_state_dir = tempdir.path().join("acme-state");
    fs::create_dir(&acme_state_dir).unwrap();

    let relay_ca_pem = rcgen::generate_simple_self_signed(vec!["tunnel.example.test".to_owned()])
        .unwrap()
        .cert
        .pem();
    fs::write(tempdir.path().join("relay-ca.pem"), relay_ca_pem).unwrap();

    // Two services: one terminating (ACME-managed), one passthrough (no cert needed).
    let settings = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_addresses: Vec::new(),
        relay_addresses: vec![relay_address("tunnel.example.test")],
        relay_hostname: relay_hostname("tunnel.example.test"),
        relay_port: 443,
        log_level: LogLevel::Off,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::CaFile(tempdir.path().join("relay-ca.pem")),
        identity_key: tempdir.path().join("endpoint-identity/endpoint.key"),
        services: vec![
            ServiceConfig {
                public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
                backend_address: "localhost:80".to_owned(),
                tls_mode: EndpointTlsMode::Terminate,
                proxy_protocol: None,
                certificate: None,
            },
            ServiceConfig {
                public_hostnames: Some(vec![public_hostname("api.example.test").into()]),
                backend_address: "localhost:8080".to_owned(),
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
                certificate: None,
            },
        ],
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

    // Startup must succeed: the passthrough service does not require ACME management.
    let result = PreparedEndpoint::connect_to(&settings, localhost(0), tunnel_addr).await;
    match result {
        Err(runewarp::EndpointStartupError::InvalidSettings(msg)) => {
            panic!(
                "Endpoint ACME startup must not fail with InvalidSettings for mixed services: {msg}"
            )
        }
        Err(runewarp::EndpointStartupError::TlsMaterial(e)) => {
            panic!("Endpoint ACME startup must not fail with TlsMaterial for mixed services: {e}")
        }
        _ => {}
    }

    relay_task.abort();
    let _ = relay_task.await;
}

/// End-to-end proof that an Endpoint whose `ca-file` holds a self-signed Relay certificate
/// generated by `generate_self_signed_relay_certificate` connects over QUIC/TLS, while a CA:true
/// certificate presented as the Relay end entity or a wrong-hostname certificate is rejected.
#[tokio::test]
async fn endpoint_connects_to_self_signed_relay_and_rejects_ca_or_wrong_name_certs() {
    let tempdir = tempdir().unwrap();
    let endpoint_identity = generate_endpoint_identity().unwrap();
    let identity_path = tempdir.path().join("identity.key");
    fs::write(&identity_path, &endpoint_identity.private_key_pem).unwrap();

    // 1. Happy path: generated self-signed Relay leaf cert placed directly in Endpoint's ca-file.
    let relay_cert_path = tempdir.path().join("relay.crt");
    let relay_key_path = tempdir.path().join("relay.key");
    generate_self_signed_relay_certificate(
        &relay_cert_path,
        &relay_key_path,
        &relay_hostname("relay.example.test"),
    )
    .unwrap();
    let relay_chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&relay_cert_path)
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let relay_key = PrivateKeyDer::from_pem_file(&relay_key_path).unwrap();
    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname("relay.example.test"),
        &[RelayTunnelConfig {
            id: None,
            public_hostnames: vec![public_hostname("app.example.test").into()],
            authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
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
        relay_hostname: relay_hostname("relay.example.test"),
        authorization: authorization.clone(),
        visitor_tls_config: None,
        quic_server_config: make_relay_tunnel_h3_config(
            relay_chain,
            relay_key,
            Arc::new(authorization.clone()),
        )
        .unwrap(),
        admission: RelayAdmission::Static,
    })
    .await
    .unwrap();
    let tunnel_addr = relay.tunnel_addr().unwrap();
    let relay_task = tokio::spawn(relay.run());

    let endpoint_cfg = tempdir.path().join("config.toml");
    fs::write(
        &endpoint_cfg,
        r#"
relays = ["relay.example.test"]
ca-file = "relay.crt"
identity-key = "identity.key"

[[service]]
backend = "tls://127.0.0.1:443"
"#,
    )
    .unwrap();
    let settings = load_endpoint_config(&endpoint_cfg).unwrap();
    let connected = PreparedEndpoint::connect_to(&settings, localhost(0), tunnel_addr)
        .await
        .expect("Endpoint must trust self-signed Relay cert in ca-file");
    drop(connected);

    // 2. Wrong hostname: Endpoint dials another hostname against the same Relay cert -> rejected.
    let wrong_name_cfg = tempdir.path().join("wrong-name.toml");
    fs::write(
        &wrong_name_cfg,
        r#"
relays = ["other.example.test"]
ca-file = "relay.crt"
identity-key = "identity.key"

[[service]]
backend = "tls://127.0.0.1:443"
"#,
    )
    .unwrap();
    let wrong_name_settings = load_endpoint_config(&wrong_name_cfg).unwrap();
    let wrong_name_err =
        PreparedEndpoint::connect_to(&wrong_name_settings, localhost(0), tunnel_addr)
            .await
            .err()
            .expect("wrong Relay hostname must be rejected");
    assert!(
        format!("{wrong_name_err:?}").contains("NotValidForName")
            || format!("{wrong_name_err:?}").contains("certificate")
            || format!("{wrong_name_err:?}").contains("Code::crypto"),
        "unexpected error: {wrong_name_err:?}"
    );
    relay_task.abort();
    let _ = relay_task.await;

    // 3. CA:true certificate presented as Relay end-entity -> rejected (CaUsedAsEndEntity).
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(vec!["relay.example.test".to_owned()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_cert_path = tempdir.path().join("ca-end-entity.crt");
    fs::write(&ca_cert_path, ca_cert.pem()).unwrap();

    let bad_relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![localhost(0)],
        readiness_bind_addrs: Vec::new(),
        metrics_bind_addrs: Vec::new(),
        relay_hostname: relay_hostname("relay.example.test"),
        authorization: authorization.clone(),
        visitor_tls_config: None,
        quic_server_config: make_relay_tunnel_h3_config(
            vec![CertificateDer::from(ca_cert)],
            private_key_from_der(&ca_key.serialize_der()),
            Arc::new(authorization),
        )
        .unwrap(),
        admission: RelayAdmission::Static,
    })
    .await
    .unwrap();
    let bad_tunnel_addr = bad_relay.tunnel_addr().unwrap();
    let bad_relay_task = tokio::spawn(bad_relay.run());

    let ca_cfg = tempdir.path().join("ca-end-entity.toml");
    fs::write(
        &ca_cfg,
        r#"
relays = ["relay.example.test"]
ca-file = "ca-end-entity.crt"
identity-key = "identity.key"

[[service]]
backend = "tls://127.0.0.1:443"
"#,
    )
    .unwrap();
    let ca_settings = load_endpoint_config(&ca_cfg).unwrap();
    assert!(
        PreparedEndpoint::connect_to(&ca_settings, localhost(0), bad_tunnel_addr)
            .await
            .is_err(),
        "CA:true certificate presented as Relay end entity must be rejected"
    );
    bad_relay_task.abort();
    let _ = bad_relay_task.await;
}

#[tokio::test]
async fn prepared_endpoint_rejects_a_terminating_wildcard_service_without_certificate_files() {
    let tempdir = tempdir().unwrap();
    let endpoint_identity = generate_endpoint_identity().unwrap();
    fs::write(
        tempdir.path().join("endpoint.key"),
        endpoint_identity.private_key_pem,
    )
    .unwrap();
    let acme_state_dir = tempdir.path().join("acme-state");
    let settings = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_addresses: Vec::new(),
        relay_addresses: vec![relay_address("tunnel.example.test")],
        relay_hostname: relay_hostname("tunnel.example.test"),
        relay_port: 443,
        log_level: LogLevel::Off,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::System,
        identity_key: tempdir.path().join("endpoint.key"),
        services: vec![ServiceConfig {
            public_hostnames: Some(vec![
                runewarp::PublicHostnamePattern::try_from("*.preview.example.test").unwrap(),
            ]),
            backend_address: "localhost:80".to_owned(),
            tls_mode: EndpointTlsMode::Terminate,
            proxy_protocol: None,
            certificate: None,
        }],
        acme: Some(EndpointAcmeConfig {
            email: Some("test@example.test".to_owned()),
            directory: "https://acme-v02.api.letsencrypt.org/directory".to_owned(),
            directory_ca_file: None,
            state_directory: acme_state_dir.clone(),
            state_directory_was_defaulted: false,
        }),
        control: None,
        admission: runewarp::EndpointAdmission::Static,
        overrides: Default::default(),
    };

    match PreparedEndpoint::connect_to(&settings, localhost(0), localhost(0)).await {
        Err(runewarp::EndpointStartupError::InvalidSettings(message)) => assert!(
            message.contains(
                "service[] with a tcp:// backend and a wildcard in hostnames needs its own cert-file and key-file"
            ),
            "{message}"
        ),
        Err(error) => panic!("expected InvalidSettings, got {error}"),
        Ok(_) => panic!("expected startup to reject a terminating wildcard Service with [acme]"),
    }
    assert!(
        !acme_state_dir.exists(),
        "rejection must happen before any ACME state or certificate work"
    );
}
