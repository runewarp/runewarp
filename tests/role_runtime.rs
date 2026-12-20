use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};

#[path = "common/relay_config.rs"]
mod relay_config;
use relay_config::load_relay_config;
use runewarp::{
    EndpointAdmission, EndpointConfig, EndpointRuntime, EndpointTlsMode, LogLevel, RelayAddress,
    RelayHostname, RelayRuntime, ServiceConfig, generate_self_signed_relay_certificate,
};
use tempfile::tempdir;

fn localhost(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

#[tokio::test]
async fn endpoint_runtime_tears_down_after_shutdown_signal_failure() {
    let relay_address = RelayAddress::parse("localhost:9").unwrap();
    let directory = tempdir().unwrap();
    let identity_key = directory.path().join("identity.key");
    fs::write(
        &identity_key,
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    let config = EndpointConfig {
        managed_services: Default::default(),
        peers: Default::default(),
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_addresses: Vec::new(),
        relay_hostname: relay_address.hostname().clone(),
        relay_port: relay_address.port(),
        relay_addresses: vec![relay_address],
        log_level: LogLevel::Off,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::System,
        identity_key,
        services: vec![ServiceConfig {
            name: "svc-0".to_owned(),
            public_hostnames: None,
            backend_address: "127.0.0.1:443".to_owned(),
            tls_mode: EndpointTlsMode::Passthrough,
            proxy_protocol: None,
            certificate: None,
        }],
        acme: None,
        control: None,
        admission: EndpointAdmission::Static,
        overrides: Default::default(),
    };
    let runtime = EndpointRuntime::prepare(&config, localhost(0))
        .await
        .unwrap();

    let error = runtime
        .run(async { Err(io::Error::other("signal adapter failed")) })
        .await
        .unwrap_err();

    assert_eq!(error.to_string(), "signal adapter failed");
}

#[tokio::test]
async fn relay_runtime_owns_preparation_and_orderly_shutdown() {
    let directory = tempdir().unwrap();
    let hostname = RelayHostname::try_from("tunnel.example.test").unwrap();
    generate_self_signed_relay_certificate(
        &directory.path().join("relay.crt"),
        &directory.path().join("relay.key"),
        &hostname,
    )
    .unwrap();
    fs::write(
        directory.path().join("relay.toml"),
        r#"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
"#,
    )
    .unwrap();
    let config = load_relay_config(&directory.path().join("relay.toml")).unwrap();
    let runtime = RelayRuntime::prepare(
        &config,
        localhost(0),
        localhost(0),
        runewarp::RelayRuntimeGeneration::generate(),
    )
    .await
    .unwrap();
    assert_ne!(runtime.visitor_addr().unwrap().port(), 0);
    assert_ne!(runtime.tunnel_addr().unwrap().port(), 0);

    runtime.shutdown().begin_fast();
    runtime.run().await.unwrap();
}
