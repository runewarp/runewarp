use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};

use runewarp::{
    EndpointAdmission, EndpointConfig, EndpointRuntime, EndpointTlsMode, LogLevel, RelayAddress,
    RelayRuntime, ServiceConfig, initialize_manual_relay_certificate, load_relay_config,
};
use tempfile::tempdir;

fn localhost(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

#[tokio::test]
async fn endpoint_runtime_tears_down_after_shutdown_signal_failure() {
    let relay_address = RelayAddress::parse("localhost:9").unwrap();
    let config = EndpointConfig {
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: std::time::Duration::from_secs(60),
        metrics_bind_address: None,
        relay_hostname: relay_address.hostname().clone(),
        relay_port: relay_address.port(),
        relay_addresses: vec![relay_address],
        log_level: LogLevel::Off,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::System,
        identity_key: "/missing/client.key".into(),
        services: vec![ServiceConfig {
            public_hostnames: None,
            backend_address: "127.0.0.1:443".to_owned(),
            tls_mode: EndpointTlsMode::Passthrough,
            proxy_protocol: None,
        }],
        service_cert_config: None,
        control: None,
        admission: EndpointAdmission::Static,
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
    initialize_manual_relay_certificate(
        &directory.path().join("server-cert"),
        "tunnel.example.test",
    )
    .unwrap();
    fs::write(
        directory.path().join("config.toml"),
        r#"
[server]
hostname = "tunnel.example.test"
cert-dir = "server-cert"

[[server.tunnels]]
public-hostnames = ["app.example.test"]
client-identity = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
"#,
    )
    .unwrap();
    let config = load_relay_config(&directory.path().join("config.toml")).unwrap();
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
