use std::error::Error;
use std::fs;

use runewarp::{
    EndpointConfig, EndpointConfigResolutionDefaults, LogLevel, RelayCertificateConfig,
    SelectedEndpointConfig, load_endpoint_config, load_relay_config,
    resolve_selected_endpoint_config,
};
use tempfile::tempdir;

#[test]
fn endpoint_config_api_uses_config_vocabulary() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let identity_key = tempdir.path().join("client-identity");
    fs::create_dir(&identity_key)?;
    fs::write(
        identity_key.join("client.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )?;
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "Tunnel.Example.Test."
identity-key = "client-identity/client.key"

[[client.services]]
backend-address = "localhost:8443"
"#,
    )?;

    let config: EndpointConfig = load_endpoint_config(&tempdir.path().join("config.toml"))?;
    assert_eq!(config.relay_hostname.as_str(), "tunnel.example.test");
    assert_eq!(config.log_level, LogLevel::Info);

    let resolved = resolve_selected_endpoint_config(
        SelectedEndpointConfig::Explicit(tempdir.path().join("config.toml")),
        &runewarp::EndpointRuntimeArgs {
            relay_addresses: Vec::new(),
            backend_address: None,
            control_address: None,
            log_format: None,
        },
        &EndpointConfigResolutionDefaults {
            identity_key,
            service_cert_directory: tempdir.path().join("unused-public-cert"),
        },
    )?;
    assert_eq!(resolved.relay_port, 443);
    Ok(())
}

#[test]
fn relay_config_api_uses_config_vocabulary() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    runewarp::initialize_manual_relay_certificate(
        tempdir.path().join("server-cert").as_path(),
        "tunnel.example.test",
    )?;
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[server]
hostname = "tunnel.example.test"
cert-dir = "server-cert"

[[server.tunnels]]
public-hostnames = ["app.example.test"]
client-identity = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
"#,
    )?;

    let config = load_relay_config(&tempdir.path().join("config.toml"))?;
    assert_eq!(config.log_level, LogLevel::Info);
    assert_eq!(
        config.certificate,
        RelayCertificateConfig::Manual {
            directory: tempdir.path().join("server-cert"),
        }
    );
    Ok(())
}
