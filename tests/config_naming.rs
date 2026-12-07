use std::error::Error;
use std::fs;

use runewarp::{
    EndpointConfig, EndpointConfigResolutionDefaults, LogLevel, RelayCertificateConfig,
    RelayHostname, SelectedEndpointConfig, generate_self_signed_relay_certificate,
    load_endpoint_config, load_relay_config, resolve_selected_endpoint_config,
};
use tempfile::tempdir;

#[test]
fn endpoint_config_api_uses_config_vocabulary() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let identity_dir = tempdir.path().join("endpoint-identity");
    fs::create_dir(&identity_dir)?;
    let identity_key = identity_dir.join("identity.key");
    fs::write(
        &identity_key,
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )?;
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
relays = ["Tunnel.Example.Test."]
identity-key = "endpoint-identity/identity.key"

[[service]]
backend = "tls://localhost:8443"
"#,
    )?;

    let config: EndpointConfig = load_endpoint_config(&tempdir.path().join("config.toml"))?;
    assert_eq!(config.relay_hostname.as_str(), "tunnel.example.test");
    assert_eq!(config.log_level, LogLevel::Info);

    let resolved = resolve_selected_endpoint_config(
        SelectedEndpointConfig::Explicit(tempdir.path().join("config.toml")),
        &runewarp::EndpointRuntimeArgs {
            relay_addresses: Vec::new(),
            services: Vec::new(),
            control_address: None,
            ca_file: None,
            log_format: None,
            acme: false,
        },
        &EndpointConfigResolutionDefaults { identity_key },
    )?;
    assert_eq!(resolved.relay_port, 443);
    Ok(())
}

#[test]
fn relay_config_api_uses_config_vocabulary() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let hostname = RelayHostname::try_from("tunnel.example.test").map_err(|e| e.to_string())?;
    let cert_file = tempdir.path().join("relay.crt");
    let key_file = tempdir.path().join("relay.key");
    generate_self_signed_relay_certificate(&cert_file, &key_file, &hostname)?;
    fs::write(
        tempdir.path().join("relay.toml"),
        r#"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["rwid_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"]
"#,
    )?;

    let config = load_relay_config(&tempdir.path().join("relay.toml"))?;
    assert_eq!(config.log_level, LogLevel::Info);
    assert_eq!(
        config.certificate,
        RelayCertificateConfig::Manual {
            cert_file,
            key_file,
        }
    );
    Ok(())
}
