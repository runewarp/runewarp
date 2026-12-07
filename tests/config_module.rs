use std::error::Error;
use std::fs;

use runewarp::config::LogLevel;
use runewarp::config::endpoint::{
    EndpointConfigResolutionDefaults, EndpointRuntimeArgs, SelectedEndpointConfig,
    resolve_selected_endpoint_config,
};
use runewarp::config::relay::{load_relay_config, resolve_relay_hostname_from_config};
use runewarp::{RelayHostname, generate_self_signed_relay_certificate};
use tempfile::tempdir;

#[test]
fn endpoint_config_can_be_resolved_through_the_deep_config_module() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let identity_key = tempdir.path().join("endpoint-identity/identity.key");
    write_identity_material(&identity_key)?;

    let settings = resolve_selected_endpoint_config(
        SelectedEndpointConfig::None,
        &EndpointRuntimeArgs {
            relay_addresses: vec!["Tunnel.Example.Test.".to_owned()],
            backend_address: Some("localhost:8443".to_owned()),
            control_address: None,
            ca_file: None,
            log_format: None,
            acme: false,
        },
        &EndpointConfigResolutionDefaults {
            identity_key: identity_key.clone(),
        },
    )?;

    assert_eq!(settings.relay_hostname.as_str(), "tunnel.example.test");
    assert_eq!(settings.relay_port, 443);
    assert_eq!(settings.log_level, LogLevel::Info);
    assert_eq!(settings.identity_key, identity_key);
    assert_eq!(settings.services.len(), 1);
    assert_eq!(settings.services[0].backend_address, "localhost:8443");
    Ok(())
}

#[test]
fn relay_config_can_be_loaded_through_the_deep_config_module() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let hostname = RelayHostname::try_from("tunnel.example.test").map_err(|e| e.to_string())?;
    generate_self_signed_relay_certificate(
        &tempdir.path().join("relay.crt"),
        &tempdir.path().join("relay.key"),
        &hostname,
    )?;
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

    let hostname =
        resolve_relay_hostname_from_config(&tempdir.path().join("relay.toml"))?.expect("hostname");
    assert_eq!(hostname.as_str(), "tunnel.example.test");

    let settings = load_relay_config(&tempdir.path().join("relay.toml"))?;
    assert_eq!(settings.hostname.as_str(), "tunnel.example.test");
    assert_eq!(settings.log_level, LogLevel::Info);
    assert_eq!(settings.tunnels.len(), 1);
    assert_eq!(
        settings.tunnels[0].public_hostnames[0].to_string(),
        "app.example.test"
    );
    Ok(())
}

fn write_identity_material(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, runewarp::IdentityKey::generate()?.to_pem())?;
    Ok(())
}
