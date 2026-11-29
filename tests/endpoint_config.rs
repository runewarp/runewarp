use std::fs;

use runewarp::{
    EndpointConfigResolutionDefaults, EndpointRuntimeArgs, EndpointTlsMode, LogLevel,
    PublicHostname, SelectedEndpointConfig, ServiceCertConfig, load_endpoint_config,
    resolve_selected_endpoint_config,
};
use tempfile::tempdir;

fn public_hostname(hostname: &str) -> PublicHostname {
    PublicHostname::try_from(hostname).unwrap()
}

#[test]
fn endpoint_config_rejects_empty_relay_addresses() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let identity = directory.path().join("identity");
    fs::create_dir(&identity)?;
    fs::write(
        identity.join("client.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )?;
    let path = directory.path().join("config.toml");
    fs::write(
        &path,
        r#"
[client]
server-addresses = []
identity-key = "identity/client.key"
[[client.services]]
backend-address = "localhost:8443"
"#,
    )?;
    let error = load_endpoint_config(&path)
        .expect_err("static Clients still require at least one Server address");
    assert!(
        error
            .to_string()
            .contains("client.server-addresses must contain at least one entry"),
        "{error}"
    );
    Ok(())
}

#[test]
fn static_endpoint_config_limits_relay_addresses_to_256() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempdir()?;
    let identity = directory.path().join("identity");
    fs::create_dir(&identity)?;
    fs::write(
        identity.join("client.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )?;
    let path = directory.path().join("config.toml");
    for count in [256, 257] {
        let addresses = (0..count)
            .map(|index| format!("\"Edge-{index}.Example.Test.\""))
            .collect::<Vec<_>>()
            .join(",");
        fs::write(
            &path,
            format!(
                r#"
[client]
server-addresses = [{addresses}]
identity-key = "identity/client.key"
[[client.services]]
backend-address = "localhost:8443"
"#
            ),
        )?;
        match load_endpoint_config(&path) {
            Ok(config) if count == 256 => {
                assert_eq!(config.relay_addresses.len(), 256);
                assert_eq!(
                    config.relay_addresses[0].hostname().as_str(),
                    "edge-0.example.test"
                );
                assert_eq!(
                    config.relay_addresses[255].hostname().as_str(),
                    "edge-255.example.test"
                );
                assert!(
                    config
                        .relay_addresses
                        .iter()
                        .all(|address| address.port() == 443)
                );
            }
            Ok(_) => panic!("257 distinct Server addresses must be rejected"),
            Err(error) if count == 257 => {
                let message = error.to_string();
                assert!(
                    message.contains("client.server-addresses")
                        && message.contains("at most 256")
                        && message.contains("static"),
                    "{message}"
                );
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

#[test]
fn endpoint_service_accepts_proxy_v2_emission() {
    let tempdir = tempdir().unwrap();
    let identity = tempdir.path().join("identity");
    fs::create_dir(&identity).unwrap();
    fs::write(
        identity.join("client.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    let path = tempdir.path().join("config.toml");
    fs::write(
        &path,
        r#"
[client]
server-address = "tunnel.example.test"
identity-key = "identity/client.key"
[[client.services]]
backend-address = "localhost:8443"
proxy-protocol = "v2"
"#,
    )
    .unwrap();
    let settings = load_endpoint_config(&path).unwrap();
    assert_eq!(
        settings.services[0].proxy_protocol,
        Some(runewarp::ProxyProtocolVersion::V2)
    );
}

#[test]
fn endpoint_service_rejects_unsupported_proxy_protocol() {
    let tempdir = tempdir().unwrap();
    let identity = tempdir.path().join("identity");
    fs::create_dir(&identity).unwrap();
    fs::write(
        identity.join("client.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    let path = tempdir.path().join("config.toml");
    fs::write(
        &path,
        r#"
[client]
server-address = "tunnel.example.test"
identity-key = "identity/client.key"
[[client.services]]
backend-address = "localhost:8443"
proxy-protocol = "v1"
"#,
    )
    .unwrap();

    let error = load_endpoint_config(&path).unwrap_err().to_string();
    assert!(error.contains("client.services[].proxy-protocol must be \"v2\""));
}

#[test]
fn endpoint_config_accept_exact_match_services_and_default_log_level_to_info() {
    let tempdir = tempdir().unwrap();
    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "Tunnel.Example.Test."
identity-key = "client-identity/client.key"

[[client.services]]
public-hostnames = ["App.Example.Test.", "api.example.test"]
backend-address = "localhost:8443"
"#,
    )
    .unwrap();

    let settings = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap();

    assert_eq!(settings.relay_hostname.as_str(), "tunnel.example.test");
    assert_eq!(settings.relay_port, 443);
    assert_eq!(settings.log_level, LogLevel::Info);
    assert_eq!(settings.services[0].proxy_protocol, None);
    assert_eq!(
        settings.services[0].public_hostnames,
        Some(vec![
            public_hostname("app.example.test"),
            public_hostname("api.example.test"),
        ])
    );
}

#[test]
fn endpoint_config_accept_relay_address_with_default_port_and_identity_key() {
    let tempdir = tempdir().unwrap();
    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "Tunnel.Example.Test."
identity-key = "client-identity/client.key"

[[client.services]]
public-hostnames = ["App.Example.Test.", "api.example.test"]
backend-address = "localhost:8443"
"#,
    )
    .unwrap();

    let settings = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap();

    assert_eq!(settings.relay_hostname.as_str(), "tunnel.example.test");
    assert_eq!(settings.relay_port, 443);
    assert_eq!(
        settings.identity_key,
        tempdir.path().join("client-identity/client.key")
    );
    assert_eq!(settings.log_level, LogLevel::Info);
    assert_eq!(
        settings.services[0].public_hostnames,
        Some(vec![
            public_hostname("app.example.test"),
            public_hostname("api.example.test"),
        ])
    );
}

#[test]
fn endpoint_config_accept_relay_address_with_an_explicit_port() {
    let tempdir = tempdir().unwrap();
    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "Tunnel.Example.Test.:9443"
identity-key = "client-identity/client.key"

[[client.services]]
backend-address = "localhost:8443"
"#,
    )
    .unwrap();

    let settings = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap();

    assert_eq!(settings.relay_hostname.as_str(), "tunnel.example.test");
    assert_eq!(settings.relay_port, 9443);
}

#[test]
fn endpoint_config_accept_relay_addresses_for_static_fanout() {
    let tempdir = tempdir().unwrap();
    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-addresses = ["Tunnel.Example.Test.", "backup.example.test:9443"]
identity-key = "client-identity/client.key"

[[client.services]]
backend-address = "localhost:8443"
"#,
    )
    .unwrap();

    let settings = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap();

    assert_eq!(settings.relay_hostname.as_str(), "tunnel.example.test");
    assert_eq!(settings.relay_port, 443);
    assert_eq!(settings.relay_addresses.len(), 2);
    assert_eq!(
        settings.relay_addresses[0].hostname().as_str(),
        "tunnel.example.test"
    );
    assert_eq!(settings.relay_addresses[0].port(), 443);
    assert_eq!(
        settings.relay_addresses[1].hostname().as_str(),
        "backup.example.test"
    );
    assert_eq!(settings.relay_addresses[1].port(), 9443);
}

#[test]
fn endpoint_config_rejects_mutually_exclusive_relay_address_shapes() {
    let tempdir = tempdir().unwrap();
    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "tunnel.example.test"
server-addresses = ["backup.example.test"]
identity-key = "client-identity/client.key"

[[client.services]]
backend-address = "localhost:8443"
"#,
    )
    .unwrap();

    let error = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("client.server-address and client.server-addresses are mutually exclusive")
    );
}

#[test]
fn endpoint_config_rejects_duplicate_relay_addresses() {
    let tempdir = tempdir().unwrap();
    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-addresses = ["Tunnel.Example.Test.", "tunnel.example.test:443"]
identity-key = "client-identity/client.key"

[[client.services]]
backend-address = "localhost:8443"
"#,
    )
    .unwrap();

    let error = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap_err();
    assert!(error.to_string().contains(
        "client.server-addresses contains duplicate Server address `tunnel.example.test:443`"
    ));
}

#[test]
fn endpoint_config_accept_top_level_log_level_values() {
    for (raw_level, expected_level) in [
        ("off", LogLevel::Off),
        ("error", LogLevel::Error),
        ("warn", LogLevel::Warn),
        ("info", LogLevel::Info),
        ("debug", LogLevel::Debug),
        ("trace", LogLevel::Trace),
    ] {
        let tempdir = tempdir().unwrap();
        fs::create_dir(tempdir.path().join("client-identity")).unwrap();
        fs::write(
            tempdir.path().join("client-identity/client.key"),
            runewarp::IdentityKey::generate().unwrap().to_pem(),
        )
        .unwrap();
        fs::write(
            tempdir.path().join("config.toml"),
            format!(
                r#"
log-level = "{raw_level}"

[client]
server-address = "Tunnel.Example.Test."
identity-key = "client-identity/client.key"

[[client.services]]
backend-address = "localhost:8443"
"#
            ),
        )
        .unwrap();

        let settings = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap();

        assert_eq!(settings.log_level, expected_level);
    }
}

#[test]
fn endpoint_config_reject_legacy_endpoint_logs_as_an_unknown_field() {
    let tempdir = tempdir().unwrap();
    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "Tunnel.Example.Test."
identity-key = "client-identity/client.key"
logs = false

[[client.services]]
backend-address = "localhost:8443"
"#,
    )
    .unwrap();

    let error = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap_err();
    let message = error.to_string();

    assert!(!message.contains("failed to parse [client]"));
    assert!(message.contains("unknown field `logs`"));
}

#[test]
fn endpoint_config_reject_ip_literals_in_relay_address() {
    let tempdir = tempdir().unwrap();
    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "127.0.0.1:443"
identity-key = "client-identity/client.key"

[[client.services]]
backend-address = "localhost:8443"
"#,
    )
    .unwrap();

    let error = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap_err();

    assert!(
        error
            .to_string()
            .contains("client.server-address is invalid: IP literals are not supported")
    );
}

#[test]
fn endpoint_config_reject_invalid_ports_in_relay_address() {
    let tempdir = tempdir().unwrap();
    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "tunnel.example.test:65536"
identity-key = "client-identity/client.key"

[[client.services]]
backend-address = "localhost:8443"
"#,
    )
    .unwrap();

    let error = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap_err();

    assert!(
        error
            .to_string()
            .contains("client.server-address is invalid: port must be a valid u16")
    );
}

#[test]
fn endpoint_config_report_all_selected_mode_errors_together() {
    let tempdir = tempdir().unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
identity-key = "missing-client/client.key"
reconnect-interval = 0

[[client.services]]
public-hostnames = ["app.example.test"]
backend-address = "caddy.local"

[[client.services]]
backend-address = "127.0.0.1:443"
"#,
    )
    .unwrap();

    let error = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap_err();
    let message = error.to_string();

    assert!(message.contains("client.server-address or client.server-addresses is required"));
    assert!(message.contains("client.identity-key file not found"));
    assert!(message.contains("unknown field `reconnect-interval`"));
    assert!(message.contains(
        "client.services[].public-hostnames may be omitted only when there is exactly one service"
    ));
    assert!(
        message
            .contains("client.services[].backend-address must be a TCP address or host:port pair")
    );
}

#[test]
fn endpoint_config_reject_the_legacy_flat_endpoint_surface() {
    let tempdir = tempdir().unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "tunnel.example.test"
identity-dir = "client-identity"
cert-file = "client.crt"
key-file = "client.key"

[[client.services]]
local-addr = "127.0.0.1:443"
"#,
    )
    .unwrap();

    let error = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap_err();
    let message = error.to_string();

    assert!(!message.contains("failed to parse [client]"));
    assert!(message.contains("unknown field `cert-file`"));
    assert!(message.contains("unknown field `key-file`"));
    assert!(message.contains("unknown field `local-addr`"));
    assert!(message.contains("unknown field `identity-dir`"));
    assert!(message.contains("client.services[].backend-address is required"));
}

#[test]
fn endpoint_config_reject_relay_ca_file_without_ca_file_trust_mode() {
    let tempdir = tempdir().unwrap();
    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    fs::write(tempdir.path().join("server-ca.pem"), "placeholder").unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "tunnel.example.test"
server-ca-file = "server-ca.pem"
identity-key = "client-identity/client.key"

[[client.services]]
backend-address = "localhost:8443"
"#,
    )
    .unwrap();

    let error = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap_err();

    assert!(
        error.to_string().contains(
            "client.server-ca-file may be set only when client.server-trust = \"ca-file\""
        )
    );
}

#[test]
fn endpoint_config_accept_ca_file_trust_with_an_explicit_relay_ca_file() {
    let tempdir = tempdir().unwrap();
    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    fs::write(tempdir.path().join("server-ca.pem"), "placeholder").unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "tunnel.example.test"
server-trust = "ca-file"
server-ca-file = "server-ca.pem"
identity-key = "client-identity/client.key"

[[client.services]]
backend-address = "localhost:8443"
"#,
    )
    .unwrap();

    let settings = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap();

    assert_eq!(
        settings.relay_trust,
        runewarp::RelayTrust::CaFile(tempdir.path().join("server-ca.pem"))
    );
}

#[test]
fn endpoint_config_reject_duplicate_public_hostnames_after_normalization() {
    let tempdir = tempdir().unwrap();
    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "tunnel.example.test"
identity-key = "client-identity/client.key"

[[client.services]]
public-hostnames = ["App.Example.Test."]
backend-address = "localhost:8443"

[[client.services]]
public-hostnames = ["app.example.test"]
backend-address = "nginx.local:443"
"#,
    )
    .unwrap();

    let error = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap_err();

    assert!(error.to_string().contains(
        "client.services[].public-hostnames must be unique after normalization: app.example.test"
    ));
}

#[test]
fn endpoint_config_reject_empty_public_hostname_lists() {
    let tempdir = tempdir().unwrap();
    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "tunnel.example.test"
identity-key = "client-identity/client.key"

[[client.services]]
public-hostnames = []
backend-address = "localhost:8443"
"#,
    )
    .unwrap();

    let error = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap_err();

    assert!(
        error
            .to_string()
            .contains("client.services[].public-hostnames must not be empty")
    );
}

#[test]
fn endpoint_config_report_duplicate_hostnames_even_when_another_hostname_is_invalid() {
    let tempdir = tempdir().unwrap();
    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "tunnel.example.test"
identity-key = "client-identity/client.key"

[[client.services]]
public-hostnames = ["App.Example.Test."]
backend-address = "localhost:8443"

[[client.services]]
public-hostnames = ["app.example.test", "*.bad.example.test"]
backend-address = "nginx.local:443"
"#,
    )
    .unwrap();

    let error = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap_err();
    let message = error.to_string();

    assert!(message.contains(
        "client.services[].public-hostnames contains invalid hostname `*.bad.example.test`"
    ));
    assert!(message.contains(
        "client.services[].public-hostnames must be unique after normalization: app.example.test"
    ));
}

// ── Slice 1: tls-mode field on services ──────────────────────────────────────

fn write_base_endpoint_identity(tempdir: &std::path::Path) {
    fs::create_dir(tempdir.join("client-identity")).unwrap();
    fs::write(
        tempdir.join("client-identity/client.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
}

#[test]
fn endpoint_config_default_tls_mode_is_passthrough() {
    let tempdir = tempdir().unwrap();
    write_base_endpoint_identity(tempdir.path());
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "tunnel.example.test"
identity-key = "client-identity/client.key"

[[client.services]]
public-hostnames = ["app.example.test"]
backend-address = "localhost:8443"
"#,
    )
    .unwrap();

    let settings = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap();

    assert_eq!(settings.services[0].tls_mode, EndpointTlsMode::Passthrough);
}

#[test]
fn endpoint_config_accept_explicit_passthrough_tls_mode() {
    let tempdir = tempdir().unwrap();
    write_base_endpoint_identity(tempdir.path());
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "tunnel.example.test"
identity-key = "client-identity/client.key"

[[client.services]]
public-hostnames = ["app.example.test"]
backend-address = "localhost:8443"
tls-mode = "passthrough"
"#,
    )
    .unwrap();

    let settings = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap();

    assert_eq!(settings.services[0].tls_mode, EndpointTlsMode::Passthrough);
}

#[test]
fn endpoint_config_reject_unknown_tls_mode_value() {
    let tempdir = tempdir().unwrap();
    write_base_endpoint_identity(tempdir.path());
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "tunnel.example.test"
identity-key = "client-identity/client.key"

[[client.services]]
public-hostnames = ["app.example.test"]
backend-address = "localhost:8443"
tls-mode = "proxy"
"#,
    )
    .unwrap();

    let error = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap_err();

    assert!(
        error
            .to_string()
            .contains("client.services[].tls-mode must be \"passthrough\" or \"terminate\""),
        "unexpected error: {error}"
    );
}

// ── Slice 2: catch-all cannot opt into termination ───────────────────────────

#[test]
fn endpoint_config_reject_terminate_on_catch_all_service() {
    let tempdir = tempdir().unwrap();
    write_base_endpoint_identity(tempdir.path());
    fs::create_dir(tempdir.path().join("certs")).unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "tunnel.example.test"
identity-key = "client-identity/client.key"
public-cert-dir = "certs"

[[client.services]]
backend-address = "localhost:8443"
tls-mode = "terminate"
"#,
    )
    .unwrap();

    let error = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap_err();

    assert!(
        error.to_string().contains(
            "client.services[].tls-mode = \"terminate\" requires explicit public-hostnames"
        ),
        "unexpected error: {error}"
    );
}

// ── Slice 3: terminating service requires a Client public-cert config ─────────

#[test]
fn endpoint_config_use_the_default_public_cert_dir_for_terminate_mode_when_acme_is_absent() {
    let tempdir = tempdir().unwrap();
    write_base_endpoint_identity(tempdir.path());
    let default_service_cert_directory = tempdir.path().join("xdg-data/client/public-cert");
    fs::create_dir_all(&default_service_cert_directory).unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "tunnel.example.test"
identity-key = "client-identity/client.key"

[[client.services]]
public-hostnames = ["app.example.test"]
backend-address = "localhost:8443"
tls-mode = "terminate"
"#,
    )
    .unwrap();

    let settings = resolve_selected_endpoint_config(
        SelectedEndpointConfig::Explicit(tempdir.path().join("config.toml")),
        &EndpointRuntimeArgs::default(),
        &EndpointConfigResolutionDefaults {
            identity_key: tempdir.path().join("client-identity/client.key"),
            service_cert_directory: default_service_cert_directory.clone(),
        },
    )
    .unwrap();

    assert!(
        matches!(
            settings.service_cert_config,
            Some(ServiceCertConfig::Manual { ref directory }) if *directory == default_service_cert_directory
        ),
        "unexpected public cert config: {:?}",
        settings.service_cert_config
    );
}

// ── Slice 4: client.public-cert-dir validation ────────────────────────────────

#[test]
fn endpoint_config_accept_terminate_with_public_cert_dir() {
    let tempdir = tempdir().unwrap();
    write_base_endpoint_identity(tempdir.path());
    fs::create_dir(tempdir.path().join("certs")).unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "tunnel.example.test"
identity-key = "client-identity/client.key"
public-cert-dir = "certs"

[[client.services]]
public-hostnames = ["app.example.test"]
backend-address = "localhost:8443"
tls-mode = "terminate"
"#,
    )
    .unwrap();

    let settings = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap();

    assert_eq!(settings.services[0].tls_mode, EndpointTlsMode::Terminate);
    assert!(
        matches!(
            &settings.service_cert_config,
            Some(runewarp::ServiceCertConfig::Manual { directory }) if *directory == tempdir.path().join("certs")
        ),
        "expected Manual cert config, got {:?}",
        settings.service_cert_config
    );
}

#[test]
fn endpoint_config_reject_public_cert_dir_not_found() {
    let tempdir = tempdir().unwrap();
    write_base_endpoint_identity(tempdir.path());
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "tunnel.example.test"
identity-key = "client-identity/client.key"
public-cert-dir = "missing-certs"

[[client.services]]
public-hostnames = ["app.example.test"]
backend-address = "localhost:8443"
tls-mode = "terminate"
"#,
    )
    .unwrap();

    let error = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap_err();

    assert!(
        error
            .to_string()
            .contains("client.public-cert-dir directory not found"),
        "unexpected error: {error}"
    );
}

#[test]
fn endpoint_config_reject_public_cert_dir_without_any_terminating_service() {
    let tempdir = tempdir().unwrap();
    write_base_endpoint_identity(tempdir.path());
    fs::create_dir(tempdir.path().join("certs")).unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "tunnel.example.test"
identity-key = "client-identity/client.key"
public-cert-dir = "certs"

[[client.services]]
public-hostnames = ["app.example.test"]
backend-address = "localhost:8443"
"#,
    )
    .unwrap();

    let error = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap_err();

    assert!(
        error.to_string().contains(
            "client.public-cert-dir and [client.acme] require at least one service with tls-mode = \"terminate\""
        ),
        "unexpected error: {error}"
    );
}

#[test]
fn endpoint_config_reject_acme_without_any_terminating_service() {
    let tempdir = tempdir().unwrap();
    write_base_endpoint_identity(tempdir.path());
    fs::create_dir(tempdir.path().join("acme-state")).unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "tunnel.example.test"
identity-key = "client-identity/client.key"

[client.acme]
email = "admin@example.test"
state-dir = "acme-state"

[[client.services]]
public-hostnames = ["app.example.test"]
backend-address = "localhost:8443"
"#,
    )
    .unwrap();

    let error = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap_err();

    assert!(
        error.to_string().contains(
            "client.public-cert-dir and [client.acme] require at least one service with tls-mode = \"terminate\""
        ),
        "unexpected error: {error}"
    );
}

// ── Slice 5: [client.acme] validation ────────────────────────────────────────

#[test]
fn endpoint_config_accept_terminate_with_acme_and_explicit_state_dir() {
    let tempdir = tempdir().unwrap();
    write_base_endpoint_identity(tempdir.path());
    fs::create_dir(tempdir.path().join("acme-state")).unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "tunnel.example.test"
identity-key = "client-identity/client.key"

[client.acme]
email = "admin@example.test"
state-dir = "acme-state"

[[client.services]]
public-hostnames = ["app.example.test"]
backend-address = "localhost:8443"
tls-mode = "terminate"
"#,
    )
    .unwrap();

    let settings = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap();

    assert_eq!(settings.services[0].tls_mode, EndpointTlsMode::Terminate);
    assert!(
        matches!(
            &settings.service_cert_config,
            Some(runewarp::ServiceCertConfig::Acme { email, .. }) if email == "admin@example.test"
        ),
        "expected ACME cert config, got {:?}",
        settings.service_cert_config
    );
}

#[test]
fn endpoint_config_reject_acme_without_email() {
    let tempdir = tempdir().unwrap();
    write_base_endpoint_identity(tempdir.path());
    fs::create_dir(tempdir.path().join("acme-state")).unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "tunnel.example.test"
identity-key = "client-identity/client.key"

[client.acme]
state-dir = "acme-state"

[[client.services]]
public-hostnames = ["app.example.test"]
backend-address = "localhost:8443"
tls-mode = "terminate"
"#,
    )
    .unwrap();

    let error = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap_err();

    assert!(
        error.to_string().contains("client.acme.email is required"),
        "unexpected error: {error}"
    );
}

#[test]
fn endpoint_config_reject_acme_state_dir_not_found() {
    let tempdir = tempdir().unwrap();
    write_base_endpoint_identity(tempdir.path());
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "tunnel.example.test"
identity-key = "client-identity/client.key"

[client.acme]
email = "admin@example.test"
state-dir = "missing-acme-state"

[[client.services]]
public-hostnames = ["app.example.test"]
backend-address = "localhost:8443"
tls-mode = "terminate"
"#,
    )
    .unwrap();

    let error = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap_err();

    assert!(
        error
            .to_string()
            .contains("client.acme.state-dir directory not found"),
        "unexpected error: {error}"
    );
}

// ── Slice 6: mutual exclusion of cert config modes ───────────────────────────

#[test]
fn endpoint_config_reject_both_public_cert_dir_and_acme() {
    let tempdir = tempdir().unwrap();
    write_base_endpoint_identity(tempdir.path());
    fs::create_dir(tempdir.path().join("certs")).unwrap();
    fs::create_dir(tempdir.path().join("acme-state")).unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[client]
server-address = "tunnel.example.test"
identity-key = "client-identity/client.key"
public-cert-dir = "certs"

[client.acme]
email = "admin@example.test"
state-dir = "acme-state"

[[client.services]]
public-hostnames = ["app.example.test"]
backend-address = "localhost:8443"
"#,
    )
    .unwrap();

    let error = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap_err();

    assert!(
        error
            .to_string()
            .contains("[client.acme] and client.public-cert-dir are mutually exclusive"),
        "unexpected error: {error}"
    );
}

#[test]
fn managed_endpoint_config_rejects_static_relay_addresses() {
    let tempdir = tempdir().unwrap();
    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[control]
address = "control.example.test"

[client]
server-address = "tunnel.example.test"
identity-key = "client-identity/client.key"

[[client.services]]
public-hostnames = ["app.example.test"]
backend-address = "localhost:8443"
"#,
    )
    .unwrap();

    let error = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap_err();
    assert!(
        error.to_string().contains(
            "client.server-address and client.server-addresses may not be configured in managed mode"
        ),
        "unexpected error: {error}"
    );
}

#[test]
fn managed_endpoint_config_rejects_plural_static_relay_addresses() {
    let tempdir = tempdir().unwrap();
    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[control]
address = "control.example.test"

[client]
server-addresses = ["tunnel.example.test", "backup.example.test"]
identity-key = "client-identity/client.key"

[[client.services]]
public-hostnames = ["app.example.test"]
backend-address = "localhost:8443"
"#,
    )
    .unwrap();

    let error = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap_err();
    assert!(
        error.to_string().contains(
            "client.server-address and client.server-addresses may not be configured in managed mode"
        ),
        "unexpected error: {error}"
    );
}

#[test]
fn managed_endpoint_config_loads_without_static_relay_addresses() {
    let tempdir = tempdir().unwrap();
    fs::create_dir(tempdir.path().join("client-identity")).unwrap();
    fs::write(
        tempdir.path().join("client-identity/client.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
[control]
address = "control.example.test"

[client]
identity-key = "client-identity/client.key"

[[client.services]]
public-hostnames = ["app.example.test"]
backend-address = "localhost:8443"
"#,
    )
    .unwrap();

    let settings = load_endpoint_config(&tempdir.path().join("config.toml")).unwrap();
    assert!(settings.relay_addresses.is_empty());
    let control = settings.control.expect("managed client control config");
    assert_eq!(control.address.to_string(), "control.example.test");
}

fn capacity_config(extra: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let directory = tempdir().unwrap();
    fs::create_dir(directory.path().join("identity")).unwrap();
    fs::write(
        directory.path().join("identity").join("client.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    let path = directory.path().join("config.toml");
    fs::write(&path, format!("[client]\nserver-address = \"tunnel.example.test\"\nidentity-key = \"identity/client.key\"\n{extra}\n[[client.services]]\nbackend-address = \"localhost:8443\"\n")).unwrap();
    (directory, path)
}

#[test]
fn endpoint_visitor_capacity_defaults_to_16384() {
    let (_directory, path) = capacity_config("");
    assert_eq!(
        load_endpoint_config(&path).unwrap().max_visitor_streams,
        16_384
    );
}

#[test]
fn endpoint_visitor_capacity_accepts_minimum_and_ceiling() {
    for value in [256, 512, 1_048_576] {
        let (_directory, path) = capacity_config(&format!("max-visitor-streams = {value}"));
        assert_eq!(
            load_endpoint_config(&path).unwrap().max_visitor_streams,
            value
        );
    }
}

#[test]
fn endpoint_visitor_capacity_rejects_out_of_bounds_and_non_integers() {
    for value in ["0", "1", "255", "1048577", "-1", "1.5", "\"512\"", "true"] {
        let (_directory, path) = capacity_config(&format!("max-visitor-streams = {value}"));
        assert!(load_endpoint_config(&path).is_err(), "accepted {value}");
    }
}

#[test]
fn endpoint_metrics_bind_address_is_off_by_default_and_accepts_a_socket_address() {
    let (_directory, path) = capacity_config("");
    assert_eq!(
        load_endpoint_config(&path).unwrap().metrics_bind_address,
        None
    );
    let (_directory, path) = capacity_config("metrics-bind-address = \"127.0.0.1:9101\"");
    assert_eq!(
        load_endpoint_config(&path).unwrap().metrics_bind_address,
        Some("127.0.0.1:9101".parse().unwrap())
    );
}

#[test]
fn endpoint_metrics_bind_address_rejects_hostnames() {
    let (_directory, path) =
        capacity_config("metrics-bind-address = \"metrics.example.test:9101\"");
    let message = load_endpoint_config(&path).unwrap_err().to_string();
    assert!(
        message.contains("client.metrics-bind-address is invalid"),
        "{message}"
    );
}

#[test]
fn endpoint_graceful_shutdown_duration_defaults_to_60s() {
    let (_directory, path) = capacity_config("");
    assert_eq!(
        load_endpoint_config(&path)
            .unwrap()
            .graceful_shutdown_duration,
        std::time::Duration::from_secs(60)
    );
}

#[test]
fn endpoint_graceful_shutdown_duration_accepts_durations_including_zero() {
    for (value, expected) in [("\"0s\"", 0), ("\"45s\"", 45_000), ("\"1500ms\"", 1_500)] {
        let (_directory, path) = capacity_config(&format!("graceful-shutdown-duration = {value}"));
        assert_eq!(
            load_endpoint_config(&path)
                .unwrap()
                .graceful_shutdown_duration,
            std::time::Duration::from_millis(expected),
            "{value}"
        );
    }
}

#[test]
fn endpoint_graceful_shutdown_duration_rejects_invalid_values() {
    let (_directory, path) = capacity_config("graceful-shutdown-duration = \"abc\"");
    let message = load_endpoint_config(&path).unwrap_err().to_string();
    assert!(
        message.contains("client.graceful-shutdown-duration is invalid"),
        "{message}"
    );
}
