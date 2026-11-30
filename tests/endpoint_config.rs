use std::fs;
use std::path::Path;

use rcgen::{CertificateParams, IsCa, KeyPair, generate_simple_self_signed};
use runewarp::{
    EndpointTlsMode, LogLevel, PublicHostname, RelayTrust, ServiceCertificateFiles,
    load_endpoint_config,
};
use tempfile::tempdir;

fn public_hostname(hostname: &str) -> PublicHostname {
    PublicHostname::try_from(hostname).unwrap()
}

fn write_base_endpoint_identity(tempdir: &Path) {
    fs::create_dir_all(tempdir.join("endpoint-identity")).unwrap();
    fs::write(
        tempdir.join("endpoint-identity/identity.key"),
        runewarp::IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
}

fn write_service_cert(
    dir: &Path,
    name: &str,
    sans: &[&str],
) -> (std::path::PathBuf, std::path::PathBuf) {
    let key = KeyPair::generate().unwrap();
    let mut params =
        CertificateParams::new(sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()).unwrap();
    params.is_ca = IsCa::NoCa;
    let cert = params.self_signed(&key).unwrap();
    let cert_path = dir.join(format!("{name}.crt"));
    let key_path = dir.join(format!("{name}.key"));
    fs::write(&cert_path, cert.pem()).unwrap();
    fs::write(&key_path, key.serialize_pem()).unwrap();
    (cert_path, key_path)
}

#[test]
fn endpoint_config_rejects_empty_relays() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    write_base_endpoint_identity(directory.path());
    let path = directory.path().join("config.toml");
    fs::write(
        &path,
        r#"
relays = []
identity-key = "endpoint-identity/identity.key"

[[service]]
backend = "localhost:8443"
"#,
    )?;
    let error = load_endpoint_config(&path)
        .expect_err("static Endpoints require at least one Relay address");
    assert!(
        error.to_string().contains("relays must not be empty"),
        "{error}"
    );
    Ok(())
}

#[test]
fn static_endpoint_config_limits_relays_to_256() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    write_base_endpoint_identity(directory.path());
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
relays = [{addresses}]
identity-key = "endpoint-identity/identity.key"

[[service]]
backend = "localhost:8443"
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
            Ok(_) => panic!("257 distinct Relay addresses must be rejected"),
            Err(error) if count == 257 => {
                let message = error.to_string();
                assert!(
                    message.contains("relays")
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
fn endpoint_config_accepts_proxy_v2_and_rejects_v1() {
    let tempdir = tempdir().unwrap();
    write_base_endpoint_identity(tempdir.path());
    let path = tempdir.path().join("config.toml");
    fs::write(
        &path,
        r#"
relays = ["tunnel.example.test"]
identity-key = "endpoint-identity/identity.key"

[[service]]
backend = "localhost:8443"
proxy-protocol = "v2"
"#,
    )
    .unwrap();
    let settings = load_endpoint_config(&path).unwrap();
    assert_eq!(
        settings.services[0].proxy_protocol,
        Some(runewarp::ProxyProtocolVersion::V2)
    );

    fs::write(
        &path,
        r#"
relays = ["tunnel.example.test"]
identity-key = "endpoint-identity/identity.key"

[[service]]
backend = "localhost:8443"
proxy-protocol = "v1"
"#,
    )
    .unwrap();
    let error = load_endpoint_config(&path).unwrap_err().to_string();
    assert!(
        error.contains("service[].proxy-protocol must be \"v2\""),
        "{error}"
    );
}

#[test]
fn endpoint_config_accepts_exact_match_services_explicit_port_and_fanout() {
    let tempdir = tempdir().unwrap();
    write_base_endpoint_identity(tempdir.path());
    let path = tempdir.path().join("config.toml");
    fs::write(
        &path,
        r#"
relays = ["Tunnel.Example.Test.", "backup.example.test:9443"]
identity-key = "endpoint-identity/identity.key"

[[service]]
hostnames = ["App.Example.Test.", "api.example.test"]
backend = "localhost:8443"
"#,
    )
    .unwrap();

    let settings = load_endpoint_config(&path).unwrap();
    assert_eq!(settings.relay_hostname.as_str(), "tunnel.example.test");
    assert_eq!(settings.relay_port, 443);
    assert_eq!(settings.relay_addresses.len(), 2);
    assert_eq!(
        settings.relay_addresses[1].hostname().as_str(),
        "backup.example.test"
    );
    assert_eq!(settings.relay_addresses[1].port(), 9443);
    assert_eq!(settings.log_level, LogLevel::Info);
    assert_eq!(settings.services[0].tls_mode, EndpointTlsMode::Passthrough);
    assert_eq!(
        settings.services[0].public_hostnames,
        Some(vec![
            public_hostname("app.example.test").into(),
            public_hostname("api.example.test").into(),
        ])
    );
}

#[test]
fn endpoint_config_rejects_duplicate_relays_ip_literals_and_invalid_ports() {
    let tempdir = tempdir().unwrap();
    write_base_endpoint_identity(tempdir.path());
    let path = tempdir.path().join("config.toml");

    for (relays, expected) in [
        (
            r#"["Tunnel.Example.Test.", "tunnel.example.test:443"]"#,
            "duplicate Relay address `tunnel.example.test:443`",
        ),
        (r#"["127.0.0.1:443"]"#, "IP literals are not supported"),
        (
            r#"["tunnel.example.test:65536"]"#,
            "port must be a valid u16",
        ),
    ] {
        fs::write(
            &path,
            format!(
                r#"
relays = {relays}
identity-key = "endpoint-identity/identity.key"

[[service]]
backend = "localhost:8443"
"#
            ),
        )
        .unwrap();
        let error = load_endpoint_config(&path).unwrap_err().to_string();
        assert!(error.contains(expected), "{relays}: {error}");
    }
}

#[test]
fn endpoint_config_accepts_ca_file_and_fails_closed_on_invalid_bundle() {
    let tempdir = tempdir().unwrap();
    write_base_endpoint_identity(tempdir.path());
    let cert = generate_simple_self_signed(vec!["tunnel.example.test".to_owned()]).unwrap();
    fs::write(tempdir.path().join("relay.crt"), cert.cert.pem()).unwrap();
    let path = tempdir.path().join("config.toml");
    fs::write(
        &path,
        r#"
relays = ["tunnel.example.test"]
ca-file = "relay.crt"
identity-key = "endpoint-identity/identity.key"

[[service]]
backend = "localhost:8443"
"#,
    )
    .unwrap();

    let settings = load_endpoint_config(&path).unwrap();
    assert_eq!(
        settings.relay_trust,
        RelayTrust::CaFile(tempdir.path().join("relay.crt"))
    );

    fs::write(tempdir.path().join("relay.crt"), "not a pem").unwrap();
    let err = load_endpoint_config(&path).unwrap_err().to_string();
    assert!(err.contains("ca-file"), "{err}");
}

#[test]
fn endpoint_config_rejects_v02_tables_and_removed_keys() {
    let tempdir = tempdir().unwrap();
    let path = tempdir.path().join("config.toml");
    fs::write(
        &path,
        r#"
[client]
server-address = "tunnel.example.test"
server-trust = "ca-file"
public-cert-dir = "certs"
"#,
    )
    .unwrap();
    let message = load_endpoint_config(&path).unwrap_err().to_string();
    assert!(message.contains("unknown field `client`"), "{message}");

    fs::write(
        &path,
        r#"
relays = ["tunnel.example.test"]
public-cert-dir = "certs"
server-trust = "system"
identity-dir = "identity"

[[service]]
backend = "localhost:8443"
"#,
    )
    .unwrap();
    let message = load_endpoint_config(&path).unwrap_err().to_string();
    assert!(
        message.contains("unknown field `public-cert-dir`"),
        "{message}"
    );
    assert!(
        message.contains("unknown field `server-trust`"),
        "{message}"
    );
    assert!(
        message.contains("unknown field `identity-dir`"),
        "{message}"
    );
}

#[test]
fn endpoint_config_validates_terminate_per_service_cert_and_key_files() {
    let tempdir = tempdir().unwrap();
    write_base_endpoint_identity(tempdir.path());
    let (cert_path, key_path) = write_service_cert(
        tempdir.path(),
        "app",
        &["app.example.test", "api.example.test"],
    );
    let path = tempdir.path().join("config.toml");
    fs::write(
        &path,
        r#"
relays = ["tunnel.example.test"]
identity-key = "endpoint-identity/identity.key"

[[service]]
hostnames = ["app.example.test", "api.example.test"]
backend = "localhost:8080"
tls-mode = "terminate"
cert-file = "app.crt"
key-file = "app.key"
"#,
    )
    .unwrap();

    let settings = load_endpoint_config(&path).unwrap();
    assert_eq!(settings.services[0].tls_mode, EndpointTlsMode::Terminate);
    assert_eq!(
        settings.services[0].certificate,
        Some(ServiceCertificateFiles {
            cert_file: cert_path,
            key_file: key_path,
        })
    );
    assert!(settings.acme.is_none());
}

#[test]
fn endpoint_config_rejects_invalid_terminate_cert_combinations() {
    let tempdir = tempdir().unwrap();
    write_base_endpoint_identity(tempdir.path());
    write_service_cert(tempdir.path(), "only-app", &["app.example.test"]);
    fs::create_dir(tempdir.path().join("acme-state")).unwrap();
    let path = tempdir.path().join("config.toml");

    // Missing both cert-file and key-file without [acme].
    fs::write(
        &path,
        r#"
relays = ["tunnel.example.test"]
identity-key = "endpoint-identity/identity.key"

[[service]]
hostnames = ["app.example.test"]
backend = "localhost:8080"
tls-mode = "terminate"
"#,
    )
    .unwrap();
    let err = load_endpoint_config(&path).unwrap_err().to_string();
    assert!(
        err.contains("service[].cert-file and service[].key-file are required when tls-mode = \"terminate\" without [acme]"),
        "{err}"
    );

    // Half-set cert-file without key-file.
    fs::write(
        &path,
        r#"
relays = ["tunnel.example.test"]
identity-key = "endpoint-identity/identity.key"

[[service]]
hostnames = ["app.example.test"]
backend = "localhost:8080"
tls-mode = "terminate"
cert-file = "only-app.crt"
"#,
    )
    .unwrap();
    let err = load_endpoint_config(&path).unwrap_err().to_string();
    assert!(err.contains("must both be set or both omitted"), "{err}");

    // cert-file on passthrough block.
    fs::write(
        &path,
        r#"
relays = ["tunnel.example.test"]
identity-key = "endpoint-identity/identity.key"

[[service]]
hostnames = ["app.example.test"]
backend = "localhost:8443"
tls-mode = "passthrough"
cert-file = "only-app.crt"
key-file = "only-app.key"
"#,
    )
    .unwrap();
    let err = load_endpoint_config(&path).unwrap_err().to_string();
    assert!(
        err.contains("allowed only when tls-mode = \"terminate\""),
        "{err}"
    );

    // Mutually exclusive with [acme].
    fs::write(
        &path,
        r#"
relays = ["tunnel.example.test"]
identity-key = "endpoint-identity/identity.key"

[acme]
email = "admin@example.test"
state-dir = "acme-state"

[[service]]
hostnames = ["app.example.test"]
backend = "localhost:8080"
tls-mode = "terminate"
cert-file = "only-app.crt"
key-file = "only-app.key"
"#,
    )
    .unwrap();
    let err = load_endpoint_config(&path).unwrap_err().to_string();
    assert!(err.contains("mutually exclusive"), "{err}");

    // Leaf SAN does not cover every hostname in the block.
    fs::write(
        &path,
        r#"
relays = ["tunnel.example.test"]
identity-key = "endpoint-identity/identity.key"

[[service]]
hostnames = ["app.example.test", "missing-san.example.test"]
backend = "localhost:8080"
tls-mode = "terminate"
cert-file = "only-app.crt"
key-file = "only-app.key"
"#,
    )
    .unwrap();
    let err = load_endpoint_config(&path).unwrap_err().to_string();
    assert!(err.contains("missing-san.example.test"), "{err}");

    // Mismatched key-file names both files clearly.
    write_service_cert(tempdir.path(), "wrong", &["other.example.test"]);
    fs::write(
        &path,
        r#"
relays = ["tunnel.example.test"]
identity-key = "endpoint-identity/identity.key"

[[service]]
hostnames = ["app.example.test"]
backend = "localhost:8080"
tls-mode = "terminate"
cert-file = "only-app.crt"
key-file = "wrong.key"
"#,
    )
    .unwrap();
    let err = load_endpoint_config(&path).unwrap_err().to_string();
    assert!(
        err.contains("wrong.key")
            && err.contains("only-app.crt")
            && err.contains("does not match cert-file"),
        "{err}"
    );

    // Terminate on catch-all is rejected.
    fs::write(
        &path,
        r#"
relays = ["tunnel.example.test"]
identity-key = "endpoint-identity/identity.key"

[[service]]
backend = "localhost:8080"
tls-mode = "terminate"
cert-file = "only-app.crt"
key-file = "only-app.key"
"#,
    )
    .unwrap();
    let err = load_endpoint_config(&path).unwrap_err().to_string();
    assert!(err.contains("requires explicit hostnames"), "{err}");
}

#[test]
fn endpoint_config_validates_acme_rules() {
    let tempdir = tempdir().unwrap();
    write_base_endpoint_identity(tempdir.path());
    fs::create_dir(tempdir.path().join("acme-state")).unwrap();
    let path = tempdir.path().join("config.toml");

    // Valid [acme].
    fs::write(
        &path,
        r#"
relays = ["tunnel.example.test"]
identity-key = "endpoint-identity/identity.key"

[acme]
email = "admin@example.test"
state-dir = "acme-state"

[[service]]
hostnames = ["app.example.test"]
backend = "localhost:8080"
tls-mode = "terminate"
"#,
    )
    .unwrap();
    let settings = load_endpoint_config(&path).unwrap();
    assert_eq!(
        settings.acme.as_ref().map(|a| a.email.as_str()),
        Some("admin@example.test")
    );

    // [acme] without any terminate block is rejected.
    fs::write(
        &path,
        r#"
relays = ["tunnel.example.test"]
identity-key = "endpoint-identity/identity.key"

[acme]
email = "admin@example.test"
state-dir = "acme-state"

[[service]]
hostnames = ["app.example.test"]
backend = "localhost:8443"
"#,
    )
    .unwrap();
    let err = load_endpoint_config(&path).unwrap_err().to_string();
    assert!(
        err.contains(
            "[acme] requires at least one [[service]] entry with tls-mode = \"terminate\""
        ),
        "{err}"
    );
}

#[test]
fn managed_endpoint_config_loads_without_relays_and_rejects_relays_with_control() {
    let tempdir = tempdir().unwrap();
    write_base_endpoint_identity(tempdir.path());
    let path = tempdir.path().join("config.toml");
    fs::write(
        &path,
        r#"
control = "control.example.test"
identity-key = "endpoint-identity/identity.key"

[[service]]
hostnames = ["app.example.test"]
backend = "localhost:8443"
"#,
    )
    .unwrap();

    let settings = load_endpoint_config(&path).unwrap();
    assert!(settings.relay_addresses.is_empty());
    assert_eq!(
        settings.control.expect("control").address.to_string(),
        "control.example.test"
    );

    fs::write(
        &path,
        r#"
control = "control.example.test"
relays = ["tunnel.example.test"]
identity-key = "endpoint-identity/identity.key"

[[service]]
hostnames = ["app.example.test"]
backend = "localhost:8443"
"#,
    )
    .unwrap();
    let err = load_endpoint_config(&path).unwrap_err().to_string();
    assert!(
        err.contains("relays and control are mutually exclusive"),
        "{err}"
    );
}

fn capacity_config(extra: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let directory = tempdir().unwrap();
    write_base_endpoint_identity(directory.path());
    let path = directory.path().join("config.toml");
    fs::write(
        &path,
        format!(
            "relays = [\"tunnel.example.test\"]\nidentity-key = \"endpoint-identity/identity.key\"\n{extra}\n\n[[service]]\nbackend = \"localhost:8443\"\n"
        ),
    )
    .unwrap();
    (directory, path)
}

#[test]
fn endpoint_visitor_capacity_metrics_listeners_and_shutdown_duration() {
    let (_dir, path) = capacity_config("");
    let defaults = load_endpoint_config(&path).unwrap();
    assert_eq!(defaults.max_visitor_streams, 16_384);
    assert!(defaults.metrics_bind_addresses.is_empty());
    assert_eq!(
        defaults.graceful_shutdown_duration,
        std::time::Duration::from_secs(60)
    );

    for value in [256, 512, 1_048_576] {
        let (_dir, path) = capacity_config(&format!("max-visitor-streams = {value}"));
        assert_eq!(
            load_endpoint_config(&path).unwrap().max_visitor_streams,
            value
        );
    }
    for value in ["0", "1", "255", "1048577", "-1", "1.5", "\"512\"", "true"] {
        let (_dir, path) = capacity_config(&format!("max-visitor-streams = {value}"));
        assert!(load_endpoint_config(&path).is_err(), "accepted {value}");
    }

    let (_dir, path) = capacity_config(r#"metrics-listeners = ["127.0.0.1:9101", "[::1]:9101"]"#);
    assert_eq!(
        load_endpoint_config(&path).unwrap().metrics_bind_addresses,
        vec![
            "127.0.0.1:9101".parse().unwrap(),
            "[::1]:9101".parse().unwrap()
        ]
    );

    let (_dir, path) = capacity_config("metrics-listeners = []");
    assert!(
        load_endpoint_config(&path)
            .unwrap_err()
            .to_string()
            .contains("metrics-listeners")
    );

    let (_dir, path) = capacity_config(r#"metrics-listeners = ["metrics.example.test:9101"]"#);
    assert!(
        load_endpoint_config(&path)
            .unwrap_err()
            .to_string()
            .contains("metrics-listeners")
    );

    for (value, expected) in [("\"0s\"", 0), ("\"45s\"", 45_000), ("\"1500ms\"", 1_500)] {
        let (_dir, path) = capacity_config(&format!("graceful-shutdown-duration = {value}"));
        assert_eq!(
            load_endpoint_config(&path)
                .unwrap()
                .graceful_shutdown_duration,
            std::time::Duration::from_millis(expected)
        );
    }
    let (_dir, path) = capacity_config("graceful-shutdown-duration = \"abc\"");
    assert!(
        load_endpoint_config(&path)
            .unwrap_err()
            .to_string()
            .contains("graceful-shutdown-duration is invalid")
    );
}

#[test]
fn endpoint_config_rejects_the_serve_block_name() {
    let tempdir = tempdir().unwrap();
    write_base_endpoint_identity(tempdir.path());
    let path = tempdir.path().join("config.toml");
    fs::write(
        &path,
        r#"
relays = ["tunnel.example.test"]

[[serve]]
backend = "localhost:8443"
"#,
    )
    .unwrap();
    let message = load_endpoint_config(&path).unwrap_err().to_string();
    assert!(message.contains("unknown field `serve`"), "{message}");
}

fn load_endpoint_services(services: &str, sans: &[&str]) -> Result<Vec<String>, String> {
    let directory = tempdir().map_err(|error| error.to_string())?;
    write_base_endpoint_identity(directory.path());
    write_service_cert(directory.path(), "service", sans);
    fs::create_dir_all(directory.path().join("acme-state")).map_err(|error| error.to_string())?;
    let path = directory.path().join("config.toml");
    fs::write(
        &path,
        format!(
            r#"
relays = ["tunnel.example.test"]
identity-key = "endpoint-identity/identity.key"
{services}
"#
        ),
    )
    .map_err(|error| error.to_string())?;
    load_endpoint_config(&path)
        .map(|settings| {
            settings
                .services
                .iter()
                .flat_map(|service| service.public_hostnames.iter().flatten())
                .map(ToString::to_string)
                .collect()
        })
        .map_err(|error| error.to_string())
}

#[test]
fn endpoint_config_accepts_wildcard_services_beside_exact_carve_outs() {
    let services = r#"
[[service]]
hostnames = ["*.Preview.Example.Test."]
backend = "localhost:8443"

[[service]]
hostnames = ["carve.preview.example.test"]
backend = "localhost:9443"
"#;

    assert_eq!(
        load_endpoint_services(services, &["unused.example.test"]),
        Ok(vec![
            "*.preview.example.test".to_owned(),
            "carve.preview.example.test".to_owned()
        ])
    );
}

#[test]
fn endpoint_config_rejects_the_same_wildcard_on_two_services() {
    let services = r#"
[[service]]
hostnames = ["*.example.test"]
backend = "localhost:8443"

[[service]]
hostnames = ["*.EXAMPLE.test"]
backend = "localhost:9443"
"#;

    let error = load_endpoint_services(services, &["unused.example.test"]).unwrap_err();
    assert!(
        error.contains("service[].hostnames must be unique after normalization: *.example.test"),
        "{error}"
    );
}

#[test]
fn endpoint_config_checks_wildcard_service_certificates_cover_the_wildcard() {
    let services = r#"
[[service]]
hostnames = ["*.preview.example.test"]
backend = "localhost:8080"
tls-mode = "terminate"
cert-file = "service.crt"
key-file = "service.key"
"#;

    assert!(load_endpoint_services(services, &["*.preview.example.test"]).is_ok());

    for sans in [&["*.example.test"][..], &["app.preview.example.test"][..]] {
        let error = load_endpoint_services(services, sans).unwrap_err();
        assert!(
            error.contains("Service TLS material is invalid")
                && error.contains("*.preview.example.test"),
            "{sans:?}: {error}"
        );
    }
}

#[test]
fn endpoint_config_rejects_endpoint_acme_with_a_terminating_wildcard_service() {
    let acme = r#"
[acme]
email = "admin@example.test"
state-dir = "acme-state"
"#;
    let terminating = format!(
        r#"{acme}
[[service]]
hostnames = ["app.example.test", "*.preview.example.test"]
backend = "localhost:8080"
tls-mode = "terminate"
"#
    );

    let error = load_endpoint_services(&terminating, &["unused.example.test"]).unwrap_err();
    assert!(
        error.contains(
            "[acme] cannot be combined with a wildcard in service[].hostnames when tls-mode = \"terminate\""
        ),
        "{error}"
    );

    let passthrough_wildcard = format!(
        r#"{acme}
[[service]]
hostnames = ["app.example.test"]
backend = "localhost:8080"
tls-mode = "terminate"

[[service]]
hostnames = ["*.preview.example.test"]
backend = "localhost:8443"
"#
    );
    assert_eq!(
        load_endpoint_services(&passthrough_wildcard, &["unused.example.test"]).map(|_| ()),
        Ok(())
    );
}
