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
backend = "tls://localhost:8443"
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
backend = "tls://localhost:8443"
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
backend = "tls://localhost:8443"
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
backend = "tls://localhost:8443"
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
backend = "tls://localhost:8443"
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
backend = "tls://localhost:8443"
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
backend = "tls://localhost:8443"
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
backend = "tls://localhost:8443"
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
backend = "tcp://localhost:8080"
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
backend = "tcp://localhost:8080"
"#,
    )
    .unwrap();
    let err = load_endpoint_config(&path).unwrap_err().to_string();
    assert!(
        err.contains(
            "service[] with a tcp:// backend needs a certificate: set its cert-file and key-file, or enable ACME with [acme] or --acme to issue one"
        ),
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
backend = "tcp://localhost:8080"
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
backend = "tls://localhost:8443"
cert-file = "only-app.crt"
key-file = "only-app.key"
"#,
    )
    .unwrap();
    let err = load_endpoint_config(&path).unwrap_err().to_string();
    assert!(err.contains("allowed only with a tcp:// backend"), "{err}");

    // Leaf SAN does not cover every hostname in the block.
    fs::write(
        &path,
        r#"
relays = ["tunnel.example.test"]
identity-key = "endpoint-identity/identity.key"

[[service]]
hostnames = ["app.example.test", "missing-san.example.test"]
backend = "tcp://localhost:8080"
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
backend = "tcp://localhost:8080"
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
backend = "tcp://localhost:8080"
cert-file = "only-app.crt"
key-file = "only-app.key"
"#,
    )
    .unwrap();
    let err = load_endpoint_config(&path).unwrap_err().to_string();
    assert!(
        err.contains("service[].backend tcp:// requires hostnames"),
        "{err}"
    );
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
backend = "tcp://localhost:8080"
"#,
    )
    .unwrap();
    let settings = load_endpoint_config(&path).unwrap();
    assert_eq!(
        settings.acme.as_ref().and_then(|a| a.email.as_deref()),
        Some("admin@example.test")
    );

    // [acme] without any Service needing it still loads; startup warns instead.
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
backend = "tls://localhost:8443"
"#,
    )
    .unwrap();
    assert!(load_endpoint_config(&path).unwrap().acme.is_some());
}

#[test]
fn endpoint_config_mixes_per_service_files_and_acme() {
    let tempdir = tempdir().unwrap();
    write_base_endpoint_identity(tempdir.path());
    let (cert_file, key_file) = write_service_cert(tempdir.path(), "own", &["own.example.test"]);
    fs::create_dir(tempdir.path().join("acme-state")).unwrap();
    let path = tempdir.path().join("config.toml");
    fs::write(
        &path,
        r#"
relays = ["tunnel.example.test"]
identity-key = "endpoint-identity/identity.key"

[acme]
state-dir = "acme-state"

[[service]]
hostnames = ["own.example.test"]
backend = "tcp://localhost:8080"
cert-file = "own.crt"
key-file = "own.key"

[[service]]
hostnames = ["issued.example.test"]
backend = "tcp://localhost:8081"
"#,
    )
    .unwrap();

    let settings = load_endpoint_config(&path).unwrap();

    assert!(settings.acme.is_some());
    assert_eq!(
        settings.services[0].certificate,
        Some(ServiceCertificateFiles {
            cert_file,
            key_file
        })
    );
    assert_eq!(settings.services[1].certificate, None);
}

fn write_endpoint_acme_config(directory: &Path, acme: &str) -> std::path::PathBuf {
    write_base_endpoint_identity(directory);
    fs::create_dir_all(directory.join("acme-state")).unwrap();
    let path = directory.join("config.toml");
    fs::write(
        &path,
        format!(
            r#"
relays = ["tunnel.example.test"]
identity-key = "endpoint-identity/identity.key"

[acme]
{acme}
state-dir = "acme-state"

[[service]]
hostnames = ["app.example.test"]
backend = "tcp://localhost:8080"
"#
        ),
    )
    .unwrap();
    path
}

#[test]
fn endpoint_acme_without_email_registers_without_a_contact() {
    let tempdir = tempdir().unwrap();
    let path = write_endpoint_acme_config(tempdir.path(), "");

    let settings = load_endpoint_config(&path).unwrap();

    let acme = settings.acme.expect("[acme] is configured");
    assert_eq!(acme.email, None);
    assert_eq!(acme.state_directory, tempdir.path().join("acme-state"));
}

#[test]
fn endpoint_acme_rejects_an_explicit_empty_email() {
    let tempdir = tempdir().unwrap();
    let path = write_endpoint_acme_config(tempdir.path(), r#"email = """#);

    let error = load_endpoint_config(&path).unwrap_err().to_string();

    assert!(
        error.contains(
            "acme.email must not be empty; omit it to register the ACME account without a contact"
        ),
        "{error}"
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
backend = "tls://localhost:8443"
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
backend = "tls://localhost:8443"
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
            "relays = [\"tunnel.example.test\"]\nidentity-key = \"endpoint-identity/identity.key\"\n{extra}\n\n[[service]]\nbackend = \"tls://localhost:8443\"\n"
        ),
    )
    .unwrap();
    (directory, path)
}

#[test]
fn endpoint_visitor_capacity_metrics_listeners_and_shutdown_duration() {
    let (_dir, path) = capacity_config("");
    let defaults = load_endpoint_config(&path).unwrap();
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
backend = "tls://localhost:8443"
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
backend = "tls://localhost:8443"

[[service]]
hostnames = ["carve.preview.example.test"]
backend = "tls://localhost:9443"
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
backend = "tls://localhost:8443"

[[service]]
hostnames = ["*.EXAMPLE.test"]
backend = "tls://localhost:9443"
"#;

    let error = load_endpoint_services(services, &["unused.example.test"]).unwrap_err();
    assert!(
        error.contains("service[].hostnames must be unique after normalization: *.example.test"),
        "{error}"
    );
}

#[test]
fn endpoint_config_accepts_one_catch_all_beside_named_services() {
    let services = r#"
[[service]]
backend = "tls://localhost:8443"

[[service]]
hostnames = ["media.example.test"]
backend = "tcp://localhost:8096"
cert-file = "service.crt"
key-file = "service.key"
"#;

    assert_eq!(
        load_endpoint_services(services, &["media.example.test"]),
        Ok(vec!["media.example.test".to_owned()])
    );
}

#[test]
fn endpoint_config_rejects_a_second_catch_all_service_once() {
    let services = r#"
[[service]]
backend = "tls://localhost:8443"

[[service]]
hostnames = ["app.example.test"]
backend = "tls://localhost:9443"

[[service]]
backend = "tls://localhost:7443"
"#;

    let error = load_endpoint_services(services, &["unused.example.test"]).unwrap_err();
    let message = "service[].hostnames may be omitted on at most one [[service]] entry, the Catch-all Service";
    assert_eq!(error.matches(message).count(), 1, "{error}");
}

#[test]
fn endpoint_config_checks_wildcard_service_certificates_cover_the_wildcard() {
    let services = r#"
[[service]]
hostnames = ["*.preview.example.test"]
backend = "tcp://localhost:8080"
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
fn endpoint_config_requires_certificate_files_for_a_terminating_wildcard_service() {
    let acme = r#"
[acme]
email = "admin@example.test"
state-dir = "acme-state"
"#;
    let wildcard_message = "service[] with a tcp:// backend and a wildcard in hostnames needs its own cert-file and key-file; Endpoint ACME issues exact hostnames only";
    for prefix in [acme, ""] {
        let terminating = format!(
            r#"{prefix}
[[service]]
hostnames = ["app.example.test", "*.preview.example.test"]
backend = "tcp://localhost:8080"
"#
        );
        let error = load_endpoint_services(&terminating, &["unused.example.test"]).unwrap_err();
        assert!(error.contains(wildcard_message), "{error}");
    }

    // With its own files, a wildcard Service terminates beside [acme].
    let with_files = format!(
        r#"{acme}
[[service]]
hostnames = ["*.preview.example.test"]
backend = "tcp://localhost:8080"
cert-file = "service.crt"
key-file = "service.key"
"#
    );
    assert_eq!(
        load_endpoint_services(&with_files, &["*.preview.example.test"]),
        Ok(vec!["*.preview.example.test".to_owned()])
    );

    let passthrough_wildcard = format!(
        r#"{acme}
[[service]]
hostnames = ["app.example.test"]
backend = "tcp://localhost:8080"

[[service]]
hostnames = ["*.preview.example.test"]
backend = "tls://localhost:8443"
"#
    );
    assert_eq!(
        load_endpoint_services(&passthrough_wildcard, &["unused.example.test"]).map(|_| ()),
        Ok(())
    );
}

fn endpoint_acme_directory(acme: &str) -> Result<(String, Option<std::path::PathBuf>), String> {
    let tempdir = tempdir().unwrap();
    fs::write(
        tempdir.path().join("acme-ca.pem"),
        rcgen::generate_simple_self_signed(vec!["acme.example.test".to_owned()])
            .unwrap()
            .cert
            .pem(),
    )
    .unwrap();
    fs::write(tempdir.path().join("not-pem.pem"), "not a certificate").unwrap();
    let path = write_endpoint_acme_config(tempdir.path(), acme);
    let settings = load_endpoint_config(&path).map_err(|error| error.to_string())?;
    let acme = settings.acme.expect("[acme] is configured");
    Ok((acme.directory, acme.directory_ca_file))
}

#[test]
fn endpoint_acme_directory_defaults_to_lets_encrypt_production_with_system_roots() {
    assert_eq!(
        endpoint_acme_directory(""),
        Ok((
            "https://acme-v02.api.letsencrypt.org/directory".to_owned(),
            None
        ))
    );
}

#[test]
fn endpoint_acme_accepts_a_custom_directory_and_resolves_its_ca_file() {
    let (directory, directory_ca_file) = endpoint_acme_directory(
        r#"
directory = "https://acme.example.test:14000/dir"
directory-ca-file = "acme-ca.pem"
"#,
    )
    .unwrap();
    assert_eq!(directory, "https://acme.example.test:14000/dir");
    let directory_ca_file = directory_ca_file.expect("directory-ca-file is set");
    assert!(directory_ca_file.is_absolute(), "{directory_ca_file:?}");
    assert!(directory_ca_file.ends_with("acme-ca.pem"));
}

#[test]
fn endpoint_acme_rejects_an_invalid_directory_or_ca_file() {
    for (acme, expected) in [
        (
            r#"directory = "http://acme.example.test/dir""#,
            "acme.directory must be a valid https URL",
        ),
        (
            r#"directory = "not a url""#,
            "acme.directory must be a valid https URL",
        ),
        (
            r#"directory = "https://acme.example.test:bogus/dir""#,
            "acme.directory must be a valid https URL",
        ),
        (
            r#"directory = "https://acme.example.test:65536/dir""#,
            "acme.directory must be a valid https URL",
        ),
        (
            r#"directory = "https://acme.example.test:0/dir""#,
            "acme.directory must be a valid https URL",
        ),
        (
            r#"directory-ca-file = "missing.pem""#,
            "acme.directory-ca-file file not found",
        ),
        (
            r#"directory-ca-file = "not-pem.pem""#,
            "acme.directory-ca-file is invalid",
        ),
        (
            r#"directory-ca-file = """#,
            "acme.directory-ca-file must not be empty",
        ),
        (r#"eab-kid = "kid""#, "unknown field `eab-kid`"),
    ] {
        let error = endpoint_acme_directory(acme).unwrap_err();
        assert!(error.contains(expected), "{acme}: {error}");
    }
}

/// Loads one `[[service]]` with `backend` and returns its mode and address, or the error.
fn load_backend_target(service: &str) -> Result<(EndpointTlsMode, String), String> {
    let acme_and_service = format!("[acme]\nstate-dir = \"acme-state\"\n\n[[service]]\n{service}");
    let directory = tempdir().map_err(|error| error.to_string())?;
    write_base_endpoint_identity(directory.path());
    fs::create_dir_all(directory.path().join("acme-state")).map_err(|error| error.to_string())?;
    let path = directory.path().join("config.toml");
    fs::write(
        &path,
        format!(
            "relays = [\"tunnel.example.test\"]\nidentity-key = \"endpoint-identity/identity.key\"\n{acme_and_service}\n"
        ),
    )
    .map_err(|error| error.to_string())?;
    load_endpoint_config(&path)
        .map(|settings| {
            let service = &settings.services[0];
            (service.tls_mode.clone(), service.backend_address.clone())
        })
        .map_err(|error| error.to_string())
}

#[test]
fn service_backend_scheme_selects_terminate_or_passthrough() {
    assert_eq!(
        load_backend_target(
            "hostnames = [\"app.example.test\"]\nbackend = \"tcp://127.0.0.1:8096\""
        ),
        Ok((EndpointTlsMode::Terminate, "127.0.0.1:8096".to_owned()))
    );
    assert_eq!(
        load_backend_target(
            "hostnames = [\"app.example.test\"]\nbackend = \"tls://nas.internal:5001\""
        ),
        Ok((EndpointTlsMode::Passthrough, "nas.internal:5001".to_owned()))
    );
    assert_eq!(
        load_backend_target("backend = \"tls://[::1]:8443\""),
        Ok((EndpointTlsMode::Passthrough, "[::1]:8443".to_owned()))
    );
}

#[test]
fn service_backend_rejects_reserved_http_and_malformed_targets() {
    for (backend, expected) in [
        ("quic://127.0.0.1:443", "reserved scheme `quic://`"),
        ("udp://127.0.0.1:53", "reserved scheme `udp://`"),
        ("dtls://127.0.0.1:443", "reserved scheme `dtls://`"),
        (
            "http://127.0.0.1:8096",
            "use tcp://HOST:PORT when the app speaks plain HTTP",
        ),
        (
            "https://127.0.0.1:8443",
            "or tls://HOST:PORT when the app serves TLS itself",
        ),
        ("ftp://127.0.0.1:21", "unsupported scheme `ftp://`"),
        ("tls://127.0.0.1:0", "invalid port `0`; use 1-65535"),
        (
            "tls://::1:443",
            "IPv6 address without brackets; write it as [::1]:443",
        ),
        ("tls://a:1,tls://b:2", "lists are reserved for future use"),
    ] {
        let error = load_backend_target(&format!("backend = \"{backend}\"")).unwrap_err();
        assert!(
            error.contains(&format!("service[].backend `{backend}`")) && error.contains(expected),
            "{backend}: {error}"
        );
    }
}

#[test]
fn service_backend_without_scheme_or_with_tls_mode_fails_with_the_new_spelling() {
    let error = load_backend_target("backend = \"127.0.0.1:8443\"").unwrap_err();
    assert!(
        error.contains(
            "service[].backend `127.0.0.1:8443` needs a scheme: use \"tls://127.0.0.1:8443\" for TLS passthrough"
        ) && error.contains("\"tcp://127.0.0.1:8443\" for Terminate mode"),
        "{error}"
    );

    for (tls_mode, scheme) in [("terminate", "tcp"), ("passthrough", "tls")] {
        let error = load_backend_target(&format!(
            "hostnames = [\"app.example.test\"]\nbackend = \"localhost:8080\"\ntls-mode = \"{tls_mode}\""
        ))
        .unwrap_err();
        assert!(
            error.contains(&format!(
                "service[].tls-mode was removed; write backend = \"{scheme}://localhost:8080\" instead of tls-mode = \"{tls_mode}\""
            )),
            "{error}"
        );
        assert!(!error.contains("needs a scheme"), "{error}");
    }

    let error =
        load_backend_target("backend = \"tls://localhost:8443\"\ntls-mode = false").unwrap_err();
    assert!(
        error.contains("service[].tls-mode was removed; the backend scheme sets the mode"),
        "{error}"
    );

    let error = load_backend_target(
        "hostnames = [\"app.example.test\"]\nbackend = \"tcp://localhost:8080\"\ntls-mode = \"terminate\"",
    )
    .unwrap_err();
    assert!(
        error.contains("service[].tls-mode was removed; the backend scheme sets the mode"),
        "{error}"
    );
}

#[test]
fn catch_all_service_must_use_tls() {
    let error = load_backend_target("backend = \"tcp://127.0.0.1:8096\"").unwrap_err();
    assert!(
        error.contains("tcp:// requires hostnames: a Service without hostnames passes TLS through to every admitted hostname (use tls://); terminating needs at least one hostname"),
        "{error}"
    );
}

#[test]
fn service_backend_accepts_hostnames_and_ip_literals_case_insensitively() {
    for (backend, mode, address) in [
        (
            "TLS://10.0.0.1:443",
            EndpointTlsMode::Passthrough,
            "10.0.0.1:443",
        ),
        (
            "tls://[fe80::1]:65535",
            EndpointTlsMode::Passthrough,
            "[fe80::1]:65535",
        ),
        (
            "tls://app_1.internal.:8443",
            EndpointTlsMode::Passthrough,
            "app_1.internal.:8443",
        ),
    ] {
        assert_eq!(
            load_backend_target(&format!("backend = \"{backend}\"")),
            Ok((mode, address.to_owned())),
            "{backend}"
        );
    }
}

#[test]
fn service_backend_rejects_malformed_host_port() {
    for backend in [
        "tls://",
        "tls://host",
        "tls://:443",
        "tls://host:",
        "tls://host:65536",
        "tls://host:443/path",
        "tls://user@host:443",
        "tls://[::1:443",
        "tls://[not-v6]:443",
        "tls://bad host:443",
    ] {
        let error = load_backend_target(&format!("backend = \"{backend}\"")).unwrap_err();
        assert!(
            error.contains(&format!("service[].backend `{backend}`")),
            "{backend}: {error}"
        );
    }
}
