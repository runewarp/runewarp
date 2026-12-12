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
visitor-hostnames = ["*"]
backend = "tcp://localhost:8443"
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
visitor-hostnames = ["*"]
backend = "tcp://localhost:8443"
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
visitor-hostnames = ["*"]
backend = "tcp://localhost:8443"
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
visitor-hostnames = ["*"]
backend = "tcp://localhost:8443"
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
visitor-hostnames = ["App.Example.Test.", "api.example.test"]
backend = "tcp://localhost:8443"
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
visitor-hostnames = ["*"]
backend = "tcp://localhost:8443"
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
visitor-hostnames = ["*"]
backend = "tcp://localhost:8443"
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
visitor-hostnames = ["app.example.test", "api.example.test"]
backend = "tcp://localhost:8080"
visitor-tls = "terminate"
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
visitor-hostnames = ["app.example.test"]
backend = "tcp://localhost:8080"
visitor-tls = "terminate"
"#,
    )
    .unwrap();
    let err = load_endpoint_config(&path).unwrap_err().to_string();
    assert!(
        err.contains(
            "service[] with visitor-tls = \"terminate\" needs a certificate: set its cert-file and key-file, or enable ACME with [acme] or --acme to issue one"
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
visitor-hostnames = ["app.example.test"]
backend = "tcp://localhost:8080"
visitor-tls = "terminate"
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
visitor-hostnames = ["app.example.test"]
backend = "tcp://localhost:8443"
cert-file = "only-app.crt"
key-file = "only-app.key"
"#,
    )
    .unwrap();
    let err = load_endpoint_config(&path).unwrap_err().to_string();
    assert!(
        err.contains("allowed only with visitor-tls = \"terminate\""),
        "{err}"
    );

    // Leaf SAN does not cover every hostname in the block.
    fs::write(
        &path,
        r#"
relays = ["tunnel.example.test"]
identity-key = "endpoint-identity/identity.key"

[[service]]
visitor-hostnames = ["app.example.test", "missing-san.example.test"]
backend = "tcp://localhost:8080"
visitor-tls = "terminate"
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
visitor-hostnames = ["app.example.test"]
backend = "tcp://localhost:8080"
visitor-tls = "terminate"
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
visitor-hostnames = ["*"]
backend = "tcp://localhost:8080"
visitor-tls = "terminate"
cert-file = "only-app.crt"
key-file = "only-app.key"
"#,
    )
    .unwrap();
    let err = load_endpoint_config(&path).unwrap_err().to_string();
    assert!(
        err.contains("service[].visitor-tls = \"terminate\" needs named visitor-hostnames"),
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
visitor-hostnames = ["app.example.test"]
backend = "tcp://localhost:8080"
visitor-tls = "terminate"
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
visitor-hostnames = ["app.example.test"]
backend = "tcp://localhost:8443"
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
visitor-hostnames = ["own.example.test"]
backend = "tcp://localhost:8080"
visitor-tls = "terminate"
cert-file = "own.crt"
key-file = "own.key"

[[service]]
visitor-hostnames = ["issued.example.test"]
backend = "tcp://localhost:8081"
visitor-tls = "terminate"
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
visitor-hostnames = ["app.example.test"]
backend = "tcp://localhost:8080"
visitor-tls = "terminate"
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
visitor-hostnames = ["app.example.test"]
backend = "tcp://localhost:8443"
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
visitor-hostnames = ["app.example.test"]
backend = "tcp://localhost:8443"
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
            "relays = [\"tunnel.example.test\"]\nidentity-key = \"endpoint-identity/identity.key\"\n{extra}\n\n[[service]]\nvisitor-hostnames = [\"*\"]\nbackend = \"tcp://localhost:8443\"\n"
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
fn endpoint_config_accepts_one_catch_all_beside_named_services() {
    let services = r#"
[[service]]
visitor-hostnames = ["*"]
backend = "tcp://localhost:8443"

[[service]]
visitor-hostnames = ["media.example.test"]
backend = "tcp://localhost:8096"
visitor-tls = "terminate"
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
visitor-hostnames = ["*"]
backend = "tcp://localhost:8443"

[[service]]
visitor-hostnames = ["app.example.test"]
backend = "tcp://localhost:9443"

[[service]]
visitor-hostnames = ["*"]
backend = "tcp://localhost:7443"
"#;

    let error = load_endpoint_services(services, &["unused.example.test"]).unwrap_err();
    let message = "service[].visitor-hostnames = [\"*\"] may appear on at most one [[service]] entry, the Catch-all Service";
    assert_eq!(error.matches(message).count(), 1, "{error}");
}

#[test]
fn endpoint_config_checks_wildcard_service_certificates_cover_the_wildcard() {
    let services = r#"
[[service]]
visitor-hostnames = ["*.preview.example.test"]
backend = "tcp://localhost:8080"
visitor-tls = "terminate"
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
    let wildcard_message = "service[] with visitor-tls = \"terminate\" and a wildcard in visitor-hostnames needs its own cert-file and key-file; Endpoint ACME issues exact hostnames only";
    for prefix in [acme, ""] {
        let terminating = format!(
            r#"{prefix}
[[service]]
visitor-hostnames = ["app.example.test", "*.preview.example.test"]
backend = "tcp://localhost:8080"
visitor-tls = "terminate"
"#
        );
        let error = load_endpoint_services(&terminating, &["unused.example.test"]).unwrap_err();
        assert!(error.contains(wildcard_message), "{error}");
    }

    // With its own files, a wildcard Service terminates beside [acme].
    let with_files = format!(
        r#"{acme}
[[service]]
visitor-hostnames = ["*.preview.example.test"]
backend = "tcp://localhost:8080"
visitor-tls = "terminate"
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
visitor-hostnames = ["app.example.test"]
backend = "tcp://localhost:8080"
visitor-tls = "terminate"

[[service]]
visitor-hostnames = ["*.preview.example.test"]
backend = "tcp://localhost:8443"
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

/// Loads one `[[service]]` with `backend` and returns its TCP mode and address, or the error.
fn load_backend_target(service: &str) -> Result<(EndpointTlsMode, String), String> {
    load_backend_targets(service)
        .and_then(|(tcp, _)| tcp.ok_or_else(|| "no tcp:// target".to_owned()))
}

/// A Service's TCP target with its TLS mode, and its QUIC passthrough target.
type Targets = (Option<(EndpointTlsMode, String)>, Option<String>);

/// Loads one `[[service]]` and returns its targets, or the error.
fn load_backend_targets(service: &str) -> Result<Targets, String> {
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
            (
                service
                    .tcp_backend
                    .clone()
                    .map(|address| (service.tls_mode.clone(), address)),
                service.quic_backend.clone(),
            )
        })
        .map_err(|error| error.to_string())
}

#[test]
fn service_backend_rejects_http_and_malformed_targets() {
    for (backend, expected) in [
        (
            "http://127.0.0.1:8096",
            "use tcp://HOST:PORT, with visitor-tls = \"terminate\" when the app speaks plain HTTP",
        ),
        ("https://127.0.0.1:8443", "Runewarp forwards TCP, not HTTP"),
        ("ftp://127.0.0.1:21", "unsupported scheme `ftp://`"),
        ("tcp://127.0.0.1:0", "invalid port `0`; use 1-65535"),
        (
            "tcp://::1:443",
            "IPv6 address without brackets; write it as [::1]:443",
        ),
    ] {
        let error = load_backend_target(&format!(
            "visitor-hostnames = [\"*\"]\nbackend = \"{backend}\""
        ))
        .unwrap_err();
        assert!(
            error.contains(&format!("service[].backend `{backend}`")) && error.contains(expected),
            "{backend}: {error}"
        );
    }
}

#[test]
fn service_backend_accepts_hostnames_and_ip_literals_case_insensitively() {
    for (backend, mode, address) in [
        (
            "TCP://10.0.0.1:443",
            EndpointTlsMode::Passthrough,
            "10.0.0.1:443",
        ),
        (
            "tcp://[fe80::1]:65535",
            EndpointTlsMode::Passthrough,
            "[fe80::1]:65535",
        ),
        (
            "tcp://app_1.internal.:8443",
            EndpointTlsMode::Passthrough,
            "app_1.internal.:8443",
        ),
    ] {
        assert_eq!(
            load_backend_target(&format!(
                "visitor-hostnames = [\"*\"]\nbackend = \"{backend}\""
            )),
            Ok((mode, address.to_owned())),
            "{backend}"
        );
    }
}

#[test]
fn service_backend_rejects_malformed_host_port() {
    for backend in [
        "tcp://",
        "tcp://host",
        "tcp://:443",
        "tcp://host:",
        "tcp://host:65536",
        "tcp://host:443/path",
        "tcp://user@host:443",
        "tcp://[::1:443",
        "tcp://[not-v6]:443",
        "tcp://bad host:443",
    ] {
        let error = load_backend_target(&format!(
            "visitor-hostnames = [\"*\"]\nbackend = \"{backend}\""
        ))
        .unwrap_err();
        assert!(
            error.contains(&format!("service[].backend `{backend}`")),
            "{backend}: {error}"
        );
    }
}

#[test]
fn a_tcp_service_without_visitor_tls_passes_tls_through() {
    assert_eq!(
        load_backend_target(
            "visitor-hostnames = [\"app.example.test\"]\nbackend = \"tcp://127.0.0.1:8443\""
        ),
        Ok((EndpointTlsMode::Passthrough, "127.0.0.1:8443".to_owned()))
    );
    assert_eq!(
        load_backend_target(
            "visitor-hostnames = [\"app.example.test\"]\nbackend = \"tcp://127.0.0.1:8096\"\nvisitor-tls = \"terminate\""
        ),
        Ok((EndpointTlsMode::Terminate, "127.0.0.1:8096".to_owned()))
    );
    assert_eq!(
        load_backend_target(
            "visitor-hostnames = [\"app.example.test\"]\nbackend = \"tcp://127.0.0.1:8443\"\nvisitor-tls = \"passthrough\""
        ),
        Ok((EndpointTlsMode::Passthrough, "127.0.0.1:8443".to_owned()))
    );
    let error = load_backend_target(
        "visitor-hostnames = [\"app.example.test\"]\nbackend = \"tcp://127.0.0.1:8443\"\nvisitor-tls = \"off\"",
    )
    .unwrap_err();
    assert!(
        error.contains("service[].visitor-tls must be \"passthrough\" or \"terminate\""),
        "{error}"
    );
}

#[test]
fn service_visitor_hostnames_are_required_and_star_is_the_catch_all() {
    assert_eq!(
        load_backend_target("visitor-hostnames = [\"*\"]\nbackend = \"tcp://[::1]:8443\""),
        Ok((EndpointTlsMode::Passthrough, "[::1]:8443".to_owned()))
    );
    for (service, expected) in [
        (
            "backend = \"tcp://127.0.0.1:8443\"",
            "service[].visitor-hostnames is required",
        ),
        (
            "visitor-hostnames = []\nbackend = \"tcp://127.0.0.1:8443\"",
            "service[].visitor-hostnames must not be empty",
        ),
        (
            "visitor-hostnames = [\"*\", \"app.example.test\"]\nbackend = \"tcp://127.0.0.1:8443\"",
            "service[].visitor-hostnames: `*` must be the only visitor hostname",
        ),
        (
            "visitor-hostnames = [\"*\"]\nbackend = \"tcp://127.0.0.1:8080\"\nvisitor-tls = \"terminate\"",
            "service[].visitor-tls = \"terminate\" needs named visitor-hostnames",
        ),
        (
            "hostnames = [\"app.example.test\"]\nbackend = \"tcp://127.0.0.1:8443\"",
            "unknown field `hostnames`",
        ),
        (
            "visitor-hostnames = [\"app.example.test\"]\nbackend = \"tcp://127.0.0.1:8443\"\ntls-mode = \"passthrough\"",
            "unknown field `tls-mode`",
        ),
    ] {
        let error = load_backend_target(service).unwrap_err();
        assert!(error.contains(expected), "{service}: {error}");
    }
}

#[test]
fn service_certificate_files_need_visitor_tls_terminate() {
    let error = load_endpoint_services(
        r#"
[[service]]
visitor-hostnames = ["app.example.test"]
backend = "tcp://localhost:8443"
cert-file = "service.crt"
key-file = "service.key"
"#,
        &["app.example.test"],
    )
    .unwrap_err();
    assert!(
        error.contains(
            "service[].cert-file and service[].key-file are allowed only with visitor-tls = \"terminate\""
        ),
        "{error}"
    );
}

#[test]
fn service_backend_accepts_only_tcp_and_udp() {
    for (backend, expected) in [
        (
            "tls://127.0.0.1:443",
            "unsupported scheme `tls://`; use tcp://HOST:PORT",
        ),
        ("quic://127.0.0.1:443", "unsupported scheme `quic://`"),
        ("dtls://127.0.0.1:443", "unsupported scheme `dtls://`"),
        ("127.0.0.1:8443", "needs a scheme: use tcp://127.0.0.1:8443"),
        ("not a target", "must be tcp://HOST:PORT or udp://HOST:PORT"),
    ] {
        let error = load_backend_target(&format!(
            "visitor-hostnames = [\"*\"]\nbackend = \"{backend}\""
        ))
        .unwrap_err();
        assert!(
            error.contains(&format!("service[].backend `{backend}`")) && error.contains(expected),
            "{backend}: {error}"
        );
    }
}

#[test]
fn a_service_takes_a_target_list_with_one_target_per_transport() {
    let tcp = || (EndpointTlsMode::Passthrough, "127.0.0.1:8443".to_owned());
    for (service, expected) in [
        (
            "backend = [\"tcp://127.0.0.1:8443\", \"udp://127.0.0.1:8443\"]\nvisitor-quic = \"passthrough\"",
            (Some(tcp()), Some("127.0.0.1:8443".to_owned())),
        ),
        (
            "backend = [\"udp://[::1]:443\", \"TCP://127.0.0.1:8443\"]\nvisitor-quic = \"passthrough\"",
            (Some(tcp()), Some("[::1]:443".to_owned())),
        ),
        ("backend = [\"tcp://127.0.0.1:8443\"]", (Some(tcp()), None)),
        (
            "backend = \"udp://127.0.0.1:443\"\nvisitor-quic = \"passthrough\"",
            (None, Some("127.0.0.1:443".to_owned())),
        ),
    ] {
        for hostnames in ["\"app.example.test\"", "\"*\""] {
            assert_eq!(
                load_backend_targets(&format!("visitor-hostnames = [{hostnames}]\n{service}")),
                Ok(expected.clone()),
                "{service}"
            );
        }
    }
}

#[test]
fn a_service_rejects_bad_target_lists_and_quic_without_a_udp_target() {
    for (service, expected) in [
        ("backend = []", "service[].backend must not be empty"),
        (
            "backend = [\"tcp://127.0.0.1:1\", \"tcp://127.0.0.1:2\"]",
            "service[].backend has more than one tcp:// target",
        ),
        (
            "backend = [\"udp://127.0.0.1:1\", \"udp://127.0.0.1:2\"]\nvisitor-quic = \"passthrough\"",
            "service[].backend has more than one udp:// target",
        ),
        (
            "backend = [\"tcp://127.0.0.1:1\", \"http://127.0.0.1:2\"]",
            "service[].backend `http://127.0.0.1:2` uses `http://`",
        ),
        (
            "backend = \"udp://127.0.0.1:443\"",
            "service[].backend `udp://127.0.0.1:443` needs visitor-quic = \"passthrough\"",
        ),
        (
            "backend = \"tcp://127.0.0.1:443\"\nvisitor-quic = \"passthrough\"",
            "service[].visitor-quic needs a udp:// target in service[].backend",
        ),
        (
            "backend = \"udp://127.0.0.1:443\"\nvisitor-quic = \"terminate\"",
            "service[].visitor-quic must be \"passthrough\"",
        ),
        (
            "backend = \"udp://127.0.0.1:443\"\nvisitor-quic = \"passthrough\"\nvisitor-tls = \"passthrough\"",
            "service[].visitor-tls needs a tcp:// target in service[].backend",
        ),
        (
            "backend = \"udp://127.0.0.1:443\"\nvisitor-quic = \"passthrough\"\nproxy-protocol = \"v2\"",
            "service[].proxy-protocol needs a tcp:// target in service[].backend",
        ),
    ] {
        let error = load_backend_targets(&format!(
            "visitor-hostnames = [\"app.example.test\"]\n{service}"
        ))
        .unwrap_err();
        assert!(error.contains(expected), "{service}: {error}");
    }
}

#[test]
fn a_terminating_service_can_also_pass_quic_through() {
    let directory = tempdir().unwrap();
    write_base_endpoint_identity(directory.path());
    write_service_cert(directory.path(), "service", &["app.example.test"]);
    let path = directory.path().join("config.toml");
    fs::write(
        &path,
        r#"
relays = ["tunnel.example.test"]
identity-key = "endpoint-identity/identity.key"

[[service]]
visitor-hostnames = ["app.example.test"]
backend = ["tcp://127.0.0.1:8080", "udp://127.0.0.1:8443"]
visitor-tls = "terminate"
visitor-quic = "passthrough"
cert-file = "service.crt"
key-file = "service.key"
"#,
    )
    .unwrap();
    let settings = load_endpoint_config(&path).unwrap();
    let service = &settings.services[0];
    assert_eq!(service.tls_mode, EndpointTlsMode::Terminate);
    assert_eq!(service.tcp_backend.as_deref(), Some("127.0.0.1:8080"));
    assert_eq!(service.quic_backend.as_deref(), Some("127.0.0.1:8443"));
}
