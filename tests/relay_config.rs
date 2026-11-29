use std::fs;
use std::path::Path;

use rcgen::{
    BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, generate_simple_self_signed,
};
use runewarp::{
    LogLevel, RelayCertificateConfig, RelayHostname, generate_self_signed_relay_certificate,
    load_relay_config,
};
use tempfile::tempdir;

fn write_relay_cert(dir: &Path, hostname: &str) -> Result<(), Box<dyn std::error::Error>> {
    let hostname = RelayHostname::try_from(hostname).map_err(|e| e.to_string())?;
    generate_self_signed_relay_certificate(
        &dir.join("relay.crt"),
        &dir.join("relay.key"),
        &hostname,
    )?;
    Ok(())
}

fn hostname_strings(hostnames: &[runewarp::PublicHostname]) -> Vec<&str> {
    hostnames.iter().map(|hostname| hostname.as_str()).collect()
}

#[test]
fn relay_config_defaults_and_accepts_listener_arrays() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    write_relay_cert(directory.path(), "tunnel.example.test")?;
    let path = directory.path().join("relay.toml");

    for (bindings, visitor, tunnel, readiness, metrics) in [
        ("", vec!["0.0.0.0:443"], vec!["0.0.0.0:443"], vec![], vec![]),
        (
            r#"visitor-listeners = ["127.0.0.1:8443", "[::1]:8443"]
tunnel-listeners = ["127.0.0.1:9443", "[::1]:9443"]
readiness-listeners = ["127.0.0.1:9000", "[::1]:9000"]
metrics-listeners = ["127.0.0.1:9100", "[::1]:9100"]"#,
            vec!["127.0.0.1:8443", "[::1]:8443"],
            vec!["127.0.0.1:9443", "[::1]:9443"],
            vec!["127.0.0.1:9000", "[::1]:9000"],
            vec!["127.0.0.1:9100", "[::1]:9100"],
        ),
    ] {
        fs::write(
            &path,
            format!(
                r#"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"
{bindings}

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"]
"#
            ),
        )?;
        let config = load_relay_config(&path)?;
        let parse_all = |items: Vec<&str>| -> Result<Vec<std::net::SocketAddr>, _> {
            items.into_iter().map(str::parse).collect()
        };
        assert_eq!(config.visitor_bind_addresses, parse_all(visitor)?);
        assert_eq!(config.tunnel_connection_bind_addresses, parse_all(tunnel)?);
        assert_eq!(config.readiness_bind_addresses, parse_all(readiness)?);
        assert_eq!(config.metrics_bind_addresses, parse_all(metrics)?);
    }
    Ok(())
}

#[test]
fn relay_config_rejects_scalar_for_plural_listener_keys() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempdir()?;
    let path = directory.path().join("relay.toml");
    for key in [
        "visitor-listeners",
        "tunnel-listeners",
        "readiness-listeners",
        "metrics-listeners",
    ] {
        for (value, expected) in [
            (r#""127.0.0.1:443""#, "expected a sequence"),
            ("[1]", "expected a string"),
        ] {
            fs::write(
                &path,
                format!("hostname = \"tunnel.example.test\"\n{key} = {value}\n"),
            )?;
            let error = load_relay_config(&path).expect_err("wrong value shapes must fail");
            let source = std::error::Error::source(&error)
                .expect("shape errors explain the expected type")
                .to_string();
            assert!(
                source.contains(key) && source.contains(expected),
                "{key}: {source}"
            );
        }
    }
    Ok(())
}

#[test]
fn relay_config_validates_all_listener_arrays_1_to_8_distinct()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    write_relay_cert(directory.path(), "tunnel.example.test")?;
    let path = directory.path().join("relay.toml");
    for key in [
        "visitor-listeners",
        "tunnel-listeners",
        "readiness-listeners",
        "metrics-listeners",
    ] {
        for (value, expected) in [
            ("[]".to_owned(), "must contain 1 to 8 distinct addresses"),
            (
                format!(
                    "[{}]",
                    (1..=9)
                        .map(|port| format!("\"127.0.0.1:{port}\""))
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                "must contain 1 to 8 distinct addresses",
            ),
            (
                r#"["[::1]:443", "[0:0:0:0:0:0:0:1]:443"]"#.to_owned(),
                "duplicate address",
            ),
            (
                r#"["127.0.0.1:443", "host.example.test:443"]"#.to_owned(),
                "must be a literal socket address",
            ),
            (
                r#"["127.0.0.1:443", "127.0.0.1:99999"]"#.to_owned(),
                "must be a literal socket address",
            ),
        ] {
            fs::write(
                &path,
                format!(
                    r#"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"
{key} = {value}

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"]
"#
                ),
            )?;
            let error = load_relay_config(&path)
                .expect_err("invalid address list must fail")
                .to_string();
            assert!(
                error.contains(key) && error.contains(expected),
                "{key} = {value}: {error}"
            );
        }
    }
    Ok(())
}

#[test]
fn relay_config_accepts_one_and_eight_listener_addresses() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempdir()?;
    write_relay_cert(directory.path(), "tunnel.example.test")?;
    let path = directory.path().join("relay.toml");
    for count in [1, 8] {
        let addresses = (1..=count)
            .map(|port| format!("\"127.0.0.1:{port}\""))
            .collect::<Vec<_>>()
            .join(",");
        fs::write(
            &path,
            format!(
                r#"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"
visitor-listeners = [{addresses}]
tunnel-listeners = [{addresses}]
readiness-listeners = [{addresses}]
metrics-listeners = [{addresses}]

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"]
"#
            ),
        )?;
        let config = load_relay_config(&path)?;
        assert_eq!(config.visitor_bind_addresses.len(), count);
        assert_eq!(config.tunnel_connection_bind_addresses.len(), count);
        assert_eq!(config.readiness_bind_addresses.len(), count);
        assert_eq!(config.metrics_bind_addresses.len(), count);
    }
    Ok(())
}

#[test]
fn relay_config_accepts_proxy_v2_with_cidr_trust() {
    let tempdir = tempdir().unwrap();
    write_relay_cert(tempdir.path(), "tunnel.example.test").unwrap();
    let path = tempdir.path().join("relay.toml");
    fs::write(
        &path,
        r#"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"
visitor-proxy-protocol = "v2"
visitor-proxy-trusted-networks = ["10.0.0.0/8", "2001:db8::/32"]

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"]
"#,
    )
    .unwrap();
    let settings = load_relay_config(&path).unwrap();
    assert_eq!(
        settings.visitor_proxy_protocol,
        Some(runewarp::ProxyProtocolVersion::V2)
    );
    assert!(settings.visitor_proxy_trusted_networks[0].contains("10.1.2.3".parse().unwrap()));
}

#[test]
fn relay_config_rejects_invalid_proxy_v2_combinations() {
    let cases = [
        (
            "visitor-proxy-protocol = \"v2\"",
            "visitor-proxy-trusted-networks must be non-empty",
        ),
        (
            "visitor-proxy-protocol = \"v2\"\nvisitor-proxy-trusted-networks = []",
            "visitor-proxy-trusted-networks must be non-empty",
        ),
        (
            "visitor-proxy-trusted-networks = [\"10.0.0.0/8\"]",
            "visitor-proxy-trusted-networks requires visitor-proxy-protocol",
        ),
        (
            "visitor-proxy-protocol = \"v1\"\nvisitor-proxy-trusted-networks = [\"10.0.0.0/8\"]",
            "visitor-proxy-protocol must be \"v2\"",
        ),
        (
            "visitor-proxy-protocol = \"v2\"\nvisitor-proxy-trusted-networks = [\"10.0.0.1/8\"]",
            "must use a canonical network address",
        ),
        (
            "visitor-proxy-protocol = \"v2\"\nvisitor-proxy-trusted-networks = [\"10.0.0.1\"]",
            "must use CIDR notation",
        ),
    ];

    for (proxy_config, expected_error) in cases {
        let tempdir = tempdir().unwrap();
        write_relay_cert(tempdir.path(), "tunnel.example.test").unwrap();
        let path = tempdir.path().join("relay.toml");
        fs::write(
            &path,
            format!(
                r#"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"
{proxy_config}

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"]
"#
            ),
        )
        .unwrap();

        let error = load_relay_config(&path).unwrap_err().to_string();
        assert!(
            error.contains(expected_error),
            "expected `{expected_error}` in `{error}`"
        );
    }
}

#[test]
fn relay_config_accepts_manual_cert_and_key_without_ca_bundle() {
    let tempdir = tempdir().unwrap();
    // Leaf signed by an unknown CA with NO CA file on disk must be accepted.
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = CertificateParams::new(vec!["tunnel.example.test".to_owned()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    fs::write(tempdir.path().join("relay.crt"), leaf_cert.pem()).unwrap();
    fs::write(tempdir.path().join("relay.key"), leaf_key.serialize_pem()).unwrap();

    let path = tempdir.path().join("relay.toml");
    fs::write(
        &path,
        r#"
hostname = "Tunnel.Example.Test."
cert-file = "relay.crt"
key-file = "relay.key"
graceful-shutdown-duration = "45s"
log-level = "debug"
log-format = "json"

[[tunnel]]
hostnames = ["App.Example.Test.", "api.example.test"]
authorized-identities = [
  "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
  "111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0000",
]
"#,
    )
    .unwrap();

    let settings = load_relay_config(&path).unwrap();
    assert_eq!(settings.hostname.as_str(), "tunnel.example.test");
    assert_eq!(settings.log_level, LogLevel::Debug);
    assert_eq!(settings.log_format, runewarp::LogFormat::Json);
    assert_eq!(
        settings.graceful_shutdown_duration,
        std::time::Duration::from_secs(45)
    );
    assert_eq!(
        settings.certificate,
        RelayCertificateConfig::Manual {
            cert_file: tempdir.path().join("relay.crt"),
            key_file: tempdir.path().join("relay.key"),
        }
    );
    assert_eq!(
        hostname_strings(&settings.tunnels[0].public_hostnames),
        vec!["app.example.test", "api.example.test"]
    );
    assert_eq!(settings.tunnels[0].authorized_endpoint_identities.len(), 2);
}

#[test]
fn relay_config_rejects_mismatched_key_and_wrong_hostname_cert() {
    let tempdir = tempdir().unwrap();
    write_relay_cert(tempdir.path(), "tunnel.example.test").unwrap();
    let other_key = generate_simple_self_signed(vec!["other.example.test".to_owned()]).unwrap();
    fs::write(
        tempdir.path().join("wrong.key"),
        other_key.signing_key.serialize_pem(),
    )
    .unwrap();
    fs::write(tempdir.path().join("other.crt"), other_key.cert.pem()).unwrap();

    let path = tempdir.path().join("relay.toml");
    fs::write(
        &path,
        r#"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "wrong.key"

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"]
"#,
    )
    .unwrap();
    let mismatch = load_relay_config(&path).unwrap_err().to_string();
    assert!(
        mismatch.contains("Relay TLS material is invalid")
            && mismatch.contains("wrong.key")
            && mismatch.contains("relay.crt")
            && mismatch.contains("does not match cert-file"),
        "{mismatch}"
    );

    fs::write(
        &path,
        r#"
hostname = "tunnel.example.test"
cert-file = "other.crt"
key-file = "wrong.key"

[[tunnel]]
hostnames = ["app.example.test"]
authorized-identities = ["00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"]
"#,
    )
    .unwrap();
    let wrong_name = load_relay_config(&path).unwrap_err().to_string();
    assert!(
        wrong_name.contains("Relay TLS material is invalid"),
        "{wrong_name}"
    );
    assert!(wrong_name.contains("tunnel.example.test"), "{wrong_name}");
}

#[test]
fn relay_config_rejects_v02_tables_and_cross_role_keys() {
    let tempdir = tempdir().unwrap();
    let path = tempdir.path().join("relay.toml");
    fs::write(
        &path,
        r#"
[server]
hostname = "tunnel.example.test"
cert-dir = "server-cert"
"#,
    )
    .unwrap();
    let err = load_relay_config(&path).unwrap_err().to_string();
    assert!(err.contains("unknown field `server`"), "{err}");

    fs::write(
        &path,
        r#"
hostname = "tunnel.example.test"
relays = ["other.example.test"]
"#,
    )
    .unwrap();
    let cross_role = load_relay_config(&path).unwrap_err().to_string();
    assert!(
        cross_role.contains("unknown field `relays`"),
        "{cross_role}"
    );
}

#[test]
fn relay_config_rejects_duplicate_hostnames_relay_hostname_reuse_and_duplicate_identities() {
    let tempdir = tempdir().unwrap();
    write_relay_cert(tempdir.path(), "tunnel.example.test").unwrap();
    let path = tempdir.path().join("relay.toml");
    fs::write(
        &path,
        r#"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"

[[tunnel]]
hostnames = ["App.Example.Test."]
authorized-identities = ["00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"]

[[tunnel]]
hostnames = ["app.example.test", "tunnel.example.test"]
authorized-identities = ["00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"]
"#,
    )
    .unwrap();

    let message = load_relay_config(&path).unwrap_err().to_string();
    assert!(
        message.contains("tunnel[].hostnames must be unique after normalization: app.example.test"),
        "{message}"
    );
    assert!(
        message.contains("tunnel[].hostnames must not include hostname `tunnel.example.test`"),
        "{message}"
    );
    assert!(
        message.contains("authorized Endpoint identities must be unique across all Relay Tunnels"),
        "{message}"
    );
}

#[test]
fn relay_config_rejects_empty_tunnel_lists_and_missing_acme_state_dir() {
    let tempdir = tempdir().unwrap();
    let path = tempdir.path().join("relay.toml");
    fs::write(
        &path,
        r#"
hostname = "tunnel.example.test"

[acme]
email = "admin@example.test"
state-dir = "missing-acme-state"

[[tunnel]]
hostnames = []
authorized-identities = []
"#,
    )
    .unwrap();

    let message = load_relay_config(&path).unwrap_err().to_string();
    assert!(
        message.contains("acme.state-dir directory not found"),
        "{message}"
    );
    assert!(
        message.contains("tunnel[].hostnames must not be empty"),
        "{message}"
    );
    assert!(
        message.contains("tunnel[].authorized-identities must not be empty"),
        "{message}"
    );
}
