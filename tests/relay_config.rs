use std::fs;
use std::path::Path;

use rcgen::{
    BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, generate_simple_self_signed,
};
use runewarp::{
    LogLevel, RelayCertificateConfig, RelayHostname, VisitorProtocols,
    generate_self_signed_relay_certificate, load_relay_config,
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

fn hostname_strings(hostnames: &[runewarp::PublicHostnamePattern]) -> Vec<String> {
    hostnames.iter().map(ToString::to_string).collect()
}

#[test]
fn relay_config_defaults_and_accepts_listener_arrays() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    write_relay_cert(directory.path(), "tunnel.example.test")?;
    let path = directory.path().join("relay.toml");

    for (bindings, visitor, tunnel, readiness, metrics, redirect) in [
        (
            "",
            vec!["0.0.0.0:443", "[::]:443"],
            vec!["0.0.0.0:443", "[::]:443"],
            vec![],
            vec![],
            vec![],
        ),
        (
            r#"visitor-listeners = ["127.0.0.1:8443", "[::1]:8443"]
tunnel-listeners = ["127.0.0.1:9443", "[::1]:9443"]
readiness-listeners = ["127.0.0.1:9000", "[::1]:9000"]
metrics-listeners = ["127.0.0.1:9100", "[::1]:9100"]
http-redirect-listeners = ["127.0.0.1:8080", "[::1]:8080"]"#,
            vec!["127.0.0.1:8443", "[::1]:8443"],
            vec!["127.0.0.1:9443", "[::1]:9443"],
            vec!["127.0.0.1:9000", "[::1]:9000"],
            vec!["127.0.0.1:9100", "[::1]:9100"],
            vec!["127.0.0.1:8080", "[::1]:8080"],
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
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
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
        assert_eq!(config.http_redirect_bind_addresses, parse_all(redirect)?);
        assert_eq!(config.http_redirect_https_port, 443);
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
        "http-redirect-listeners",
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
        "http-redirect-listeners",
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
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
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
http-redirect-listeners = [{addresses}]

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
"#
            ),
        )?;
        let config = load_relay_config(&path)?;
        assert_eq!(config.visitor_bind_addresses.len(), count);
        assert_eq!(config.tunnel_connection_bind_addresses.len(), count);
        assert_eq!(config.readiness_bind_addresses.len(), count);
        assert_eq!(config.metrics_bind_addresses.len(), count);
        assert_eq!(config.http_redirect_bind_addresses.len(), count);
    }
    Ok(())
}

fn relay_config_with(settings: &str) -> Result<runewarp::RelayConfig, String> {
    let directory = tempdir().map_err(|error| error.to_string())?;
    write_relay_cert(directory.path(), "tunnel.example.test").map_err(|error| error.to_string())?;
    let path = directory.path().join("relay.toml");
    fs::write(
        &path,
        format!(
            r#"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"
{settings}

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
"#
        ),
    )
    .map_err(|error| error.to_string())?;
    load_relay_config(&path).map_err(|error| error.to_string())
}

#[test]
fn relay_config_accepts_http_redirect_https_port_with_redirect_listeners() {
    for (port, expected) in [("1", 1), ("8443", 8443), ("65535", 65535)] {
        let config = relay_config_with(&format!(
            "http-redirect-listeners = [\"127.0.0.1:80\"]\nhttp-redirect-https-port = {port}"
        ))
        .expect("valid redirect port");
        assert_eq!(config.http_redirect_https_port, expected);
    }
}

#[test]
fn relay_config_rejects_invalid_http_redirect_https_port() {
    for (settings, expected) in [
        (
            "http-redirect-listeners = [\"127.0.0.1:80\"]\nhttp-redirect-https-port = 0",
            "http-redirect-https-port must be between 1 and 65535",
        ),
        (
            "http-redirect-listeners = [\"127.0.0.1:80\"]\nhttp-redirect-https-port = 65536",
            "http-redirect-https-port must be between 1 and 65535",
        ),
        (
            "http-redirect-listeners = [\"127.0.0.1:80\"]\nhttp-redirect-https-port = -1",
            "http-redirect-https-port must be between 1 and 65535",
        ),
        (
            "http-redirect-https-port = 443",
            "http-redirect-https-port requires http-redirect-listeners",
        ),
    ] {
        let error = relay_config_with(settings).expect_err("invalid redirect port must fail");
        assert!(error.contains(expected), "{settings}: {error}");
    }
}

const REDIRECT_LISTENERS: &str = "http-redirect-listeners = [\"127.0.0.1:80\"]";

/// Load a Relay config whose only `[[tunnel]]` also carries `tunnel_settings`. The error is the
/// full source chain, so serde shape errors keep their detail.
fn relay_config_with_tunnel(
    settings: &str,
    tunnel_settings: &str,
) -> Result<runewarp::RelayConfig, String> {
    let directory = tempdir().map_err(|error| error.to_string())?;
    write_relay_cert(directory.path(), "tunnel.example.test").map_err(|error| error.to_string())?;
    let path = directory.path().join("relay.toml");
    fs::write(
        &path,
        format!(
            r#"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"
{settings}

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
{tunnel_settings}
"#
        ),
    )
    .map_err(|error| error.to_string())?;
    load_relay_config(&path).map_err(|error| {
        let mut message = error.to_string();
        let mut source = std::error::Error::source(&error);
        while let Some(cause) = source {
            message.push_str(": ");
            message.push_str(&cause.to_string());
            source = cause.source();
        }
        message
    })
}

#[test]
fn relay_config_tunnel_http_redirect_defaults_to_true_and_accepts_explicit_values() {
    for (settings, tunnel_settings, expected) in [
        ("", "", true),
        (REDIRECT_LISTENERS, "", true),
        (REDIRECT_LISTENERS, "http-redirect = true", true),
        (REDIRECT_LISTENERS, "http-redirect = false", false),
    ] {
        let config = relay_config_with_tunnel(settings, tunnel_settings)
            .unwrap_or_else(|error| panic!("{settings} {tunnel_settings}: {error}"));
        assert_eq!(
            config.tunnels[0].http_redirect, expected,
            "{settings} {tunnel_settings}"
        );
    }
}

#[test]
fn relay_config_rejects_invalid_tunnel_http_redirect() {
    for (settings, tunnel_settings, expected) in [
        (
            "",
            "http-redirect = false",
            "tunnel[].http-redirect requires http-redirect-listeners",
        ),
        (
            "",
            "http-redirect = true",
            "tunnel[].http-redirect requires http-redirect-listeners",
        ),
        (
            REDIRECT_LISTENERS,
            "http-redirect = \"false\"",
            "expected a boolean",
        ),
        (
            REDIRECT_LISTENERS,
            "http-redirect = 0",
            "expected a boolean",
        ),
        (
            REDIRECT_LISTENERS,
            "http-redirects = false",
            "unknown field `http-redirects`",
        ),
        (
            REDIRECT_LISTENERS,
            "redirect = false",
            "unknown field `redirect`",
        ),
    ] {
        let error = relay_config_with_tunnel(settings, tunnel_settings)
            .expect_err("invalid tunnel http-redirect must fail");
        assert!(
            error.contains(expected),
            "{settings} {tunnel_settings}: {error}"
        );
    }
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
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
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
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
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
visitor-hostnames = ["App.Example.Test.", "api.example.test"]
allow-hosts = [
  "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md",
  "rw1zygjyg3nxdzyg424ven8waug3zven242hwauenxamhhwalllqqqq0ff973",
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
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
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
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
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
fn relay_config_rejects_cross_role_keys() {
    let tempdir = tempdir().unwrap();
    let path = tempdir.path().join("relay.toml");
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
visitor-hostnames = ["App.Example.Test."]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]

[[tunnel]]
visitor-hostnames = ["app.example.test", "tunnel.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
"#,
    )
    .unwrap();

    let message = load_relay_config(&path).unwrap_err().to_string();
    assert!(
        message.contains(
            "tunnel[].visitor-hostnames must be unique after normalization: app.example.test"
        ),
        "{message}"
    );
    assert!(
        message
            .contains("tunnel[].visitor-hostnames must not include hostname `tunnel.example.test`"),
        "{message}"
    );
    assert!(
        message.contains("authorized Endpoint identities must be unique across all Relay Tunnels"),
        "{message}"
    );
}

#[test]
fn relay_config_rejects_a_mistyped_identity_with_a_checksum_error_that_echoes_it() {
    let tempdir = tempdir().unwrap();
    write_relay_cert(tempdir.path(), "tunnel.example.test").unwrap();
    let path = tempdir.path().join("relay.toml");
    // The canonical value ends in `md`; one character changed.
    fs::write(
        &path,
        r#"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38me"]
"#,
    )
    .unwrap();

    let message = load_relay_config(&path).unwrap_err().to_string();
    assert!(
        message.contains(
            "allow-hosts contains invalid identity `rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38me`: endpoint identity has a bad `rw1` checksum; check it for typos"
        ),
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
visitor-hostnames = []
allow-hosts = []
"#,
    )
    .unwrap();

    let message = load_relay_config(&path).unwrap_err().to_string();
    assert!(
        message.contains("acme.state-dir directory not found"),
        "{message}"
    );
    assert!(
        message.contains("tunnel[].visitor-hostnames must not be empty"),
        "{message}"
    );
    assert!(
        message.contains("tunnel[].allow-hosts must not be empty"),
        "{message}"
    );
}

fn write_relay_acme_config(directory: &Path, acme: &str) -> std::path::PathBuf {
    fs::create_dir_all(directory.join("acme-state")).unwrap();
    let path = directory.join("relay.toml");
    fs::write(
        &path,
        format!(
            r#"
hostname = "tunnel.example.test"

[acme]
{acme}
state-dir = "acme-state"

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
"#
        ),
    )
    .unwrap();
    path
}

fn wildcard_relay_config(tunnels: &str) -> Result<String, String> {
    let directory = tempdir().map_err(|error| error.to_string())?;
    write_relay_cert(directory.path(), "relay.example.test").map_err(|error| error.to_string())?;
    let path = directory.path().join("relay.toml");
    fs::write(
        &path,
        format!(
            r#"
hostname = "relay.example.test"
cert-file = "relay.crt"
key-file = "relay.key"
{tunnels}
"#
        ),
    )
    .map_err(|error| error.to_string())?;
    load_relay_config(&path)
        .map(|settings| {
            settings
                .tunnels
                .iter()
                .map(|tunnel| hostname_strings(&tunnel.public_hostnames).join(","))
                .collect::<Vec<_>>()
                .join(" | ")
        })
        .map_err(|error| error.to_string())
}

const IDENTITY_A: &str = "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md";
const IDENTITY_B: &str = "rw1llhdmn9m42vcsamx24zrxgs3qrl7ahwvhw4fnzrhve25gvezzyqq64jkj6";

fn two_tunnels(first: &str, second: &str) -> String {
    format!(
        r#"
[[tunnel]]
visitor-hostnames = [{first}]
allow-hosts = ["{IDENTITY_A}"]

[[tunnel]]
visitor-hostnames = [{second}]
allow-hosts = ["{IDENTITY_B}"]
"#
    )
}

#[test]
fn relay_config_accepts_normalized_wildcards_and_exact_carve_outs() {
    assert_eq!(
        wildcard_relay_config(&two_tunnels(
            r#""*.Preview.Example.Test.", "app.preview.example.test""#,
            r#""carve.preview.example.test""#,
        )),
        Ok(
            "*.preview.example.test,app.preview.example.test | carve.preview.example.test"
                .to_owned()
        )
    );
}

#[test]
fn relay_config_allows_a_wildcard_covering_the_relay_hostname_but_not_an_exact_entry() {
    assert!(
        wildcard_relay_config(&two_tunnels(r#""*.example.test""#, r#""app.test.example""#)).is_ok()
    );

    let error = wildcard_relay_config(&two_tunnels(
        r#""*.example.test""#,
        r#""relay.example.test""#,
    ))
    .unwrap_err();
    assert!(
        error.contains("tunnel[].visitor-hostnames must not include hostname `relay.example.test`"),
        "{error}"
    );
}

#[test]
fn relay_config_rejects_duplicate_and_malformed_wildcards() {
    let duplicate =
        wildcard_relay_config(&two_tunnels(r#""*.example.test""#, r#""*.EXAMPLE.test""#))
            .unwrap_err();
    assert!(
        duplicate.contains(
            "tunnel[].visitor-hostnames must be unique after normalization: *.example.test"
        ),
        "{duplicate}"
    );

    for (pattern, message) in [
        (
            "a.*.example.test",
            "wildcards must be a single leftmost `*` label",
        ),
        (
            "a*.example.test",
            "wildcards must be a single leftmost `*` label",
        ),
        (
            "**.example.test",
            "wildcards must be a single leftmost `*` label",
        ),
        (
            "*.test",
            "wildcards must cover a parent of at least two labels",
        ),
    ] {
        let error = wildcard_relay_config(&two_tunnels(
            &format!("\"{pattern}\""),
            r#""app.example.test""#,
        ))
        .unwrap_err();
        assert!(
            error.contains(&format!(
                "tunnel[].visitor-hostnames contains invalid hostname `{pattern}`: {message}"
            )),
            "{pattern}: {error}"
        );
    }
}

#[test]
fn relay_acme_switch_enables_default_acme_and_keeps_a_configured_acme_table() {
    let tempdir = tempdir().unwrap();
    let tunnel = r#"
[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
"#;
    let plain = tempdir.path().join("plain.toml");
    fs::write(
        &plain,
        format!("hostname = \"tunnel.example.test\"\n{tunnel}"),
    )
    .unwrap();
    let configured = write_relay_acme_config(tempdir.path(), r#"email = "ops@example.test""#);
    let switch = |acme| {
        let runtime = runewarp::RelayRuntimeArgs::default();
        if acme {
            runtime.flag("acme", "true")
        } else {
            runtime
        }
    };

    let settings =
        runewarp::resolve_relay_config_from_cli(Some(plain.clone()), switch(true)).unwrap();
    let RelayCertificateConfig::Acme {
        email,
        directory,
        directory_ca_file,
        state_directory_was_defaulted,
        ..
    } = settings.certificate
    else {
        panic!("--acme enables Relay ACME");
    };
    assert_eq!(email, None);
    assert_eq!(directory, "https://acme-v02.api.letsencrypt.org/directory");
    assert_eq!(directory_ca_file, None);
    assert!(state_directory_was_defaulted);

    let settings = runewarp::resolve_relay_config_from_cli(Some(configured), switch(true)).unwrap();
    let RelayCertificateConfig::Acme { email, .. } = settings.certificate else {
        panic!("expected Relay ACME");
    };
    assert_eq!(email.as_deref(), Some("ops@example.test"));

    // ACME is never implied: without [acme] or --acme the Relay needs its own files.
    let error = runewarp::resolve_relay_config_from_cli(Some(plain), switch(false))
        .unwrap_err()
        .to_string();
    assert!(error.contains("cert-file"), "{error}");
}

#[test]
fn tunnel_visitor_networks_omitted_empty_and_valid_lists() {
    let tempdir = tempdir().unwrap();
    let hostname = runewarp::RelayHostname::try_from("tunnel.example.test").unwrap();
    let cert_file = tempdir.path().join("relay.crt");
    let key_file = tempdir.path().join("relay.key");
    runewarp::generate_self_signed_relay_certificate(&cert_file, &key_file, &hostname).unwrap();
    let path = tempdir.path().join("relay.toml");
    fs::write(
        &path,
        r#"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"

[[tunnel]]
visitor-hostnames = ["open.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]

[[tunnel]]
visitor-hostnames = ["closed.example.test"]
allow-hosts = ["rw1zygjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsnkl25d"]
visitor-networks = []

[[tunnel]]
visitor-hostnames = ["scoped.example.test"]
allow-hosts = ["rw1yggjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlswcda9d"]
visitor-networks = ["203.0.113.0/24", "2001:db8::/32"]
"#,
    )
    .unwrap();

    let config = load_relay_config(&path).unwrap();
    assert_eq!(config.tunnels.len(), 3);
    assert_eq!(config.tunnels[0].visitor_networks, None);
    assert_eq!(config.tunnels[1].visitor_networks, Some(Vec::new()));
    assert_eq!(
        config.tunnels[2].visitor_networks,
        Some(vec![
            "203.0.113.0/24".parse().unwrap(),
            "2001:db8::/32".parse().unwrap(),
        ])
    );
}

#[test]
fn tunnel_visitor_networks_rejects_invalid_cidr_bare_ip_mapped_literal_and_unknown_key() {
    let tempdir = tempdir().unwrap();
    let hostname = runewarp::RelayHostname::try_from("tunnel.example.test").unwrap();
    let cert_file = tempdir.path().join("relay.crt");
    let key_file = tempdir.path().join("relay.key");
    runewarp::generate_self_signed_relay_certificate(&cert_file, &key_file, &hostname).unwrap();

    for (extra, expected) in [
        (
            r#"visitor-networks = ["203.0.113.42"]"#,
            &["tunnel[].visitor-networks", "203.0.113.42", "/32"][..],
        ),
        (
            r#"visitor-networks = ["2001:db8::1"]"#,
            &["tunnel[].visitor-networks", "2001:db8::1", "/128"][..],
        ),
        (
            r#"visitor-networks = ["::ffff:203.0.113.0/120"]"#,
            &[
                "tunnel[].visitor-networks",
                "::ffff:203.0.113.0/120",
                "IPv4-mapped",
            ][..],
        ),
        (
            r#"visitor-networks = ["not-a-cidr"]"#,
            &["tunnel[].visitor-networks", "not-a-cidr", "CIDR"][..],
        ),
        (
            r#"visitor-networks = ["203.0.113.0/33"]"#,
            &["tunnel[].visitor-networks", "203.0.113.0/33", "prefix"][..],
        ),
        (
            r#"visitor-network = ["203.0.113.0/24"]"#,
            &["unknown field `visitor-network`"][..],
        ),
    ] {
        let path = tempdir.path().join("relay.toml");
        fs::write(
            &path,
            format!(
                r#"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
{extra}
"#
            ),
        )
        .unwrap();
        let error = load_relay_config(&path).unwrap_err().to_string();
        for needle in expected {
            assert!(
                error.contains(needle),
                "{extra}: expected `{needle}` in `{error}`"
            );
        }
    }
}

/// Loads a Relay config whose only `[[tunnel]]` is `tunnel` verbatim.
fn relay_config_with_tunnel_body(tunnel: &str) -> Result<runewarp::RelayConfig, String> {
    let directory = tempdir().map_err(|error| error.to_string())?;
    write_relay_cert(directory.path(), "tunnel.example.test").map_err(|error| error.to_string())?;
    let path = directory.path().join("relay.toml");
    fs::write(
        &path,
        format!(
            r#"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"

[[tunnel]]
{tunnel}
"#
        ),
    )
    .map_err(|error| error.to_string())?;
    load_relay_config(&path).map_err(|error| error.to_string())
}

#[test]
fn relay_config_reads_visitor_hostnames_and_allow_hosts() {
    let config = relay_config_with_tunnel_body(&format!(
        "visitor-hostnames = [\"App.Example.Test.\"]\nallow-hosts = [\"{IDENTITY_A}\"]"
    ))
    .unwrap();
    assert_eq!(
        hostname_strings(&config.tunnels[0].public_hostnames),
        vec!["app.example.test"]
    );
    assert_eq!(
        config.tunnels[0].authorized_endpoint_identities[0].to_string(),
        IDENTITY_A
    );
}

#[test]
fn relay_config_rejects_the_v0_3_tunnel_keys_as_unknown_fields() {
    for (tunnel, unknown) in [
        (
            format!("hostnames = [\"app.example.test\"]\nallow-hosts = [\"{IDENTITY_A}\"]"),
            "hostnames",
        ),
        (
            format!(
                "visitor-hostnames = [\"app.example.test\"]\nauthorized-identities = [\"{IDENTITY_A}\"]"
            ),
            "authorized-identities",
        ),
    ] {
        let error = relay_config_with_tunnel_body(&tunnel).unwrap_err();
        assert!(
            error.contains(&format!("unknown field `{unknown}`")),
            "{tunnel}: {error}"
        );
    }
}

#[test]
fn relay_config_rejects_star_in_allow_hosts_and_visitor_hostnames() {
    let error = relay_config_with_tunnel_body(&format!(
        "visitor-hostnames = [\"app.example.test\"]\nallow-hosts = [\"*\", \"{IDENTITY_A}\"]"
    ))
    .unwrap_err();
    assert!(
        error.contains(
            "tunnel[].allow-hosts must not contain `*`: hosting identities must be explicit"
        ),
        "{error}"
    );
    assert!(!error.contains("invalid identity `*`"), "{error}");

    let error = relay_config_with_tunnel_body(&format!(
        "visitor-hostnames = [\"*\", \"app.example.test\"]\nallow-hosts = [\"{IDENTITY_A}\"]"
    ))
    .unwrap_err();
    assert!(
        error.contains(
            "tunnel[].visitor-hostnames must not contain `*`: `*` grants nothing on the Relay; list the hostnames this Tunnel serves"
        ),
        "{error}"
    );
    assert!(!error.contains("invalid hostname `*`"), "{error}");
}

#[test]
fn tunnel_visitor_protocols_default_to_tls_and_take_either_or_both() {
    for (extra, expected) in [
        ("", VisitorProtocols::Tls),
        (r#"visitor-protocols = ["tls"]"#, VisitorProtocols::Tls),
        (r#"visitor-protocols = ["quic"]"#, VisitorProtocols::Quic),
        (
            r#"visitor-protocols = ["quic", "tls"]"#,
            VisitorProtocols::TlsAndQuic,
        ),
    ] {
        let config = relay_config_with_tunnel_body(&format!(
            "visitor-hostnames = [\"app.example.test\"]\nallow-hosts = [\"{IDENTITY_A}\"]\n{extra}"
        ))
        .unwrap();
        assert_eq!(config.tunnels[0].visitor_protocols, expected, "{extra}");
    }
}

#[test]
fn tunnel_visitor_protocols_reject_empty_unknown_and_repeated_entries() {
    for (extra, expected) in [
        (
            "visitor-protocols = []",
            "tunnel[].visitor-protocols must not be empty",
        ),
        (
            r#"visitor-protocols = ["tls", "h3"]"#,
            "tunnel[].visitor-protocols entry `h3` must be \"tls\" or \"quic\"",
        ),
        (
            r#"visitor-protocols = ["TLS"]"#,
            "tunnel[].visitor-protocols entry `TLS` must be \"tls\" or \"quic\"",
        ),
        (
            r#"visitor-protocols = ["quic", "quic"]"#,
            "tunnel[].visitor-protocols entry `quic` must not repeat an earlier entry",
        ),
    ] {
        let error = relay_config_with_tunnel_body(&format!(
            "visitor-hostnames = [\"app.example.test\"]\nallow-hosts = [\"{IDENTITY_A}\"]\n{extra}"
        ))
        .unwrap_err();
        assert!(error.contains(expected), "{extra}: {error}");
    }
}
