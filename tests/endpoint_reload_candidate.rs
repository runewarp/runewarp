//! Building an Endpoint reload candidate from the config source pinned at startup.

use std::fs;
use std::path::PathBuf;

use runewarp::{
    ConfigReloadRejection, EndpointConfig, EndpointConfigSource, EndpointReloadCandidate,
    EndpointRuntimeArgs, RelayHostname, generate_self_signed_relay_certificate, init_identity_key,
};
use tempfile::{TempDir, tempdir};

struct Deployment {
    directory: TempDir,
    source: EndpointConfigSource,
    running: EndpointConfig,
}

impl Deployment {
    fn start(config_toml: &str, runtime: EndpointRuntimeArgs) -> Self {
        let directory = tempdir().unwrap();
        init_identity_key(&directory.path().join("identity.key")).unwrap();
        generate_self_signed_relay_certificate(
            &directory.path().join("relay-ca.crt"),
            &directory.path().join("relay-ca.key"),
            &RelayHostname::try_from("tunnel.example.test").unwrap(),
        )
        .unwrap();
        write_certificate(&directory, "app", "app.example.test");
        fs::create_dir(directory.path().join("acme")).unwrap();
        let path = directory.path().join("config.toml");
        fs::write(&path, config_toml).unwrap();
        let source = EndpointConfigSource::from_cli(Some(path), runtime).unwrap();
        let running = source.resolve().unwrap();
        Self {
            directory,
            source,
            running,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    fn reload(&self, config_toml: &str) -> Result<EndpointReloadCandidate, ConfigReloadRejection> {
        fs::write(self.path("config.toml"), config_toml).unwrap();
        self.source.reload_candidate(&self.running)
    }
}

/// Write `<name>.crt`/`<name>.key`, a fresh self-signed pair for `hostname`.
fn write_certificate(directory: &TempDir, name: &str, hostname: &str) {
    let staged = tempdir().unwrap();
    let (cert, key) = (staged.path().join("c"), staged.path().join("k"));
    generate_self_signed_relay_certificate(
        &cert,
        &key,
        &RelayHostname::try_from(hostname).unwrap(),
    )
    .unwrap();
    fs::copy(cert, directory.path().join(format!("{name}.crt"))).unwrap();
    fs::copy(key, directory.path().join(format!("{name}.key"))).unwrap();
}

fn config_toml(head: &str, services: &str) -> String {
    format!(
        r#"
relays = ["tunnel.example.test"]
identity-key = "identity.key"
ca-file = "relay-ca.crt"
{head}
{services}
"#
    )
}

const APP_PASSTHROUGH: &str = r#"
[[service]]
visitor-hostnames = ["app.example.test"]
backend = "tcp://127.0.0.1:8443"
"#;

const APP_TERMINATE: &str = r#"
[[service]]
visitor-hostnames = ["app.example.test"]
backend = "tcp://127.0.0.1:8080"
visitor-tls = "terminate"
cert-file = "app.crt"
key-file = "app.key"
"#;

fn restart_keys(
    result: Result<EndpointReloadCandidate, ConfigReloadRejection>,
) -> Vec<&'static str> {
    match result {
        Err(ConfigReloadRejection::RestartRequired(keys)) => keys,
        other => panic!("expected a restart-only rejection, got {other:?}"),
    }
}

fn invalid(result: Result<EndpointReloadCandidate, ConfigReloadRejection>) -> String {
    match result {
        Err(ConfigReloadRejection::Invalid(message)) => message,
        other => panic!("expected an invalid rejection, got {other:?}"),
    }
}

fn backends(config: &EndpointConfig) -> Vec<&str> {
    config
        .services
        .iter()
        .map(|service| service.backend_address.as_str())
        .collect()
}

#[test]
fn a_service_edit_builds_a_candidate_with_the_new_services() {
    let deployment = Deployment::start(
        &config_toml("", APP_PASSTHROUGH),
        EndpointRuntimeArgs::default(),
    );

    let candidate = deployment
        .reload(&config_toml(
            "",
            &format!(
                "{}{APP_TERMINATE}",
                r#"
[[service]]
visitor-hostnames = ["api.example.test"]
backend = "tcp://127.0.0.1:9443"
visitor-tcp-proxy-protocol = "v2"
"#
            ),
        ))
        .expect("Service edits reload");

    assert_eq!(
        backends(&candidate.config),
        ["127.0.0.1:9443", "127.0.0.1:8080"]
    );
    assert_eq!(candidate.certificate_fingerprints().count(), 1);
}

#[test]
fn restart_only_changes_are_rejected_by_key() {
    let deployment = Deployment::start(
        &config_toml("", APP_PASSTHROUGH),
        EndpointRuntimeArgs::default(),
    );
    init_identity_key(&deployment.path("other.key")).unwrap();
    fs::copy(
        deployment.path("relay-ca.crt"),
        deployment.path("other-ca.crt"),
    )
    .unwrap();

    let keys = restart_keys(
        deployment.reload(
            &config_toml(
                r#"max-visitor-streams = 512
graceful-shutdown-duration = "5s"
metrics-listeners = ["127.0.0.1:0"]
log-level = "debug"
log-format = "json"
"#,
                APP_TERMINATE,
            )
            .replace("tunnel.example.test", "other.example.test")
            .replace("identity.key", "other.key")
            .replace("relay-ca.crt", "other-ca.crt"),
        ),
    );

    assert_eq!(
        keys,
        [
            "ca-file",
            "identity-key",
            "max-visitor-streams",
            "graceful-shutdown-duration",
            "metrics-listeners",
            "log-level",
            "log-format",
        ]
    );
}

#[test]
fn a_static_relays_edit_builds_a_candidate_with_the_new_relays() {
    let deployment = Deployment::start(
        &config_toml("", APP_PASSTHROUGH),
        EndpointRuntimeArgs::default(),
    );

    let candidate = deployment
        .reload(&config_toml("", APP_PASSTHROUGH).replace(
            r#"relays = ["tunnel.example.test"]"#,
            r#"relays = ["other.example.test:8443", "tunnel.example.test"]"#,
        ))
        .expect("Static relays reload");

    let relays: Vec<_> = candidate
        .config
        .relay_addresses
        .iter()
        .map(|relay| format!("{}:{}", relay.hostname().as_str(), relay.port()))
        .collect();
    assert_eq!(
        relays,
        ["other.example.test:8443", "tunnel.example.test:443"]
    );
}

#[test]
fn an_edit_masked_by_a_startup_flag_is_not_a_change() {
    let deployment = Deployment::start(
        &config_toml("", APP_PASSTHROUGH),
        EndpointRuntimeArgs::default()
            .flag("log-level", "info")
            .service("*=tcp://127.0.0.1:7443"),
    );

    let candidate = deployment
        .reload(&config_toml(r#"log-level = "debug""#, APP_TERMINATE))
        .expect("the flag masks log-level and --service masks the file's Services");

    assert_eq!(candidate.config, deployment.running);
}

#[test]
fn certificate_contents_are_reread_at_the_same_path() {
    let deployment = Deployment::start(
        &config_toml("", APP_TERMINATE),
        EndpointRuntimeArgs::default(),
    );
    let before = deployment
        .reload(&config_toml("", APP_TERMINATE))
        .unwrap()
        .certificate_fingerprints()
        .map(str::to_owned)
        .collect::<Vec<_>>();

    write_certificate(&deployment.directory, "app", "app.example.test");
    let after = deployment
        .reload(&config_toml("", APP_TERMINATE))
        .unwrap()
        .certificate_fingerprints()
        .map(str::to_owned)
        .collect::<Vec<_>>();

    assert_eq!(before.len(), 1);
    assert_eq!(after.len(), 1);
    assert_ne!(before, after);
}

#[test]
fn a_missing_or_mismatched_certificate_is_rejected() {
    let deployment = Deployment::start(
        &config_toml("", APP_TERMINATE),
        EndpointRuntimeArgs::default(),
    );

    write_certificate(&deployment.directory, "app", "other.example.test");
    let message = invalid(deployment.reload(&config_toml("", APP_TERMINATE)));
    assert!(
        message.contains("not valid for hostname `app.example.test`"),
        "{message}"
    );

    fs::remove_file(deployment.path("app.key")).unwrap();
    let message = invalid(deployment.reload(&config_toml("", APP_TERMINATE)));
    assert!(message.contains("app.key"), "{message}");
}

#[test]
fn an_invalid_file_is_rejected_on_one_line() {
    let deployment = Deployment::start(
        &config_toml("", APP_PASSTHROUGH),
        EndpointRuntimeArgs::default(),
    );

    let message = invalid(deployment.reload("relays = ["));
    assert!(!message.contains('\n'), "{message}");
    let message = invalid(deployment.reload(&config_toml(
        "",
        r#"
[[service]]
visitor-hostnames = ["app.example.test"]
"#,
    )));
    assert!(
        message.contains("service[].backend is required"),
        "{message}"
    );
}

const ACME: &str = r#"
[acme]
email = "ops@example.test"
directory = "https://acme.example.test/directory"
state-dir = "acme"
"#;

#[test]
fn acme_settings_need_a_restart_and_acme_hostnames_reload() {
    let acme_service = r#"
[[service]]
visitor-hostnames = ["app.example.test"]
backend = "tcp://127.0.0.1:8080"
visitor-tls = "terminate"
"#;
    let deployment = Deployment::start(
        &config_toml("", &format!("{acme_service}{ACME}")),
        EndpointRuntimeArgs::default(),
    );

    let keys = restart_keys(deployment.reload(&config_toml(
        "",
        &format!("{acme_service}{}", ACME.replace("ops@", "admin@")),
    )));
    assert_eq!(keys, ["acme.email"]);

    let candidate = deployment
        .reload(&config_toml(
            "",
            &format!(
                "{}{ACME}",
                acme_service.replace("app.example.test", "new.example.test")
            ),
        ))
        .unwrap();
    assert_eq!(backends(&candidate.config), ["127.0.0.1:8080"]);

    // A manual certificate for the same hostname moves it out of ACME.
    deployment
        .reload(&config_toml("", &format!("{APP_TERMINATE}{ACME}")))
        .unwrap();

    // Removing `[acme]` with it still needs a restart.
    let keys = restart_keys(deployment.reload(&config_toml("", APP_TERMINATE)));
    assert_eq!(keys, ["acme"]);

    // The backend of an ACME-issued Service reloads.
    let candidate = deployment
        .reload(&config_toml(
            "",
            &format!("{}{ACME}", acme_service.replace("8080", "8081")),
        ))
        .unwrap();
    assert_eq!(backends(&candidate.config), ["127.0.0.1:8081"]);
}

#[test]
fn a_managed_endpoint_reloads_services_and_keeps_control() {
    let managed = |services: &str| {
        format!(
            r#"
control = "control.example.test"
identity-key = "identity.key"
ca-file = "relay-ca.crt"
{services}
"#
        )
    };
    let deployment = Deployment::start(&managed(APP_PASSTHROUGH), EndpointRuntimeArgs::default());

    let candidate = deployment.reload(&managed(APP_TERMINATE)).unwrap();
    assert_eq!(backends(&candidate.config), ["127.0.0.1:8080"]);

    let keys =
        restart_keys(deployment.reload(
            &managed(APP_PASSTHROUGH).replace("control.example.test", "other.example.test"),
        ));
    assert_eq!(keys, ["control"]);

    let keys = restart_keys(deployment.reload(&config_toml("", APP_PASSTHROUGH)));
    assert_eq!(keys, ["control"]);
}
