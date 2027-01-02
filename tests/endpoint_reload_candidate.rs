//! Building an Endpoint reload candidate from the config source pinned at startup.

use std::error::Error as _;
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
name = "app"
visitor-hostnames = ["app.example.test"]
backend = "tcp://127.0.0.1:8443"
"#;

const APP_TERMINATE: &str = r#"
[[service]]
name = "app"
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
name = "api"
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
            .service("*=tcp://127.0.0.1:7443,name=default"),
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
name = "app"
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
name = "app"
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

#[test]
fn malformed_toml_reload_omits_peer_and_forward_lines_while_startup_keeps_details() {
    const PEER_KEY: &str = "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md";
    const PEER_NAME: &str = "secretbox";
    const SERVICE_NAME: &str = "vaultdb";
    const FORWARD_ADDR: &str = "10.77.88.99:2222";
    const BACKEND_ADDR: &str = "10.66.55.44:5432";

    let deployment = Deployment::start(
        &config_toml("", APP_PASSTHROUGH),
        EndpointRuntimeArgs::default(),
    );

    let cases = [
        config_toml(
            &format!("[peers]\n{PEER_NAME} = \"{PEER_KEY}"),
            APP_PASSTHROUGH,
        ),
        config_toml(
            "",
            &format!(
                "[[forward]]\nlisten = \"tcp://{FORWARD_ADDR}\"\ntarget = \"{PEER_NAME}/{SERVICE_NAME}"
            ),
        ),
        config_toml(
            "",
            &format!(
                "[[service]]\nname = \"{SERVICE_NAME}\"\nallow-peers = [\"{PEER_NAME}\"]\nbackend = \"tcp://{BACKEND_ADDR}"
            ),
        ),
        config_toml(&format!("peers = \"{PEER_KEY}\""), APP_PASSTHROUGH),
    ];

    let forbidden = [
        PEER_KEY,
        PEER_NAME,
        SERVICE_NAME,
        FORWARD_ADDR,
        BACKEND_ADDR,
    ];

    for bad_toml in cases {
        let message = invalid(deployment.reload(&bad_toml));
        assert!(!message.contains('\n'), "{message}");
        assert!(
            message.contains("failed to parse endpoint config"),
            "{message}"
        );
        for secret in forbidden {
            assert!(!message.contains(secret), "leaked {secret:?} in {message}");
        }

        let startup_path = deployment.path("startup.toml");
        fs::write(&startup_path, &bad_toml).unwrap();
        let startup_error =
            EndpointConfigSource::from_cli(Some(startup_path), EndpointRuntimeArgs::default())
                .unwrap()
                .resolve()
                .expect_err("malformed TOML must fail startup");
        assert!(
            startup_error.source().is_some(),
            "startup error should keep TOML parse source: {startup_error}"
        );
    }
}

#[test]
fn peer_pin_and_override_reload_rejections_omit_names_and_keys_while_startup_keeps_them() {
    const PEER_KEY: &str = "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md";
    const BAD_KEY: &str = "rw1notavalidkey";
    const BAD_NAME: &str = "SecretPeer";
    const PEER_NAME: &str = "secretbox";

    let deployment = Deployment::start(
        &config_toml("", APP_PASSTHROUGH),
        EndpointRuntimeArgs::default(),
    );

    // File [peers]: invalid name and invalid key
    let file_cases = [
        (
            format!("[peers]\n{BAD_NAME} = \"{PEER_KEY}\"\n"),
            format!("peers.{BAD_NAME}"),
        ),
        (
            format!("[peers]\n{PEER_NAME} = \"{BAD_KEY}\"\n"),
            format!("peers.{PEER_NAME}"),
        ),
    ];
    for (peers_toml, startup_needle) in file_cases {
        let toml = config_toml(&peers_toml, APP_PASSTHROUGH);
        let reload_msg = invalid(deployment.reload(&toml));
        assert!(reload_msg.contains("peers entry 1"), "{reload_msg}");
        for secret in [BAD_NAME, PEER_NAME, PEER_KEY, BAD_KEY] {
            assert!(
                !reload_msg.contains(secret),
                "leaked {secret:?} in {reload_msg}"
            );
        }

        let startup_path = deployment.path("startup.toml");
        fs::write(&startup_path, &toml).unwrap();
        let startup_err =
            EndpointConfigSource::from_cli(Some(startup_path), EndpointRuntimeArgs::default())
                .unwrap()
                .resolve()
                .expect_err("invalid peer pin must fail startup")
                .to_string();
        assert!(
            startup_err.contains(&startup_needle),
            "startup error missing {startup_needle:?}: {startup_err}"
        );
    }

    // Override items: --peer and RUNEWARP_PEERS (malformed, duplicate name, bad name, bad key)
    let override_cases = [
        (
            EndpointRuntimeArgs::default().peer(format!("{PEER_NAME}={BAD_KEY}")),
            format!("--peer \"{PEER_NAME}={BAD_KEY}\""),
            "--peer item 1",
        ),
        (
            EndpointRuntimeArgs::default().peer(format!("{PEER_NAME}=bad=extra{PEER_KEY}")),
            format!("--peer \"{PEER_NAME}=bad=extra{PEER_KEY}\""),
            "--peer item 1",
        ),
        (
            EndpointRuntimeArgs::default()
                .peer(format!("{PEER_NAME}={PEER_KEY}"))
                .peer(format!("{PEER_NAME}={PEER_KEY}")),
            format!("--peer {PEER_NAME}: given twice"),
            "--peer item 2: given twice",
        ),
        (
            EndpointRuntimeArgs::default().env("RUNEWARP_PEERS", format!("{BAD_NAME}={PEER_KEY}")),
            format!("RUNEWARP_PEERS item \"{BAD_NAME}={PEER_KEY}\""),
            "RUNEWARP_PEERS item 1",
        ),
        (
            EndpointRuntimeArgs::default()
                .env("RUNEWARP_PEERS", format!("{PEER_NAME}=bad=extra{PEER_KEY}")),
            format!("RUNEWARP_PEERS item \"{PEER_NAME}=bad=extra{PEER_KEY}\""),
            "RUNEWARP_PEERS item 1",
        ),
        (
            EndpointRuntimeArgs::default().env(
                "RUNEWARP_PEERS",
                format!("{PEER_NAME}={PEER_KEY} {PEER_NAME}={PEER_KEY}"),
            ),
            format!("RUNEWARP_PEERS {PEER_NAME}: given twice"),
            "RUNEWARP_PEERS item 2: given twice",
        ),
    ];

    for (runtime, startup_needle, reload_needle) in override_cases {
        let source =
            EndpointConfigSource::from_cli(Some(deployment.path("config.toml")), runtime).unwrap();
        let reload_msg = invalid(source.reload_candidate(&deployment.running));
        assert!(
            reload_msg.contains(reload_needle),
            "expected {reload_needle:?} in {reload_msg}"
        );
        for secret in [BAD_NAME, PEER_NAME, PEER_KEY, BAD_KEY] {
            assert!(
                !reload_msg.contains(secret),
                "leaked {secret:?} in {reload_msg}"
            );
        }

        let startup_err = source
            .resolve()
            .expect_err("invalid peer override must fail startup")
            .to_string();
        assert!(
            startup_err.contains(&startup_needle),
            "startup error missing {startup_needle:?}: {startup_err}"
        );
    }
}

#[test]
fn peer_service_forward_and_unknown_field_reloads_omit_private_details_while_startup_keeps_them() {
    const PEER_KEY: &str = "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md";
    const PEER_NAME: &str = "secretbox";
    const SERVICE_NAME: &str = "vaultdb";
    const FORWARD_ADDR: &str = "10.77.88.99:2222";
    const BACKEND_ADDR: &str = "10.66.55.44:5432";

    let deployment = Deployment::start(
        &config_toml("", APP_PASSTHROUGH),
        EndpointRuntimeArgs::default(),
    );

    let file_cases = [
        // Duplicate Visitor-only Service name
        (
            config_toml(
                "",
                &format!(
                    "[[service]]\nname = \"{SERVICE_NAME}\"\nvisitor-hostnames = [\"a.example.test\"]\nbackend = \"tcp://{BACKEND_ADDR}\"\n\
                     [[service]]\nname = \"{SERVICE_NAME}\"\nvisitor-hostnames = [\"b.example.test\"]\nbackend = \"tcp://{BACKEND_ADDR}\"\n"
                ),
            ),
            format!("`{SERVICE_NAME}` is used by another Service"),
            "Service 2 name is used by another Service",
        ),
        // Missing Visitor-only Service name
        (
            config_toml(
                "",
                &format!(
                    "[[service]]\nvisitor-hostnames = [\"a.example.test\"]\nbackend = \"tcp://{BACKEND_ADDR}\"\n"
                ),
            ),
            "Service 1 (service[0].name) is required".to_owned(),
            "Service 1 name is required",
        ),
        // Invalid Catch-all Service name
        (
            config_toml(
                "",
                &format!(
                    "[[service]]\nname = \"Bad_{SERVICE_NAME}\"\nvisitor-hostnames = [\"*\"]\nbackend = \"tcp://{BACKEND_ADDR}\"\n"
                ),
            ),
            "Service 1 (service[0].name) is invalid".to_owned(),
            "Service 1 name is invalid",
        ),
        // Duplicate peer Service name
        (
            config_toml(
                &format!("[peers]\n{PEER_NAME} = \"{PEER_KEY}\"\n"),
                &format!(
                    "[[service]]\nname = \"{SERVICE_NAME}\"\nallow-peers = [\"{PEER_NAME}\"]\nbackend = \"tcp://{BACKEND_ADDR}\"\n\
                     [[service]]\nname = \"{SERVICE_NAME}\"\nallow-peers = [\"{PEER_NAME}\"]\nbackend = \"tcp://{BACKEND_ADDR}\"\n"
                ),
            ),
            format!("`{SERVICE_NAME}` is used by another Service"),
            "Service 2 name is used by another Service",
        ),
        // Unknown peer alias in service[].allow-peers
        (
            config_toml(
                "",
                &format!(
                    "[[service]]\nname = \"{SERVICE_NAME}\"\nallow-peers = [\"{PEER_NAME}\"]\nbackend = \"tcp://{BACKEND_ADDR}\"\n"
                ),
            ),
            format!("`{PEER_NAME}` is not in [peers]"),
            "service[].allow-peers: a peer alias is not in [peers]",
        ),
        // Invalid peer Service backend address
        (
            config_toml(
                &format!("[peers]\n{PEER_NAME} = \"{PEER_KEY}\"\n"),
                &format!(
                    "[[service]]\nname = \"{SERVICE_NAME}\"\nallow-peers = [\"{PEER_NAME}\"]\nbackend = \"http://{BACKEND_ADDR}\"\n"
                ),
            ),
            BACKEND_ADDR.to_owned(),
            "service[].backend is invalid",
        ),
        // Invalid [[forward]] listen address
        (
            config_toml(
                &format!("[peers]\n{PEER_NAME} = \"{PEER_KEY}\"\n"),
                &format!(
                    "[[forward]]\nlisten = \"http://{FORWARD_ADDR}\"\ntarget = \"{PEER_NAME}/{SERVICE_NAME}\"\n"
                ),
            ),
            FORWARD_ADDR.to_owned(),
            "Forward 1 listen is invalid",
        ),
        // Duplicate [[forward]] listen address
        (
            config_toml(
                &format!("[peers]\n{PEER_NAME} = \"{PEER_KEY}\"\n"),
                &format!(
                    "[[forward]]\nlisten = \"tcp://{FORWARD_ADDR}\"\ntarget = \"{PEER_NAME}/{SERVICE_NAME}\"\n\
                     [[forward]]\nlisten = \"tcp://{FORWARD_ADDR}\"\ntarget = \"{PEER_NAME}/{SERVICE_NAME}\"\n"
                ),
            ),
            FORWARD_ADDR.to_owned(),
            "Forward 2 listen duplicates another Forward's tcp address",
        ),
        // Unknown root field (e.g. deleted [peers] header)
        (
            config_toml(&format!("{PEER_NAME} = \"{PEER_KEY}\"\n"), APP_PASSTHROUGH),
            format!("unknown field `{PEER_NAME}`"),
            "unknown field in endpoint config",
        ),
        // Unknown [[forward]] field
        (
            config_toml(
                &format!("[peers]\n{PEER_NAME} = \"{PEER_KEY}\"\n"),
                &format!(
                    "[[forward]]\nlisten = \"tcp://{FORWARD_ADDR}\"\ntarget = \"{PEER_NAME}/{SERVICE_NAME}\"\n\"{FORWARD_ADDR}\" = \"{PEER_KEY}\"\n"
                ),
            ),
            format!("unknown field `{FORWARD_ADDR}`"),
            "unknown field in [[forward]]",
        ),
    ];

    let forbidden = [
        PEER_KEY,
        PEER_NAME,
        SERVICE_NAME,
        FORWARD_ADDR,
        BACKEND_ADDR,
    ];

    for (toml, startup_needle, reload_needle) in file_cases {
        let reload_msg = invalid(deployment.reload(&toml));
        assert!(
            reload_msg.contains(reload_needle),
            "expected {reload_needle:?} in {reload_msg}"
        );
        for secret in forbidden {
            assert!(
                !reload_msg.contains(secret),
                "leaked {secret:?} in {reload_msg}"
            );
        }

        let startup_path = deployment.path("startup.toml");
        fs::write(&startup_path, &toml).unwrap();
        let startup_err =
            EndpointConfigSource::from_cli(Some(startup_path), EndpointRuntimeArgs::default())
                .unwrap()
                .resolve()
                .expect_err("invalid config must fail startup")
                .to_string();
        assert!(
            startup_err.contains(&startup_needle),
            "startup error missing {startup_needle:?}: {startup_err}"
        );
    }

    // Override items: --forward, RUNEWARP_FORWARDS, --service, RUNEWARP_SERVICES
    let override_cases = [
        (
            EndpointRuntimeArgs::default().forward(format!(
                "tcp://{FORWARD_ADDR}={PEER_NAME}/{SERVICE_NAME}=extra"
            )),
            format!("--forward \"tcp://{FORWARD_ADDR}={PEER_NAME}/{SERVICE_NAME}=extra\""),
            "--forward item 1",
        ),
        (
            EndpointRuntimeArgs::default().env(
                "RUNEWARP_FORWARDS",
                format!("http://{FORWARD_ADDR}={PEER_NAME}/{SERVICE_NAME}"),
            ),
            format!("RUNEWARP_FORWARDS item \"http://{FORWARD_ADDR}={PEER_NAME}/{SERVICE_NAME}\""),
            "RUNEWARP_FORWARDS item 1",
        ),
        (
            EndpointRuntimeArgs::default().service(format!(
                "tcp://{BACKEND_ADDR},name={SERVICE_NAME},allow-peers={PEER_NAME},bad=extra"
            )),
            format!(
                "--service \"tcp://{BACKEND_ADDR},name={SERVICE_NAME},allow-peers={PEER_NAME},bad=extra\""
            ),
            "--service item 1",
        ),
        (
            EndpointRuntimeArgs::default().env(
                "RUNEWARP_SERVICES",
                format!("http://{BACKEND_ADDR},name={SERVICE_NAME},allow-peers={PEER_NAME}"),
            ),
            format!(
                "RUNEWARP_SERVICES item \"http://{BACKEND_ADDR},name={SERVICE_NAME},allow-peers={PEER_NAME}\""
            ),
            "RUNEWARP_SERVICES item 1",
        ),
    ];

    for (runtime, startup_needle, reload_needle) in override_cases {
        let source =
            EndpointConfigSource::from_cli(Some(deployment.path("config.toml")), runtime).unwrap();
        let reload_msg = invalid(source.reload_candidate(&deployment.running));
        assert!(
            reload_msg.contains(reload_needle),
            "expected {reload_needle:?} in {reload_msg}"
        );
        for secret in forbidden {
            assert!(
                !reload_msg.contains(secret),
                "leaked {secret:?} in {reload_msg}"
            );
        }

        let startup_err = source
            .resolve()
            .expect_err("invalid override must fail startup")
            .to_string();
        assert!(
            startup_err.contains(&startup_needle),
            "startup error missing {startup_needle:?}: {startup_err}"
        );
    }
}

#[test]
fn managed_hostname_opt_in_reserves_a_tcp_target_without_a_visitor_route() {
    let root = "control = \"control.example.test\"\nidentity-key = \"identity.key\"\n";
    let service = "[[service]]\nname = \"app\"\nbackend = \"tcp://private.test:8443\"\nmanaged-hostnames = true\n";
    let deployment = Deployment::start(&format!("{root}{service}"), EndpointRuntimeArgs::default());
    assert!(deployment.running.services.is_empty());
    let local = deployment
        .reload(&format!("{root}{APP_PASSTHROUGH}"))
        .unwrap();
    assert_eq!(backends(&local.config), ["127.0.0.1:8443"]);
    assert!(local.config.managed_services.is_empty());

    let peer = format!(
        "{root}{}allow-peers = []\n",
        service.replace("true", "false")
    );
    let candidate = deployment.reload(&peer).unwrap();
    assert!(candidate.config.managed_services.is_empty());
    let file = runewarp::load_endpoint_config(&deployment.path("config.toml")).unwrap();
    assert!(file.managed_services.is_empty());
}

#[test]
fn managed_hostnames_validate_at_startup_and_reload_without_disclosing_private_values() {
    let root = "control = \"control.example.test\"\nidentity-key = \"identity.key\"\n";
    let opt = "[[service]]\nname = \"private-app\"\nmanaged-hostnames = true\nbackend = \"tcp://private.test:8443\"\n";
    let deployment = Deployment::start(&format!("{root}{opt}"), EndpointRuntimeArgs::default());
    let path = deployment.path("config.toml");
    let loaded = runewarp::load_endpoint_config(&path).unwrap();
    assert_eq!(
        loaded.managed_services["private-app"].backend_address,
        "private.test:8443"
    );
    assert_eq!(
        loaded.managed_services["private-app"].tls_mode,
        runewarp::EndpointTlsMode::Passthrough
    );
    assert!(loaded.managed_services["private-app"].certificate.is_none());
    assert!(loaded.services.is_empty());
    for (invalid, reason) in [
        (config_toml("", opt), "Managed mode"),
        (
            format!("{root}{opt}visitor-hostnames = [\"private.example.test\"]"),
            "visitor-hostnames",
        ),
        (
            format!("{root}{opt}visitor-hostnames = [\"*\"]"),
            "visitor-hostnames",
        ),
        (
            format!("{root}{opt}visitor-tls = \"terminate\""),
            "cert-file",
        ),
        (format!("{root}{opt}visitor-tls = \"bogus\""), "visitor-tls"),
        (
            format!("{root}{opt}cert-file = \"app.crt\"\nkey-file = \"app.key\"\n"),
            "visitor-tls = \"terminate\"",
        ),
        (
            format!("{root}{opt}visitor-tls = \"terminate\"\ncert-file = \"app.crt\"\n"),
            "must both be set",
        ),
        (
            format!("{root}{opt}visitor-tls = \"terminate\"\nkey-file = \"app.key\"\n"),
            "must both be set",
        ),
        (
            format!("{root}{opt}visitor-tcp-proxy-protocol = \"v2\""),
            "visitor-tcp-proxy-protocol",
        ),
        (
            format!("{root}{}allow-peers = []", opt.replace("tcp://", "udp://")),
            "tcp://",
        ),
        (format!("{root}{}", opt.replace("true", "false")), "needs"),
    ] {
        let error = deployment.reload(&invalid).unwrap_err().to_string();
        assert!(error.contains(reason), "{error}");
        assert!(!error.contains("private"), "{error}");
        assert!(runewarp::load_endpoint_config(&path).is_err(), "{invalid}");
    }
}

#[test]
fn managed_hostnames_accept_supplied_termination_files_and_reject_mismatched_key() {
    let root = "control = \"control.example.test\"\nidentity-key = \"identity.key\"\n";
    let passthrough = "[[service]]\nname = \"web\"\nmanaged-hostnames = true\nbackend = \"tcp://127.0.0.1:8080\"\n";
    let deployment = Deployment::start(
        &format!("{root}{passthrough}"),
        EndpointRuntimeArgs::default(),
    );
    write_certificate(&deployment.directory, "web", "app.example.test");
    write_certificate(&deployment.directory, "other", "other.example.test");
    let terminate = format!(
        "{root}{passthrough}visitor-tls = \"terminate\"\ncert-file = \"web.crt\"\nkey-file = \"web.key\"\n"
    );
    let candidate = deployment.reload(&terminate).unwrap();
    let service = &candidate.config.managed_services["web"];
    assert_eq!(service.backend_address, "127.0.0.1:8080");
    assert_eq!(service.tls_mode, runewarp::EndpointTlsMode::Terminate);
    assert!(service.certificate.is_some());
    assert!(runewarp::load_endpoint_config(&deployment.path("config.toml")).is_ok());

    let mismatched = format!(
        "{root}{passthrough}visitor-tls = \"terminate\"\ncert-file = \"web.crt\"\nkey-file = \"other.key\"\n"
    );
    let err = deployment.reload(&mismatched).unwrap_err().to_string();
    assert!(err.contains("does not match"), "{err}");
    assert!(runewarp::load_endpoint_config(&deployment.path("config.toml")).is_err());

    let missing = format!(
        "{root}{passthrough}visitor-tls = \"terminate\"\ncert-file = \"missing.crt\"\nkey-file = \"web.key\"\n"
    );
    let err = deployment.reload(&missing).unwrap_err().to_string();
    assert!(err.contains("not found"), "{err}");
    assert!(runewarp::load_endpoint_config(&deployment.path("config.toml")).is_err());
}

#[test]
fn managed_hostnames_accept_terminate_without_files_only_when_acme_is_configured() {
    let root = "control = \"control.example.test\"\nidentity-key = \"identity.key\"\n[acme]\nstate-dir = \"acme\"\n";
    let passthrough = "[[service]]\nname = \"web\"\nmanaged-hostnames = true\nbackend = \"tcp://127.0.0.1:8080\"\n";
    let deployment = Deployment::start(
        &format!("{root}{passthrough}"),
        EndpointRuntimeArgs::default(),
    );
    let terminate_acme = format!("{root}{passthrough}visitor-tls = \"terminate\"\n");
    let candidate = deployment.reload(&terminate_acme).unwrap();
    let service = &candidate.config.managed_services["web"];
    assert_eq!(service.backend_address, "127.0.0.1:8080");
    assert_eq!(service.tls_mode, runewarp::EndpointTlsMode::Terminate);
    assert!(service.certificate.is_none());
    assert!(runewarp::load_endpoint_config(&deployment.path("config.toml")).is_ok());
}

#[test]
fn managed_hostname_overrides_stay_frozen_on_reload() {
    let root = "control = \"control.example.test\"\nidentity-key = \"identity.key\"\n";
    let item = "tcp://private.test:443,name=web,managed-hostnames=true";
    for runtime in [
        EndpointRuntimeArgs::default().env("RUNEWARP_SERVICES", item),
        EndpointRuntimeArgs::default()
            .env("RUNEWARP_SERVICES", "bad")
            .service(item),
    ] {
        let deployment = Deployment::start(&format!("{root}{APP_PASSTHROUGH}"), runtime);
        let candidate = deployment
            .reload(&format!("{root}[[service]]\nmanaged-hostnames = 1"))
            .unwrap();
        assert!(candidate.config.services.is_empty());
        assert_eq!(
            candidate.config.managed_services["web"].backend_address,
            "private.test:443"
        );
    }
}
