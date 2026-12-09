//! Building a Relay reload candidate from the config source pinned at startup.

use std::fs;

use runewarp::{
    ConfigReloadRejection, RelayConfig, RelayConfigSource, RelayHostname, RelayReloadCandidate,
    RelayRuntimeArgs, generate_self_signed_relay_certificate,
};
use tempfile::{TempDir, tempdir};

const IDENTITY_A: &str = "rwid_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const IDENTITY_B: &str = "rwid_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

struct Deployment {
    directory: TempDir,
    source: RelayConfigSource,
    running: RelayConfig,
}

impl Deployment {
    fn start(relay_toml: &str, runtime: RelayRuntimeArgs) -> Self {
        let directory = tempdir().unwrap();
        generate_self_signed_relay_certificate(
            &directory.path().join("relay.crt"),
            &directory.path().join("relay.key"),
            &RelayHostname::try_from("tunnel.example.test").unwrap(),
        )
        .unwrap();
        let path = directory.path().join("relay.toml");
        fs::write(&path, relay_toml).unwrap();
        let source = RelayConfigSource::from_cli(Some(path), runtime).unwrap();
        let running = source.resolve().unwrap();
        Self {
            directory,
            source,
            running,
        }
    }

    fn path(&self, name: &str) -> std::path::PathBuf {
        self.directory.path().join(name)
    }

    fn reload(&self, relay_toml: &str) -> Result<RelayReloadCandidate, ConfigReloadRejection> {
        fs::write(self.path("relay.toml"), relay_toml).unwrap();
        self.source.reload_candidate(&self.running)
    }
}

fn relay_toml(head: &str, tunnels: &str) -> String {
    format!(
        r#"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"
visitor-listeners = ["127.0.0.1:0"]
tunnel-listeners = ["127.0.0.1:0"]
{head}
{tunnels}
"#
    )
}

fn one_tunnel(hostnames: &str) -> String {
    format!(
        r#"
[[tunnel]]
hostnames = [{hostnames}]
authorized-identities = ["{IDENTITY_A}"]
"#
    )
}

fn restart_keys(result: Result<RelayReloadCandidate, ConfigReloadRejection>) -> Vec<&'static str> {
    match result {
        Err(ConfigReloadRejection::RestartRequired(keys)) => keys,
        other => panic!("expected a restart-only rejection, got {other:?}"),
    }
}

fn hostnames(config: &RelayConfig) -> Vec<String> {
    config
        .tunnels
        .iter()
        .flat_map(|tunnel| tunnel.public_hostnames.iter().map(ToString::to_string))
        .collect()
}

#[test]
fn a_tunnel_edit_builds_a_candidate_with_the_new_tunnels() {
    let deployment = Deployment::start(
        &relay_toml("", &one_tunnel(r#""app.example.test""#)),
        RelayRuntimeArgs::default(),
    );

    let candidate = deployment
        .reload(&relay_toml(
            "",
            &format!(
                r#"{}
[[tunnel]]
hostnames = ["api.example.test"]
authorized-identities = ["{IDENTITY_B}"]
visitor-networks = ["10.0.0.0/8"]
"#,
                one_tunnel(r#""app.example.test", "new.example.test""#)
            ),
        ))
        .expect("Tunnel edits reload");

    assert_eq!(
        hostnames(&candidate.config),
        ["app.example.test", "new.example.test", "api.example.test"]
    );
    assert!(candidate.config.tunnels[1].visitor_networks.is_some());
}

#[test]
fn restart_only_changes_are_rejected_by_key() {
    let deployment = Deployment::start(
        &relay_toml("", &one_tunnel(r#""app.example.test""#)),
        RelayRuntimeArgs::default(),
    );

    let keys = restart_keys(
        deployment.reload(
            &relay_toml(
                r#"graceful-shutdown-duration = "5s"
log-level = "debug"
readiness-listeners = ["127.0.0.1:0"]"#,
                &one_tunnel(r#""app.example.test", "new.example.test""#),
            )
            .replace(
                r#"visitor-listeners = ["127.0.0.1:0"]"#,
                r#"visitor-listeners = ["127.0.0.1:1"]"#,
            ),
        ),
    );

    assert_eq!(
        keys,
        [
            "log-level",
            "visitor-listeners",
            "readiness-listeners",
            "graceful-shutdown-duration"
        ]
    );
}

#[test]
fn an_effective_hostname_change_is_rejected() {
    let deployment = Deployment::start(
        &relay_toml("", &one_tunnel(r#""app.example.test""#)),
        RelayRuntimeArgs::default(),
    );

    let keys = restart_keys(
        deployment.reload(
            &relay_toml("", &one_tunnel(r#""app.example.test""#))
                .replace("tunnel.example.test", "other.example.test"),
        ),
    );

    assert_eq!(keys, ["hostname"]);
}

#[test]
fn an_edit_masked_by_a_startup_flag_changes_nothing() {
    let deployment = Deployment::start(
        &relay_toml("", &one_tunnel(r#""app.example.test""#)),
        RelayRuntimeArgs::default().flag("hostname", "tunnel.example.test"),
    );

    let candidate = deployment
        .reload(
            &relay_toml("", &one_tunnel(r#""app.example.test""#))
                .replace("tunnel.example.test", "other.example.test"),
        )
        .expect("the flag still wins");

    assert_eq!(candidate.config.hostname, deployment.running.hostname);
}

#[test]
fn startup_tunnel_items_still_replace_the_file_tunnels() {
    let deployment = Deployment::start(
        &relay_toml("", &one_tunnel(r#""app.example.test""#)),
        RelayRuntimeArgs::default().tunnel(format!("item.example.test={IDENTITY_B}")),
    );

    let candidate = deployment
        .reload(&relay_toml("", &one_tunnel(r#""edited.example.test""#)))
        .expect("the file edit is shadowed");

    assert_eq!(hostnames(&candidate.config), ["item.example.test"]);
}

#[test]
fn an_invalid_file_is_rejected_with_the_reason() {
    let deployment = Deployment::start(
        &relay_toml("", &one_tunnel(r#""app.example.test""#)),
        RelayRuntimeArgs::default(),
    );

    for (edit, reason) in [
        (
            relay_toml("", &one_tunnel(r#""app.example.test"#)),
            "relay.toml",
        ),
        (
            relay_toml("", &one_tunnel(r#""tunnel.example.test""#)),
            "must not include hostname",
        ),
        (
            relay_toml("", ""),
            "at least one [[tunnel]] entry is required",
        ),
    ] {
        match deployment.reload(&edit) {
            Err(ConfigReloadRejection::Invalid(message)) => {
                assert!(message.contains(reason), "{message}");
            }
            other => panic!("expected an invalid rejection, got {other:?}"),
        }
    }
}

fn fingerprint(candidate: &RelayReloadCandidate) -> String {
    candidate
        .certificate_fingerprint()
        .expect("a manual certificate is loaded")
        .to_owned()
}

/// Write a fresh self-signed pair to `cert` and `key`, replacing any files there.
fn regenerate(deployment: &Deployment, cert: &str, key: &str, hostname: &str) {
    let staged = tempdir().unwrap();
    generate_self_signed_relay_certificate(
        &staged.path().join("relay.crt"),
        &staged.path().join("relay.key"),
        &RelayHostname::try_from(hostname).unwrap(),
    )
    .unwrap();
    fs::copy(staged.path().join("relay.crt"), deployment.path(cert)).unwrap();
    fs::copy(staged.path().join("relay.key"), deployment.path(key)).unwrap();
}

#[test]
fn every_reload_rereads_the_certificate_at_the_same_path() {
    let toml = relay_toml("", &one_tunnel(r#""app.example.test""#));
    let deployment = Deployment::start(&toml, RelayRuntimeArgs::default());
    let before = fingerprint(&deployment.reload(&toml).unwrap());
    assert_eq!(
        fingerprint(&deployment.reload(&toml).unwrap()),
        before,
        "the same file gives the same leaf"
    );

    regenerate(&deployment, "relay.crt", "relay.key", "tunnel.example.test");
    let after = fingerprint(&deployment.reload(&toml).unwrap());

    assert_ne!(after, before);
}

#[test]
fn a_certificate_path_change_loads_the_new_files() {
    let toml = relay_toml("", &one_tunnel(r#""app.example.test""#));
    let deployment = Deployment::start(&toml, RelayRuntimeArgs::default());
    let before = fingerprint(&deployment.reload(&toml).unwrap());
    regenerate(&deployment, "next.crt", "next.key", "tunnel.example.test");

    let candidate = deployment
        .reload(
            &toml
                .replace("relay.crt", "next.crt")
                .replace("relay.key", "next.key"),
        )
        .expect("certificate paths reload");

    assert_ne!(fingerprint(&candidate), before);
}

#[test]
fn a_certificate_that_fails_to_load_or_match_rejects_the_reload() {
    let toml = relay_toml("", &one_tunnel(r#""new.example.test""#));
    let deployment = Deployment::start(
        &relay_toml("", &one_tunnel(r#""app.example.test""#)),
        RelayRuntimeArgs::default(),
    );
    let invalid = |toml: &str, reason: &str| match deployment.reload(toml) {
        Err(ConfigReloadRejection::Invalid(message)) => {
            assert!(message.contains(reason), "{message}");
        }
        other => panic!("expected an invalid rejection, got {other:?}"),
    };

    // A certificate for another hostname.
    regenerate(&deployment, "other.crt", "other.key", "other.example.test");
    invalid(
        &toml
            .replace("relay.crt", "other.crt")
            .replace("relay.key", "other.key"),
        "is not valid for hostname `tunnel.example.test`",
    );
    // A key that does not match the certificate.
    invalid(
        &toml.replace("relay.key", "other.key"),
        "does not match cert-file",
    );
    // A missing file, or one that is mid-rotation.
    invalid(&toml.replace("relay.crt", "missing.crt"), "missing.crt");
    fs::write(deployment.path("relay.crt"), "staged").unwrap();
    invalid(&toml, "relay.crt");
}

#[test]
fn switching_between_manual_certificates_and_acme_needs_a_restart() {
    let deployment = Deployment::start(
        &relay_toml("", &one_tunnel(r#""app.example.test""#)),
        RelayRuntimeArgs::default(),
    );
    let acme = relay_toml("[acme]", &one_tunnel(r#""app.example.test""#))
        .replace("cert-file = \"relay.crt\"\n", "")
        .replace("key-file = \"relay.key\"\n", "");

    assert_eq!(restart_keys(deployment.reload(&acme)), ["acme"]);
}
