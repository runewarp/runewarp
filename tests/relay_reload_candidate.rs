//! Building a Relay reload candidate from the config source pinned at startup.

use std::fs;

use runewarp::{
    ConfigReloadRejection, RelayConfig, RelayConfigSource, RelayHostname, RelayRuntimeArgs,
    generate_self_signed_relay_certificate,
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

    fn reload(&self, relay_toml: &str) -> Result<RelayConfig, ConfigReloadRejection> {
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

fn restart_keys(result: Result<RelayConfig, ConfigReloadRejection>) -> Vec<&'static str> {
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
        hostnames(&candidate),
        ["app.example.test", "new.example.test", "api.example.test"]
    );
    assert!(candidate.tunnels[1].visitor_networks.is_some());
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

    assert_eq!(candidate.hostname, deployment.running.hostname);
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

    assert_eq!(hostnames(&candidate), ["item.example.test"]);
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

#[test]
fn a_staged_certificate_does_not_block_an_authorization_edit() {
    let deployment = Deployment::start(
        &relay_toml("", &one_tunnel(r#""app.example.test""#)),
        RelayRuntimeArgs::default(),
    );
    // Mid-rotation: the key is gone and the certificate is not yet valid PEM.
    fs::remove_file(deployment.path("relay.key")).unwrap();
    fs::write(deployment.path("relay.crt"), "staged").unwrap();

    let candidate = deployment
        .reload(&relay_toml("", &one_tunnel(r#""new.example.test""#)))
        .expect("certificate files are not reloaded");

    assert_eq!(hostnames(&candidate), ["new.example.test"]);
}

#[test]
fn a_certificate_path_change_needs_a_restart() {
    let deployment = Deployment::start(
        &relay_toml("", &one_tunnel(r#""app.example.test""#)),
        RelayRuntimeArgs::default(),
    );
    fs::copy(deployment.path("relay.crt"), deployment.path("next.crt")).unwrap();

    let keys = restart_keys(deployment.reload(
        &relay_toml("", &one_tunnel(r#""app.example.test""#)).replace("relay.crt", "next.crt"),
    ));

    assert_eq!(keys, ["cert-file"]);
}
