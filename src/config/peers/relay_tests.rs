//! `relay.toml`, `--tunnel` and the environment with caller grants and Visitor PROXY settings.

use std::path::PathBuf;

use tempfile::TempDir;

use crate::config::{ConfigReloadRejection, RelayConfig, RelayConfigSource, RelayRuntimeArgs};
use crate::relay::authorization::AuthorizationSnapshot;

const HOME: &str = "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md";
const LAPTOP: &str = "rw1qy352euf40x77qfrg4ncn27dauqjx3t83x4ummcpydzk0zdtehhs2rl57e";

/// A distinct, valid key for each index.
fn key(index: usize) -> String {
    let mut fingerprint = [0_u8; 32];
    fingerprint[24..].copy_from_slice(&(index as u64).to_be_bytes());
    bech32::encode_lower::<bech32::Bech32m>(bech32::Hrp::parse_unchecked("rw"), &fingerprint)
        .expect("key")
}

fn quoted(keys: impl Iterator<Item = usize>) -> String {
    keys.map(|index| format!("\"{}\",", key(index))).collect()
}

pub(crate) struct Site(TempDir);

impl Site {
    pub(crate) fn new() -> Self {
        let directory = tempfile::tempdir().expect("directory");
        crate::generate_self_signed_relay_certificate(
            &directory.path().join("relay.crt"),
            &directory.path().join("relay.key"),
            &crate::RelayHostname::try_from("relay.example.test").expect("hostname"),
        )
        .expect("certificate");
        Self(directory)
    }

    fn file(&self) -> PathBuf {
        self.0.path().join("relay.toml")
    }

    pub(crate) fn write(&self, toml: &str) {
        let text = format!(
            "hostname = \"relay.example.test\"\ncert-file = \"relay.crt\"\nkey-file = \"relay.key\"\n{toml}"
        );
        std::fs::write(self.file(), text).expect("config file");
    }

    fn source(&self, args: RelayRuntimeArgs) -> RelayConfigSource {
        RelayConfigSource::from_cli(Some(self.file()), args).expect("selected")
    }

    pub(crate) fn resolve(&self, args: RelayRuntimeArgs) -> Result<RelayConfig, Vec<String>> {
        self.source(args).resolve().map_err(|error| {
            error
                .validation_messages()
                .map_or_else(|| vec![error.to_string()], <[String]>::to_vec)
        })
    }
}

pub(crate) fn shared() -> RelayRuntimeArgs {
    RelayRuntimeArgs {
        shared: true,
        ..RelayRuntimeArgs::default()
    }
}

fn file(toml: &str) -> Result<RelayConfig, Vec<String>> {
    let site = Site::new();
    site.write(toml);
    site.resolve(shared())
}

fn item(item: &str) -> Result<RelayConfig, Vec<String>> {
    let site = Site::new();
    site.write("http-redirect-listeners = [\"127.0.0.1:80\"]");
    site.resolve(shared().tunnel(item))
}

fn rejected(outcome: Result<RelayConfig, Vec<String>>, reason: &str) {
    let messages = outcome.expect_err(reason);
    assert!(
        messages.iter().any(|message| message.contains(reason)),
        "expected {reason:?} in {messages:#?}"
    );
}

/// One Tunnel's hostnames, hosting keys and callers.
type Grants = (Vec<String>, Vec<String>, Option<Vec<String>>);

fn grants(config: &RelayConfig) -> Vec<Grants> {
    fn texts<T: ToString>(values: &[T]) -> Vec<String> {
        values.iter().map(ToString::to_string).collect()
    }
    let tunnels = config.shared_tunnels();
    tunnels
        .iter()
        .map(|(tunnel, callers)| {
            (
                texts(&tunnel.public_hostnames),
                texts(&tunnel.authorized_endpoint_identities),
                callers.as_deref().map(texts),
            )
        })
        .collect()
}

#[test]
fn tunnels_grant_hosts_and_callers_apart() {
    let config = file(&format!(
        r#"
[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["{0}"]

[[tunnel]]
allow-hosts = ["{1}", "{2}"]
allow-peers = ["{0}", "{1}"]

[[tunnel]]
visitor-hostnames = ["b.example.test"]
allow-hosts = ["{3}"]
allow-peers = []
"#,
        key(0),
        key(1),
        key(2),
        key(3)
    ))
    .expect("valid");
    let name = |name: &str| vec![name.to_owned()];
    assert_eq!(
        grants(&config),
        [
            (name("app.example.test"), vec![key(0)], None),
            (vec![], vec![key(1), key(2)], Some(vec![key(0), key(1)])),
            (name("b.example.test"), vec![key(3)], Some(vec![])),
        ]
    );
    // The index the Relay serves from takes it as it is.
    AuthorizationSnapshot::try_from_shared_tunnels(&config.hostname, &config.shared_tunnels())
        .expect("serves");
}

#[test]
fn a_tunnel_needs_visitor_hostnames_or_callers() {
    let tunnel = |body: &str| {
        file(&format!(
            "http-redirect-listeners = [\"127.0.0.1:80\"]\n[[tunnel]]\n{body}"
        ))
    };
    let hosts = format!("allow-hosts = [\"{HOME}\"]");
    for (body, reason) in [
        (
            hosts.clone(),
            "tunnel[] needs visitor-hostnames, allow-peers or both".to_owned(),
        ),
        (
            format!("{hosts}\nvisitor-hostnames = []\nallow-peers = []"),
            "tunnel[].visitor-hostnames must not be empty".to_owned(),
        ),
        (
            "allow-peers = []".to_owned(),
            "tunnel[].allow-hosts is required".to_owned(),
        ),
        (
            format!("allow-hosts = []\nallow-peers = [\"{HOME}\"]"),
            "tunnel[].allow-hosts must not be empty".to_owned(),
        ),
        (
            format!("{hosts}\nallow-peers = []\nhttp-redirect = true"),
            "tunnel[].http-redirect requires tunnel[].visitor-hostnames".to_owned(),
        ),
        (
            format!("{hosts}\nallow-peers = []\nvisitor-networks = []"),
            "tunnel[].visitor-networks requires tunnel[].visitor-hostnames".to_owned(),
        ),
        (
            format!("{hosts}\nallow-peers = [\"*\"]"),
            "tunnel[].allow-peers must not contain `*`".to_owned(),
        ),
        (
            format!("{hosts}\nallow-peers = [\"laptop\"]"),
            "tunnel[].allow-peers contains invalid identity `laptop`".to_owned(),
        ),
        (
            format!("{hosts}\nallow-peers = \"{LAPTOP}\""),
            "failed to parse".to_owned(),
        ),
    ] {
        rejected(tunnel(&body), &reason);
    }
}

#[test]
fn callers_are_counted_once_per_tunnel_and_bounded_like_managed_input() {
    let tunnel = |host: usize, callers: &str| {
        format!(
            "[[tunnel]]\nallow-hosts = [\"{}\"]\nallow-peers = [{callers}]\n",
            key(host)
        )
    };
    let twice = quoted((0..256).chain(0..256));
    let config = file(&tunnel(100_000, &twice)).expect("256 distinct callers");
    assert_eq!(
        config.shared_tunnels()[0].1.as_ref().map(Vec::len),
        Some(256)
    );
    rejected(
        file(&tunnel(100_000, &quoted(0..257))),
        "tunnel[].allow-peers must contain at most 256 distinct identities",
    );
    let full = quoted(0..256);
    let tunnels: String = (0..64)
        .map(|index| tunnel(100_000 + index, &full))
        .collect();
    file(&tunnels).expect("16,384 grants");
    rejected(
        file(&format!("{tunnels}{}", tunnel(200_000, &quoted(0..1)))),
        "allow-peers must grant at most 16384 callers across all Relay Tunnels",
    );
    rejected(
        file(&format!("{}{}", tunnel(1, ""), tunnel(1, ""))),
        "authorized Endpoint identities must be unique",
    );
}

#[test]
fn tunnel_items_start_with_a_hostname_or_a_hosting_key() {
    let peer_only = item(&format!("{HOME},{},allow-peers={LAPTOP},{HOME}", key(2))).expect("valid");
    assert_eq!(
        grants(&peer_only),
        [(
            vec![],
            vec![HOME.to_owned(), key(2)],
            Some(vec![LAPTOP.to_owned(), HOME.to_owned()])
        )]
    );
    let closed = item(&format!("{HOME},allow-peers=")).expect("valid");
    assert_eq!(grants(&closed)[0].2, Some(vec![]));
    let mixed = item(&format!(
        "a.example.test={HOME},allow-peers={LAPTOP},http-redirect=false"
    ))
    .expect("valid");
    assert_eq!(grants(&mixed)[0].2, Some(vec![LAPTOP.to_owned()]));
    assert!(!mixed.tunnels[0].http_redirect);
    let visitors = item(&format!("*.example.test={HOME}")).expect("valid");
    assert_eq!(grants(&visitors)[0].2, None);

    for (text, reason) in [
        (
            HOME.to_owned(),
            "needs visitor-hostnames, allow-peers or both",
        ),
        (
            format!("{HOME},http-redirect=true"),
            "needs visitor-hostnames, allow-peers or both",
        ),
        (
            format!("{},allow-peers={LAPTOP}", &HOME[..60]),
            "allow-hosts contains invalid identity",
        ),
        (
            format!("{},allow-peers={LAPTOP}", HOME.to_ascii_uppercase()),
            "allow-hosts contains invalid identity",
        ),
        (
            format!("rw1,allow-peers={LAPTOP}"),
            "allow-hosts contains invalid identity",
        ),
        (
            format!("{HOME}={LAPTOP},allow-peers="),
            "values cannot contain `=`",
        ),
        (
            format!("{HOME},allow-peers=laptop"),
            "allow-peers contains invalid identity",
        ),
        (
            format!("{HOME},allow-peers=*"),
            "allow-peers must not contain `*`",
        ),
        (
            format!("{HOME},allow-peers={LAPTOP},visitor-networks="),
            "visitor-networks requires visitor-hostnames",
        ),
        (
            format!("*={HOME},allow-peers="),
            "visitor-hostnames must not contain `*`",
        ),
    ] {
        rejected(item(&text), reason);
    }
    // A hostname may begin like a key.
    item(&format!("rw1.example.test={HOME}")).expect("a hostname");

    let site = Site::new();
    site.write("");
    let environment = shared().env(
        "RUNEWARP_RELAY_TUNNELS",
        format!("{HOME},allow-peers={LAPTOP}\n{LAPTOP},allow-peers={HOME}"),
    );
    assert_eq!(
        site.resolve(environment.clone())
            .expect("valid")
            .tunnels
            .len(),
        2
    );
    let flag = environment.tunnel(format!("{},allow-peers=", key(9)));
    assert_eq!(site.resolve(flag).expect("valid").tunnels.len(), 1);
}

#[test]
fn visitor_proxy_headers_need_a_sender_to_trust() {
    let tunnel = format!("[[tunnel]]\nallow-hosts = [\"{HOME}\"]\nallow-peers = []\n");
    let root = |keys: &str| file(&format!("{keys}\n{tunnel}"));
    let config = root("visitor-tcp-proxy-protocol = \"v2\"\nvisitor-tcp-proxy-trusted-networks = [\"10.0.0.0/8\"]")
        .expect("valid");
    assert!(config.visitor_proxy_protocol.is_some());
    assert_eq!(config.visitor_proxy_trusted_networks.len(), 1);
    assert!(root("").expect("off").visitor_proxy_protocol.is_none());
    for (keys, reason) in [
        (
            "visitor-tcp-proxy-protocol = \"v2\"",
            "visitor-tcp-proxy-trusted-networks must be non-empty when visitor-tcp-proxy-protocol = \"v2\"",
        ),
        (
            "visitor-tcp-proxy-protocol = \"v2\"\nvisitor-tcp-proxy-trusted-networks = []",
            "visitor-tcp-proxy-trusted-networks must be non-empty",
        ),
        (
            "visitor-tcp-proxy-trusted-networks = [\"10.0.0.0/8\"]",
            "visitor-tcp-proxy-trusted-networks requires visitor-tcp-proxy-protocol = \"v2\"",
        ),
        (
            "visitor-tcp-proxy-protocol = \"v1\"\nvisitor-tcp-proxy-trusted-networks = [\"10.0.0.0/8\"]",
            "visitor-tcp-proxy-protocol must be \"v2\"",
        ),
        (
            "visitor-tcp-proxy-protocol = \"v2\"\nvisitor-tcp-proxy-trusted-networks = [\"10.0.0.1\"]",
            "visitor-tcp-proxy-trusted-networks contains invalid CIDR",
        ),
        (
            "visitor-proxy-protocol = \"v2\"",
            "unknown field `visitor-proxy-protocol`",
        ),
        (
            "visitor-proxy-trusted-networks = [\"10.0.0.0/8\"]",
            "unknown field `visitor-proxy-trusted-networks`",
        ),
    ] {
        rejected(root(keys), reason);
    }
}

#[test]
fn retired_proxy_flags_and_variables_stop_the_relay() {
    let site = Site::new();
    site.write(&format!(
        "[[tunnel]]\nallow-hosts = [\"{HOME}\"]\nallow-peers = []\n"
    ));
    for (variable, now) in [
        (
            "RUNEWARP_RELAY_VISITOR_PROXY_PROTOCOL",
            "RUNEWARP_RELAY_VISITOR_TCP_PROXY_PROTOCOL",
        ),
        (
            "RUNEWARP_RELAY_VISITOR_PROXY_TRUSTED_NETWORKS",
            "RUNEWARP_RELAY_VISITOR_TCP_PROXY_TRUSTED_NETWORKS",
        ),
    ] {
        rejected(
            site.resolve(shared().env(variable, "10.0.0.0/8")),
            &format!("{variable} is no longer read; use {now}"),
        );
        site.resolve(shared().env(variable, ""))
            .expect("empty is unset");
        // Other unknown variables still only warn.
        let config = site
            .resolve(shared().env("RUNEWARP_RELAY_TYPO", "x"))
            .expect("valid");
        assert_eq!(config.overrides.unknown_environment.len(), 1);
    }
    rejected(
        site.resolve(shared().flag("visitor-proxy-protocol", "v2")),
        "--visitor-proxy-protocol is not a relay config key",
    );
    let environment = shared()
        .env("RUNEWARP_RELAY_VISITOR_TCP_PROXY_PROTOCOL", "v2")
        .env(
            "RUNEWARP_RELAY_VISITOR_TCP_PROXY_TRUSTED_NETWORKS",
            "10.0.0.0/8,2001:db8::/32",
        );
    let config = site.resolve(environment.clone()).expect("valid");
    assert_eq!(config.visitor_proxy_trusted_networks.len(), 2);
    let flag = environment.flag("visitor-tcp-proxy-trusted-networks", "192.0.2.0/24");
    let config = site.resolve(flag).expect("valid");
    assert_eq!(config.visitor_proxy_trusted_networks.len(), 1);
}

#[test]
fn grants_reload_and_trust_settings_do_not() {
    let site = Site::new();
    let tunnel = |callers: &str| {
        format!("[[tunnel]]\nallow-hosts = [\"{HOME}\"]\nallow-peers = [{callers}]\n")
    };
    site.write(&tunnel(""));
    let source = site.source(shared());
    let running = source.resolve().expect("valid");
    site.write(&tunnel(&format!("\"{LAPTOP}\"")));
    let candidate = source.reload_candidate(&running).expect("live").config;
    assert_eq!(grants(&candidate)[0].2, Some(vec![LAPTOP.to_owned()]));
    site.write(&format!(
        "visitor-tcp-proxy-protocol = \"v2\"\nvisitor-tcp-proxy-trusted-networks = [\"10.0.0.0/8\"]\n{}",
        tunnel("")
    ));
    assert_eq!(
        source
            .reload_candidate(&running)
            .map(|_| ())
            .expect_err("restart"),
        ConfigReloadRejection::RestartRequired(vec![
            "visitor-tcp-proxy-protocol",
            "visitor-tcp-proxy-trusted-networks"
        ])
    );
}

#[test]
fn todays_contract_knows_none_of_this() {
    let site = Site::new();
    let tunnel = format!(
        "[[tunnel]]\nvisitor-hostnames = [\"a.example.test\"]\nallow-hosts = [\"{HOME}\"]\n"
    );
    site.write(&format!("{tunnel}allow-peers = []\n"));
    rejected(
        site.resolve(RelayRuntimeArgs::default()),
        "unknown field `allow-peers`",
    );
    site.write(&format!("visitor-tcp-proxy-protocol = \"v2\"\n{tunnel}"));
    rejected(
        site.resolve(RelayRuntimeArgs::default()),
        "unknown field `visitor-tcp-proxy-protocol`",
    );
    site.write(&format!(
        "visitor-proxy-protocol = \"v2\"\nvisitor-proxy-trusted-networks = [\"10.0.0.0/8\"]\n{tunnel}"
    ));
    site.resolve(RelayRuntimeArgs::default())
        .expect("today's keys");
    let peer_only = RelayRuntimeArgs::default().tunnel(format!("{HOME},allow-peers="));
    site.resolve(peer_only).expect_err("no peer-only item");
}
