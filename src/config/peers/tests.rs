//! `runewarp run` and `runewarp connect` config with peers, from file, environment and flags to
//! what the runtime takes.

use std::net::SocketAddr;
use std::path::PathBuf;

use tempfile::TempDir;

use super::ForwardConfig;
use crate::config::endpoint::{EndpointConfigResolutionError, EndpointRuntimeArgs};
use crate::config::{ConfigReloadRejection, EndpointConfig, EndpointConfigSource};
use crate::endpoint::peer::{PeerName, ServiceConfig};
use crate::{EndpointIdentity, EndpointTlsMode, ProxyProtocolVersion};

const HOME: &str = "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md";
const LAPTOP: &str = "rw1qy352euf40x77qfrg4ncn27dauqjx3t83x4ummcpydzk0zdtehhs2rl57e";
const NAS: &str = "rw1faak775mpuxjhy0f9j99ma4yfcqjx3t83x4ummcpydzk0zdtehhsxsqd7a";

fn key(text: &str) -> EndpointIdentity {
    text.parse().expect("key")
}

fn alias(name: &str) -> PeerName {
    PeerName::Alias(name.to_owned())
}

fn peer_key(text: &str) -> PeerName {
    PeerName::Key(key(text))
}

/// A directory with an identity key and, once written, a `config.toml`.
pub(crate) struct Site(TempDir);

impl Site {
    pub(crate) fn new() -> Self {
        let directory = tempfile::tempdir().expect("directory");
        let key = crate::IdentityKey::generate().expect("key");
        std::fs::write(directory.path().join("id.key"), key.to_pem()).expect("key file");
        Self(directory)
    }

    fn file(&self) -> PathBuf {
        self.0.path().join("config.toml")
    }

    /// Write `toml` under the keys every Static config here has.
    pub(crate) fn write(&self, toml: &str) {
        self.write_root("relays = [\"r.example.test\"]", toml);
    }

    pub(crate) fn write_root(&self, root: &str, toml: &str) {
        let text = format!("identity-key = \"id.key\"\n{root}\n{toml}");
        std::fs::write(self.file(), text).expect("config file");
    }

    pub(crate) fn source(&self, args: EndpointRuntimeArgs) -> EndpointConfigSource {
        EndpointConfigSource::from_cli(Some(self.file()), args).expect("selected")
    }

    fn resolve(&self, args: EndpointRuntimeArgs) -> Result<EndpointConfig, Vec<String>> {
        self.source(args).resolve().map_err(messages)
    }
}

fn messages(error: EndpointConfigResolutionError) -> Vec<String> {
    match error.validation_messages() {
        Some(messages) => messages.to_vec(),
        None => vec![format!("{error}: {:?}", std::error::Error::source(&error))],
    }
}

/// `runewarp run` under the new contract.
pub(crate) fn run() -> EndpointRuntimeArgs {
    EndpointRuntimeArgs::default()
}

pub(crate) fn connect(target: &str) -> EndpointRuntimeArgs {
    EndpointRuntimeArgs::connect(target)
}

fn file(toml: &str) -> Result<EndpointConfig, Vec<String>> {
    let site = Site::new();
    site.write(toml);
    site.resolve(run())
}

/// The config of one `--service` item, with `laptop` pinned and one Forward so an empty Service
/// list never hides the item's own error.
fn service_item(item: &str) -> Result<EndpointConfig, Vec<String>> {
    let site = Site::new();
    site.write("");
    site.resolve(
        run()
            .service(item)
            .peer(format!("laptop={LAPTOP}"))
            .forward("tcp://:1=laptop/x"),
    )
}

fn listens(forward: &ForwardConfig) -> (Vec<String>, Vec<String>) {
    let addresses = |listen: &Option<super::Listen>| {
        listen
            .iter()
            .flat_map(super::Listen::addresses)
            .map(|target| target.address.to_string())
            .collect()
    };
    (addresses(&forward.tcp), addresses(&forward.udp))
}

fn rejected(outcome: Result<EndpointConfig, Vec<String>>, reason: &str) {
    let messages = outcome.expect_err(reason);
    assert!(
        messages.iter().any(|message| message.contains(reason)),
        "expected {reason:?} in {messages:#?}"
    );
}

#[test]
fn one_file_configures_services_forwards_and_pins() {
    let config = file(&format!(
        r#"
[peers]
home = "{HOME}"
laptop = "{LAPTOP}"

[[service]]
backend = ["udp://game.lan:9000", "tcp://localhost:9001"]
name = "game"
allow-peers = ["*"]

[[service]]
backend = "tcp://127.0.0.1:22"
name = "ssh"
allow-peers = ["laptop", "{NAS}"]

[[service]]
name = "app"
visitor-hostnames = ["app.example.test"]
backend = "tcp://[::1]:8443"

[[service]]
visitor-hostnames = ["*"]
backend = ["tcp://backend:443"]
name = "web"
allow-peers = []

[[forward]]
listen = ["tcp://localhost:2222", "udp://:2222"]
target = "home/both"

[[forward]]
listen = "udp://[::1]:53"
target = "{NAS}/dns"
"#
    ))
    .expect("valid");

    let service = |name: &str, tcp: Option<&str>, udp: Option<&str>, allow| ServiceConfig {
        name: name.to_owned(),
        tcp: tcp.map(str::to_owned),
        udp: udp.map(str::to_owned),
        allow,
    };
    assert_eq!(
        config.peers.services,
        [
            service("game", Some("localhost:9001"), Some("game.lan:9000"), None),
            service(
                "ssh",
                Some("127.0.0.1:22"),
                None,
                Some(vec![alias("laptop"), peer_key(NAS)])
            ),
            service("web", Some("backend:443"), None, Some(vec![])),
        ]
    );
    assert_eq!(
        config.peers.pins,
        [
            ("home".to_owned(), key(HOME)),
            ("laptop".to_owned(), key(LAPTOP))
        ]
    );
    // Only Services with Visitor hostnames reach the Visitor side, by their TCP backend.
    let visitors: Vec<_> = config
        .services
        .iter()
        .map(|service| {
            (
                service.public_hostnames.is_none(),
                &*service.backend_address,
            )
        })
        .collect();
    assert_eq!(visitors, [(false, "[::1]:8443"), (true, "backend:443")]);

    let [both, dns] = &config.peers.forwards[..] else {
        panic!("two Forwards");
    };
    let loopbacks = || vec!["127.0.0.1:2222".to_owned(), "[::1]:2222".to_owned()];
    assert_eq!(listens(both), (loopbacks(), loopbacks()));
    assert_eq!(
        (&both.target.peer, &*both.target.service),
        (&alias("home"), "both")
    );
    assert_eq!(listens(dns), (vec![], vec!["[::1]:53".to_owned()]));
    assert_eq!(
        (&dns.target.peer, &*dns.target.service),
        (&peer_key(NAS), "dns")
    );
    assert_eq!(config.peers.warnings, Vec::<String>::new());
}

#[test]
fn idle_config_is_valid_with_warning() {
    let config = file("").expect("idle Static file");
    assert!(config.services.is_empty() && config.peers.services.is_empty());
    assert!(config.peers.forwards.is_empty());
    assert_eq!(
        config.peers.warnings.len(),
        1,
        "{:?}",
        config.peers.warnings
    );

    let site = Site::new();
    site.write_root("control = \"control.example.test\"", "");
    let managed = site.resolve(run()).expect("idle Managed file");
    assert!(managed.services.is_empty() && managed.peers.services.is_empty());
    assert!(managed.peers.forwards.is_empty());
    assert_eq!(
        managed.peers.warnings.len(),
        1,
        "{:?}",
        managed.peers.warnings
    );

    let key = site.0.path().join("id.key").display().to_string();
    let args = || {
        run()
            .flag("relays", "b.example.test,a.example.test")
            .flag("identity-key", key.clone())
            .peer(format!("home={HOME}"))
    };
    let resolve = |args| {
        crate::config::endpoint::resolve_selected_endpoint_config(
            crate::config::endpoint::SelectedEndpointConfig::None,
            &args,
            &crate::config::endpoint::EndpointConfigResolutionDefaults {
                identity_key: key.clone().into(),
            },
        )
        .map_err(messages)
    };
    let cli_idle = resolve(args()).expect("idle CLI-only");
    assert!(cli_idle.services.is_empty() && cli_idle.peers.forwards.is_empty());
    assert_eq!(cli_idle.peers.warnings.len(), 1);

    let forwards =
        resolve(args().forward("tcp://localhost:2222=home/ssh")).expect("Forwards alone");
    assert!(forwards.services.is_empty() && forwards.peers.services.is_empty());
    assert_eq!(forwards.peers.forwards.len(), 1);
    assert!(forwards.peers.warnings.is_empty());
    // Every address is kept, in the order given.
    let relays: Vec<_> = forwards
        .relay_addresses
        .iter()
        .map(|relay| relay.hostname().as_str().to_owned())
        .collect();
    assert_eq!(relays, ["b.example.test", "a.example.test"]);
    let svc = resolve(args().service("tcp://127.0.0.1:22,name=ssh,allow-peers=home"))
        .expect("Services alone");
    assert!(svc.peers.warnings.is_empty());
}

#[test]
fn flags_replace_the_environment_which_replaces_the_file() {
    let site = Site::new();
    site.write(
        r#"
[[forward]]
listen = "tcp://localhost:not-a-port"
target = "nowhere"

[[service]]
backend = 5
"#,
    );
    let pin = format!("home={HOME}");
    // A replaced list is never read, valid or not.
    let environment = run()
        .peer(&pin)
        .env(
            "RUNEWARP_FORWARDS",
            "tcp://:1=home/a\n  udp://:2,tcp://:2=home/b ",
        )
        .env(
            "RUNEWARP_SERVICES",
            "tcp://one:1,name=one,allow-peers=* udp://two:2,name=two,allow-peers=",
        );
    let config = site.resolve(environment.clone()).expect("environment");
    let targets = |config: &EndpointConfig| -> Vec<String> {
        let forwards = config.peers.forwards.iter();
        forwards
            .map(|forward| forward.target.service.clone())
            .collect()
    };
    let names = |config: &EndpointConfig| -> Vec<String> {
        let services = config.peers.services.iter();
        services.map(|service| service.name.clone()).collect()
    };
    assert_eq!(targets(&config), ["a", "b"]);
    assert_eq!(names(&config), ["one", "two"]);
    assert_eq!(config.overrides.replaced_keys(), ["service", "forward"]);

    let flags = environment
        .forward("tcp://127.0.0.1:3=home/c")
        .service("tcp://three:3,name=three,allow-peers=home");
    let config = site.resolve(flags).expect("flags");
    assert_eq!(targets(&config), ["c"]);
    assert_eq!(names(&config), ["three"]);

    // An empty variable is unset, so the file stands and its errors show.
    let empty = run()
        .env("RUNEWARP_FORWARDS", "")
        .env("RUNEWARP_SERVICES", "tcp://a:1,name=a,allow-peers=*");
    rejected(site.resolve(empty), "forward[].listen");
}

#[test]
fn pins_merge_by_name_across_sources() {
    let site = Site::new();
    site.write(&format!(
        "[peers]\nhome = \"{HOME}\"\nnas = \"{NAS}\"\noffice = \"damaged\"\n[[forward]]\nlisten = \"tcp://:1\"\ntarget = \"home/x\"\n"
    ));
    rejected(site.resolve(run()), "peers.office");
    let args = run()
        .env("RUNEWARP_PEERS", format!("home={LAPTOP} office={NAS}"))
        .peer(format!("home={NAS}"));
    let config = site.resolve(args).expect("merged");
    let pin = |name: &str, text: &str| (name.to_owned(), key(text));
    assert_eq!(
        config.peers.pins,
        [pin("home", NAS), pin("nas", NAS), pin("office", NAS)]
    );
    assert!(config.overrides.unknown_environment.is_empty());

    // The startup log says when the variable decides a pin, and when it hides one of the file's.
    let reported = |variable: &str, flag: &str| {
        let args = run().env("RUNEWARP_PEERS", variable);
        let args = args.peer(flag).peer(format!("office={NAS}"));
        let config = site.resolve(args).expect("merged");
        assert!(config.overrides.replaced_file_lists.is_empty());
        let keys = config.overrides.environment_keys.into_iter();
        keys.map(|key| (key.key, key.variable, key.shadows_file))
            .collect::<Vec<_>>()
    };
    let peers = |shadows| vec![("peers", "RUNEWARP_PEERS".to_owned(), shadows)];
    let (home, other) = (format!("home={HOME}"), format!("other={HOME}"));
    assert_eq!(reported(&home, &other), peers(true));
    assert_eq!(reported(&other, &home), peers(false));
    assert_eq!(reported(&home, &home), []);

    // Twice in one source is a mistake, even with one key.
    let twice = run()
        .peer(format!("home={HOME}"))
        .peer(format!("home={HOME}"));
    rejected(site.resolve(twice), "--peer home: given twice");
    let twice = run().env("RUNEWARP_PEERS", format!("home={HOME} home={NAS}"));
    rejected(site.resolve(twice), "RUNEWARP_PEERS home: given twice");
}

#[test]
fn pins_need_a_local_name_and_a_whole_key() {
    let pin = |item: &str| {
        let site = Site::new();
        site.write("");
        site.resolve(run().peer(item).forward(format!("tcp://:1={HOME}/x")))
    };
    pin(&format!("home={HOME}")).expect("valid");
    for (item, reason) in [
        ("home".to_owned(), "expected NAME=IDENTITY"),
        (format!("home={HOME},nas={NAS}"), "unexpected `nas="),
        (format!("home,nas={NAS}"), "expected NAME=IDENTITY"),
        (format!("home={HOME},{NAS}"), "expected NAME=IDENTITY"),
        (format!("home.lan={HOME}"), "is not a valid peer name"),
        (format!("Home={HOME}"), "is not a valid peer name"),
        (format!("rw1home={HOME}"), "is not a valid peer name"),
        ("home=laptop".to_owned(), "endpoint identity"),
        (
            format!("home={}", HOME.to_ascii_uppercase()),
            "endpoint identity",
        ),
        (format!("home={}", &HOME[..60]), "endpoint identity"),
    ] {
        rejected(pin(&item), reason);
    }
}

#[test]
fn forwards_listen_on_loopback_unless_told_otherwise() {
    let forward = |listen: &str| {
        let site = Site::new();
        site.write("");
        site.resolve(run().forward(format!("{listen}={HOME}/x")))
    };
    let both = |port: u16| vec![format!("127.0.0.1:{port}"), format!("[::1]:{port}")];
    for (listen, tcp, udp, warnings) in [
        ("tcp://localhost:80", both(80), vec![], 0),
        ("tcp://:80", both(80), vec![], 0),
        ("udp://:80,tcp://localhost:81", both(81), both(80), 0),
        (
            "tcp://127.0.0.2:80",
            vec!["127.0.0.2:80".to_owned()],
            vec![],
            0,
        ),
        ("tcp://[::1]:80", vec!["[::1]:80".to_owned()], vec![], 0),
        ("tcp://0.0.0.0:80", vec!["0.0.0.0:80".to_owned()], vec![], 1),
        (
            "udp://[::]:80,tcp://192.0.2.1:80",
            vec!["192.0.2.1:80".to_owned()],
            vec!["[::]:80".to_owned()],
            2,
        ),
    ] {
        let config = forward(listen).expect(listen);
        assert_eq!(listens(&config.peers.forwards[0]), (tcp, udp), "{listen}");
        assert_eq!(config.peers.warnings.len(), warnings, "{listen}");
        for warning in &config.peers.warnings {
            assert!(warning.contains("beyond loopback"), "{warning}");
            assert!(warning.starts_with("Forward 1 "), "{warning}");
            assert!(
                !warning.contains(HOME) && !warning.contains(":80"),
                "{warning}"
            );
        }
    }
    for (listen, reason) in [
        ("localhost:80", "needs a scheme"),
        ("http://localhost:80", "use tcp://"),
        (
            "tcp://example.test:80",
            "must be an IP address, `localhost` or left out",
        ),
        ("tcp://localhost", "must be"),
        ("tcp://localhost:0", "invalid port"),
        ("tcp://localhost:65536", "invalid port"),
        ("tcp://::1:80", "brackets"),
        ("tcp://:1,tcp://:2", "at most one tcp:// and one udp:// URL"),
        ("udp://:1,udp://:1", "at most one tcp:// and one udp:// URL"),
    ] {
        rejected(forward(listen), reason);
    }
}

#[test]
fn forwards_never_share_an_address() {
    let two = |first: &str, second: &str| {
        let site = Site::new();
        site.write("");
        let item = |listen: &str| format!("{listen}={HOME}/x");
        site.resolve(run().forward(item(first)).forward(item(second)))
    };
    two("tcp://:80", "udp://:80").expect("different transports");
    two("tcp://127.0.0.1:80", "tcp://[::1]:80").expect("different addresses");
    rejected(
        two("tcp://:80", "tcp://localhost:80"),
        "already listens on tcp://127.0.0.1:80",
    );
    rejected(
        two("udp://[::1]:80", "udp://:80"),
        "already listens on udp://[::1]:80",
    );
}

#[test]
fn forward_tables_are_complete_and_exact() {
    let forward = |body: &str| file(&format!("[peers]\nhome = \"{HOME}\"\n[[forward]]\n{body}"));
    forward("listen = [\"tcp://:1\"]\ntarget = \"home/ssh\"").expect("a list of one");
    for (body, reason) in [
        ("target = \"home/ssh\"", "forward[].listen is required"),
        ("listen = \"tcp://:1\"", "forward[].target is required"),
        (
            "listen = []\ntarget = \"home/ssh\"",
            "forward[].listen must not be empty",
        ),
        (
            "listen = \"tcp://:1,udp://:1\"\ntarget = \"home/ssh\"",
            "forward[].listen",
        ),
        (
            "listen = \"tcp://:1\"\ntarget = \"home/ssh/x\"",
            "exactly one slash",
        ),
        (
            "listen = \"tcp://:1\"\ntarget = \"home.lan/ssh\"",
            "forward[].target",
        ),
        (
            "listen = \"tcp://:1\"\ntarget = [\"home/ssh\"]",
            "expected a string",
        ),
        (
            "listen = \"tcp://:1\"\ntarget = \"home/ssh\"\nname = \"x\"",
            "unknown field `name`",
        ),
    ] {
        rejected(forward(body), reason);
    }
}

#[test]
fn a_forward_to_an_unpinned_name_waits_for_a_local_pin_in_both_modes() {
    // A pin may come back with a reload, so the config stands and says why nothing connects.
    let assert_warns = |config: EndpointConfig| {
        let [warning] = &config.peers.warnings[..] else {
            panic!("one warning: {:?}", config.peers.warnings);
        };
        assert!(
            warning.starts_with("Forward 1 ") && warning.contains("[peers]"),
            "{warning}"
        );
        assert!(
            !warning.contains("localhost") && !warning.contains("hmoe"),
            "{warning}"
        );
    };
    assert_warns(file("[[forward]]\nlisten = \"tcp://:1\"\ntarget = \"hmoe/ssh\"").expect("valid"));

    // Managed mode requires a local pin for persistent Forwards too; Control's directory is for
    // one-shot `connect` only.
    let site = Site::new();
    site.write_root(
        "control = \"control.example.test\"",
        "[[forward]]\nlisten = \"tcp://:1\"\ntarget = \"hmoe/ssh\"",
    );
    assert_warns(site.resolve(run()).expect("Managed"));
}

#[test]
fn every_service_requires_a_unique_valid_name_independent_of_peers() {
    let service = |body: &str| {
        file(&format!(
            "[peers]\nlaptop = \"{LAPTOP}\"\n[[service]]\nbackend = \"tcp://b:1\"\n{body}"
        ))
    };
    // Valid Visitor-only, Catch-all, Peer-only, boundary names, and rw1 prefix.
    let max_name = "a".repeat(63);
    let visitor_only =
        service("visitor-hostnames = [\"a.example.test\"]\nname = \"web-1\"").expect("visitor");
    assert_eq!(visitor_only.services[0].name, "web-1");
    assert!(visitor_only.peers.services.is_empty());

    let catch_all =
        service("visitor-hostnames = [\"*\"]\nname = \"default-0\"").expect("catch-all");
    assert_eq!(catch_all.services[0].name, "default-0");

    assert_eq!(
        service(&format!(
            "visitor-hostnames = [\"a.example.test\"]\nname = \"{max_name}\""
        ))
        .expect("63-char name")
        .services[0]
            .name,
        max_name
    );
    assert_eq!(
        service("visitor-hostnames = [\"a.example.test\"]\nname = \"rw1svc\"")
            .expect("rw1 prefix allowed")
            .services[0]
            .name,
        "rw1svc"
    );

    // Missing name reports location and remedy for Visitor-only, Catch-all, Peer-only.
    for body in [
        "visitor-hostnames = [\"a.example.test\"]",
        "visitor-hostnames = [\"*\"]",
        "allow-peers = []",
    ] {
        let errs = service(body).expect_err(body);
        assert!(
            errs.iter()
                .any(|m| m.contains("Service 1 (service[0].name) is required")
                    && m.contains("set name =")),
            "expected location+remedy for {body}: {errs:#?}"
        );
    }

    for (body, reason) in [
        ("", "service[] needs visitor-hostnames, allow-peers or both"),
        (
            "name = \"x\"",
            "service[] needs visitor-hostnames, allow-peers or both",
        ),
        (
            "visitor-hostnames = []\nname = \"x\"\nallow-peers = []",
            "service[].visitor-hostnames must not be empty",
        ),
        ("name = \"\"\nallow-peers = []", "a Service name is 1-63"),
        (
            "name = \"X\"\nvisitor-hostnames = [\"a.example.test\"]",
            "a Service name is 1-63",
        ),
        ("name = \"a.b\"\nallow-peers = []", "a Service name is 1-63"),
        ("name = \"a_b\"\nallow-peers = []", "a Service name is 1-63"),
        ("name = \"-ab\"\nallow-peers = []", "a Service name is 1-63"),
        ("name = \"ab-\"\nallow-peers = []", "a Service name is 1-63"),
        ("name = \"*\"\nallow-peers = []", "a Service name is 1-63"),
        (
            &format!("name = \"{}\"\nallow-peers = []", "a".repeat(64)),
            "a Service name is 1-63",
        ),
        (
            "name = \"x\"\nallow-peers = [\"*\", \"laptop\"]",
            "`*` must be the only entry",
        ),
        (
            "name = \"x\"\nallow-peers = [\"stranger\"]",
            "`stranger` is not in [peers]",
        ),
        (
            "name = \"x\"\nallow-peers = [\"rw1laptop\"]",
            "endpoint identity",
        ),
        (
            "name = \"x\"\nallow-peers = [\"a.b\"]",
            "a peer is a full `rw1` key or an alias",
        ),
        (
            "name = \"x\"\nallow-peers = [\"laptop\"]\nvisitor-tls = \"passthrough\"",
            "service[].visitor-tls requires service[].visitor-hostnames",
        ),
        (
            "name = \"x\"\nallow-peers = [\"laptop\"]\ncert-file = \"c\"",
            "service[].cert-file requires service[].visitor-hostnames",
        ),
        (
            "name = \"x\"\nallow-peers = [\"laptop\"]\nkey-file = \"c\"",
            "service[].key-file requires service[].visitor-hostnames",
        ),
    ] {
        rejected(service(body), reason);
    }

    // Duplicates rejected across Peer-only, Visitor-only, Catch-all, and mixed audiences.
    for config_body in [
        "[[service]]\nbackend = \"tcp://b:1\"\nname = \"x\"\nallow-peers = []\n[[service]]\nbackend = \"tcp://b:2\"\nname = \"x\"\nallow-peers = [\"*\"]",
        "[[service]]\nbackend = \"tcp://b:1\"\nname = \"x\"\nvisitor-hostnames = [\"a.example.test\"]\n[[service]]\nbackend = \"tcp://b:2\"\nname = \"x\"\nvisitor-hostnames = [\"b.example.test\"]",
        "[[service]]\nbackend = \"tcp://b:1\"\nname = \"x\"\nvisitor-hostnames = [\"a.example.test\"]\n[[service]]\nbackend = \"tcp://b:2\"\nname = \"x\"\nallow-peers = []",
        "[[service]]\nbackend = \"tcp://b:1\"\nname = \"x\"\nvisitor-hostnames = [\"*\"]\n[[service]]\nbackend = \"tcp://b:2\"\nname = \"x\"\nvisitor-hostnames = [\"a.example.test\"]",
    ] {
        rejected(
            file(config_body),
            "service[].name `x` is used by another Service",
        );
    }

    // Repeated callers are one caller.
    service("name = \"x\"\nallow-peers = [\"laptop\", \"laptop\"]").expect("valid");
}

#[test]
fn effective_service_list_is_bounded_at_256() {
    let services = |count: usize| -> String {
        (0..count)
            .map(|i| {
                format!(
                    "[[service]]\nname = \"svc-{i}\"\nvisitor-hostnames = [\"s{i}.example.test\"]\nbackend = \"tcp://127.0.0.1:8080\"\n"
                )
            })
            .collect()
    };

    assert_eq!(
        file(&services(256)).expect("256 allowed").services.len(),
        256
    );
    rejected(file(&services(257)), "at most 256 Services");

    // Precedence: --service and RUNEWARP_SERVICES replace >256 file entries with effective list.
    let site = Site::new();
    site.write(&services(260));
    let from_flag = site
        .resolve(run().service("a.example.test=tcp://127.0.0.1:8080,name=only"))
        .expect("--service overrides oversized file list");
    assert_eq!(from_flag.services.len(), 1);
    assert_eq!(from_flag.services[0].name, "only");

    let from_env = site
        .resolve(run().env(
            "RUNEWARP_SERVICES",
            "a.example.test=tcp://127.0.0.1:8080,name=envonly",
        ))
        .expect("RUNEWARP_SERVICES overrides oversized file list");
    assert_eq!(from_env.services.len(), 1);
    assert_eq!(from_env.services[0].name, "envonly");
}

#[test]
fn backends_take_one_url_per_transport_and_udp_needs_peers() {
    let service =
        |backend: &str, rest: &str| file(&format!("[[service]]\nbackend = {backend}\n{rest}"));
    let peer = "name = \"x\"\nallow-peers = [\"*\"]";
    let visitor = "name = \"v\"\nvisitor-hostnames = [\"a.example.test\"]";
    let both = "name = \"x\"\nallow-peers = [\"*\"]\nvisitor-hostnames = [\"a.example.test\"]";
    service("\"udp://b:1\"", peer).expect("UDP alone");
    let config = service("[\"udp://b:1\", \"tcp://b:2\"]", both).expect("both audiences");
    assert_eq!(config.services[0].backend_address, "b:2");
    assert_eq!(config.peers.services[0].udp.as_deref(), Some("b:1"));
    for (backend, rest, reason) in [
        ("[]", peer, "service[].backend must not be empty"),
        (
            "[\"tcp://b:1\", \"tcp://b:2\"]",
            peer,
            "at most one tcp:// and one udp:// URL",
        ),
        ("\"tcp://b:1,udp://b:1\"", peer, "service[].backend"),
        ("\"b:1\"", peer, "use tcp://b:1"),
        (
            "\"udp://b:1\"",
            visitor,
            "udp:// requires service[].allow-peers",
        ),
        (
            "[\"tcp://b:2\", \"udp://b:1\"]",
            visitor,
            "udp:// requires service[].allow-peers",
        ),
        (
            "\"udp://b:1\"",
            both,
            "service[].visitor-hostnames needs a tcp:// backend",
        ),
        ("5", peer, "expected a"),
    ] {
        rejected(service(backend, rest), reason);
    }
}

#[test]
fn visitor_rules_hold_beside_peers() {
    let peers = "name = \"x\"\nallow-peers = [\"*\"]";
    let first = "[[service]]\nbackend = \"tcp://b:1\"\nname = \"x\"\nallow-peers = [\"*\"]\n";
    // Omitted hostnames are no Catch-all, so a real one still fits beside them.
    let config = file(&format!(
        "{first}[[service]]\nname = \"default\"\nvisitor-hostnames = [\"*\"]\nbackend = \"tcp://b:2\"\n"
    ))
    .expect("valid");
    assert_eq!(config.services.len(), 1);
    assert_eq!(config.services[0].tls_mode, EndpointTlsMode::Passthrough);
    rejected(
        file(
            "[[service]]\nname = \"c1\"\nvisitor-hostnames = [\"*\"]\nbackend = \"tcp://b:2\"\n[[service]]\nname = \"c2\"\nvisitor-hostnames = [\"*\"]\nbackend = \"tcp://b:2\"\n",
        ),
        "at most one [[service]]",
    );
    rejected(
        file(&format!(
            "[[service]]\nvisitor-hostnames = [\"*\"]\nvisitor-tls = \"terminate\"\nbackend = \"tcp://b:2\"\n{peers}"
        )),
        "needs named visitor-hostnames",
    );
}

#[test]
fn visitor_proxy_headers_never_reach_a_peer_service() {
    let service = |rest: &str| {
        file(&format!(
            "[[service]]\nname = \"v\"\nvisitor-hostnames = [\"a.example.test\"]\nbackend = \"tcp://b:1\"\n{rest}"
        ))
    };
    let config = service("visitor-tcp-proxy-protocol = \"v2\"").expect("Visitors only");
    assert_eq!(
        config.services[0].proxy_protocol,
        Some(ProxyProtocolVersion::V2)
    );
    for (rest, reason) in [
        (
            "visitor-tcp-proxy-protocol = \"v1\"",
            "service[].visitor-tcp-proxy-protocol must be \"v2\"",
        ),
        (
            "visitor-tcp-proxy-protocol = \"v2\"\nallow-peers = [\"*\"]",
            "service[].visitor-tcp-proxy-protocol cannot be combined with service[].allow-peers",
        ),
        (
            "visitor-tcp-proxy-protocol = \"v2\"\nallow-peers = []",
            "service[].visitor-tcp-proxy-protocol cannot be combined with service[].allow-peers",
        ),
        ("proxy-protocol = \"v2\"", "unknown field `proxy-protocol`"),
    ] {
        rejected(service(rest), reason);
    }
    rejected(
        file(
            "[[service]]\nbackend = \"tcp://b:1\"\nname = \"x\"\nallow-peers = []\nvisitor-tcp-proxy-protocol = \"v2\"",
        ),
        "service[].visitor-tcp-proxy-protocol cannot be combined with service[].allow-peers",
    );
}

#[test]
fn service_items_read_the_first_piece_before_options() {
    let peer = |item: &str| {
        let config = service_item(item).expect(item);
        assert!(config.services.is_empty(), "{item}");
        config.peers.services.into_iter().next().expect("a Service")
    };
    let ssh = peer("tcp://127.0.0.1:22,name=ssh,allow-peers=laptop");
    assert_eq!(
        (&*ssh.name, ssh.tcp.as_deref(), ssh.udp),
        ("ssh", Some("127.0.0.1:22"), None)
    );
    assert_eq!(ssh.allow, Some(vec![alias("laptop")]));
    let game = peer("tcp://localhost:8080,udp://localhost:8080,name=game,allow-peers=*");
    assert_eq!(
        (game.tcp.as_deref(), game.udp.as_deref()),
        (Some("localhost:8080"), Some("localhost:8080"))
    );
    assert_eq!(game.allow, None);
    let listed = peer(&format!("udp://[::1]:1,allow-peers=laptop,{NAS},name=x"));
    assert_eq!(listed.allow, Some(vec![alias("laptop"), peer_key(NAS)]));
    assert_eq!(peer("tcp://b:1,name=x,allow-peers=").allow, Some(vec![]));

    let mixed =
        service_item("a.example.test,b.example.test=tcp://b:1,udp://b:1,name=x,allow-peers=*")
            .expect("both audiences");
    assert_eq!(
        mixed.services[0].public_hostnames.as_ref().map(Vec::len),
        Some(2)
    );
    assert_eq!(mixed.peers.services[0].udp.as_deref(), Some("b:1"));
    let catch_all = service_item("*=tcp://b:1,name=default").expect("Catch-all");
    assert_eq!(catch_all.services[0].public_hostnames, None);
    assert_eq!(catch_all.services[0].name, "default");
    let proxied =
        service_item("a.example.test=tcp://b:1,name=proxied,visitor-tcp-proxy-protocol=v2")
            .expect("PROXY");
    assert_eq!(
        proxied.services[0].proxy_protocol,
        Some(ProxyProtocolVersion::V2)
    );

    for (item, reason) in [
        ("tcp://b:1", "needs visitor-hostnames, allow-peers or both"),
        (
            "tcp://b:1,name=x",
            "needs visitor-hostnames, allow-peers or both",
        ),
        ("tcp://b:1,allow-peers=*", "add ,name=<name>"),
        ("a.example.test=tcp://b:1", "add ,name=<name>"),
        ("*=tcp://b:1", "add ,name=<name>"),
        ("tcp://b:1=home", "values cannot contain `=`"),
        ("tcp://b:1,nonsense,name=x,allow-peers=*", "`nonsense`"),
        (
            "a.example.test,tcp://b:1,name=x,allow-peers=*",
            "expected HOST[,HOST...]=TARGET",
        ),
        (
            "a.example.test=tcp://b:1,name=x,proxy-protocol=v2",
            "unknown option `proxy-protocol`",
        ),
        (
            "a.example.test=udp://b:1,name=x",
            "udp:// requires allow-peers",
        ),
        ("=tcp://b:1", "empty hostname"),
        (
            "*=tcp://b:1,name=default,visitor-tls=terminate",
            "needs named visitor-hostnames",
        ),
    ] {
        rejected(service_item(item), reason);
    }
}

#[test]
fn connect_defaults_to_errors_and_respects_explicit_log_levels() {
    use crate::config::LogLevel;

    let site = Site::new();
    let call = || connect("home/ssh");
    let level = |args| site.resolve(args).expect("valid").log_level;
    let write = |settings: &str| site.write(&format!("{settings}\n[peers]\nhome = \"{HOME}\""));
    write("");
    assert_eq!(level(call()), LogLevel::Error);

    write("log-level = \"info\"");
    assert_eq!(level(call()), LogLevel::Info);
    let from_env = call().env("RUNEWARP_LOG_LEVEL", "warn");
    assert_eq!(level(from_env.clone()), LogLevel::Warn);
    assert_eq!(level(from_env.flag("log-level", "off")), LogLevel::Off);
}

#[test]
fn connect_asks_for_one_destination_and_nothing_to_host_or_bind() {
    let site = Site::new();
    // The daemon's own file, with parts only the daemon can read.
    site.write_root(
        "relays = [\"c.example.test\", \"a.example.test:8443\", \"b.example.test\"]\nmetrics-listeners = [\"127.0.0.1:9000\"]",
        &format!(
            r#"
[acme]

[peers]
home = "{HOME}"

[[service]]
visitor-hostnames = ["app.example.test"]
backend = "tcp://b:1"
visitor-tls = "terminate"
cert-file = "/root/only.crt"
key-file = "/root/only.key"

[[forward]]
listen = "tcp://0.0.0.0:2222"
target = "home/ssh"
"#
        ),
    );
    let args = |target: &str| {
        connect(target)
            .env("RUNEWARP_SERVICES", "tcp://b:1,name=x,allow-peers=*")
            .env("RUNEWARP_FORWARDS", "tcp://:1=home/x")
            .env("RUNEWARP_METRICS_LISTENERS", "127.0.0.1:9001")
            .env("RUNEWARP_ACME", "true")
    };
    let config = site.resolve(args("home/ssh")).expect("valid");
    let call = config.peers.call.as_ref().expect("a destination");
    assert_eq!((&call.peer, &*call.service), (&alias("home"), "ssh"));
    assert_eq!(config.peers.pins, [("home".to_owned(), key(HOME))]);
    assert!(config.services.is_empty());
    assert!(config.peers.services.is_empty());
    assert!(config.peers.forwards.is_empty());
    assert!(config.peers.warnings.is_empty());
    assert!(config.metrics_bind_addresses.is_empty());
    assert!(config.acme.is_none());
    assert!(config.overrides.environment_keys.is_empty());
    assert!(config.overrides.unknown_environment.is_empty());
    // The order a call tries them in.
    let relays: Vec<_> = config
        .relay_addresses
        .iter()
        .map(|relay| (relay.hostname().as_str().to_owned(), relay.port()))
        .collect();
    let relay = |name: &str, port| (name.to_owned(), port);
    assert_eq!(
        relays,
        [
            relay("c.example.test", 443),
            relay("a.example.test", 8443),
            relay("b.example.test", 443)
        ]
    );

    // The same names mean the same peers as for the daemon, with the same overrides.
    let config = site
        .resolve(args("home/ssh").peer(format!("home={NAS}")))
        .expect("valid");
    assert_eq!(config.peers.pins, [("home".to_owned(), key(NAS))]);
    let config = site
        .resolve(args(&format!("{LAPTOP}/db")))
        .expect("a literal key");
    assert_eq!(config.peers.call.expect("call").peer, peer_key(LAPTOP));

    for (target, reason) in [
        ("home", "exactly one slash"),
        ("home/ssh/x", "exactly one slash"),
        ("home/SSH", "a Service name is 1-63"),
        ("home.lan/ssh", "a peer is a full `rw1` key or an alias"),
        ("hmoe/ssh", "`hmoe` is not in [peers]"),
        ("tcp://localhost:1=home/ssh", "exactly one slash"),
    ] {
        rejected(site.resolve(args(target)), reason);
    }
    // Control's directory may know a name this file does not.
    site.write_root("control = \"control.example.test\"", "");
    let config = site.resolve(connect("hmoe/ssh")).expect("Managed");
    assert!(config.peers.call.is_some() && config.relay_addresses.is_empty());
}

#[test]
fn a_reload_moves_names_but_never_forwards() {
    let site = Site::new();
    let write = |pins: &str, allow: &str, listen: &str, target: &str| {
        site.write(&format!(
            "[peers]\n{pins}\n[[service]]\nbackend = \"tcp://b:1\"\nname = \"x\"\nallow-peers = [{allow}]\n[[forward]]\nlisten = \"{listen}\"\ntarget = \"{target}\"\n"
        ));
    };
    let home = format!("home = \"{HOME}\"");
    write(&home, "\"home\"", "tcp://localhost:1", "home/ssh");
    let source = site.source(run());
    let running = source.resolve().expect("valid");

    // The same Forward spelled another way, and the same name on another key.
    write(
        &format!("home = \"{NAS}\""),
        "\"home\"",
        "tcp://:1",
        "home/ssh",
    );
    let candidate = source.reload_candidate(&running).expect("live").config;
    assert_eq!(candidate.peers.pins, [("home".to_owned(), key(NAS))]);
    // Without its pin the Forward stays, disabled by the runtime.
    write("", "\"*\"", "tcp://:1", "home/ssh");
    let candidate = source.reload_candidate(&running).expect("live").config;
    assert!(candidate.peers.pins.is_empty());
    assert_eq!(candidate.peers.services[0].allow, None);

    let restart = Err(ConfigReloadRejection::RestartRequired(vec!["forward"]));
    for (listen, target) in [
        ("tcp://:1", "home/db"),
        ("tcp://:1", &*format!("{HOME}/ssh")),
        ("tcp://:2", "home/ssh"),
        ("udp://:1", "home/ssh"),
        ("tcp://127.0.0.1:1", "home/ssh"),
    ] {
        write(&format!("home = \"{NAS}\""), "\"home\"", listen, target);
        let outcome = source.reload_candidate(&running).map(|_| ());
        assert_eq!(outcome, restart, "{listen} {target}");
    }
    site.write(&format!(
        "[peers]\n{home}\n[[service]]\nbackend = \"tcp://b:1\"\nname = \"x\"\nallow-peers = []\n"
    ));
    assert_eq!(
        source.reload_candidate(&running).map(|_| ()),
        restart,
        "removed"
    );

    // An inbound name nobody pinned rejects the whole file.
    write("", "\"home\"", "tcp://:1", "home/ssh");
    let Err(ConfigReloadRejection::Invalid(reason)) = source.reload_candidate(&running) else {
        panic!("must be rejected");
    };
    assert!(
        reason.contains("a peer alias is not in [peers]"),
        "{reason}"
    );
    assert!(!reason.contains("home"), "{reason}");
}

#[test]
fn addresses_know_which_loopback_may_be_missing() {
    let targets = super::Listen::Loopback(7).addresses();
    let expected: [(SocketAddr, bool); 2] = [
        ("127.0.0.1:7".parse().expect("address"), false),
        ("[::1]:7".parse().expect("address"), true),
    ];
    let targets: Vec<_> = targets
        .iter()
        .map(|target| (target.address, target.implicit_default))
        .collect();
    assert_eq!(targets, expected);
}
