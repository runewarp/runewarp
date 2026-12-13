//! Processes built from config text alone, through the same validated values `runewarp run`,
//! `connect` and `relay` start from.

use super::oneshot::OneShot;
use super::reload::fixed;
use super::*;
use crate::config::peers::tests::{Site, connect, run};
use crate::config::{ConfigReloadRejection, EndpointConfigSource};

/// A port nothing uses on either loopback address, outside the ranges systems assign from.
fn free_port() -> u16 {
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);
    let start = 20_000 + (std::process::id() % 8_000) as u16;
    loop {
        let port = start + NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let hosts = [
            IpAddr::from(Ipv4Addr::LOCALHOST),
            IpAddr::from(Ipv6Addr::LOCALHOST),
        ];
        let free = hosts.iter().all(|host| {
            std::net::TcpListener::bind((*host, port)).is_ok()
                && std::net::UdpSocket::bind((*host, port)).is_ok()
        });
        if free {
            return port;
        }
    }
}

/// A started process, the source its config came from and the config it runs.
struct Configured {
    daemon: Daemon,
    source: EndpointConfigSource,
    running: EndpointConfig,
    site: Site,
}

impl Configured {
    /// A Managed process, under `control`.
    async fn managed(
        key: &GeneratedEndpointIdentity,
        control: &Fixture,
        network: &Network,
        toml: &str,
    ) -> Self {
        let site = Site::new();
        site.write_root("control = \"control.example.test\"", toml);
        let source = site.source(run());
        let running = source.resolve().expect("valid config");
        let daemon = Daemon::start(key, control, network, Local::of(&running)).await;
        Self {
            daemon,
            source,
            running,
            site,
        }
    }

    /// What a config reload does with `toml`.
    fn reload(&mut self, toml: &str) -> Result<(), ConfigReloadRejection> {
        self.site
            .write_root("control = \"control.example.test\"", toml);
        let candidate = self.source.reload_candidate(&self.running)?.config;
        (self.daemon.forwarding)
            .reload(LocalConfig::of(&candidate))
            .expect("a validated config applies");
        self.running = candidate;
        Ok(())
    }
}

#[tokio::test]
async fn config_files_alone_carry_both_transports_between_static_processes() {
    let (home_key, laptop_key) = (key(), key());
    let (home, laptop) = (
        &home_key.endpoint_identity.to_string(),
        &laptop_key.endpoint_identity.to_string(),
    );
    let relay = crate::config::peers::relay_tests::Site::new();
    relay.write(&format!(
        "[[tunnel]]\nvisitor-hostnames = [\"{APP}\"]\nallow-hosts = [\"{home}\"]\nallow-peers = [\"{laptop}\"]\n"
    ));
    let relay = relay
        .resolve(crate::config::peers::relay_tests::shared())
        .expect("valid config");
    let relay = Arc::new(Harness::new(&relay.shared_tunnels()));
    let network = Network::default();
    network.serve("r.example.test", &[&relay]);

    let tcp = TcpBackend::echoing().await;
    let udp = UdpBackend::start(IpAddr::V4(Ipv4Addr::LOCALHOST), b"udp:").await;
    let (tcp_port, udp_port) = (tcp.address.port(), udp.address.port());
    let site = Site::new();
    site.write(&format!(
        "[peers]\nlaptop = \"{laptop}\"\n[[service]]\nvisitor-hostnames = [\"{APP}\"]\nbackend = [\"tcp://127.0.0.1:{tcp_port}\", \"udp://127.0.0.1:{udp_port}\"]\nname = \"both\"\nallow-peers = [\"laptop\"]\n"
    ));
    let config = site.source(run()).resolve().expect("valid config");
    let (mut hosting, _relays) =
        fixed(&home_key, &network, Local::of(&config), &["r.example.test"]);

    let port = free_port();
    let site = Site::new();
    site.write("");
    let mut args = run();
    let shared = args.shared.get_or_insert_default();
    shared.peers = vec![format!("home={home}")];
    shared.forwards = vec![format!("tcp://:{port},udp://localhost:{port}=home/both")];
    let config = site.source(args).resolve().expect("valid config");
    let (calling, _relays) = fixed(
        &laptop_key,
        &network,
        Local::of(&config),
        &["r.example.test"],
    );
    let forwards = calling.bind(&config).expect("free ports");

    let addresses = |addresses: Vec<SocketAddr>| -> Vec<String> {
        addresses.iter().map(ToString::to_string).collect()
    };
    let loopbacks = [format!("127.0.0.1:{port}"), format!("[::1]:{port}")];
    assert_eq!(
        addresses(forwards.tcp.iter().map(TcpForward::address).collect()),
        loopbacks
    );
    assert_eq!(
        addresses(forwards.udp.iter().map(UdpForward::address).collect()),
        loopbacks
    );
    for forward in &forwards.tcp {
        Echo::soon(forward).await;
    }
    for forward in &forwards.udp {
        let client = UdpClient::new(forward.address()).await;
        assert_eq!(client.exchange(b"hello").await, b"udp:hello");
    }
    assert_eq!(calling.forwarding.offer(), NONE, "Forwards host nothing");
    // The same Service takes Visitors by its TCP backend.
    hosting.visited(&relay, b"visitor").await;
}

#[tokio::test]
async fn one_taken_address_leaves_every_forward_unbound() {
    let laptop = key();
    let (first, second) = (free_port(), free_port());
    let site = Site::new();
    site.write("");
    let mut args = run();
    let target = format!("{}/ssh", key().endpoint_identity);
    args.shared.get_or_insert_default().forwards = vec![
        format!("tcp://:{first},udp://:{first}={target}"),
        format!("udp://:{second}={target}"),
    ];
    let config = site.source(args).resolve().expect("valid config");
    let (daemon, _relays) = fixed(&laptop, &Network::default(), Local::of(&config), &[]);
    let taken = std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, second)).expect("free");
    let error = daemon.bind(&config).map(|_| ()).expect_err("taken");
    assert!(
        error.to_string().contains(&format!("[::1]:{second}")),
        "{error}"
    );
    assert_eq!(daemon.descriptors.available_permits(), 1_024);
    drop(taken);
    let forwards = daemon.bind(&config).expect("nothing stayed bound");
    assert_eq!((forwards.tcp.len(), forwards.udp.len()), (2, 4));
    assert_eq!(daemon.descriptors.available_permits(), 1_024 - 6);
}

#[tokio::test]
async fn a_reloaded_file_moves_a_forward_by_its_name_or_changes_nothing() {
    let [first, second, shadowed, laptop] = [key(), key(), key(), key()];
    let text = |key: &GeneratedEndpointIdentity| key.endpoint_identity.to_string();
    let hosts = [&first, &second, &shadowed];
    let policy: Vec<_> = ["first", "second", "shadowed"]
        .iter()
        .zip(hosts)
        .map(|(name, key)| granted(name, None, &[key], Some(&[&laptop])))
        .collect();
    let relay = ManagedRelay::start(&policy).await;
    let network = Network::default();
    network.serve("r.test", &[&relay.harness]);
    let control = Fixture::speaking().await;
    control.publish(&assigned(&["r.test"], &[("home", &shadowed)]).to_string());
    let mut backends = Vec::new();
    let mut hosting = Vec::new();
    for key in hosts {
        let backend = TcpBackend::echoing().await;
        let toml = format!(
            "[[service]]\nbackend = \"tcp://{}\"\nname = \"ssh\"\nallow-peers = [\"*\"]\n",
            backend.address
        );
        hosting.push(Configured::managed(key, &control, &network, &toml).await);
        backends.push(backend);
    }
    let counts = || {
        backends
            .iter()
            .map(TcpBackend::accepted)
            .collect::<Vec<_>>()
    };

    let port = free_port();
    let forward = format!("[[forward]]\nlisten = \"tcp://:{port}\"\ntarget = \"home/ssh\"\n");
    let pinned =
        |key: &GeneratedEndpointIdentity| format!("[peers]\nhome = \"{}\"\n{forward}", text(key));
    let mut calling = Configured::managed(&laptop, &control, &network, &pinned(&first)).await;
    let forwards = calling.daemon.bind(&calling.running).expect("a free port");
    let listener = &forwards.tcp[0];
    let mut echo = Echo::soon(listener).await;

    // Anything but the name's key needs a restart, and then not even the key moves.
    let moved = pinned(&second).replace("home/ssh", "home/db");
    let refused = ConfigReloadRejection::RestartRequired(vec!["forward"]);
    assert_eq!(calling.reload(&moved), Err(refused));
    // So does a file that admits a caller nobody named.
    let stranger = format!(
        "{}[[service]]\nbackend = \"tcp://b:1\"\nname = \"x\"\nallow-peers = [\"stranger\"]\n",
        pinned(&second)
    );
    assert!(matches!(
        calling.reload(&stranger),
        Err(ConfigReloadRejection::Invalid(_))
    ));
    echo.round(b"undisturbed").await;
    assert_eq!(counts()[1..], [0, 0]);

    calling.reload(&pinned(&second)).expect("a new key is live");
    echo.ends().await;
    let mut echo = Echo::soon(listener).await;
    assert_eq!(counts()[1..], [1, 0]);

    // Control names another key for `home`. Without its pin, the Forward never goes there.
    calling.reload(&forward).expect("removing a pin is live");
    echo.ends().await;
    Echo::connect(listener).await.refuses().await;
    assert_eq!(counts()[2], 0);
    calling.reload(&pinned(&first)).expect("a pin is live");
    Echo::soon(listener).await;
    assert_eq!(counts()[2], 0);
}

#[tokio::test]
async fn a_call_reads_the_daemons_file_and_dials_its_relays_in_order() {
    let (home_key, laptop_key) = (key(), key());
    let policy = [granted("home", None, &[&home_key], Some(&[&laptop_key]))];
    let relay = ManagedRelay::start(&policy).await;
    let network = Network::default();
    network.serve("z.test", &[&relay.harness]);
    network.serve("a.test", &[&relay.harness]);
    let ssh = TcpBackend::echoing().await;
    let hosting = Local::hosting(vec![offered("ssh", &ssh, &[&laptop_key])], false);
    let (_home, _relays) = fixed(&home_key, &network, hosting, &["z.test"]);
    reports_joined(&relay).await;

    let port = free_port();
    let site = Site::new();
    site.write_root(
        "relays = [\"gone.test\", \"z.test\", \"a.test\"]",
        &format!(
            "[peers]\nhome = \"{}\"\n[[service]]\nbackend = \"tcp://b:1\"\nname = \"x\"\nallow-peers = [\"*\"]\n[[forward]]\nlisten = \"tcp://:{port}\"\ntarget = \"home/ssh\"\n",
            home_key.endpoint_identity
        ),
    );
    let config = site
        .source(connect("home/ssh"))
        .resolve()
        .expect("valid config");
    let one_shot = OneShot::configured(&laptop_key, &network, &config);
    let called = one_shot.call_configured(&config).await.expect("a flow");
    assert_eq!(one_shot.dialed(), [address("gone.test"), address("z.test")]);
    // It binds nothing its config's Forwards name and hosts nothing its Services do.
    assert!(std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok());
    assert!(!LocalConfig::of(&config).visitors && config.peers.services.is_empty());
    assert_eq!(
        super::super::connect::talk(called, b"one shot").await,
        b"one shot"
    );
}

async fn reports_joined(relay: &ManagedRelay) {
    relay.reports("rev-1", false, json!({"home": 1}), 0).await;
}
