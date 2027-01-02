//! `runewarp run` and `runewarp connect` processes reaching each other's Services through a
//! Relay on loopback.
#![cfg(unix)]

mod common;

use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener as StdTcpListener};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::fake_control::FakeControl;
use common::long_path::LongPath;
use common::{
    GeneratedEndpointIdentity, generate_control_mtls_material, generate_endpoint_identity,
};
use rcgen::generate_simple_self_signed;
use runewarp::{
    EndpointIdentity, Relay, RelayAdmission, RelayAuthorization, RelayBindConfig, RelayHostname,
    RelayTunnelConfig, make_relay_tunnel_h3_config,
};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

const STEP: Duration = Duration::from_secs(10);

/// An in-process Static Relay for `localhost`.
struct TestRelay {
    visitor: SocketAddr,
    port: u16,
    metrics: SocketAddr,
    certificate_pem: String,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Drop for TestRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// One Tunnel per entry: who hosts on it, and who may call it.
async fn start_relay(tunnels: &[(&EndpointIdentity, &[&EndpointIdentity])]) -> TestRelay {
    start_relay_with_names(tunnels, &[]).await
}

async fn start_relay_with_names(
    tunnels: &[(&EndpointIdentity, &[&EndpointIdentity])],
    names: &[&str],
) -> TestRelay {
    let certified = generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let certificate_pem = certified.cert.pem();
    let hostname = RelayHostname::try_from("localhost").unwrap();
    let policies: Vec<_> = tunnels
        .iter()
        .map(|(host, callers)| {
            let tunnel = RelayTunnelConfig {
                id: None,
                public_hostnames: names.iter().map(|name| name.parse().unwrap()).collect(),
                authorized_endpoint_identities: vec![(*host).clone()],
                http_redirect: false,
                visitor_networks: None,
            };
            let callers = callers.iter().map(|caller| (*caller).clone()).collect();
            (tunnel, Some(callers))
        })
        .collect();
    let authorization = RelayAuthorization::from_static_policies(&hostname, &policies).unwrap();
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
        // Dual-stack, so either `localhost` address reaches it.
        tunnel_connection_bind_addrs: vec![SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))],
        readiness_bind_addrs: Vec::new(),
        metrics_bind_addrs: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
        relay_hostname: hostname,
        authorization: authorization.clone(),
        visitor_tls_config: None,
        quic_server_config: make_relay_tunnel_h3_config(
            vec![CertificateDer::from(certified.cert)],
            PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()).into(),
            Arc::new(authorization),
        )
        .unwrap(),
        admission: RelayAdmission::Static,
        transport_keys: runewarp::RelayTransportKeys::generate(),
    })
    .await
    .unwrap();
    TestRelay {
        visitor: relay.visitor_addr().unwrap(),
        port: relay.tunnel_addr().unwrap().port(),
        metrics: relay.metrics_addr().unwrap(),
        certificate_pem,
        task: tokio::spawn(relay.run()),
    }
}

/// One Endpoint's directory: its key, the Relay's certificate and `config.toml`.
struct Site {
    directory: tempfile::TempDir,
}

impl Site {
    fn new(key: &GeneratedEndpointIdentity, relay: &TestRelay, rest: &str) -> Self {
        Self::trusting(key, &relay.certificate_pem, &site_config(relay, rest))
    }

    /// `config` trusts the certificates in `ca_pem`, as `relay-ca.pem`.
    fn trusting(key: &GeneratedEndpointIdentity, ca_pem: &str, config: &str) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = |name: &str| directory.path().join(name);
        std::fs::write(path("relay-ca.pem"), ca_pem).unwrap();
        std::fs::write(path("identity.key"), &key.private_key_pem).unwrap();
        restrict(&path("identity.key"));
        std::fs::write(path("config.toml"), config).unwrap();
        Self { directory }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_runewarp"));
        command
            .current_dir(self.directory.path())
            .env("XDG_DATA_HOME", self.directory.path().join("xdg-data"))
            .env_remove("RUNEWARP_SERVICES")
            .env_remove("RUNEWARP_FORWARDS")
            .env_remove("RUNEWARP_PEERS")
            .args(args);
        command
    }

    /// A Static `runewarp run`, once it is ready.
    async fn run(&self) -> RunProcess {
        self.run_until("endpoint ready").await
    }

    /// `runewarp run`, once it logs `ready`.
    async fn run_until(&self, ready: &str) -> RunProcess {
        self.spawn_until(&["run", "--config", "config.toml"], ready)
            .await
    }

    async fn spawn_until(&self, args: &[&str], ready: &str) -> RunProcess {
        let mut child = self
            .command(args)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = BufReader::new(child.stderr.take().unwrap());
        let lines = Arc::new(Mutex::new(Vec::new()));
        let collected = lines.clone();
        std::thread::spawn(move || {
            for line in stderr.lines().map_while(Result::ok) {
                collected.lock().unwrap().push(line);
            }
        });
        let process = RunProcess { child, lines };
        process.line(ready).await;
        process
    }

    /// `runewarp connect` with its stdio piped.
    fn spawn_connect(&self, args: &[&str], env: &[(&str, &str)]) -> Child {
        self.command(&["connect", "--config", "config.toml"])
            .args(args)
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    /// `runewarp connect` with `stdin`, and everything it wrote.
    async fn connect(&self, args: &[&str], stdin: &[u8], env: &[(&str, &str)]) -> Output {
        let mut child = self.spawn_connect(args, env);
        let mut input = child.stdin.take().unwrap();
        std::io::Write::write_all(&mut input, stdin).unwrap();
        // Closing stdin is the caller's half-close.
        drop(input);
        tokio::task::spawn_blocking(move || wait_for(child))
            .await
            .unwrap()
    }
}

fn site_config(relay: &TestRelay, rest: &str) -> String {
    format!(
        "relays = [\"localhost:{}\"]\nca-file = \"relay-ca.pem\"\nidentity-key = \"identity.key\"\n{rest}",
        relay.port
    )
}

fn wait_for(mut child: Child) -> Output {
    let deadline = Instant::now() + STEP;
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("connect did not exit: {:?}", child.wait_with_output());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

/// A `runewarp run` child and the stderr lines it wrote so far.
struct RunProcess {
    child: Child,
    lines: Arc<Mutex<Vec<String>>>,
}

impl RunProcess {
    /// Write `config` over `site`'s file, send SIGHUP, and return the outcome of reload `nth`.
    async fn reload(&self, site: &Site, config: &str, nth: usize) -> String {
        std::fs::write(site.directory.path().join("config.toml"), config).unwrap();
        self.signal("-HUP");
        self.nth_line("config reload: outcome", nth).await
    }

    fn signal(&self, signal: &str) {
        let status = Command::new("kill")
            .args([signal, &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
    }

    async fn line(&self, needle: &str) -> String {
        self.nth_line(needle, 0).await
    }

    async fn nth_line(&self, needle: &str, nth: usize) -> String {
        let deadline = Instant::now() + STEP;
        loop {
            if let Some(line) = self
                .lines
                .lock()
                .unwrap()
                .iter()
                .filter(|line| line.contains(needle))
                .nth(nth)
            {
                return line.clone();
            }
            assert!(
                Instant::now() < deadline,
                "no line with {needle:?}:\n{}",
                self.lines.lock().unwrap().join("\n")
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

impl Drop for RunProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn restrict(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// A TCP backend that answers each connection with `echo:` and what it read, once its peer
/// half-closed.
async fn echo_backend() -> SocketAddr {
    tagged_backend("echo").await
}

/// [`echo_backend`], answering with `tag` instead of `echo`.
async fn tagged_backend(tag: &'static str) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut request = Vec::new();
                stream.read_to_end(&mut request).await.unwrap();
                stream
                    .write_all(format!("{tag}:").as_bytes())
                    .await
                    .unwrap();
                stream.write_all(&request).await.unwrap();
                stream.shutdown().await.unwrap();
            });
        }
    });
    address
}

/// Scrape `address` until each `(series, value)` holds.
async fn scrape(address: SocketAddr, expected: &[(&str, f64)]) -> String {
    scrape_within(STEP, address, expected).await
}

async fn scrape_within(limit: Duration, address: SocketAddr, expected: &[(&str, f64)]) -> String {
    let deadline = Instant::now() + limit;
    loop {
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: metrics\r\n\r\n")
            .await
            .unwrap();
        let mut text = String::new();
        stream.read_to_string(&mut text).await.unwrap();
        let value = |series: &str| {
            text.lines()
                .find_map(|line| line.strip_prefix(series)?.strip_prefix(' ')?.parse().ok())
        };
        if expected
            .iter()
            .all(|(series, wanted)| value(series) == Some(*wanted))
        {
            return text;
        }
        assert!(Instant::now() < deadline, "want {expected:?}:\n{text}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A loopback port nothing listens on now.
fn free_port() -> u16 {
    StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// `home` offers `echo` to `laptop` through one Relay.
struct Pair {
    home: GeneratedEndpointIdentity,
    laptop: GeneratedEndpointIdentity,
    relay: TestRelay,
    _home_site: Site,
    _home_run: RunProcess,
}

impl Pair {
    async fn start() -> Self {
        Self::start_with("").await
    }

    /// `root` goes ahead of the host's tables.
    async fn start_with(root: &str) -> Self {
        Self::start_to(echo_backend().await, root).await
    }

    /// The host's Service goes to `backend`.
    async fn start_to(backend: SocketAddr, root: &str) -> Self {
        let (home, laptop) = (
            generate_endpoint_identity().unwrap(),
            generate_endpoint_identity().unwrap(),
        );
        let relay = start_relay(&[
            (&home.endpoint_identity, &[&laptop.endpoint_identity]),
            (&laptop.endpoint_identity, &[]),
        ])
        .await;
        let home_site = Site::new(
            &home,
            &relay,
            &format!(
                "{root}[[service]]\nname = \"echo\"\nbackend = \"tcp://{backend}\"\nallow-peers = [\"laptop\"]\n\n[peers]\nlaptop = \"{}\"\n",
                laptop.endpoint_identity
            ),
        );
        let home_run = home_site.run().await;
        Self {
            home,
            laptop,
            relay,
            _home_site: home_site,
            _home_run: home_run,
        }
    }

    /// The laptop's site: `home` pinned, plus `rest`.
    fn laptop_site(&self, rest: &str) -> Site {
        Site::new(
            &self.laptop,
            &self.relay,
            &format!(
                "{rest}\n[peers]\nhome = \"{}\"\n",
                self.home.endpoint_identity
            ),
        )
    }
}

#[tokio::test]
async fn connect_carries_one_connection_on_stdio_and_reads_no_daemon_settings() {
    let pair = Pair::start().await;
    // Daemon-only settings in the shared file and environment: a listener held by this test, a
    // Service and a Forward. connect reads none of them and binds nothing.
    let held = StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let held = held.local_addr().unwrap();
    let site = pair.laptop_site(&format!(
        "metrics-listeners = [\"{held}\"]\n\n[[service]]\nname = \"default\"\nvisitor-hostnames = [\"*\"]\nbackend = \"tcp://127.0.0.1:1\"\n\n[[forward]]\nlisten = \"tcp://{held}\"\ntarget = \"home/echo\"\n"
    ));
    let output = site
        .connect(
            &["home/echo"],
            b"hello",
            &[
                ("RUNEWARP_SERVICES", "not a service"),
                ("RUNEWARP_METRICS_LISTENERS", "not an address"),
            ],
        )
        .await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"echo:hello", "stdout carries only the flow");
}

#[tokio::test]
async fn a_failed_call_exits_nonzero_and_writes_nothing_to_stdout() {
    let pair = Pair::start().await;
    let site = pair.laptop_site("");
    let stranger = generate_endpoint_identity().unwrap().endpoint_identity;
    let stranger = format!("{stranger}/echo");
    for (args, reason) in [
        (&["home/missing"][..], "the peer refused the Service"),
        (&["nobody/echo"], "`nobody` is not in [peers]"),
        // This key is on no Relay, and the answer is the same for one that admits no caller.
        (
            &[stranger.as_str()],
            "the peer is offline, unknown or closed to this key",
        ),
        (
            &["--metrics-listeners", "127.0.0.1:0", "home/echo"],
            "metrics-listeners",
        ),
    ] {
        let output = site.connect(args, b"hello", &[]).await;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{args:?}: {stderr}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert!(stderr.contains(reason), "{args:?}: {stderr}");
    }
}

#[tokio::test]
async fn a_run_with_only_a_forward_reaches_a_peer_service() {
    let pair = Pair::start().await;
    let port = free_port();
    let site = pair.laptop_site(&format!(
        "[[forward]]\nlisten = \"tcp://127.0.0.1:{port}\"\ntarget = \"home/echo\"\n"
    ));
    let laptop = site.run().await;
    laptop.line("endpoint peers: services=0 forwards=1").await;
    let mut flow = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    flow.write_all(b"over a forward").await.unwrap();
    flow.shutdown().await.unwrap();
    let mut answer = Vec::new();
    timeout(STEP, flow.read_to_end(&mut answer))
        .await
        .expect("answered")
        .unwrap();
    assert_eq!(answer, b"echo:over a forward");
}

#[tokio::test]
async fn a_static_forward_to_an_unpinned_alias_warns_and_fails_locally() {
    let pair = Pair::start().await;
    let port = free_port();
    let site = Site::new(
        &pair.laptop,
        &pair.relay,
        &format!("[[forward]]\nlisten = \"tcp://127.0.0.1:{port}\"\ntarget = \"home/echo\"\n"),
    );
    let laptop = site.run().await;
    laptop
        .line("carries nothing until [peers] has its target's name")
        .await;
    let mut flow = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    flow.write_all(b"anyone?").await.unwrap();
    let _ = flow.shutdown().await;
    let mut answer = Vec::new();
    let _ = timeout(STEP, flow.read_to_end(&mut answer))
        .await
        .expect("closed locally");
    assert!(answer.is_empty());
}

/// Send `request` to a Forward on `port`, half-close, and read the answer.
async fn ask(port: u16, request: &[u8]) -> Vec<u8> {
    ask_at((Ipv4Addr::LOCALHOST, port).into(), request).await
}

/// Whatever came back, which is nothing when the Forward closes the connection.
async fn ask_at(forward: SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut flow = TcpStream::connect(forward).await.unwrap();
    let _ = flow.write_all(request).await;
    let _ = flow.shutdown().await;
    let mut answer = Vec::new();
    let _ = timeout(STEP, flow.read_to_end(&mut answer))
        .await
        .expect("answered or closed");
    answer
}

#[tokio::test]
async fn a_reload_rebinds_an_alias_live_but_a_new_forward_list_needs_a_restart() {
    let (home, nas, laptop) = (
        generate_endpoint_identity().unwrap(),
        generate_endpoint_identity().unwrap(),
        generate_endpoint_identity().unwrap(),
    );
    let relay = start_relay(&[
        (&home.endpoint_identity, &[&laptop.endpoint_identity]),
        (&nas.endpoint_identity, &[&laptop.endpoint_identity]),
        (&laptop.endpoint_identity, &[]),
    ])
    .await;
    let mut hosts = Vec::new();
    for (key, tag) in [(&home, "home"), (&nas, "nas")] {
        let backend = tagged_backend(tag).await;
        let site = Site::new(
            key,
            &relay,
            &format!(
                "[[service]]\nname = \"echo\"\nbackend = \"tcp://{backend}\"\nallow-peers = [\"{}\"]\n",
                laptop.endpoint_identity
            ),
        );
        let run = site.run().await;
        hosts.push((site, run));
    }
    let port = free_port();
    let pinned = |key: &GeneratedEndpointIdentity, forwards: &str| {
        site_config(
            &relay,
            &format!(
                "[[forward]]\nlisten = \"tcp://127.0.0.1:{port}\"\ntarget = \"home/echo\"\n{forwards}\n[peers]\nhome = \"{}\"\n",
                key.endpoint_identity
            ),
        )
    };
    let site = Site::new(&laptop, &relay, "");
    std::fs::write(site.directory.path().join("config.toml"), pinned(&home, "")).unwrap();
    let run = site.run().await;
    assert_eq!(ask(port, b"1").await, b"home:1");

    // The alias moves to another key: new flows follow it without a restart.
    let outcome = run.reload(&site, &pinned(&nas, ""), 0).await;
    assert!(outcome.contains("outcome=applied"), "{outcome}");
    assert_eq!(ask(port, b"2").await, b"nas:2");

    // Another Forward changes what this process listens on, which only a restart does.
    let second = format!(
        "[[forward]]\nlisten = \"tcp://127.0.0.1:{}\"\ntarget = \"home/echo\"\n",
        free_port()
    );
    let outcome = run.reload(&site, &pinned(&home, &second), 1).await;
    assert!(outcome.contains("outcome=rejected"), "{outcome}");
    assert!(outcome.contains("restart required"), "{outcome}");
    assert_eq!(ask(port, b"3").await, b"nas:3", "the running config stays");
}

#[tokio::test]
async fn the_binary_warns_of_a_forward_off_loopback_and_refuses_bad_peer_config() {
    let pair = Pair::start().await;
    // TEST-NET-1 is no local address: the warning comes first, then the bind fails.
    let site = pair.laptop_site(&format!(
        "[[forward]]\nlisten = \"tcp://192.0.2.1:{}\"\ntarget = \"home/echo\"\n",
        free_port()
    ));
    let output = site
        .command(&["run", "--config", "config.toml"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("Forward 1 listens for tcp beyond loopback"),
        "{stderr}"
    );

    // An inbound alias that no pin names.
    let site = pair.laptop_site(
        "[[service]]\nname = \"db\"\nbackend = \"tcp://127.0.0.1:1\"\nallow-peers = [\"stranger\"]\n",
    );
    let output = site
        .command(&["run", "--config", "config.toml"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("`stranger` is not in [peers]"), "{stderr}");
}

#[tokio::test]
async fn metrics_count_links_and_refusals_and_name_nobody() {
    let host_metrics = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()));
    let pair = Pair::start_with(&format!("metrics-listeners = [\"{host_metrics}\"]\n")).await;
    let site = pair.laptop_site("");
    for (target, succeeds) in [("home/echo", true), ("home/absent", false)] {
        let output = site.connect(&[target], b"hello", &[]).await;
        assert_eq!(output.status.success(), succeeds, "{target}");
    }
    // A key no Tunnel admits this caller to.
    let stranger = generate_endpoint_identity().unwrap().endpoint_identity;
    let output = site.connect(&[&format!("{stranger}/echo")], b"", &[]).await;
    assert!(!output.status.success());

    // A daemon's Forwards fail without a word to their client, so its metrics say why.
    let laptop_metrics = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()));
    let (reachable, closed) = (free_port(), free_port());
    let forwards = pair.laptop_site(&format!(
        "metrics-listeners = [\"{laptop_metrics}\"]\n\n[[forward]]\nlisten = \"tcp://127.0.0.1:{reachable}\"\ntarget = \"home/echo\"\n\n[[forward]]\nlisten = \"tcp://127.0.0.1:{closed}\"\ntarget = \"{stranger}/echo\"\n"
    ));
    let _laptop = forwards.run().await;
    assert_eq!(ask(reachable, b"hi").await, b"echo:hi");
    assert!(ask(closed, b"").await.is_empty());
    let series = "runewarp_endpoint_peer_link_setups_total";
    scrape(
        laptop_metrics,
        &[
            (&format!("{series}{{outcome=\"ready\"}}"), 1.0),
            (&format!("{series}{{outcome=\"unavailable\"}}"), 1.0),
        ],
    )
    .await;

    let host = scrape(
        host_metrics,
        &[(
            "runewarp_endpoint_peer_flows_refused_total{reason=\"unknown_service\"}",
            1.0,
        )],
    )
    .await;
    let relay = scrape(
        pair.relay.metrics,
        &[
            (
                "runewarp_relay_link_requests_total{outcome=\"opened\"}",
                3.0,
            ),
            (
                "runewarp_relay_link_requests_total{outcome=\"unavailable\"}",
                2.0,
            ),
            // The daemon keeps its link. The one-shot callers took theirs with them.
            (
                "runewarp_relay_admission_in_use{limit=\"link_global\"}",
                1.0,
            ),
        ],
    )
    .await;
    // Each link proved its size at least once from this end.
    let checks = "runewarp_endpoint_peer_check_events_total{event=\"sent\"} ";
    let sent: f64 = host
        .lines()
        .find_map(|line| line.strip_prefix(checks)?.parse().ok())
        .unwrap_or_else(|| panic!("{host}"));
    assert!(sent >= 2.0, "{sent}");
    for (text, role) in [(&host, "endpoint"), (&relay, "relay")] {
        assert!(
            text.contains(&format!(
                "runewarp_{role}_link_packets_dropped_total{{reason=\"oversized\"}}"
            )),
            "{text}"
        );
        for private in ["absent", "laptop", "localhost", "rw1"] {
            assert!(!text.contains(private), "{role} metrics name {private}");
        }
    }
}

/// Wait until `relay` reports this many live connections and Tunnels with a host, after it
/// accepted `accepted` connections in all.
async fn hosting(relay: &TestRelay, connections: f64, tunnels: f64, accepted: f64) {
    scrape(
        relay.metrics,
        &[
            ("runewarp_relay_tunnel_connections", connections),
            ("runewarp_relay_tunnels_connected", tunnels),
            ("runewarp_relay_tunnel_connections_accepted_total", accepted),
        ],
    )
    .await;
}

#[tokio::test]
async fn relay_metrics_count_a_tunnel_once_while_it_has_a_host_and_never_for_a_caller() {
    let (home, laptop) = (
        generate_endpoint_identity().unwrap(),
        generate_endpoint_identity().unwrap(),
    );
    let relay = start_relay(&[(&home.endpoint_identity, &[&laptop.endpoint_identity])]).await;
    hosting(&relay, 0.0, 0.0, 0.0).await;

    let caller_site = Site::new(
        &laptop,
        &relay,
        &format!(
            "[[forward]]\nlisten = \"tcp://127.0.0.1:{}\"\ntarget = \"home/echo\"\n\n[peers]\nhome = \"{}\"\n",
            free_port(),
            home.endpoint_identity
        ),
    );
    let caller = caller_site.run().await;
    hosting(&relay, 1.0, 0.0, 1.0).await;

    let host_site = Site::new(
        &home,
        &relay,
        &format!(
            "[[service]]\nname = \"echo\"\nbackend = \"tcp://{}\"\nallow-peers = [\"{}\"]\n",
            echo_backend().await,
            laptop.endpoint_identity
        ),
    );
    let host = host_site.run().await;
    hosting(&relay, 2.0, 1.0, 2.0).await;
    let replica = host_site.run().await;
    hosting(&relay, 3.0, 1.0, 3.0).await;

    // The Tunnel stays connected until its last host leaves, whoever still calls.
    host.signal("-TERM");
    hosting(&relay, 2.0, 1.0, 3.0).await;
    replica.signal("-TERM");
    hosting(&relay, 1.0, 0.0, 3.0).await;
    caller.signal("-TERM");
    hosting(&relay, 0.0, 0.0, 3.0).await;
}

#[tokio::test]
async fn relay_metrics_follow_a_role_that_comes_and_goes_on_one_connection() {
    let (home, laptop) = (
        generate_endpoint_identity().unwrap(),
        generate_endpoint_identity().unwrap(),
    );
    let relay = start_relay(&[
        (&home.endpoint_identity, &[&laptop.endpoint_identity]),
        (&laptop.endpoint_identity, &[&home.endpoint_identity]),
    ])
    .await;
    let calling = site_config(
        &relay,
        &format!(
            "[[forward]]\nlisten = \"tcp://127.0.0.1:{}\"\ntarget = \"laptop/echo\"\n\n[peers]\nlaptop = \"{}\"\n",
            free_port(),
            laptop.endpoint_identity
        ),
    );
    let hosting_too = format!(
        "{calling}\n[[service]]\nname = \"echo\"\nbackend = \"tcp://{}\"\nallow-peers = [\"laptop\"]\n",
        echo_backend().await
    );
    let site = Site::trusting(&home, &relay.certificate_pem, &calling);
    let run = site.run().await;
    hosting(&relay, 1.0, 0.0, 1.0).await;

    for round in 0..3 {
        for (change, config, tunnels) in [(0, &hosting_too, 1.0), (1, &calling, 0.0)] {
            let outcome = run.reload(&site, config, round * 2 + change).await;
            assert!(outcome.contains("outcome=applied"), "{outcome}");
            hosting(&relay, 1.0, tunnels, 1.0).await;
        }
    }
    run.signal("-TERM");
    hosting(&relay, 0.0, 0.0, 1.0).await;
}

/// Wait for a connect child to exit, off the runtime its Relay runs on.
async fn exited(child: Child) -> Output {
    tokio::task::spawn_blocking(move || wait_for(child))
        .await
        .unwrap()
}

#[tokio::test]
async fn a_refused_call_exits_while_stdin_is_still_open() {
    let pair = Pair::start().await;
    let site = pair.laptop_site("");
    let mut child = site.spawn_connect(&["home/absent"], &[]);
    // As under ssh, which holds it until connect goes away.
    let stdin = child.stdin.take().unwrap();
    let output = exited(child).await;
    drop(stdin);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("the peer refused the Service"), "{stderr}");
    assert!(output.stdout.is_empty());
}

#[tokio::test]
async fn each_direction_of_a_call_ends_on_its_own() {
    // The backend finishes first, then reads to the end and reports how much came.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let backend = listener.local_addr().unwrap();
    let (received, counted) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.write_all(b"bye").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
        received.send(rest.len()).unwrap();
    });
    let pair = Pair::start_to(backend, "").await;
    let site = pair.laptop_site("");
    let mut child = site.spawn_connect(&["home/echo"], &[]);
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut answer = Vec::new();
    let reading = tokio::task::spawn_blocking(move || {
        std::io::Read::read_to_end(&mut stdout, &mut answer).unwrap();
        answer
    });
    let answer = timeout(STEP, reading)
        .await
        .expect("stdout ends with the peer's direction, while stdin is open")
        .unwrap();
    assert_eq!(answer, b"bye");
    const UPLOAD: usize = 4 << 20;
    tokio::task::spawn_blocking(move || {
        std::io::Write::write_all(&mut stdin, &vec![7; UPLOAD]).unwrap();
    })
    .await
    .unwrap();
    let output = exited(child).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let arrived = timeout(STEP, counted).await.expect("the upload ends");
    assert_eq!(arrived.unwrap(), UPLOAD, "nothing is lost on exit");
}

#[tokio::test]
async fn a_call_leaves_no_session_on_the_relay_however_it_ends() {
    let pair = Pair::start().await;
    let site = pair.laptop_site("");
    let connections = async |count: f64| {
        scrape_within(
            Duration::from_secs(3),
            pair.relay.metrics,
            &[("runewarp_relay_tunnel_connections", count)],
        )
        .await
    };
    let output = site.connect(&["home/echo"], b"hello", &[]).await;
    assert!(output.status.success());
    connections(1.0).await;
    // ssh hangs up on its ProxyCommand when it exits.
    for signal in ["-HUP", "-TERM", "-INT"] {
        let mut child = site.spawn_connect(&["home/echo"], &[]);
        let stdin = child.stdin.take().unwrap();
        connections(2.0).await;
        let sent = Command::new("kill")
            .args([signal, &child.id().to_string()])
            .status()
            .unwrap();
        assert!(sent.success());
        let output = exited(child).await;
        drop(stdin);
        assert!(!output.status.success(), "{signal}");
        assert!(
            output.stderr.is_empty(),
            "{signal}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        connections(1.0).await;
    }
}

/// Three Relays that admit the same host and caller, where the host has joined all but the first.
struct Three {
    home: GeneratedEndpointIdentity,
    laptop: GeneratedEndpointIdentity,
    /// In the order callers get them, which is not how their addresses sort.
    relays: [TestRelay; 3],
    certificates: String,
    _home: (Site, RunProcess),
}

impl Three {
    async fn start() -> Self {
        let (home, laptop) = (
            generate_endpoint_identity().unwrap(),
            generate_endpoint_identity().unwrap(),
        );
        let mut relays = Vec::new();
        for _ in 0..3 {
            let callers = [&laptop.endpoint_identity];
            relays.push(
                start_relay(&[
                    (&home.endpoint_identity, &callers),
                    (&laptop.endpoint_identity, &[]),
                ])
                .await,
            );
        }
        relays.sort_by_key(|relay| relay.port.to_string());
        let mut relays: [TestRelay; 3] = relays.try_into().ok().unwrap();
        relays.rotate_left(1);
        let certificates: String = relays
            .iter()
            .map(|relay| relay.certificate_pem.as_str())
            .collect();
        let joined = [address(&relays[1]), address(&relays[2])];
        let backend = echo_backend().await;
        let site = Site::trusting(
            &home,
            &certificates,
            &format!(
                "relays = {joined:?}\nca-file = \"relay-ca.pem\"\nidentity-key = \"identity.key\"\n[[service]]\nname = \"echo\"\nbackend = \"tcp://{backend}\"\nallow-peers = [\"{}\"]\n",
                laptop.endpoint_identity
            ),
        );
        let run = site.run().await;
        let three = Self {
            home,
            laptop,
            relays,
            certificates,
            _home: (site, run),
        };
        three.connections([0, 1, 1]).await;
        three
    }

    fn addresses(&self) -> [String; 3] {
        self.relays.each_ref().map(address)
    }

    /// Wait until each Relay has this many Tunnel connections.
    async fn connections(&self, wanted: [u8; 3]) {
        self.series("runewarp_relay_tunnel_connections", wanted)
            .await;
    }

    async fn series(&self, series: &str, wanted: [u8; 3]) {
        for (relay, wanted) in self.relays.iter().zip(wanted) {
            scrape(relay.metrics, &[(series, wanted.into())]).await;
        }
    }
}

fn address(relay: &TestRelay) -> String {
    format!("localhost:{}", relay.port)
}

#[tokio::test]
async fn connect_dials_one_relay_at_a_time_in_configured_order() {
    let three = Three::start().await;
    let [empty, home, spare] = three.addresses();
    let dead = format!("localhost:{}", free_port());
    let connect = async |relays: &[&String]| {
        let site = Site::trusting(
            &three.laptop,
            &three.certificates,
            &format!(
                "relays = {relays:?}\nca-file = \"relay-ca.pem\"\nidentity-key = \"identity.key\"\n[peers]\nhome = \"{}\"\n",
                three.home.endpoint_identity
            ),
        );
        site.connect(&["--log-level", "info", "home/echo"], b"hello", &[])
            .await
    };
    let accepted = "runewarp_relay_tunnel_connections_accepted_total";

    // The first works, so no other hears from this call.
    let output = connect(&[&home, &empty, &spare]).await;
    assert_eq!(output.stdout, b"echo:hello");
    three.series(accepted, [0, 2, 1]).await;

    // The first is away, and home is not on the second.
    let output = connect(&[&dead, &empty, &home, &spare]).await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.stdout, b"echo:hello", "{stderr}");
    assert!(
        stderr.contains(&format!("linked through Relay address {home}")),
        "{stderr}"
    );
    three.series(accepted, [1, 3, 1]).await;

    // Nowhere left to go.
    let output = connect(&[&dead, &empty]).await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(stderr.contains("the peer is offline"), "{stderr}");
    three.connections([0, 1, 1]).await;
}

#[tokio::test]
async fn a_managed_connect_follows_its_own_input_and_reports_its_one_relay() {
    let three = Three::start().await;
    let material = generate_control_mtls_material("laptop");
    let addresses = three.addresses();
    let input = json!({
        "routing":{"policy":"local"},"relays": addresses,
        "peers": {"home": three.home.endpoint_identity.to_string()},
    });
    let control = FakeControl::start(&material, &[(&three.laptop.private_key_pem, input)]).await;
    let port = free_port();
    let site = Site::trusting(
        &three.laptop,
        &format!("{}{}", three.certificates, material.ca_cert_pem),
        &format!(
            "control = \"localhost:{}\"\nca-file = \"relay-ca.pem\"\nidentity-key = \"identity.key\"\n[[forward]]\nlisten = \"tcp://127.0.0.1:{port}\"\ntarget = \"home/echo\"\n",
            control.port
        ),
    );
    // What each session of this key reported last, by session.
    let latest = || {
        let mut latest = std::collections::BTreeMap::new();
        for report in control.reports() {
            assert_eq!(report.identity, three.laptop.endpoint_identity);
            latest.insert(report.session, report.state);
        }
        latest.into_values().collect::<Vec<Value>>()
    };
    let joined = |state: &Value| {
        addresses.each_ref().map(|address| {
            let relay = &state["relays"][address];
            assert_eq!(
                (&relay["visitor"], &relay["peer"]),
                (&json!([]), &json!([]))
            );
            relay["joined"].as_array().unwrap().len()
        })
    };
    let reported = async |wanted: &[[usize; 3]]| {
        let deadline = Instant::now() + STEP;
        while latest().iter().map(&joined).collect::<Vec<_>>() != wanted {
            assert!(Instant::now() < deadline, "{:#?}", latest());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };

    // Home is not on the first address, so this call ends up on the second alone.
    let mut child = site.spawn_connect(&["home/echo"], &[]);
    let mut stdin = child.stdin.take().unwrap();
    reported(&[[0, 1, 0]]).await;
    three.connections([0, 2, 1]).await;

    // A daemon under the same key, with nothing but a Forward (pinned locally via `--peer`), joins
    // every address beside the unpinned one-shot `connect`.
    let peer_pin = format!("home={}", three.home.endpoint_identity);
    let laptop = site
        .spawn_until(
            &["run", "--config", "config.toml", "--peer", &peer_pin],
            "status=converged",
        )
        .await;
    reported(&[[0, 1, 0], [1, 1, 1]]).await;
    three.connections([1, 3, 2]).await;
    assert_eq!(ask(port, b"hi").await, b"echo:hi");

    std::io::Write::write_all(&mut stdin, b"hello").unwrap();
    drop(stdin);
    let output = exited(child).await;
    assert!(output.status.success());
    assert_eq!(output.stdout, b"echo:hello");
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    three.connections([1, 2, 2]).await;
    drop(laptop);
}

/// A UDP backend that sends each message back.
async fn udp_echo_backend() -> SocketAddr {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut message = [0; 2048];
        while let Ok((length, from)) = socket.recv_from(&mut message).await {
            let _ = socket.send_to(&message[..length], from).await;
        }
    });
    address
}

/// Send `message` to a UDP Forward until something answers: UDP may lose any one of them.
async fn ask_udp(forward: SocketAddr, message: &[u8]) -> Vec<u8> {
    let local: IpAddr = match forward {
        SocketAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
        SocketAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
    };
    let socket = UdpSocket::bind((local, 0)).await.unwrap();
    let mut answer = vec![0; 2048];
    for _ in 0..20 {
        socket.send_to(message, forward).await.unwrap();
        let waiting = timeout(Duration::from_millis(500), socket.recv(&mut answer));
        if let Ok(Ok(length)) = waiting.await {
            answer.truncate(length);
            return answer;
        }
    }
    panic!("{forward} never answered");
}

/// A Visitor backend that reads one PROXY v2 header for IPv4 and answers with its source address.
async fn source_naming_backend() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut header = [0; 28];
            stream.read_exact(&mut header).await.unwrap();
            assert_eq!(header[..16], PROXY_V2_TCP4);
            let source = Ipv4Addr::new(header[16], header[17], header[18], header[19]);
            stream
                .write_all(source.to_string().as_bytes())
                .await
                .unwrap();
            // Closing with the ClientHello unread would reset the answer away.
            tokio::spawn(async move { stream.read_to_end(&mut Vec::new()).await });
        }
    });
    address
}

/// The signature, command, family and length of a PROXY v2 header for TCP over IPv4.
const PROXY_V2_TCP4: [u8; 16] = *b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c";

/// What a TLS Visitor for `hostname` reads back, behind a load balancer that says it is `source`.
async fn visit(listener: SocketAddr, source: Ipv4Addr, hostname: &str) -> String {
    let mut stream = TcpStream::connect(listener).await.unwrap();
    let mut opening = PROXY_V2_TCP4.to_vec();
    opening.extend(source.octets());
    opening.extend([192, 0, 2, 1, 0xc0, 0, 1, 0xbb]);
    let roots = rustls::RootCertStore::empty();
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = hostname.to_owned().try_into().unwrap();
    let mut client = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
    client.write_tls(&mut opening).unwrap();
    stream.write_all(&opening).await.unwrap();
    let mut answer = vec![0; 64];
    let length = timeout(STEP, stream.read(&mut answer))
        .await
        .expect("an answer or a close")
        .unwrap_or(0);
    String::from_utf8_lossy(&answer[..length]).into_owned()
}

#[tokio::test]
async fn relay_host_and_caller_processes_carry_private_flows_beside_visitors() {
    let (home, laptop) = (
        generate_endpoint_identity().unwrap(),
        generate_endpoint_identity().unwrap(),
    );
    let certified = generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let relay_directory = tempfile::tempdir().unwrap();
    let in_relay = |name: &str| relay_directory.path().join(name);
    std::fs::write(in_relay("relay.crt"), certified.cert.pem()).unwrap();
    std::fs::write(in_relay("relay.key"), certified.signing_key.serialize_pem()).unwrap();
    restrict(&in_relay("relay.key"));
    let (visitors, tunnels) = (free_port(), free_port());
    let policy = |callers: &str| {
        format!(
            "hostname = \"localhost\"\ncert-file = \"relay.crt\"\nkey-file = \"relay.key\"\nvisitor-listeners = [\"127.0.0.1:{visitors}\"]\ntunnel-listeners = [\"127.0.0.1:{tunnels}\", \"[::1]:{tunnels}\"]\nvisitor-tcp-proxy-protocol = \"v2\"\nvisitor-tcp-proxy-trusted-networks = [\"127.0.0.1/32\"]\n[[tunnel]]\nvisitor-hostnames = [\"*.example.test\"]\nallow-hosts = [\"{}\"]\n{callers}",
            home.endpoint_identity
        )
    };
    let admitted = format!("allow-peers = [\"{}\"]\n", laptop.endpoint_identity);
    std::fs::write(in_relay("config.toml"), policy(&admitted)).unwrap();
    let relay_site = Site {
        directory: relay_directory,
    };
    let relay = relay_site
        .spawn_until(
            &["relay", "--config", "config.toml"],
            "tunnel listener ready: bind-address=[::1]",
        )
        .await;

    let trust = certified.cert.pem();
    let root = format!(
        "relays = [\"localhost:{tunnels}\"]\nca-file = \"relay-ca.pem\"\nidentity-key = \"identity.key\"\n"
    );
    // One private Service on both transports, next to a Catch-all for Visitors whose own backend
    // wants PROXY v2.
    let (tcp, udp, named) = (
        echo_backend().await,
        udp_echo_backend().await,
        source_naming_backend().await,
    );
    let hosting = |allow: &str| {
        format!(
            "{root}[[service]]\nname = \"game\"\nbackend = [\"tcp://{tcp}\", \"udp://{udp}\"]\nallow-peers = [{allow}]\n[[service]]\nname = \"default\"\nvisitor-hostnames = [\"*\"]\nbackend = \"tcp://{named}\"\nvisitor-tcp-proxy-protocol = \"v2\"\n[peers]\nlaptop = \"{}\"\n",
            laptop.endpoint_identity
        )
    };
    let home_site = Site::trusting(&home, &trust, &hosting("\"laptop\""));
    let home_run = home_site.run().await;

    let port = free_port();
    let laptop_site = Site::trusting(
        &laptop,
        &trust,
        &format!(
            "{root}[[forward]]\nlisten = [\"tcp://:{port}\", \"udp://localhost:{port}\"]\ntarget = \"home/game\"\n[peers]\nhome = \"{}\"\n",
            home.endpoint_identity
        ),
    );
    let laptop_run = laptop_site.run().await;

    // Both loopback addresses carry both transports, and the backend gets the bytes as sent.
    let loopbacks: [IpAddr; 2] = [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()];
    for host in loopbacks {
        let forward = SocketAddr::from((host, port));
        assert_eq!(ask_at(forward, b"hi").await, b"echo:hi");
        // The largest message a Forward carries whole.
        let whole = vec![b'x'; 1200];
        assert_eq!(ask_udp(forward, &whole).await, whole);
    }
    let listener = SocketAddr::from((Ipv4Addr::LOCALHOST, visitors));
    let source = Ipv4Addr::new(203, 0, 113, 9);
    assert_eq!(
        visit(listener, source, "any.example.test").await,
        "203.0.113.9"
    );
    // Private UDP opened nothing on the Relay's Visitor address.
    std::net::UdpSocket::bind(listener).expect("no Relay UDP Visitor listener");

    // A second daemon finds the addresses taken, says which, and leaves the first alone.
    let output = laptop_site
        .command(&["run", "--config", "config.toml"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains(&format!("127.0.0.1:{port}")), "{stderr}");

    // Either layer alone refuses the caller, and Visitors notice neither.
    let mut reloads = [0, 0];
    for (run, site, denied, allowed) in [
        (&relay, &relay_site, policy(""), policy(&admitted)),
        (&home_run, &home_site, hosting(""), hosting("\"laptop\"")),
    ] {
        let side = usize::from(std::ptr::eq(run, &home_run));
        for (config, reachable) in [(denied, false), (allowed, true)] {
            let outcome = run.reload(site, &config, reloads[side]).await;
            assert!(outcome.contains("outcome=applied"), "{outcome}");
            reloads[side] += 1;
            let forward = SocketAddr::from((loopbacks[0], port));
            let deadline = Instant::now() + STEP;
            loop {
                let answer = ask_at(forward, b"hi").await;
                if answer.is_empty() != reachable {
                    break;
                }
                assert!(Instant::now() < deadline, "reachable: {reachable}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(
                visit(listener, source, "any.example.test").await,
                "203.0.113.9"
            );
        }
    }
    drop(laptop_run);
}

/// A connection starts on packets too small for links and learns that its path takes larger ones a
/// round trip or more after it joined. Until then the answer is not known, so it is not no.
#[tokio::test]
async fn a_link_wanted_right_after_joining_waits_for_path_discovery() {
    let pair = Pair::start().await;
    let path = LongPath::to(pair.relay.port, Duration::from_millis(40)).await;
    let port = free_port();
    let over = |path: &LongPath, key: &GeneratedEndpointIdentity, rest: &str| {
        Site::trusting(
            key,
            &pair.relay.certificate_pem,
            &format!(
                "relays = [\"localhost:{}\"]\nca-file = \"relay-ca.pem\"\nidentity-key = \"identity.key\"\n{rest}",
                path.port
            ),
        )
    };
    let calling = over(
        &path,
        &pair.laptop,
        &format!(
            "[[forward]]\nlisten = \"tcp://127.0.0.1:{port}\"\ntarget = \"home/echo\"\n[peers]\nhome = \"{}\"\n",
            pair.home.endpoint_identity
        ),
    );
    for _ in 0..3 {
        let output = calling.connect(&["home/echo"], b"hello", &[]).await;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.stdout, b"echo:hello", "{stderr}");

        let daemon = calling.run().await;
        assert_eq!(ask(port, b"hi").await, b"echo:hi", "a Forward at once");
        drop(daemon);
    }

    // The same on the host's leg: it joins again, and a call is already waiting.
    let nas = generate_endpoint_identity().unwrap();
    let relay = start_relay(&[
        (&nas.endpoint_identity, &[&pair.laptop.endpoint_identity]),
        (&pair.laptop.endpoint_identity, &[]),
    ])
    .await;
    let path = LongPath::to(relay.port, Duration::from_millis(40)).await;
    let backend = echo_backend().await;
    for _ in 0..3 {
        let hosting = Site::trusting(
            &nas,
            &relay.certificate_pem,
            &format!(
                "relays = [\"localhost:{}\"]\nca-file = \"relay-ca.pem\"\nidentity-key = \"identity.key\"\n[[service]]\nname = \"echo\"\nbackend = \"tcp://{backend}\"\nallow-peers = [\"*\"]\n",
                path.port
            ),
        );
        let near = Site::new(
            &pair.laptop,
            &relay,
            &format!("[peers]\nnas = \"{}\"\n", nas.endpoint_identity),
        );
        let host = hosting.run().await;
        let output = near.connect(&["nas/echo"], b"hello", &[]).await;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.stdout, b"echo:hello", "{stderr}");
        drop(host);
    }
}

/// Many UDP clients send one message from one port and wait for the answer. Runewarp sends it once,
/// without waiting for the host to take its flow, so any one may be lost, but most must not be.
#[tokio::test]
async fn most_conversations_of_one_message_get_their_answer() {
    const CONVERSATIONS: usize = 40;
    let (home, laptop) = (
        generate_endpoint_identity().unwrap(),
        generate_endpoint_identity().unwrap(),
    );
    let relay = start_relay(&[
        (&home.endpoint_identity, &[&laptop.endpoint_identity]),
        (&laptop.endpoint_identity, &[]),
    ])
    .await;
    let backend = udp_echo_backend().await;
    let host = Site::new(
        &home,
        &relay,
        &format!(
            "[[service]]\nname = \"dns\"\nbackend = \"udp://localhost:{}\"\nallow-peers = [\"*\"]\n",
            backend.port()
        ),
    );
    let _host = host.run().await;
    let port = free_port();
    let caller = Site::new(
        &laptop,
        &relay,
        &format!(
            "[[forward]]\nlisten = \"udp://127.0.0.1:{port}\"\ntarget = \"home/dns\"\n[peers]\nhome = \"{}\"\n",
            home.endpoint_identity
        ),
    );
    let _caller = caller.run().await;
    let forward = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    ask_udp(forward, b"sets up the link").await;
    let mut answered = 0;
    for _ in 0..CONVERSATIONS {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        socket.send_to(b"one question", forward).await.unwrap();
        let mut answer = [0; 64];
        let waiting = timeout(Duration::from_millis(300), socket.recv(&mut answer));
        answered += usize::from(waiting.await.is_ok());
    }
    assert!(
        answered * 10 >= CONVERSATIONS * 9,
        "{answered} of {CONVERSATIONS}"
    );
}

#[tokio::test]
async fn managed_hosting_and_caller_sessions_are_independent_and_bounded_409_never_displaces_incumbent()
 {
    let (home, static_host, static_caller) = (
        generate_endpoint_identity().unwrap(),
        generate_endpoint_identity().unwrap(),
        generate_endpoint_identity().unwrap(),
    );
    let relay = start_relay(&[
        (&home.endpoint_identity, &[&home.endpoint_identity]),
        (
            &static_host.endpoint_identity,
            &[&static_caller.endpoint_identity],
        ),
    ])
    .await;
    let relay_addr = address(&relay);
    let managed_backend = tagged_backend("managed").await;
    let static_backend = tagged_backend("static").await;

    let material = generate_control_mtls_material("home");
    let control = FakeControl::start(
        &material,
        &[(
            &home.private_key_pem,
            json!({
                "routing":{"policy":"local"},"relays": [&relay_addr],
                "peers": {"self-peer": home.endpoint_identity.to_string()},
            }),
        )],
    )
    .await;

    let ca_bundle = format!("{}{}", relay.certificate_pem, material.ca_cert_pem);
    let managed_site = Site::trusting(
        &home,
        &ca_bundle,
        &format!(
            "control = \"localhost:{}\"\nca-file = \"relay-ca.pem\"\nidentity-key = \"identity.key\"\n[[service]]\nname = \"echo\"\nbackend = \"tcp://localhost:{}\"\nallow-peers = [\"*\"]\n",
            control.port,
            managed_backend.port()
        ),
    );

    // 1. Incumbent Managed hosting `runewarp run` connects and converges.
    let _incumbent = managed_site.run_until("status=converged").await;
    let initial_host_session = {
        let deadline = Instant::now() + STEP;
        loop {
            if let Some(report) = control.reports().into_iter().find(|report| {
                report.identity == home.endpoint_identity
                    && report.state["revision"] == json!("rev-1")
                    && report.state["relays"][&relay_addr]["peer"]
                        .as_array()
                        .is_some_and(|peers| !peers.is_empty())
            }) {
                break report.session;
            }
            assert!(
                Instant::now() < deadline,
                "incumbent hosting report did not arrive: {:?}",
                control.reports()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };

    // 2. An independent Static-mode `runewarp run` remains usable alongside Managed sessions.
    let static_host_site = Site::new(
        &static_host,
        &relay,
        &format!(
            "[[service]]\nname = \"echo\"\nbackend = \"tcp://localhost:{}\"\nallow-peers = [\"*\"]\n",
            static_backend.port()
        ),
    );
    let _static_daemon = static_host_site.run().await;
    let static_caller_site = Site::new(
        &static_caller,
        &relay,
        &format!(
            "[peers]\nstatic-host = \"{}\"\n",
            static_host.endpoint_identity
        ),
    );
    let static_out = static_caller_site
        .connect(&["static-host/echo"], b"ping", &[])
        .await;
    assert!(
        static_out.status.success(),
        "static connect failed: {}",
        String::from_utf8_lossy(&static_out.stderr)
    );
    assert_eq!(static_out.stdout, b"static:ping");

    // 3. Open two simultaneous `runewarp connect` callers sharing the same Endpoint identity key
    //    and hold both caller sessions open while a competing hosting `runewarp run` receives
    //    409 Conflict and exhausts its bounded retries.
    let mut caller_a = managed_site.spawn_connect(&["self-peer/echo"], &[]);
    let mut caller_b = managed_site.spawn_connect(&["self-peer/echo"], &[]);
    let mut caller_a_stdin = caller_a.stdin.take().unwrap();
    let mut caller_b_stdin = caller_b.stdin.take().unwrap();
    // Wait until both caller sessions have reported on Control alongside the incumbent host.
    {
        let deadline = Instant::now() + STEP;
        loop {
            let distinct_sessions: std::collections::HashSet<String> = control
                .reports()
                .into_iter()
                .filter(|report| report.identity == home.endpoint_identity)
                .map(|report| report.session)
                .collect();
            if distinct_sessions.len() >= 3 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "expected 3 distinct sessions (1 host + 2 callers), got: {distinct_sessions:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    // 4. Start the competing hosting `runewarp run` while both callers remain open.
    let competing = managed_site
        .command(&["run", "--config", "config.toml"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let competing_task = tokio::task::spawn_blocking(move || {
        let mut child = competing;
        // 5 attempts with jittered backoff [1, 2, 3, 5]s takes at most 11s.
        let deadline = Instant::now() + Duration::from_secs(20);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() > deadline {
                let _ = child.kill();
                panic!(
                    "competing hosting process did not exit after bounded 409 retries: {:?}",
                    child.wait_with_output()
                );
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        child.wait_with_output().unwrap()
    });

    // Wait for the competing host's first 409 Conflict, then let it exhaust all 5 bounded
    // attempts while both caller sessions stay open simultaneously.
    {
        let deadline = Instant::now() + STEP;
        while control.hosting_conflicts() < 1 {
            assert!(Instant::now() < deadline, "expected first 409 Conflict");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    // Competing host exhausts its 5 bounded attempts and exits nonzero without displacing incumbent.
    let competing_output = competing_task.await.unwrap();
    assert!(
        !competing_output.status.success(),
        "competing hosting process must exit nonzero"
    );
    let competing_stderr = String::from_utf8_lossy(&competing_output.stderr);
    assert!(
        competing_stderr.contains("409 Conflict"),
        "expected actionable 409 Conflict error, got:\n{competing_stderr}"
    );
    assert_eq!(
        control.hosting_conflicts(),
        5,
        "competing host must stop after the bounded 5 attempts"
    );

    // Both callers, held open across the entire conflict and exit, finish independently.
    std::io::Write::write_all(&mut caller_a_stdin, b"caller-a").unwrap();
    drop(caller_a_stdin);
    std::io::Write::write_all(&mut caller_b_stdin, b"caller-b").unwrap();
    drop(caller_b_stdin);
    let (caller_a_out, caller_b_out) = tokio::join!(exited(caller_a), exited(caller_b));
    for (label, output, expected) in [
        ("caller-a", caller_a_out, b"managed:caller-a".as_slice()),
        ("caller-b", caller_b_out, b"managed:caller-b".as_slice()),
    ] {
        assert!(
            output.status.success(),
            "{label} failed after conflict exhaustion: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected);
        assert!(
            output.stderr.is_empty(),
            "{label} stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    // Incumbent hosting process was never displaced and still serves fresh calls.
    let after_conflict = managed_site
        .connect(&["self-peer/echo"], b"still-alive", &[])
        .await;
    assert!(after_conflict.status.success());
    assert_eq!(after_conflict.stdout, b"managed:still-alive");

    // 5. Force Control downlink disconnect: incumbent reconnects with a fresh session ID and
    //    sends a fresh complete state report even though `revision` ("rev-1") repeats.
    let known_sessions: std::collections::HashSet<String> = control
        .reports()
        .into_iter()
        .map(|report| report.session)
        .collect();
    control.disconnect_all();
    let reconnected_report = {
        let deadline = Instant::now() + STEP;
        loop {
            if let Some(report) = control.reports().into_iter().find(|report| {
                report.identity == home.endpoint_identity
                    && !known_sessions.contains(&report.session)
                    && report.state["revision"] == json!("rev-1")
                    && report.state["relays"][&relay_addr]["peer"]
                        .as_array()
                        .is_some_and(|peers| !peers.is_empty())
            }) {
                break report;
            }
            assert!(
                Instant::now() < deadline,
                "fresh complete state report after reconnect did not arrive"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    assert_ne!(reconnected_report.session, initial_host_session);
    assert_eq!(reconnected_report.state["revision"], json!("rev-1"));
}

#[tokio::test]
async fn managed_hosting_reports_opted_in_service_inventory_across_sighup_callers_and_reconnect() {
    use std::fmt::Write as _;

    let home = generate_endpoint_identity().unwrap();
    let relay = start_relay(&[(&home.endpoint_identity, &[&home.endpoint_identity])]).await;
    let relay_addr = address(&relay);
    let backend = tagged_backend("inv").await;

    let material = generate_control_mtls_material("inventory-host");
    let control = FakeControl::start(
        &material,
        &[(
            &home.private_key_pem,
            json!({
                "routing":{"policy":"assignment_only","assignments":[]}, "relays": [&relay_addr],
                "peers": {"self-peer": home.endpoint_identity.to_string()},
            }),
        )],
    )
    .await;

    let ca_bundle = format!("{}{}", relay.certificate_pem, material.ca_cert_pem);
    let header = format!(
        "control = \"localhost:{}\"\nca-file = \"relay-ca.pem\"\nidentity-key = \"identity.key\"\n",
        control.port
    );
    let base_peer_service = format!(
        "[[service]]\nname = \"private-peer\"\nbackend = \"tcp://localhost:{}\"\nallow-peers = [\"*\"]\n",
        backend.port()
    );
    let initial_config = format!("{header}{base_peer_service}");
    let site = Site::trusting(&home, &ca_bundle, &initial_config);

    // 1. Start with no opted-in Services: initial state PUT reports explicit empty `names: []`
    //    and strictly monotonic `seq` starting at 1.
    let run = site.run_until("status=converged").await;
    let (host_session, seq_after_start) = {
        let deadline = Instant::now() + STEP;
        loop {
            let reports = control.reports();
            let host_reports: Vec<_> = reports
                .iter()
                .filter(|r| r.identity == home.endpoint_identity)
                .collect();
            if let Some(last) = host_reports.last()
                && last.state["relays"][&relay_addr]["peer"]
                    .as_array()
                    .is_some_and(|peers| !peers.is_empty())
            {
                assert_eq!(host_reports[0].state["services"]["seq"], json!(1));
                let mut prev_seq = 0u64;
                for report in &host_reports {
                    assert_eq!(report.state["services"]["names"], json!([]));
                    let seq = report.state["services"]["seq"].as_u64().unwrap();
                    assert!(
                        seq > prev_seq,
                        "seq must be strictly monotonic: {reports:?}"
                    );
                    prev_seq = seq;
                }
                break (last.session.clone(), prev_seq);
            }
            assert!(
                Instant::now() < deadline,
                "initial hosting report did not arrive: {reports:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };

    // 2. SIGHUP opt-in (`zebra`, `alpha`) alongside private-only Visitor and Peer Services.
    //    Inspect raw wire JSON to verify ONLY sorted opted-in names appear and no private names,
    //    backends, paths, keys, or policies leak.
    let opted_in_config = format!(
        "{header}\
         {base_peer_service}\
         [[service]]\nname = \"private-web\"\nvisitor-hostnames = [\"private-web.example.test\"]\nbackend = \"tcp://127.0.0.1:19991\"\n\
         [[service]]\nname = \"zebra\"\nbackend = \"tcp://127.0.0.1:19992\"\nmanaged-hostnames = true\n\
         [[service]]\nname = \"alpha\"\nbackend = \"tcp://127.0.0.1:19993\"\nmanaged-hostnames = true\n"
    );
    let outcome = run.reload(&site, &opted_in_config, 0).await;
    assert!(outcome.contains("outcome=applied"), "{outcome}");
    let seq_after_opt_in = {
        let deadline = Instant::now() + STEP;
        loop {
            if let Some(report) = control.reports().into_iter().rev().find(|r| {
                r.session == host_session
                    && r.state["services"]["names"] == json!(["alpha", "zebra"])
            }) {
                let seq = report.state["services"]["seq"].as_u64().unwrap();
                assert!(seq > seq_after_start);
                assert!(
                    report.raw_body.contains(&format!(
                        r#""services":{{"seq":{seq},"names":["alpha","zebra"]}}"#
                    )),
                    "raw wire JSON must carry exact services object: {}",
                    report.raw_body
                );
                for forbidden in [
                    "private-peer",
                    "private-web",
                    "private-web.example.test",
                    "19991",
                    "19992",
                    "19993",
                    "127.0.0.1",
                    "identity.key",
                    "relay-ca.pem",
                    "allow-peers",
                    "rw1",
                ] {
                    assert!(
                        !report.raw_body.contains(forbidden),
                        "forbidden token `{forbidden}` leaked into wire JSON: {}",
                        report.raw_body
                    );
                }
                break seq;
            }
            assert!(
                Instant::now() < deadline,
                "opted-in inventory report did not arrive: {:?}",
                control.reports()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };

    // 3. Rejected SIGHUP reload (invalid config + oversized >64 KiB inventory) preserves prior
    //    accepted inventory and does not mutate or report invalid state. Force a fresh same-
    //    revision state PUT after rejection to prove on the wire that `["alpha", "zebra"]` is
    //    still intact with an incremented `seq`.
    let reports_before_reject = control.reports().len();
    let mut oversized_config = header.clone();
    for index in 0..1_050 {
        let _ = writeln!(
            oversized_config,
            "[[service]]\nname = \"svc-{index:04}-{}\"\nbackend = \"tcp://127.0.0.1:19994\"\nmanaged-hostnames = true\n",
            "a".repeat(54)
        );
    }
    let rejected_oversized = run.reload(&site, &oversized_config, 1).await;
    assert!(
        rejected_oversized.contains("outcome=rejected"),
        "{rejected_oversized}"
    );
    let rejected_invalid = run
        .reload(
            &site,
            &format!("{header}[[service]]\nname = \"bad\"\nmanaged-hostnames = true\n"),
            2,
        )
        .await;
    assert!(
        rejected_invalid.contains("outcome=rejected"),
        "{rejected_invalid}"
    );
    assert_eq!(
        control.reports().len(),
        reports_before_reject,
        "rejected SIGHUP reloads must not trigger invalid state reports"
    );
    control.republish_snapshot();
    let seq_after_reject_recheck = {
        let deadline = Instant::now() + STEP;
        loop {
            if let Some(report) = control.reports().into_iter().rev().find(|r| {
                r.session == host_session
                    && r.state["services"]["seq"]
                        .as_u64()
                        .is_some_and(|seq| seq > seq_after_opt_in)
            }) {
                assert_eq!(report.state["revision"], json!("rev-1"));
                assert_eq!(
                    report.state["services"]["names"],
                    json!(["alpha", "zebra"]),
                    "wire report after rejected reloads must preserve accepted inventory: {}",
                    report.raw_body
                );
                break report.state["services"]["seq"].as_u64().unwrap();
            }
            assert!(
                Instant::now() < deadline,
                "post-rejection confirmation report did not arrive: {:?}",
                control.reports()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    assert!(seq_after_reject_recheck > seq_after_opt_in);

    // 4. Concurrent `runewarp connect` caller churn omits `services` and never replaces host
    //    inventory.
    let caller_out = site.connect(&["self-peer/private-peer"], b"hi", &[]).await;
    assert!(
        caller_out.status.success(),
        "caller failed: {}",
        String::from_utf8_lossy(&caller_out.stderr)
    );
    assert_eq!(caller_out.stdout, b"inv:hi");
    let caller_reports: Vec<_> = control
        .reports()
        .into_iter()
        .filter(|r| r.identity == home.endpoint_identity && r.session != host_session)
        .collect();
    assert!(
        !caller_reports.is_empty(),
        "expected caller state report on its own session"
    );
    for report in &caller_reports {
        assert!(
            report.state.get("services").is_none(),
            "caller state report must omit services: {}",
            report.raw_body
        );
        assert!(
            !report.raw_body.contains(r#""services""#),
            "caller raw JSON must omit services: {}",
            report.raw_body
        );
    }

    // 5. Stale `runewarp-session-id` PUT on an admitted active HTTP/2 session returns 409 Conflict
    //    without mutating incumbent state, while the same active connection's own admitted ID
    //    succeeds with 204 No Content.
    let mut active_session = control
        .open_caller_session(&material, &home.private_key_pem)
        .await;
    let reports_before_stale = control.reports().len();
    let stale_id = uuid::Uuid::now_v7().to_string();
    let stale_status = active_session
        .put_state(
            &stale_id,
            &json!({
                "revision": "rev-1",
                "relays": {},
                "services": {"seq": 999, "names": ["spoofed"]},
            }),
        )
        .await;
    assert_eq!(stale_status, http::StatusCode::CONFLICT);
    assert_eq!(
        control.reports().len(),
        reports_before_stale,
        "stale session-ID PUT must not record or mutate incumbent state"
    );
    let active_id = active_session.session_id.clone();
    let valid_status = active_session
        .put_state(&active_id, &json!({"revision": "rev-1", "relays": {}}))
        .await;
    assert_eq!(valid_status, http::StatusCode::NO_CONTENT);
    assert_eq!(control.reports().len(), reports_before_stale + 1);
    drop(active_session);

    // 6. SIGHUP opt-out / removal returns to explicit `names: []` with strictly higher `seq`.
    let opt_out_outcome = run.reload(&site, &initial_config, 3).await;
    assert!(
        opt_out_outcome.contains("outcome=applied"),
        "{opt_out_outcome}"
    );
    let seq_after_opt_out = {
        let deadline = Instant::now() + STEP;
        loop {
            if let Some(report) = control.reports().into_iter().rev().find(|r| {
                r.session == host_session
                    && r.state["services"]["seq"]
                        .as_u64()
                        .is_some_and(|seq| seq > seq_after_reject_recheck)
            }) {
                assert_eq!(report.state["services"]["names"], json!([]));
                assert!(report.raw_body.contains(r#""names":[]"#));
                break report.state["services"]["seq"].as_u64().unwrap();
            }
            assert!(
                Instant::now() < deadline,
                "opt-out empty inventory report did not arrive: {:?}",
                control.reports()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    assert!(seq_after_opt_out > seq_after_reject_recheck);

    // 7. Re-enable one opted-in Service (`alpha`), then force disconnect and reconnect:
    //    new `runewarp-session-id` resets `seq` to 1 and sends complete current inventory
    //    `["alpha"]` even when `revision` ("rev-1") repeats.
    let single_opted_in = format!(
        "{header}{base_peer_service}\
         [[service]]\nname = \"alpha\"\nbackend = \"tcp://127.0.0.1:19993\"\nmanaged-hostnames = true\n"
    );
    let re_enable_outcome = run.reload(&site, &single_opted_in, 4).await;
    assert!(
        re_enable_outcome.contains("outcome=applied"),
        "{re_enable_outcome}"
    );
    {
        let deadline = Instant::now() + STEP;
        loop {
            if control.reports().into_iter().any(|r| {
                r.session == host_session
                    && r.state["services"]["seq"]
                        .as_u64()
                        .is_some_and(|seq| seq > seq_after_opt_out)
                    && r.state["services"]["names"] == json!(["alpha"])
            }) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "re-enabled inventory report did not arrive"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    let known_sessions: std::collections::HashSet<String> =
        control.reports().into_iter().map(|r| r.session).collect();
    control.disconnect_all();
    let reconnected_report = {
        let deadline = Instant::now() + STEP;
        loop {
            if let Some(report) = control.reports().into_iter().find(|r| {
                r.identity == home.endpoint_identity && !known_sessions.contains(&r.session)
            }) {
                break report;
            }
            assert!(
                Instant::now() < deadline,
                "reconnected hosting report did not arrive"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    assert_ne!(reconnected_report.session, host_session);
    assert_eq!(reconnected_report.state["revision"], json!("rev-1"));
    assert_eq!(
        reconnected_report.state["services"],
        json!({"seq": 1, "names": ["alpha"]}),
        "reconnect must reset seq to 1 and send complete current inventory: {}",
        reconnected_report.raw_body
    );

    // Stale PUT with the pre-reconnect hosting session ID on an active connection is also
    // rejected with 409 without mutating the reconnected host's state.
    let mut post_reconnect_session = control
        .open_caller_session(&material, &home.private_key_pem)
        .await;
    let reports_before_old_host_put = control.reports().len();
    let stale_old_host_status = post_reconnect_session
        .put_state(
            &host_session,
            &json!({"revision": "rev-1", "relays": {}, "services": {"seq": 99, "names": []}}),
        )
        .await;
    assert_eq!(stale_old_host_status, http::StatusCode::CONFLICT);
    assert_eq!(control.reports().len(), reports_before_old_host_put);
    drop(post_reconnect_session);
}

/// Counting TCP backend that prefixes each request with `tag:` and tracks accepted connections.
async fn counting_tagged_tcp_backend(
    tag: &'static str,
) -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counted = hits.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut request = Vec::new();
                if stream.read_to_end(&mut request).await.is_ok() {
                    let _ = stream.write_all(format!("{tag}:").as_bytes()).await;
                    let _ = stream.write_all(&request).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    });
    (address, hits)
}

/// Interactive line-echoing TCP backend for long-lived active flow tests.
async fn streaming_tagged_tcp_backend(tag: &'static str) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let mut reply = format!("{tag}:").into_bytes();
                    reply.extend_from_slice(&buf[..n]);
                    if stream.write_all(&reply).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    address
}

/// Counting UDP backend that prefixes each datagram with `tag:` and tracks received datagrams.
async fn counting_tagged_udp_backend(
    tag: &'static str,
) -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counted = hits.clone();
    tokio::spawn(async move {
        let mut message = [0; 2048];
        while let Ok((length, from)) = socket.recv_from(&mut message).await {
            counted.fetch_add(1, Ordering::SeqCst);
            let mut reply = format!("{tag}:").into_bytes();
            reply.extend_from_slice(&message[..length]);
            let _ = socket.send_to(&reply, from).await;
        }
    });
    (address, hits)
}

/// Probe a UDP Forward and confirm no reply arrives within a bounded window.
async fn assert_udp_refused(forward: SocketAddr, payload: &[u8]) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut answer = [0; 2048];
    for _ in 0..3 {
        socket.send_to(payload, forward).await.unwrap();
        let waiting = timeout(Duration::from_millis(150), socket.recv(&mut answer)).await;
        assert!(
            waiting.is_err(),
            "expected UDP forward {forward} to refuse traffic, but got reply"
        );
    }
}

#[tokio::test]
async fn managed_persistent_forwards_stay_pinned_across_directory_updates_sighup_and_restart() {
    use std::io::{Read as _, Write as _};
    use std::sync::atomic::Ordering;

    let (host_a, host_b, laptop, bystander, newcomer) = (
        generate_endpoint_identity().unwrap(),
        generate_endpoint_identity().unwrap(),
        generate_endpoint_identity().unwrap(),
        generate_endpoint_identity().unwrap(),
        generate_endpoint_identity().unwrap(),
    );

    // Real `runewarp relay` process with SIGHUP-reloadable `relay.toml`.
    let certified = generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let relay_dir = tempfile::tempdir().unwrap();
    let in_relay = |name: &str| relay_dir.path().join(name);
    std::fs::write(in_relay("relay.crt"), certified.cert.pem()).unwrap();
    std::fs::write(in_relay("relay.key"), certified.signing_key.serialize_pem()).unwrap();
    restrict(&in_relay("relay.key"));
    let (visitors_port, tunnels_port) = (free_port(), free_port());
    let relay_config = |include_newcomer: bool| {
        let mut host_a_peers = vec![
            format!("\"{}\"", laptop.endpoint_identity),
            format!("\"{}\"", bystander.endpoint_identity),
        ];
        if include_newcomer {
            host_a_peers.push(format!("\"{}\"", newcomer.endpoint_identity));
        }
        format!(
            "hostname = \"localhost\"\n\
             cert-file = \"relay.crt\"\n\
             key-file = \"relay.key\"\n\
             visitor-listeners = [\"127.0.0.1:{visitors_port}\"]\n\
             tunnel-listeners = [\"127.0.0.1:{tunnels_port}\", \"[::1]:{tunnels_port}\"]\n\
             [[tunnel]]\n\
             allow-hosts = [\"{}\"]\n\
             allow-peers = [{}]\n\
             [[tunnel]]\n\
             allow-hosts = [\"{}\"]\n\
             allow-peers = [\"{}\"]\n",
            host_a.endpoint_identity,
            host_a_peers.join(", "),
            host_b.endpoint_identity,
            laptop.endpoint_identity,
        )
    };
    std::fs::write(in_relay("config.toml"), relay_config(false)).unwrap();
    let relay_site = Site {
        directory: relay_dir,
    };
    let relay = relay_site
        .spawn_until(
            &["relay", "--config", "config.toml"],
            "tunnel listener ready: bind-address=[::1]",
        )
        .await;
    let relay_addr = format!("localhost:{tunnels_port}");
    let relay_cert = certified.cert.pem();

    // Distinct counting TCP/UDP backends on host A and host B, plus streaming/open backends on A.
    let (tcp_a, tcp_a_hits) = counting_tagged_tcp_backend("host-a").await;
    let (udp_a, udp_a_hits) = counting_tagged_udp_backend("host-a").await;
    let (tcp_b, tcp_b_hits) = counting_tagged_tcp_backend("host-b").await;
    let (udp_b, udp_b_hits) = counting_tagged_udp_backend("host-b").await;
    let stream_a = streaming_tagged_tcp_backend("stream-a").await;
    let (open_a, _) = counting_tagged_tcp_backend("open-a").await;

    let static_root = format!(
        "relays = [\"{relay_addr}\"]\nca-file = \"relay-ca.pem\"\nidentity-key = \"identity.key\"\n"
    );
    let host_a_config = |allow_game: &str| {
        format!(
            "{static_root}\
             [peers]\n\
             laptop = \"{}\"\n\
             bystander = \"{}\"\n\
             [[service]]\n\
             name = \"game\"\n\
             backend = [\"tcp://{tcp_a}\", \"udp://{udp_a}\"]\n\
             allow-peers = [{allow_game}]\n\
             [[service]]\n\
             name = \"live\"\n\
             backend = \"tcp://{stream_a}\"\n\
             allow-peers = [{allow_game}]\n\
             [[service]]\n\
             name = \"open\"\n\
             backend = \"tcp://{open_a}\"\n\
             allow-peers = [\"*\"]\n",
            laptop.endpoint_identity, bystander.endpoint_identity,
        )
    };
    let host_a_site = Site::trusting(
        &host_a,
        &relay_cert,
        &host_a_config("\"laptop\", \"bystander\""),
    );
    let host_a_run = host_a_site.run().await;

    let host_b_site = Site::trusting(
        &host_b,
        &relay_cert,
        &format!(
            "{static_root}\
             [peers]\n\
             laptop = \"{}\"\n\
             [[service]]\n\
             name = \"game\"\n\
             backend = [\"tcp://{tcp_b}\", \"udp://{udp_b}\"]\n\
             allow-peers = [\"laptop\"]\n",
            laptop.endpoint_identity,
        ),
    );
    let _host_b_run = host_b_site.run().await;

    // Stand-in Control serving laptop's Managed Relay assignment and peer directory.
    let material = generate_control_mtls_material("laptop");
    let control = FakeControl::start(
        &material,
        &[(
            &laptop.private_key_pem,
            json!({
                "routing":{"policy":"local"},"relays": [&relay_addr],
                "peers": {"home": host_a.endpoint_identity.to_string()},
            }),
        )],
    )
    .await;
    let ca_bundle = format!("{relay_cert}{}", material.ca_cert_pem);
    let managed_root = format!(
        "control = \"localhost:{}\"\nca-file = \"relay-ca.pem\"\nidentity-key = \"identity.key\"\n",
        control.port
    );

    let wait_laptop_revision = async |revision: &str| {
        let deadline = Instant::now() + STEP;
        loop {
            if control.reports().into_iter().any(|r| {
                r.identity == laptop.endpoint_identity
                    && r.state["revision"] == json!(revision)
                    && r.state.get("services").is_some()
            }) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "laptop daemon did not report {revision}: {:?}",
                control.reports()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };

    // 1. Start Managed laptop daemon with persistent TCP + UDP Forwards pinned locally to host A.
    let fwd_port = free_port();
    let fwd_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, fwd_port));
    let laptop_config = |pin_target: Option<&EndpointIdentity>| {
        let peers = match pin_target {
            Some(id) => format!("[peers]\nhome = \"{id}\"\n"),
            None => String::new(),
        };
        format!(
            "{managed_root}\
             {peers}\
             [[forward]]\n\
             listen = [\"tcp://127.0.0.1:{fwd_port}\", \"udp://127.0.0.1:{fwd_port}\"]\n\
             target = \"home/game\"\n"
        )
    };
    let laptop_site = Site::trusting(
        &laptop,
        &ca_bundle,
        &laptop_config(Some(&host_a.endpoint_identity)),
    );
    let laptop_run = laptop_site.run_until("status=converged").await;
    wait_laptop_revision("rev-1").await;

    // Persistent TCP & UDP Forwards reach host A.
    assert_eq!(ask(fwd_port, b"tcp1").await, b"host-a:tcp1");
    assert_eq!(ask_udp(fwd_addr, b"udp1").await, b"host-a:udp1");

    // 2. Parallel `runewarp connect` calls (unpinned Control directory + local pin ahead of Control)
    //    run cleanly beside persistent TCP & UDP Forwards.
    let unpinned_connect_site = Site::trusting(&laptop, &ca_bundle, &managed_root);
    let override_connect_site = Site::trusting(
        &laptop,
        &ca_bundle,
        &format!(
            "{managed_root}[peers]\nhome = \"{}\"\n",
            host_b.endpoint_identity
        ),
    );
    let (unpinned_out, override_out) = tokio::join!(
        unpinned_connect_site.connect(&["home/game"], b"unpinned-1", &[]),
        override_connect_site.connect(&["home/game"], b"pinned-override", &[]),
    );
    assert!(
        unpinned_out.status.success(),
        "{}",
        String::from_utf8_lossy(&unpinned_out.stderr)
    );
    assert_eq!(unpinned_out.stdout, b"host-a:unpinned-1");
    assert!(
        override_out.status.success(),
        "{}",
        String::from_utf8_lossy(&override_out.stderr)
    );
    assert_eq!(override_out.stdout, b"host-b:pinned-override");

    // 3. Control changes alias `home` to host B. Persistent TCP & UDP Forwards stay pinned to
    //    host A; unpinned `connect` follows Control to host B.
    let tcp_b_before = tcp_b_hits.load(Ordering::SeqCst);
    let udp_b_before = udp_b_hits.load(Ordering::SeqCst);
    control.update_input(
        &laptop.endpoint_identity,
        "rev-2",
        json!({
            "routing":{"policy":"local"},"relays": [&relay_addr],
            "peers": {"home": host_b.endpoint_identity.to_string()},
        }),
    );
    wait_laptop_revision("rev-2").await;

    assert_eq!(ask(fwd_port, b"tcp2").await, b"host-a:tcp2");
    assert_eq!(ask_udp(fwd_addr, b"udp2").await, b"host-a:udp2");
    assert_eq!(tcp_b_hits.load(Ordering::SeqCst), tcp_b_before);
    assert_eq!(udp_b_hits.load(Ordering::SeqCst), udp_b_before);

    let moved_connect = unpinned_connect_site
        .connect(&["home/game"], b"unpinned-2", &[])
        .await;
    assert!(
        moved_connect.status.success(),
        "{}",
        String::from_utf8_lossy(&moved_connect.stderr)
    );
    assert_eq!(moved_connect.stdout, b"host-b:unpinned-2");

    // 4. Pin removal via SIGHUP stops both TCP and UDP Forwards; denied traffic reaches neither
    //    backend even after further Control directory updates.
    let outcome = laptop_run
        .reload(&laptop_site, &laptop_config(None), 0)
        .await;
    assert!(outcome.contains("outcome=applied"), "{outcome}");

    let counts_before_denied = (
        tcp_a_hits.load(Ordering::SeqCst),
        udp_a_hits.load(Ordering::SeqCst),
        tcp_b_hits.load(Ordering::SeqCst),
        udp_b_hits.load(Ordering::SeqCst),
    );
    assert!(ask(fwd_port, b"denied-tcp-1").await.is_empty());
    assert_udp_refused(fwd_addr, b"denied-udp-1").await;

    // Further Control directory updates (to host A, then host B) never wake the unpinned Forward.
    control.update_input(
        &laptop.endpoint_identity,
        "rev-3",
        json!({
            "routing":{"policy":"local"},"relays": [&relay_addr],
            "peers": {"home": host_a.endpoint_identity.to_string()},
        }),
    );
    wait_laptop_revision("rev-3").await;
    assert!(ask(fwd_port, b"denied-tcp-2").await.is_empty());
    assert_udp_refused(fwd_addr, b"denied-udp-2").await;

    control.update_input(
        &laptop.endpoint_identity,
        "rev-4",
        json!({
            "routing":{"policy":"local"},"relays": [&relay_addr],
            "peers": {"home": host_b.endpoint_identity.to_string()},
        }),
    );
    wait_laptop_revision("rev-4").await;
    assert!(ask(fwd_port, b"denied-tcp-3").await.is_empty());
    assert_udp_refused(fwd_addr, b"denied-udp-3").await;

    assert_eq!(
        (
            tcp_a_hits.load(Ordering::SeqCst),
            udp_a_hits.load(Ordering::SeqCst),
            tcp_b_hits.load(Ordering::SeqCst),
            udp_b_hits.load(Ordering::SeqCst),
        ),
        counts_before_denied,
        "denied TCP and UDP traffic must reach neither backend"
    );

    // 5. Process restart without the pin still warns and refuses both TCP and UDP Forwards.
    drop(laptop_run);
    let known_sessions: std::collections::HashSet<String> =
        control.reports().into_iter().map(|r| r.session).collect();
    let restarted = laptop_site.run_until("status=converged").await;
    restarted
        .line("carries nothing until [peers] has its target's name")
        .await;
    {
        let deadline = Instant::now() + STEP;
        loop {
            if control.reports().into_iter().any(|r| {
                r.identity == laptop.endpoint_identity
                    && !known_sessions.contains(&r.session)
                    && r.state["revision"] == json!("rev-4")
                    && r.state.get("services").is_some()
            }) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "restarted laptop daemon did not report rev-4"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    assert!(ask(fwd_port, b"denied-after-restart-tcp").await.is_empty());
    assert_udp_refused(fwd_addr, b"denied-after-restart-udp").await;
    assert_eq!(
        (
            tcp_a_hits.load(Ordering::SeqCst),
            udp_a_hits.load(Ordering::SeqCst),
            tcp_b_hits.load(Ordering::SeqCst),
            udp_b_hits.load(Ordering::SeqCst),
        ),
        counts_before_denied,
        "restarted unpinned daemon must not forward traffic to either backend"
    );

    // 6. Deliberate local rebind in `[peers]` routes both TCP and UDP Forwards to host B.
    let outcome = restarted
        .reload(
            &laptop_site,
            &laptop_config(Some(&host_b.endpoint_identity)),
            0,
        )
        .await;
    assert!(outcome.contains("outcome=applied"), "{outcome}");
    assert_eq!(ask(fwd_port, b"rebound-tcp").await, b"host-b:rebound-tcp");
    assert_eq!(
        ask_udp(fwd_addr, b"rebound-udp").await,
        b"host-b:rebound-udp"
    );

    // 7. Local `allow-peers` restriction on SIGHUP ends affected active Flows while unrelated
    //    traffic survives, and explicit `allow-peers = ["*"]` admits a newly Relay-authorized
    //    caller without host reload.
    let bystander_site = Site::trusting(
        &bystander,
        &relay_cert,
        &format!(
            "{static_root}[peers]\nhost-a = \"{}\"\n",
            host_a.endpoint_identity
        ),
    );
    let mut bystander_flow = bystander_site.spawn_connect(&["host-a/live"], &[]);
    let bystander_in = bystander_flow.stdin.take().unwrap();
    let bystander_out = bystander_flow.stdout.take().unwrap();

    let mut laptop_flow =
        unpinned_connect_site.spawn_connect(&[&format!("{}/live", host_a.endpoint_identity)], &[]);
    let laptop_in = laptop_flow.stdin.take().unwrap();
    let laptop_out = laptop_flow.stdout.take().unwrap();

    // Confirm both active flows are carrying bytes before reload (off the current_thread runtime).
    let exchange = async |mut stdin: std::process::ChildStdin,
                          mut stdout: std::process::ChildStdout,
                          msg: &'static [u8]| {
        timeout(
            STEP,
            tokio::task::spawn_blocking(move || {
                stdin.write_all(msg).unwrap();
                stdin.flush().unwrap();
                let mut buf = [0u8; 64];
                let n = stdout.read(&mut buf).unwrap();
                (stdin, stdout, buf[..n].to_vec())
            }),
        )
        .await
        .expect("interactive flow answered in time")
        .unwrap()
    };
    let (bystander_in, mut bystander_out, reply) =
        exchange(bystander_in, bystander_out, b"b1").await;
    assert_eq!(reply, b"stream-a:b1");

    let (laptop_in, laptop_out, reply) = exchange(laptop_in, laptop_out, b"l1").await;
    assert_eq!(reply, b"stream-a:l1");

    // Reload host A removing `bystander` from `live` (and `game`), keeping `laptop`.
    let outcome = host_a_run
        .reload(&host_a_site, &host_a_config("\"laptop\""), 0)
        .await;
    assert!(outcome.contains("outcome=applied"), "{outcome}");

    // Affected active flow (`bystander`) ends immediately.
    let bystander_ended = tokio::task::spawn_blocking(move || {
        let mut tail = Vec::new();
        let _ = bystander_out.read_to_end(&mut tail);
        drop(bystander_in);
        wait_for(bystander_flow)
    })
    .await
    .unwrap();
    assert!(
        !bystander_ended.status.success(),
        "revoked active flow must fail"
    );

    // Unrelated active flow (`laptop` on `host_a/live`) and persistent Forward (`laptop` -> `host_b`)
    // both survive untouched.
    let (laptop_in, laptop_out, reply) = exchange(laptop_in, laptop_out, b"l2").await;
    assert_eq!(reply, b"stream-a:l2");
    drop((laptop_in, laptop_out));
    let laptop_finished = exited(laptop_flow).await;
    assert!(laptop_finished.status.success());
    assert_eq!(ask(fwd_port, b"still-b").await, b"host-b:still-b");

    // Explicit `allow-peers = ["*"]` on `host_a/open`: newcomer is denied before Relay grant,
    // then admitted after Relay SIGHUP reload without reloading host A.
    let newcomer_site = Site::trusting(
        &newcomer,
        &relay_cert,
        &format!(
            "{static_root}[peers]\nhost-a = \"{}\"\n",
            host_a.endpoint_identity
        ),
    );
    let denied_newcomer = newcomer_site
        .connect(&["host-a/open"], b"before-grant", &[])
        .await;
    assert!(!denied_newcomer.status.success());

    let relay_outcome = relay.reload(&relay_site, &relay_config(true), 0).await;
    assert!(relay_outcome.contains("outcome=applied"), "{relay_outcome}");

    let allowed_newcomer = newcomer_site
        .connect(&["host-a/open"], b"welcome", &[])
        .await;
    assert!(
        allowed_newcomer.status.success(),
        "{}",
        String::from_utf8_lossy(&allowed_newcomer.stderr)
    );
    assert_eq!(allowed_newcomer.stdout, b"open-a:welcome");
}

type AssignedVisit = (
    tokio_rustls::client::TlsStream<TcpStream>,
    tokio_rustls::server::TlsStream<TcpStream>,
);

/// Trust only the expected backend's certificate and exchange application data through the Relay.
async fn assigned_visit(relay: &TestRelay, name: &str, backend: &TcpListener) -> AssignedVisit {
    let certified = generate_simple_self_signed(vec![name.to_owned()]).unwrap();
    let cert = CertificateDer::from(certified.cert);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let client = tokio_rustls::TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));
    let server = tokio_rustls::TlsAcceptor::from(Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert],
                PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()).into(),
            )
            .unwrap(),
    ));
    timeout(STEP, async {
        let tcp = TcpStream::connect(relay.visitor).await.unwrap();
        let (mut visitor, mut target) = tokio::try_join!(
            client.connect(name.to_owned().try_into().unwrap(), tcp),
            async { server.accept(backend.accept().await?.0).await }
        )
        .unwrap();
        target.write_all(b"reply").await.unwrap();
        let mut reply = [0; 5];
        visitor.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
        (visitor, target)
    })
    .await
    .expect("assigned TLS handshake and reply")
}

#[tokio::test]
async fn managed_assigned_sni_tracks_publication_and_local_consent() {
    let home = generate_endpoint_identity().unwrap();
    let relay = start_relay_with_names(
        &[(&home.endpoint_identity, &[&home.endpoint_identity])],
        &[
            "*.example.test",
            "*.preview.example.test",
            "*.sub.preview.example.test",
        ],
    )
    .await;
    let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let material = generate_control_mtls_material("assigned");
    let input = json!({"relays":[address(&relay)],"routing":{"policy":"assignment_only","assignments":[
        {"hostname":"App.Example.Test.","service":"web","certificate_source":"supplied"},
        {"hostname":"*.preview.example.test","service":"api","certificate_source":"supplied"}
    ]}});
    let control = FakeControl::start(&material, &[(&home.private_key_pem, input.clone())]).await;
    let header = format!(
        "control = \"localhost:{}\"\nca-file = \"relay-ca.pem\"\nidentity-key = \"identity.key\"\n",
        control.port
    );
    let config = format!(
        "{header}[[service]]\nname = \"web\"\nbackend = \"tcp://{}\"\nmanaged-hostnames = true\n[[service]]\nname = \"api\"\nbackend = \"tcp://{}\"\nmanaged-hostnames = true\n",
        web.local_addr().unwrap(),
        api.local_addr().unwrap()
    );
    let site = Site::trusting(
        &home,
        &format!("{}{}", relay.certificate_pem, material.ca_cert_pem),
        &config,
    );
    let run = site.run_until("status=converged").await;
    let exact = assigned_visit(&relay, "app.example.test", &web).await;
    let mut child = assigned_visit(&relay, "one.preview.example.test", &api).await;
    let competing = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = format!(
        r#"[[service]]
name = "local"
visitor-hostnames = ["app.example.test", "*.example.test"]
backend = "tcp://{0}"
[[service]]
name = "catch"
visitor-hostnames = ["*"]
backend = "tcp://{0}"
"#,
        competing.local_addr().unwrap()
    );
    let combined = format!("{config}{local}");
    assert!(
        run.reload(&site, &combined, 0)
            .await
            .contains("outcome=applied")
    );
    let mut second = assigned_visit(&relay, "app.example.test", &web).await;
    for name in [
        "preview.example.test",
        "two.sub.preview.example.test",
        "sibling.example.test",
    ] {
        refused_visit(&relay, name).await;
    }

    assert!(
        run.reload(&site, "invalid =", 1)
            .await
            .contains("outcome=rejected")
    );
    still_open(&mut child).await;
    still_open(&mut second).await;
    let mut edited = input.clone();
    edited["routing"]["assignments"][0]["service"] = json!("api");
    control.update_input(&home.endpoint_identity, "edit", edited.clone());
    await_revision(&control, "edit").await;
    closed_visit(exact).await;
    closed_visit(second).await;
    still_open(&mut child).await;
    let redirected = assigned_visit(&relay, "app.example.test", &api).await;

    let mut suspended = edited.clone();
    suspended["routing"]["assignments"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    control.update_input(&home.endpoint_identity, "suspended", suspended);
    await_revision(&control, "suspended").await;
    closed_visit(redirected).await;
    refused_visit(&relay, "app.example.test").await;
    still_open(&mut child).await;

    for (revision, source) in [
        ("acme", "acme"),
        ("provider", "provider"),
        ("missing", "supplied"),
    ] {
        let mut denied = edited.clone();
        let row = &mut denied["routing"]["assignments"][0];
        row["certificate_source"] = json!(source);
        if source == "provider" {
            row["provider_wildcard"] = json!("*.example.test");
        }
        if revision == "missing" {
            row["service"] = json!("absent");
        }
        control.update_input(&home.endpoint_identity, revision, denied);
        await_revision(&control, revision).await;
        refused_visit(&relay, "app.example.test").await;
    }
    control.update_input(
        &home.endpoint_identity,
        "empty",
        json!({"relays":[address(&relay)],"routing":{"policy":"assignment_only","assignments":[]}}),
    );
    await_revision(&control, "empty").await;
    closed_visit(child).await;
    refused_visit(&relay, "app.example.test").await;
    refused_visit(&relay, "one.preview.example.test").await;
    for listener in [&web, &api, &competing] {
        assert!(
            timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err(),
            "unexpected backend contact"
        );
    }
}

async fn await_revision(control: &FakeControl, revision: &str) {
    timeout(STEP, async {
        while !control
            .reports()
            .iter()
            .any(|report| report.state["revision"] == revision)
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("no state report");
}

async fn refused_visit(relay: &TestRelay, name: &str) {
    let mut visitor = TcpStream::connect(relay.visitor).await.unwrap();
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let mut client =
        rustls::ClientConnection::new(Arc::new(config), name.to_owned().try_into().unwrap())
            .unwrap();
    let mut hello = vec![];
    client.write_tls(&mut hello).unwrap();
    visitor.write_all(&hello).await.unwrap();
    let mut alert = [0; 7];
    timeout(STEP, visitor.read_exact(&mut alert))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(alert, [21, 3, 3, 0, 2, 2, 112], "{name}");
}

async fn still_open(
    (visitor, backend): &mut (
        impl tokio::io::AsyncWrite + Unpin,
        impl tokio::io::AsyncRead + Unpin,
    ),
) {
    visitor.write_all(b"a").await.unwrap();
    assert_eq!(
        timeout(STEP, backend.read_u8()).await.unwrap().unwrap(),
        b'a'
    );
}

async fn closed_visit((visitor, backend): AssignedVisit) {
    async fn closed(mut stream: impl tokio::io::AsyncRead + Unpin) {
        let error = timeout(STEP, stream.read_u8())
            .await
            .expect("stream remained open")
            .unwrap_err();
        assert!(
            matches!(
                error.kind(),
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
            ),
            "{error}"
        );
    }
    closed(backend).await;
    closed(visitor).await;
}

#[tokio::test]
async fn managed_assigned_sni_needs_fresh_publication_after_offline_opt_out_or_removal() {
    let home = generate_endpoint_identity().unwrap();
    let relay = start_relay_with_names(
        &[(&home.endpoint_identity, &[&home.endpoint_identity])],
        &["*.example.test"],
    )
    .await;
    let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let private = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = free_port();
    let material = generate_control_mtls_material("offline");
    let input = json!({"relays":[address(&relay)],"routing":{"policy":"assignment_only","assignments":[
        {"hostname":"app.example.test","service":"web","certificate_source":"supplied"},
        {"hostname":"api.example.test","service":"api","certificate_source":"supplied"}
    ]}});
    let control = FakeControl::start(&material, &[(&home.private_key_pem, input)]).await;
    let base = format!(
        r#"control = "localhost:{}"
ca-file = "relay-ca.pem"
identity-key = "identity.key"
[[forward]]
listen = "tcp://127.0.0.1:{port}"
target = "{}/private"
[[service]]
name = "private"
backend = "tcp://{}"
allow-peers = ["*"]
[[service]]
name = "web"
backend = "tcp://{}"
allow-peers = ["*"]
"#,
        control.port,
        home.endpoint_identity,
        private.local_addr().unwrap(),
        web.local_addr().unwrap()
    );
    let api_service = format!(
        "[[service]]\nname = \"api\"\nbackend = \"tcp://{}\"\nmanaged-hostnames = true\n",
        api.local_addr().unwrap()
    );
    let config = format!("{base}managed-hostnames = true\n{api_service}");
    let site = Site::trusting(
        &home,
        &format!("{}{}", relay.certificate_pem, material.ca_cert_pem),
        &config,
    );
    let run = site.run_until("status=converged").await;
    let exact = assigned_visit(&relay, "app.example.test", &web).await;
    let mut other = assigned_visit(&relay, "api.example.test", &api).await;
    let mut caller = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    caller.write_all(b"p").await.unwrap();
    let (mut target, _) = timeout(STEP, private.accept()).await.unwrap().unwrap();
    assert_eq!(
        timeout(STEP, target.read_u8()).await.unwrap().unwrap(),
        b'p'
    );
    let mut peer = (caller, target);

    let opted_out = format!("{base}{api_service}");
    assert!(
        run.reload(&site, &opted_out, 0)
            .await
            .contains("outcome=applied")
    );
    closed_visit(exact).await;
    assert!(
        run.reload(&site, &config, 1)
            .await
            .contains("outcome=applied")
    );
    refused_visit(&relay, "app.example.test").await;
    still_open(&mut other).await;
    control.disconnect_all();
    run.line("managed session reconnecting").await;
    timeout(STEP, async {
        while control
            .reports()
            .iter()
            .map(|r| r.session.clone())
            .collect::<std::collections::HashSet<_>>()
            .len()
            < 2
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let mut restored = assigned_visit(&relay, "app.example.test", &web).await;
    still_open(&mut other).await;
    control.disconnect_all();
    drop(control);
    run.nth_line("managed session reconnecting", 1).await;
    still_open(&mut restored).await;
    assert!(
        run.reload(&site, &opted_out, 2)
            .await
            .contains("outcome=applied")
    );
    closed_visit(restored).await;
    refused_visit(&relay, "app.example.test").await;
    still_open(&mut other).await;
    assert!(
        run.reload(&site, &base, 3)
            .await
            .contains("outcome=applied")
    );
    closed_visit(other).await;
    assert!(
        run.reload(&site, &config, 4)
            .await
            .contains("outcome=applied")
    );
    still_open(&mut peer).await;
    refused_visit(&relay, "app.example.test").await;
    refused_visit(&relay, "api.example.test").await;
}

fn generate_san_cert_pem(sans: &[&str]) -> (String, String, Vec<u8>) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params =
        rcgen::CertificateParams::new(sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
            .unwrap();
    params.is_ca = rcgen::IsCa::NoCa;
    let cert = params.self_signed(&key).unwrap();
    let der = cert.der().to_vec();
    (cert.pem(), key.serialize_pem(), der)
}

async fn terminated_visit(
    relay: &TestRelay,
    sni: &str,
    expected_cert_der: &[u8],
    backend: &TcpListener,
) -> (
    tokio_rustls::client::TlsStream<TcpStream>,
    TcpStream,
    Vec<u8>,
) {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(
            expected_cert_der.to_vec(),
        ))
        .unwrap();
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect(relay.visitor).await.unwrap();
    let server_name = rustls::pki_types::ServerName::try_from(sni.to_owned()).unwrap();
    let (tls_res, backend_res) = tokio::join!(
        timeout(STEP, connector.connect(server_name, tcp)),
        timeout(STEP, backend.accept()),
    );
    let mut visitor = tls_res.expect("TLS handshake timed out").unwrap();
    let (mut backend_stream, _) = backend_res.expect("backend accept timed out").unwrap();
    let peer_der = visitor
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .expect("server must present a certificate")
        .as_ref()
        .to_vec();
    assert_eq!(peer_der.as_slice(), expected_cert_der);
    visitor.write_all(b"hi").await.unwrap();
    let mut buf = [0u8; 2];
    timeout(STEP, backend_stream.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"hi");
    (visitor, backend_stream, peer_der)
}

#[tokio::test]
async fn managed_assigned_sni_terminates_with_supplied_certificates_and_preserves_last_valid() {
    let home = generate_endpoint_identity().unwrap();
    let relay = start_relay_with_names(
        &[(&home.endpoint_identity, &[&home.endpoint_identity])],
        &[
            "*.example.test",
            "*.preview.example.test",
            "*.bad.example.test",
        ],
    )
    .await;
    let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wild = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let badwild = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pass = TcpListener::bind("127.0.0.1:0").await.unwrap();

    let (web_v1_cert, web_v1_key, web_v1_der) = generate_san_cert_pem(&["app.example.test"]);
    let (wild_cert, wild_key, wild_der) = generate_san_cert_pem(&["*.preview.example.test"]);
    let (badwild_cert, badwild_key, _) = generate_san_cert_pem(&["one.bad.example.test"]);
    let (pass_cert, pass_key, pass_der) = generate_san_cert_pem(&["pass.example.test"]);

    let material = generate_control_mtls_material("supplied-tls");
    let input = json!({"relays":[address(&relay)],"routing":{"policy":"assignment_only","assignments":[
        {"hostname":"app.example.test","service":"web","certificate_source":"supplied"},
        {"hostname":"missing-san.example.test","service":"web","certificate_source":"supplied"},
        {"hostname":"*.preview.example.test","service":"wild","certificate_source":"supplied"},
        {"hostname":"*.bad.example.test","service":"badwild","certificate_source":"supplied"},
        {"hostname":"pass.example.test","service":"pass","certificate_source":"supplied"},
        {"hostname":"acme.example.test","service":"web","certificate_source":"acme"},
        {"hostname":"prov.example.test","service":"web","certificate_source":"provider","provider_wildcard":"*.example.test"}
    ]}});
    let control = FakeControl::start(&material, &[(&home.private_key_pem, input.clone())]).await;
    let config = format!(
        r#"control = "localhost:{}"
ca-file = "relay-ca.pem"
identity-key = "identity.key"
[[service]]
name = "web"
managed-hostnames = true
backend = "tcp://{}"
visitor-tls = "terminate"
cert-file = "web.crt"
key-file = "web.key"
[[service]]
name = "wild"
managed-hostnames = true
backend = "tcp://{}"
visitor-tls = "terminate"
cert-file = "wild.crt"
key-file = "wild.key"
[[service]]
name = "badwild"
managed-hostnames = true
backend = "tcp://{}"
visitor-tls = "terminate"
cert-file = "badwild.crt"
key-file = "badwild.key"
[[service]]
name = "pass"
managed-hostnames = true
backend = "tcp://{}"
"#,
        control.port,
        web.local_addr().unwrap(),
        wild.local_addr().unwrap(),
        badwild.local_addr().unwrap(),
        pass.local_addr().unwrap()
    );
    let site = Site::trusting(
        &home,
        &format!("{}{}", relay.certificate_pem, material.ca_cert_pem),
        &config,
    );
    std::fs::write(site.directory.path().join("web.crt"), &web_v1_cert).unwrap();
    std::fs::write(site.directory.path().join("web.key"), &web_v1_key).unwrap();
    std::fs::write(site.directory.path().join("wild.crt"), &wild_cert).unwrap();
    std::fs::write(site.directory.path().join("wild.key"), &wild_key).unwrap();
    std::fs::write(site.directory.path().join("badwild.crt"), &badwild_cert).unwrap();
    std::fs::write(site.directory.path().join("badwild.key"), &badwild_key).unwrap();

    let run = site.run_until("status=converged").await;

    // Exact Terminate assignment serves supplied web.crt v1 and delivers plaintext to web backend.
    let (web_v, web_b, _) = terminated_visit(&relay, "app.example.test", &web_v1_der, &web).await;
    let mut active_exact = (web_v, web_b);

    // Wildcard Terminate assignment serves supplied wild.crt for distinct one-label children.
    let (wild_v, wild_b, _) =
        terminated_visit(&relay, "one.preview.example.test", &wild_der, &wild).await;
    let mut active_wild = (wild_v, wild_b);
    let _ = terminated_visit(&relay, "two.preview.example.test", &wild_der, &wild).await;

    // Passthrough assignment leaves TLS to the Local backend.
    let pass_server_config = {
        let cert_der = rustls::pki_types::CertificateDer::from(pass_der.clone());
        let key_der =
            rustls::pki_types::PrivateKeyDer::from(rustls::pki_types::PrivatePkcs8KeyDer::from(
                rustls::pki_types::pem::PemObject::from_pem_slice(pass_key.as_bytes())
                    .map(|k: rustls::pki_types::PrivateKeyDer<'_>| k.secret_der().to_vec())
                    .unwrap(),
            ));
        Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .unwrap(),
        )
    };
    let pass_acceptor = tokio_rustls::TlsAcceptor::from(pass_server_config);
    let pass_backend_task = tokio::spawn(async move {
        let (tcp, _) = timeout(STEP, pass.accept()).await.unwrap().unwrap();
        let mut tls = timeout(STEP, pass_acceptor.accept(tcp))
            .await
            .unwrap()
            .unwrap();
        let mut buf = [0u8; 4];
        timeout(STEP, tls.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"pass");
    });
    let mut pass_roots = rustls::RootCertStore::empty();
    pass_roots
        .add(rustls::pki_types::CertificateDer::from(pass_der.clone()))
        .unwrap();
    let pass_connector = tokio_rustls::TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(pass_roots)
            .with_no_client_auth(),
    ));
    let pass_tcp = TcpStream::connect(relay.visitor).await.unwrap();
    let mut pass_tls = timeout(
        STEP,
        pass_connector.connect(
            rustls::pki_types::ServerName::try_from("pass.example.test".to_owned()).unwrap(),
            pass_tcp,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let _ = pass_cert;
    pass_tls.write_all(b"pass").await.unwrap();
    pass_backend_task.await.unwrap();

    // SAN mismatches, non-identical wildcard SAN, ACME and provider are rejected without
    // substituting another certificate source or contacting the backend.
    for refused in [
        "missing-san.example.test",
        "one.bad.example.test",
        "acme.example.test",
        "prov.example.test",
        "preview.example.test",
        "a.b.preview.example.test",
    ] {
        refused_visit(&relay, refused).await;
    }
    assert!(
        timeout(Duration::from_millis(50), badwild.accept())
            .await
            .is_err(),
        "badwild backend must not be contacted"
    );

    // Mismatched key replacement on SIGHUP is rejected and preserves web.crt v1.
    std::fs::write(site.directory.path().join("web.key"), &wild_key).unwrap();
    assert!(
        run.reload(&site, &config, 0)
            .await
            .contains("outcome=rejected")
    );
    still_open(&mut active_exact).await;
    still_open(&mut active_wild).await;
    let _ = terminated_visit(&relay, "app.example.test", &web_v1_der, &web).await;
    let _ = terminated_visit(&relay, "three.preview.example.test", &wild_der, &wild).await;

    // SAN-mismatched valid keypair replacement on SIGHUP is rejected and preserves web.crt v1.
    let (wrong_cert, wrong_key, _) = generate_san_cert_pem(&["wrong.example.test"]);
    std::fs::write(site.directory.path().join("web.crt"), &wrong_cert).unwrap();
    std::fs::write(site.directory.path().join("web.key"), &wrong_key).unwrap();
    assert!(
        run.reload(&site, &config, 1)
            .await
            .contains("outcome=rejected")
    );
    still_open(&mut active_exact).await;
    still_open(&mut active_wild).await;
    let _ = terminated_visit(&relay, "app.example.test", &web_v1_der, &web).await;
    let _ = terminated_visit(&relay, "four.preview.example.test", &wild_der, &wild).await;

    // Valid certificate rotation swaps in web.crt v2 for new handshakes while keeping active ones.
    let (web_v2_cert, web_v2_key, web_v2_der) = generate_san_cert_pem(&["app.example.test"]);
    assert_ne!(web_v1_der, web_v2_der);
    std::fs::write(site.directory.path().join("web.crt"), &web_v2_cert).unwrap();
    std::fs::write(site.directory.path().join("web.key"), &web_v2_key).unwrap();
    assert!(
        run.reload(&site, &config, 2)
            .await
            .contains("outcome=applied")
    );
    still_open(&mut active_exact).await;
    still_open(&mut active_wild).await;
    let _ = terminated_visit(&relay, "app.example.test", &web_v2_der, &web).await;

    // Withdrawing app.example.test closes the active terminated stream without disturbing wild.
    let mut withdrawn = input.clone();
    withdrawn["routing"]["assignments"]
        .as_array_mut()
        .unwrap()
        .retain(|row| row["hostname"] != "app.example.test");
    control.update_input(&home.endpoint_identity, "withdraw-app", withdrawn);
    await_revision(&control, "withdraw-app").await;
    let (_, mut active_exact_backend) = active_exact;
    let err = timeout(STEP, active_exact_backend.read_u8())
        .await
        .expect("terminated backend stream must close on withdrawal")
        .unwrap_err();
    assert!(
        matches!(
            err.kind(),
            std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
        ),
        "{err}"
    );
    refused_visit(&relay, "app.example.test").await;
    still_open(&mut active_wild).await;
}
