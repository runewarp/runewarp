//! `runewarp run` and `runewarp connect` processes reaching each other's Services through a
//! Relay on loopback.
#![cfg(unix)]

mod common;

use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener as StdTcpListener};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{GeneratedEndpointIdentity, generate_endpoint_identity};
use rcgen::generate_simple_self_signed;
use runewarp::{
    EndpointIdentity, Relay, RelayAdmission, RelayAuthorization, RelayBindConfig, RelayHostname,
    RelayTunnelConfig, make_relay_tunnel_h3_config,
};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const STEP: Duration = Duration::from_secs(10);

/// An in-process Static Relay for `localhost`.
struct TestRelay {
    port: u16,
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
    let certified = generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let certificate_pem = certified.cert.pem();
    let hostname = RelayHostname::try_from("localhost").unwrap();
    let policies: Vec<_> = tunnels
        .iter()
        .map(|(host, callers)| {
            let tunnel = RelayTunnelConfig {
                id: None,
                public_hostnames: Vec::new(),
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
        metrics_bind_addrs: Vec::new(),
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
    })
    .await
    .unwrap();
    TestRelay {
        port: relay.tunnel_addr().unwrap().port(),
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
        let directory = tempfile::tempdir().unwrap();
        let path = |name: &str| directory.path().join(name);
        std::fs::write(path("relay-ca.pem"), &relay.certificate_pem).unwrap();
        std::fs::write(path("identity.key"), &key.private_key_pem).unwrap();
        restrict(&path("identity.key"));
        std::fs::write(path("config.toml"), site_config(relay, rest)).unwrap();
        Self { directory }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_runewarp"));
        command
            .current_dir(self.directory.path())
            .env_remove("RUNEWARP_SERVICES")
            .env_remove("RUNEWARP_FORWARDS")
            .env_remove("RUNEWARP_PEERS")
            .args(args);
        command
    }

    /// `runewarp run`, once it is ready.
    async fn run(&self) -> RunProcess {
        let mut child = self
            .command(&["run", "--config", "config.toml"])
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
        process.line("endpoint ready").await;
        process
    }

    /// `runewarp connect` with `stdin`, and everything it wrote.
    async fn connect(&self, args: &[&str], stdin: &[u8], env: &[(&str, &str)]) -> Output {
        let mut command = self.command(&["connect", "--config", "config.toml"]);
        command
            .args(args)
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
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
        let status = Command::new("kill")
            .args(["-HUP", &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
        self.nth_line("endpoint config reload", nth).await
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
        let (home, laptop) = (
            generate_endpoint_identity().unwrap(),
            generate_endpoint_identity().unwrap(),
        );
        let relay = start_relay(&[
            (&home.endpoint_identity, &[&laptop.endpoint_identity]),
            (&laptop.endpoint_identity, &[]),
        ])
        .await;
        let backend = echo_backend().await;
        let home_site = Site::new(
            &home,
            &relay,
            &format!(
                "[[service]]\nname = \"echo\"\nbackend = \"tcp://{backend}\"\nallow-peers = [\"laptop\"]\n\n[peers]\nlaptop = \"{}\"\n",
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
        "metrics-listeners = [\"{held}\"]\n\n[[service]]\nvisitor-hostnames = [\"*\"]\nbackend = \"tcp://127.0.0.1:1\"\n\n[[forward]]\nlisten = \"tcp://{held}\"\ntarget = \"home/echo\"\n"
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
    for (args, reason) in [
        (&["home/missing"][..], "the peer refused the Service"),
        (&["nobody/echo"], "`nobody` is not in [peers]"),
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
    laptop.line("endpoint Forward: tcp://127.0.0.1").await;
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
    let mut flow = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    flow.write_all(request).await.unwrap();
    flow.shutdown().await.unwrap();
    let mut answer = Vec::new();
    timeout(STEP, flow.read_to_end(&mut answer))
        .await
        .expect("answered")
        .unwrap();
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
        stderr.contains("which is not a loopback address"),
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
