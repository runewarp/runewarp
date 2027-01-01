//! An Endpoint process reloads `config.toml` on a real SIGHUP.
#![cfg(unix)]

#[allow(dead_code)]
#[path = "certificate_support/ca.rs"]
mod ca;
mod common;

use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::generate_endpoint_identity;
use rcgen::generate_simple_self_signed;
use runewarp::{
    PublicHostname, Relay, RelayAdmission, RelayAuthorization, RelayBindConfig, RelayHostname,
    RelayTunnelConfig, generate_self_signed_relay_certificate, make_relay_tunnel_h3_config,
};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const PUBLIC_HOSTNAMES: [&str; 3] = [
    "app.example.test",
    "new.example.test",
    "secure.example.test",
];

/// An in-process Static Relay for `localhost` that routes every Public hostname to one
/// Endpoint identity.
struct TestRelay {
    visitor_addr: SocketAddr,
    tunnel_port: u16,
    certificate_pem: String,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Drop for TestRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_relay(identity: &runewarp::EndpointIdentity) -> TestRelay {
    let certified = generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let certificate_pem = certified.cert.pem();
    let hostname = RelayHostname::try_from("localhost").unwrap();
    let authorization = RelayAuthorization::from_static_tunnels(
        &hostname,
        &[RelayTunnelConfig {
            id: None,
            public_hostnames: PUBLIC_HOSTNAMES
                .iter()
                .map(|name| PublicHostname::try_from(*name).unwrap().into())
                .collect(),
            authorized_endpoint_identities: vec![identity.clone()],
            http_redirect: false,
            visitor_networks: None,
        }],
    )
    .unwrap();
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
        transport_keys: runewarp::RelayTransportKeys::generate(),
    })
    .await
    .unwrap();
    TestRelay {
        visitor_addr: relay.visitor_addr().unwrap(),
        tunnel_port: relay.tunnel_addr().unwrap().port(),
        certificate_pem,
        task: tokio::spawn(relay.run()),
    }
}

/// A `runewarp run` child process and the stderr lines it has written so far.
struct EndpointProcess {
    child: Child,
    lines: Arc<Mutex<Vec<String>>>,
    directory: tempfile::TempDir,
    tunnel_port: u16,
}

impl EndpointProcess {
    async fn start(services: &str) -> (Self, TestRelay) {
        let identity = generate_endpoint_identity().unwrap();
        let relay = start_relay(&identity.endpoint_identity).await;
        let process = Self::launch(&identity, &[&relay], &[&relay], services).await;
        (process, relay)
    }

    /// Start `runewarp run` dialing `relays` and trusting each of `trusted`, and wait until it
    /// is ready. `tunnel_port` is the first dialed Relay's.
    async fn launch(
        identity: &common::GeneratedEndpointIdentity,
        relays: &[&TestRelay],
        trusted: &[&TestRelay],
        services: &str,
    ) -> Self {
        let ports: Vec<_> = relays.iter().map(|relay| relay.tunnel_port).collect();
        let trust = trusted
            .iter()
            .map(|relay| relay.certificate_pem.as_str())
            .collect::<String>();
        let process = Self::spawn(
            identity,
            ports[0],
            &trust,
            &relays_config_toml(&ports, services),
        );
        process.line("endpoint ready", 0).await;
        process
    }

    fn spawn(
        identity: &common::GeneratedEndpointIdentity,
        tunnel_port: u16,
        trust: &str,
        config: &str,
    ) -> Self {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("relay-ca.pem"), trust).unwrap();
        std::fs::write(
            directory.path().join("identity.key"),
            &identity.private_key_pem,
        )
        .unwrap();
        restrict(&directory.path().join("identity.key"));
        std::fs::write(directory.path().join("config.toml"), config).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_runewarp"))
            .current_dir(directory.path())
            .args(["run", "--config", "config.toml"])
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
        Self {
            child,
            lines,
            directory,
            tunnel_port,
        }
    }

    /// How many lines contain `needle` so far.
    fn count(&self, needle: &str) -> usize {
        self.lines
            .lock()
            .unwrap()
            .iter()
            .filter(|line| line.contains(needle))
            .count()
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    /// Wait for the first line containing `needle`, after `skip` earlier matches.
    async fn line(&self, needle: &str, skip: usize) -> String {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(line) = self
                .lines
                .lock()
                .unwrap()
                .iter()
                .filter(|line| line.contains(needle))
                .nth(skip)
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

    /// Write `config.toml`, send SIGHUP, and return the outcome line of the `nth` reload.
    async fn reload(&self, config_toml: &str, nth: usize) -> String {
        std::fs::write(self.path("config.toml"), config_toml).unwrap();
        self.signal(nth).await
    }

    async fn signal(&self, nth: usize) -> String {
        let status = Command::new("kill")
            .args(["-HUP", &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
        self.line("endpoint config reload", nth).await
    }

    async fn reload_services(&self, services: &str, nth: usize) -> String {
        self.reload(&config_toml(self.tunnel_port, services), nth)
            .await
    }
}

impl Drop for EndpointProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn config_toml(tunnel_port: u16, services: &str) -> String {
    relays_config_toml(&[tunnel_port], services)
}

fn relays_config_toml(tunnel_ports: &[u16], services: &str) -> String {
    let relays = tunnel_ports
        .iter()
        .map(|port| format!("\"localhost:{port}\""))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        r#"
relays = [{relays}]
ca-file = "relay-ca.pem"
identity-key = "identity.key"
{services}
"#
    )
}

fn restrict(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn passthrough(hostname: &str, backend: SocketAddr) -> String {
    let name = hostname.split('.').next().unwrap_or("app");
    format!(
        "[[service]]\nname = \"{name}\"\nvisitor-hostnames = [\"{hostname}\"]\nbackend = \"tcp://{backend}\"\n"
    )
}

fn localhost() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

/// A self-signed backend certificate for every Public hostname, and a TLS acceptor serving it.
fn backend_tls() -> (CertificateDer<'static>, TlsAcceptor) {
    let certified = generate_simple_self_signed(
        PUBLIC_HOSTNAMES
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let certificate = CertificateDer::from(certified.cert);
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let acceptor = TlsAcceptor::from(Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], key)
            .unwrap(),
    ));
    (certificate, acceptor)
}

/// A backend that answers each read with `tag` and the bytes read, over TLS with `tls` and
/// plain TCP without.
async fn spawn_tagged_backend(tag: u8, tls: Option<TlsAcceptor>) -> SocketAddr {
    let listener = TcpListener::bind(localhost()).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let tls = tls.clone();
            tokio::spawn(async move {
                match tls {
                    Some(acceptor) => {
                        if let Ok(stream) = acceptor.accept(stream).await {
                            answer(stream, tag).await;
                        }
                    }
                    None => answer(stream, tag).await,
                }
            });
        }
    });
    address
}

async fn answer(mut stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin, tag: u8) {
    let mut buffer = [0_u8; 64];
    while let Ok(read @ 1..) = stream.read(&mut buffer).await {
        let mut reply = vec![tag];
        reply.extend_from_slice(&buffer[..read]);
        if stream.write_all(&reply).await.is_err() {
            return;
        }
    }
}

/// One TLS connection to `name` through the Relay that exchanges data, trusting `trusted`.
async fn try_visitor(
    relay: &TestRelay,
    trusted: &CertificateDer<'static>,
    name: &str,
) -> Option<TlsStream<TcpStream>> {
    let mut roots = RootCertStore::empty();
    roots.add(trusted.clone()).unwrap();
    let connector = TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));
    let stream = TcpStream::connect(relay.visitor_addr).await.unwrap();
    let server_name = ServerName::try_from(name.to_owned()).unwrap();
    let mut stream = timeout(
        Duration::from_secs(2),
        connector.connect(server_name, stream),
    )
    .await
    .ok()?
    .ok()?;
    exchange(&mut stream, b"hi").await.ok()?;
    Some(stream)
}

/// A Visitor stream to `name`, retried until it reaches a backend.
async fn visitor(
    relay: &TestRelay,
    trusted: &CertificateDer<'static>,
    name: &str,
) -> TlsStream<TcpStream> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(stream) = try_visitor(relay, trusted, name).await {
            return stream;
        }
        assert!(Instant::now() < deadline, "{name} never routed");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Send `message` and return the tag of the backend that answered.
async fn exchange(stream: &mut TlsStream<TcpStream>, message: &[u8]) -> std::io::Result<u8> {
    timeout(Duration::from_secs(2), async {
        stream.write_all(message).await?;
        let mut reply = vec![0_u8; message.len() + 1];
        stream.read_exact(&mut reply).await?;
        assert_eq!(&reply[1..], message);
        Ok(reply[0])
    })
    .await
    .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
}

fn field(line: &str, name: &str) -> String {
    line.split_whitespace()
        .find_map(|part| part.strip_prefix(&format!("{name}=")))
        .unwrap_or_else(|| panic!("{name} missing from {line}"))
        .trim_end_matches(':')
        .to_owned()
}

#[tokio::test]
async fn a_sighup_applies_service_edits_while_held_streams_keep_their_backend() {
    // Both backends serve the same leaf, so one trust anchor reaches either.
    let (certificate, acceptor) = backend_tls();
    let old_backend = spawn_tagged_backend(b'A', Some(acceptor.clone())).await;
    let new_backend = spawn_tagged_backend(b'B', Some(acceptor)).await;
    let (endpoint, relay) =
        EndpointProcess::start(&passthrough("app.example.test", old_backend)).await;
    let mut held = visitor(&relay, &certificate, "app.example.test").await;
    assert_eq!(exchange(&mut held, b"before").await.unwrap(), b'A');

    // Move app to the new backend and add a Service.
    let applied = endpoint
        .reload_services(
            &format!(
                "{}{}",
                passthrough("app.example.test", new_backend),
                passthrough("new.example.test", old_backend)
            ),
            0,
        )
        .await;
    assert_eq!(field(&applied, "outcome"), "applied", "{applied}");
    assert_eq!(field(&applied, "services-added"), "1", "{applied}");
    assert_eq!(field(&applied, "services-changed"), "1", "{applied}");
    assert_eq!(
        exchange(&mut held, b"still old").await.unwrap(),
        b'A',
        "the held stream stays on the backend it started with"
    );
    let mut moved = visitor(&relay, &certificate, "app.example.test").await;
    assert_eq!(exchange(&mut moved, b"moved").await.unwrap(), b'B');
    let mut added = visitor(&relay, &certificate, "new.example.test").await;
    assert_eq!(exchange(&mut added, b"added").await.unwrap(), b'A');

    // Remove the added hostname: new streams are refused, the existing one finishes.
    let applied = endpoint
        .reload_services(&passthrough("app.example.test", new_backend), 1)
        .await;
    assert_eq!(field(&applied, "services-removed"), "1", "{applied}");
    assert!(
        try_visitor(&relay, &certificate, "new.example.test")
            .await
            .is_none(),
        "a removed hostname refuses new streams"
    );
    assert_eq!(exchange(&mut added, b"finishing").await.unwrap(), b'A');

    // An invalid edit is rejected and the old config keeps serving.
    let rejected = endpoint.reload("relays = [", 2).await;
    assert_eq!(field(&rejected, "outcome"), "rejected", "{rejected}");
    let mut kept = visitor(&relay, &certificate, "app.example.test").await;
    assert_eq!(exchange(&mut kept, b"kept").await.unwrap(), b'B');
    assert_eq!(exchange(&mut held, b"held").await.unwrap(), b'A');

    // The same file again changes nothing.
    let unchanged = endpoint
        .reload_services(&passthrough("app.example.test", new_backend), 3)
        .await;
    assert_eq!(field(&unchanged, "outcome"), "unchanged", "{unchanged}");
}

/// Write a fresh self-signed pair for `secure.example.test` to `name.crt`/`name.key` and return
/// its leaf.
fn issue_service_certificate(endpoint: &EndpointProcess, name: &str) -> CertificateDer<'static> {
    let staged = tempfile::tempdir().unwrap();
    let (cert, key) = (staged.path().join("c"), staged.path().join("k"));
    generate_self_signed_relay_certificate(
        &cert,
        &key,
        &RelayHostname::try_from("secure.example.test").unwrap(),
    )
    .unwrap();
    std::fs::copy(&cert, endpoint.path(&format!("{name}.crt"))).unwrap();
    std::fs::copy(&key, endpoint.path(&format!("{name}.key"))).unwrap();
    restrict(&endpoint.path(&format!("{name}.key")));
    CertificateDer::from_pem_file(cert).unwrap()
}

fn terminate(backend: SocketAddr, name: &str) -> String {
    format!(
        "[[service]]\nname = \"secure\"\nvisitor-hostnames = [\"secure.example.test\"]\nbackend = \"tcp://{backend}\"\nvisitor-tls = \"terminate\"\ncert-file = \"{name}.crt\"\nkey-file = \"{name}.key\"\n"
    )
}

#[tokio::test]
async fn a_sighup_replaces_terminate_mode_certificates_for_new_streams() {
    let backend = spawn_tagged_backend(b'T', None).await;
    // Start with a passthrough Service, then issue the certificate in the Endpoint directory.
    let (endpoint, relay) = EndpointProcess::start(&passthrough("app.example.test", backend)).await;
    let original = issue_service_certificate(&endpoint, "secure");
    let applied = endpoint
        .reload_services(&terminate(backend, "secure"), 0)
        .await;
    assert_eq!(field(&applied, "outcome"), "applied", "{applied}");
    let mut held = visitor(&relay, &original, "secure.example.test").await;

    // New contents at the same path.
    let renewed = issue_service_certificate(&endpoint, "secure");
    assert!(
        try_visitor(&relay, &renewed, "secure.example.test")
            .await
            .is_none(),
        "not served before the reload"
    );
    let applied = endpoint
        .reload_services(&terminate(backend, "secure"), 1)
        .await;
    assert_eq!(field(&applied, "certificates-replaced"), "1", "{applied}");
    let mut renewed_stream = visitor(&relay, &renewed, "secure.example.test").await;
    assert_eq!(exchange(&mut renewed_stream, b"new").await.unwrap(), b'T');
    assert!(
        try_visitor(&relay, &original, "secure.example.test")
            .await
            .is_none()
    );
    assert_eq!(
        exchange(&mut held, b"still here").await.unwrap(),
        b'T',
        "the held stream keeps its TLS session"
    );

    // A changed path.
    let moved = issue_service_certificate(&endpoint, "next");
    let applied = endpoint
        .reload_services(&terminate(backend, "next"), 2)
        .await;
    assert_eq!(field(&applied, "certificates-replaced"), "1", "{applied}");
    visitor(&relay, &moved, "secure.example.test").await;
    assert!(
        try_visitor(&relay, &renewed, "secure.example.test")
            .await
            .is_none()
    );

    // A certificate that does not cover the hostname rejects the reload; the old one serves.
    let staged = tempfile::tempdir().unwrap();
    generate_self_signed_relay_certificate(
        &staged.path().join("c"),
        &staged.path().join("k"),
        &RelayHostname::try_from("other.example.test").unwrap(),
    )
    .unwrap();
    std::fs::copy(staged.path().join("c"), endpoint.path("next.crt")).unwrap();
    std::fs::copy(staged.path().join("k"), endpoint.path("next.key")).unwrap();
    let rejected = endpoint
        .reload_services(&terminate(backend, "next"), 3)
        .await;
    assert_eq!(field(&rejected, "outcome"), "rejected", "{rejected}");
    visitor(&relay, &moved, "secure.example.test").await;
}

#[tokio::test]
async fn a_sighup_dials_added_relays_and_withdraws_removed_ones() {
    let (certificate, acceptor) = backend_tls();
    let backend = spawn_tagged_backend(b'A', Some(acceptor)).await;
    let identity = generate_endpoint_identity().unwrap();
    let kept = start_relay(&identity.endpoint_identity).await;
    let removed = start_relay(&identity.endpoint_identity).await;
    let added = start_relay(&identity.endpoint_identity).await;
    let app = passthrough("app.example.test", backend);
    let endpoint = EndpointProcess::launch(
        &identity,
        &[&kept, &removed],
        &[&kept, &removed, &added],
        &app,
    )
    .await;
    let connected = |relay: &TestRelay| {
        format!(
            "endpoint tunnel connection connected: relay-address=localhost:{}",
            relay.tunnel_port
        )
    };
    let withdrawn = format!(
        "endpoint tunnel withdrawal confirmed: relay-address=localhost:{}",
        removed.tunnel_port
    );
    endpoint.line(&connected(&kept), 0).await;
    endpoint.line(&connected(&removed), 0).await;
    let mut on_kept = visitor(&kept, &certificate, "app.example.test").await;
    let mut on_removed = visitor(&removed, &certificate, "app.example.test").await;

    let applied = endpoint
        .reload(
            &relays_config_toml(&[added.tunnel_port, kept.tunnel_port], &app),
            0,
        )
        .await;
    assert_eq!(field(&applied, "outcome"), "applied", "{applied}");
    assert_eq!(field(&applied, "relays-added"), "1", "{applied}");
    assert_eq!(field(&applied, "relays-removed"), "1", "{applied}");
    assert_eq!(field(&applied, "services-added"), "0", "{applied}");

    // The added Relay gets a Tunnel connection and routes Visitors.
    endpoint.line(&connected(&added), 0).await;
    let mut on_added = visitor(&added, &certificate, "app.example.test").await;
    assert_eq!(exchange(&mut on_added, b"added").await.unwrap(), b'A');

    // The removed Relay places no new Visitors, while the one it already placed finishes.
    assert!(
        try_visitor(&removed, &certificate, "app.example.test")
            .await
            .is_none(),
        "a withdrawn connection takes no new Visitors"
    );
    assert_eq!(exchange(&mut on_removed, b"finishing").await.unwrap(), b'A');
    assert_eq!(
        endpoint.count(&withdrawn),
        0,
        "the Visitor holds the drain open"
    );
    drop(on_removed);
    endpoint.line(&withdrawn, 0).await;

    // The kept Relay's connection never dropped.
    assert_eq!(exchange(&mut on_kept, b"kept").await.unwrap(), b'A');
    assert_eq!(endpoint.count(&connected(&kept)), 1);
    assert_eq!(endpoint.count(&connected(&removed)), 1, "no reconnect");
}

/// `[acme]` with the fake directory, trusting `acme-ca.pem` and keeping state in `state/`,
/// both under `directory`.
fn acme_toml(fake: &ca::FakeCa, directory: &Path) -> String {
    format!(
        "[acme]\ndirectory = \"{}\"\ndirectory-ca-file = \"{}\"\nstate-dir = \"{}\"\n",
        fake.directory,
        directory.join("acme-ca.pem").display(),
        directory.join("state").display()
    )
}

/// A Terminate-mode Service without its own files, so Endpoint ACME issues for it.
fn acme_issued(hostname: &str, backend: SocketAddr) -> String {
    let name = hostname.split('.').next().unwrap_or("acme");
    format!(
        "[[service]]\nname = \"{name}\"\nvisitor-hostnames = [\"{hostname}\"]\nbackend = \"tcp://{backend}\"\nvisitor-tls = \"terminate\"\n"
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sighup_adds_and_removes_acme_hostnames() {
    use std::os::unix::fs::PermissionsExt;

    let backend = spawn_tagged_backend(b'T', None).await;
    let identity = generate_endpoint_identity().unwrap();
    let relay = start_relay(&identity.endpoint_identity).await;
    // Challenges reach the Endpoint through the Relay, like a public CA's would.
    let authority = ca::Authority::new();
    let root = CertificateDer::from_pem_slice(authority.pem.as_bytes()).unwrap();
    let acme_directory = tempfile::tempdir().unwrap();
    std::fs::write(acme_directory.path().join("acme-ca.pem"), &authority.pem).unwrap();
    std::fs::create_dir(acme_directory.path().join("state")).unwrap();
    std::fs::set_permissions(
        acme_directory.path().join("state"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let fake = ca::FakeCa::new(authority, relay.visitor_addr).await;
    fake.stall_first_order(false);
    let acme = acme_toml(&fake, acme_directory.path());
    let secure = acme_issued("secure.example.test", backend);
    let new = acme_issued("new.example.test", backend);
    let issued =
        |hostname: &str| format!("endpoint acme certificate issued: public-hostname={hostname}");
    let endpoint =
        EndpointProcess::launch(&identity, &[&relay], &[&relay], &format!("{secure}{acme}")).await;
    endpoint.line(&issued("secure.example.test"), 0).await;
    let mut held_secure = visitor(&relay, &root, "secure.example.test").await;

    // An added hostname gets its own certificate.
    let applied = endpoint
        .reload_services(&format!("{secure}{new}{acme}"), 0)
        .await;
    assert_eq!(field(&applied, "outcome"), "applied", "{applied}");
    assert_eq!(field(&applied, "acme-hostnames-added"), "1", "{applied}");
    assert_eq!(field(&applied, "acme-hostnames-removed"), "0", "{applied}");
    endpoint.line(&issued("new.example.test"), 0).await;
    let mut held_new = visitor(&relay, &root, "new.example.test").await;
    assert_eq!(exchange(&mut held_new, b"new").await.unwrap(), b'T');
    assert_eq!(
        exchange(&mut held_secure, b"untouched").await.unwrap(),
        b'T'
    );

    // A removed hostname's renewal task ends before the outcome is logged, its existing
    // stream finishes, and new streams for it are refused.
    let applied = endpoint
        .reload_services(&format!("{secure}{acme}"), 1)
        .await;
    assert_eq!(field(&applied, "acme-hostnames-added"), "0", "{applied}");
    assert_eq!(field(&applied, "acme-hostnames-removed"), "1", "{applied}");
    assert_eq!(
        endpoint.count("endpoint acme removed: public-hostname=new.example.test"),
        1
    );
    assert_eq!(exchange(&mut held_new, b"finishing").await.unwrap(), b'T');
    assert!(
        try_visitor(&relay, &root, "new.example.test")
            .await
            .is_none(),
        "a removed hostname refuses new streams"
    );

    // The other hostname kept its certificate and runtime throughout.
    assert_eq!(exchange(&mut held_secure, b"still").await.unwrap(), b'T');
    let mut fresh = visitor(&relay, &root, "secure.example.test").await;
    assert_eq!(exchange(&mut fresh, b"fresh").await.unwrap(), b'T');
    assert_eq!(endpoint.count(&issued("secure.example.test")), 1);
    assert_eq!(fake.orders(), 2, "one order per hostname");
}

#[tokio::test]
async fn only_explicit_valid_reloads_change_new_visitor_traffic() {
    let (certificate, tls) = backend_tls();
    let a = spawn_tagged_backend(b'A', Some(tls.clone())).await;
    let b = spawn_tagged_backend(b'B', Some(tls)).await;
    let host = "app.example.test";
    for managed in [false, true] {
        let identity = generate_endpoint_identity().unwrap();
        let relay = start_relay(&identity.endpoint_identity).await;
        let address = format!("localhost:{}", relay.tunnel_port);
        let mut trust = relay.certificate_pem.clone();
        let control = if managed {
            let material = common::generate_control_mtls_material("endpoint");
            trust.push_str(&material.ca_cert_pem);
            let input = serde_json::json!({"routing":{"policy":"local"},"relays": [address]});
            Some(
                common::fake_control::FakeControl::start(
                    &material,
                    &[(&identity.private_key_pem, input)],
                )
                .await,
            )
        } else {
            None
        };
        let dialing = match &control {
            Some(server) => format!("control = \"localhost:{}\"", server.port),
            None => format!("relays = [\"{address}\"]"),
        };
        let root =
            format!("{dialing}\nca-file = \"relay-ca.pem\"\nidentity-key = \"identity.key\"\n");
        let config = |backend| format!("{root}{}", passthrough(host, backend));
        let endpoint = EndpointProcess::spawn(&identity, relay.tunnel_port, &trust, &config(a));
        endpoint
            .line(
                if managed {
                    "status=converged"
                } else {
                    "endpoint ready"
                },
                0,
            )
            .await;
        let check = async |tag| {
            let mut stream = visitor(&relay, &certificate, host).await;
            assert_eq!(exchange(&mut stream, b"new").await.unwrap(), tag);
        };
        check(b'A').await;
        std::fs::write(endpoint.path("config.toml"), config(b)).unwrap();
        check(b'A').await;
        assert_eq!(field(&endpoint.signal(0).await, "outcome"), "applied");
        check(b'B').await;
        let rejected = endpoint
            .reload(
                &format!("{root}log-level = \"debug\"\nmax-visitor-streams = 777\n"),
                1,
            )
            .await;
        assert_eq!(field(&rejected, "outcome"), "rejected");
        assert!(
            rejected.contains("log-level") && rejected.contains("max-visitor-streams"),
            "{rejected}"
        );
        check(b'B').await;
        assert_eq!(
            field(&endpoint.reload(&root, 2).await, "outcome"),
            "applied"
        );
        endpoint.line("Endpoint is idle", 0).await;
        assert!(try_visitor(&relay, &certificate, host).await.is_none());
        if managed {
            let opt = config(a).replace(
                "visitor-hostnames = [\"app.example.test\"]",
                "managed-hostnames = true",
            );
            assert_eq!(field(&endpoint.reload(&opt, 3).await, "outcome"), "applied");
            assert!(try_visitor(&relay, &certificate, host).await.is_none());
            assert_eq!(
                field(&endpoint.reload(&root, 4).await, "outcome"),
                "applied"
            );
            endpoint.line("Endpoint is idle", 1).await;
        }
    }
}
