//! A Static Relay process reloads `relay.toml` on a real SIGHUP.
#![cfg(unix)]

mod common;

use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{GeneratedEndpointIdentity, generate_endpoint_identity};
use rcgen::generate_simple_self_signed;
use runewarp::{
    Endpoint, EndpointConnectConfig, RelayHostname, generate_self_signed_relay_certificate,
    make_endpoint_tunnel_h3_config,
};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const RELAY_HOSTNAME: &str = "tunnel.example.test";
const BACKEND_NAMES: [&str; 2] = ["app.example.test", "new.example.test"];

/// A `runewarp relay` child process and the stderr lines it has written so far.
struct RelayProcess {
    child: Child,
    lines: Arc<Mutex<Vec<String>>>,
    directory: tempfile::TempDir,
    relay_certificate: CertificateDer<'static>,
}

impl RelayProcess {
    fn start(tunnels: &str) -> Self {
        let directory = tempfile::tempdir().unwrap();
        generate_self_signed_relay_certificate(
            &directory.path().join("relay.crt"),
            &directory.path().join("relay.key"),
            &RelayHostname::try_from(RELAY_HOSTNAME).unwrap(),
        )
        .unwrap();
        let relay_certificate =
            CertificateDer::from_pem_file(directory.path().join("relay.crt")).unwrap();
        std::fs::write(directory.path().join("relay.toml"), relay_toml(tunnels)).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_runewarp"))
            .current_dir(directory.path())
            .env("XDG_DATA_HOME", directory.path().join("xdg-data"))
            .args(["relay", "--config", "relay.toml"])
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
            relay_certificate,
        }
    }

    fn path(&self) -> PathBuf {
        self.directory.path().join("relay.toml")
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

    async fn address(&self, listener: &str) -> SocketAddr {
        let line = self
            .line(&format!("relay {listener} listener ready"), 0)
            .await;
        line.rsplit("bind-address=")
            .next()
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    /// Edit `relay.toml`, send SIGHUP, and return the outcome line of the `nth` reload.
    async fn reload(&self, relay_toml: &str, nth: usize) -> String {
        std::fs::write(self.path(), relay_toml).unwrap();
        let status = Command::new("kill")
            .args(["-HUP", &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
        self.line("relay config reload", nth).await
    }
}

impl Drop for RelayProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn relay_toml(tunnels: &str) -> String {
    format!(
        r#"
hostname = "{RELAY_HOSTNAME}"
cert-file = "relay.crt"
key-file = "relay.key"
visitor-listeners = ["127.0.0.1:0"]
tunnel-listeners = ["127.0.0.1:0"]
{tunnels}
"#
    )
}

fn tunnel(hostnames: &[&str], identities: &[&GeneratedEndpointIdentity]) -> String {
    let quote = |values: Vec<String>| {
        values
            .iter()
            .map(|value| format!("\"{value}\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!(
        "[[tunnel]]\nvisitor-hostnames = [{}]\nallow-hosts = [{}]\n",
        quote(hostnames.iter().map(ToString::to_string).collect()),
        quote(
            identities
                .iter()
                .map(|identity| identity.endpoint_identity.to_string())
                .collect()
        ),
    )
}

fn localhost() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

/// A TLS backend that echoes every read back to the Visitor.
async fn spawn_echo_backend() -> (SocketAddr, CertificateDer<'static>) {
    let certified = generate_simple_self_signed(
        BACKEND_NAMES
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
    let listener = TcpListener::bind(localhost()).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buffer = [0_u8; 64];
                while let Ok(read @ 1..) = stream.read(&mut buffer).await {
                    if stream.write_all(&buffer[..read]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (address, certificate)
}

async fn connect_endpoint(
    relay: &RelayProcess,
    tunnel_addr: SocketAddr,
    backend: SocketAddr,
    identity: &GeneratedEndpointIdentity,
) -> Result<Endpoint, runewarp::EndpointConnectError> {
    connect_endpoint_trusting(&relay.relay_certificate, tunnel_addr, backend, identity).await
}

/// Connect an Endpoint that trusts only `relay_certificate`, so it reaches the Relay only while
/// the Relay serves that leaf.
async fn connect_endpoint_trusting(
    relay_certificate: &CertificateDer<'static>,
    tunnel_addr: SocketAddr,
    backend: SocketAddr,
    identity: &GeneratedEndpointIdentity,
) -> Result<Endpoint, runewarp::EndpointConnectError> {
    let mut roots = RootCertStore::empty();
    roots.add(relay_certificate.clone()).unwrap();
    Endpoint::connect(EndpointConnectConfig {
        local_bind_addr: localhost(),
        relay_addr: tunnel_addr,
        server_name: RELAY_HOSTNAME.to_owned(),
        backend_address: backend.to_string(),
        quic_client_config: make_endpoint_tunnel_h3_config(
            roots,
            CertificateDer::pem_slice_iter(identity.certificate_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
            PrivateKeyDer::from_pem_slice(identity.private_key_pem.as_bytes()).unwrap(),
        )
        .unwrap(),
    })
    .await
}

type EndpointRun = JoinHandle<Result<(), quinn::ConnectionError>>;

async fn run_endpoint(
    relay: &RelayProcess,
    tunnel_addr: SocketAddr,
    backend: SocketAddr,
    identity: &GeneratedEndpointIdentity,
) -> EndpointRun {
    let endpoint = connect_endpoint(relay, tunnel_addr, backend, identity)
        .await
        .expect("an authorized Endpoint connects");
    tokio::spawn(endpoint.run())
}

/// A Visitor stream through the Relay, retried until the Tunnel connection is registered.
async fn visitor(
    visitor_addr: SocketAddr,
    backend_certificate: &CertificateDer<'static>,
    name: &str,
) -> TlsStream<TcpStream> {
    let mut roots = RootCertStore::empty();
    roots.add(backend_certificate.clone()).unwrap();
    let connector = TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let stream = TcpStream::connect(visitor_addr).await.unwrap();
        let server_name = ServerName::try_from(name.to_owned()).unwrap();
        if let Ok(Ok(mut stream)) = timeout(
            Duration::from_secs(1),
            connector.connect(server_name, stream),
        )
        .await
            && exchange(&mut stream, b"hi").await.is_ok()
        {
            return stream;
        }
        assert!(Instant::now() < deadline, "{name} never routed");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn exchange(stream: &mut TlsStream<TcpStream>, message: &[u8]) -> std::io::Result<()> {
    timeout(Duration::from_secs(2), async {
        stream.write_all(message).await?;
        let mut echoed = vec![0_u8; message.len()];
        stream.read_exact(&mut echoed).await?;
        assert_eq!(echoed, message);
        Ok(())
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
async fn a_sighup_applies_tunnel_edits_live_and_rejects_invalid_files() {
    let first = generate_endpoint_identity().unwrap();
    let second = generate_endpoint_identity().unwrap();
    let relay = RelayProcess::start(&tunnel(&["app.example.test"], &[&first]));
    let visitor_addr = relay.address("visitor").await;
    let tunnel_addr = relay.address("tunnel").await;
    let (backend, backend_certificate) = spawn_echo_backend().await;
    let first_endpoint = run_endpoint(&relay, tunnel_addr, backend, &first).await;
    let mut held = visitor(visitor_addr, &backend_certificate, "app.example.test").await;
    assert!(
        connect_endpoint(&relay, tunnel_addr, backend, &second)
            .await
            .is_err(),
        "the second Endpoint is not authorized yet"
    );

    // Add a hostname and authorize a second Endpoint.
    let applied = relay
        .reload(
            &relay_toml(&tunnel(
                &["app.example.test", "new.example.test"],
                &[&first, &second],
            )),
            0,
        )
        .await;
    assert_eq!(field(&applied, "outcome"), "applied", "{applied}");
    assert_eq!(field(&applied, "identities-added"), "1", "{applied}");
    assert_eq!(field(&applied, "hostnames-added"), "1", "{applied}");
    assert_eq!(field(&applied, "connections-closed"), "0", "{applied}");
    assert_eq!(field(&applied, "streams-reset"), "0", "{applied}");
    exchange(&mut held, b"still here")
        .await
        .expect("the held Visitor keeps exchanging data on its Tunnel connection");
    assert!(!first_endpoint.is_finished());
    let second_endpoint = run_endpoint(&relay, tunnel_addr, backend, &second).await;
    let mut added = visitor(visitor_addr, &backend_certificate, "new.example.test").await;
    exchange(&mut added, b"new").await.unwrap();

    // Remove the first identity.
    let applied = relay
        .reload(
            &relay_toml(&tunnel(
                &["app.example.test", "new.example.test"],
                &[&second],
            )),
            1,
        )
        .await;
    assert_eq!(field(&applied, "outcome"), "applied", "{applied}");
    assert_eq!(field(&applied, "identities-removed"), "1", "{applied}");
    assert_eq!(field(&applied, "connections-closed"), "1", "{applied}");
    timeout(Duration::from_secs(5), first_endpoint)
        .await
        .expect("the removed identity's Tunnel connection closes")
        .unwrap()
        .expect_err("the Relay closed it");
    assert!(
        connect_endpoint(&relay, tunnel_addr, backend, &first)
            .await
            .is_err(),
        "a fresh handshake from the removed identity is refused"
    );

    // An invalid edit is rejected and the old config keeps serving.
    let rejected = relay.reload("hostname = [", 2).await;
    assert_eq!(field(&rejected, "outcome"), "rejected", "{rejected}");
    let mut kept = visitor(visitor_addr, &backend_certificate, "new.example.test").await;
    exchange(&mut kept, b"kept").await.unwrap();
    assert!(!second_endpoint.is_finished());
}

/// Write a fresh Relay certificate pair to `cert`/`key` in the Relay directory, replacing any
/// files there as a certbot deploy hook would, and return the new leaf.
fn issue_relay_certificate(relay: &RelayProcess, cert: &str, key: &str) -> CertificateDer<'static> {
    let staged = tempfile::tempdir().unwrap();
    let (staged_cert, staged_key) = (staged.path().join("c"), staged.path().join("k"));
    generate_self_signed_relay_certificate(
        &staged_cert,
        &staged_key,
        &RelayHostname::try_from(RELAY_HOSTNAME).unwrap(),
    )
    .unwrap();
    std::fs::copy(&staged_cert, relay.directory.path().join(cert)).unwrap();
    std::fs::copy(&staged_key, relay.directory.path().join(key)).unwrap();
    CertificateDer::from_pem_file(staged_cert).unwrap()
}

fn sha256_hex(certificate: &CertificateDer<'_>) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(certificate.as_ref())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[tokio::test]
async fn a_sighup_rotates_the_relay_certificate_for_new_tunnel_handshakes_only() {
    let identity = generate_endpoint_identity().unwrap();
    let tunnels = tunnel(&["app.example.test"], &[&identity]);
    let relay = RelayProcess::start(&tunnels);
    let visitor_addr = relay.address("visitor").await;
    let tunnel_addr = relay.address("tunnel").await;
    let (backend, backend_certificate) = spawn_echo_backend().await;
    let established = run_endpoint(&relay, tunnel_addr, backend, &identity).await;
    let mut held = visitor(visitor_addr, &backend_certificate, "app.example.test").await;
    let original = relay.relay_certificate.clone();
    let reaches = |certificate: CertificateDer<'static>| {
        let identity = &identity;
        async move {
            connect_endpoint_trusting(&certificate, tunnel_addr, backend, identity)
                .await
                .is_ok()
        }
    };

    // New contents at the same path.
    let renewed = issue_relay_certificate(&relay, "relay.crt", "relay.key");
    assert!(
        !reaches(renewed.clone()).await,
        "not served before the reload"
    );
    let applied = relay.reload(&relay_toml(&tunnels), 0).await;
    assert_eq!(field(&applied, "outcome"), "applied", "{applied}");
    assert_eq!(field(&applied, "certificate"), "replaced", "{applied}");
    assert_eq!(
        field(&applied, "previous-certificate-fingerprint"),
        sha256_hex(&original),
        "{applied}"
    );
    assert_eq!(
        field(&applied, "certificate-fingerprint"),
        sha256_hex(&renewed),
        "{applied}"
    );
    assert!(
        reaches(renewed.clone()).await,
        "a new Endpoint sees the new leaf"
    );
    assert!(!reaches(original).await);
    exchange(&mut held, b"still here")
        .await
        .expect("the established Tunnel connection keeps its TLS session");
    assert!(!established.is_finished());

    // Nothing changed, including the certificate contents.
    let unchanged = relay.reload(&relay_toml(&tunnels), 1).await;
    assert_eq!(field(&unchanged, "outcome"), "unchanged", "{unchanged}");

    // A new path.
    let moved = issue_relay_certificate(&relay, "next.crt", "next.key");
    let applied = relay
        .reload(
            &relay_toml(&tunnels)
                .replace("relay.crt", "next.crt")
                .replace("relay.key", "next.key"),
            2,
        )
        .await;
    assert_eq!(field(&applied, "certificate"), "replaced", "{applied}");
    assert!(reaches(moved).await);
    assert!(!reaches(renewed).await);
    exchange(&mut held, b"and here").await.unwrap();
    assert!(!established.is_finished());
}
