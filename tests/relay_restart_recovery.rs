//! How an Endpoint notices that its Relay was killed and restarted on the same address.
#![cfg(unix)]

use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, SocketAddr};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use quinn::ConnectionError;
use runewarp::{
    Endpoint, EndpointConnectConfig, IdentityKey, IdentityRole, RelayHostname,
    generate_self_signed_relay_certificate, make_endpoint_tunnel_h3_config,
};
use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tempfile::TempDir;
use tokio::time::timeout;

const HOSTNAME: &str = "tunnel.example.test";
const TRANSPORT_KEY_FILE: &str = "data/runewarp/relay-transport.key";

/// A `runewarp relay` process, killed without a goodbye when dropped.
struct RelayProcess {
    child: Child,
    tunnel_address: SocketAddr,
}

impl Drop for RelayProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Site {
    directory: TempDir,
    identity: IdentityKey,
}

impl Site {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        generate_self_signed_relay_certificate(
            &directory.path().join("relay.crt"),
            &directory.path().join("relay.key"),
            &RelayHostname::try_from(HOSTNAME).unwrap(),
        )
        .unwrap();
        let identity = IdentityKey::generate().unwrap();
        fs::write(
            directory.path().join("relay.toml"),
            format!(
                "hostname = \"{HOSTNAME}\"\ncert-file = \"relay.crt\"\nkey-file = \"relay.key\"\nvisitor-listeners = [\"127.0.0.1:0\"]\n[[tunnel]]\nvisitor-hostnames = [\"app.example.test\"]\nallow-hosts = [\"{}\"]\n",
                identity.endpoint_identity()
            ),
        )
        .unwrap();
        Self {
            directory,
            identity,
        }
    }

    /// Start the Relay and return once its Tunnel listener is bound.
    fn start_relay(&self, tunnel_address: SocketAddr) -> RelayProcess {
        let mut child = Command::new(env!("CARGO_BIN_EXE_runewarp"))
            .current_dir(self.directory.path())
            .env("XDG_DATA_HOME", self.directory.path().join("data"))
            .args(["relay", "--config", "relay.toml", "--tunnel-listeners"])
            .arg(tunnel_address.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let mut log = Vec::new();
        let tunnel_address = loop {
            let Some(Ok(line)) = lines.next() else {
                panic!("the Relay stopped during startup:\n{}", log.join("\n"));
            };
            if let Some((_, address)) =
                line.split_once("relay tunnel listener ready: bind-address=")
            {
                break address.trim().parse().unwrap();
            }
            log.push(line);
        };
        // Keep the pipe drained so the Relay never blocks on its log.
        std::thread::spawn(move || lines.for_each(drop));
        RelayProcess {
            child,
            tunnel_address,
        }
    }

    /// Join the Relay as an Endpoint that pings often, so the test needs no traffic of its own.
    async fn connect(&self, relay: &RelayProcess, idle_timeout: Duration) -> Endpoint {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_file(self.directory.path().join("relay.crt")).unwrap())
            .unwrap();
        let credentials = self
            .identity
            .tls_credentials(IdentityRole::Endpoint)
            .unwrap();
        let mut quic_client_config =
            make_endpoint_tunnel_h3_config(roots, credentials.cert_chain, credentials.private_key)
                .unwrap();
        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_bidi_streams(0_u8.into());
        transport.keep_alive_interval(Some(Duration::from_millis(200)));
        transport.max_idle_timeout(Some(idle_timeout.try_into().unwrap()));
        quic_client_config.transport_config(Arc::new(transport));
        Endpoint::connect(EndpointConnectConfig {
            local_bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            relay_addr: relay.tunnel_address,
            server_name: HOSTNAME.to_owned(),
            backend_address: "127.0.0.1:1".to_owned(),
            quic_client_config,
        })
        .await
        .unwrap()
    }
}

#[tokio::test]
async fn a_restarted_relay_resets_the_tunnel_connections_it_lost() {
    let site = Site::new();
    let relay = site.start_relay(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    let address = relay.tunnel_address;
    let endpoint = site.connect(&relay, Duration::from_secs(60)).await;

    drop(relay);
    let _restarted = site.start_relay(address);

    let closed = timeout(Duration::from_secs(20), endpoint.run())
        .await
        .expect("the restarted Relay ends the old connection long before its idle timeout");
    assert_eq!(closed, Err(ConnectionError::Reset));
}

#[tokio::test]
async fn a_relay_restarted_with_new_transport_keys_leaves_endpoints_to_their_idle_timeout() {
    let site = Site::new();
    let relay = site.start_relay(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    let address = relay.tunnel_address;
    let endpoint = site.connect(&relay, Duration::from_secs(5)).await;

    drop(relay);
    fs::remove_file(site.directory.path().join(TRANSPORT_KEY_FILE)).unwrap();
    let _restarted = site.start_relay(address);

    let closed = timeout(Duration::from_secs(20), endpoint.run())
        .await
        .expect("the idle timeout ends the old connection");
    assert_eq!(closed, Err(ConnectionError::TimedOut));
}
