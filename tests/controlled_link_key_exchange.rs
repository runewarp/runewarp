//! Tunnel links between Relays and Endpoints require hybrid post-quantum key exchange
//! (X25519MLKEM768 over TLS 1.3) and fail closed against a classical-only peer.
//!
//! Negative cases build the classical peer by hand and first prove the same hand-built peer
//! connects when it offers the hybrid group, so certificates, trust, ALPN and identity admission
//! stay constant and the failure shows the key exchange policy alone.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rcgen::generate_simple_self_signed;
use runewarp::{
    Endpoint, EndpointConnectConfig, IdentityRole, OrderlyShutdown, Relay, RelayAdmission,
    RelayAuthorization, RelayBindConfig, RelayHostname, RelayTunnelConfig,
    make_endpoint_tunnel_h3_config, make_relay_tunnel_h3_config,
    make_relay_tunnel_h3_config_with_resolver,
};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{
    DigitallySignedStruct, DistinguishedName, NamedGroup, RootCertStore, SignatureScheme,
};
use tokio::net::UdpSocket;
use tokio::time::timeout;

#[path = "common/log_capture.rs"]
mod log_capture;
use log_capture::Logs;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

const RELAY_HOSTNAME: &str = "tunnel.example.test";
const TUNNEL_H3_ALPN: &[u8] = b"h3";
const STEP: Duration = Duration::from_secs(5);

/// Static Relay certificate, Endpoint identity, and the trust and admission that pair them.
struct Credentials {
    relay_certificate: CertificateDer<'static>,
    relay_key: PrivatePkcs8KeyDer<'static>,
    endpoint_cert_chain: Vec<CertificateDer<'static>>,
    endpoint_key: PrivateKeyDer<'static>,
    authorization: RelayAuthorization,
}

impl Credentials {
    fn generate() -> Result<Self> {
        let identity_key = runewarp::IdentityKey::generate()?;
        let identity = identity_key.tls_credentials(IdentityRole::Endpoint)?;
        let relay_certificate = generate_simple_self_signed(vec![RELAY_HOSTNAME.to_owned()])?;
        let authorization = RelayAuthorization::from_static_tunnels(
            &relay_hostname(),
            &[RelayTunnelConfig {
                id: None,
                public_hostnames: vec![
                    runewarp::PublicHostname::try_from("app.example.test")
                        .expect("literal public hostname")
                        .into(),
                ],
                authorized_endpoint_identities: vec![identity_key.endpoint_identity()],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?;
        Ok(Self {
            relay_certificate: relay_certificate.cert.der().clone(),
            relay_key: PrivatePkcs8KeyDer::from(relay_certificate.signing_key.serialize_der()),
            endpoint_cert_chain: identity.cert_chain,
            endpoint_key: identity.private_key,
            authorization,
        })
    }

    fn roots(&self) -> Result<RootCertStore> {
        let mut roots = RootCertStore::empty();
        roots.add(self.relay_certificate.clone())?;
        Ok(roots)
    }

    fn relay_server_config(&self) -> Result<quinn::ServerConfig> {
        Ok(make_relay_tunnel_h3_config(
            vec![self.relay_certificate.clone()],
            self.relay_key.clone_key().into(),
            Arc::new(self.authorization.clone()),
        )?)
    }

    fn relay_resolver_server_config(&self) -> Result<quinn::ServerConfig> {
        let key = CertifiedKey::from_der(
            vec![self.relay_certificate.clone()],
            self.relay_key.clone_key().into(),
            &default_provider(),
        )?;
        Ok(make_relay_tunnel_h3_config_with_resolver(
            Arc::new(FixedCertificate(Arc::new(key))),
            Arc::new(self.authorization.clone()),
        )?)
    }

    fn endpoint_client_config(&self) -> Result<quinn::ClientConfig> {
        Ok(make_endpoint_tunnel_h3_config(
            self.roots()?,
            self.endpoint_cert_chain.clone(),
            self.endpoint_key.clone_key(),
        )?)
    }

    /// An Endpoint-side QUIC client built by hand on `provider`, otherwise like the shipped one.
    fn hand_built_endpoint_client_config(
        &self,
        provider: CryptoProvider,
    ) -> Result<quinn::ClientConfig> {
        let mut crypto = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(self.roots()?)
            .with_client_auth_cert(
                self.endpoint_cert_chain.clone(),
                self.endpoint_key.clone_key(),
            )?;
        crypto.alpn_protocols = vec![TUNNEL_H3_ALPN.to_vec()];
        Ok(quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(crypto)?,
        )))
    }

    /// A Relay-side QUIC server built by hand on `provider`. It requests and accepts any
    /// correctly signed Endpoint certificate, so admission is the same for every provider.
    fn hand_built_relay_server_config(
        &self,
        provider: CryptoProvider,
    ) -> Result<quinn::ServerConfig> {
        let verifier = AnyClientCertificate(provider.signature_verification_algorithms);
        let mut crypto = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(Arc::new(verifier))
            .with_single_cert(
                vec![self.relay_certificate.clone()],
                self.relay_key.clone_key().into(),
            )?;
        crypto.alpn_protocols = vec![TUNNEL_H3_ALPN.to_vec()];
        Ok(quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(crypto)?,
        )))
    }
}

#[derive(Debug)]
struct FixedCertificate(Arc<CertifiedKey>);

impl ResolvesServerCert for FixedCertificate {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

#[derive(Debug)]
struct AnyClientCertificate(WebPkiSupportedAlgorithms);

impl ClientCertVerifier for AnyClientCertificate {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

fn classical_provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![kx_group::X25519],
        ..default_provider()
    }
}

fn relay_hostname() -> RelayHostname {
    RelayHostname::try_from(RELAY_HOSTNAME).expect("literal Relay hostname")
}

fn localhost() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn negotiated_group(connection: &quinn::Connection) -> Option<NamedGroup> {
    connection
        .handshake_data()?
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .ok()
        .map(|data| data.negotiated_key_exchange_group)
}

/// Accepts one QUIC handshake on `server` and returns the Relay-side connection.
async fn accept_one(server: &quinn::Endpoint) -> Result<quinn::Connection> {
    let incoming = timeout(STEP, server.accept())
        .await?
        .ok_or("the Relay endpoint closed")?;
    Ok(timeout(STEP, incoming).await??)
}

async fn connect_raw(
    client_config: quinn::ClientConfig,
    relay_addr: SocketAddr,
) -> Result<(quinn::Endpoint, quinn::Connection)> {
    let mut client = quinn::Endpoint::client(localhost())?;
    client.set_default_client_config(client_config);
    let connection = timeout(STEP, client.connect(relay_addr, RELAY_HOSTNAME)?).await??;
    Ok((client, connection))
}

/// Both sides of a raw handshake between the shipped Endpoint client and `server_config`.
async fn handshake_groups(
    server_config: quinn::ServerConfig,
    client_config: quinn::ClientConfig,
) -> Result<(NamedGroup, NamedGroup)> {
    let server = quinn::Endpoint::server(server_config, localhost())?;
    let relay_addr = server.local_addr()?;
    let (relay, endpoint) =
        tokio::join!(accept_one(&server), connect_raw(client_config, relay_addr));
    let relay = relay?;
    let (_client, endpoint) = endpoint?;
    Ok((
        negotiated_group(&relay).ok_or("missing Relay handshake data")?,
        negotiated_group(&endpoint).ok_or("missing Endpoint handshake data")?,
    ))
}

#[tokio::test]
async fn tunnel_negotiates_hybrid_key_exchange_through_the_shipped_builders() -> Result<()> {
    let credentials = Credentials::generate()?;

    let static_certificate = handshake_groups(
        credentials.relay_server_config()?,
        credentials.endpoint_client_config()?,
    )
    .await?;
    let certificate_resolver = handshake_groups(
        credentials.relay_resolver_server_config()?,
        credentials.endpoint_client_config()?,
    )
    .await?;

    let hybrid = (NamedGroup::X25519MLKEM768, NamedGroup::X25519MLKEM768);
    assert_eq!(static_certificate, hybrid);
    assert_eq!(certificate_resolver, hybrid);
    Ok(())
}

#[tokio::test]
async fn relay_rejects_a_classical_only_endpoint_and_logs_why() -> Result<()> {
    let logs = Logs::default();
    let _subscriber = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .finish(),
    );
    let credentials = Credentials::generate()?;
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost()],
        tunnel_connection_bind_addrs: vec![localhost()],
        readiness_bind_addrs: Vec::new(),
        metrics_bind_addrs: Vec::new(),
        relay_hostname: relay_hostname(),
        authorization: credentials.authorization.clone(),
        visitor_tls_config: None,
        quic_server_config: credentials.relay_server_config()?,
        admission: RelayAdmission::Static,
        transport_keys: runewarp::RelayTransportKeys::generate(),
    })
    .await?;
    let relay_addr = relay.tunnel_addrs()?[0];
    let shutdown = OrderlyShutdown::new(Duration::ZERO, Duration::ZERO);
    let trigger = shutdown.clone();
    let relay_task = tokio::spawn(async move { relay.run_with_shutdown(&shutdown).await });

    let classical = connect_raw(
        credentials.hand_built_endpoint_client_config(classical_provider())?,
        relay_addr,
    )
    .await;
    assert!(classical.is_err(), "a classical-only Endpoint must fail");
    let expected = "relay tunnel connection failed: Endpoint must support hybrid post-quantum key exchange (TLS 1.3 with X25519MLKEM768); upgrade it if it doesn't ";
    let logged = || {
        logs.read()
            .lines()
            .any(|line| line.starts_with(" WARN ") && line.contains(expected))
    };
    timeout(STEP, async {
        while !logged() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(|_| format!("missing {expected:?} in:\n{}", logs.read()))?;

    // The same hand-built Endpoint connects once it offers the hybrid group.
    let (_client, hybrid) = connect_raw(
        credentials.hand_built_endpoint_client_config(default_provider())?,
        relay_addr,
    )
    .await?;
    assert_eq!(negotiated_group(&hybrid), Some(NamedGroup::X25519MLKEM768));
    hybrid.close(0u32.into(), b"test done");

    trigger.begin_fast();
    timeout(STEP, relay_task).await???;
    Ok(())
}

/// Runs a hand-built Relay on `provider` and connects the shipped Endpoint to it.
async fn connect_endpoint_to_hand_built_relay(
    credentials: &Credentials,
    provider: CryptoProvider,
) -> Result<std::result::Result<Endpoint, runewarp::EndpointConnectError>> {
    let server = quinn::Endpoint::server(
        credentials.hand_built_relay_server_config(provider)?,
        localhost(),
    )?;
    let relay_addr = server.local_addr()?;
    let relay = tokio::spawn(async move {
        let connection = accept_one(&server).await?;
        let tunnel = runewarp::tunnel::RelayTunnel::establish(
            connection,
            relay_hostname(),
            runewarp::tunnel::RelayRuntimeGeneration::generate(),
        )
        .await?;
        let _ = tunnel.closed().await;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    });
    let endpoint = Endpoint::connect(EndpointConnectConfig {
        local_bind_addr: localhost(),
        relay_addr,
        server_name: RELAY_HOSTNAME.to_owned(),
        backend_address: "127.0.0.1:443".to_owned(),
        quic_client_config: credentials.endpoint_client_config()?,
    })
    .await;
    relay.abort();
    Ok(endpoint)
}

#[tokio::test]
async fn endpoint_rejects_a_classical_only_relay_and_says_why() -> Result<()> {
    let credentials = Credentials::generate()?;

    let hybrid = connect_endpoint_to_hand_built_relay(&credentials, default_provider()).await?;
    assert!(
        hybrid.is_ok(),
        "the hand-built Relay accepts the Endpoint when it offers the hybrid group: {:?}",
        hybrid.err()
    );

    let error = connect_endpoint_to_hand_built_relay(&credentials, classical_provider())
        .await?
        .err()
        .ok_or("a classical-only Relay must fail")?;
    assert!(!error.is_unauthorized_endpoint_identity());
    assert_eq!(
        error.to_string(),
        "Relay must support hybrid post-quantum key exchange (TLS 1.3 with X25519MLKEM768); upgrade it if it doesn't"
    );
    Ok(())
}

/// A UDP relay between an Endpoint and a Relay that models a 1,200-byte path: it drops every
/// datagram larger than 1,200 bytes and the first datagram the Endpoint sends.
struct LossyPath {
    addr: SocketAddr,
    client_datagrams: Arc<AtomicUsize>,
    server_datagrams: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

const PATH_MTU: usize = 1200;

impl LossyPath {
    async fn start(relay_addr: SocketAddr, drop_first: bool) -> Result<Self> {
        let front = Arc::new(UdpSocket::bind(localhost()).await?);
        let back = Arc::new(UdpSocket::bind(localhost()).await?);
        back.connect(relay_addr).await?;
        let addr = front.local_addr()?;
        let client_datagrams = Arc::new(AtomicUsize::new(0));
        let server_datagrams = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn({
            let client_datagrams = Arc::clone(&client_datagrams);
            let server_datagrams = Arc::clone(&server_datagrams);
            async move {
                let mut client_addr = None;
                let mut from_client = vec![0; 65_536];
                let mut from_server = vec![0; 65_536];
                loop {
                    tokio::select! {
                        received = front.recv_from(&mut from_client) => {
                            let Ok((len, peer)) = received else { return };
                            client_addr = Some(peer);
                            let index = client_datagrams.fetch_add(1, Ordering::SeqCst);
                            if (drop_first && index == 0) || len > PATH_MTU {
                                continue;
                            }
                            let _ = back.send(&from_client[..len]).await;
                        }
                        received = back.recv(&mut from_server) => {
                            let Ok(len) = received else { return };
                            server_datagrams.fetch_add(1, Ordering::SeqCst);
                            if len > PATH_MTU {
                                continue;
                            }
                            if let Some(peer) = client_addr {
                                let _ = front.send_to(&from_server[..len], peer).await;
                            }
                        }
                    }
                }
            }
        });
        Ok(Self {
            addr,
            client_datagrams,
            server_datagrams,
            task,
        })
    }
}

impl Drop for LossyPath {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test]
async fn tunnel_handshake_survives_a_lost_first_initial_on_a_1200_byte_path() -> Result<()> {
    let credentials = Credentials::generate()?;
    let server = quinn::Endpoint::server(credentials.relay_server_config()?, localhost())?;
    let path = LossyPath::start(server.local_addr()?, true).await?;
    let relay = tokio::spawn(async move {
        let connection = accept_one(&server).await?;
        let group = negotiated_group(&connection);
        let tunnel = runewarp::tunnel::RelayTunnel::establish(
            connection,
            relay_hostname(),
            runewarp::tunnel::RelayRuntimeGeneration::generate(),
        )
        .await?;
        let _ = tunnel.closed().await;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(group)
    });

    let started = Instant::now();
    let endpoint = Endpoint::connect(EndpointConnectConfig {
        local_bind_addr: localhost(),
        relay_addr: path.addr,
        server_name: RELAY_HOSTNAME.to_owned(),
        backend_address: "127.0.0.1:443".to_owned(),
        quic_client_config: credentials.endpoint_client_config()?,
    })
    .await?;
    let elapsed = started.elapsed();
    drop(endpoint);

    assert!(
        elapsed < runewarp::HANDSHAKE_TIMEOUT,
        "the handshake took {elapsed:?}"
    );
    assert_eq!(
        timeout(STEP, relay).await???,
        Some(NamedGroup::X25519MLKEM768)
    );
    assert!(path.client_datagrams.load(Ordering::SeqCst) > 2);
    Ok(())
}

/// Handshake cost of the shipped Tunnel builders. Run with
/// `cargo test --release --test controlled_link_key_exchange -- --ignored --nocapture`.
#[tokio::test]
#[ignore = "measurement, not a check"]
async fn measure_tunnel_handshake_cost() -> Result<()> {
    const SAMPLES: usize = 100;
    let credentials = Credentials::generate()?;
    let server = quinn::Endpoint::server(credentials.relay_server_config()?, localhost())?;
    let client_config = credentials.endpoint_client_config()?;

    let mut latencies = Vec::with_capacity(SAMPLES);
    let mut client_datagrams = Vec::with_capacity(SAMPLES);
    let mut server_datagrams = Vec::with_capacity(SAMPLES);
    let mut groups = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        // A fresh path and client socket per sample, so late packets from an earlier connection
        // never reach this sample's counters.
        let path = LossyPath::start(server.local_addr()?, false).await?;
        let mut client = quinn::Endpoint::client(localhost())?;
        client.set_default_client_config(client_config.clone());
        let started = Instant::now();
        let (relay, endpoint) = tokio::join!(accept_one(&server), async {
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                timeout(STEP, client.connect(path.addr, RELAY_HOSTNAME)?).await??,
            )
        });
        let (relay, endpoint) = (relay?, endpoint?);
        latencies.push(started.elapsed());
        client_datagrams.push(path.client_datagrams.load(Ordering::SeqCst));
        server_datagrams.push(path.server_datagrams.load(Ordering::SeqCst));
        groups.push(negotiated_group(&relay));
        endpoint.close(0u32.into(), b"done");
        relay.close(0u32.into(), b"done");
    }
    latencies.sort();
    client_datagrams.sort_unstable();
    server_datagrams.sort_unstable();
    println!(
        "groups={:?} handshake latency p50={:?} p90={:?} max={:?}; \
         datagrams until both handshakes completed: Endpoint->Relay p50={} max={}, Relay->Endpoint p50={} max={}",
        groups.first(),
        latencies[SAMPLES / 2],
        latencies[SAMPLES * 9 / 10],
        latencies[SAMPLES - 1],
        client_datagrams[SAMPLES / 2],
        client_datagrams[SAMPLES - 1],
        server_datagrams[SAMPLES / 2],
        server_datagrams[SAMPLES - 1],
    );
    Ok(())
}

/// A bounded reconnect burst through the real Endpoint and Relay Tunnel setup. Run alone under
/// `/usr/bin/time -l` (macOS) or `/usr/bin/time -v` (Linux) to read CPU time and peak memory.
#[tokio::test]
#[ignore = "measurement, not a check"]
async fn measure_tunnel_reconnect_burst() -> Result<()> {
    const CONNECTS: usize = 100;
    let credentials = Credentials::generate()?;
    let server = quinn::Endpoint::server(credentials.relay_server_config()?, localhost())?;
    let relay_addr = server.local_addr()?;
    let accepted = Arc::new(AtomicUsize::new(0));
    let relay = tokio::spawn({
        let accepted = Arc::clone(&accepted);
        async move {
            while let Some(incoming) = server.accept().await {
                let accepted = Arc::clone(&accepted);
                tokio::spawn(async move {
                    let Ok(connection) = incoming.await else {
                        return;
                    };
                    if let Ok(tunnel) = runewarp::tunnel::RelayTunnel::establish(
                        connection,
                        relay_hostname(),
                        runewarp::tunnel::RelayRuntimeGeneration::generate(),
                    )
                    .await
                    {
                        accepted.fetch_add(1, Ordering::SeqCst);
                        let _ = tunnel.closed().await;
                    }
                });
            }
        }
    });
    let started = Instant::now();
    for _ in 0..CONNECTS {
        let endpoint = Endpoint::connect(EndpointConnectConfig {
            local_bind_addr: localhost(),
            relay_addr,
            server_name: RELAY_HOSTNAME.to_owned(),
            backend_address: "127.0.0.1:443".to_owned(),
            quic_client_config: credentials.endpoint_client_config()?,
        })
        .await?;
        drop(endpoint);
    }
    let elapsed = started.elapsed();
    relay.abort();
    println!(
        "{CONNECTS} sequential Tunnel connects in {elapsed:?} ({:?} each); Relay established {}",
        elapsed / CONNECTS as u32,
        accepted.load(Ordering::SeqCst)
    );
    Ok(())
}
