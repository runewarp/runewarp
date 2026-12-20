//! Scrape real Relay and Endpoint runtimes after Tunnel connect, reject and close.

mod common;

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use runewarp::{
    EndpointAdmission, EndpointConfig, EndpointRuntime, EndpointTlsMode, LogLevel, OrderlyShutdown,
    Relay, RelayAddress, RelayAdmission, RelayAuthorization, RelayBindConfig, RelayTunnelConfig,
    ServiceConfig, ShutdownMode,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout};

#[path = "common/log_capture.rs"]
mod log_capture;
use log_capture::Logs;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn logs() -> &'static Logs {
    static LOGS: OnceLock<Logs> = OnceLock::new();
    LOGS.get_or_init(|| {
        let logs = Logs::default();
        tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_writer(logs.clone())
                .with_ansi(false)
                .without_time()
                .with_target(false)
                .finish(),
        )
        .expect("one global subscriber per test binary");
        logs
    })
}

async fn scrape(address: SocketAddr) -> Result<String> {
    let mut stream = TcpStream::connect(address).await?;
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: metrics\r\n\r\n")
        .await?;
    let mut response = String::new();
    timeout(Duration::from_secs(5), stream.read_to_string(&mut response)).await??;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(
        response.contains("content-type: application/openmetrics-text"),
        "{response}"
    );
    Ok(response
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_owned())
        .unwrap_or_default())
}

fn sample(text: &str, series: &str) -> Option<f64> {
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .find_map(|line| {
            let (name, value) = line.rsplit_once(' ')?;
            (name == series).then(|| value.parse().ok()).flatten()
        })
}

/// Scrape until every `(series, value)` holds, or fail with the last scrape.
async fn eventually(address: SocketAddr, expected: &[(&str, f64)]) -> Result<String> {
    let mut last = String::new();
    for _ in 0..100 {
        last = scrape(address).await?;
        if expected
            .iter()
            .all(|(series, value)| sample(&last, series) == Some(*value))
        {
            return Ok(last);
        }
        sleep(Duration::from_millis(50)).await;
    }
    let mismatches: Vec<_> = expected
        .iter()
        .map(|(series, value)| format!("{series}: want {value}, got {:?}", sample(&last, series)))
        .collect();
    Err(format!("{mismatches:#?}\n{last}").into())
}

struct Fixture {
    hostname: runewarp::RelayHostname,
    cert: rcgen::CertifiedKey<rcgen::KeyPair>,
    authorized: common::GeneratedEndpointIdentity,
    authorization: RelayAuthorization,
}

impl Fixture {
    fn new() -> Result<Self> {
        let hostname: runewarp::RelayHostname = "localhost".try_into().expect("literal hostname");
        let authorized = common::generate_endpoint_identity()?;
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
        let authorization = RelayAuthorization::from_static_tunnels(
            &hostname,
            &[RelayTunnelConfig {
                id: None,
                public_hostnames: vec!["app.example.test".try_into().expect("literal hostname")],
                authorized_endpoint_identities: vec![authorized.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?;
        Ok(Self {
            hostname,
            cert,
            authorized,
            authorization,
        })
    }

    async fn bind(
        &self,
        tunnel_bind_addrs: Vec<SocketAddr>,
        metrics_bind_addr: SocketAddr,
    ) -> Result<Relay> {
        self.bind_with_metrics_addrs(tunnel_bind_addrs, vec![metrics_bind_addr])
            .await
    }

    async fn bind_with_metrics_addrs(
        &self,
        tunnel_bind_addrs: Vec<SocketAddr>,
        metrics_bind_addrs: Vec<SocketAddr>,
    ) -> Result<Relay> {
        Ok(Relay::bind(RelayBindConfig {
            visitor_bind_addrs: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
            tunnel_connection_bind_addrs: tunnel_bind_addrs,
            readiness_bind_addrs: Vec::new(),
            metrics_bind_addrs,
            relay_hostname: self.hostname.clone(),
            authorization: self.authorization.clone(),
            visitor_tls_config: None,
            quic_server_config: runewarp::make_relay_tunnel_h3_config(
                vec![self.cert.cert.der().clone()],
                PrivatePkcs8KeyDer::from(self.cert.signing_key.serialize_der()).into(),
                Arc::new(self.authorization.clone()),
            )?,
            admission: RelayAdmission::Static,
            transport_keys: runewarp::RelayTransportKeys::generate(),
        })
        .await?)
    }

    fn quic_client_config(
        &self,
        identity: &common::GeneratedEndpointIdentity,
    ) -> Result<quinn::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.cert.cert.der().clone())?;
        Ok(runewarp::make_endpoint_tunnel_h3_config(
            roots,
            CertificateDer::pem_slice_iter(identity.certificate_pem.as_bytes())
                .collect::<std::result::Result<_, _>>()?,
            PrivateKeyDer::from_pem_slice(identity.private_key_pem.as_bytes())?,
        )?)
    }
}

/// One free UDP port bound on both loopback families, so `localhost` reaches the Relay
/// whichever address the resolver returns first.
fn dual_stack_tunnel_addrs() -> Result<Vec<SocketAddr>> {
    let probe = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = probe.local_addr()?.port();
    drop(probe);
    Ok(vec![
        SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
    ])
}

fn ephemeral() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn endpoint_config(
    directory: &std::path::Path,
    fixture: &Fixture,
    tunnel_port: u16,
    metrics_bind_address: SocketAddr,
) -> Result<EndpointConfig> {
    endpoint_config_with_backend(
        directory,
        fixture,
        tunnel_port,
        metrics_bind_address,
        "127.0.0.1:9",
    )
}

fn endpoint_config_with_backend(
    directory: &std::path::Path,
    fixture: &Fixture,
    tunnel_port: u16,
    metrics_bind_address: SocketAddr,
    backend_address: &str,
) -> Result<EndpointConfig> {
    fs::write(directory.join("relay-ca.pem"), fixture.cert.cert.pem())?;
    let identity_key = directory.join("endpoint.key");
    fs::write(&identity_key, &fixture.authorized.private_key_pem)?;
    let relay_address = RelayAddress::parse(&format!("localhost:{tunnel_port}"))?;
    Ok(EndpointConfig {
        managed_services: Default::default(),
        peers: Default::default(),
        max_visitor_streams: 16_384,
        graceful_shutdown_duration: Duration::from_secs(5),
        metrics_bind_addresses: vec![metrics_bind_address],
        relay_hostname: relay_address.hostname().clone(),
        relay_port: relay_address.port(),
        relay_addresses: vec![relay_address],
        log_level: LogLevel::Off,
        log_format: runewarp::LogFormat::Text,
        trace_export: None,
        relay_trust: runewarp::RelayTrust::CaFile(directory.join("relay-ca.pem")),
        identity_key,
        services: vec![ServiceConfig {
            name: "svc-0".to_owned(),
            public_hostnames: None,
            backend_address: backend_address.to_owned(),
            tls_mode: EndpointTlsMode::Passthrough,
            proxy_protocol: None,
            certificate: None,
        }],
        acme: None,
        control: None,
        admission: EndpointAdmission::Static,
        overrides: Default::default(),
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scrapes_track_tunnel_connect_reject_and_close_on_both_roles() -> Result<()> {
    logs();
    let fixture = Fixture::new()?;
    let tunnel_addrs = dual_stack_tunnel_addrs()?;
    let relay = fixture.bind(tunnel_addrs.clone(), ephemeral()).await?;
    let relay_metrics = relay.metrics_addr().expect("relay metrics bound");
    let shutdown = OrderlyShutdown::new(Duration::ZERO, Duration::ZERO);
    let relay_shutdown = shutdown.clone();
    let relay_task = tokio::spawn(async move { relay.run_with_shutdown(&shutdown).await });

    let idle = scrape(relay_metrics).await?;
    assert_eq!(sample(&idle, "runewarp_relay_ready"), Some(1.0));
    assert_eq!(sample(&idle, "runewarp_relay_draining"), Some(0.0));
    assert_eq!(
        sample(&idle, "runewarp_relay_tunnel_connections"),
        Some(0.0)
    );

    // Connect: a real Endpoint runtime reaches the Relay and offers credit.
    let directory = tempfile::tempdir()?;
    let settings = endpoint_config(
        directory.path(),
        &fixture,
        tunnel_addrs[0].port(),
        ephemeral(),
    )?;
    // Dual-stack wildcard: `localhost` may resolve to either loopback family.
    let endpoint =
        EndpointRuntime::prepare(&settings, SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))).await?;
    let endpoint_metrics = endpoint.metrics_addr().expect("endpoint metrics bound");
    let (endpoint_stop, endpoint_stopped) = oneshot::channel::<()>();
    let endpoint_run = endpoint.run(async move {
        let _ = endpoint_stopped.await;
        Ok(ShutdownMode::Graceful)
    });
    tokio::pin!(endpoint_run);
    let connected_and_rejected = async {
        eventually(
            relay_metrics,
            &[
                ("runewarp_relay_tunnel_connections_accepted_total", 1.0),
                ("runewarp_relay_tunnel_connections", 1.0),
                ("runewarp_relay_tunnels_connected", 1.0),
                (
                    r#"runewarp_relay_admission_in_use{limit="tunnel_connection_global"}"#,
                    1.0,
                ),
            ],
        )
        .await?;
        eventually(
            endpoint_metrics,
            &[
                (
                    r#"runewarp_endpoint_tunnel_connection_attempts_total{outcome="connected"}"#,
                    1.0,
                ),
                ("runewarp_endpoint_tunnel_connections", 1.0),
                ("runewarp_endpoint_visitor_credit_available", 256.0),
                ("runewarp_endpoint_stream_handlers_active", 0.0),
            ],
        )
        .await?;

        // Reject: an identity no Tunnel authorizes fails the pinned-identity handshake.
        let stranger = common::generate_endpoint_identity()?;
        let mut endpoint = quinn::Endpoint::client(ephemeral())?;
        endpoint.set_default_client_config(fixture.quic_client_config(&stranger)?);
        let _ = timeout(
            Duration::from_secs(5),
            endpoint.connect(tunnel_addrs[0], "localhost")?,
        )
        .await?;
        eventually(
            relay_metrics,
            &[(
                r#"runewarp_relay_tunnel_connections_rejected_total{reason="unauthorized"}"#,
                1.0,
            )],
        )
        .await?;
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    tokio::select! {
        result = &mut endpoint_run => {
            return Err(format!("endpoint exited early: {:?}", result.err().map(|e| e.to_string())).into());
        }
        result = connected_and_rejected => {
            if let Err(error) = result {
                return Err(format!("{error}\nendpoint: {}\nlogs: {}", scrape(endpoint_metrics).await?, logs().read()).into());
            }
        }
    }

    // Close: graceful Endpoint shutdown withdraws and closes its connection.
    endpoint_stop
        .send(())
        .map_err(|()| "endpoint already stopped")?;
    timeout(Duration::from_secs(10), endpoint_run)
        .await?
        .map_err(|error| error.to_string())?;
    let closed = eventually(
        relay_metrics,
        &[
            (
                r#"runewarp_relay_tunnel_connections_closed_total{reason="closed"}"#,
                1.0,
            ),
            ("runewarp_relay_tunnel_connections", 0.0),
            ("runewarp_relay_tunnels_connected", 0.0),
            (
                "runewarp_relay_tunnel_connection_duration_seconds_count",
                1.0,
            ),
            (
                r#"runewarp_relay_admission_in_use{limit="tunnel_connection_global"}"#,
                0.0,
            ),
        ],
    )
    .await?;
    for reason in ["handshake_failed", "pool_full", "shutdown"] {
        let series =
            format!(r#"runewarp_relay_tunnel_connections_rejected_total{{reason="{reason}"}}"#);
        assert_eq!(sample(&closed, &series), Some(0.0), "{series}");
    }
    for reason in ["dropped", "replaced", "shutdown"] {
        let series =
            format!(r#"runewarp_relay_tunnel_connections_closed_total{{reason="{reason}"}}"#);
        assert_eq!(sample(&closed, &series), Some(0.0), "{series}");
    }

    relay_shutdown.begin_fast();
    timeout(Duration::from_secs(5), relay_task).await???;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metrics_bind_failure_logs_an_error_and_keeps_serving() -> Result<()> {
    let logs = logs();
    let fixture = Fixture::new()?;
    let occupied = std::net::TcpListener::bind(ephemeral())?;
    let taken = occupied.local_addr()?;
    let relay = fixture.bind(vec![ephemeral()], taken).await?;
    assert_eq!(relay.metrics_addr(), None);
    let tunnel_addr = relay.tunnel_addr()?;
    let shutdown = OrderlyShutdown::new(Duration::ZERO, Duration::ZERO);
    let relay_shutdown = shutdown.clone();
    let relay_task = tokio::spawn(async move { relay.run_with_shutdown(&shutdown).await });

    let mut endpoint = quinn::Endpoint::client(ephemeral())?;
    endpoint.set_default_client_config(fixture.quic_client_config(&fixture.authorized)?);
    let connection = timeout(
        Duration::from_secs(5),
        endpoint.connect(tunnel_addr, "localhost")?,
    )
    .await??;
    let tunnel = timeout(
        Duration::from_secs(5),
        runewarp::tunnel::EndpointTunnel::establish(
            connection,
            &fixture.hostname,
            Arc::new(tokio::sync::Semaphore::new(8)),
        ),
    )
    .await??;
    drop(tunnel);

    let expected = format!(
        "ERROR relay metrics listener disabled: config-key=metrics-listeners bind-address={taken}: bind failed:"
    );
    assert!(logs.read().contains(&expected), "{}", logs.read());
    relay_shutdown.begin_fast();
    timeout(Duration::from_secs(5), relay_task).await???;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_listener_metrics_disables_only_occupied_listener_and_serves_others() -> Result<()> {
    let logs = logs();
    let fixture = Fixture::new()?;
    let occupied = std::net::TcpListener::bind(ephemeral())?;
    let taken = occupied.local_addr()?;
    let free = SocketAddr::from((Ipv6Addr::LOCALHOST, 0));

    // Relay with one occupied and one free metrics listener serves on the free one.
    let relay = fixture
        .bind_with_metrics_addrs(vec![ephemeral()], vec![taken, free])
        .await?;
    let bound_relay_metrics = relay.metrics_addrs();
    assert_eq!(bound_relay_metrics.len(), 1);
    let shutdown = OrderlyShutdown::new(Duration::ZERO, Duration::ZERO);
    let relay_shutdown = shutdown.clone();
    let relay_task = tokio::spawn(async move { relay.run_with_shutdown(&shutdown).await });

    let relay_scrape = scrape(bound_relay_metrics[0]).await?;
    assert_eq!(sample(&relay_scrape, "runewarp_relay_ready"), Some(1.0));
    assert!(
        logs.read().contains(&format!(
            "ERROR relay metrics listener disabled: config-key=metrics-listeners bind-address={taken}: bind failed:"
        )),
        "{}",
        logs.read()
    );

    // Endpoint with two free metrics listeners serves /metrics on both, and with one occupied
    // disables only the occupied one.
    let directory = tempfile::tempdir()?;
    let mut settings = endpoint_config(directory.path(), &fixture, 9, ephemeral())?;
    settings.metrics_bind_addresses = vec![taken, ephemeral()];
    let endpoint = EndpointRuntime::prepare(&settings, ephemeral()).await?;
    let bound_endpoint_metrics = endpoint.metrics_addrs();
    assert_eq!(bound_endpoint_metrics.len(), 1);
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let endpoint_run = endpoint.run(async move {
        let _ = stop_rx.await;
        Ok(ShutdownMode::Fast)
    });
    tokio::pin!(endpoint_run);
    let endpoint_scrape = tokio::select! {
        result = &mut endpoint_run => {
            return Err(format!("endpoint exited early: {:?}", result.err().map(|e| e.to_string())).into());
        }
        scraped = scrape(bound_endpoint_metrics[0]) => scraped?,
    };
    assert_eq!(
        sample(&endpoint_scrape, "runewarp_endpoint_tunnel_connections"),
        Some(0.0)
    );
    assert!(
        logs.read().contains(&format!(
            "ERROR endpoint metrics listener disabled: config-key=metrics-listeners bind-address={taken}: bind failed:"
        )),
        "{}",
        logs.read()
    );

    let _ = stop_tx.send(());
    timeout(Duration::from_secs(5), endpoint_run)
        .await?
        .map_err(|error| error.to_string())?;
    relay_shutdown.begin_fast();
    timeout(Duration::from_secs(5), relay_task).await???;
    Ok(())
}

fn client_hello(hostname: &str) -> Result<Vec<u8>> {
    let tls_config = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let mut tls = rustls::ClientConnection::new(
        Arc::new(tls_config),
        rustls::pki_types::ServerName::try_from(hostname.to_owned())?,
    )?;
    let mut hello = Vec::new();
    tls.write_tls(&mut hello)?;
    Ok(hello)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scrapes_track_visitor_stages_latency_and_bytes_on_both_roles() -> Result<()> {
    logs();
    let fixture = Fixture::new()?;
    let tunnel_addrs = dual_stack_tunnel_addrs()?;
    let relay = fixture.bind(tunnel_addrs.clone(), ephemeral()).await?;
    let relay_metrics = relay.metrics_addr().expect("relay metrics bound");
    let public = relay.visitor_addr()?;
    let shutdown = OrderlyShutdown::new(Duration::ZERO, Duration::ZERO);
    let relay_shutdown = shutdown.clone();
    let relay_task = tokio::spawn(async move { relay.run_with_shutdown(&shutdown).await });

    // A plain TCP backend: passthrough forwards the Visitor's bytes untouched.
    let backend = tokio::net::TcpListener::bind(ephemeral()).await?;
    let backend_address = backend.local_addr()?.to_string();
    let backend_task = tokio::spawn(async move {
        let (mut stream, _) = backend.accept().await?;
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await?;
        stream.write_all(b"pong").await?;
        stream.shutdown().await?;
        Ok::<_, std::io::Error>(received.len())
    });

    let directory = tempfile::tempdir()?;
    let settings = endpoint_config_with_backend(
        directory.path(),
        &fixture,
        tunnel_addrs[0].port(),
        ephemeral(),
        &backend_address,
    )?;
    let endpoint =
        EndpointRuntime::prepare(&settings, SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))).await?;
    let endpoint_metrics = endpoint.metrics_addr().expect("endpoint metrics bound");
    let (endpoint_stop, endpoint_stopped) = oneshot::channel::<()>();
    let endpoint_run = endpoint.run(async move {
        let _ = endpoint_stopped.await;
        Ok(ShutdownMode::Fast)
    });
    tokio::pin!(endpoint_run);

    let hello = client_hello("app.example.test")?;
    let visitors = async {
        eventually(relay_metrics, &[("runewarp_relay_tunnels_connected", 1.0)]).await?;

        // An unauthorized hostname is rejected with a typed reason.
        let mut stranger = TcpStream::connect(public).await?;
        stranger
            .write_all(&client_hello("other.example.test")?)
            .await?;
        let _ = timeout(Duration::from_secs(5), stranger.read(&mut [0])).await?;

        let mut visitor = TcpStream::connect(public).await?;
        visitor.write_all(&hello).await?;
        visitor.write_all(b"ping").await?;
        visitor.shutdown().await?;
        let mut response = Vec::new();
        timeout(Duration::from_secs(5), visitor.read_to_end(&mut response)).await??;
        assert_eq!(response, b"pong");
        let received = timeout(Duration::from_secs(5), backend_task).await???;
        assert_eq!(received, hello.len() + 4);

        let visitor_bytes = (hello.len() + 4) as f64;
        let relay_text = eventually(
            relay_metrics,
            &[
                ("runewarp_relay_visitors_accepted_total", 2.0),
                (
                    r#"runewarp_relay_visitors_rejected_total{reason="unauthorized_hostname"}"#,
                    1.0,
                ),
                ("runewarp_relay_visitors_placed_total", 1.0),
                (r#"runewarp_relay_visitors_closed_total{outcome="ok"}"#, 1.0),
                ("runewarp_relay_visitors_active", 0.0),
                (
                    r#"runewarp_relay_visitor_bytes_total{direction="from_visitor"}"#,
                    visitor_bytes,
                ),
                (
                    r#"runewarp_relay_visitor_bytes_total{direction="to_visitor"}"#,
                    4.0,
                ),
                ("runewarp_relay_visitor_duration_seconds_count", 1.0),
                (
                    "runewarp_relay_visitor_stream_open_duration_seconds_count",
                    1.0,
                ),
            ],
        )
        .await?;
        let rejected: f64 = relay_text
            .lines()
            .filter(|line| line.starts_with("runewarp_relay_visitors_rejected_total{"))
            .filter_map(|line| line.rsplit_once(' ')?.1.parse::<f64>().ok())
            .sum();
        assert_eq!(rejected, 1.0, "{relay_text}");
        eventually(
            endpoint_metrics,
            &[
                ("runewarp_endpoint_visitors_handled_total", 1.0),
                ("runewarp_endpoint_visitors_active", 0.0),
                (
                    "runewarp_endpoint_backend_connect_duration_seconds_count",
                    1.0,
                ),
                ("runewarp_endpoint_backend_connect_failures_total", 0.0),
                (
                    r#"runewarp_endpoint_backend_bytes_total{direction="to_backend"}"#,
                    visitor_bytes,
                ),
                (
                    r#"runewarp_endpoint_backend_bytes_total{direction="from_backend"}"#,
                    4.0,
                ),
            ],
        )
        .await?;
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    tokio::select! {
        result = &mut endpoint_run => {
            return Err(format!("endpoint exited early: {:?}", result.err().map(|e| e.to_string())).into());
        }
        result = visitors => {
            if let Err(error) = result {
                return Err(format!("{error}\nendpoint: {}\nlogs: {}", scrape(endpoint_metrics).await?, logs().read()).into());
            }
        }
    }

    endpoint_stop
        .send(())
        .map_err(|()| "endpoint already stopped")?;
    timeout(Duration::from_secs(10), endpoint_run)
        .await?
        .map_err(|error| error.to_string())?;
    relay_shutdown.begin_fast();
    timeout(Duration::from_secs(5), relay_task).await???;
    Ok(())
}
