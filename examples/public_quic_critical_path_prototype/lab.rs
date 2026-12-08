//! PROTOTYPE lab plumbing: certificates, Quinn configs, real Local backends (Quinn + h3, Caddy),
//! and an HTTP/3 Visitor.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Buf, Bytes};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::endpoint::EndpointSide;
use crate::relay::{Relay, RelayConfig};
use crate::shim::Shim;

pub type Error = Box<dyn std::error::Error + Send + Sync>;

pub struct Cert {
    pub der: CertificateDer<'static>,
    key: Vec<u8>,
}

impl Cert {
    pub fn new(names: &[&str]) -> Self {
        let cert = rcgen::generate_simple_self_signed(
            names.iter().map(|n| n.to_string()).collect::<Vec<_>>(),
        )
        .unwrap();
        Self {
            der: cert.cert.der().clone(),
            key: cert.signing_key.serialize_der(),
        }
    }
    pub fn from_der(der: Vec<u8>, key: Vec<u8>) -> Self {
        Self {
            der: CertificateDer::from(der),
            key,
        }
    }
    pub fn key_der(&self) -> &[u8] {
        &self.key
    }
    fn key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.clone()))
    }
}

pub fn server_config(
    cert: &Cert,
    alpn: &[u8],
    transport: quinn::TransportConfig,
) -> quinn::ServerConfig {
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der.clone()], cert.key())
        .unwrap();
    tls.alpn_protocols = vec![alpn.to_vec()];
    tls.max_early_data_size = u32::MAX;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
    ));
    config.transport_config(Arc::new(transport));
    config
}

pub fn client_config(
    roots: &[CertificateDer<'static>],
    alpn: &[u8],
    transport: quinn::TransportConfig,
) -> quinn::ClientConfig {
    let mut store = rustls::RootCertStore::empty();
    for root in roots {
        store.add(root.clone()).unwrap();
    }
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(store)
        .with_no_client_auth();
    tls.alpn_protocols = vec![alpn.to_vec()];
    let mut config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
    ));
    config.transport_config(Arc::new(transport));
    config
}

pub fn tunnel_transport(
    min_mtu: u16,
    black_hole_cooldown: Option<Duration>,
) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.min_mtu(min_mtu).initial_mtu(min_mtu);
    if let Some(cooldown) = black_hole_cooldown {
        let mut mtud = quinn::MtuDiscoveryConfig::default();
        mtud.black_hole_cooldown(cooldown);
        transport.mtu_discovery_config(Some(mtud));
    }
    transport.datagram_receive_buffer_size(Some(4 << 20));
    transport.datagram_send_buffer_size(4 << 20);
    transport.keep_alive_interval(Some(Duration::from_millis(500)));
    transport
}

// ---------------------------------------------------------------------------------------------
// Local backend: Quinn + h3

pub struct QuinnBackend {
    pub addr: SocketAddr,
    pub conns: Arc<Mutex<Vec<quinn::Connection>>>,
    _endpoint: quinn::Endpoint,
}

pub async fn quinn_backend(
    cert: &Cert,
    force_retry: bool,
    cid_lifetime: Option<Duration>,
) -> QuinnBackend {
    let mut endpoint_config = quinn::EndpointConfig::default();
    if let Some(lifetime) = cid_lifetime {
        endpoint_config.cid_generator(move || {
            let mut generator = quinn_proto::RandomConnectionIdGenerator::new(8);
            generator.set_lifetime(lifetime);
            Box::new(generator)
        });
    }
    let config = server_config(cert, b"h3", quinn::TransportConfig::default());
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let endpoint = quinn::Endpoint::new(
        endpoint_config,
        Some(config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    let addr = endpoint.local_addr().unwrap();
    let conns = Arc::new(Mutex::new(Vec::new()));
    let accept = endpoint.clone();
    let accepted = conns.clone();
    tokio::spawn(async move {
        while let Some(incoming) = accept.accept().await {
            if force_retry && !incoming.remote_address_validated() {
                let _ = incoming.retry();
                continue;
            }
            let accepted = accepted.clone();
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                accepted.lock().unwrap().push(conn.clone());
                let _ = serve_h3(conn).await;
            });
        }
    });
    QuinnBackend {
        addr,
        conns,
        _endpoint: endpoint,
    }
}

async fn serve_h3(conn: quinn::Connection) -> Result<(), Error> {
    let mut h3 = h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn)).await?;
    while let Ok(Some(resolver)) = h3.accept().await {
        tokio::spawn(async move {
            let Ok((request, mut stream)) = resolver.resolve_request().await else {
                return;
            };
            let body = if request.uri().path() == "/big" {
                vec![b'x'; 300_000]
            } else {
                format!("hello from quinn backend {}", request.uri().path()).into_bytes()
            };
            let response = http::Response::builder()
                .status(200)
                .header("server", "quinn-h3-backend")
                .body(())
                .unwrap();
            if stream.send_response(response).await.is_ok() {
                let _ = stream.send_data(Bytes::from(body)).await;
                let _ = stream.finish().await;
            }
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Local backend: Caddy (quic-go)

pub struct Caddy {
    pub addr: SocketAddr,
    pub root: CertificateDer<'static>,
    child: Child,
}

impl Drop for Caddy {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

fn free_port() -> u16 {
    loop {
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = udp.local_addr().unwrap().port();
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

pub async fn caddy(dir: &Path, hostname: &str) -> Option<Caddy> {
    if Command::new("caddy").arg("version").output().is_err() {
        return None;
    }
    let port = free_port();
    let www = dir.join("www");
    std::fs::create_dir_all(&www).unwrap();
    std::fs::write(www.join("index.html"), "hello from caddy").unwrap();
    std::fs::write(www.join("big"), vec![b'x'; 300_000]).unwrap();
    let data = dir.join("data");
    let caddyfile = format!(
        "{{\n  admin off\n  skip_install_trust\n  auto_https disable_redirects\n  storage file_system {data}\n  servers {{\n    protocols h1 h2 h3\n  }}\n}}\nhttps://{hostname}:{port} {{\n  bind 127.0.0.1\n  tls internal\n  root * {www}\n  file_server\n}}\n",
        data = data.display(),
        www = www.display()
    );
    let file = dir.join("Caddyfile");
    std::fs::write(&file, caddyfile).unwrap();
    let child = Command::new("caddy")
        .args(["run", "--adapter", "caddyfile", "--config"])
        .arg(&file)
        .env("XDG_DATA_HOME", dir.join("xdg-data"))
        .env("XDG_CONFIG_HOME", dir.join("xdg-config"))
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(dir.join("caddy.log")).unwrap())
        .spawn()
        .ok()?;
    let root_path: PathBuf = data.join("pki/authorities/local/root.crt");
    for _ in 0..100 {
        if root_path.exists() {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let pem = std::fs::read_to_string(&root_path).ok()?;
            let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
            use base64::Engine;
            let der = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
            return Some(Caddy {
                addr: SocketAddr::from(([127, 0, 0, 1], port)),
                root: CertificateDer::from(der),
                child,
            });
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    None
}

// ---------------------------------------------------------------------------------------------
// Visitor

pub fn visitor_endpoint(roots: &[CertificateDer<'static>]) -> quinn::Endpoint {
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(client_config(
        roots,
        b"h3",
        quinn::TransportConfig::default(),
    ));
    endpoint
}

pub struct H3Visitor {
    pub conn: quinn::Connection,
    send: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    _driver: tokio::task::JoinHandle<()>,
}

impl H3Visitor {
    pub async fn connect(
        endpoint: &quinn::Endpoint,
        addr: SocketAddr,
        sni: &str,
    ) -> Result<Self, Error> {
        let conn =
            tokio::time::timeout(Duration::from_secs(5), endpoint.connect(addr, sni)?).await??;
        let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(conn.clone())).await?;
        let driver = tokio::spawn(async move {
            let _ = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        Ok(Self {
            conn,
            send,
            _driver: driver,
        })
    }

    /// GET and return (status, body bytes, server header).
    pub async fn get(&mut self, host: &str, path: &str) -> Result<(u16, usize, String), Error> {
        let fut = async {
            let request = http::Request::get(format!("https://{host}{path}"))
                .body(())
                .unwrap();
            let mut stream = self.send.send_request(request).await?;
            stream.finish().await?;
            let response = stream.recv_response().await?;
            let server = response
                .headers()
                .get("server")
                .map(|v| v.to_str().unwrap_or("").to_string())
                .unwrap_or_default();
            let mut len = 0;
            while let Some(chunk) = stream.recv_data().await? {
                len += chunk.remaining();
            }
            Ok::<_, Error>((response.status().as_u16(), len, server))
        };
        tokio::time::timeout(Duration::from_secs(5), fut).await?
    }
}

// ---------------------------------------------------------------------------------------------
// Relay + Endpoint wiring

pub struct LabOptions {
    pub services: HashMap<String, SocketAddr>,
    pub quic_hostnames: Vec<&'static str>,
    pub relay_hostnames: Vec<&'static str>,
    pub tunnel_sni: &'static str,
    pub idle_timeout: Duration,
    pub min_mtu: u16,
    pub via_shim: bool,
    pub black_hole_cooldown: Option<Duration>,
    pub rebind_budget: bool,
    pub fanout_ambiguous: bool,
}

impl Default for LabOptions {
    fn default() -> Self {
        Self {
            services: HashMap::new(),
            quic_hostnames: vec![],
            relay_hostnames: vec!["relay.test"],
            tunnel_sni: "relay.test",
            idle_timeout: Duration::from_secs(30),
            min_mtu: 1200,
            via_shim: false,
            black_hole_cooldown: None,
            rebind_budget: false,
            fanout_ambiguous: false,
        }
    }
}

pub struct Lab {
    pub relay: Arc<Relay>,
    pub endpoint: Option<Arc<EndpointSide>>,
    pub tunnel_shim: Option<Arc<Shim>>,
    pub relay_cert: Cert,
    pub tunnel_error: Option<String>,
}

pub async fn lab(options: LabOptions) -> Lab {
    let relay_cert = Cert::new(&["relay.test", "relay-alias.test", "unlisted-alias.test"]);
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let relay = Relay::start(
        socket,
        server_config(
            &relay_cert,
            b"h3",
            tunnel_transport(options.min_mtu, options.black_hole_cooldown),
        ),
        RelayConfig {
            relay_hostnames: options
                .relay_hostnames
                .iter()
                .map(|s| s.to_string())
                .collect(),
            quic_hostnames: options
                .quic_hostnames
                .iter()
                .map(|s| s.to_string())
                .collect(),
            idle_timeout: options.idle_timeout,
            rebind_budget: options.rebind_budget,
            fanout_ambiguous: options.fanout_ambiguous,
        },
    )
    .await
    .unwrap();
    let tunnel_shim = if options.via_shim {
        Some(Shim::start(relay.addr).await)
    } else {
        None
    };
    let target = tunnel_shim
        .as_ref()
        .map(|s| s.inside_addr)
        .unwrap_or(relay.addr);
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(client_config(
        &[relay_cert.der.clone()],
        b"h3",
        tunnel_transport(options.min_mtu, options.black_hole_cooldown),
    ));
    let connected = tokio::time::timeout(
        Duration::from_secs(5),
        EndpointSide::connect(endpoint, target, options.tunnel_sni, options.services),
    )
    .await;
    let (endpoint, tunnel_error) = match connected {
        Ok(Ok(side)) => (Some(side), None),
        Ok(Err(err)) => (None, Some(err.to_string())),
        Err(_) => (None, Some("timeout".into())),
    };
    if endpoint.is_some() {
        // Let the Relay register the Tunnel's control stream.
        for _ in 0..50 {
            if relay.tunnel_connection().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    Lab {
        relay,
        endpoint,
        tunnel_shim,
        relay_cert,
        tunnel_error,
    }
}

/// Wait until the Tunnel's application-datagram ceiling admits a framed 1200-byte Initial.
pub async fn wait_for_ceiling(
    lab: &Lab,
    need: usize,
    limit: Duration,
) -> (Option<usize>, Duration) {
    let start = std::time::Instant::now();
    loop {
        let ceiling = lab.relay.tunnel_ceiling();
        if ceiling.is_some_and(|c| c >= need) || start.elapsed() > limit {
            return (ceiling, start.elapsed());
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}
