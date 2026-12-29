//! Live TCP tests for the HTTP redirect listener against a bound Relay.
use super::http_redirect::RedirectWritePauseHandle;
use super::*;
use crate::{RelayTunnelConfig, TunnelId, VisitorTcpAddresses};
use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const RELAY: &str = "tunnel.example.test";
const IDENTITY: &str = "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md";

struct Fixture {
    redirect: SocketAddr,
    visitor: SocketAddr,
    router: TunnelRouter,
    metrics: RelayMetrics,
    drain: RelayDrain,
    shutdown: OrderlyShutdown,
    write_pause: RedirectWritePauseHandle,
    task: tokio::task::JoinHandle<io::Result<()>>,
}

#[derive(Clone)]
struct Options {
    admission: RelayAdmission,
    https_port: u16,
    limits: HttpRedirectLimits,
    proxy: Option<Vec<crate::TrustedNetwork>>,
    graceful: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            admission: RelayAdmission::Static,
            https_port: 443,
            limits: HttpRedirectLimits {
                deadline: Duration::from_millis(500),
                ..HttpRedirectLimits::with_max_connections(256)
            },
            proxy: None,
            graceful: Duration::from_secs(5),
        }
    }
}

fn tunnel(id: Option<&str>, hostnames: &[&str]) -> RelayTunnelConfig {
    RelayTunnelConfig {
        id: id.map(|id| TunnelId::parse(id).expect("literal Tunnel ID")),
        public_hostnames: hostnames
            .iter()
            .map(|hostname| {
                crate::PublicHostnamePattern::try_from(*hostname).expect("literal hostname")
            })
            .collect(),
        authorized_endpoint_identities: vec![IDENTITY.parse().expect("literal identity")],
        http_redirect: true,
        visitor_networks: None,
    }
}

async fn start(options: Options) -> Result<Fixture, Box<dyn std::error::Error>> {
    let hostname = RelayHostname::try_from(RELAY).expect("literal hostname");
    let authorization = match options.admission {
        RelayAdmission::Static => RelayAuthorization::from_static_tunnels(
            &hostname,
            &[tunnel(
                None,
                &["app.example.test", "*.preview.example.test"],
            )],
        )?,
        RelayAdmission::Managed => RelayAuthorization::empty_managed(),
    };
    let cert = rcgen::generate_simple_self_signed(vec![RELAY.to_owned()])?;
    let (proxy_protocol, trusted) = match options.proxy.clone() {
        Some(networks) => (Some(crate::ProxyProtocolVersion::V2), networks),
        None => (None, Vec::new()),
    };
    let visitor_bind_addrs: Vec<SocketAddr> = vec!["127.0.0.1:0".parse()?];
    let tunnel_connection_bind_addrs: Vec<SocketAddr> = vec!["127.0.0.1:0".parse()?];
    let visitor_targets = visitor_bind_addrs
        .iter()
        .copied()
        .map(crate::listener_socket::ListenerBindTarget::explicit)
        .collect();
    let tunnel_targets = tunnel_connection_bind_addrs
        .iter()
        .copied()
        .map(crate::listener_socket::ListenerBindTarget::explicit)
        .collect();
    let relay = Relay::bind_with_admission_limits_and_proxy(
        RelayBindConfig {
            visitor_bind_addrs,
            tunnel_connection_bind_addrs,
            readiness_bind_addrs: Vec::new(),
            metrics_bind_addrs: Vec::new(),
            relay_hostname: hostname,
            authorization: authorization.clone(),
            visitor_tls_config: None,
            quic_server_config: crate::make_relay_tunnel_h3_config(
                vec![cert.cert.der().clone()],
                PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
                Arc::new(authorization),
            )?,
            admission: options.admission,
            transport_keys: crate::RelayTransportKeys::generate(),
        },
        visitor_targets,
        tunnel_targets,
        RelayAdmissionLimits::default(),
        proxy_protocol,
        trusted,
        None,
        crate::RelayRuntimeGeneration::generate(),
        Some((
            HttpRedirectSettings {
                bind_addrs: vec!["127.0.0.1:0".parse()?],
                https_port: options.https_port,
            },
            options.limits,
        )),
    )
    .await?;
    let redirect = relay.http_redirect_addrs()[0];
    let write_pause = relay
        .http_redirect
        .as_ref()
        .expect("redirect listener")
        .write_pause_handle();
    let visitor = relay.visitor_addr()?;
    let router = relay.tunnel_router.clone();
    let metrics = relay.metrics();
    let drain = relay.drain.clone();
    let shutdown = OrderlyShutdown::new(options.graceful, Duration::ZERO);
    let running = shutdown.clone();
    let task = tokio::spawn(async move { relay.run_with_shutdown(&running).await });
    Ok(Fixture {
        redirect,
        visitor,
        router,
        metrics,
        drain,
        shutdown,
        write_pause,
        task,
    })
}

impl Fixture {
    async fn stop(self) -> Result<(), Box<dyn std::error::Error>> {
        self.shutdown.begin_graceful();
        timeout(Duration::from_secs(5), self.task).await???;
        Ok(())
    }

    async fn apply(&self, tunnels: &[RelayTunnelConfig]) -> io::Result<()> {
        let relay = RelayHostname::try_from(RELAY).expect("literal hostname");
        self.router
            .replace_authorization(&relay, &crate::relay::authorization::without_peers(tunnels))
            .await
            .map(|_| ())
    }

    fn metric(&self, line_prefix: &str) -> String {
        let rendered = self.metrics.render();
        rendered
            .lines()
            .find(|line| line.starts_with(line_prefix))
            .map(|line| line[line_prefix.len()..].trim().to_owned())
            .unwrap_or_else(|| panic!("missing {line_prefix} in\n{rendered}"))
    }
}

/// Send `request` and read until the Relay closes, returning everything it wrote.
async fn exchange(address: SocketAddr, request: &[u8]) -> io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(address).await?;
    stream.write_all(request).await?;
    read_to_close(&mut stream).await
}

async fn read_to_close(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut response = Vec::new();
    match timeout(Duration::from_secs(3), stream.read_to_end(&mut response)).await {
        Ok(Ok(_)) => Ok(response),
        // Closing with unread request bytes may reset the socket after the response.
        Ok(Err(error)) if error.kind() == io::ErrorKind::ConnectionReset => Ok(response),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Relay kept the socket open",
        )),
    }
}

fn get(host: &str, target: &str) -> Vec<u8> {
    format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: test\r\n\r\n").into_bytes()
}

struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Response {
    fn parse(bytes: &[u8]) -> Self {
        let text = std::str::from_utf8(bytes).expect("ASCII response");
        let (head, body) = text.split_once("\r\n\r\n").expect("complete response head");
        let mut lines = head.split("\r\n");
        let status = lines
            .next()
            .and_then(|line| line.split(' ').nth(1))
            .and_then(|code| code.parse().ok())
            .expect("status line");
        let headers = lines
            .map(|line| {
                let (name, value) = line.split_once(':').expect("header line");
                (name.to_ascii_lowercase(), value.trim().to_owned())
            })
            .collect();
        Self {
            status,
            headers,
            body: body.as_bytes().to_vec(),
        }
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// Every non-2xx answer is empty, uncacheable and closes the connection.
    fn assert_closing_empty(&self, status: u16) {
        assert_eq!(self.status, status);
        assert_eq!(self.header("cache-control"), Some("no-store"));
        assert_eq!(self.header("connection"), Some("close"));
        assert_eq!(self.header("content-length"), Some("0"));
        assert!(self.body.is_empty());
    }
}

async fn status_of(address: SocketAddr, request: &[u8]) -> io::Result<Response> {
    Ok(Response::parse(&exchange(address, request).await?))
}

#[tokio::test]
async fn static_relay_redirects_authorized_hostnames_without_a_connected_endpoint()
-> Result<(), Box<dyn std::error::Error>> {
    let relay = start(Options::default()).await?;
    for method in ["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"] {
        let response = status_of(
            relay.redirect,
            format!(
                "{method} /a%2Fb?x=%20y HTTP/1.1\r\nHost: App.Example.Test:80\r\nContent-Length: 0\r\n\r\n"
            )
            .as_bytes(),
        )
        .await?;
        response.assert_closing_empty(308);
        assert_eq!(
            response.header("location"),
            Some("https://app.example.test/a%2Fb?x=%20y"),
            "{method}"
        );
    }
    let wildcard = status_of(relay.redirect, &get("pr-7.preview.example.test", "//x")).await?;
    assert_eq!(
        wildcard.header("location"),
        Some("https://pr-7.preview.example.test//x")
    );
    let http10 = status_of(
        relay.redirect,
        b"GET /old HTTP/1.0\r\nHost: app.example.test\r\n\r\n",
    )
    .await?;
    assert_eq!(http10.status, 308);
    assert_eq!(
        http10.header("location"),
        Some("https://app.example.test/old")
    );
    relay.stop().await
}

#[tokio::test]
async fn configured_https_port_is_written_into_location() -> Result<(), Box<dyn std::error::Error>>
{
    let relay = start(Options {
        https_port: 8443,
        ..Options::default()
    })
    .await?;
    let response = status_of(relay.redirect, &get("app.example.test:8080", "/p")).await?;
    assert_eq!(
        response.header("location"),
        Some("https://app.example.test:8443/p")
    );
    relay.stop().await
}

#[tokio::test]
async fn unknown_and_relay_hostnames_get_identical_misdirected_responses()
-> Result<(), Box<dyn std::error::Error>> {
    let relay = start(Options::default()).await?;
    let unknown = exchange(relay.redirect, &get("other.example.test", "/secret")).await?;
    let relay_host = exchange(relay.redirect, &get(RELAY, "/secret")).await?;
    let deep = exchange(relay.redirect, &get("a.b.preview.example.test", "/")).await?;
    let parsed = Response::parse(&unknown);
    parsed.assert_closing_empty(421);
    assert_eq!(
        parsed.header("date"),
        None,
        "a Date header would make answers differ"
    );
    assert_eq!(unknown, relay_host);
    assert_eq!(unknown, deep);
    relay.stop().await
}

#[tokio::test]
async fn malformed_requests_get_bad_request() -> Result<(), Box<dyn std::error::Error>> {
    let relay = start(Options::default()).await?;
    for request in [
        b"GET / HTTP/1.1\r\n\r\n".to_vec(),
        b"GET / HTTP/1.0\r\n\r\n".to_vec(),
        b"GET / HTTP/1.1\r\nHost: app.example.test\r\nHost: app.example.test\r\n\r\n".to_vec(),
        get("127.0.0.1", "/"),
        get("*.preview.example.test", "/"),
        get("app.example.test:x", "/"),
        b"CONNECT app.example.test:443 HTTP/1.1\r\nHost: app.example.test\r\n\r\n".to_vec(),
        b"OPTIONS * HTTP/1.1\r\nHost: app.example.test\r\n\r\n".to_vec(),
        b"GET http://other.example.test/ HTTP/1.1\r\nHost: app.example.test\r\n\r\n".to_vec(),
        b"GET https://app.example.test/ HTTP/1.1\r\nHost: app.example.test\r\n\r\n".to_vec(),
    ] {
        let response = status_of(relay.redirect, &request).await?;
        response.assert_closing_empty(400);
        assert_eq!(response.header("location"), None);
    }
    relay.stop().await
}

#[tokio::test]
async fn garbage_oversized_heads_and_timeouts_drop_without_a_response()
-> Result<(), Box<dyn std::error::Error>> {
    let relay = start(Options::default()).await?;
    let garbage = exchange(relay.redirect, b"\x16\x03\x01\x00\x05hello\r\n\r\n").await?;
    assert!(garbage.is_empty(), "{garbage:?}");
    let control = exchange(
        relay.redirect,
        b"GET /a\x01b HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
    )
    .await?;
    assert!(control.is_empty(), "{control:?}");
    let oversized = format!(
        "GET / HTTP/1.1\r\nHost: app.example.test\r\nX-Pad: {}\r\n\r\n",
        "a".repeat(16 * 1024)
    );
    let oversized = exchange(relay.redirect, oversized.as_bytes()).await?;
    assert!(oversized.is_empty(), "{oversized:?}");
    // A partial head is dropped at the connection deadline.
    let stalled = exchange(relay.redirect, b"GET / HTTP/1.1\r\nHost: app").await?;
    assert!(stalled.is_empty(), "{stalled:?}");
    assert_eq!(
        relay.metric("runewarp_relay_http_redirects_total{outcome=\"parse_failed\"}"),
        "3"
    );
    assert_eq!(
        relay.metric("runewarp_relay_http_redirects_total{outcome=\"timeout\"}"),
        "1"
    );
    relay.stop().await
}

#[tokio::test]
async fn expect_continue_uploads_get_the_redirect_without_continue_or_body_reads()
-> Result<(), Box<dyn std::error::Error>> {
    let relay = start(Options::default()).await?;
    let mut stream = TcpStream::connect(relay.redirect).await?;
    stream
        .write_all(
            b"POST /upload HTTP/1.1\r\nHost: app.example.test\r\nExpect: 100-continue\r\nContent-Length: 1073741824\r\n\r\n",
        )
        .await?;
    // No body byte is ever sent; the final answer must arrive anyway.
    let response = read_to_close(&mut stream).await?;
    let text = String::from_utf8_lossy(&response);
    assert!(!text.contains("100 Continue"), "{text}");
    let response = Response::parse(&response);
    response.assert_closing_empty(308);
    assert_eq!(
        response.header("location"),
        Some("https://app.example.test/upload")
    );
    relay.stop().await
}

#[tokio::test]
async fn managed_relay_answers_503_until_first_apply_then_follows_snapshots()
-> Result<(), Box<dyn std::error::Error>> {
    let relay = start(Options {
        admission: RelayAdmission::Managed,
        ..Options::default()
    })
    .await?;
    status_of(relay.redirect, &get("app.example.test", "/"))
        .await?
        .assert_closing_empty(503);
    // An invalid first apply commits nothing and keeps the Relay not ready.
    let invalid = relay
        .apply(&[
            tunnel(Some("tunnel-1"), &["app.example.test"]),
            tunnel(Some("tunnel-2"), &["app.example.test"]),
        ])
        .await;
    assert!(invalid.is_err());
    status_of(relay.redirect, &get("app.example.test", "/"))
        .await?
        .assert_closing_empty(503);
    // A valid empty first publication completes first apply.
    relay.apply(&[]).await?;
    status_of(relay.redirect, &get("app.example.test", "/"))
        .await?
        .assert_closing_empty(421);
    relay
        .apply(&[tunnel(Some("tunnel-1"), &["app.example.test"])])
        .await?;
    let added = status_of(relay.redirect, &get("app.example.test", "/")).await?;
    assert_eq!(added.status, 308, "offline Endpoints still redirect");

    // A socket opened before revocation, whose head completes after it, sees the revocation.
    let mut early = TcpStream::connect(relay.redirect).await?;
    early
        .write_all(b"GET / HTTP/1.1\r\nHost: app.example")
        .await?;
    let revoked_unknown = exchange(relay.redirect, &get("never.example.test", "/")).await?;
    relay.apply(&[]).await?;
    early.write_all(b".test\r\n\r\n").await?;
    let revoked = read_to_close(&mut early).await?;
    Response::parse(&revoked).assert_closing_empty(421);
    assert_eq!(
        revoked, revoked_unknown,
        "revoked and unknown must match on the wire"
    );
    assert_eq!(
        revoked,
        exchange(relay.redirect, &get("app.example.test", "/")).await?
    );

    // Rollback to the earlier input redirects again.
    relay
        .apply(&[tunnel(Some("tunnel-1"), &["app.example.test"])])
        .await?;
    assert_eq!(
        status_of(relay.redirect, &get("app.example.test", "/"))
            .await?
            .status,
        308
    );
    relay.stop().await
}

fn opted_out(tunnel: RelayTunnelConfig) -> RelayTunnelConfig {
    RelayTunnelConfig {
        http_redirect: false,
        ..tunnel
    }
}

#[tokio::test]
async fn opted_out_hostnames_get_the_unknown_hostname_answer_byte_for_byte()
-> Result<(), Box<dyn std::error::Error>> {
    let relay = start(Options {
        admission: RelayAdmission::Managed,
        ..Options::default()
    })
    .await?;
    relay
        .apply(&[opted_out(tunnel(
            Some("tunnel-1"),
            &["app.example.test", "*.preview.example.test"],
        ))])
        .await?;

    for (opted_out, unknown) in [
        (
            get("app.example.test", "/secret"),
            get("other.example.test", "/secret"),
        ),
        (
            get("pr-1.preview.example.test", "/?q=1"),
            get("pr-1.other.example.test", "/?q=1"),
        ),
        (
            b"HEAD / HTTP/1.0\r\nHost: APP.example.test:80\r\n\r\n".to_vec(),
            b"HEAD / HTTP/1.0\r\nHost: OTHER.example.test:80\r\n\r\n".to_vec(),
        ),
    ] {
        let opted_out = exchange(relay.redirect, &opted_out).await?;
        Response::parse(&opted_out).assert_closing_empty(421);
        assert_eq!(opted_out, exchange(relay.redirect, &unknown).await?);
    }
    assert_eq!(
        relay.metric("runewarp_relay_http_redirects_total{outcome=\"disabled\"}"),
        "3"
    );
    assert_eq!(
        relay.metric("runewarp_relay_http_redirects_total{outcome=\"unauthorized_hostname\"}"),
        "3"
    );
    relay.stop().await
}

#[tokio::test]
async fn flipping_only_the_flag_changes_the_answer_but_not_https_routing_or_live_work()
-> Result<(), Box<dyn std::error::Error>> {
    let relay = start(Options {
        admission: RelayAdmission::Managed,
        ..Options::default()
    })
    .await?;
    let enabled = tunnel(Some("tunnel-1"), &["app.example.test"]);
    relay.apply(std::slice::from_ref(&enabled)).await?;
    let unknown = exchange(relay.redirect, &get("other.example.test", "/")).await?;
    assert_eq!(
        status_of(relay.redirect, &get("app.example.test", "/"))
            .await?
            .status,
        308
    );

    let relay_hostname = RelayHostname::try_from(RELAY).expect("literal hostname");
    let dispatch = relay
        .router
        .replace_authorization(&relay_hostname, &[(opted_out(enabled.clone()), None)])
        .await?;
    assert_eq!(
        (dispatch.connections_closed, dispatch.streams_reset),
        (0, 0),
        "a flag flip revokes no live Tunnel work"
    );
    assert_eq!(
        exchange(relay.redirect, &get("app.example.test", "/")).await?,
        unknown
    );

    // HTTPS still routes the hostname: with no Endpoint connected it is not unauthorized.
    let mut visitor = tls_visitor(relay.visitor, "app.example.test").await?;
    read_to_close(&mut visitor).await?;
    assert_eq!(
        relay.metric("runewarp_relay_visitors_rejected_total{reason=\"no_tunnel_connection\"}"),
        "1"
    );
    assert_eq!(
        relay.metric("runewarp_relay_visitors_rejected_total{reason=\"unauthorized_hostname\"}"),
        "0"
    );

    let dispatch = relay
        .router
        .replace_authorization(&relay_hostname, &[(enabled, None)])
        .await?;
    assert_eq!(
        (dispatch.connections_closed, dispatch.streams_reset),
        (0, 0)
    );
    assert_eq!(
        status_of(relay.redirect, &get("app.example.test", "/"))
            .await?
            .status,
        308
    );
    relay.stop().await
}

fn proxy_header(source: &str) -> Vec<u8> {
    VisitorTcpAddresses {
        source: source.parse().expect("literal address"),
        destination: "192.0.2.1:80".parse().expect("literal address"),
    }
    .encode_proxy_v2()
}

#[tokio::test]
async fn proxy_v2_is_enforced_before_http_parsing() -> Result<(), Box<dyn std::error::Error>> {
    let relay = start(Options {
        proxy: Some(vec!["127.0.0.0/8".parse()?]),
        ..Options::default()
    })
    .await?;
    let mut request = proxy_header("198.51.100.7:4000");
    request.extend(get("app.example.test", "/"));
    assert_eq!(status_of(relay.redirect, &request).await?.status, 308);
    // Plain HTTP without the trusted header is dropped silently.
    let missing = exchange(relay.redirect, &get("app.example.test", "/")).await?;
    assert!(missing.is_empty(), "{missing:?}");
    relay.stop().await?;

    let untrusted = start(Options {
        proxy: Some(vec!["10.0.0.0/8".parse()?]),
        ..Options::default()
    })
    .await?;
    let mut request = proxy_header("198.51.100.7:4000");
    request.extend(get("app.example.test", "/"));
    let response = exchange(untrusted.redirect, &request).await?;
    assert!(response.is_empty(), "untrusted PROXY peers must be dropped");
    untrusted.stop().await
}

#[tokio::test]
async fn per_source_admission_uses_the_canonical_proxy_source()
-> Result<(), Box<dyn std::error::Error>> {
    let relay = start(Options {
        proxy: Some(vec!["127.0.0.0/8".parse()?]),
        limits: HttpRedirectLimits {
            deadline: Duration::from_secs(5),
            max_connections: 8,
            max_connections_per_source: 1,
        },
        ..Options::default()
    })
    .await?;
    // Hold one admitted connection for source A with a partial head.
    let mut held = TcpStream::connect(relay.redirect).await?;
    held.write_all(&proxy_header("198.51.100.7:4000")).await?;
    held.write_all(b"GET / HTTP/1.1\r\n").await?;
    wait_for(|| relay.metric("runewarp_relay_http_redirects_active") == "1").await;

    let mut same = proxy_header("198.51.100.7:4001");
    same.extend(get("app.example.test", "/"));
    assert!(exchange(relay.redirect, &same).await?.is_empty());
    let mut other = proxy_header("198.51.100.8:4000");
    other.extend(get("app.example.test", "/"));
    assert_eq!(status_of(relay.redirect, &other).await?.status, 308);
    assert_eq!(
        relay.metric("runewarp_relay_http_redirects_total{outcome=\"admission_limited\"}"),
        "1"
    );
    drop(held);
    relay.stop().await
}

async fn wait_for(mut condition: impl FnMut() -> bool) {
    timeout(Duration::from_secs(3), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("condition within deadline");
}

/// Start a raw TLS ClientHello for `hostname` against the Visitor listener.
async fn tls_visitor(address: SocketAddr, hostname: &str) -> io::Result<TcpStream> {
    let config = crate::crypto::client_config_builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let mut tls = rustls::ClientConnection::new(
        Arc::new(config),
        ServerName::try_from(hostname.to_owned()).map_err(io::Error::other)?,
    )
    .map_err(io::Error::other)?;
    let mut hello = Vec::new();
    tls.write_tls(&mut hello)?;
    let mut stream = TcpStream::connect(address).await?;
    stream.write_all(&hello).await?;
    Ok(stream)
}

#[tokio::test]
async fn redirect_saturation_leaves_tls_intake_and_visitor_metrics_untouched()
-> Result<(), Box<dyn std::error::Error>> {
    let relay = start(Options {
        limits: HttpRedirectLimits {
            deadline: Duration::from_secs(5),
            max_connections: 2,
            max_connections_per_source: 2,
        },
        ..Options::default()
    })
    .await?;
    let mut held = Vec::new();
    for _ in 0..2 {
        let mut stream = TcpStream::connect(relay.redirect).await?;
        stream.write_all(b"GET / HTTP/1.1\r\n").await?;
        held.push(stream);
    }
    wait_for(|| relay.metric("runewarp_relay_http_redirects_active") == "2").await;
    assert!(
        exchange(relay.redirect, &get("app.example.test", "/"))
            .await?
            .is_empty()
    );

    // TLS intake still parses and routes: an unknown name gets the unrecognized_name alert.
    let mut visitor = tls_visitor(relay.visitor, "other.example.test").await?;
    let alert = read_to_close(&mut visitor).await?;
    assert_eq!(alert, [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x70]);

    assert_eq!(
        relay.metric("runewarp_relay_http_redirects_total{outcome=\"admission_limited\"}"),
        "1"
    );
    drop(held);
    wait_for(|| relay.metric("runewarp_relay_http_redirects_active") == "0").await;
    assert_eq!(
        status_of(relay.redirect, &get("app.example.test", "/"))
            .await?
            .status,
        308
    );
    // Only the TLS Visitor touched Visitor accounting.
    assert_eq!(relay.metric("runewarp_relay_visitors_accepted_total"), "1");
    assert_eq!(relay.metric("runewarp_relay_visitors_placed_total"), "0");
    assert_eq!(relay.metric("runewarp_relay_visitors_active"), "0");
    assert_eq!(
        relay.metric("runewarp_relay_visitor_bytes_total{direction=\"from_visitor\"}"),
        "0"
    );
    assert_eq!(
        relay.metric("runewarp_relay_http_redirects_total{outcome=\"redirected\"}"),
        "1"
    );
    relay.stop().await
}

#[tokio::test]
async fn redirect_listeners_close_at_once_on_drain_without_blocking_it()
-> Result<(), Box<dyn std::error::Error>> {
    let relay = start(Options {
        admission: RelayAdmission::Managed,
        limits: HttpRedirectLimits {
            deadline: Duration::from_secs(30),
            ..HttpRedirectLimits::with_max_connections(256)
        },
        graceful: Duration::from_secs(30),
        ..Options::default()
    })
    .await?;
    relay.apply(&[]).await?;
    let mut stalled = TcpStream::connect(relay.redirect).await?;
    stalled.write_all(b"GET / HTTP/1.1\r\n").await?;
    wait_for(|| relay.metric("runewarp_relay_http_redirects_active") == "1").await;

    relay.drain.begin();
    // Drain finishes promptly despite the stalled redirect connection and its long deadline.
    timeout(Duration::from_secs(3), relay.task).await???;
    assert!(
        TcpStream::connect(relay.redirect).await.is_err(),
        "redirect listener must be closed after drain"
    );
    assert!(read_to_close(&mut stalled).await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn orderly_shutdown_stops_redirect_intake_immediately()
-> Result<(), Box<dyn std::error::Error>> {
    let relay = start(Options::default()).await?;
    let redirect = relay.redirect;
    relay.shutdown.begin_graceful();
    timeout(Duration::from_secs(3), relay.task).await???;
    assert!(TcpStream::connect(redirect).await.is_err());
    Ok(())
}

#[tokio::test]
async fn redirect_bind_failure_names_the_config_key() -> Result<(), Box<dyn std::error::Error>> {
    let occupied = TcpListener::bind("127.0.0.1:0").await?;
    let hostname = RelayHostname::try_from(RELAY).expect("literal hostname");
    let authorization =
        RelayAuthorization::from_static_tunnels(&hostname, &[tunnel(None, &["app.example.test"])])?;
    let router = TunnelRouter::from_authorization(authorization)?;
    let error = HttpRedirectListeners::bind(
        HttpRedirectSettings {
            bind_addrs: vec!["127.0.0.1:0".parse()?, occupied.local_addr()?],
            https_port: 443,
        },
        HttpRedirectLimits::with_max_connections(1),
        hostname,
        false,
        router,
        RelayMetrics::for_test(),
        None,
        Vec::new(),
    )
    .await
    .err()
    .expect("occupied address must fail");
    assert!(
        error.to_string().contains("http-redirect-listeners"),
        "{error}"
    );
    Ok(())
}

#[tokio::test]
async fn visitor_networks_refused_source_gets_byte_identical_421_and_source_not_allowed_outcome()
-> Result<(), Box<dyn std::error::Error>> {
    let denied = RelayTunnelConfig {
        visitor_networks: Some(vec!["203.0.113.0/24".parse()?]),
        ..tunnel(Some("t-denied"), &["denied.example.test"])
    };
    let allowed = RelayTunnelConfig {
        authorized_endpoint_identities: vec![
            "rw1zygjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsnkl25d".parse()?,
        ],
        visitor_networks: Some(vec!["127.0.0.0/8".parse()?]),
        ..tunnel(Some("t-allowed"), &["allowed.example.test"])
    };
    let relay = start(Options {
        admission: RelayAdmission::Managed,
        ..Options::default()
    })
    .await?;

    // Before first Managed apply: readiness precedence (503) still wins.
    assert_eq!(
        status_of(relay.redirect, &get("denied.example.test", "/"))
            .await?
            .status,
        503
    );

    relay.apply(&[denied, allowed]).await?;

    let unknown_bytes = exchange(relay.redirect, &get("unknown.example.test", "/")).await?;
    let refused_bytes = exchange(relay.redirect, &get("denied.example.test", "/")).await?;
    assert_eq!(refused_bytes, unknown_bytes);
    assert_eq!(
        status_of(relay.redirect, &get("allowed.example.test", "/"))
            .await?
            .status,
        308
    );
    // Malformed request still gets 400.
    assert_eq!(
        status_of(relay.redirect, b"GET / HTTP/1.1\r\n\r\n")
            .await?
            .status,
        400
    );

    assert_eq!(
        relay.metric("runewarp_relay_http_redirects_total{outcome=\"not_ready\"}"),
        "1"
    );
    assert_eq!(
        relay.metric("runewarp_relay_http_redirects_total{outcome=\"source_not_allowed\"}"),
        "1"
    );
    assert_eq!(
        relay.metric("runewarp_relay_http_redirects_total{outcome=\"unauthorized_hostname\"}"),
        "1"
    );
    assert_eq!(
        relay.metric("runewarp_relay_http_redirects_total{outcome=\"redirected\"}"),
        "1"
    );
    assert_eq!(
        relay.metric("runewarp_relay_http_redirects_total{outcome=\"bad_request\"}"),
        "1"
    );
    relay.stop().await
}

#[tokio::test]
async fn visitor_networks_uses_strict_proxy_v2_source_on_redirect_listener()
-> Result<(), Box<dyn std::error::Error>> {
    let scoped = RelayTunnelConfig {
        visitor_networks: Some(vec!["203.0.113.0/24".parse()?]),
        ..tunnel(Some("t-scoped"), &["app.example.test"])
    };
    let relay = start(Options {
        admission: RelayAdmission::Managed,
        proxy: Some(vec!["127.0.0.1/32".parse()?]),
        ..Options::default()
    })
    .await?;
    relay.apply(&[scoped]).await?;

    let send_with_proxy = |source: &str| {
        let mut payload = VisitorTcpAddresses {
            source: format!("{source}:54321").parse().unwrap(),
            destination: "198.51.100.10:80".parse().unwrap(),
        }
        .encode_proxy_v2();
        payload.extend_from_slice(&get("app.example.test", "/"));
        payload
    };

    assert_eq!(
        status_of(relay.redirect, &send_with_proxy("203.0.113.9"))
            .await?
            .status,
        308
    );
    assert_eq!(
        status_of(relay.redirect, &send_with_proxy("198.51.100.9"))
            .await?
            .status,
        421
    );
    assert_eq!(
        relay.metric("runewarp_relay_http_redirects_total{outcome=\"redirected\"}"),
        "1"
    );
    assert_eq!(
        relay.metric("runewarp_relay_http_redirects_total{outcome=\"source_not_allowed\"}"),
        "1"
    );
    relay.stop().await
}

#[tokio::test]
async fn withdrawal_cancels_in_flight_redirect_before_write_preserves_unrelated_and_blocks_regrant_resurrection()
-> Result<(), Box<dyn std::error::Error>> {
    let relay = start(Options {
        admission: RelayAdmission::Managed,
        limits: HttpRedirectLimits {
            deadline: Duration::from_secs(30),
            ..HttpRedirectLimits::with_max_connections(256)
        },
        ..Options::default()
    })
    .await?;
    let initial = vec![tunnel(
        Some("tunnel-1"),
        &["revoked.example.test", "keep.example.test"],
    )];
    relay.apply(&initial).await?;

    let (reached, _resume) = relay.write_pause.pause_next("revoked.example.test");
    let mut revoked_client = TcpStream::connect(relay.redirect).await?;
    revoked_client
        .write_all(&get("revoked.example.test", "/secret"))
        .await?;
    timeout(Duration::from_secs(2), reached)
        .await
        .expect("redirect must reach paused write after decision")?;

    // Unrelated hostname redirect continues while `revoked.example.test` is paused.
    let kept = status_of(relay.redirect, &get("keep.example.test", "/ok")).await?;
    assert_eq!(kept.status, 308);
    assert_eq!(
        kept.header("location"),
        Some("https://keep.example.test/ok")
    );

    // Withdraw `revoked.example.test`, then immediately regrant the identical snapshot.
    timeout(
        Duration::from_secs(2),
        relay.apply(&[tunnel(Some("tunnel-1"), &["keep.example.test"])]),
    )
    .await
    .expect("withdrawal must cancel and await the paused redirect")?;
    relay.apply(&initial).await?;

    // The cancelled redirect connection must have closed without writing a 308 response,
    // even after immediate identical regrant.
    let bytes = read_to_close(&mut revoked_client).await?;
    assert!(
        bytes.is_empty(),
        "cancelled redirect must write zero bytes, got {:?}",
        String::from_utf8_lossy(&bytes)
    );

    // A fresh request after regrant redirects normally.
    let fresh = status_of(relay.redirect, &get("revoked.example.test", "/after")).await?;
    assert_eq!(fresh.status, 308);
    assert_eq!(
        fresh.header("location"),
        Some("https://revoked.example.test/after")
    );
    relay.stop().await
}

#[tokio::test]
async fn disabling_http_redirect_or_narrowing_visitor_networks_cancels_in_flight_redirect()
-> Result<(), Box<dyn std::error::Error>> {
    let relay = start(Options {
        admission: RelayAdmission::Managed,
        limits: HttpRedirectLimits {
            deadline: Duration::from_secs(30),
            ..HttpRedirectLimits::with_max_connections(256)
        },
        ..Options::default()
    })
    .await?;
    let enabled = tunnel(Some("tunnel-1"), &["app.example.test"]);
    relay.apply(std::slice::from_ref(&enabled)).await?;

    // Case 1: disabling http-redirect cancels an in-flight redirect paused before write.
    let (reached, _resume) = relay.write_pause.pause_next("app.example.test");
    let mut client = TcpStream::connect(relay.redirect).await?;
    client.write_all(&get("app.example.test", "/one")).await?;
    timeout(Duration::from_secs(2), reached).await??;
    timeout(
        Duration::from_secs(2),
        relay.apply(&[opted_out(enabled.clone())]),
    )
    .await
    .expect("disabling http-redirect must cancel and await paused redirect")?;
    assert!(read_to_close(&mut client).await?.is_empty());

    // Re-enable, then test Case 2: narrowing visitor-networks cancels an in-flight redirect.
    relay.apply(std::slice::from_ref(&enabled)).await?;
    let (reached, _resume) = relay.write_pause.pause_next("app.example.test");
    let mut client = TcpStream::connect(relay.redirect).await?;
    client.write_all(&get("app.example.test", "/two")).await?;
    timeout(Duration::from_secs(2), reached).await??;
    let narrowed = RelayTunnelConfig {
        visitor_networks: Some(vec!["203.0.113.0/24".parse()?]),
        ..enabled
    };
    timeout(Duration::from_secs(2), relay.apply(&[narrowed]))
        .await
        .expect("narrowing visitor-networks must cancel and await paused redirect")?;
    assert!(read_to_close(&mut client).await?.is_empty());

    relay.stop().await
}

#[tokio::test]
async fn withdrawal_releases_redirect_admission_capacity_before_returning()
-> Result<(), Box<dyn std::error::Error>> {
    let relay = start(Options {
        admission: RelayAdmission::Managed,
        limits: HttpRedirectLimits {
            deadline: Duration::from_secs(30),
            max_connections: 1,
            max_connections_per_source: 1,
        },
        ..Options::default()
    })
    .await?;
    relay
        .apply(&[tunnel(
            Some("tunnel-1"),
            &["revoked.example.test", "keep.example.test"],
        )])
        .await?;

    let (reached, _resume) = relay.write_pause.pause_next("revoked.example.test");
    let mut client = TcpStream::connect(relay.redirect).await?;
    client
        .write_all(&get("revoked.example.test", "/sole-slot"))
        .await?;
    timeout(Duration::from_secs(2), reached).await??;

    // Withdrawal must release the sole global and per-source redirect permit before returning.
    timeout(
        Duration::from_secs(2),
        relay.apply(&[tunnel(Some("tunnel-1"), &["keep.example.test"])]),
    )
    .await
    .expect("withdrawal must cancel and await paused redirect")?;

    let kept = status_of(relay.redirect, &get("keep.example.test", "/reused")).await?;
    assert_eq!(kept.status, 308);
    assert_eq!(
        relay.metric("runewarp_relay_http_redirects_total{outcome=\"admission_limited\"}"),
        "0"
    );
    assert!(read_to_close(&mut client).await?.is_empty());
    relay.stop().await
}
