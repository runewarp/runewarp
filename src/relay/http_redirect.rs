//! Opt-in plaintext HTTP listener that only redirects to HTTPS.
//!
//! The listener never forwards bytes through a Tunnel, never reads a request body and never
//! logs request headers, paths or queries. It has its own bounded admission pool, so a port-80
//! flood cannot consume Visitor TLS intake capacity.

mod decision;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use http_body_util::Empty;
use hyper::body::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use self::decision::Decision;
pub(crate) use self::decision::HostnameRedirect;
use super::admission::{AcceptBackoff, VisitorAdmissionPermit};
use super::tunnel_router::TunnelRouter;
use crate::metrics::{HttpRedirectOutcome, RelayMetrics};
use crate::proxy_protocol::read_proxy_v2;
use crate::shutdown::OrderlyShutdown;
use crate::{
    ProxyProtocolVersion, RelayHostname, TrustedNetwork, VisitorTcpAddresses, runtime_log,
};

/// Whole-connection deadline, covering any PROXY v2 header, request headers and the response.
const CONNECTION_DEADLINE: Duration = Duration::from_secs(5);
/// Hyper's smallest read buffer, which also caps the request head.
const MAX_BUF_SIZE: usize = 8 * 1024;
pub(crate) const DEFAULT_MAX_CONNECTIONS: usize = 256;
/// Retry delay after an accept error that is not transient, matching the Visitor accept cap.
const MAX_ACCEPT_BACKOFF: Duration = Duration::from_secs(1);
pub(crate) const DEFAULT_MAX_CONNECTIONS_PER_SOURCE: usize = 32;

/// Validated `http-redirect-*` settings for one Relay runtime.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct HttpRedirectSettings {
    pub(crate) bind_addrs: Vec<SocketAddr>,
    pub(crate) https_port: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct HttpRedirectLimits {
    pub(crate) deadline: Duration,
    pub(crate) max_connections: usize,
    pub(crate) max_connections_per_source: usize,
}

impl HttpRedirectLimits {
    /// Defaults with the global pool clamped by Unix descriptor sizing.
    pub(crate) fn with_max_connections(max_connections: usize) -> Self {
        Self {
            deadline: CONNECTION_DEADLINE,
            max_connections,
            max_connections_per_source: DEFAULT_MAX_CONNECTIONS_PER_SOURCE.min(max_connections),
        }
    }
}

/// Shared per-connection state: everything a redirect decision reads.
struct RedirectContext {
    relay_hostname: RelayHostname,
    https_port: u16,
    managed: bool,
    tunnel_router: TunnelRouter,
    metrics: RelayMetrics,
    proxy_protocol: Option<ProxyProtocolVersion>,
    trusted_networks: Vec<TrustedNetwork>,
    limits: HttpRedirectLimits,
    global: Arc<Semaphore>,
    by_source: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

/// Bound redirect listeners, ready to serve once the Relay runs.
pub(crate) struct HttpRedirectListeners {
    listeners: Vec<TcpListener>,
    context: Arc<RedirectContext>,
}

impl HttpRedirectListeners {
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn bind(
        settings: HttpRedirectSettings,
        limits: HttpRedirectLimits,
        relay_hostname: RelayHostname,
        managed: bool,
        tunnel_router: TunnelRouter,
        metrics: RelayMetrics,
        proxy_protocol: Option<ProxyProtocolVersion>,
        trusted_networks: Vec<TrustedNetwork>,
    ) -> io::Result<Self> {
        crate::config::validate_bind_addresses("http-redirect-listeners", &settings.bind_addrs)
            .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
        // Dropping the collection on an error releases every earlier socket.
        let mut listeners = Vec::with_capacity(settings.bind_addrs.len());
        for address in settings.bind_addrs {
            let listener = crate::listener_socket::bind_tcp_listener(
                address,
                crate::listener_socket::DEFAULT_TCP_BACKLOG,
            )
            .map_err(|source| {
                io::Error::new(
                    source.kind(),
                    format!("failed to bind http-redirect-listeners {address}: {source}"),
                )
            })?;
            listeners.push(listener);
        }
        Ok(Self {
            listeners,
            context: Arc::new(RedirectContext {
                relay_hostname,
                https_port: settings.https_port,
                managed,
                tunnel_router,
                metrics,
                proxy_protocol,
                trusted_networks,
                global: Arc::new(Semaphore::new(limits.max_connections)),
                by_source: Arc::new(Mutex::new(HashMap::new())),
                limits,
            }),
        })
    }

    pub(crate) fn local_addrs(&self) -> Vec<SocketAddr> {
        self.listeners
            .iter()
            .filter_map(|listener| listener.local_addr().ok())
            .collect()
    }

    /// Accept until shutdown or drain starts, then drop the listeners at once. Connections
    /// already admitted finish under their own short deadline unless shutdown turns fast;
    /// the caller aborts whatever remains when the Relay stops.
    pub(crate) async fn serve(self, shutdown: OrderlyShutdown) {
        let Self { listeners, context } = self;
        for listener in &listeners {
            if let Ok(address) = listener.local_addr() {
                runtime_log::relay_http_redirect_listener_enabled(address);
            }
        }
        let mut connections = JoinSet::new();
        let mut cursor = 0;
        let mut backoff = AcceptBackoff::default();
        let mut not_before = None;
        loop {
            tokio::select! {
                biased;
                _ = shutdown.wait_started() => break,
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
                accepted = accept(&listeners, &mut cursor, not_before) => match accepted {
                    Ok(stream) => {
                        backoff.on_success();
                        not_before = None;
                        admit(&context, stream, &mut connections);
                    }
                    // Accept errors never end the listener or the Relay: redirects are
                    // optional. Transient ones back off exponentially, any other at the cap.
                    Err(error) => {
                        let delay = backoff.on_error(&error).unwrap_or(MAX_ACCEPT_BACKOFF);
                        not_before = Some(tokio::time::Instant::now() + delay);
                    }
                },
            }
        }
        drop(listeners);
        tokio::select! {
            () = async { while connections.join_next().await.is_some() {} } => {}
            () = shutdown.wait_for_fast() => {}
        }
    }
}

async fn accept(
    listeners: &[TcpListener],
    cursor: &mut usize,
    not_before: Option<tokio::time::Instant>,
) -> io::Result<TcpStream> {
    if let Some(not_before) = not_before {
        tokio::time::sleep_until(not_before).await;
    }
    std::future::poll_fn(|cx| {
        for offset in 0..listeners.len() {
            let index = (*cursor + offset) % listeners.len();
            if let Poll::Ready(result) = listeners[index].poll_accept(cx) {
                *cursor = (index + 1) % listeners.len();
                return Poll::Ready(result.map(|(stream, _)| stream));
            }
        }
        Poll::Pending
    })
    .await
}

fn admit(context: &Arc<RedirectContext>, stream: TcpStream, connections: &mut JoinSet<()>) {
    let Some(permit) =
        VisitorAdmissionPermit::try_acquire(&context.global, context.by_source.clone())
    else {
        context
            .metrics
            .http_redirect_finished(HttpRedirectOutcome::AdmissionLimited);
        return;
    };
    let active = context.metrics.http_redirect_started();
    let context = context.clone();
    connections.spawn(async move {
        let outcome = match tokio::time::timeout(
            context.limits.deadline,
            serve_connection(&context, stream, permit),
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(_) => HttpRedirectOutcome::Timeout,
        };
        drop(active);
        context.metrics.http_redirect_finished(outcome);
    });
}

async fn serve_connection(
    context: &Arc<RedirectContext>,
    mut stream: TcpStream,
    mut permit: VisitorAdmissionPermit,
) -> HttpRedirectOutcome {
    let source = match source_address(context, &mut stream).await {
        Ok(source) => source,
        Err(outcome) => return outcome,
    };
    if permit
        .use_canonical_source(source, context.limits.max_connections_per_source)
        .is_err()
    {
        return HttpRedirectOutcome::AdmissionLimited;
    }

    let decided = Arc::new(Mutex::new(None::<HttpRedirectOutcome>));
    let gate = WriteGate::default();
    let io = GatedIo {
        inner: stream,
        gate: gate.clone(),
    };
    let service_context = context.clone();
    let service_decided = decided.clone();
    let service =
        hyper::service::service_fn(move |request: http::Request<hyper::body::Incoming>| {
            // The body is never polled, so hyper never sends `100 Continue` and never reads it.
            let response = respond(&service_context, &request, source);
            *service_decided
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(response.0);
            gate.open();
            std::future::ready(Ok::<_, std::convert::Infallible>(response.1))
        });
    let result = hyper::server::conn::http1::Builder::new()
        .keep_alive(false)
        // No `Date`, so unknown and revoked hostnames get byte-identical answers.
        .auto_date_header(false)
        .max_buf_size(MAX_BUF_SIZE)
        .serve_connection(hyper_util::rt::TokioIo::new(io), service)
        .await;
    let decided = *decided
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    match (decided, result) {
        (Some(outcome), _) => outcome,
        (None, Err(error)) if error.is_parse() || error.is_parse_too_large() => {
            HttpRedirectOutcome::ParseFailed
        }
        // Hyper's own error response was refused by the gate: the head never parsed.
        (None, Err(error)) if is_gate_refusal(&error) => HttpRedirectOutcome::ParseFailed,
        (None, _) => HttpRedirectOutcome::IoError,
    }
}

/// Canonical Visitor source: the socket peer, or a trusted PROXY v2 header's source.
async fn source_address(
    context: &RedirectContext,
    stream: &mut TcpStream,
) -> Result<IpAddr, HttpRedirectOutcome> {
    let direct =
        VisitorTcpAddresses::from_socket(stream).map_err(|_| HttpRedirectOutcome::IoError)?;
    if context.proxy_protocol.is_none() {
        return Ok(direct.source.ip());
    }
    let peer = direct.source.ip();
    if !context
        .trusted_networks
        .iter()
        .any(|network| network.contains(peer))
    {
        return Err(HttpRedirectOutcome::ParseFailed);
    }
    read_proxy_v2(stream)
        .await
        .map(|addresses| addresses.source.ip())
        .map_err(|_| HttpRedirectOutcome::ParseFailed)
}

fn respond<B>(
    context: &RedirectContext,
    request: &http::Request<B>,
    source: IpAddr,
) -> (HttpRedirectOutcome, http::Response<Empty<Bytes>>) {
    let ready = !context.managed || context.tunnel_router.first_apply_completed();
    let decision = decision::decide(
        request,
        &context.relay_hostname,
        context.https_port,
        ready,
        |hostname| {
            context
                .tunnel_router
                .http_redirect_for_public_hostname(hostname, source)
        },
    );
    let outcome = match &decision {
        Decision::Redirect(_) => HttpRedirectOutcome::Redirected,
        Decision::Misdirected => HttpRedirectOutcome::UnauthorizedHostname,
        Decision::SourceNotAllowed => HttpRedirectOutcome::SourceNotAllowed,
        Decision::Disabled => HttpRedirectOutcome::Disabled,
        Decision::BadRequest => HttpRedirectOutcome::BadRequest,
        Decision::NotReady => HttpRedirectOutcome::NotReady,
    };
    let mut response = http::Response::new(Empty::new());
    *response.status_mut() = decision.status();
    let headers = response.headers_mut();
    headers.insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    headers.insert(
        http::header::CONNECTION,
        http::HeaderValue::from_static("close"),
    );
    headers.insert(
        http::header::CONTENT_LENGTH,
        http::HeaderValue::from_static("0"),
    );
    if let Decision::Redirect(location) = decision {
        // Built from a validated hostname and a visible-ASCII path, so it is a valid value.
        match http::HeaderValue::try_from(location) {
            Ok(location) => {
                headers.insert(http::header::LOCATION, location);
            }
            Err(_) => {
                *response.status_mut() = http::StatusCode::BAD_REQUEST;
                return (HttpRedirectOutcome::BadRequest, response);
            }
        }
    }
    (outcome, response)
}

/// Opens once the service has produced a response. Until then every write fails, so hyper's
/// own `400` or `431` for an unparsable or oversized head never reaches the peer.
#[derive(Clone, Default)]
struct WriteGate(Arc<AtomicBool>);

impl WriteGate {
    fn open(&self) {
        self.0.store(true, Ordering::Release);
    }

    fn is_open(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// The write a closed [`WriteGate`] refused, recognisable in hyper's error chain by type.
#[derive(Debug)]
struct GateRefused;

impl std::fmt::Display for GateRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("http redirect response not decided")
    }
}

impl std::error::Error for GateRefused {}

fn is_gate_refusal(error: &hyper::Error) -> bool {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(current) = source {
        if current.is::<GateRefused>()
            || current
                .downcast_ref::<io::Error>()
                .and_then(io::Error::get_ref)
                .is_some_and(|inner| inner.is::<GateRefused>())
        {
            return true;
        }
        source = current.source();
    }
    false
}

struct GatedIo {
    inner: TcpStream,
    gate: WriteGate,
}

impl AsyncRead for GatedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for GatedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.gate.is_open() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, GateRefused)));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
