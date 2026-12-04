//! Test-only per-attempt attribution for unpaced Visitor bursts (runewarp/runewarp#268).
//!
//! Each attempt is identified by the load client's local TCP port, which the Relay sees as the
//! Visitor's source port and the Endpoint decodes from the Tunnel stream framing. Product code
//! records each boundary into a fixed table indexed by port, so memory is bounded and nothing
//! allocates per Visitor. The table and its hooks compile only under `cfg(test)`.
//! See docs/research/visitor-capacity-benchmark.md#burst-loss-attribution.
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicUsize, Ordering};

use tokio::net::{TcpListener, TcpSocket};

use crate::metrics::VisitorRejectReason;

/// Product-side boundaries recorded per source port.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Step {
    /// The Relay's Visitor listener returned the socket from `accept`.
    RelayAccept,
    /// The Relay's ClientHello intake failed with a native error (the rejection reason is
    /// recorded separately).
    RelayIntake,
    /// The Relay's Tunnel stream open finished.
    RelayStreamOpen,
    /// The Relay opened a Tunnel stream and placed the Visitor.
    RelayPlaced,
    /// The Relay's placed proxy ended.
    RelayProxy,
    /// The Endpoint decoded the Tunnel stream framing for this Visitor.
    EndpointHandoff,
    /// The Endpoint's backend connect finished.
    EndpointBackendConnect,
    /// The Endpoint's passthrough proxy ended (including the initial backend write).
    EndpointProxy,
}

const STEPS: usize = 8;
const PORTS: usize = 1 << 16;

/// How a step ended. `Failed` carries the native error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Outcome {
    Ok,
    Failed(Failure),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Failure {
    pub(crate) kind: FailureKind,
    /// The first raw OS error in the error's source chain, when it fits in 16 bits.
    pub(crate) os: Option<u16>,
}

/// Fixed error classes; every other `io::ErrorKind` folds into `Other`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FailureKind {
    ConnectionReset,
    BrokenPipe,
    ConnectionAborted,
    ConnectionRefused,
    UnexpectedEof,
    TimedOut,
    /// Work ended without an I/O error, such as a cancelled task or a mismatched echo.
    Cancelled,
    /// The Tunnel connection closed or stopped accepting Visitors (not an I/O error).
    TunnelClosed,
    Other,
}

const KINDS: [FailureKind; 9] = [
    FailureKind::ConnectionReset,
    FailureKind::BrokenPipe,
    FailureKind::ConnectionAborted,
    FailureKind::ConnectionRefused,
    FailureKind::UnexpectedEof,
    FailureKind::TimedOut,
    FailureKind::Cancelled,
    FailureKind::TunnelClosed,
    FailureKind::Other,
];

impl Failure {
    pub(crate) fn of(error: &io::Error) -> Self {
        let kind = match error.kind() {
            io::ErrorKind::ConnectionReset => FailureKind::ConnectionReset,
            io::ErrorKind::BrokenPipe => FailureKind::BrokenPipe,
            io::ErrorKind::ConnectionAborted => FailureKind::ConnectionAborted,
            io::ErrorKind::ConnectionRefused => FailureKind::ConnectionRefused,
            io::ErrorKind::UnexpectedEof => FailureKind::UnexpectedEof,
            io::ErrorKind::TimedOut => FailureKind::TimedOut,
            _ => FailureKind::Other,
        };
        Self {
            kind,
            os: raw_os_error(error).and_then(|code| u16::try_from(code).ok()),
        }
        .refined(error)
    }

    pub(crate) fn kind(kind: FailureKind) -> Self {
        Self { kind, os: None }
    }

    /// Wrapped errors (`io::Error::other(inner)`) report `Other`; use the inner kind instead.
    fn refined(self, error: &io::Error) -> Self {
        if self.kind != FailureKind::Other {
            return self;
        }
        let mut source = std::error::Error::source(error);
        while let Some(inner) = source {
            if let Some(inner) = inner.downcast_ref::<io::Error>() {
                let refined = Self::of(inner);
                return Self {
                    os: self.os.or(refined.os),
                    ..refined
                };
            }
            source = inner.source();
        }
        if let Some(inner) = error.get_ref()
            && let Some(inner) = inner.downcast_ref::<io::Error>()
        {
            return Self::of(inner);
        }
        self
    }
}

fn raw_os_error(error: &io::Error) -> Option<i32> {
    if let Some(code) = error.raw_os_error() {
        return Some(code);
    }
    let mut source = std::error::Error::source(error);
    while let Some(inner) = source {
        if let Some(code) = inner
            .downcast_ref::<io::Error>()
            .and_then(io::Error::raw_os_error)
        {
            return Some(code);
        }
        source = inner.source();
    }
    None
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.kind)?;
        if let Some(os) = self.os {
            write!(f, " (os {os})")?;
        }
        Ok(())
    }
}

impl std::fmt::Display for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ok => f.write_str("ok"),
            Self::Failed(failure) => failure.fmt(f),
        }
    }
}

/// Packs an outcome into one `u32`: bit 0 reached, bits 1..4 kind (0 = ok), bits 8..25 OS
/// error + 1 (0 = none). Zero means the step was never reached.
fn encode(outcome: Outcome) -> u32 {
    match outcome {
        Outcome::Ok => 1,
        Outcome::Failed(failure) => {
            let kind = KINDS
                .iter()
                .position(|kind| *kind == failure.kind)
                .map_or(0, |index| index as u32 + 1);
            let os = failure.os.map_or(0, |os| u32::from(os) + 1);
            1 | (kind << 1) | (os << 8)
        }
    }
}

fn decode(bits: u32) -> Option<Outcome> {
    if bits & 1 == 0 {
        return None;
    }
    let kind = (bits >> 1) & 0x7f;
    if kind == 0 {
        return Some(Outcome::Ok);
    }
    let kind = KINDS
        .get(kind as usize - 1)
        .copied()
        .unwrap_or(FailureKind::Other);
    let os = (bits >> 8)
        .checked_sub(1)
        .and_then(|os| u16::try_from(os).ok());
    Some(Outcome::Failed(Failure { kind, os }))
}

static TABLE: [[AtomicU32; STEPS]; PORTS] = [const { [const { AtomicU32::new(0) }; STEPS] }; PORTS];
/// Relay rejection reason per port: index in `VisitorRejectReason` order + 1, or 0.
static REJECTIONS: [AtomicU8; PORTS] = [const { AtomicU8::new(0) }; PORTS];
/// Visitor streams the Endpoint accepted and spawned a handler for.
pub(crate) static ENDPOINT_STREAMS_ACCEPTED: AtomicUsize = AtomicUsize::new(0);
/// Endpoint streams that failed before their framing (and so their port) was decoded, by kind
/// in `KINDS` order. Their individual Visitors cannot be identified.
static ENDPOINT_UNDECODED_FAILURES: [AtomicUsize; KINDS.len()] =
    [const { AtomicUsize::new(0) }; KINDS.len()];

pub(crate) fn record_undecoded(failure: Failure) {
    if let Some(index) = KINDS.iter().position(|kind| *kind == failure.kind) {
        ENDPOINT_UNDECODED_FAILURES[index].fetch_add(1, Ordering::Relaxed);
    }
}

/// Nonzero undecoded Endpoint failure counts by kind name.
fn undecoded_failures() -> std::collections::BTreeMap<String, usize> {
    KINDS
        .iter()
        .zip(&ENDPOINT_UNDECODED_FAILURES)
        .map(|(kind, count)| (format!("{kind:?}"), count.load(Ordering::Relaxed)))
        .filter(|(_, count)| *count > 0)
        .collect()
}

std::thread_local! {
    /// The port of the socket the Relay accept loop is handing to intake on this thread.
    static ACCEPTED_PORT: std::cell::Cell<Option<u16>> = const { std::cell::Cell::new(None) };
}

/// Record a Relay accept and remember its port for the synchronous intake hand-off that follows.
pub(crate) fn accepted(port: u16) {
    record(port, Step::RelayAccept, Outcome::Ok);
    ACCEPTED_PORT.set(Some(port));
}

/// The port of the socket just accepted on this thread, once.
pub(crate) fn take_accepted_port() -> Option<u16> {
    ACCEPTED_PORT.take()
}

/// Record the first outcome of `step` for `port`; later outcomes for the same step are ignored.
pub(crate) fn record(port: u16, step: Step, outcome: Outcome) {
    let _ = TABLE[usize::from(port)][step as usize].compare_exchange(
        0,
        encode(outcome),
        Ordering::Relaxed,
        Ordering::Relaxed,
    );
}

pub(crate) fn record_result<T>(port: u16, step: Step, result: &io::Result<T>) {
    record(
        port,
        step,
        match result {
            Ok(_) => Outcome::Ok,
            Err(error) => Outcome::Failed(Failure::of(error)),
        },
    );
}

pub(crate) fn record_rejection(port: u16, reason: VisitorRejectReason) {
    let _ = REJECTIONS[usize::from(port)].compare_exchange(
        0,
        reason as u8 + 1,
        Ordering::Relaxed,
        Ordering::Relaxed,
    );
}

/// Forget everything recorded, so readiness probes do not leak into a burst.
fn clear_all() {
    for port in 0..=u16::MAX {
        clear(port);
    }
}

/// Forget everything recorded for `port`.
pub(crate) fn clear(port: u16) {
    for step in &TABLE[usize::from(port)] {
        step.store(0, Ordering::Relaxed);
    }
    REJECTIONS[usize::from(port)].store(0, Ordering::Relaxed);
}

/// Everything the Relay and Endpoint recorded for one port.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ServerRecord {
    pub(crate) relay_accept: Option<Outcome>,
    pub(crate) relay_rejection: Option<VisitorRejectReason>,
    pub(crate) relay_intake: Option<Outcome>,
    pub(crate) relay_stream_open: Option<Outcome>,
    pub(crate) relay_placed: Option<Outcome>,
    pub(crate) relay_proxy: Option<Outcome>,
    pub(crate) endpoint_handoff: Option<Outcome>,
    pub(crate) endpoint_backend_connect: Option<Outcome>,
    pub(crate) endpoint_proxy: Option<Outcome>,
}

pub(crate) fn snapshot(port: u16) -> ServerRecord {
    let row = &TABLE[usize::from(port)];
    let step = |step: Step| decode(row[step as usize].load(Ordering::Relaxed));
    let reason = REJECTIONS[usize::from(port)].load(Ordering::Relaxed);
    ServerRecord {
        relay_accept: step(Step::RelayAccept),
        relay_rejection: reason
            .checked_sub(1)
            .and_then(|index| reject_reason(usize::from(index))),
        relay_intake: step(Step::RelayIntake),
        relay_stream_open: step(Step::RelayStreamOpen),
        relay_placed: step(Step::RelayPlaced),
        relay_proxy: step(Step::RelayProxy),
        endpoint_handoff: step(Step::EndpointHandoff),
        endpoint_backend_connect: step(Step::EndpointBackendConnect),
        endpoint_proxy: step(Step::EndpointProxy),
    }
}

fn reject_reason(index: usize) -> Option<VisitorRejectReason> {
    use crate::metrics::LabelValue as _;
    VisitorRejectReason::ALL.get(index).copied()
}

/// The load client's view of one attempt, in order: connect, write, first read, full echo.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ClientRecord {
    pub(crate) connect: Outcome,
    pub(crate) write: Option<Outcome>,
    /// The first echoed byte.
    pub(crate) first_read: Option<Outcome>,
    /// The rest of the echo; `Ok` only when every byte matched.
    pub(crate) echo: Option<Outcome>,
}

impl ClientRecord {
    fn succeeded(&self) -> bool {
        self.echo == Some(Outcome::Ok)
    }

    /// The first failing client step, e.g. `first-read ConnectionReset (os 54)`.
    fn failure(&self) -> String {
        match (self.connect, self.write, self.first_read, self.echo) {
            (Outcome::Failed(failure), ..) => format!("connect {failure}"),
            (_, Some(Outcome::Failed(failure)), ..) => format!("write {failure}"),
            (_, _, Some(Outcome::Failed(failure)), _) => format!("first-read {failure}"),
            (.., Some(Outcome::Failed(failure))) => format!("echo {failure}"),
            _ => "client incomplete".to_owned(),
        }
    }
}

/// Where an attempt was lost.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Boundary {
    Ok,
    /// The client failed and the Relay never accepted the socket: kernel listen queue.
    PreAccept,
    /// An intentional Relay admission limit rejected the Visitor.
    AdmissionRejected,
    /// Accepted, then failed during Relay intake for a non-admission reason.
    RelayIntake,
    /// Intake passed, then the Tunnel stream open failed.
    StreamOpen,
    /// Placed on a Tunnel stream, but the Endpoint never decoded it.
    PlacementToHandoff,
    /// The Endpoint decoded the stream, then its backend connect failed.
    BackendConnect,
    /// The backend connected, then the proxied stream failed.
    PostHandoff,
    /// Records do not identify a boundary.
    Unattributed,
}

impl std::fmt::Display for Boundary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Ok => "ok",
            Self::PreAccept => "pre-accept",
            Self::AdmissionRejected => "admission rejected",
            Self::RelayIntake => "relay intake",
            Self::StreamOpen => "stream open",
            Self::PlacementToHandoff => "placement to handoff",
            Self::BackendConnect => "backend connect",
            Self::PostHandoff => "post-handoff",
            Self::Unattributed => "unattributed",
        })
    }
}

/// One attempt's boundary and the native cause at it.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Attribution {
    pub(crate) boundary: Boundary,
    pub(crate) cause: String,
}

pub(crate) fn classify(client: &ClientRecord, server: &ServerRecord) -> Attribution {
    let attribution = |boundary, cause: String| Attribution { boundary, cause };
    if client.succeeded() {
        return attribution(Boundary::Ok, String::new());
    }
    let client_failure = client.failure();
    if server.relay_accept.is_none() {
        return attribution(Boundary::PreAccept, client_failure);
    }
    if let Some(reason) = server.relay_rejection {
        use VisitorRejectReason as R;
        let boundary = match reason {
            R::AdmissionVisitorGlobal
            | R::AdmissionVisitorSource
            | R::AdmissionPendingStreamOpen
            | R::AdmissionActiveRoutedStream
            | R::AdmissionAcmeChallenge => Boundary::AdmissionRejected,
            R::StreamOpenFailed => Boundary::StreamOpen,
            _ => Boundary::RelayIntake,
        };
        use crate::metrics::LabelValue as _;
        let mut cause = reason.as_str().to_owned();
        for step in [server.relay_intake, server.relay_stream_open] {
            if let Some(Outcome::Failed(failure)) = step {
                cause = format!("{cause} {failure}");
            }
        }
        return attribution(boundary, format!("{cause}; client {client_failure}"));
    }
    let relay_proxy = server
        .relay_proxy
        .map_or_else(|| "open".to_owned(), |outcome| outcome.to_string());
    if server.relay_placed.is_some() && server.endpoint_handoff.is_none() {
        return attribution(
            Boundary::PlacementToHandoff,
            format!("relay proxy {relay_proxy}; client {client_failure}"),
        );
    }
    if let Some(Outcome::Failed(failure)) = server.endpoint_backend_connect {
        return attribution(
            Boundary::BackendConnect,
            format!("{failure}; client {client_failure}"),
        );
    }
    if server.endpoint_backend_connect == Some(Outcome::Ok) {
        let endpoint_proxy = server
            .endpoint_proxy
            .map_or_else(|| "open".to_owned(), |outcome| outcome.to_string());
        return attribution(
            Boundary::PostHandoff,
            format!(
                "relay proxy {relay_proxy}; endpoint proxy {endpoint_proxy}; client {client_failure}"
            ),
        );
    }
    attribution(
        Boundary::Unattributed,
        format!("{server:?}; client {client_failure}"),
    )
}

/// Visitor listener backlog for the burst harness; 0 keeps the product bind.
static BACKLOG_OVERRIDE: AtomicU32 = AtomicU32::new(0);

/// The Relay's Visitor listener bind in tests. Without an override this is the product bind
/// (`TcpListener::bind`, backlog 128). With one, it repeats Mio's bind (same address family,
/// `SO_REUSEADDR`) with the requested backlog. The product listener is unchanged.
pub(crate) async fn bind_visitor_listener(address: SocketAddr) -> io::Result<TcpListener> {
    match BACKLOG_OVERRIDE.load(Ordering::Relaxed) {
        0 => TcpListener::bind(address).await,
        backlog => {
            let socket = if address.is_ipv4() {
                TcpSocket::new_v4()?
            } else {
                TcpSocket::new_v6()?
            };
            socket.set_reuseaddr(true)?;
            socket.bind(address)?;
            socket.listen(backlog)
        }
    }
}

/// Per-attempt deadline, matching the capacity benchmark's establishment deadline.
const ATTEMPT_DEADLINE: std::time::Duration = std::time::Duration::from_secs(8);

/// One unpaced burst attempt: bind first so the local port identifies even a failed connect.
async fn attempt(
    target: SocketAddr,
    hello: Vec<u8>,
    index: usize,
) -> io::Result<(
    u16,
    ClientRecord,
    std::time::Duration,
    Option<tokio::net::TcpStream>,
)> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let socket = TcpSocket::new_v4()?;
    socket.bind((std::net::Ipv4Addr::LOCALHOST, 0).into())?;
    let port = socket.local_addr()?.port();
    let deadline = tokio::time::Instant::now() + ATTEMPT_DEADLINE;
    let failed = |result: Result<io::Error, tokio::time::error::Elapsed>| {
        Outcome::Failed(match result {
            Ok(error) => Failure::of(&error),
            Err(_) => Failure::kind(FailureKind::TimedOut),
        })
    };
    let started = std::time::Instant::now();
    let mut record = ClientRecord {
        connect: Outcome::Ok,
        write: None,
        first_read: None,
        echo: None,
    };
    let mut stream = match tokio::time::timeout_at(deadline, socket.connect(target)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            record.connect = failed(Ok(error));
            return Ok((port, record, started.elapsed(), None));
        }
        Err(elapsed) => {
            record.connect = failed(Err(elapsed));
            return Ok((port, record, started.elapsed(), None));
        }
    };
    let connect_time = started.elapsed();
    stream.set_nodelay(true)?;
    let mut bytes = hello;
    bytes.extend_from_slice(&index.to_be_bytes());
    bytes.extend_from_slice(&[0x5a; 256]);
    record.write = Some(
        match tokio::time::timeout_at(deadline, stream.write_all(&bytes)).await {
            Ok(Ok(())) => Outcome::Ok,
            Ok(Err(error)) => failed(Ok(error)),
            Err(elapsed) => failed(Err(elapsed)),
        },
    );
    if record.write != Some(Outcome::Ok) {
        return Ok((port, record, connect_time, None));
    }
    let mut response = vec![0; bytes.len()];
    let (first, rest) = response.split_at_mut(1);
    record.first_read = Some(
        match tokio::time::timeout_at(deadline, stream.read_exact(first)).await {
            Ok(Ok(_)) => Outcome::Ok,
            Ok(Err(error)) => failed(Ok(error)),
            Err(elapsed) => failed(Err(elapsed)),
        },
    );
    if record.first_read != Some(Outcome::Ok) {
        return Ok((port, record, connect_time, None));
    }
    record.echo = Some(
        match tokio::time::timeout_at(deadline, stream.read_exact(rest)).await {
            Ok(Ok(_)) if response == bytes => Outcome::Ok,
            Ok(Ok(_)) => Outcome::Failed(Failure::kind(FailureKind::Other)),
            Ok(Err(error)) => failed(Ok(error)),
            Err(elapsed) => failed(Err(elapsed)),
        },
    );
    let held = (record.echo == Some(Outcome::Ok)).then_some(stream);
    Ok((port, record, connect_time, held))
}

fn runtime(name: &str) -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .thread_name(name)
        .enable_all()
        .build()
}

/// Read a kernel setting for the report; `None` where the platform has no such setting.
fn kernel_setting(linux_path: &str, macos_sysctl: Option<&str>) -> Option<String> {
    if cfg!(target_os = "linux") {
        return std::fs::read_to_string(linux_path)
            .ok()
            .map(|value| value.trim().to_owned());
    }
    let name = macos_sysctl?;
    std::process::Command::new("sysctl")
        .args(["-n", name])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// Bounded, unpaced burst through real Relay and Endpoint runtimes with per-attempt
/// attribution. Each role runs on its own four-worker Tokio runtime in this process so the
/// fixed per-port table is shared. Run one configuration per process:
///
/// `RUNEWARP_BURST_VISITORS=500 [RUNEWARP_BURST_BACKLOG=4096] cargo test --release --lib
/// burst_diagnostic::visitor_burst_attribution -- --ignored --exact --nocapture`
#[test]
#[ignore = "bounded burst diagnostic; see docs/research/visitor-capacity-benchmark.md"]
fn visitor_burst_attribution() -> Result<(), Box<dyn std::error::Error>> {
    use crate::capacity_benchmark::{
        ADMISSION_REJECTIONS, GUARD_RESETS, NO_ACTIVE_ROUTE, OPEN_TIMEOUTS, address, client_hello,
        connect_visitor, setup,
    };
    use std::collections::{BTreeMap, HashSet};
    use std::time::{Duration, Instant};

    let visitors: usize = std::env::var("RUNEWARP_BURST_VISITORS")?.parse()?;
    let backlog: u32 = match std::env::var("RUNEWARP_BURST_BACKLOG") {
        Ok(value) if !value.is_empty() => value.parse()?,
        _ => 0,
    };
    BACKLOG_OVERRIDE.store(backlog, Ordering::Relaxed);
    let directory = tempfile::tempdir()?;
    setup(directory.path())?;
    let lookup = runtime("burst-lookup")?;
    let tunnel_bind = lookup
        .block_on(tokio::net::lookup_host(("localhost", 0)))?
        .next()
        .ok_or("localhost has no address")?;
    drop(lookup);

    let (backend_stop, backend_stopped) = tokio::sync::oneshot::channel::<()>();
    let (backend_ready, backend_address) = std::sync::mpsc::channel();
    let backend = std::thread::spawn(move || -> Result<(), String> {
        runtime("burst-backend")
            .map_err(|error| error.to_string())?
            .block_on(async move {
                let listener = TcpListener::bind("[::1]:0")
                    .await
                    .map_err(|error| error.to_string())?;
                backend_ready
                    .send(listener.local_addr().map_err(|error| error.to_string())?)
                    .map_err(|error| error.to_string())?;
                let mut tasks = tokio::task::JoinSet::new();
                tokio::pin!(backend_stopped);
                loop {
                    tokio::select! {
                        accepted = listener.accept() => {
                            let Ok((mut socket, _)) = accepted else { continue };
                            tasks.spawn(async move {
                                let (mut read, mut write) = socket.split();
                                let _ = tokio::io::copy(&mut read, &mut write).await;
                            });
                        }
                        _ = tasks.join_next(), if !tasks.is_empty() => {}
                        _ = &mut backend_stopped => break,
                    }
                }
                tasks.shutdown().await;
                Ok(())
            })
    });
    let backend_address = backend_address.recv_timeout(Duration::from_secs(10))?;

    let relay_settings = crate::load_relay_config(&directory.path().join("relay.toml"))?;
    let (relay_stop, relay_stopped) = tokio::sync::oneshot::channel::<()>();
    let (relay_ready, relay_addresses) = std::sync::mpsc::channel();
    let relay = std::thread::spawn(move || -> Result<(), String> {
        runtime("burst-relay")
            .map_err(|error| error.to_string())?
            .block_on(async move {
                let relay = crate::RelayRuntime::prepare(
                    &relay_settings,
                    address(0),
                    tunnel_bind,
                    crate::RelayRuntimeGeneration::generate(),
                )
                .await
                .map_err(|error| error.to_string())?;
                let addresses = (relay.visitor_addr(), relay.tunnel_addr());
                let (Ok(visitor), Ok(tunnel)) = addresses else {
                    return Err("Relay has no listener address".to_owned());
                };
                relay_ready
                    .send((visitor, tunnel))
                    .map_err(|error| error.to_string())?;
                let shutdown = relay.shutdown();
                tokio::spawn(async move {
                    let _ = relay_stopped.await;
                    shutdown.begin_fast();
                });
                relay.run().await.map_err(|error| error.to_string())
            })
    });
    let (public, tunnel) = relay_addresses.recv_timeout(Duration::from_secs(10))?;

    // Default `max-visitor-streams` (16,384) keeps the Endpoint budget out of the burst.
    let config_path = directory.path().join("config.toml");
    std::fs::write(
        &config_path,
        format!(
            "relays = [\"localhost:{}\"]\nca-file = \"cert/relay.crt\"\nidentity-key = \"identity.key\"\n\n[[service]]\nbackend = \"{backend_address}\"\n",
            tunnel.port()
        ),
    )?;
    let endpoint_settings = crate::load_endpoint_config(&config_path)?;
    let (endpoint_stop, endpoint_stopped) = tokio::sync::oneshot::channel::<()>();
    let endpoint = std::thread::spawn(move || -> Result<(), String> {
        runtime("burst-endpoint")
            .map_err(|error| error.to_string())?
            .block_on(async move {
                let endpoint = crate::EndpointRuntime::prepare(&endpoint_settings, tunnel_bind)
                    .await
                    .map_err(|error| error.to_string())?;
                endpoint
                    .run(async {
                        let _ = endpoint_stopped.await;
                        Ok(crate::ShutdownMode::Fast)
                    })
                    .await
                    .map_err(|error| error.to_string())
            })
    });

    let load = runtime("burst-load")?;
    let report = load.block_on(async {
        let hello = client_hello()?;
        // The first full echo is readiness, not a guessed sleep.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(Ok((socket, _, _))) = tokio::time::timeout(
                Duration::from_millis(500),
                connect_visitor(public, hello.clone(), 0),
            )
            .await
            {
                drop(socket);
                break;
            }
            if Instant::now() > deadline {
                return Err::<_, Box<dyn std::error::Error>>("runtime readiness deadline".into());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        clear_all();
        let counters_before = (
            GUARD_RESETS.load(Ordering::Relaxed),
            OPEN_TIMEOUTS.load(Ordering::Relaxed),
            ADMISSION_REJECTIONS.load(Ordering::Relaxed),
            NO_ACTIVE_ROUTE.load(Ordering::Relaxed),
            undecoded_failures(),
            ENDPOINT_STREAMS_ACCEPTED.load(Ordering::Relaxed),
        );

        let started = Instant::now();
        let mut tasks = tokio::task::JoinSet::new();
        for index in 0..visitors {
            tasks.spawn(attempt(public, hello.clone(), index));
        }
        let mut attempts = Vec::with_capacity(visitors);
        let mut held = Vec::new();
        // A client socket that cannot be set up has no port to correlate; count it and keep
        // every other attempt's record.
        let mut setup_failures = BTreeMap::<String, usize>::new();
        while let Some(result) = tasks.join_next().await {
            match result {
                Ok(Ok((port, record, connect_time, socket))) => {
                    held.extend(socket);
                    attempts.push((port, record, connect_time));
                }
                Ok(Err(error)) => {
                    *setup_failures
                        .entry(format!("client setup {}", Failure::of(&error)))
                        .or_default() += 1;
                }
                Err(_) => {
                    *setup_failures
                        .entry("client task panicked".to_owned())
                        .or_default() += 1
                }
            }
        }
        let burst_seconds = started.elapsed().as_secs_f64();
        // Let failed Visitors' Relay and Endpoint outcomes land while successes stay open. This
        // outlasts the Relay's five-second intake and stream-open deadlines.
        tokio::time::sleep(Duration::from_secs(7)).await;

        let ports: HashSet<u16> = attempts.iter().map(|(port, _, _)| *port).collect();
        let mut outcomes = BTreeMap::<(Boundary, String), usize>::new();
        let mut reached = BTreeMap::<&str, usize>::new();
        let mut connect_buckets = BTreeMap::<&str, usize>::new();
        for (port, client, connect_time) in &attempts {
            let server = snapshot(*port);
            let attribution = classify(client, &server);
            *outcomes
                .entry((attribution.boundary, attribution.cause))
                .or_default() += 1;
            for (name, step) in [
                ("relay accept", server.relay_accept),
                ("relay placed", server.relay_placed),
                ("endpoint handoff", server.endpoint_handoff),
                (
                    "endpoint backend connect ok",
                    server
                        .endpoint_backend_connect
                        .filter(|outcome| *outcome == Outcome::Ok),
                ),
            ] {
                if step.is_some() {
                    *reached.entry(name).or_default() += 1;
                }
            }
            if client.connect == Outcome::Ok {
                let bucket = match connect_time.as_millis() {
                    0..100 => "<100 ms",
                    100..1000 => "100 ms-1 s",
                    _ => ">=1 s",
                };
                *connect_buckets.entry(bucket).or_default() += 1;
            }
        }
        // Accepted ports outside this burst are an accounting gap.
        let foreign_accepts = (0..=u16::MAX)
            .filter(|port| !ports.contains(port) && snapshot(*port).relay_accept.is_some())
            .count();
        let duplicate_ports = attempts.len() - ports.len();
        let backlog_label = if backlog == 0 {
            "128 (product default)".to_owned()
        } else {
            backlog.to_string()
        };
        let mut lines = vec![
            "Burst attribution".to_owned(),
            format!("  os: {}/{}", std::env::consts::OS, std::env::consts::ARCH),
            format!("  visitors: {visitors}"),
            format!("  backlog requested: {backlog_label}"),
            format!(
                "  somaxconn: {}",
                kernel_setting("/proc/sys/net/core/somaxconn", Some("kern.ipc.somaxconn"))
                    .unwrap_or_else(|| "unknown".to_owned())
            ),
            format!(
                "  tcp_abort_on_overflow: {}",
                kernel_setting("/proc/sys/net/ipv4/tcp_abort_on_overflow", None)
                    .unwrap_or_else(|| "n/a".to_owned())
            ),
            format!("  burst seconds: {burst_seconds:.3}"),
            String::new(),
            "Outcomes".to_owned(),
        ];
        for ((boundary, cause), count) in &outcomes {
            if cause.is_empty() {
                lines.push(format!("  {boundary}: {count}"));
            } else {
                lines.push(format!("  {boundary} | {cause}: {count}"));
            }
        }
        lines.push(String::new());
        lines.push("Boundaries reached".to_owned());
        for (name, count) in &reached {
            lines.push(format!("  {name}: {count}"));
        }
        lines.push(String::new());
        lines.push("Client connect time (completed connects)".to_owned());
        for (bucket, count) in &connect_buckets {
            lines.push(format!("  {bucket}: {count}"));
        }
        lines.push(String::new());
        lines.push("Counters during burst".to_owned());
        let after = (
            GUARD_RESETS.load(Ordering::Relaxed),
            OPEN_TIMEOUTS.load(Ordering::Relaxed),
            ADMISSION_REJECTIONS.load(Ordering::Relaxed),
            NO_ACTIVE_ROUTE.load(Ordering::Relaxed),
            undecoded_failures(),
            ENDPOINT_STREAMS_ACCEPTED.load(Ordering::Relaxed),
        );
        lines.push(format!(
            "  endpoint guard resets: {}",
            after.0 - counters_before.0
        ));
        lines.push(format!(
            "  relay open timeouts: {}",
            after.1 - counters_before.1
        ));
        lines.push(format!(
            "  admission rejections: {}",
            after.2 - counters_before.2
        ));
        lines.push(format!(
            "  no active route: {}",
            after.3 - counters_before.3
        ));
        let undecoded: BTreeMap<&String, usize> = after
            .4
            .iter()
            .map(|(kind, count)| {
                (
                    kind,
                    count - counters_before.4.get(kind).copied().unwrap_or_default(),
                )
            })
            .filter(|(_, count)| *count > 0)
            .collect();
        lines.push(format!("  endpoint undecoded failures: {undecoded:?}"));
        lines.push(format!(
            "  endpoint streams accepted: {}",
            after.5 - counters_before.5
        ));
        lines.push(format!("  foreign accepted ports: {foreign_accepts}"));
        lines.push(format!("  duplicate client ports: {duplicate_ports}"));
        lines.push(format!("  client setup failures: {setup_failures:?}"));
        drop(held);
        Ok(lines.join("\n"))
    });
    let _ = relay_stop.send(());
    let _ = endpoint_stop.send(());
    let _ = backend_stop.send(());
    let joined = [
        ("endpoint", endpoint.join()),
        ("relay", relay.join()),
        ("backend", backend.join()),
    ];
    println!("{}", report?);
    for (role, result) in joined {
        match result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => return Err(format!("{role} failed: {error}").into()),
            Err(_) => return Err(format!("{role} thread panicked").into()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed(kind: FailureKind, os: Option<u16>) -> Outcome {
        Outcome::Failed(Failure { kind, os })
    }

    fn reset() -> Outcome {
        failed(FailureKind::ConnectionReset, Some(54))
    }

    fn client_read_reset() -> ClientRecord {
        ClientRecord {
            connect: Outcome::Ok,
            write: Some(Outcome::Ok),
            first_read: Some(reset()),
            echo: None,
        }
    }

    fn accepted() -> ServerRecord {
        ServerRecord {
            relay_accept: Some(Outcome::Ok),
            ..ServerRecord::default()
        }
    }

    #[test]
    fn encoding_round_trips_every_outcome() {
        assert_eq!(decode(0), None);
        let mut outcomes = vec![Outcome::Ok];
        for kind in KINDS {
            outcomes.push(failed(kind, None));
            outcomes.push(failed(kind, Some(0)));
            outcomes.push(failed(kind, Some(u16::MAX)));
        }
        for outcome in outcomes {
            assert_eq!(decode(encode(outcome)), Some(outcome), "{outcome:?}");
        }
    }

    #[test]
    fn native_error_is_found_through_wrapping() {
        let native = io::Error::from_raw_os_error(54);
        let direct = Failure::of(&native);
        assert_eq!(direct.os, Some(54));
        let wrapped = Failure::of(&io::Error::other(io::Error::from_raw_os_error(54)));
        assert_eq!(wrapped, direct);
        assert_eq!(
            Failure::of(&io::Error::new(io::ErrorKind::TimedOut, "deadline")),
            Failure::kind(FailureKind::TimedOut)
        );
    }

    #[test]
    fn records_keep_the_first_outcome_per_port_until_cleared() {
        // Port 1 is privileged, so a real load client never binds it during this test.
        clear(1);
        record(1, Step::RelayAccept, Outcome::Ok);
        record(1, Step::RelayAccept, reset());
        record_rejection(1, VisitorRejectReason::ParseFailed);
        record_rejection(1, VisitorRejectReason::Shutdown);
        let snapshot = snapshot(1);
        assert_eq!(snapshot.relay_accept, Some(Outcome::Ok));
        assert_eq!(
            snapshot.relay_rejection,
            Some(VisitorRejectReason::ParseFailed)
        );
        clear(1);
        assert_eq!(super::snapshot(1), ServerRecord::default());
    }

    /// A real Relay hands the accepted port to intake, so its rejection is correlated with the
    /// client port. No Endpoint is connected, so the Relay rejects with `no_tunnel_connection`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relay_correlates_accept_and_rejection_with_the_client_port()
    -> Result<(), Box<dyn std::error::Error>> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let directory = tempfile::tempdir()?;
        crate::capacity_benchmark::setup(directory.path())?;
        let tunnel_bind = tokio::net::lookup_host(("localhost", 0))
            .await?
            .next()
            .ok_or("localhost has no address")?;
        let relay = crate::RelayRuntime::prepare(
            &crate::load_relay_config(&directory.path().join("relay.toml"))?,
            crate::capacity_benchmark::address(0),
            tunnel_bind,
            crate::RelayRuntimeGeneration::generate(),
        )
        .await?;
        let public = relay.visitor_addr()?;
        let shutdown = relay.shutdown();
        let relay = tokio::spawn(relay.run());

        let socket = TcpSocket::new_v4()?;
        socket.bind((std::net::Ipv4Addr::LOCALHOST, 0).into())?;
        let port = socket.local_addr()?.port();
        let mut stream = socket.connect(public).await?;
        stream
            .write_all(&crate::capacity_benchmark::client_hello()?)
            .await?;
        let mut sink = Vec::new();
        // The rejection is recorded before the Relay closes the socket.
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_to_end(&mut sink),
        )
        .await?;
        let record = snapshot(port);

        shutdown.begin_fast();
        tokio::time::timeout(std::time::Duration::from_secs(5), relay).await???;
        assert_eq!(record.relay_accept, Some(Outcome::Ok));
        assert_eq!(
            record.relay_rejection,
            Some(VisitorRejectReason::NoTunnelConnection)
        );
        Ok(())
    }

    #[test]
    fn accepted_port_is_recorded_and_handed_to_intake_once() {
        clear(2);
        super::accepted(2);
        assert_eq!(snapshot(2).relay_accept, Some(Outcome::Ok));
        assert_eq!(take_accepted_port(), Some(2));
        assert_eq!(take_accepted_port(), None);
        clear(2);
    }

    #[test]
    fn full_echo_is_ok_whatever_the_server_recorded() {
        let client = ClientRecord {
            connect: Outcome::Ok,
            write: Some(Outcome::Ok),
            first_read: Some(Outcome::Ok),
            echo: Some(Outcome::Ok),
        };
        assert_eq!(
            classify(&client, &ServerRecord::default()).boundary,
            Boundary::Ok
        );
    }

    #[test]
    fn echo_failure_after_a_first_byte_is_named_separately() {
        let client = ClientRecord {
            connect: Outcome::Ok,
            write: Some(Outcome::Ok),
            first_read: Some(Outcome::Ok),
            echo: Some(reset()),
        };
        let attribution = classify(&client, &ServerRecord::default());
        assert_eq!(attribution.boundary, Boundary::PreAccept);
        assert_eq!(attribution.cause, "echo ConnectionReset (os 54)");
    }

    #[test]
    fn undecoded_endpoint_failures_are_counted_by_kind() {
        let before = undecoded_failures();
        record_undecoded(Failure::kind(FailureKind::TimedOut));
        record_undecoded(Failure::of(&io::Error::from(io::ErrorKind::UnexpectedEof)));
        let after = undecoded_failures();
        // Other tests in this process may record concurrently, so compare at least.
        assert!(after.get("TimedOut") > before.get("TimedOut"));
        assert!(after.get("UnexpectedEof") > before.get("UnexpectedEof"));
    }

    #[test]
    fn failure_before_relay_accept_is_pre_accept_with_client_step() {
        let attribution = classify(&client_read_reset(), &ServerRecord::default());
        assert_eq!(attribution.boundary, Boundary::PreAccept);
        assert_eq!(attribution.cause, "first-read ConnectionReset (os 54)");
        let connect = ClientRecord {
            connect: failed(FailureKind::ConnectionRefused, Some(61)),
            write: None,
            first_read: None,
            echo: None,
        };
        assert_eq!(
            classify(&connect, &ServerRecord::default()).cause,
            "connect ConnectionRefused (os 61)"
        );
    }

    #[test]
    fn admission_rejections_are_separate_from_intake_failures() {
        let mut server = accepted();
        server.relay_rejection = Some(VisitorRejectReason::AdmissionVisitorSource);
        let admission = classify(&client_read_reset(), &server);
        assert_eq!(admission.boundary, Boundary::AdmissionRejected);
        assert_eq!(
            admission.cause,
            "admission_visitor_source; client first-read ConnectionReset (os 54)"
        );

        server.relay_rejection = Some(VisitorRejectReason::ParseFailed);
        server.relay_intake = Some(reset());
        let intake = classify(&client_read_reset(), &server);
        assert_eq!(intake.boundary, Boundary::RelayIntake);
        assert_eq!(
            intake.cause,
            "parse_failed ConnectionReset (os 54); client first-read ConnectionReset (os 54)"
        );

        server.relay_rejection = Some(VisitorRejectReason::StreamOpenFailed);
        server.relay_intake = None;
        server.relay_stream_open = Some(failed(FailureKind::TunnelClosed, None));
        let open = classify(&client_read_reset(), &server);
        assert_eq!(open.boundary, Boundary::StreamOpen);
        assert_eq!(
            open.cause,
            "stream_open_failed TunnelClosed; client first-read ConnectionReset (os 54)"
        );
    }

    #[test]
    fn placed_without_endpoint_handoff_is_placement_to_handoff() {
        let mut server = accepted();
        server.relay_placed = Some(Outcome::Ok);
        server.relay_proxy = Some(reset());
        let attribution = classify(&client_read_reset(), &server);
        assert_eq!(attribution.boundary, Boundary::PlacementToHandoff);
        assert_eq!(
            attribution.cause,
            "relay proxy ConnectionReset (os 54); client first-read ConnectionReset (os 54)"
        );
    }

    #[test]
    fn endpoint_failures_split_at_backend_connect() {
        let mut server = accepted();
        server.relay_placed = Some(Outcome::Ok);
        server.endpoint_handoff = Some(Outcome::Ok);
        server.endpoint_backend_connect = Some(failed(FailureKind::ConnectionRefused, Some(61)));
        assert_eq!(
            classify(&client_read_reset(), &server).boundary,
            Boundary::BackendConnect
        );

        server.endpoint_backend_connect = Some(Outcome::Ok);
        server.endpoint_proxy = Some(reset());
        let attribution = classify(&client_read_reset(), &server);
        assert_eq!(attribution.boundary, Boundary::PostHandoff);
        assert_eq!(
            attribution.cause,
            "relay proxy open; endpoint proxy ConnectionReset (os 54); client first-read ConnectionReset (os 54)"
        );
    }

    #[test]
    fn accepted_without_any_outcome_is_unattributed() {
        assert_eq!(
            classify(&client_read_reset(), &accepted()).boundary,
            Boundary::Unattributed
        );
    }
}
