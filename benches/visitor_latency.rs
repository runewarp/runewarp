//! Fast in-process Visitor latency and throughput benchmark harness with stage attribution.
//!
//! Runs real `RelayRuntime` and `EndpointRuntime` on separate 4-worker Tokio runtimes alongside
//! an immediate-echo local backend and a 4-worker load generator.
//!
//! Usage:
//!   cargo bench --bench visitor_latency --profile bench-fast -- --quick
//!   cargo bench --bench visitor_latency --features latency-probes -- --save-baseline target/baseline.json
//!   cargo bench --bench visitor_latency --profile bench-fast -- --compare target/baseline.json
//!   cargo bench --bench visitor_latency --profile bench-fast -- --scenario throughput --tunnel-loss 1
//!
//! `--tunnel-loss PERCENT` puts a UDP forwarder between the Endpoint and the Relay that drops
//! that share of Tunnel datagrams in each direction, from a fixed seed.

use std::collections::BTreeMap;
use std::error::Error;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use runewarp::latency_probes::{self, STAGE_COUNT, Stage};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Notify, watch};

const ATTEMPT_DEADLINE: Duration = Duration::from_secs(8);
const STEADY_PROBE_DEADLINE: Duration = Duration::from_secs(5);
const THROUGHPUT_TRANSFER_DEADLINE: Duration = Duration::from_secs(30);
const SERIAL_COUNT: usize = 500;
const SUBCAPACITY_COUNT: usize = 256;
const SUBCAPACITY_BATCH: usize = 32;
const SUBCAPACITY_PACING: Duration = Duration::from_millis(10);
const BURST_FULL_COUNT: usize = 2000;
const BURST_QUICK_COUNT: usize = 1000;
const STEADY_PROBES: usize = 1000;
const THROUGHPUT_CONNS: usize = 32;
const THROUGHPUT_BYTES_PER_CONN: usize = 1024 * 1024;

type StageSnapshot = [Option<u64>; STAGE_COUNT];
type ColdAttemptResult = Result<(StageSnapshot, f64, Option<TcpStream>), AttemptError>;

#[derive(Debug, Default)]
struct Args {
    quick: bool,
    scenario: Option<String>,
    save_baseline: Option<PathBuf>,
    compare: Option<PathBuf>,
    json: Option<PathBuf>,
    label: String,
    tunnel_loss_percent: Option<f64>,
}

fn parse_args() -> Result<Args, Box<dyn Error>> {
    let mut args = Args {
        label: "run".to_owned(),
        ..Args::default()
    };
    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--bench" => {} // Passed automatically by `cargo bench`.
            "--quick" => args.quick = true,
            "--scenario" => {
                args.scenario = Some(iter.next().ok_or("--scenario requires a value")?);
            }
            "--save-baseline" => {
                args.save_baseline = Some(PathBuf::from(
                    iter.next().ok_or("--save-baseline requires a path")?,
                ));
            }
            "--compare" => {
                args.compare = Some(PathBuf::from(
                    iter.next().ok_or("--compare requires a path")?,
                ));
            }
            "--json" => {
                args.json = Some(PathBuf::from(iter.next().ok_or("--json requires a path")?));
            }
            "--label" => {
                args.label = iter.next().ok_or("--label requires a value")?;
            }
            "--tunnel-loss" => {
                let percent: f64 = iter
                    .next()
                    .ok_or("--tunnel-loss requires a percentage")?
                    .parse()?;
                if !(0.0..100.0).contains(&percent) {
                    return Err("--tunnel-loss must be at least 0 and below 100".into());
                }
                args.tunnel_loss_percent = Some(percent);
            }
            other => return Err(format!("unknown argument: {other}").into()),
        }
    }
    Ok(args)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StageStats {
    p50_ms: f64,
    mean_ms: f64,
    pct_of_mean: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StageBreakdown {
    samples: usize,
    launch_to_accept: StageStats,
    accept_to_intake: StageStats,
    intake_to_routed: StageStats,
    routed_to_stream_open: StageStats,
    stream_open_to_ep_read: StageStats,
    ep_read_to_backend_conn: StageStats,
    backend_conn_to_first_byte: StageStats,
    launch_to_tcp_connect_diag: StageStats,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ColdScenarioResult {
    attempted: usize,
    succeeded: usize,
    failures: usize,
    timeouts: usize,
    error_counts: BTreeMap<String, usize>,
    ttfb_p50_ms: Option<f64>,
    ttfb_p95_ms: Option<f64>,
    ttfb_p99_ms: Option<f64>,
    ttfb_mean_ms: Option<f64>,
    elapsed_secs: f64,
    rss_mib: Option<f64>,
    stages: Option<StageBreakdown>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SteadyRttResult {
    probes: usize,
    succeeded: usize,
    failures: usize,
    timeouts: usize,
    error_counts: BTreeMap<String, usize>,
    payload_bytes: usize,
    p50_ms: Option<f64>,
    p99_ms: Option<f64>,
    mean_ms: Option<f64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ThroughputResult {
    connections: usize,
    bytes_per_conn: usize,
    succeeded: usize,
    failures: usize,
    timeouts: usize,
    error_counts: BTreeMap<String, usize>,
    elapsed_secs: f64,
    mib_per_sec: f64,
    rss_mib: Option<f64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Scoreboard {
    label: String,
    git_head: String,
    probes_enabled: bool,
    quick: bool,
    #[serde(default)]
    tunnel_loss_percent: Option<f64>,
    total_elapsed_secs: f64,
    peak_rss_mib: Option<f64>,
    serial_ttfb: Option<ColdScenarioResult>,
    subcapacity_ttfb: Option<ColdScenarioResult>,
    burst_ttfb: Option<ColdScenarioResult>,
    steady_rtt_64b: Option<SteadyRttResult>,
    steady_rtt_4k: Option<SteadyRttResult>,
    throughput: Option<ThroughputResult>,
}

fn runtime(name: &str) -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .thread_name(name)
        .enable_all()
        .build()
}

fn client_hello() -> Result<Vec<u8>, Box<dyn Error>> {
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let mut endpoint = rustls::ClientConnection::new(
        Arc::new(config),
        rustls::pki_types::ServerName::try_from("app.example.test")?,
    )?;
    let mut hello = Vec::new();
    endpoint.write_tls(&mut hello)?;
    Ok(hello)
}

fn current_rss_mib() -> Option<f64> {
    if cfg!(target_os = "linux") {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                let kb: f64 = rest.split_whitespace().next()?.parse().ok()?;
                return Some(kb / 1024.0);
            }
        }
        return None;
    }
    let pid = std::process::id().to_string();
    let output = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let kb: f64 = String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .ok()?;
    Some(kb / 1024.0)
}

fn git_head() -> String {
    std::process::Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_else(|| "unknown".to_owned())
}

fn percentile(sorted: &[f64], p: usize) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let idx = (sorted.len().saturating_sub(1) * p) / 100;
    Some(sorted[idx])
}

fn mean(values: &[f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    Some(values.iter().sum::<f64>() / values.len() as f64)
}

fn summarize_stage(values: &mut [f64], total_mean: f64) -> StageStats {
    values.sort_by(f64::total_cmp);
    let m = mean(values).unwrap_or(0.0);
    let pct = if total_mean > 0.0 {
        (m / total_mean) * 100.0
    } else {
        0.0
    };
    StageStats {
        p50_ms: percentile(values, 50).unwrap_or(0.0),
        mean_ms: m,
        pct_of_mean: pct,
    }
}

fn build_stage_breakdown(
    snapshots: &[StageSnapshot],
    total_mean_ms: Option<f64>,
) -> Option<StageBreakdown> {
    if !cfg!(feature = "latency-probes") {
        return None;
    }
    let total_mean_ms = total_mean_ms?;
    let mut s_launch_accept = Vec::with_capacity(snapshots.len());
    let mut s_accept_intake = Vec::with_capacity(snapshots.len());
    let mut s_intake_routed = Vec::with_capacity(snapshots.len());
    let mut s_routed_open = Vec::with_capacity(snapshots.len());
    let mut s_open_ep_read = Vec::with_capacity(snapshots.len());
    let mut s_ep_read_backend = Vec::with_capacity(snapshots.len());
    let mut s_backend_first = Vec::with_capacity(snapshots.len());
    let mut s_launch_tcp = Vec::with_capacity(snapshots.len());

    for ts in snapshots {
        let (
            Some(t_launch),
            Some(t_tcp),
            Some(t_accept),
            Some(t_intake),
            Some(t_routed),
            Some(t_open),
            Some(t_ep_read),
            Some(t_backend),
            Some(t_first),
        ) = (
            ts[Stage::ScheduledLaunch as usize],
            ts[Stage::TcpConnected as usize],
            ts[Stage::RelayAccepted as usize],
            ts[Stage::IntakeDone as usize],
            ts[Stage::Routed as usize],
            ts[Stage::StreamOpened as usize],
            ts[Stage::EndpointReadDone as usize],
            ts[Stage::BackendConnected as usize],
            ts[Stage::FirstByte as usize],
        )
        else {
            continue;
        };
        let to_ms = |a: u64, b: u64| b.saturating_sub(a) as f64 / 1_000_000.0;
        s_launch_accept.push(to_ms(t_launch, t_accept));
        s_accept_intake.push(to_ms(t_accept, t_intake));
        s_intake_routed.push(to_ms(t_intake, t_routed));
        s_routed_open.push(to_ms(t_routed, t_open));
        s_open_ep_read.push(to_ms(t_open, t_ep_read));
        s_ep_read_backend.push(to_ms(t_ep_read, t_backend));
        s_backend_first.push(to_ms(t_backend, t_first));
        s_launch_tcp.push(to_ms(t_launch, t_tcp));
    }

    if s_launch_accept.is_empty() {
        return None;
    }

    let samples = s_launch_accept.len();
    Some(StageBreakdown {
        samples,
        launch_to_accept: summarize_stage(&mut s_launch_accept, total_mean_ms),
        accept_to_intake: summarize_stage(&mut s_accept_intake, total_mean_ms),
        intake_to_routed: summarize_stage(&mut s_intake_routed, total_mean_ms),
        routed_to_stream_open: summarize_stage(&mut s_routed_open, total_mean_ms),
        stream_open_to_ep_read: summarize_stage(&mut s_open_ep_read, total_mean_ms),
        ep_read_to_backend_conn: summarize_stage(&mut s_ep_read_backend, total_mean_ms),
        backend_conn_to_first_byte: summarize_stage(&mut s_backend_first, total_mean_ms),
        launch_to_tcp_connect_diag: summarize_stage(&mut s_launch_tcp, total_mean_ms),
    })
}

enum AttemptError {
    Timeout,
    Io(String),
}

struct BurstGate {
    total: usize,
    ready: AtomicUsize,
    all_ready: Notify,
    release: watch::Receiver<Option<(Instant, u64)>>,
}

impl BurstGate {
    fn mark_ready(&self) {
        if self.ready.fetch_add(1, Ordering::AcqRel) + 1 == self.total {
            self.all_ready.notify_one();
        }
    }

    async fn wait_all_ready(&self) {
        loop {
            let notified = self.all_ready.notified();
            if self.ready.load(Ordering::Acquire) >= self.total {
                return;
            }
            notified.await;
        }
    }
}

async fn run_cold_attempt(
    target: SocketAddr,
    hello: Arc<[u8]>,
    index: usize,
    burst_gate: Option<Arc<BurstGate>>,
    hold_socket: bool,
) -> Result<(StageSnapshot, f64, Option<TcpStream>), AttemptError> {
    let bind_result = (|| -> Result<(TcpSocket, u16), AttemptError> {
        let socket = TcpSocket::new_v4().map_err(|e| AttemptError::Io(format!("socket: {e}")))?;
        let _ = socket.set_reuseaddr(true);
        socket
            .bind((Ipv4Addr::LOCALHOST, 0).into())
            .map_err(|e| AttemptError::Io(format!("bind: {e}")))?;
        let port = socket
            .local_addr()
            .map_err(|e| AttemptError::Io(format!("local_addr: {e}")))?
            .port();
        Ok((socket, port))
    })();

    if let Some(gate) = &burst_gate {
        gate.mark_ready();
    }
    let (socket, port) = bind_result?;

    let (started, launch_ns) = if let Some(gate) = burst_gate {
        let mut rx = gate.release.clone();
        rx.wait_for(|v| v.is_some())
            .await
            .ok()
            .and_then(|v| *v)
            .unwrap_or_else(|| (Instant::now(), latency_probes::now_ns()))
    } else {
        (Instant::now(), latency_probes::now_ns())
    };

    latency_probes::clear_port(port);
    latency_probes::record_at(port, Stage::ScheduledLaunch, launch_ns);
    let deadline = tokio::time::Instant::now() + ATTEMPT_DEADLINE;

    let mut stream = match tokio::time::timeout_at(deadline, socket.connect(target)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(AttemptError::Io(format!("connect: {:?}", e.kind()))),
        Err(_) => return Err(AttemptError::Timeout),
    };
    latency_probes::record(port, Stage::TcpConnected);
    let _ = stream.set_nodelay(true);

    let mut payload = Vec::with_capacity(hello.len() + 8 + 256);
    payload.extend_from_slice(&hello);
    payload.extend_from_slice(&index.to_be_bytes());
    payload.extend_from_slice(&[0x5a; 256]);

    match tokio::time::timeout_at(deadline, stream.write_all(&payload)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(AttemptError::Io(format!("write: {:?}", e.kind()))),
        Err(_) => return Err(AttemptError::Timeout),
    }

    let mut response = vec![0u8; payload.len()];
    match tokio::time::timeout_at(deadline, stream.read_exact(&mut response[..1])).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return Err(AttemptError::Io(format!("first_read: {:?}", e.kind()))),
        Err(_) => return Err(AttemptError::Timeout),
    }
    let ttfb_ms = started.elapsed().as_secs_f64() * 1000.0;
    latency_probes::record(port, Stage::FirstByte);
    let stage_snap = latency_probes::snapshot(port);

    match tokio::time::timeout_at(deadline, stream.read_exact(&mut response[1..])).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return Err(AttemptError::Io(format!("echo_read: {:?}", e.kind()))),
        Err(_) => return Err(AttemptError::Timeout),
    }
    if response != payload {
        return Err(AttemptError::Io("echo_mismatch".to_owned()));
    }

    let held = hold_socket.then_some(stream);
    Ok((stage_snap, ttfb_ms, held))
}

struct ColdAccumulator {
    attempted: usize,
    ttfbs: Vec<f64>,
    snapshots: Vec<StageSnapshot>,
    failures: usize,
    timeouts: usize,
    error_counts: BTreeMap<String, usize>,
}

impl ColdAccumulator {
    fn new(attempted: usize) -> Self {
        Self {
            attempted,
            ttfbs: Vec::with_capacity(attempted),
            snapshots: Vec::with_capacity(attempted),
            failures: 0,
            timeouts: 0,
            error_counts: BTreeMap::new(),
        }
    }

    fn record_ok(&mut self, snap: StageSnapshot, ttfb: f64) {
        self.ttfbs.push(ttfb);
        self.snapshots.push(snap);
    }

    fn record_err(&mut self, err: AttemptError) {
        self.failures += 1;
        match err {
            AttemptError::Timeout => {
                self.timeouts += 1;
                *self.error_counts.entry("timeout".to_owned()).or_default() += 1;
            }
            AttemptError::Io(msg) => {
                *self.error_counts.entry(msg).or_default() += 1;
            }
        }
    }

    fn record_join_err(&mut self, err: tokio::task::JoinError) {
        self.failures += 1;
        *self.error_counts.entry(format!("join: {err}")).or_default() += 1;
    }

    fn finish(mut self, elapsed_secs: f64, rss_mib: Option<f64>) -> ColdScenarioResult {
        self.ttfbs.sort_by(f64::total_cmp);
        let ttfb_mean_ms = mean(&self.ttfbs);
        let stages = build_stage_breakdown(&self.snapshots, ttfb_mean_ms);
        ColdScenarioResult {
            attempted: self.attempted,
            succeeded: self.ttfbs.len(),
            failures: self.failures,
            timeouts: self.timeouts,
            error_counts: self.error_counts,
            ttfb_p50_ms: percentile(&self.ttfbs, 50),
            ttfb_p95_ms: percentile(&self.ttfbs, 95),
            ttfb_p99_ms: percentile(&self.ttfbs, 99),
            ttfb_mean_ms,
            elapsed_secs,
            rss_mib,
            stages,
        }
    }
}

async fn collect_cold_tasks(
    attempted: usize,
    started: Instant,
    mut tasks: tokio::task::JoinSet<ColdAttemptResult>,
) -> ColdScenarioResult {
    let mut acc = ColdAccumulator::new(attempted);
    let mut held = Vec::with_capacity(attempted);

    while let Some(res) = tasks.join_next().await {
        match res {
            Ok(Ok((snap, ttfb, stream))) => {
                acc.record_ok(snap, ttfb);
                if let Some(s) = stream {
                    held.push(s);
                }
            }
            Ok(Err(err)) => acc.record_err(err),
            Err(err) => acc.record_join_err(err),
        }
    }

    let elapsed_secs = started.elapsed().as_secs_f64();
    let rss_mib = current_rss_mib();
    drop(held);
    latency_probes::disable();
    acc.finish(elapsed_secs, rss_mib)
}

async fn run_serial_scenario(target: SocketAddr, hello: Arc<[u8]>) -> ColdScenarioResult {
    latency_probes::reset_and_enable();
    let started = Instant::now();
    let mut acc = ColdAccumulator::new(SERIAL_COUNT);

    for index in 0..SERIAL_COUNT {
        match run_cold_attempt(target, Arc::clone(&hello), index, None, false).await {
            Ok((snap, ttfb, _)) => acc.record_ok(snap, ttfb),
            Err(err) => acc.record_err(err),
        }
    }

    let elapsed_secs = started.elapsed().as_secs_f64();
    let rss_mib = current_rss_mib();
    latency_probes::disable();
    acc.finish(elapsed_secs, rss_mib)
}

async fn run_subcapacity_scenario(target: SocketAddr, hello: Arc<[u8]>) -> ColdScenarioResult {
    latency_probes::reset_and_enable();
    let started = Instant::now();
    let mut tasks = tokio::task::JoinSet::new();
    for index in 0..SUBCAPACITY_COUNT {
        let hello = Arc::clone(&hello);
        tasks.spawn(run_cold_attempt(target, hello, index, None, true));
        if (index + 1) % SUBCAPACITY_BATCH == 0 && SUBCAPACITY_BATCH < SUBCAPACITY_COUNT {
            tokio::time::sleep(SUBCAPACITY_PACING).await;
        }
    }
    collect_cold_tasks(SUBCAPACITY_COUNT, started, tasks).await
}

async fn run_burst_scenario(
    target: SocketAddr,
    hello: Arc<[u8]>,
    count: usize,
) -> ColdScenarioResult {
    latency_probes::reset_and_enable();
    let (release_tx, release_rx) = watch::channel(None);
    let gate = Arc::new(BurstGate {
        total: count,
        ready: AtomicUsize::new(0),
        all_ready: Notify::new(),
        release: release_rx,
    });
    let mut tasks = tokio::task::JoinSet::new();
    for index in 0..count {
        let hello = Arc::clone(&hello);
        let gate = Arc::clone(&gate);
        tasks.spawn(run_cold_attempt(target, hello, index, Some(gate), true));
    }
    // Wait until every task has finished binding (or failed bind) before releasing the burst.
    gate.wait_all_ready().await;
    let started = Instant::now();
    let launch_ns = latency_probes::now_ns();
    let _ = release_tx.send(Some((started, launch_ns)));
    collect_cold_tasks(count, started, tasks).await
}

async fn run_steady_rtt_scenario(
    target: SocketAddr,
    hello: Arc<[u8]>,
    payload_bytes: usize,
) -> SteadyRttResult {
    let mut error_counts = BTreeMap::new();
    let mut stream = match run_cold_attempt(target, hello, 0, None, true).await {
        Ok((_, _, Some(s))) => s,
        Ok((_, _, None)) => {
            *error_counts
                .entry("setup: missing stream".to_owned())
                .or_default() += 1;
            return SteadyRttResult {
                probes: STEADY_PROBES,
                succeeded: 0,
                failures: STEADY_PROBES,
                timeouts: 0,
                error_counts,
                payload_bytes,
                p50_ms: None,
                p99_ms: None,
                mean_ms: None,
            };
        }
        Err(AttemptError::Timeout) => {
            *error_counts.entry("setup: timeout".to_owned()).or_default() += 1;
            return SteadyRttResult {
                probes: STEADY_PROBES,
                succeeded: 0,
                failures: STEADY_PROBES,
                timeouts: STEADY_PROBES,
                error_counts,
                payload_bytes,
                p50_ms: None,
                p99_ms: None,
                mean_ms: None,
            };
        }
        Err(AttemptError::Io(msg)) => {
            *error_counts.entry(format!("setup: {msg}")).or_default() += 1;
            return SteadyRttResult {
                probes: STEADY_PROBES,
                succeeded: 0,
                failures: STEADY_PROBES,
                timeouts: 0,
                error_counts,
                payload_bytes,
                p50_ms: None,
                p99_ms: None,
                mean_ms: None,
            };
        }
    };

    let payload = vec![0x42u8; payload_bytes];
    let mut response = vec![0u8; payload_bytes];
    let mut rtts = Vec::with_capacity(STEADY_PROBES);
    let mut failures = 0;
    let mut timeouts = 0;

    // Warmup 10 probes.
    for _ in 0..10 {
        let warmup = tokio::time::timeout(STEADY_PROBE_DEADLINE, async {
            stream.write_all(&payload).await?;
            stream.read_exact(&mut response).await?;
            Ok::<(), io::Error>(())
        })
        .await;
        match warmup {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                *error_counts
                    .entry(format!("warmup: {:?}", e.kind()))
                    .or_default() += 1;
                return SteadyRttResult {
                    probes: STEADY_PROBES,
                    succeeded: 0,
                    failures: STEADY_PROBES,
                    timeouts: 0,
                    error_counts,
                    payload_bytes,
                    p50_ms: None,
                    p99_ms: None,
                    mean_ms: None,
                };
            }
            Err(_) => {
                *error_counts
                    .entry("warmup: timeout".to_owned())
                    .or_default() += 1;
                return SteadyRttResult {
                    probes: STEADY_PROBES,
                    succeeded: 0,
                    failures: STEADY_PROBES,
                    timeouts: STEADY_PROBES,
                    error_counts,
                    payload_bytes,
                    p50_ms: None,
                    p99_ms: None,
                    mean_ms: None,
                };
            }
        }
    }

    for i in 0..STEADY_PROBES {
        let t0 = Instant::now();
        let probe = tokio::time::timeout(STEADY_PROBE_DEADLINE, async {
            stream.write_all(&payload).await?;
            stream.read_exact(&mut response).await?;
            if response != payload {
                return Err(io::Error::other("steady_echo_mismatch"));
            }
            Ok::<(), io::Error>(())
        })
        .await;
        match probe {
            Ok(Ok(())) => rtts.push(t0.elapsed().as_secs_f64() * 1000.0),
            Ok(Err(e)) => {
                let remaining = STEADY_PROBES - i;
                failures += remaining;
                *error_counts
                    .entry(format!("probe: {:?}", e.kind()))
                    .or_default() += 1;
                break;
            }
            Err(_) => {
                let remaining = STEADY_PROBES - i;
                failures += remaining;
                timeouts += remaining;
                *error_counts.entry("probe: timeout".to_owned()).or_default() += 1;
                break;
            }
        }
    }

    rtts.sort_by(f64::total_cmp);
    SteadyRttResult {
        probes: STEADY_PROBES,
        succeeded: rtts.len(),
        failures,
        timeouts,
        error_counts,
        payload_bytes,
        p50_ms: percentile(&rtts, 50),
        p99_ms: percentile(&rtts, 99),
        mean_ms: mean(&rtts),
    }
}

async fn run_throughput_scenario(target: SocketAddr, hello: Arc<[u8]>) -> ThroughputResult {
    let mut streams = Vec::with_capacity(THROUGHPUT_CONNS);
    let mut failures = 0;
    let mut timeouts = 0;
    let mut error_counts = BTreeMap::new();

    for index in 0..THROUGHPUT_CONNS {
        match run_cold_attempt(target, Arc::clone(&hello), index, None, true).await {
            Ok((_, _, Some(s))) => streams.push(s),
            Ok((_, _, None)) => {
                failures += 1;
                *error_counts
                    .entry("setup: missing stream".to_owned())
                    .or_default() += 1;
            }
            Err(AttemptError::Timeout) => {
                failures += 1;
                timeouts += 1;
                *error_counts.entry("setup: timeout".to_owned()).or_default() += 1;
            }
            Err(AttemptError::Io(msg)) => {
                failures += 1;
                *error_counts.entry(format!("setup: {msg}")).or_default() += 1;
            }
        }
    }

    let payload = Arc::new(vec![0x71u8; THROUGHPUT_BYTES_PER_CONN]);
    let started = Instant::now();
    let mut tasks = tokio::task::JoinSet::new();
    for mut stream in streams {
        let payload = Arc::clone(&payload);
        tasks.spawn(async move {
            let transfer = async {
                let (mut r, mut w) = stream.split();
                let write_fut = async {
                    w.write_all(&payload).await?;
                    Ok::<(), io::Error>(())
                };
                let read_fut = async {
                    let mut buf = vec![0u8; THROUGHPUT_BYTES_PER_CONN];
                    r.read_exact(&mut buf).await?;
                    if buf != *payload {
                        return Err(io::Error::other("throughput mismatch"));
                    }
                    Ok::<(), io::Error>(())
                };
                tokio::try_join!(write_fut, read_fut)?;
                Ok::<(), io::Error>(())
            };
            match tokio::time::timeout(THROUGHPUT_TRANSFER_DEADLINE, transfer).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => Err(AttemptError::Io(format!("transfer: {:?}", e.kind()))),
                Err(_) => Err(AttemptError::Timeout),
            }
        });
    }

    let mut succeeded = 0;
    while let Some(res) = tasks.join_next().await {
        match res {
            Ok(Ok(())) => succeeded += 1,
            Ok(Err(AttemptError::Timeout)) => {
                failures += 1;
                timeouts += 1;
                *error_counts
                    .entry("transfer: timeout".to_owned())
                    .or_default() += 1;
            }
            Ok(Err(AttemptError::Io(msg))) => {
                failures += 1;
                *error_counts.entry(msg).or_default() += 1;
            }
            Err(e) => {
                failures += 1;
                *error_counts.entry(format!("join: {e}")).or_default() += 1;
            }
        }
    }
    let elapsed_secs = started.elapsed().as_secs_f64();
    let total_mib = (succeeded * THROUGHPUT_BYTES_PER_CONN) as f64 / (1024.0 * 1024.0);
    ThroughputResult {
        connections: THROUGHPUT_CONNS,
        bytes_per_conn: THROUGHPUT_BYTES_PER_CONN,
        succeeded,
        failures,
        timeouts,
        error_counts,
        elapsed_secs,
        mib_per_sec: if elapsed_secs > 0.0 {
            total_mib / elapsed_secs
        } else {
            0.0
        },
        rss_mib: current_rss_mib(),
    }
}

fn fmt_opt_ms(v: Option<f64>) -> String {
    v.map_or_else(|| "n/a".to_owned(), |ms| format!("{ms:.3} ms"))
}

fn print_stage_table(name: &str, stages: &StageBreakdown) {
    println!("  Stage breakdown ({name}, n={}):", stages.samples);
    let rows = [
        ("launch -> relay_accept", &stages.launch_to_accept),
        ("relay_accept -> intake_done", &stages.accept_to_intake),
        ("intake_done -> routed", &stages.intake_to_routed),
        ("routed -> stream_opened", &stages.routed_to_stream_open),
        (
            "stream_opened -> ep_read_done",
            &stages.stream_open_to_ep_read,
        ),
        (
            "ep_read_done -> backend_conn",
            &stages.ep_read_to_backend_conn,
        ),
        (
            "backend_conn -> first_byte",
            &stages.backend_conn_to_first_byte,
        ),
        (
            "[diag] launch -> tcp_connect",
            &stages.launch_to_tcp_connect_diag,
        ),
    ];
    for (label, s) in rows {
        println!(
            "    {label:<30} p50={:>7.3} ms  mean={:>7.3} ms  ({:>5.1}%)",
            s.p50_ms, s.mean_ms, s.pct_of_mean
        );
    }
}

fn print_delta_line(label: &str, cur: Option<f64>, base: Option<f64>, note: Option<&str>) {
    match (cur, base) {
        (Some(c), Some(b)) if b > 0.0 => {
            let pct = ((c - b) / b) * 100.0;
            if let Some(note) = note {
                println!("  {label:<16} {b:.3} -> {c:.3} ms ({pct:+.1}%)  [{note}]");
            } else {
                println!("  {label:<16} {b:.3} -> {c:.3} ms ({pct:+.1}%)");
            }
        }
        _ => println!(
            "  {label:<16} {} -> {} (n/a)",
            fmt_opt_ms(base),
            fmt_opt_ms(cur)
        ),
    }
}

fn print_scoreboard(sb: &Scoreboard, baseline: Option<&Scoreboard>) {
    println!(
        "\n=== Visitor Latency Scoreboard [{}] (head={}, probes={}, quick={}, wall={:.2}s, peak_rss={:.1} MiB) ===",
        sb.label,
        sb.git_head,
        sb.probes_enabled,
        sb.quick,
        sb.total_elapsed_secs,
        sb.peak_rss_mib.unwrap_or(0.0),
    );

    if let Some(s) = &sb.serial_ttfb {
        println!(
            "serial-ttfb ({}/{} ok, {} fail, {} timeout): p50={}  p95={}  p99={}  mean={}  ({:.2}s)",
            s.succeeded,
            s.attempted,
            s.failures,
            s.timeouts,
            fmt_opt_ms(s.ttfb_p50_ms),
            fmt_opt_ms(s.ttfb_p95_ms),
            fmt_opt_ms(s.ttfb_p99_ms),
            fmt_opt_ms(s.ttfb_mean_ms),
            s.elapsed_secs
        );
        if !s.error_counts.is_empty() {
            println!("  errors: {:?}", s.error_counts);
        }
        if let Some(st) = &s.stages {
            print_stage_table("serial", st);
        }
    }
    if let Some(s) = &sb.subcapacity_ttfb {
        println!(
            "subcapacity-ttfb ({}/{} ok, {} fail, {} timeout): p50={}  p99={}  mean={}  ({:.2}s)",
            s.succeeded,
            s.attempted,
            s.failures,
            s.timeouts,
            fmt_opt_ms(s.ttfb_p50_ms),
            fmt_opt_ms(s.ttfb_p99_ms),
            fmt_opt_ms(s.ttfb_mean_ms),
            s.elapsed_secs
        );
        if !s.error_counts.is_empty() {
            println!("  errors: {:?}", s.error_counts);
        }
        if let Some(st) = &s.stages {
            print_stage_table("subcapacity", st);
        }
    }
    if let Some(s) = &sb.burst_ttfb {
        println!(
            "burst-ttfb ({}/{} ok, {} fail, {} timeout): p50={}  p99={}  mean={}  ({:.2}s)",
            s.succeeded,
            s.attempted,
            s.failures,
            s.timeouts,
            fmt_opt_ms(s.ttfb_p50_ms),
            fmt_opt_ms(s.ttfb_p99_ms),
            fmt_opt_ms(s.ttfb_mean_ms),
            s.elapsed_secs
        );
        if !s.error_counts.is_empty() {
            println!("  errors: {:?}", s.error_counts);
        }
        if let Some(st) = &s.stages {
            print_stage_table("burst", st);
        }
    }
    if let Some(r) = &sb.steady_rtt_64b {
        println!(
            "steady-rtt-64B ({}/{} ok, {} fail, {} timeout): p50={}  p99={}  mean={}",
            r.succeeded,
            r.probes,
            r.failures,
            r.timeouts,
            fmt_opt_ms(r.p50_ms),
            fmt_opt_ms(r.p99_ms),
            fmt_opt_ms(r.mean_ms)
        );
        if !r.error_counts.is_empty() {
            println!("  errors: {:?}", r.error_counts);
        }
    }
    if let Some(r) = &sb.steady_rtt_4k {
        println!(
            "steady-rtt-4KiB ({}/{} ok, {} fail, {} timeout): p50={}  p99={}  mean={}",
            r.succeeded,
            r.probes,
            r.failures,
            r.timeouts,
            fmt_opt_ms(r.p50_ms),
            fmt_opt_ms(r.p99_ms),
            fmt_opt_ms(r.mean_ms)
        );
        if !r.error_counts.is_empty() {
            println!("  errors: {:?}", r.error_counts);
        }
    }
    if let Some(percent) = sb.tunnel_loss_percent {
        println!("tunnel loss: {percent}% of datagrams each way");
    }
    if let Some(t) = &sb.throughput {
        println!(
            "throughput ({}/{} x 1 MiB, {} fail, {} timeout): {:.2} MiB/s  ({:.2}s)",
            t.succeeded, t.connections, t.failures, t.timeouts, t.mib_per_sec, t.elapsed_secs
        );
        if !t.error_counts.is_empty() {
            println!("  errors: {:?}", t.error_counts);
        }
    }

    if let Some(base) = baseline {
        println!(
            "\n--- Comparison vs baseline [{}] (head={}) ---",
            base.label, base.git_head
        );
        if sb.probes_enabled != base.probes_enabled {
            println!(
                "  WARNING: instrumentation mismatch (current probes={}, baseline probes={})",
                sb.probes_enabled, base.probes_enabled
            );
        }
        if sb.quick != base.quick {
            println!(
                "  WARNING: workload mismatch (current quick={}, baseline quick={}); skipping burst delta",
                sb.quick, base.quick
            );
        }
        if let (Some(c), Some(b)) = (&sb.serial_ttfb, &base.serial_ttfb) {
            let target = b
                .ttfb_p50_ms
                .map(|v| format!("target <= {:.3} ms", v * 0.2));
            print_delta_line(
                "serial p50:",
                c.ttfb_p50_ms,
                b.ttfb_p50_ms,
                target.as_deref(),
            );
            print_delta_line("serial p99:", c.ttfb_p99_ms, b.ttfb_p99_ms, None);
        }
        if let (Some(c), Some(b)) = (&sb.subcapacity_ttfb, &base.subcapacity_ttfb) {
            let t50 = b
                .ttfb_p50_ms
                .map(|v| format!("target <= {:.3} ms", v * 0.2));
            let t99 = b
                .ttfb_p99_ms
                .map(|v| format!("target <= {:.3} ms", v * 0.2));
            print_delta_line(
                "subcapacity p50:",
                c.ttfb_p50_ms,
                b.ttfb_p50_ms,
                t50.as_deref(),
            );
            print_delta_line(
                "subcapacity p99:",
                c.ttfb_p99_ms,
                b.ttfb_p99_ms,
                t99.as_deref(),
            );
        }
        if sb.quick == base.quick
            && let (Some(c), Some(b)) = (&sb.burst_ttfb, &base.burst_ttfb)
        {
            let t50 = b
                .ttfb_p50_ms
                .map(|v| format!("target <= {:.3} ms", v * 0.2));
            let t99 = b
                .ttfb_p99_ms
                .map(|v| format!("target <= {:.3} ms", v * 0.2));
            print_delta_line("burst p50:", c.ttfb_p50_ms, b.ttfb_p50_ms, t50.as_deref());
            print_delta_line("burst p99:", c.ttfb_p99_ms, b.ttfb_p99_ms, t99.as_deref());
        }
        if let (Some(c), Some(b)) = (&sb.steady_rtt_64b, &base.steady_rtt_64b) {
            print_delta_line(
                "steady 64B p50:",
                c.p50_ms,
                b.p50_ms,
                Some("guardrail <= +5.0%"),
            );
        }
        if let (Some(c), Some(b)) = (&sb.steady_rtt_4k, &base.steady_rtt_4k) {
            print_delta_line(
                "steady 4KiB p50:",
                c.p50_ms,
                b.p50_ms,
                Some("guardrail <= +5.0%"),
            );
        }
        if let (Some(c), Some(b)) = (&sb.throughput, &base.throughput)
            && b.mib_per_sec > 0.0
        {
            let d = ((c.mib_per_sec - b.mib_per_sec) / b.mib_per_sec) * 100.0;
            println!(
                "  throughput:      {:.2} -> {:.2} MiB/s ({:+.1}%)  [guardrail >= -5.0%]",
                b.mib_per_sec, c.mib_per_sec, d
            );
        }
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let args = parse_args()?;
    let overall_start = Instant::now();

    let directory = tempfile::tempdir()?;
    let hostname =
        runewarp::RelayHostname::try_from("localhost").map_err(|error| error.to_string())?;
    runewarp::generate_self_signed_relay_certificate(
        &directory
            .path()
            .join("cert")
            .join(runewarp::RELAY_CERT_FILENAME),
        &directory
            .path()
            .join("cert")
            .join(runewarp::RELAY_KEY_FILENAME),
        &hostname,
    )?;
    let key = runewarp::IdentityKey::generate()?;
    std::fs::write(
        directory.path().join(runewarp::IDENTITY_KEY_FILENAME),
        key.to_pem(),
    )?;
    std::fs::write(
        directory.path().join("relay.toml"),
        format!(
            "hostname = \"localhost\"\ncert-file = \"cert/relay.crt\"\nkey-file = \"cert/relay.key\"\n\n[[tunnel]]\nvisitor-hostnames = [\"app.example.test\"]\nallow-hosts = [\"{}\"]\n",
            key.endpoint_identity()
        ),
    )?;

    let lookup = runtime("lat-lookup")?;
    let tunnel_bind = lookup
        .block_on(tokio::net::lookup_host(("localhost", 0)))?
        .next()
        .ok_or("localhost has no address")?;
    drop(lookup);

    // 1. Immediate-echo backend.
    let (backend_stop, backend_stopped) = tokio::sync::oneshot::channel::<()>();
    let (backend_ready, backend_address_rx) = std::sync::mpsc::channel();
    let backend = std::thread::spawn(move || -> Result<(), String> {
        runtime("lat-backend")
            .map_err(|e| e.to_string())?
            .block_on(async move {
                let listener = TcpListener::bind("[::1]:0")
                    .await
                    .map_err(|e| e.to_string())?;
                backend_ready
                    .send(listener.local_addr().map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
                let mut tasks = tokio::task::JoinSet::new();
                tokio::pin!(backend_stopped);
                loop {
                    tokio::select! {
                        accepted = listener.accept() => {
                            let Ok((mut socket, _)) = accepted else { continue };
                            tasks.spawn(async move {
                                let (mut r, mut w) = socket.split();
                                let _ = tokio::io::copy(&mut r, &mut w).await;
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
    let backend_address = backend_address_rx.recv_timeout(Duration::from_secs(10))?;

    // 2. Relay runtime.
    let relay_settings = runewarp::load_relay_config(&directory.path().join("relay.toml"))?;
    let (relay_stop, relay_stopped) = tokio::sync::oneshot::channel::<()>();
    let (relay_ready, relay_addresses_rx) = std::sync::mpsc::channel();
    let relay = std::thread::spawn(move || -> Result<(), String> {
        runtime("lat-relay")
            .map_err(|e| e.to_string())?
            .block_on(async move {
                let relay = runewarp::RelayRuntime::prepare(
                    &relay_settings,
                    (Ipv4Addr::LOCALHOST, 0).into(),
                    tunnel_bind,
                    runewarp::RelayRuntimeGeneration::generate(),
                )
                .await
                .map_err(|e| e.to_string())?;
                let visitor = relay.visitor_addr().map_err(|e| e.to_string())?;
                let tunnel = relay.tunnel_addr().map_err(|e| e.to_string())?;
                relay_ready
                    .send((visitor, tunnel))
                    .map_err(|e| e.to_string())?;
                let shutdown = relay.shutdown();
                tokio::spawn(async move {
                    let _ = relay_stopped.await;
                    shutdown.begin_fast();
                });
                relay.run().await.map_err(|e| e.to_string())
            })
    });
    let (public_addr, tunnel_addr) = relay_addresses_rx.recv_timeout(Duration::from_secs(10))?;
    let (endpoint_relay_addr, loss_forwarder) = match args.tunnel_loss_percent {
        Some(percent) => {
            let forwarder = LossyUdpForwarder::start(tunnel_addr, percent / 100.0)?;
            (forwarder.local_addr, Some(forwarder))
        }
        None => (tunnel_addr, None),
    };

    // 3. Endpoint runtime.
    let config_path = directory.path().join("config.toml");
    std::fs::write(
        &config_path,
        format!(
            "relays = [\"localhost:{}\"]\nca-file = \"cert/relay.crt\"\nidentity-key = \"identity.key\"\n\n[[service]]\nvisitor-hostnames = [\"*\"]\nbackend = \"tcp://{backend_address}\"\n",
            endpoint_relay_addr.port()
        ),
    )?;
    let endpoint_settings = runewarp::load_endpoint_config(&config_path)?;
    let (endpoint_stop, endpoint_stopped) = tokio::sync::oneshot::channel::<()>();
    let endpoint = std::thread::spawn(move || -> Result<(), String> {
        runtime("lat-endpoint")
            .map_err(|e| e.to_string())?
            .block_on(async move {
                let endpoint = runewarp::EndpointRuntime::prepare(&endpoint_settings, tunnel_bind)
                    .await
                    .map_err(|e| e.to_string())?;
                endpoint
                    .run(async {
                        let _ = endpoint_stopped.await;
                        Ok(runewarp::ShutdownMode::Fast)
                    })
                    .await
                    .map_err(|e| e.to_string())
            })
    });

    // 4. Load generator runtime.
    let load = runtime("lat-load")?;
    let hello: Arc<[u8]> = client_hello()?.into();
    let run_scenario = |name: &str| {
        args.scenario
            .as_deref()
            .is_none_or(|s| s == "all" || s == name)
    };

    let scoreboard = load.block_on(async {
        // Readiness probe: first full echo confirms Tunnel + credit + backend are live.
        let ready_deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if run_cold_attempt(public_addr, Arc::clone(&hello), 0, None, false)
                .await
                .is_ok()
            {
                break;
            }
            if Instant::now() > ready_deadline {
                return Err::<Scoreboard, Box<dyn Error>>("runtime readiness deadline".into());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Let idle credit top up to 256.
        tokio::time::sleep(Duration::from_millis(150)).await;

        let mut peak_rss: Option<f64> = current_rss_mib();
        let mut track_rss = |sample: Option<f64>| {
            if let Some(v) = sample {
                peak_rss = Some(peak_rss.map_or(v, |p| p.max(v)));
            }
        };

        let serial_ttfb = if run_scenario("serial") {
            let r = run_serial_scenario(public_addr, Arc::clone(&hello)).await;
            track_rss(r.rss_mib);
            Some(r)
        } else {
            None
        };

        let subcapacity_ttfb = if run_scenario("subcapacity") {
            let r = run_subcapacity_scenario(public_addr, Arc::clone(&hello)).await;
            track_rss(r.rss_mib);
            tokio::time::sleep(Duration::from_millis(100)).await;
            Some(r)
        } else {
            None
        };

        let burst_ttfb = if run_scenario("burst") {
            let count = if args.quick {
                BURST_QUICK_COUNT
            } else {
                BURST_FULL_COUNT
            };
            let r = run_burst_scenario(public_addr, Arc::clone(&hello), count).await;
            track_rss(r.rss_mib);
            tokio::time::sleep(Duration::from_millis(100)).await;
            Some(r)
        } else {
            None
        };

        let (steady_rtt_64b, steady_rtt_4k) = if run_scenario("steady") {
            let r64 = run_steady_rtt_scenario(public_addr, Arc::clone(&hello), 64).await;
            let r4k = run_steady_rtt_scenario(public_addr, Arc::clone(&hello), 4096).await;
            (Some(r64), Some(r4k))
        } else {
            (None, None)
        };

        let throughput = if run_scenario("throughput") {
            let r = run_throughput_scenario(public_addr, Arc::clone(&hello)).await;
            track_rss(r.rss_mib);
            Some(r)
        } else {
            None
        };

        Ok(Scoreboard {
            label: args.label.clone(),
            git_head: git_head(),
            probes_enabled: cfg!(feature = "latency-probes"),
            quick: args.quick,
            tunnel_loss_percent: args.tunnel_loss_percent,
            total_elapsed_secs: overall_start.elapsed().as_secs_f64(),
            peak_rss_mib: peak_rss,
            serial_ttfb,
            subcapacity_ttfb,
            burst_ttfb,
            steady_rtt_64b,
            steady_rtt_4k,
            throughput,
        })
    })?;

    let _ = endpoint_stop.send(());
    let _ = relay_stop.send(());
    let _ = backend_stop.send(());
    let _ = endpoint.join();
    let _ = relay.join();
    let _ = backend.join();
    drop(loss_forwarder);

    let baseline = if let Some(path) = &args.compare {
        let raw = std::fs::read_to_string(path)?;
        Some(serde_json::from_str::<Scoreboard>(&raw)?)
    } else {
        None
    };

    print_scoreboard(&scoreboard, baseline.as_ref());

    if let Some(path) = &args.save_baseline {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, serde_json::to_vec_pretty(&scoreboard)?)?;
        println!("Saved baseline to {}", path.display());
    }
    if let Some(path) = &args.json {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, serde_json::to_vec_pretty(&scoreboard)?)?;
    }

    Ok(())
}

/// Forwards Tunnel UDP between the Endpoint and the Relay, dropping a fixed share of datagrams
/// in each direction. Runs on its own thread and runtime so it never competes with either peer.
struct LossyUdpForwarder {
    local_addr: SocketAddr,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl LossyUdpForwarder {
    fn start(relay: SocketAddr, drop_probability: f64) -> io::Result<Self> {
        let listener = std::net::UdpSocket::bind(SocketAddr::new(relay.ip(), 0))?;
        listener.set_nonblocking(true)?;
        let local_addr = listener.local_addr()?;
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let thread = std::thread::spawn(move || {
            let Ok(forwarder) = runtime("lat-loss") else {
                return;
            };
            forwarder.block_on(async move {
                let Ok(listener) = tokio::net::UdpSocket::from_std(listener) else {
                    return;
                };
                let listener = Arc::new(listener);
                let mut flows: std::collections::HashMap<SocketAddr, Arc<tokio::net::UdpSocket>> =
                    std::collections::HashMap::new();
                let mut replies = tokio::task::JoinSet::new();
                let mut loss = Loss::new(drop_probability, 0x5eed_0001);
                let mut buffer = vec![0_u8; 65_535];
                tokio::pin!(stopped);
                loop {
                    let (length, source) = tokio::select! {
                        received = listener.recv_from(&mut buffer) => match received {
                            Ok(received) => received,
                            Err(_) => continue,
                        },
                        _ = &mut stopped => break,
                    };
                    let upstream = match flows.get(&source) {
                        Some(upstream) => Arc::clone(upstream),
                        None => {
                            let Ok(upstream) =
                                tokio::net::UdpSocket::bind(SocketAddr::new(relay.ip(), 0)).await
                            else {
                                continue;
                            };
                            if upstream.connect(relay).await.is_err() {
                                continue;
                            }
                            let upstream = Arc::new(upstream);
                            flows.insert(source, Arc::clone(&upstream));
                            let listener = Arc::clone(&listener);
                            let reply_upstream = Arc::clone(&upstream);
                            replies.spawn(async move {
                                let mut loss = Loss::new(drop_probability, 0x5eed_0002);
                                let mut buffer = vec![0_u8; 65_535];
                                while let Ok(length) = reply_upstream.recv(&mut buffer).await {
                                    if !loss.drops() {
                                        let _ = listener.send_to(&buffer[..length], source).await;
                                    }
                                }
                            });
                            upstream
                        }
                    };
                    if !loss.drops() {
                        let _ = upstream.send(&buffer[..length]).await;
                    }
                }
                replies.shutdown().await;
            });
        });
        Ok(Self {
            local_addr,
            stop: Some(stop),
            thread: Some(thread),
        })
    }
}

impl Drop for LossyUdpForwarder {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Seeded xorshift64 draws, so runs drop the same pattern of datagrams.
struct Loss {
    drop_probability: f64,
    state: u64,
}

impl Loss {
    fn new(drop_probability: f64, seed: u64) -> Self {
        Self {
            drop_probability,
            state: seed,
        }
    }

    fn drops(&mut self) -> bool {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        let draw = (self.state >> 11) as f64 / (1_u64 << 53) as f64;
        draw < self.drop_probability
    }
}
