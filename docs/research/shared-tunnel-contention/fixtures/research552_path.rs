//! #552: datagram contention on the parked carrier over a rate-limited loopback path.
//!
//! One Tunnel connection crosses an in-process UDP shaper: 20 Mbit/s and 5 ms one way by default,
//! with a 40 ms tail-drop queue per direction. A TCP Visitor echo and a fresh association per
//! probe (a control line in each direction) run beside one load. `Nested` carries a real inner
//! QUIC connection over an association, standing in for an encrypted Endpoint link. It is a
//! simulation, not the #464 prototype: one Tunnel hop, with the Relay and Endpoint in one process.
//!
//! Environment: RW552_LOAD selects loads by prefix, RW552_BPS the path rate, RW552_LOSS seeded
//! random loss per thousand, RW552_INNER=bbr the inner controller, RW552_INNER_UDP the inner packet
//! size (0 fills the Tunnel ceiling), RW552_DGBUF the Tunnel datagram
//! send buffer. RW552_RESERVE (bytes left free in each full-size datagram) and RW552_PACE (percent
//! of cwnd/RTT datagrams may use) try mitigations in the fixture only.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until};

use super::super::control::AssociationCloseReason;
use super::super::relay_association::{AssociationEnd, RelayAssociation, RelayAssociationEvents};
use super::super::{EndpointAssociation, EndpointVisitor, WithdrawalOutcome};
use super::*;
use crate::PublicHostname;


fn setting(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |value| value.parse().unwrap())
}

#[derive(Default)]
struct PathCounts {
    dropped: [AtomicU64; 2],
    lost: [AtomicU64; 2],
    send_errors: [AtomicU64; 2],
    bytes: [AtomicU64; 2],
}

/// Index 0 is Relay to Endpoint, index 1 Endpoint to Relay.
async fn shaper(relay: SocketAddr) -> (SocketAddr, Arc<PathCounts>, Vec<JoinHandle<()>>) {
    let rate = setting("RW552_BPS", 20_000_000);
    let queue = Duration::from_millis(40);
    let delay = Duration::from_millis(5);
    let outside = Arc::new(UdpSocket::bind(localhost(0)).await.unwrap());
    let inside = Arc::new(UdpSocket::bind(localhost(0)).await.unwrap());
    inside.connect(relay).await.unwrap();
    let client = Arc::new(Mutex::new(None));
    let counts = Arc::new(PathCounts::default());
    let mut tasks = Vec::new();
    for direction in [0, 1] {
        let (source, sink) = if direction == 1 {
            (outside.clone(), inside.clone())
        } else {
            (inside.clone(), outside.clone())
        };
        let (send, mut receive) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
        let learn = client.clone();
        let count = counts.clone();
        tasks.push(tokio::spawn(async move {
            let mut free = Instant::now();
            let mut buffer = [0; 2048];
            let mut random = 0x9e37_79b9_7f4a_7c15_u64 + direction as u64;
            let loss = setting("RW552_LOSS", 0);
            loop {
                let length = if direction == 1 {
                    let Ok((length, from)) = source.recv_from(&mut buffer).await else { continue };
                    *learn.lock().unwrap() = Some(from);
                    length
                } else {
                    let Ok(length) = source.recv(&mut buffer).await else { continue };
                    length
                };
                let now = Instant::now();
                random ^= random << 13;
                random ^= random >> 7;
                random ^= random << 17;
                if random % 1000 < loss {
                    count.lost[direction].fetch_add(1, Relaxed);
                    continue;
                }
                free = free.max(now);
                if free - now > queue {
                    count.dropped[direction].fetch_add(1, Relaxed);
                    continue;
                }
                free += Duration::from_nanos(length as u64 * 8 * 1_000_000_000 / rate);
                count.bytes[direction].fetch_add(length as u64, Relaxed);
                let _ = send.send((free + delay, buffer[..length].to_vec()));
            }
        }));
        let client = client.clone();
        let count = counts.clone();
        tasks.push(tokio::spawn(async move {
            while let Some((at, packet)) = receive.recv().await {
                sleep_until(at).await;
                let sent = if direction == 1 {
                    sink.send(&packet).await
                } else {
                    let to = *client.lock().unwrap();
                    sink.send_to(&packet, to.expect("client spoke first")).await
                };
                if sent.is_err() {
                    count.send_errors[direction].fetch_add(1, Relaxed);
                }
            }
        }));
    }
    (outside.local_addr().unwrap(), counts, tasks)
}

struct Events {
    datagrams: mpsc::UnboundedSender<Bytes>,
    ended: mpsc::UnboundedSender<AssociationEnd>,
}

impl RelayAssociationEvents for Events {
    fn datagram(&self, payload: Bytes) {
        let _ = self.datagrams.send(payload);
    }
    fn ended(&self, end: AssociationEnd) {
        let _ = self.ended.send(end);
    }
}

type Heard = (mpsc::UnboundedReceiver<Bytes>, mpsc::UnboundedReceiver<AssociationEnd>);

fn events() -> (Arc<Events>, Heard) {
    let (datagrams, heard) = mpsc::unbounded_channel();
    let (ended, end) = mpsc::unbounded_channel();
    (Arc::new(Events { datagrams, ended }), (heard, end))
}

fn host(name: &str) -> PublicHostname {
    PublicHostname::try_from(name).unwrap()
}

async fn assigned(endpoint: &mut EndpointTunnel) -> EndpointAssociation {
    match endpoint.accept_visitor().await {
        Some(EndpointVisitor::Association(association)) => association,
        _ => panic!("expected an association"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Load {
    Quiet,
    /// One TCP Visitor upload, read promptly.
    Stream,
    /// Full-size datagrams offered at a share of the path rate.
    Paced(u64),
    /// Datagrams of 500 bytes offered at a share of the path rate.
    Small(u64),
    /// One bulk stream inside an inner QUIC link carried by an association.
    Nested,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn research552_path() {
    let only = std::env::var("RW552_LOAD").ok();
    println!(
        "\nPATH rate={} loss_per_1000={} inner={:?} inner_udp={} reserve={} pace={} send_buffer={}",
        setting("RW552_BPS", 20_000_000),
        setting("RW552_LOSS", 0),
        std::env::var("RW552_INNER").unwrap_or("cubic".into()),
        setting("RW552_INNER_UDP", 1200),
        setting("RW552_RESERVE", 0),
        setting("RW552_PACE", 0),
        setting("RW552_DGBUF", 64 * 1024)
    );
    for trial in 0..setting("RW552_TRIALS", 3) {
        for up in [false, true] {
            for load in [
                Load::Quiet,
                Load::Stream,
                Load::Paced(50),
                Load::Paced(90),
                Load::Paced(150),
                Load::Small(150),
                Load::Nested,
            ] {
                if only.as_ref().is_some_and(|only| !format!("{load:?}").starts_with(only.as_str())) {
                    continue;
                }
                timeout(Duration::from_secs(40), run(trial, up, load))
                    .await
                    .expect("trial is bounded");
            }
        }
    }
}

#[derive(Default)]
struct Samples {
    latency: Mutex<Vec<u128>>,
    stop: AtomicBool,
}

impl Samples {
    fn stats(&self) -> String {
        let mut all = self.latency.lock().unwrap().clone();
        all.sort_unstable();
        let at = |q: usize| all.get((all.len() * q).div_ceil(100).saturating_sub(1)).map(|us| us / 1000);
        format!("n={} p50_ms={:?} p95_ms={:?} max_ms={:?}", all.len(), at(50), at(95), at(100))
    }
}

/// Sends `request` every 20 ms after the last reply. Returns once stopped and answered.
async fn echoes(
    mut send: impl tokio::io::AsyncWrite + Unpin + Send,
    mut receive: impl tokio::io::AsyncRead + Unpin + Send,
    samples: Arc<Samples>,
) {
    while !samples.stop.load(Relaxed) {
        let begun = Instant::now();
        send.write_all(&[42; 32]).await.unwrap();
        send.flush().await.unwrap();
        receive.read_exact(&mut [0; 32]).await.unwrap();
        samples.latency.lock().unwrap().push(begun.elapsed().as_micros());
        sleep(Duration::from_millis(20)).await;
    }
    send.shutdown().await.unwrap();
    receive.read_to_end(&mut Vec::new()).await.unwrap();
}

async fn run(trial: u64, up: bool, load: Load) {
    let fixture = Fixture::new().unwrap();
    let (address, path, path_tasks) = shaper(fixture.relay_endpoint.local_addr().unwrap()).await;
    let (relay_quic, endpoint_quic) = timeout(STEP, async {
        tokio::join!(
            async { fixture.relay_endpoint.accept().await.unwrap().await.unwrap() },
            async { fixture.endpoint_quic.connect(address, RELAY_NAME).unwrap().await.unwrap() }
        )
    })
    .await
    .expect("handshake");
    let name = relay_hostname();
    let (relay, endpoint) = tokio::join!(
        RelayTunnel::establish(relay_quic.clone(), relay_hostname(), RelayRuntimeGeneration::generate()),
        EndpointTunnel::establish(endpoint_quic.clone(), &name, Arc::new(Semaphore::new(8))),
    );
    let (relay, mut endpoint) = (Arc::new(relay.unwrap()), endpoint.unwrap());
    let sender = if up { endpoint_quic.clone() } else { relay_quic.clone() };
    timeout(STEP, async {
// Both directions settle at the 1,452-byte discovery ceiling, so "full size" means full size.
        while relay_quic.stats().path.current_mtu < 1452 || endpoint_quic.stats().path.current_mtu < 1452 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("MTU discovery finishes");

    // The independent TCP Visitor: the Relay side asks, the Endpoint side echoes.
    let (asking, answering) = stream(&relay, &mut endpoint).await;
    let (mut answer_read, mut answer_write) = answering.into_split();
    let echo_server = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut answer_read, &mut answer_write).await;
        let _ = answer_write.shutdown().await;
    });
    let visitor = Arc::new(Samples::default());
    let (ask_read, ask_write) = asking.into_split();

    // The load, over one long-lived association or stream.
    let stop = Arc::new(AtomicBool::new(false));
    let received = Arc::new(AtomicU64::new(0));
    let offered = Arc::new(AtomicU64::new(0));
    let mut tasks = Vec::new();
    let mut nested = None;
    let mut held = None;
    match load {
        Load::Quiet => {}
        Load::Stream => {
            let (remote, local) = stream(&relay, &mut endpoint).await;
            let (from, to) = if up { (local, remote) } else { (remote, local) };
            let (mut to_read, _to_write) = to.into_split();
            let (_from_read, mut from_write) = from.into_split();
            let (stop, received) = (stop.clone(), received.clone());
            tasks.push(tokio::spawn(async move {
                let _keep = _from_read;
                while !stop.load(Relaxed) {
                    from_write.write_all(&[9; 8192]).await.unwrap();
                }
            }));
            tasks.push(tokio::spawn(async move {
                let _keep = _to_write;
                let mut buffer = vec![0; 16384];
                while let Ok(count @ 1..) = to_read.read(&mut buffer).await {
                    received.fetch_add(count as u64, Relaxed);
                }
            }));
        }
        Load::Paced(share) | Load::Small(share) => {
            let (remote, local, mut heard) = association(&relay, &mut endpoint).await;
            let size = match load {
                Load::Small(_) => 500,
                _ => {
                    relay.max_association_payload().min(local.max_payload())
                        - setting("RW552_RESERVE", 0) as usize
                }
            };
            // RW552_PAIR: two datagrams that together fill one packet, defeating a reserve.
            let size = if setting("RW552_PAIR", 0) == 1 { (size - 4) / 2 } else { size };
            let ceiling = relay.max_association_payload();
            println!("SIZE payload={size} ceiling={ceiling}");
            let per_second = setting("RW552_BPS", 20_000_000) * share / 100 / 8;
            let (remote, local) = (Arc::new(remote), Arc::new(tokio::sync::Mutex::new(local)));
            let count = received.clone();
            if up {
                tasks.push(tokio::spawn(async move {
                    while let Some(datagram) = heard.0.recv().await {
                        count.fetch_add(datagram.len() as u64, Relaxed);
                    }
                }));
            } else {
                let local = local.clone();
                let stop = stop.clone();
                tasks.push(tokio::spawn(async move {
                    let mut local = local.lock().await;
                    while !stop.load(Relaxed) {
                        if let Ok(Some(datagram)) =
                            timeout(Duration::from_millis(50), local.recv()).await
                        {
                            count.fetch_add(datagram.len() as u64, Relaxed);
                        }
                    }
                }));
            }
            let (stop, offered) = (stop.clone(), offered.clone());
            let (from_remote, from_local) = (remote.clone(), local.clone());
            let mut pacer = Pacer::new(sender.clone());
            tasks.push(tokio::spawn(async move {
                let begun = Instant::now();
                let payload = vec![9; size];
                while !stop.load(Relaxed) {
                    let due = (begun.elapsed().as_secs_f64() * per_second as f64) as u64;
                    while offered.load(Relaxed) < due {
                        if !pacer.admits(size) {
                            offered.fetch_add(size as u64, Relaxed);
                            continue;
                        }
                        let sent = if up {
                            from_local.lock().await.send(&payload)
                        } else {
                            from_remote.send(&payload)
                        };
                        // Discovery can move the ceiling by a few bytes; a refusal is not offered.
                        if sent.is_ok() {
                            offered.fetch_add(size as u64, Relaxed);
                        } else {
                            sleep(Duration::from_millis(1)).await;
                        }
                    }
                    sleep(Duration::from_millis(1)).await;
                }
            }));
            held = Some((remote, local));
        }
        Load::Nested => {
            let (remote, local, heard) = association(&relay, &mut endpoint).await;
            let ceiling = relay.max_association_payload().min(local.max_payload());
            let size = match setting("RW552_INNER_UDP", 1200) as usize {
                0 => ceiling,
                size => size,
            };
            println!("SIZE inner_packet={size} ceiling={ceiling}");
            let inner = Nested::start(
                (remote, Pacer::new(relay_quic.clone())),
                (local, Pacer::new(endpoint_quic.clone())),
                heard,
                size as u16,
            )
            .await;
            tasks.extend(inner.bulk(up, stop.clone(), received.clone()).await);
            nested = Some(inner);
        }
    }
    sleep(Duration::from_millis(500)).await;

    let dropped_before = [path.dropped[0].load(Relaxed), path.dropped[1].load(Relaxed)];
    let bytes_before = received.load(Relaxed);
    let offered_before = offered.load(Relaxed);
    let begun = Instant::now();
    let visitor_task = tokio::spawn(echoes(ask_write, ask_read, visitor.clone()));
    let link = Arc::new(Samples::default());
    let link_task = match &nested {
        Some(inner) => {
            let (send, receive) = inner.client.open_bi().await.unwrap();
            Some(tokio::spawn(echoes(send, receive, link.clone())))
        }
        None => None,
    };
    let buffered = Arc::new(AtomicUsize::new(0));
    let sampling = {
        let (buffered, sender) = (buffered.clone(), sender.clone());
        let capacity = setting("RW552_DGBUF", 64 * 1024) as usize;
        tokio::spawn(async move {
            loop {
                let used = capacity.saturating_sub(sender.datagram_send_buffer_space());
                buffered.fetch_max(used, Relaxed);
                sleep(Duration::from_millis(1)).await;
            }
        })
    };
    // Control progress: `association_open` to the Endpoint, then `association_close` back.
    let control = Samples::default();
    let until = begun + Duration::from_secs(setting("RW552_SECONDS", 3));
    let mut control_stalled = None;
    while Instant::now() < until {
        let opened = Instant::now();
        let (events, mut heard) = events();
        let association = relay.open_association(host("fresh.example.test"), events).unwrap();
        let round = async {
            assigned(&mut endpoint).await.close(AssociationCloseReason::Closed);
            heard.1.recv().await.unwrap()
        };
        if timeout(Duration::from_secs(5), round).await.is_err() {
            control_stalled = Some(opened.elapsed());
            drop(association);
            break;
        }
        control.latency.lock().unwrap().push(opened.elapsed().as_micros());
        sleep(Duration::from_millis(20)).await;
    }
    let seconds = begun.elapsed().as_secs_f64();
    let goodput = (received.load(Relaxed) - bytes_before) as f64 * 8.0 / seconds / 1e6;
    let offered_rate = (offered.load(Relaxed) - offered_before) as f64 * 8.0 / seconds / 1e6;
    let path_drops = path.dropped[usize::from(up)].load(Relaxed) - dropped_before[usize::from(up)];
    let visitor_under_load = visitor.stats();

    // Withdraw while the load still runs, then stop the load and expect full recovery.
    let begun = Instant::now();
    let withdrawal = tokio::spawn(endpoint.withdrawal());
    let sealed = timeout(Duration::from_secs(3), async {
        while relay.accepts_associations() {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .is_ok();
    let sealed_ms = begun.elapsed().as_millis();
    stop.store(true, Relaxed);
    let released = Instant::now();
    visitor.stop.store(true, Relaxed);
    link.stop.store(true, Relaxed);
    timeout(Duration::from_secs(10), visitor_task)
        .await
        .expect("the TCP Visitor finishes after load")
        .unwrap();
    let visitor_done_ms = released.elapsed().as_millis();
    let mut link_done = true;
    if let Some(task) = link_task {
        link_done = matches!(timeout(Duration::from_secs(5), task).await, Ok(Ok(())));
    }
    let inner_stats = nested.as_ref().map(|inner| {
        let path = if up { inner.server.stats().path } else { inner.client.stats().path };
        (path.cwnd, path.rtt.as_millis(), path.sent_packets, path.lost_packets)
    });
    echo_server.await.unwrap();
    let confirmed_early = endpoint.withdrawal_confirmed();
    if let Some(inner) = nested {
        inner.stop().await;
    }
    if let Some((remote, _)) = &held {
        remote.close(AssociationCloseReason::Closed);
    }
    drop(held);
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
    let outcome = timeout(Duration::from_secs(10), withdrawal).await;
    let confirmed = matches!(outcome, Ok(Ok(WithdrawalOutcome::Confirmed)));
    let confirmed_ms = released.elapsed().as_millis();
    sampling.abort();
    let stats = sender.stats();
    println!(
        "PATH trial={trial} dir={} load={load:?} offered_mbps={offered_rate:.1} load_goodput_mbps={goodput:.1} path_drops={path_drops} dg_buffer_peak={} | visitor {visitor_under_load} | control {} stalled={control_stalled:?} | link_echo {} link_done={link_done} inner_cwnd_rtt_sent_lost={inner_stats:?} | sealed={sealed} sealed_ms={sealed_ms} visitor_done_ms={visitor_done_ms} early_confirm={confirmed_early} confirmed={confirmed} confirmed_ms={confirmed_ms} | cwnd={} rtt_ms={} mtu={} black_holes={} quic_lost={} congestion={} shaper_total_dropped={} shaper_random_lost={} shaper_send_errors={}",
        if up { "E>R" } else { "R>E" },
        buffered.load(Relaxed),
        control.stats(),
        link.stats(),
        stats.path.cwnd,
        stats.path.rtt.as_millis(),
        stats.path.current_mtu,
        stats.path.black_holes_detected,
        stats.path.lost_packets,
        stats.path.congestion_events,
        path.dropped[usize::from(up)].load(Relaxed),
        path.lost[usize::from(up)].load(Relaxed),
        path.send_errors[usize::from(up)].load(Relaxed)
    );
    for task in path_tasks {
        task.abort();
    }
}

async fn stream(
    relay: &RelayTunnel,
    endpoint: &mut EndpointTunnel,
) -> (super::super::RelayTunnelStream, super::super::EndpointTunnelStream) {
    let mut remote = relay.open_tunnel_stream(STEP).await.unwrap();
    remote.flush().await.unwrap();
    let local = timeout(STEP, endpoint.accept_tunnel_stream()).await.unwrap().unwrap();
    (remote, local)
}

async fn association(
    relay: &RelayTunnel,
    endpoint: &mut EndpointTunnel,
) -> (RelayAssociation, EndpointAssociation, Heard) {
    let (events, heard) = events();
    let remote = relay.open_association(host("load.example.test"), events).unwrap();
    let local = timeout(STEP, assigned(endpoint)).await.unwrap();
    (remote, local, heard)
}

/// Mitigation trial: datagrams may use RW552_PACE percent of the connection's cwnd/RTT, with an
/// 8 KiB burst. The excess drops before Quinn's datagram buffer. Zero turns it off.
struct Pacer {
    connection: quinn::Connection,
    percent: u64,
    tokens: f64,
    filled: Instant,
}

impl Pacer {
    fn new(connection: quinn::Connection) -> Self {
        Self { connection, percent: setting("RW552_PACE", 0), tokens: 8192.0, filled: Instant::now() }
    }

    fn admits(&mut self, size: usize) -> bool {
        if self.percent == 0 {
            return true;
        }
        let path = self.connection.stats().path;
        let rate = path.cwnd as f64 / path.rtt.as_secs_f64() * self.percent as f64 / 100.0;
        let now = Instant::now();
        self.tokens = (self.tokens + (now - self.filled).as_secs_f64() * rate).min(8192.0);
        self.filled = now;
        let admitted = self.tokens >= size as f64;
        if admitted {
            self.tokens -= size as f64;
        }
        admitted
    }
}

/// An inner QUIC connection whose UDP packets cross one association. The inner client sits at the
/// Relay end and the inner server at the Endpoint end, each behind its own loopback socket.
struct Nested {
    client: quinn::Connection,
    server: quinn::Connection,
    _endpoints: (quinn::Endpoint, quinn::Endpoint),
    pumps: Vec<JoinHandle<()>>,
}

impl Nested {
    async fn start(
        (remote, mut down): (RelayAssociation, Pacer),
        (mut local, mut up): (EndpointAssociation, Pacer),
        mut heard: Heard,
        size: u16,
    ) -> Self {
        let key = generate_simple_self_signed(vec!["link.test".to_owned()]).unwrap();
        let mut transport = quinn::TransportConfig::default();
        transport
            .initial_mtu(size)
            .min_mtu(size)
            .mtu_discovery_config(None);
        if std::env::var("RW552_INNER").is_ok_and(|inner| inner == "bbr") {
            transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        }
        let transport = Arc::new(transport);
        let mut server_config = quinn::ServerConfig::with_single_cert(
            vec![key.cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()).into(),
        )
        .unwrap();
        server_config.transport_config(transport.clone());
        let server = Endpoint::server(server_config, localhost(0)).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(key.cert.der().clone()).unwrap();
        let mut client_config = quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
        client_config.transport_config(transport);
        let mut client = Endpoint::client(localhost(0)).unwrap();
        client.set_default_client_config(client_config);

        let near = UdpSocket::bind(localhost(0)).await.unwrap();
        let near_address = near.local_addr().unwrap();
        let client_address = client.local_addr().unwrap();
        let far = UdpSocket::bind(localhost(0)).await.unwrap();
        far.connect(server.local_addr().unwrap()).await.unwrap();
        let pumps = vec![
            tokio::spawn(async move {
                let mut buffer = [0; 2048];
                loop {
                    tokio::select! {
                        got = near.recv_from(&mut buffer) => {
                            let Ok((length, _)) = got else { continue };
                            if down.admits(length) {
                                let _ = remote.send(&buffer[..length]);
                            }
                        }
                        Some(datagram) = heard.0.recv() => {
                            let _ = near.send_to(&datagram, client_address).await;
                        }
                    }
                }
            }),
            tokio::spawn(async move {
                let mut buffer = [0; 2048];
                loop {
                    tokio::select! {
                        got = far.recv(&mut buffer) => {
                            let Ok(length) = got else { continue };
                            if up.admits(length) {
                                let _ = local.send(&buffer[..length]);
                            }
                        }
                        datagram = local.recv() => {
                            let Some(datagram) = datagram else { return };
                            let _ = far.send(&datagram).await;
                        }
                    }
                }
            }),
        ];
        let (connected, accepted) = timeout(STEP, async {
            tokio::join!(
                async { client.connect(near_address, "link.test").unwrap().await.unwrap() },
                async { server.accept().await.unwrap().await.unwrap() }
            )
        })
        .await
        .expect("inner handshake");
        // The echo flow opens first from the client, so the server answers the first stream.
        Self { client: connected, server: accepted, _endpoints: (client, server), pumps }
    }

    /// One bulk unidirectional stream, and an echo for the client's first bidirectional stream.
    async fn bulk(&self, up: bool, stop: Arc<AtomicBool>, received: Arc<AtomicU64>) -> Vec<JoinHandle<()>> {
        let (from, to) = if up { (&self.server, &self.client) } else { (&self.client, &self.server) };
        let mut send = from.open_uni().await.unwrap();
        let to = to.clone();
        let echo = self.server.clone();
        vec![
            tokio::spawn(async move {
                while !stop.load(Relaxed) {
                    if send.write_all(&[9; 8192]).await.is_err() {
                        return;
                    }
                }
                // Discard what is still queued, so recovery measures the Tunnel.
                let _ = send.reset(0_u8.into());
            }),
            tokio::spawn(async move {
                let mut receive = to.accept_uni().await.unwrap();
                while let Ok(Some(chunk)) = receive.read_chunk(usize::MAX, true).await {
                    received.fetch_add(chunk.bytes.len() as u64, Relaxed);
                }
            }),
            tokio::spawn(async move {
                let (mut send, mut receive) = echo.accept_bi().await.unwrap();
                let _ = tokio::io::copy(&mut receive, &mut send).await;
                let _ = send.finish();
                std::future::pending::<()>().await;
            }),
        ]
    }

    async fn stop(self) {
        self.client.close(0_u8.into(), b"");
        sleep(Duration::from_millis(50)).await;
        for pump in self.pumps {
            pump.abort();
            let _ = pump.await;
        }
    }
}

/// Unread Visitor streams spend the connection window while associations keep flowing. Run with
/// RW552_CONN and RW552_STREAM reduced. Loopback without the shaper.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn research552_credit_and_datagrams() {
    let connection = setting("RW552_CONN", 64 << 20) as usize;
    let window = setting("RW552_STREAM", 1_250_000) as usize;
    for up in [false, true] {
        let fixture = Fixture::new().unwrap();
        let (relay, mut endpoint) = establish_pair(
            &fixture,
            RelayRuntimeGeneration::generate(),
            Arc::new(Semaphore::new(80)),
        )
        .await;
        let (remote, mut local, mut heard) = association(&relay, &mut endpoint).await;
        let mut fillers = Vec::new();
        let mut held = Vec::new();
        let mut pairs = Vec::new();
        for _ in 0..connection / window + 1 {
            pairs.push(stream(&relay, &mut endpoint).await);
        }
        for (remote, local) in pairs {
            let (mut from, to) = if up { (local, remote) } else { (remote, local) };
            held.push(to);
            fillers.push(tokio::spawn(async move {
                let _ = from.write_all(&vec![7; window]).await;
                let _ = from.flush().await;
                from
            }));
        }
        sleep(Duration::from_millis(if connection > 1 << 20 { 2000 } else { 100 })).await;
        let spent = fillers.iter().any(|filler| !filler.is_finished());

        let mut delivered = [0; 2];
        for id in 0..100_u8 {
            remote.send(&[id; 32]).unwrap();
            if let Ok(Some(datagram)) = timeout(Duration::from_millis(100), local.recv()).await {
                delivered[0] += usize::from(datagram[..] == [id; 32]);
            }
            local.send(&[id; 32]).unwrap();
            if let Ok(Some(datagram)) = timeout(Duration::from_millis(100), heard.0.recv()).await {
                delivered[1] += usize::from(datagram[..] == [id; 32]);
            }
        }
        // One control line each way: open toward the Endpoint, then close toward the Relay.
        let (fresh_events, mut fresh_heard) = events();
        let _fresh = relay.open_association(host("fresh.example.test"), fresh_events).unwrap();
        let opened = timeout(Duration::from_secs(1), assigned(&mut endpoint)).await.ok();
        local.close(AssociationCloseReason::Closed);
        let closed = timeout(Duration::from_secs(1), heard.1.recv()).await.is_ok();
        let released = Instant::now();
        fillers.iter().for_each(JoinHandle::abort);
        drop(held);
        let opened_after = match &opened {
            Some(_) => true,
            None => timeout(STEP, assigned(&mut endpoint)).await.is_ok(),
        };
        let closed_after = closed || timeout(STEP, heard.1.recv()).await.is_ok();
        println!(
            "CREDIT stalled_dir={} credit_spent={spent} datagrams_to_endpoint={}/100 datagrams_to_relay={}/100 open_reached_endpoint_1s={} close_reached_relay_1s={closed} after_release open={opened_after} close={closed_after} released_us={}",
            if up { "E>R" } else { "R>E" }, delivered[0], delivered[1], opened.is_some(), released.elapsed().as_micros()
        );
        drop((opened, fresh_heard.0.try_recv()));
    }
}

/// An Endpoint association nobody reads fills only its own queue.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn research552_slow_datagram_reader() {
    let fixture = Fixture::new().unwrap();
    let (relay, mut endpoint) = establish_pair(
        &fixture,
        RelayRuntimeGeneration::generate(),
        Arc::new(Semaphore::new(8)),
    )
    .await;
    let (slow, mut unread, _slow_heard) = association(&relay, &mut endpoint).await;
    let (remote, mut local, _heard) = association(&relay, &mut endpoint).await;
    let (mut from, mut to) = stream(&relay, &mut endpoint).await;
    let (mut datagrams, mut streamed, mut slowest) = (0, 0, Duration::ZERO);
    for id in 0..200_u8 {
        for _ in 0..4 {
            slow.send(&[7; 1000]).unwrap();
        }
        let begun = Instant::now();
        remote.send(&[id; 32]).unwrap();
        from.write_all(&[id; 32]).await.unwrap();
        from.flush().await.unwrap();
        let mut bytes = [0; 32];
        timeout(STEP, to.read_exact(&mut bytes)).await.unwrap().unwrap();
        streamed += usize::from(bytes == [id; 32]);
        if let Ok(Some(datagram)) = timeout(Duration::from_millis(100), local.recv()).await {
            datagrams += usize::from(datagram[..] == [id; 32]);
        }
        slowest = slowest.max(begun.elapsed());
        sleep(Duration::from_millis(1)).await;
    }
    let mut held = 0;
    while let Ok(Some(_)) = timeout(Duration::from_millis(50), unread.recv()).await {
        held += 1;
    }
    println!("\nSLOW-READER sent_to_unread=800 held_for_it={held} other_association={datagrams}/200 visitor={streamed}/200 slowest_us={}", slowest.as_micros());
}
