//! Optional, zero-allocation per-Visitor stage latency probes for `benches/visitor_latency.rs`.
//!
//! Compiled only when the `latency-probes` Cargo feature is enabled; otherwise every hook compiles
//! away to a no-op so stock builds carry zero probe overhead.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(usize)]
pub enum Stage {
    ScheduledLaunch = 0,
    TcpConnected = 1,
    RelayAccepted = 2,
    IntakeDone = 3,
    Routed = 4,
    StreamOpened = 5,
    EndpointReadDone = 6,
    BackendConnected = 7,
    FirstByte = 8,
}

pub const STAGE_COUNT: usize = 9;

#[cfg(feature = "latency-probes")]
mod enabled {
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::Instant;

    use super::{STAGE_COUNT, Stage};

    const PORTS: usize = 1 << 16;

    struct Table {
        epoch: Instant,
        slots: Box<[[AtomicU64; STAGE_COUNT]]>,
    }

    static ACTIVE: AtomicBool = AtomicBool::new(false);
    static TABLE: OnceLock<Table> = OnceLock::new();

    fn table() -> &'static Table {
        TABLE.get_or_init(|| {
            let mut vec = Vec::with_capacity(PORTS);
            for _ in 0..PORTS {
                vec.push(std::array::from_fn(|_| AtomicU64::new(0)));
            }
            Table {
                epoch: Instant::now(),
                slots: vec.into_boxed_slice(),
            }
        })
    }

    /// Initialize and clear the probe table, enabling recording.
    pub fn reset_and_enable() {
        let t = table();
        for slot in t.slots.iter() {
            for ts in slot.iter() {
                ts.store(0, Ordering::Relaxed);
            }
        }
        ACTIVE.store(true, Ordering::Release);
    }

    /// Disable recording.
    pub fn disable() {
        ACTIVE.store(false, Ordering::Release);
    }

    /// Clear one port's slot before starting a new attempt on that port.
    pub fn clear_port(port: u16) {
        if !ACTIVE.load(Ordering::Relaxed) {
            return;
        }
        let t = table();
        for ts in &t.slots[usize::from(port)] {
            ts.store(0, Ordering::Relaxed);
        }
    }

    /// Current monotonic nanosecond offset from the probe table's epoch.
    #[inline]
    pub fn now_ns() -> u64 {
        table().epoch.elapsed().as_nanos() as u64
    }

    /// Record an explicit monotonic nanosecond timestamp for `(port, stage)`.
    #[inline]
    pub fn record_at(port: u16, stage: Stage, ns: u64) {
        if !ACTIVE.load(Ordering::Relaxed) {
            return;
        }
        let Some(t) = TABLE.get() else {
            return;
        };
        // +1 so 0 remains the unset sentinel.
        t.slots[usize::from(port)][stage as usize].store(ns.saturating_add(1), Ordering::Relaxed);
    }

    /// Record the current monotonic nanosecond timestamp for `(port, stage)`.
    #[inline]
    pub fn record(port: u16, stage: Stage) {
        if !ACTIVE.load(Ordering::Relaxed) {
            return;
        }
        let Some(t) = TABLE.get() else {
            return;
        };
        // +1 so 0 remains the unset sentinel.
        let ns = t.epoch.elapsed().as_nanos() as u64;
        t.slots[usize::from(port)][stage as usize].store(ns.saturating_add(1), Ordering::Relaxed);
    }

    /// Read all stage timestamps (in nanoseconds since epoch; `None` if unset) for `port`.
    pub fn snapshot(port: u16) -> [Option<u64>; STAGE_COUNT] {
        let Some(t) = TABLE.get() else {
            return [None; STAGE_COUNT];
        };
        let slot = &t.slots[usize::from(port)];
        std::array::from_fn(|idx| {
            let v = slot[idx].load(Ordering::Acquire);
            v.checked_sub(1)
        })
    }
}

#[cfg(feature = "latency-probes")]
pub use enabled::{clear_port, disable, now_ns, record, record_at, reset_and_enable, snapshot};

#[cfg(not(feature = "latency-probes"))]
#[inline]
pub fn now_ns() -> u64 {
    0
}

#[cfg(not(feature = "latency-probes"))]
#[inline]
pub fn record_at(_port: u16, _stage: Stage, _ns: u64) {}

#[cfg(not(feature = "latency-probes"))]
#[inline]
pub fn record(_port: u16, _stage: Stage) {}

#[cfg(not(feature = "latency-probes"))]
pub fn reset_and_enable() {}

#[cfg(not(feature = "latency-probes"))]
pub fn disable() {}

#[cfg(not(feature = "latency-probes"))]
pub fn clear_port(_port: u16) {}

#[cfg(not(feature = "latency-probes"))]
pub fn snapshot(_port: u16) -> [Option<u64>; STAGE_COUNT] {
    [None; STAGE_COUNT]
}

#[cfg(all(test, feature = "latency-probes"))]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpSocket};

    use super::{
        Stage, clear_port, disable, now_ns, record, record_at, reset_and_enable, snapshot,
    };

    static PROBE_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[test]
    fn records_clears_and_disables_stage_timestamps() {
        let _guard = PROBE_TEST_LOCK.blocking_lock();
        reset_and_enable();
        let port = 54_321;
        clear_port(port);
        assert!(snapshot(port).iter().all(Option::is_none));

        let t0 = now_ns();
        record_at(port, Stage::ScheduledLaunch, t0);
        record(port, Stage::FirstByte);
        let snap = snapshot(port);
        assert_eq!(snap[Stage::ScheduledLaunch as usize], Some(t0));
        assert!(snap[Stage::FirstByte as usize] >= Some(t0));

        clear_port(port);
        assert!(snapshot(port).iter().all(Option::is_none));

        disable();
        record(port, Stage::RelayAccepted);
        assert!(snapshot(port)[Stage::RelayAccepted as usize].is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn real_visitor_echo_records_all_product_stages_in_order()
    -> Result<(), Box<dyn std::error::Error>> {
        let _guard = PROBE_TEST_LOCK.lock().await;
        let directory = tempfile::tempdir()?;
        crate::capacity_benchmark::setup(directory.path())?;
        let tunnel_bind = tokio::net::lookup_host(("localhost", 0))
            .await?
            .next()
            .ok_or("localhost has no address")?;

        let backend_listener = TcpListener::bind("[::1]:0").await?;
        let backend_addr = backend_listener.local_addr()?;
        let backend_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = backend_listener.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = sock.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });

        let relay_cfg = crate::load_relay_config(&directory.path().join("relay.toml"))?;
        let relay = crate::RelayRuntime::prepare(
            &relay_cfg,
            (Ipv4Addr::LOCALHOST, 0).into(),
            tunnel_bind,
            crate::RelayRuntimeGeneration::generate(),
        )
        .await?;
        let public_addr = relay.visitor_addr()?;
        let tunnel_addr = relay.tunnel_addr()?;
        let relay_shutdown = relay.shutdown();
        let relay_task = tokio::spawn(async move { relay.run().await.map_err(|e| e.to_string()) });

        let ep_cfg_path = directory.path().join("config.toml");
        std::fs::write(
            &ep_cfg_path,
            format!(
                "relays = [\"localhost:{}\"]\nca-file = \"cert/relay.crt\"\nidentity-key = \"identity.key\"\n\n[[service]]\nbackend = \"tls://{backend_addr}\"\n",
                tunnel_addr.port()
            ),
        )?;
        let ep_cfg = crate::load_endpoint_config(&ep_cfg_path)?;
        let (ep_stop_tx, ep_stop_rx) = tokio::sync::oneshot::channel::<()>();
        let ep_thread = std::thread::spawn(move || -> Result<(), String> {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?
                .block_on(async move {
                    let endpoint = crate::EndpointRuntime::prepare(&ep_cfg, tunnel_bind)
                        .await
                        .map_err(|e| e.to_string())?;
                    endpoint
                        .run(async move {
                            let _ = ep_stop_rx.await;
                            Ok(crate::ShutdownMode::Fast)
                        })
                        .await
                        .map_err(|e| e.to_string())
                })
        });

        let hello = crate::capacity_benchmark::client_hello()?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let port = loop {
            reset_and_enable();
            let socket = TcpSocket::new_v4()?;
            socket.bind((Ipv4Addr::LOCALHOST, 0).into())?;
            let port = socket.local_addr()?.port();
            clear_port(port);
            if let Ok(Ok(mut stream)) =
                tokio::time::timeout(Duration::from_millis(500), socket.connect(public_addr)).await
            {
                let mut payload = hello.clone();
                payload.extend_from_slice(b"probe-check");
                if stream.write_all(&payload).await.is_ok() {
                    let mut resp = vec![0u8; payload.len()];
                    if tokio::time::timeout(
                        Duration::from_millis(500),
                        stream.read_exact(&mut resp),
                    )
                    .await
                    .is_ok_and(|r| r.is_ok())
                        && resp == payload
                    {
                        break port;
                    }
                }
            }
            if tokio::time::Instant::now() > deadline {
                return Err("timed out waiting for real visitor echo".into());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };

        let snap = snapshot(port);
        disable();

        let stages = [
            Stage::RelayAccepted,
            Stage::IntakeDone,
            Stage::Routed,
            Stage::StreamOpened,
            Stage::EndpointReadDone,
            Stage::BackendConnected,
        ];
        let mut prev = 0u64;
        for stage in stages {
            let ts = snap[stage as usize]
                .ok_or_else(|| format!("missing probe timestamp for {stage:?}"))?;
            assert!(
                ts >= prev,
                "stage {stage:?} timestamp {ts} preceded prior stage {prev}"
            );
            prev = ts;
        }

        let _ = ep_stop_tx.send(());
        relay_shutdown.begin_fast();
        backend_task.abort();
        let _ = ep_thread.join();
        let _ = tokio::time::timeout(Duration::from_secs(5), relay_task).await;
        Ok(())
    }
}

#[cfg(all(test, not(feature = "latency-probes")))]
mod tests {
    use super::{
        Stage, clear_port, disable, now_ns, record, record_at, reset_and_enable, snapshot,
    };

    #[test]
    fn no_op_when_feature_disabled() {
        reset_and_enable();
        record_at(54_321, Stage::ScheduledLaunch, now_ns());
        record(54_321, Stage::FirstByte);
        assert!(snapshot(54_321).iter().all(Option::is_none));
        clear_port(54_321);
        disable();
    }
}
