//! #552: stream credit contention on one real Tunnel connection over loopback.
//! RW552_CONN and RW552_STREAM vary both peers' receive windows; unset means production limits.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;

use super::*;
use crate::tunnel::{OpenTunnelStreamError, WithdrawalOutcome};

type Write = Box<dyn AsyncWrite + Unpin + Send>;
type Read = Box<dyn AsyncRead + Unpin + Send>;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Load {
    Quiet,
    Busy,
    OneStalled,
    Exhausted,
}

fn windows() -> (usize, usize) {
    let read = |name: &str, default| std::env::var(name).map_or(default, |v| v.parse().unwrap());
    (
        read("RW552_CONN", 64 << 20),
        read("RW552_STREAM", 1_250_000),
    )
}

/// One Visitor as (writer, reader) in the measured direction: `up` is Endpoint to Relay.
async fn visitor(relay: &RelayTunnel, endpoint: &mut EndpointTunnel, up: bool) -> (Write, Read) {
    let remote = relay.open_tunnel_stream(STEP).await.expect("open");
    let local = timeout(STEP, endpoint.accept_tunnel_stream())
        .await
        .expect("in time")
        .expect("stream");
    if up {
        (Box::new(local), Box::new(remote))
    } else {
        (Box::new(remote), Box::new(local))
    }
}

async fn probe(write: &mut Write, read: &mut Read) -> u128 {
    let started = Instant::now();
    write.write_all(&[42; 32]).await.expect("probe write");
    // A blocked chunk only completes on the next write or flush, as in the production copy loop.
    write.flush().await.expect("probe flush");
    let mut bytes = [0; 32];
    read.read_exact(&mut bytes).await.expect("probe read");
    assert_eq!(bytes, [42; 32]);
    started.elapsed().as_micros()
}

async fn sealed_within(relay: &RelayTunnel, limit: Duration) -> bool {
    timeout(limit, async {
        while relay.accepts_visitors() {
            sleep(Duration::from_micros(200)).await;
        }
    })
    .await
    .is_ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn research552_streams() {
    let (connection, stream) = windows();
    println!("\nLIMITS connection={connection} stream={stream}");
    for trial in 0..3 {
        for up in [false, true] {
            for load in [Load::Quiet, Load::Busy, Load::OneStalled, Load::Exhausted] {
                timeout(
                    Duration::from_secs(30),
                    run(trial, up, load, connection, stream),
                )
                .await
                .expect("trial is bounded");
            }
        }
    }
}

async fn run(trial: u32, up: bool, load: Load, connection: usize, stream: usize) {
    let fixture = Fixture::new().expect("fixture");
    let (relay, mut endpoint) = establish_pair(
        &fixture,
        RelayRuntimeGeneration::generate(),
        Arc::new(Semaphore::new(80)),
    )
    .await;
    let (mut write, mut read) = visitor(&relay, &mut endpoint, up).await;
    probe(&mut write, &mut read).await;

    let stalled = match load {
        Load::Exhausted => connection / stream + 1,
        Load::OneStalled => 1,
        _ => 0,
    };
    let mut readers = Vec::new();
    let mut fillers = Vec::new();
    let mut opened = Vec::new();
    for _ in 0..stalled {
        opened.push(visitor(&relay, &mut endpoint, up).await);
    }
    for (mut filler, reader) in opened {
        readers.push(reader);
        fillers.push(tokio::spawn(async move {
            let _ = filler.write_all(&vec![7; stream]).await;
            let _ = filler.flush().await;
            filler
        }));
    }
    let mut busy = None;
    if load == Load::Busy {
        let (mut writer, mut reader) = visitor(&relay, &mut endpoint, up).await;
        let send =
            tokio::spawn(async move { while writer.write_all(&[9; 16384]).await.is_ok() {} });
        let receive = tokio::spawn(async move {
            let (mut buffer, mut total) = (vec![0; 16384], 0_usize);
            while let Ok(count @ 1..) = reader.read(&mut buffer).await {
                total += count;
            }
            total
        });
        busy = Some((send, receive));
    }
    // Let the fillers spend all the credit they can get.
    let settle = if connection > 1 << 20 { 1500 } else { 60 };
    sleep(Duration::from_millis(settle)).await;
    let credit_spent = fillers.iter().any(|filler| !filler.is_finished());

    let mut latency = Vec::new();
    let mut pending = Box::pin(async move {
        let first = probe(&mut write, &mut read).await;
        (first, write, read)
    });
    let mut open = None;
    let mut blocked = None;
    match timeout(Duration::from_secs(1), &mut pending).await {
        Ok((first, write, read)) => {
            latency.push(first);
            open = Some((write, read));
        }
        Err(_) => blocked = Some(pending),
    }
    if let Some((write, read)) = &mut open {
        for _ in 1..50 {
            latency.push(timeout(STEP, probe(write, read)).await.expect("probe"));
        }
    }

    let begun = Instant::now();
    let withdrawal = tokio::spawn(endpoint.withdrawal());
    let sealed = sealed_within(&relay, Duration::from_secs(1)).await;
    let sealed_us = begun.elapsed().as_micros();
    // While the Relay has not heard the withdrawal it still tries to place new Visitors here.
    let fresh = match relay.open_tunnel_stream(Duration::from_millis(100)).await {
        Ok(_) => "opened",
        Err(OpenTunnelStreamError::Closed) => "refused",
        Err(_) => "timed-out",
    };
    assert!(!endpoint.withdrawal_confirmed());

    let released = Instant::now();
    for filler in &fillers {
        filler.abort();
    }
    drop(readers);
    if let Some(pending) = blocked.take() {
        let (_, write, read) = timeout(STEP, pending).await.expect("probe resumes");
        open = Some((write, read));
    }
    let resumed_us = released.elapsed().as_micros();
    assert!(sealed_within(&relay, STEP).await, "withdrawal commits");
    let sealed_after_release_us = released.elapsed().as_micros();
    let moved = match busy {
        Some((send, receive)) => {
            send.abort();
            let _ = send.await;
            receive.await.expect("busy")
        }
        None => 0,
    };
    let (mut write, mut read) = open.expect("probe");
    write.shutdown().await.expect("FIN");
    read.read_to_end(&mut Vec::new()).await.expect("EOF");
    drop((write, read, fillers));
    let outcome = timeout(STEP, withdrawal)
        .await
        .expect("withdrawal ends")
        .expect("join");
    assert_eq!(outcome, WithdrawalOutcome::Confirmed);
    latency.sort_unstable();
    let at = |quantile: usize| {
        latency
            .get((latency.len() * quantile).div_ceil(100).saturating_sub(1))
            .copied()
    };
    println!(
        "STREAMS trial={trial} dir={} load={load:?} stalled={stalled} credit_spent={credit_spent} probes={} p50_us={:?} p95_us={:?} max_us={:?} busy_bytes={moved} sealed_under_load={sealed} sealed_us={sealed_us} fresh_open={fresh} resumed_us={resumed_us} sealed_after_release_us={sealed_after_release_us}",
        if up { "E>R" } else { "R>E" },
        latency.len(),
        at(50),
        at(95),
        latency.last()
    );
}

/// The Relay has no Visitor work left, but the Endpoint still holds unread bytes that spend the
/// window, so `drain` cannot go out. The fixture's backstop is 300 ms instead of 5 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn research552_blocked_drain() {
    let (connection, stream) = windows();
    for exhausted in [false, true] {
        let fixture = Fixture::new().expect("fixture");
        let (relay, mut endpoint) = establish_pair(
            &fixture,
            RelayRuntimeGeneration::generate(),
            Arc::new(Semaphore::new(80)),
        )
        .await;
        // Whole-window streams, then one stream for most of the rest, then tiny streams until
        // fewer bytes than a `drain` line are left. Every delivered stream ends with FIN, so the
        // Relay keeps no Visitor work, while the Endpoint reads nothing.
        let mut sizes = Vec::new();
        if exhausted {
            let whole = stream - 64;
            let full = connection / whole;
            sizes.resize(full, whole);
            let rest = connection - full * whole;
            if rest > 1024 {
                sizes.push(rest - 1024);
            }
            sizes.resize(sizes.len() + 60, 32);
            sizes.resize(78, 1);
        } else {
            sizes.push(1024);
        }
        let mut locals = Vec::new();
        let mut blocked = false;
        for size in &sizes {
            let Ok(mut remote) = relay.open_tunnel_stream(Duration::from_millis(300)).await else {
                blocked = true;
                break;
            };
            let sent = timeout(Duration::from_millis(300), async {
                remote.write_all(&vec![7; *size]).await?;
                remote.flush().await?;
                remote.shutdown().await
            })
            .await;
            if sent.is_err() {
                blocked = true;
                break;
            }
            let mut local = timeout(STEP, endpoint.accept_tunnel_stream())
                .await
                .expect("in time")
                .expect("stream");
            local.shutdown().await.expect("Endpoint FIN");
            remote.read_to_end(&mut Vec::new()).await.expect("EOF");
            locals.push(local);
        }
        let count = locals.len();
        let begun = Instant::now();
        let withdrawal = tokio::spawn(endpoint.withdrawal());
        let sealed = sealed_within(&relay, STEP).await;
        sleep(Duration::from_millis(100)).await;
        let drain_seen = endpoint.withdrawal_confirmed();
        let outcome = timeout(STEP, withdrawal).await;
        println!(
            "DRAIN exhausted={exhausted} blocked={blocked} streams={count} sealed={sealed} drain_seen_at_100ms={drain_seen} outcome_while_unread_held={outcome:?} at_us={}",
            begun.elapsed().as_micros()
        );
        drop(locals);
    }
}
