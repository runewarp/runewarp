//! Readers that stop, until unread Visitor bytes fill one direction's shared receive window.
//!
//! Pacing cannot help here: the peer has granted no credit, so nothing on any stream in that
//! direction moves, the control stream included. These tests hold what must still be true: opens
//! end at their deadline, live contexts keep carrying packets, and everything resumes once the
//! readers do. `records_stalled_readers` repeats them at the production window sizes for
//! `docs/research/tunnel-datagram-pacing.md`.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;

use super::contexts::{context, delivers};
use super::*;
use crate::tunnel::config::{client_transport_config, server_transport_config};
use crate::tunnel::datagrams::OpenContextError;
use crate::tunnel::stream::RelayTunnelStream;
use crate::tunnel::{OpenTunnelStreamError, UnconfirmedDrain, WithdrawalOutcome};
use crate::{OrderlyShutdown, endpoint::run_tunnel};

/// How long an open may wait in these tests.
const OPEN_DEADLINE: Duration = Duration::from_millis(200);

/// Scheduling slack on top of [`OPEN_DEADLINE`].
const SLACK: Duration = Duration::from_secs(1);

/// Which way the unread bytes flow.
#[derive(Clone, Copy, Debug)]
enum Stalled {
    ToEndpoint,
    ToRelay,
}

/// Receive windows, and enough unread Visitor streams to fill the shared one.
#[derive(Clone, Copy)]
struct Windows {
    connection: u32,
    stream: u32,
    visitors: usize,
}

const REDUCED: Windows = Windows {
    connection: 64 * 1024,
    stream: 16 * 1024,
    visitors: 6,
};

const PRODUCTION: Windows = Windows {
    connection: 64 * 1024 * 1024,
    stream: 1_250_000,
    visitors: 56,
};

async fn pair(windows: Windows, timing: TunnelTiming) -> (Fixture, RelayTunnel, EndpointTunnel) {
    let reduce = |mut transport: quinn::TransportConfig| {
        transport.receive_window(windows.connection.into());
        transport.stream_receive_window(windows.stream.into());
        transport
    };
    let fixture = Fixture::new().expect("fixture");
    let mut relay_config = fixture.server_config.clone();
    relay_config.transport_config(Arc::new(reduce(server_transport_config())));
    fixture.relay_endpoint.set_server_config(Some(relay_config));
    let endpoint_config = fixture.endpoint_config(reduce(client_transport_config()));
    let (relay_quic, endpoint_quic) = fixture
        .connect_with(endpoint_config)
        .await
        .expect("handshake");
    let hostname = relay_hostname();
    let (relay, endpoint) = tokio::join!(
        RelayTunnel::establish_with_timing(
            relay_quic,
            relay_hostname(),
            RelayRuntimeGeneration::generate(),
            timing,
        ),
        EndpointTunnel::establish_with_timing(
            endpoint_quic,
            &hostname,
            Arc::new(Semaphore::new(windows.visitors + 8)),
            timing,
        ),
    );
    (
        fixture,
        relay.expect("Relay"),
        endpoint.expect("Endpoint passes the gate"),
    )
}

/// Visitors whose readers stopped, with the shared window full of their bytes.
struct StalledVisitors {
    resume: Vec<oneshot::Sender<()>>,
    visitors: JoinSet<()>,
}

impl StalledVisitors {
    /// Write on every Visitor and read none of it, until the sender can place no more.
    async fn fill(
        relay: &RelayTunnel,
        endpoint: &mut EndpointTunnel,
        direction: Stalled,
        windows: Windows,
    ) -> Self {
        let accepted = Arc::new(AtomicU64::new(0));
        let mut stalled = Self {
            resume: Vec::new(),
            visitors: JoinSet::new(),
        };
        // Open all of them first: the last one could not open into a full window.
        let mut streams = Vec::new();
        for _ in 0..windows.visitors {
            let remote = relay.open_tunnel_stream(STEP).await.expect("Visitor");
            let local = timeout(STEP, endpoint.accept_tunnel_stream())
                .await
                .expect("assignment arrives")
                .expect("connection open");
            streams.push(match direction {
                Stalled::ToEndpoint => (remote, local),
                Stalled::ToRelay => (local, remote),
            });
        }
        for (sender, receiver) in streams {
            let (resume, resumed) = oneshot::channel();
            stalled.resume.push(resume);
            let visitor = visitor(sender, receiver, windows, accepted.clone(), resumed);
            stalled.visitors.spawn(visitor);
        }
        timeout(Duration::from_secs(20), async {
            let mut before = 0;
            loop {
                sleep(Duration::from_millis(200)).await;
                let now = accepted.load(Relaxed);
                // Quinn holds back up to an eighth of the window before it announces more credit,
                // so a window that was used before can fill that much sooner.
                if now == before && now >= u64::from(windows.connection) / 8 * 7 {
                    return;
                }
                before = now;
            }
        })
        .await
        .expect("the shared window fills");
        stalled
    }

    /// Read everything, finish every Visitor and free its streams.
    async fn resume(self) {
        for resume in self.resume {
            resume.send(()).expect("the Visitor waits");
        }
        timeout(Duration::from_secs(30), self.visitors.join_all())
            .await
            .expect("every Visitor finishes");
    }
}

async fn visitor(
    sender: RelayTunnelStream,
    receiver: RelayTunnelStream,
    windows: Windows,
    accepted: Arc<AtomicU64>,
    resumed: oneshot::Receiver<()>,
) {
    let total = windows.stream as usize * 2;
    let (mut answer, mut send) = sender.into_split();
    let (mut read, mut finish) = receiver.into_split();
    let writes = async {
        let chunk = [7; 4 * 1024];
        let mut left = total;
        while left > 0 {
            let written = send.write(&chunk[..left.min(chunk.len())]).await;
            let written = written.expect("Visitor bytes");
            accepted.fetch_add(written as u64, Relaxed);
            left -= written;
        }
        send.shutdown().await.expect("Visitor FIN");
    };
    let reads = async {
        resumed.await.expect("readers resume");
        let mut received = Vec::new();
        read.read_to_end(&mut received).await.expect("Visitor EOF");
        assert_eq!(received.len(), total);
        finish.shutdown().await.expect("answering FIN");
    };
    let answered = async {
        let end = answer.read_to_end(&mut Vec::new()).await;
        end.expect("answering EOF");
    };
    tokio::join!(writes, reads, answered);
}

/// Accept every offer the Relay makes and let the context go at once.
fn accept_offers(endpoint: &EndpointTunnel) -> JoinHandle<()> {
    let contexts = endpoint.contexts();
    tokio::spawn(async move {
        while let Some(offer) = contexts.next_offer().await {
            drop(offer.accept());
        }
    })
}

#[derive(Debug)]
struct Recovery {
    /// Longest context or Visitor open against the full window.
    longest_open: Duration,
    /// Readers resumed to a fresh context open.
    open_again: Duration,
    /// `withdraw` decided to placement sealed on the Relay. `None` while the window stayed full.
    sealed_while_stalled: Option<Duration>,
    /// Readers resumed, while withdrawing, to placement sealed.
    sealed_after_resume: Duration,
    /// Readers resumed, while withdrawing, to withdrawal confirmed.
    drained_after_resume: Duration,
}

async fn stall_and_recover(direction: Stalled, windows: Windows) -> Recovery {
    let (_fixture, relay, mut endpoint) = pair(windows, TunnelTiming::default()).await;
    let (remote, mut local) = context(&relay, &endpoint).await;
    let (reverse, mut reverse_remote) = {
        let (remote, local) = context(&relay, &endpoint).await;
        (local, remote)
    };
    let offers = accept_offers(&endpoint);

    let stalled = StalledVisitors::fill(&relay, &mut endpoint, direction, windows).await;
    let mut longest_open = Duration::ZERO;
    for _ in 0..3 {
        let begun = Instant::now();
        let opened = relay.contexts().open(OPEN_DEADLINE).await;
        assert_eq!(opened.err(), Some(OpenContextError::TimedOut));
        longest_open = longest_open.max(begun.elapsed());
    }
    let begun = Instant::now();
    let visitor = relay.open_tunnel_stream(OPEN_DEADLINE).await;
    longest_open = longest_open.max(begun.elapsed());
    match direction {
        Stalled::ToEndpoint => {
            assert_eq!(visitor.err(), Some(OpenTunnelStreamError::TimedOut));
        }
        // Only the Endpoint's half of a Visitor waits, so the Relay can still place one.
        Stalled::ToRelay => {
            let placed = visitor.expect("Visitor");
            let accepted = timeout(STEP, endpoint.accept_tunnel_stream()).await;
            drop((placed, accepted.expect("assignment arrives")));
        }
    }
    assert!(longest_open < OPEN_DEADLINE + SLACK, "{longest_open:?}");
    // Datagrams use no stream credit, so contexts that are live stay useful both ways.
    delivers(&remote, &mut local, b"to the Endpoint").await;
    delivers(&reverse, &mut reverse_remote, b"to the Relay").await;

    let contexts = relay.contexts();
    let resumed = Instant::now();
    let (open_again, ()) = tokio::join!(
        async {
            let opened = contexts.open(STEP).await;
            drop(opened.expect("a context opens once credit returns"));
            resumed.elapsed()
        },
        stalled.resume()
    );

    let stalled = StalledVisitors::fill(&relay, &mut endpoint, direction, windows).await;
    let decided = Instant::now();
    let withdrawal = tokio::spawn(endpoint.withdrawal());
    let sealed = async || {
        while relay.accepts_visitors() {
            sleep(Duration::from_millis(1)).await;
        }
    };
    let sealed_while_stalled = timeout(Duration::from_millis(500), sealed())
        .await
        .ok()
        .map(|()| decided.elapsed());
    let refused = relay.contexts().open(OPEN_DEADLINE).await;
    assert!(refused.is_err(), "a withdrawing connection opens nothing");
    assert!(!endpoint.withdrawal_confirmed(), "Visitors are unfinished");

    let resumed = Instant::now();
    let (sealed_after_resume, ()) = tokio::join!(
        async {
            timeout(STEP, sealed()).await.expect("placement seals");
            resumed.elapsed()
        },
        stalled.resume()
    );
    assert!(!endpoint.withdrawal_confirmed(), "contexts are live");
    drop((remote, local, reverse, reverse_remote));
    let outcome = timeout(STEP, withdrawal)
        .await
        .expect("drain completes")
        .expect("withdrawal task");
    assert_eq!(outcome, WithdrawalOutcome::Confirmed);
    let drained_after_resume = resumed.elapsed();
    offers.await.expect("offers end with the connection");
    Recovery {
        longest_open,
        open_again,
        sealed_while_stalled,
        sealed_after_resume,
        drained_after_resume,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn opens_stay_bounded_and_resume_after_the_endpoint_stops_reading() {
    let recovery = stall_and_recover(Stalled::ToEndpoint, REDUCED).await;
    // `withdraw` travels the other way, so placement seals without waiting for the readers.
    assert!(recovery.sealed_while_stalled.is_some(), "{recovery:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn opens_stay_bounded_and_resume_after_the_relay_stops_reading() {
    let recovery = stall_and_recover(Stalled::ToRelay, REDUCED).await;
    // A known limit: `withdraw` shares the full window, so it waits for credit like any stream.
    assert!(recovery.sealed_while_stalled.is_none(), "{recovery:?}");
}

/// Spend the whole window toward the Endpoint on Visitors the Relay has already finished, so only
/// the Endpoint's unread bytes are left. Its accept queue holds them unread.
async fn exhaust_with_finished_visitors(relay: &RelayTunnel, windows: Windows) {
    let large = windows.stream as usize - 1024;
    let mut sizes = vec![large; windows.connection as usize / windows.stream as usize];
    // Small streams spend the rest. The one that blocks takes the last credit, and the few bytes
    // its reset gives back stay below what Quinn announces.
    sizes.resize(windows.visitors, 64);
    for size in sizes {
        let finished = timeout(Duration::from_millis(500), async {
            let mut remote = relay.open_tunnel_stream(STEP).await.expect("Visitor");
            remote.write_all(&vec![7; size]).await.expect("bytes");
            remote.shutdown().await.expect("Visitor FIN");
        });
        if finished.await.is_err() {
            return;
        }
    }
    panic!("the shared window fills");
}

/// A pair whose window toward the Endpoint is full while the Relay has no Visitor work left.
async fn pair_with_blocked_relay_writes() -> (Fixture, RelayTunnel, EndpointTunnel) {
    let windows = Windows {
        visitors: 120,
        ..REDUCED
    };
    let (fixture, relay, endpoint) = pair(windows, fast_timing()).await;
    exhaust_with_finished_visitors(&relay, windows).await;
    (fixture, relay, endpoint)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawal_whose_drain_is_blocked_ends_unconfirmed() {
    let (_fixture, _relay, mut endpoint) = pair_with_blocked_relay_writes().await;

    // `withdraw` reaches the Relay, which is quiescent at once but can send neither `drain` nor
    // its session close. Its backstop must still look like a lost connection to the Endpoint.
    let shutdown = OrderlyShutdown::new(Duration::from_secs(60), Duration::ZERO);
    shutdown.begin_graceful();
    let mut unread = Vec::new();
    let begun = Instant::now();
    let outcome = timeout(
        STEP,
        run_tunnel(&mut endpoint, &shutdown, |_, stream| unread.push(stream)),
    )
    .await
    .expect("the backstop bounds the withdrawal");

    assert_eq!(
        outcome.expect("shutdown ended the run"),
        Some(WithdrawalOutcome::Unconfirmed(
            UnconfirmedDrain::ConnectionLost
        ))
    );
    let backstop = fast_timing().post_quiescence_close;
    assert!(begun.elapsed() >= backstop, "{:?}", begun.elapsed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_blocked_relay_protocol_close_leaves_a_withdrawal_unconfirmed() {
    let (_fixture, _relay, endpoint) = pair_with_blocked_relay_writes().await;
    let withdrawal = tokio::spawn(endpoint.withdrawal());

    // The Relay closes over the Endpoint's own violation. That is no Relay protocol failure.
    let written = endpoint.write_control_for_test(b"{}\n").await;
    written.expect("the Relay still reads");

    assert_eq!(
        timeout(STEP, withdrawal)
            .await
            .expect("the close is bounded")
            .expect("withdrawal task"),
        WithdrawalOutcome::Unconfirmed(UnconfirmedDrain::ConnectionLost)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "fills 64 MiB windows; run alone with --ignored --nocapture"]
async fn records_stalled_readers() {
    for (name, windows) in [("reduced", REDUCED), ("production", PRODUCTION)] {
        for direction in [Stalled::ToEndpoint, Stalled::ToRelay] {
            for trial in 1..=3 {
                let Recovery {
                    longest_open,
                    open_again,
                    sealed_while_stalled,
                    sealed_after_resume,
                    drained_after_resume,
                } = stall_and_recover(direction, windows).await;
                println!(
                    "{name}\t{direction:?}\t{trial}\tlongest open {longest_open:.1?}\topen again {open_again:.1?}\tsealed while stalled {sealed_while_stalled:.1?}\tsealed after resume {sealed_after_resume:.1?}\tdrained after resume {drained_after_resume:.1?}"
                );
            }
        }
    }
}
