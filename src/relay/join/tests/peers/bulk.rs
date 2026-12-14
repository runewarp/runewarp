//! Bulk TCP through a Forward on a path long enough that congestion control sets its pace.

use std::sync::atomic::{AtomicU64, Ordering};

use tokio::io::AsyncReadExt;

use super::path::{Shape, ShapedPath};
use super::*;
use crate::tunnel::LINK_PACKET;

/// Every Endpoint's path to the Relay, both ways. 20 ms to the Relay and back, so 40 to the peer.
const LONG: Shape = Shape {
    bits_per_second: 50_000_000,
    queue: Duration::from_millis(50),
    delay: Duration::from_millis(10),
    loss_per_thousand: 0,
};

/// A backend that sends to whoever connects for as long as they stay.
async fn sending() -> (SocketAddr, tokio::task::JoinSet<()>) {
    let listener = TcpListener::bind(localhost()).await.expect("backend");
    let address = listener.local_addr().expect("address");
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(async move {
        let mut flows = tokio::task::JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            flows.spawn(async move {
                let chunk = vec![7; 64 * 1024];
                while stream.write_all(&chunk).await.is_ok() {}
            });
        }
    });
    (address, tasks)
}

/// A host that sends and a caller that receives, each on its own path to one Relay.
struct Transfer {
    host_path: ShapedPath,
    caller_path: ShapedPath,
    host: Arc<Contexts>,
    link: Arc<PeerLink>,
    received: Arc<AtomicU64>,
    _reading: tokio::task::JoinSet<()>,
    forward: TcpForward,
    _parts: (Harness, [Node; 2], tokio::task::JoinSet<()>),
}

impl Transfer {
    async fn start(shape: Shape) -> Self {
        let (host_key, caller_key) = (key(), key());
        let relay = relay(&[&host_key], &[&caller_key]);
        let (backend, serving) = sending().await;
        let production = |services| Setup {
            services,
            timing: PeerTiming::default(),
            ..Setup::default()
        };
        let mut host = Node::with(
            &host_key,
            production(vec![service("bulk", Some(backend), None, &[])]),
        );
        let mut caller = Node::with(&caller_key, production(Vec::new()));
        let host_path = ShapedPath::to(relay.address, shape, 0).await;
        let caller_path = ShapedPath::to(relay.address, shape, 1).await;
        host.join_at(&relay, host_path.address, "a.test", PEER)
            .await;
        caller
            .join_at(&relay, caller_path.address, "a.test", NONE)
            .await;
        for side in [host.own_side(&relay), caller.own_side(&relay)] {
            carries_links(&side).await;
        }
        let link = caller.link(&host_key).await.expect("a link");
        let forward = caller.forward_tcp(&host_key, "bulk").await;
        let mut stream = TcpStream::connect(forward.address())
            .await
            .expect("local connection");
        let received = Arc::new(AtomicU64::new(0));
        let counted = received.clone();
        let mut reading = tokio::task::JoinSet::new();
        reading.spawn(async move {
            let mut buffer = vec![0; 64 * 1024];
            while let Ok(read @ 1..) = stream.read(&mut buffer).await {
                counted.fetch_add(read as u64, Ordering::Relaxed);
            }
        });
        Self {
            host: host.own_side(&relay),
            host_path,
            caller_path,
            link,
            received,
            _reading: reading,
            forward,
            _parts: (relay, [host, caller], serving),
        }
    }

    /// Megabits received in each of the next `seconds` seconds.
    async fn each_second(&self, seconds: usize) -> Vec<f64> {
        let mut each = Vec::new();
        let mut before = self.received.load(Ordering::Relaxed);
        for _ in 0..seconds {
            sleep(Duration::from_secs(1)).await;
            let now = self.received.load(Ordering::Relaxed);
            each.push((now - before) as f64 * 8.0 / 1e6);
            before = now;
        }
        each
    }
}

/// Datagrams are paced below the congestion window, so a connection that carries nothing else
/// never fills it. The window must grow all the same, or it stays where the handshake left it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bulk_flow_grows_into_a_long_path() {
    let each = Transfer::start(LONG).await.each_second(6).await;
    let last = each[3..].iter().sum::<f64>() / 3.0;
    assert!(last > 15.0, "{last:.1} Mbit/s of 50");
}

/// Quinn takes a burst of lost full-size packets for a path that no longer carries them, though
/// congestion looks the same. It must try the size again soon enough for the link to survive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_outlives_a_path_that_is_narrow_for_a_moment() {
    let transfer = Transfer::start(LONG).await;
    transfer.each_second(1).await;
    transfer.host_path.line.narrow_to(1_250);
    timeout(STEP, async {
        while transfer.host.max_packet() >= LINK_PACKET {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the size is given up");
    transfer.host_path.line.narrow_to(usize::MAX);

    let each = transfer.each_second(8).await;
    assert_eq!(transfer.link.health(), Health::Ready, "{each:.1?}");
    assert!(each[6] > 0.1 && each[7] > 0.1, "{each:.1?}");
}

/// By the time a path widens again, Quinn may have looked for a larger size in vain. It must look
/// again soon, or the peer stays out of reach.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_is_back_soon_after_a_path_was_narrow() {
    let transfer = Transfer::start(LONG).await;
    transfer.each_second(1).await;
    transfer.host_path.line.narrow_to(1_250);
    sleep(Duration::from_secs(3)).await;
    transfer.host_path.line.narrow_to(usize::MAX);

    timeout(Duration::from_secs(25), async {
        // As an application would, try again until something arrives.
        loop {
            let mut stream = TcpStream::connect(transfer.forward.address())
                .await
                .expect("local connection");
            let read = timeout(Duration::from_secs(1), stream.read(&mut [0; 64])).await;
            if matches!(read, Ok(Ok(1..))) {
                break;
            }
        }
    })
    .await
    .expect("the peer answers again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "two minutes; run alone with --ignored --nocapture"]
async fn records_bulk_on_long_paths() {
    for (rate, milliseconds, loss_per_thousand) in
        [(50, 10, 0), (50, 10, 1), (20, 20, 10), (100, 25, 0)]
    {
        let transfer = Transfer::start(Shape {
            bits_per_second: rate * 1_000_000,
            delay: Duration::from_millis(milliseconds),
            loss_per_thousand,
            ..LONG
        })
        .await;
        let each = transfer.each_second(25).await;
        let queue_full: u64 = [&transfer.host_path, &transfer.caller_path]
            .iter()
            .map(|path| path.line.tally()[1])
            .sum();
        println!(
            "{rate} Mbit/s, {} ms, {loss_per_thousand}/1000 lost: {each:.1?} Mbit/s, {queue_full} lost to a full queue, {} refused by the host",
            2 * milliseconds,
            transfer.host.paced(),
        );
    }
}
