//! A UDP path with a fixed delay each way, in front of one Relay address on loopback.

use std::collections::{HashMap, hash_map::Entry};
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until};

/// Dropping it stops forwarding.
pub struct LongPath {
    pub port: u16,
    _tasks: JoinSet<()>,
}

impl LongPath {
    /// Forward both loopback families to the Relay on `port`, `delay` each way.
    pub async fn to(port: u16, delay: Duration) -> Self {
        let outside = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).await.unwrap();
        let outside = Arc::new(outside);
        let relay = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
        let port = outside.local_addr().unwrap().port();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut paths = HashMap::new();
            let mut tasks = JoinSet::new();
            let mut packet = vec![0; 65_535];
            while let Ok((length, source)) = outside.recv_from(&mut packet).await {
                let packet = (Instant::now() + delay, packet[..length].to_vec());
                let forward = match paths.entry(source) {
                    Entry::Occupied(path) => path.into_mut(),
                    Entry::Vacant(path) => {
                        let inside = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap();
                        inside.connect(relay).await.unwrap();
                        let inside = Arc::new(inside);
                        let (forward, to_relay) = mpsc::unbounded_channel();
                        let (back, to_endpoint) = mpsc::unbounded_channel();
                        tasks.spawn(deliver(to_relay, inside.clone(), None));
                        tasks.spawn(deliver(to_endpoint, outside.clone(), Some(source)));
                        tasks.spawn(async move {
                            let mut packet = vec![0; 65_535];
                            while let Ok(length) = inside.recv(&mut packet).await {
                                let due = Instant::now() + delay;
                                let _ = back.send((due, packet[..length].to_vec()));
                            }
                        });
                        path.insert(forward)
                    }
                };
                let _ = forward.send(packet);
            }
        });
        Self {
            port,
            _tasks: tasks,
        }
    }
}

async fn deliver(
    mut packets: mpsc::UnboundedReceiver<(Instant, Vec<u8>)>,
    socket: Arc<UdpSocket>,
    to: Option<SocketAddr>,
) {
    while let Some((due, packet)) = packets.recv().await {
        sleep_until(due).await;
        let _ = match to {
            Some(to) => socket.send_to(&packet, to).await,
            None => socket.send(&packet).await,
        };
    }
}
