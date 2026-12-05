//! Visitor TCP listener bind.

use std::io;
use std::net::SocketAddr;

use tokio::net::{TcpListener, TcpSocket};

/// Accept-queue length requested for every Visitor listener, instead of Tokio's 128.
///
/// On Linux a full accept queue drops handshake packets, so an unpaced burst waits for
/// one-second retransmissions and can miss a Visitor's deadline. A single-source burst of
/// 2,000 Visitors fit in 4096 with no delayed connect. 4096 is Linux's default
/// `net.core.somaxconn`, which clamps any larger value, and it matches the Relay's fixed
/// limit on Visitor pre-routing work. macOS clamps it to `kern.ipc.somaxconn` (default 128).
pub(crate) const VISITOR_LISTENER_BACKLOG: u32 = 4096;

/// Binds one Visitor listener the way `TcpListener::bind` does (socket family from the
/// address, `SO_REUSEADDR` except on Windows) but with [`VISITOR_LISTENER_BACKLOG`].
pub(super) fn bind_visitor_listener(address: SocketAddr) -> io::Result<TcpListener> {
    #[cfg(test)]
    let backlog = crate::burst_diagnostic::backlog_override().unwrap_or(VISITOR_LISTENER_BACKLOG);
    #[cfg(not(test))]
    let backlog = VISITOR_LISTENER_BACKLOG;
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    // Matches Mio: Windows SO_REUSEADDR allows binding a port another socket is using.
    #[cfg(not(windows))]
    socket.set_reuseaddr(true)?;
    socket.bind(address)?;
    socket.listen(backlog)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::collections::HashMap;
    use std::io::{self, Write as _};
    use std::net::SocketAddrV4;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpStream;
    use tokio::task::JoinSet;
    use tokio::time::{Instant, timeout};

    use super::bind_visitor_listener;

    /// Completed connections queued before the first accept, above Tokio's default backlog
    /// of 128 (Linux queues backlog + 1).
    const QUEUED_VISITORS: u32 = 200;
    /// Loopback handshakes finish in milliseconds; a SYN or SYN-ACK dropped on overflow is
    /// retransmitted only after one second.
    const BOUND: Duration = Duration::from_millis(900);

    /// Accept-queue depth of the IPv4 listening socket at `address`: a listener's `rx_queue`
    /// in `/proc/net/tcp` counts the connections waiting for accept.
    fn listen_queue_depth(address: SocketAddrV4) -> io::Result<Option<u32>> {
        // The kernel prints the address as its network-order bytes read as a native integer.
        let wanted = (u32::from_ne_bytes(address.ip().octets()), address.port());
        let table = std::fs::read_to_string("/proc/net/tcp")?;
        let invalid = |field: &str| io::Error::new(io::ErrorKind::InvalidData, field.to_owned());
        for line in table.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let (Some(local), Some(&"0A"), Some(queues)) =
                (fields.get(1), fields.get(3), fields.get(4))
            else {
                continue;
            };
            let local = local.split_once(':').and_then(|(ip, port)| {
                Some((
                    u32::from_str_radix(ip, 16).ok()?,
                    u16::from_str_radix(port, 16).ok()?,
                ))
            });
            if local != Some(wanted) {
                continue;
            }
            let (_, depth) = queues.split_once(':').ok_or_else(|| invalid(queues))?;
            return u32::from_str_radix(depth, 16)
                .map(Some)
                .map_err(|_| invalid(depth));
        }
        Ok(None)
    }

    #[tokio::test]
    async fn visitor_listener_queues_a_burst_above_the_default_backlog_before_accept()
    -> Result<(), Box<dyn std::error::Error>> {
        let somaxconn: u32 = std::fs::read_to_string("/proc/sys/net/core/somaxconn")?
            .trim()
            .parse()?;
        if somaxconn < QUEUED_VISITORS {
            // Written past libtest's output capture so a passing run still shows the skip.
            writeln!(
                io::stderr(),
                "skipping: net.core.somaxconn {somaxconn} is below the {QUEUED_VISITORS} queued \
                 connections this test needs"
            )?;
            return Ok(());
        }
        let listener = bind_visitor_listener("127.0.0.1:0".parse()?)?;
        let address = listener.local_addr()?;
        let std::net::SocketAddr::V4(listen_address) = address else {
            return Err("IPv4 bind returned an IPv6 address".into());
        };

        // Connect every client before the listener accepts anything.
        let started = Instant::now();
        let mut connects = JoinSet::new();
        for _ in 0..QUEUED_VISITORS {
            connects.spawn(timeout(BOUND, TcpStream::connect(address)));
        }
        let mut clients = HashMap::new();
        while let Some(connect) = connects.join_next().await {
            if let Ok(Ok(client)) = connect? {
                clients.insert(client.local_addr()?.port(), client);
            }
        }
        // A client connect completes on SYN-ACK; the server queues the connection on the
        // client's final ACK, so wait for the queue itself.
        let depth = loop {
            let depth =
                listen_queue_depth(listen_address)?.ok_or("listener missing from /proc/net/tcp")?;
            if depth >= QUEUED_VISITORS || started.elapsed() >= BOUND * 2 {
                break depth;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        assert_eq!(
            (depth, clients.len()),
            (QUEUED_VISITORS, QUEUED_VISITORS as usize),
            "queued {depth} of {QUEUED_VISITORS} connections before accept; {} client connects \
             completed",
            clients.len()
        );

        // The queued connections are the clients' sockets, and each carries bytes both ways.
        for _ in 0..QUEUED_VISITORS {
            let (mut accepted, peer) = timeout(BOUND, listener.accept()).await??;
            let mut client = clients
                .remove(&peer.port())
                .ok_or("accepted a connection no client opened")?;
            client.write_all(&peer.port().to_be_bytes()).await?;
            let mut request = [0; 2];
            timeout(BOUND, accepted.read_exact(&mut request)).await??;
            assert_eq!(u16::from_be_bytes(request), peer.port());
            accepted.write_all(&request).await?;
            let mut reply = [0; 2];
            timeout(BOUND, client.read_exact(&mut reply)).await??;
            assert_eq!(reply, request);
        }
        Ok(())
    }
}
