//! Entry points for the `cargo-fuzz` targets in `fuzz/`, run by hand. Not part of Runewarp's API.

use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

use crate::RelayHostname;
use crate::metrics::RelayMetrics;
use crate::quic_initial::{Header, InitialReader, parse_header};
use crate::relay::RelayAuthorization;
use crate::relay::admission::{RelayAdmissionLimits, RelayAdmissionPolicy};
use crate::relay::shared_socket::{Classifier, ClassifierLimits, RelayConnectionIds, VisitorSide};
use crate::relay::tunnel_router::TunnelRouter;
use crate::relay::visitor_quic::{AssociationTableLimits, VisitorAssociations};

/// The Visitor side of a Relay without Tunnels: it takes no Visitor and sends nothing.
pub(crate) fn refusing_visitors() -> VisitorSide {
    let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits::default());
    let router = TunnelRouter::from_authorization_with_admission(
        RelayAuthorization::empty_managed(),
        policy.tunnel_connections(),
        RelayMetrics::new("fuzzing", true, policy.metrics_gauges()),
    )
    .expect("a router without Tunnels always builds");
    VisitorSide {
        associations: VisitorAssociations::new(router, AssociationTableLimits::default()),
        socket: Arc::new(DiscardSocket),
        local: SocketAddr::from(([0, 0, 0, 0], 443)),
    }
}

/// Discards what it sends and receives nothing.
#[derive(Debug)]
struct DiscardSocket;

impl AsyncUdpSocket for DiscardSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        unreachable!("only Quinn polls for writability, and it does not own this socket")
    }

    fn try_send(&self, _transmit: &Transmit<'_>) -> io::Result<()> {
        Ok(())
    }

    fn poll_recv(
        &self,
        _cx: &mut Context<'_>,
        _bufs: &mut [IoSliceMut<'_>],
        _meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::from(([0, 0, 0, 0], 443)))
    }
}

/// Splits fuzz input into datagrams, each prefixed with its two-byte big-endian length.
fn datagrams(mut data: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        let length = usize::from(u16::from_be_bytes([*data.first()?, *data.get(1)?]));
        let end = (2 + length).min(data.len());
        let datagram = &data[2..end];
        data = &data[end..];
        Some(datagram)
    })
}

/// Reads every datagram as client Initials of the connection the first one starts.
pub fn quic_initial(data: &[u8]) {
    let mut reader = None;
    for datagram in datagrams(data) {
        if reader.is_none()
            && let Ok(Header::Long(header)) = parse_header(datagram)
        {
            reader = InitialReader::new(&header);
        }
        if let Some(reader) = reader.as_mut() {
            let _ = reader.read(datagram);
        }
    }
}

/// Classifies every datagram as one shared Tunnel socket would, from two sources.
pub fn shared_socket_classifier(data: &[u8]) {
    let Ok(relay_hostname) = RelayHostname::try_from("relay.example.test") else {
        return;
    };
    let mut classifier = Classifier::new(
        RelayConnectionIds::generate(),
        relay_hostname,
        ClassifierLimits::default(),
        refusing_visitors(),
    );
    let start = Instant::now();
    for (index, datagram) in datagrams(data).enumerate() {
        let meta = RecvMeta {
            addr: SocketAddr::from(([192, 0, 2, 1], 4433 + (index % 2) as u16)),
            len: datagram.len(),
            stride: datagram.len(),
            ecn: None,
            dst_ip: None,
        };
        let now = start + Duration::from_millis(100 * index as u64);
        let _ = classifier.classify(now, meta, datagram);
    }
}
