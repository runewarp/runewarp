//! Entry points for the `cargo-fuzz` targets in `fuzz/`, run by hand. Not part of Runewarp's API.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use quinn::udp::RecvMeta;

use crate::RelayHostname;
use crate::quic_initial::{Header, InitialReader, parse_header};
use crate::relay::shared_socket::{Classifier, ClassifierLimits, RelayConnectionIds};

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
