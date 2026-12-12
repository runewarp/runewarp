use std::net::SocketAddr;
use std::time::{Duration, Instant};

use quinn::ConnectionIdGenerator as _;
use quinn::udp::RecvMeta;

use super::shared_socket::{
    Classifier, ClassifierLimits, DropReason, RELAY_CONNECTION_ID_LENGTH, RelayConnectionIds,
    SharedSocket, Verdict,
};
use crate::RelayHostname;
use crate::quic_initial::Version;
use crate::quic_initial::test_support::{
    ClientPacket, crypto_frame, open_server_initial, padded, quic_client_hello,
};

const RELAY: &str = "relay.example.test";
const VISITOR: &str = "app.example.test";
const CLIENT_SCID: [u8; 8] = [0x5c; 8];

fn source(port: u16) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 1], port))
}

fn meta(from: SocketAddr, datagram: &[u8]) -> RecvMeta {
    RecvMeta {
        addr: from,
        len: datagram.len(),
        stride: datagram.len(),
        ecn: None,
        dst_ip: None,
    }
}

fn classifier(ids: &RelayConnectionIds) -> Classifier {
    limited_classifier(ids, ClassifierLimits::default())
}

fn limited_classifier(ids: &RelayConnectionIds, limits: ClassifierLimits) -> Classifier {
    Classifier::new(
        ids.clone(),
        RelayHostname::try_from(RELAY).unwrap(),
        limits,
        crate::fuzzing::refusing_visitors(),
    )
}

fn classify(
    classifier: &mut Classifier,
    now: Instant,
    from: SocketAddr,
    datagram: &[u8],
) -> Verdict {
    classifier.classify(now, meta(from, datagram), datagram)
}

/// The Initial datagrams a client sends for `server_name`: one per CRYPTO piece of `pieces`,
/// each padded to a 1,200-byte datagram.
fn initials(version: Version, dcid: &[u8], server_name: &str, pieces: usize) -> Vec<Vec<u8>> {
    let hello = quic_client_hello(Some(server_name), &[b"h3"]);
    let piece = hello.len().div_ceil(pieces);
    hello
        .chunks(piece)
        .enumerate()
        .map(|(index, data)| {
            let frames = crypto_frame((index * piece) as u64, data);
            initial(version, dcid, index as u64, frames)
        })
        .collect()
}

fn initial(version: Version, dcid: &[u8], packet_number: u64, frames: Vec<u8>) -> Vec<u8> {
    let datagram = ClientPacket {
        version,
        original_dcid: dcid,
        dcid,
        scid: &CLIENT_SCID,
        packet_number,
        packet_number_length: 2,
        frames: padded(frames, 1160),
    }
    .initial();
    assert!(datagram.len() >= 1200, "{}", datagram.len());
    datagram
}

fn short_header(dcid: &[u8]) -> Vec<u8> {
    let mut datagram = vec![0x40];
    datagram.extend_from_slice(dcid);
    datagram.extend_from_slice(&[0xee; 40]);
    datagram
}

fn long_header(version: u32, type_bits: u8, dcid: &[u8]) -> Vec<u8> {
    let mut datagram = vec![0xc0 | (type_bits << 4)];
    datagram.extend_from_slice(&version.to_be_bytes());
    datagram.push(dcid.len() as u8);
    datagram.extend_from_slice(dcid);
    datagram.push(CLIENT_SCID.len() as u8);
    datagram.extend_from_slice(&CLIENT_SCID);
    datagram.resize(1200, 0);
    datagram
}

#[test]
fn issued_connection_ids_are_16_bytes_and_validate_under_their_key_only() {
    let ids = RelayConnectionIds::generate();
    let mut generator = ids.generator();
    let cid = generator.generate_cid();

    assert_eq!(cid.len(), RELAY_CONNECTION_ID_LENGTH);
    assert_eq!(generator.cid_len(), RELAY_CONNECTION_ID_LENGTH);
    assert!(generator.validate(&cid).is_ok());
    assert!(ids.issued(&cid));
    assert_ne!(generator.generate_cid(), cid);
    let other = RelayConnectionIds::generate();
    assert!(other.generator().validate(&cid).is_err());
    assert!(!other.issued(&cid));
    let mut forged = cid.to_vec();
    forged[15] ^= 0x01;
    assert!(!ids.issued(&forged));
    assert!(!ids.issued(&cid[..8]));
}

#[test]
fn step_1_drops_unsupported_versions() {
    let ids = RelayConnectionIds::generate();
    let mut classifier = classifier(&ids);
    let now = Instant::now();
    let relay_cid = ids.generator().generate_cid();

    for version in [0, 0xff00_001d, 0x0a0a_0a0a] {
        let datagram = long_header(version, 0, &relay_cid);
        assert_eq!(
            classify(&mut classifier, now, source(1), &datagram),
            Verdict::Drop(DropReason::UnsupportedVersion)
        );
    }
    assert_eq!(classifier.dropped(DropReason::UnsupportedVersion), 3);
}

#[test]
fn step_2_sends_relay_issued_connection_ids_to_quinn() {
    let ids = RelayConnectionIds::generate();
    let mut classifier = classifier(&ids);
    let now = Instant::now();
    let relay_cid = ids.generator().generate_cid();

    assert_eq!(
        classify(&mut classifier, now, source(1), &short_header(&relay_cid)),
        Verdict::Quinn
    );
    // A Handshake packet to the Relay's connection ID.
    assert_eq!(
        classify(
            &mut classifier,
            now,
            source(2),
            &long_header(1, 2, &relay_cid)
        ),
        Verdict::Quinn
    );
    // Quinn speaks v1 only, so it never sees another version, even to its own ID.
    assert_eq!(
        classify(
            &mut classifier,
            now,
            source(2),
            &long_header(0x6b33_43cf, 3, &relay_cid)
        ),
        Verdict::Drop(DropReason::UnsupportedVersion)
    );
}

#[test]
fn step_5_sends_a_relay_hostname_initial_to_quinn() {
    let ids = RelayConnectionIds::generate();
    let mut classifier = classifier(&ids);
    let dcid = [0x11; 8];
    let datagrams = initials(Version::V1, &dcid, RELAY, 1);

    assert_eq!(
        classify(&mut classifier, Instant::now(), source(1), &datagrams[0]),
        Verdict::Quinn
    );
}

#[test]
fn step_5_replays_a_split_relay_hostname_client_hello_once_in_order() {
    let ids = RelayConnectionIds::generate();
    let mut classifier = classifier(&ids);
    let now = Instant::now();
    let dcid = [0x12; 8];
    let datagrams = initials(Version::V1, &dcid, RELAY, 2);

    assert_eq!(
        classify(&mut classifier, now, source(1), &datagrams[0]),
        Verdict::Held
    );
    let Verdict::Replay(replayed) = classify(&mut classifier, now, source(1), &datagrams[1]) else {
        panic!("the second datagram completes the ClientHello");
    };

    let replayed: Vec<_> = replayed.into_iter().map(|held| held.datagram).collect();
    assert_eq!(replayed, datagrams);
}

#[test]
fn step_3_routes_a_tunnel_handshake_by_source_and_original_dcid() {
    let ids = RelayConnectionIds::generate();
    let mut classifier = classifier(&ids);
    let now = Instant::now();
    let dcid = [0x13; 8];
    let datagrams = initials(Version::V1, &dcid, RELAY, 1);
    assert_eq!(
        classify(&mut classifier, now, source(1), &datagrams[0]),
        Verdict::Quinn
    );

    // A retransmitted Initial and an ACK-only Initial reach Quinn without reassembly.
    assert_eq!(
        classify(&mut classifier, now, source(1), &datagrams[0]),
        Verdict::Quinn
    );
    let ack_only = initial(Version::V1, &dcid, 1, vec![0x02, 0x00, 0x00, 0x00, 0x00]);
    assert_eq!(
        classify(&mut classifier, now, source(1), &ack_only),
        Verdict::Quinn
    );
    // The route is per source: the same DCID from elsewhere is a fresh Initial.
    assert_eq!(
        classify(&mut classifier, now, source(2), &ack_only),
        Verdict::Held
    );
    // The route expires with the handshake timeout.
    let later = now + crate::quic::HANDSHAKE_TIMEOUT + Duration::from_millis(1);
    assert_eq!(
        classify(&mut classifier, later, source(1), &long_header(1, 2, &dcid)),
        Verdict::Drop(DropReason::Unroutable)
    );
}

#[test]
fn step_5_drops_and_counts_visitor_initials() {
    let ids = RelayConnectionIds::generate();
    let mut classifier = classifier(&ids);
    let now = Instant::now();

    for version in [Version::V1, Version::V2] {
        let datagrams = initials(version, &[0x14; 8], VISITOR, 2);
        assert_eq!(
            classify(&mut classifier, now, source(1), &datagrams[0]),
            Verdict::Held
        );
        assert_eq!(
            classify(&mut classifier, now, source(1), &datagrams[1]),
            Verdict::Drop(DropReason::UnauthorizedHostname)
        );
    }

    // Both datagrams of each Visitor's ClientHello are dropped.
    assert_eq!(classifier.dropped(DropReason::UnauthorizedHostname), 4);
}

#[test]
fn step_5_never_sends_a_v2_initial_to_quinn() {
    let ids = RelayConnectionIds::generate();
    let mut classifier = classifier(&ids);
    let datagrams = initials(Version::V2, &[0x15; 8], RELAY, 1);

    assert_eq!(
        classify(&mut classifier, Instant::now(), source(1), &datagrams[0]),
        Verdict::Drop(DropReason::UnsupportedVersion)
    );
}

#[test]
fn drops_initials_under_1200_bytes() {
    let ids = RelayConnectionIds::generate();
    let mut classifier = classifier(&ids);
    let hello = quic_client_hello(Some(VISITOR), &[b"h3"]);
    let small = ClientPacket {
        version: Version::V1,
        original_dcid: &[0x16; 8],
        dcid: &[0x16; 8],
        scid: &CLIENT_SCID,
        packet_number: 0,
        packet_number_length: 1,
        frames: crypto_frame(0, &hello[..200]),
    }
    .initial();
    assert!(small.len() < 1200);

    assert_eq!(
        classify(&mut classifier, Instant::now(), source(1), &small),
        Verdict::Drop(DropReason::UndersizedInitial)
    );
    assert_eq!(classifier.dropped(DropReason::UndersizedInitial), 1);
}

#[test]
fn drops_standalone_zero_rtt() {
    let ids = RelayConnectionIds::generate();
    let mut classifier = classifier(&ids);
    let zero_rtt = long_header(1, 1, &[0x17; 8]);

    assert_eq!(
        classify(&mut classifier, Instant::now(), source(1), &zero_rtt),
        Verdict::Drop(DropReason::ZeroRtt)
    );
}

#[test]
fn step_6_drops_everything_else() {
    let ids = RelayConnectionIds::generate();
    let mut classifier = classifier(&ids);
    let now = Instant::now();

    for datagram in [
        short_header(&[0x18; 16]),
        short_header(&[0x18; 4]),
        long_header(1, 2, &[0x18; 8]),
        long_header(1, 3, &[0x18; 8]),
    ] {
        assert_eq!(
            classify(&mut classifier, now, source(1), &datagram),
            Verdict::Drop(DropReason::Unroutable)
        );
    }
    assert_eq!(
        classify(&mut classifier, now, source(1), &[]),
        Verdict::Drop(DropReason::Malformed)
    );
}

#[test]
fn drops_initials_that_do_not_decrypt_or_lack_sni() {
    let ids = RelayConnectionIds::generate();
    let mut classifier = classifier(&ids);
    let now = Instant::now();
    let mut corrupt = initials(Version::V1, &[0x19; 8], VISITOR, 1).remove(0);
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0x01;
    let hello = quic_client_hello(None, &[b"h3"]);
    let no_sni = initial(Version::V1, &[0x1a; 8], 0, crypto_frame(0, &hello));

    assert_eq!(
        classify(&mut classifier, now, source(1), &corrupt),
        Verdict::Drop(DropReason::Undecryptable)
    );
    assert_eq!(
        classify(&mut classifier, now, source(1), &no_sni),
        Verdict::Drop(DropReason::InvalidClientHello)
    );
}

#[test]
fn bounds_reassembly_per_flow_by_datagrams_bytes_and_age() {
    let ids = RelayConnectionIds::generate();
    let mut classifier = classifier(&ids);
    let now = Instant::now();
    let hello = quic_client_hello(Some(VISITOR), &[b"h3"]);
    let first = |dcid: &[u8]| initial(Version::V1, dcid, 0, crypto_frame(0, &hello[..100]));

    // Four datagrams that never complete the ClientHello, then a fifth.
    let dcid = [0x21; 8];
    for _ in 0..4 {
        assert_eq!(
            classify(&mut classifier, now, source(1), &first(&dcid)),
            Verdict::Held
        );
    }
    assert_eq!(
        classify(&mut classifier, now, source(1), &first(&dcid)),
        Verdict::Drop(DropReason::ReassemblyLimit)
    );
    assert_eq!(classifier.dropped(DropReason::ReassemblyLimit), 5);

    // 16 KiB of buffered datagrams.
    let dcid = [0x22; 8];
    let large = |packet_number| {
        initial(
            Version::V1,
            &dcid,
            packet_number,
            padded(crypto_frame(0, &hello[..100]), 6000),
        )
    };
    assert_eq!(
        classify(&mut classifier, now, source(1), &large(0)),
        Verdict::Held
    );
    assert_eq!(
        classify(&mut classifier, now, source(1), &large(1)),
        Verdict::Held
    );
    assert_eq!(
        classify(&mut classifier, now, source(1), &large(2)),
        Verdict::Drop(DropReason::ReassemblyLimit)
    );

    // One second.
    let dcid = [0x23; 8];
    assert_eq!(
        classify(&mut classifier, now, source(1), &first(&dcid)),
        Verdict::Held
    );
    let later = now + Duration::from_millis(1001);
    let rest = initial(Version::V1, &dcid, 1, crypto_frame(100, &hello[100..]));
    // The rest alone lacks the ClientHello's start, so it waits again.
    assert_eq!(
        classify(&mut classifier, later, source(1), &rest),
        Verdict::Held
    );
    assert_eq!(classifier.dropped(DropReason::ReassemblyExpired), 1);
}

#[test]
fn expiring_a_finished_flow_leaves_younger_flows_alone() {
    let ids = RelayConnectionIds::generate();
    let mut classifier = classifier(&ids);
    let now = Instant::now();
    let finished = initials(Version::V1, &[0x24; 8], RELAY, 2);
    let younger = initials(Version::V1, &[0x25; 8], VISITOR, 2);

    assert_eq!(
        classify(&mut classifier, now, source(1), &finished[0]),
        Verdict::Held
    );
    assert!(matches!(
        classify(&mut classifier, now, source(1), &finished[1]),
        Verdict::Replay(_)
    ));
    let started = now + Duration::from_millis(990);
    assert_eq!(
        classify(&mut classifier, started, source(2), &younger[0]),
        Verdict::Held
    );

    // The finished flow is over a second old; the younger one is 20 ms old.
    let later = now + Duration::from_millis(1010);
    assert_eq!(
        classify(&mut classifier, later, source(2), &younger[1]),
        Verdict::Drop(DropReason::UnauthorizedHostname)
    );
    assert_eq!(classifier.dropped(DropReason::ReassemblyExpired), 0);
}

#[test]
fn charges_buffered_crypto_data_to_the_reassembly_byte_cap() {
    let ids = RelayConnectionIds::generate();
    let mut classifier = limited_classifier(
        &ids,
        ClassifierLimits {
            max_reassemblies: 16,
            max_reassembly_bytes: 20 * 1024,
            max_tunnel_routes: 16,
        },
    );
    let now = Instant::now();
    // 8 bytes at the end of the 16 KiB CRYPTO bound make the reader buffer all 16 KiB.
    let far = |dcid: &[u8]| initial(Version::V1, dcid, 0, crypto_frame(16 * 1024 - 8, &[0; 8]));

    assert_eq!(
        classify(&mut classifier, now, source(1), &far(&[0x26; 8])),
        Verdict::Held
    );
    assert_eq!(
        classify(&mut classifier, now, source(1), &far(&[0x27; 8])),
        Verdict::Held
    );

    // Two flows of about 17 KiB each do not fit in 20 KiB.
    assert_eq!(classifier.dropped(DropReason::ReassemblyLimit), 1);
}

#[test]
fn finished_flows_do_not_pile_up_outside_the_entry_cap() {
    let ids = RelayConnectionIds::generate();
    let mut classifier = limited_classifier(
        &ids,
        ClassifierLimits {
            max_reassemblies: 2,
            max_reassembly_bytes: 64 * 1024,
            max_tunnel_routes: 16,
        },
    );
    let now = Instant::now();
    let hello = initials(Version::V1, &[0x28; 8], VISITOR, 2);

    for port in 0..20 {
        assert_eq!(
            classify(&mut classifier, now, source(port), &hello[0]),
            Verdict::Held
        );
        assert_eq!(
            classify(&mut classifier, now, source(port), &hello[1]),
            Verdict::Drop(DropReason::UnauthorizedHostname)
        );
    }

    assert!(classifier.tracked_reassemblies() <= 4);
}

#[test]
fn bounds_reassembly_across_flows_by_evicting_the_oldest() {
    let ids = RelayConnectionIds::generate();
    let mut classifier = limited_classifier(
        &ids,
        ClassifierLimits {
            max_reassemblies: 2,
            max_reassembly_bytes: 64 * 1024,
            max_tunnel_routes: 16,
        },
    );
    let now = Instant::now();
    let flows: Vec<_> = (0..3_u8)
        .map(|flow| initials(Version::V1, &[0x30 + flow; 8], VISITOR, 2))
        .collect();

    for flow in &flows {
        assert_eq!(
            classify(&mut classifier, now, source(1), &flow[0]),
            Verdict::Held
        );
    }
    assert_eq!(classifier.dropped(DropReason::ReassemblyLimit), 1);

    // The newer two flows still complete; the oldest lost its first datagram.
    for flow in &flows[1..] {
        assert_eq!(
            classify(&mut classifier, now, source(1), &flow[1]),
            Verdict::Drop(DropReason::UnauthorizedHostname)
        );
    }
    assert_eq!(
        classify(&mut classifier, now, source(1), &flows[0][1]),
        Verdict::Held
    );
}

#[test]
fn bounds_reassembly_across_flows_by_bytes() {
    let ids = RelayConnectionIds::generate();
    let mut classifier = limited_classifier(
        &ids,
        ClassifierLimits {
            max_reassemblies: 16,
            max_reassembly_bytes: 4500,
            max_tunnel_routes: 16,
        },
    );
    let now = Instant::now();
    let flows: Vec<_> = (0..3_u8)
        .map(|flow| initials(Version::V1, &[0x40 + flow; 8], VISITOR, 2))
        .collect();

    for flow in &flows {
        assert_eq!(
            classify(&mut classifier, now, source(1), &flow[0]),
            Verdict::Held
        );
    }

    // About 1,900 bytes each, a datagram and half a ClientHello: the third flow pushed out the
    // first.
    assert_eq!(classifier.dropped(DropReason::ReassemblyLimit), 1);
}

#[test]
fn bounds_tunnel_routes_by_evicting_the_oldest() {
    let ids = RelayConnectionIds::generate();
    let mut classifier = limited_classifier(
        &ids,
        ClassifierLimits {
            max_tunnel_routes: 1,
            ..ClassifierLimits::default()
        },
    );
    let now = Instant::now();
    let first = initials(Version::V1, &[0x51; 8], RELAY, 1).remove(0);
    let second = initials(Version::V1, &[0x52; 8], RELAY, 1).remove(0);

    assert_eq!(
        classify(&mut classifier, now, source(1), &first),
        Verdict::Quinn
    );
    assert_eq!(
        classify(&mut classifier, now, source(1), &second),
        Verdict::Quinn
    );

    assert_eq!(
        classify(
            &mut classifier,
            now,
            source(1),
            &long_header(1, 2, &[0x51; 8])
        ),
        Verdict::Drop(DropReason::Unroutable)
    );
    assert_eq!(
        classify(
            &mut classifier,
            now,
            source(1),
            &long_header(1, 2, &[0x52; 8])
        ),
        Verdict::Quinn
    );
}

/// An inner socket that returns scripted reads: each read is a list of `(bytes, metadata)`
/// buffers, where one buffer may hold a GRO batch.
#[derive(Debug, Default)]
struct ScriptedSocket {
    reads: std::sync::Mutex<std::collections::VecDeque<ScriptedRead>>,
}

type ScriptedRead = Vec<(Vec<u8>, RecvMeta)>;

#[derive(Debug)]
struct ReadyPoller;

impl quinn::UdpPoller for ReadyPoller {
    fn poll_writable(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl quinn::AsyncUdpSocket for ScriptedSocket {
    fn create_io_poller(self: std::sync::Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(ReadyPoller)
    }

    fn try_send(&self, _transmit: &quinn::udp::Transmit<'_>) -> std::io::Result<()> {
        Ok(())
    }

    fn poll_recv(
        &self,
        _cx: &mut std::task::Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let Some(read) = self.reads.lock().unwrap().pop_front() else {
            return std::task::Poll::Pending;
        };
        for (index, (bytes, received)) in read.iter().enumerate() {
            bufs[index][..bytes.len()].copy_from_slice(bytes);
            meta[index] = *received;
        }
        std::task::Poll::Ready(Ok(read.len()))
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(SocketAddr::from(([0, 0, 0, 0], 443)))
    }
}

fn scripted_shared_socket(
    ids: &RelayConnectionIds,
    reads: Vec<Vec<(Vec<u8>, RecvMeta)>>,
) -> SharedSocket {
    let inner = ScriptedSocket {
        reads: std::sync::Mutex::new(reads.into()),
    };
    SharedSocket::new(std::sync::Arc::new(inner), classifier(ids))
}

/// One poll of `socket` with Quinn's buffers: the buffers it returned, with their metadata.
fn poll_once(socket: &SharedSocket) -> Option<Vec<(Vec<u8>, RecvMeta)>> {
    use quinn::AsyncUdpSocket as _;

    let mut storage = vec![vec![0_u8; 64 * 1024]; 4];
    let mut bufs: Vec<_> = storage
        .iter_mut()
        .map(|buf| std::io::IoSliceMut::new(buf))
        .collect();
    let mut meta = [RecvMeta::default(); 4];
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match socket.poll_recv(&mut cx, &mut bufs, &mut meta) {
        std::task::Poll::Ready(Ok(count)) => Some(
            (0..count)
                .map(|index| (bufs[index][..meta[index].len].to_vec(), meta[index]))
                .collect(),
        ),
        std::task::Poll::Ready(Err(error)) => panic!("{error}"),
        std::task::Poll::Pending => None,
    }
}

fn tunnel_segment(ids: &RelayConnectionIds, length: usize, fill: u8) -> Vec<u8> {
    let mut segment = short_header(&ids.generator().generate_cid());
    segment.resize(length, fill);
    segment
}

#[test]
fn shared_socket_splits_gro_batches_and_keeps_only_quinn_datagrams() {
    let ids = RelayConnectionIds::generate();
    let local = std::net::IpAddr::from([198, 51, 100, 7]);
    let batch_meta = |len: usize, stride: usize| RecvMeta {
        addr: source(1),
        len,
        stride,
        ecn: Some(quinn::udp::EcnCodepoint::Ect0),
        dst_ip: Some(local),
    };
    let a = tunnel_segment(&ids, 1200, 0xa1);
    let visitor = short_header(&[0xbb; 16]);
    let mut b = visitor.clone();
    b.resize(1200, 0xb1);
    let c = tunnel_segment(&ids, 1200, 0xc1);
    let d = tunnel_segment(&ids, 500, 0xd1);
    let gro = [a.clone(), b.clone(), c.clone(), d.clone()].concat();
    let dropped_only = [b.clone(), b.clone()].concat();
    let single = tunnel_segment(&ids, 900, 0xe1);
    let socket = scripted_shared_socket(
        &ids,
        vec![vec![
            (gro.clone(), batch_meta(gro.len(), 1200)),
            (dropped_only.clone(), batch_meta(dropped_only.len(), 1200)),
            (single.clone(), batch_meta(single.len(), single.len())),
        ]],
    );

    let received = poll_once(&socket).expect("Quinn's datagrams");

    assert_eq!(received.len(), 2);
    let (bytes, meta) = &received[0];
    assert_eq!(bytes, &[a, c, d].concat());
    assert_eq!(meta.stride, 1200);
    assert_eq!(meta.dst_ip, Some(local));
    assert_eq!(meta.ecn, Some(quinn::udp::EcnCodepoint::Ect0));
    assert_eq!(meta.addr, source(1));
    let (bytes, meta) = &received[1];
    assert_eq!(bytes, &single);
    assert_eq!(meta.stride, single.len());
    assert_eq!(socket.dropped(DropReason::Unroutable), 3);
}

#[test]
fn shared_socket_replays_a_split_tunnel_client_hello_before_reading_on() {
    let ids = RelayConnectionIds::generate();
    let datagrams = initials(Version::V1, &[0x61; 8], RELAY, 2);
    let later = tunnel_segment(&ids, 100, 0x77);
    let socket = scripted_shared_socket(
        &ids,
        vec![
            vec![(datagrams[0].clone(), meta(source(1), &datagrams[0]))],
            vec![(datagrams[1].clone(), meta(source(1), &datagrams[1]))],
            vec![(later.clone(), meta(source(2), &later))],
        ],
    );

    let replayed = poll_once(&socket).expect("the replayed ClientHello");
    let next = poll_once(&socket).expect("the next datagram");

    let replayed: Vec<_> = replayed
        .into_iter()
        .map(|(bytes, meta)| {
            assert_eq!(meta.addr, source(1));
            assert_eq!(meta.stride, bytes.len());
            bytes
        })
        .collect();
    assert_eq!(replayed, datagrams);
    assert_eq!(next[0].0, later);
    assert!(poll_once(&socket).is_none());
}

#[test]
fn shared_socket_yields_after_repeated_reads_with_nothing_for_quinn() {
    let ids = RelayConnectionIds::generate();
    let junk = short_header(&[0x99; 16]);
    let reads = (0..10)
        .map(|_| vec![(junk.clone(), meta(source(1), &junk))])
        .collect();
    let socket = scripted_shared_socket(&ids, reads);

    assert!(poll_once(&socket).is_none());

    assert!(
        socket.dropped(DropReason::Unroutable) < 10,
        "the poll gave up early"
    );
}

#[tokio::test]
async fn shared_socket_passes_the_local_destination_ip_and_ecn_through() {
    use quinn::AsyncUdpSocket as _;

    let ids = RelayConnectionIds::generate();
    let wildcard = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let port = wildcard.local_addr().unwrap().port();
    let inner = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, wildcard).unwrap();
    let socket = SharedSocket::new(inner, classifier(&ids));
    let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let sender_state = quinn::udp::UdpSocketState::new((&sender).into()).unwrap();
    let datagram = tunnel_segment(&ids, 1200, 0x42);
    sender_state
        .send(
            (&sender).into(),
            &quinn::udp::Transmit {
                destination: SocketAddr::from(([127, 0, 0, 1], port)),
                ecn: Some(quinn::udp::EcnCodepoint::Ect0),
                contents: &datagram,
                segment_size: None,
                src_ip: None,
            },
        )
        .unwrap();

    let (bytes, meta) = tokio::time::timeout(Duration::from_secs(5), async {
        let mut storage = vec![0_u8; 64 * 1024];
        let mut meta = [RecvMeta::default()];
        std::future::poll_fn(|cx| {
            let mut bufs = [std::io::IoSliceMut::new(&mut storage)];
            socket.poll_recv(cx, &mut bufs, &mut meta)
        })
        .await
        .unwrap();
        (storage[..meta[0].len].to_vec(), meta[0])
    })
    .await
    .expect("the datagram arrives");

    assert_eq!(bytes, datagram);
    assert_eq!(meta.dst_ip, Some(std::net::IpAddr::from([127, 0, 0, 1])));
    assert_eq!(meta.ecn, Some(quinn::udp::EcnCodepoint::Ect0));
}

/// Linux coalesces a GSO send into one GRO read, which the demux must split by stride.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn shared_socket_splits_a_real_gro_batch() {
    use quinn::AsyncUdpSocket as _;

    let ids = RelayConnectionIds::generate();
    let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = receiver.local_addr().unwrap();
    let inner = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, receiver).unwrap();
    let socket = SharedSocket::new(inner, classifier(&ids));
    assert!(socket.max_receive_segments() > 1, "GRO is on");
    let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let sender_state = quinn::udp::UdpSocketState::new((&sender).into()).unwrap();
    assert!(sender_state.max_gso_segments() > 1, "GSO is on");
    let first = tunnel_segment(&ids, 1200, 0x01);
    let mut visitor = short_header(&[0x99; 16]);
    visitor.resize(1200, 0x02);
    let second = tunnel_segment(&ids, 1200, 0x03);
    let contents = [first.clone(), visitor, second.clone()].concat();
    sender_state
        .send(
            (&sender).into(),
            &quinn::udp::Transmit {
                destination: address,
                ecn: None,
                contents: &contents,
                segment_size: Some(1200),
                src_ip: None,
            },
        )
        .unwrap();

    let mut received = Vec::new();
    let mut batches = 0;
    tokio::time::timeout(Duration::from_secs(5), async {
        while received.len() < 2 {
            let mut storage = vec![0_u8; 64 * 1024];
            let mut meta = [RecvMeta::default()];
            std::future::poll_fn(|cx| {
                let mut bufs = [std::io::IoSliceMut::new(&mut storage)];
                socket.poll_recv(cx, &mut bufs, &mut meta)
            })
            .await
            .unwrap();
            batches += 1;
            // Split the way Quinn does.
            received.extend(
                storage[..meta[0].len]
                    .chunks(meta[0].stride)
                    .map(<[u8]>::to_vec),
            );
        }
    })
    .await
    .expect("both Tunnel datagrams arrive");

    assert_eq!(received, [first, second]);
    assert_eq!(batches, 1, "the kernel delivered one GRO batch");
    assert_eq!(socket.dropped(DropReason::Unroutable), 1);
}

struct TunnelPeers {
    relay_config: quinn::ServerConfig,
    endpoint_config: quinn::ClientConfig,
}

fn tunnel_peers() -> TunnelPeers {
    use crate::tls_material::{certificate_chain_from_pem, private_key_from_pem};
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

    let relay = rcgen::generate_simple_self_signed(vec![RELAY.to_owned()]).unwrap();
    let relay_certificate = CertificateDer::from(relay.cert);
    let relay_key = PrivatePkcs8KeyDer::from(relay.signing_key.serialize_der()).into();
    let endpoint = crate::generate_endpoint_identity().unwrap();
    let relay_config = crate::tunnel::test_support::test_relay_tunnel_config(
        vec![relay_certificate.clone()],
        relay_key,
        std::slice::from_ref(&endpoint.endpoint_identity),
    )
    .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(relay_certificate).unwrap();
    let endpoint_config = crate::make_endpoint_tunnel_h3_config(
        roots,
        certificate_chain_from_pem(endpoint.certificate_pem.as_bytes()).unwrap(),
        private_key_from_pem(endpoint.private_key_pem.as_bytes()).unwrap(),
    )
    .unwrap();
    TunnelPeers {
        relay_config,
        endpoint_config,
    }
}

/// Completes a Tunnel handshake with `relay` at `address`, returning the Relay's connection.
async fn tunnel_handshake(
    relay: &quinn::Endpoint,
    address: SocketAddr,
    endpoint_config: quinn::ClientConfig,
) -> quinn::Connection {
    let client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let connecting = client
        .connect_with(endpoint_config, address, RELAY)
        .unwrap();
    let accept = async { relay.accept().await.expect("an Incoming").await };
    let (relay_side, endpoint_side) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(accept, connecting)
    })
    .await
    .expect("the handshake finishes");
    let endpoint_side = endpoint_side.expect("the Endpoint connects");
    let relay_side = relay_side.expect("the Relay accepts");
    // Both ends exchange 1-RTT data over the Relay-issued connection IDs.
    let mut send = endpoint_side.open_uni().await.unwrap();
    send.write_all(b"tunnel").await.unwrap();
    send.finish().unwrap();
    let mut recv = relay_side.accept_uni().await.unwrap();
    assert_eq!(recv.read_to_end(64).await.unwrap(), b"tunnel");
    relay_side
}

#[tokio::test]
async fn a_tunnel_connection_works_over_a_shared_wildcard_socket_and_visitors_get_only_the_close() {
    let ids = RelayConnectionIds::generate();
    let peers = tunnel_peers();
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    let (relay, shared) = super::shared_socket::shared_tunnel_endpoint(
        socket,
        &ids,
        &RelayHostname::try_from(RELAY).unwrap(),
        &crate::fuzzing::refusing_visitors().associations,
        peers.relay_config,
    )
    .unwrap();
    let address = SocketAddr::from(([127, 0, 0, 1], port));

    tunnel_handshake(&relay, address, peers.endpoint_config).await;

    // A Visitor's Initials, an unknown version, an unknown short header and a stray Handshake.
    let visitor = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut sent = initials(Version::V1, &[0x71; 8], VISITOR, 2);
    sent.extend(initials(Version::V2, &[0x72; 8], VISITOR, 2));
    sent.push(long_header(0x0a0a_0a0a, 0, &[0x73; 8]));
    sent.push(short_header(&[0x74; 16]));
    sent.push(long_header(1, 2, &[0x75; 8]));
    for datagram in &sent {
        visitor.send_to(datagram, address).await.unwrap();
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while shared.dropped(DropReason::UnauthorizedHostname) < 4
            || shared.dropped(DropReason::Unroutable) < 2
            || shared.dropped(DropReason::UnsupportedVersion) < 1
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the demux drops every Visitor datagram: {shared:?}"));
    // Each refused ClientHello gets one close, in its own version. Nothing else is answered.
    let mut reply = [0_u8; 1500];
    for (version, dcid) in [(Version::V1, [0x71; 8]), (Version::V2, [0x72; 8])] {
        let length = tokio::time::timeout(Duration::from_secs(5), visitor.recv(&mut reply))
            .await
            .expect("the refused Visitor hears at once")
            .unwrap();
        let (scid, frames) = open_server_initial(version, &dcid, &reply[..length]);
        assert_eq!(scid, CLIENT_SCID);
        assert_eq!(&frames[..3], &[0x1c, 0x41, 0x70]);
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(300), visitor.recv(&mut reply))
            .await
            .is_err(),
        "the Relay sent a Visitor another packet"
    );
}

#[tokio::test]
async fn a_tunnel_only_socket_keeps_direct_quinn_ownership() {
    let ids = RelayConnectionIds::generate();
    let peers = tunnel_peers();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let relay = super::shared_socket::tunnel_endpoint(
        socket,
        super::shared_socket::SocketRole::TunnelOnly,
        &ids,
        &RelayHostname::try_from(RELAY).unwrap(),
        &crate::fuzzing::refusing_visitors().associations,
        peers.relay_config,
    )
    .unwrap();

    tunnel_handshake(&relay, address, peers.endpoint_config).await;
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(256))]

    #[test]
    fn arbitrary_datagram_sequences_never_panic(
        datagrams in proptest::collection::vec(proptest::collection::vec(proptest::prelude::any::<u8>(), 0..1500), 1..8),
    ) {
        let ids = RelayConnectionIds::generate();
        let mut classifier = classifier(&ids);
        let now = Instant::now();
        for (index, datagram) in datagrams.iter().enumerate() {
            let _ = classify(&mut classifier, now, source(index as u16 % 2), datagram);
        }
    }

    #[test]
    fn mutated_relay_and_visitor_initials_never_panic(
        mutations in proptest::collection::vec((0usize..1200, proptest::prelude::any::<u8>()), 1..6),
        relay in proptest::prelude::any::<bool>(),
        v2 in proptest::prelude::any::<bool>(),
    ) {
        let ids = RelayConnectionIds::generate();
        let mut classifier = classifier(&ids);
        let version = if v2 { Version::V2 } else { Version::V1 };
        let name = if relay { RELAY } else { VISITOR };
        let mut datagrams = initials(version, &[0x81; 8], name, 2);
        for (index, value) in &mutations {
            datagrams[index % 2][*index] = *value;
        }
        let now = Instant::now();
        for datagram in &datagrams {
            let _ = classify(&mut classifier, now, source(1), datagram);
        }
    }
}
