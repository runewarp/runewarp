use proptest::prelude::*;

use super::test_support::{
    ClientPacket, RFC_ORIGINAL_DCID, client_keys, crypto_frame, padded, quic_client_hello,
    rfc9001_client_initial, rfc9369_client_initial,
};
use super::{
    Header, InitialError, InitialReader, PacketType, Version, decode_packet_number, initial_close,
    parse_header,
};

const SCID: [u8; 4] = [0xc1, 0xc2, 0xc3, 0xc4];
const DCID: [u8; 8] = [0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7];

fn reader_for(datagram: &[u8]) -> InitialReader {
    match parse_header(datagram).expect("header") {
        Header::Long(header) => InitialReader::new(&header).expect("an Initial header"),
        Header::Short => panic!("expected a long header"),
    }
}

fn packet(packet_number: u64, frames: Vec<u8>) -> ClientPacket<'static> {
    ClientPacket {
        version: Version::V1,
        original_dcid: &DCID,
        dcid: &DCID,
        scid: &SCID,
        packet_number,
        packet_number_length: 4,
        frames,
    }
}

#[test]
fn reads_the_rfc_9001_v1_client_initial() {
    let datagram = rfc9001_client_initial();

    let Header::Long(header) = parse_header(&datagram).unwrap() else {
        panic!("long header");
    };
    assert_eq!(header.version, Version::V1);
    assert_eq!(header.packet_type, PacketType::Initial);
    assert_eq!(header.dcid, RFC_ORIGINAL_DCID);
    assert!(header.scid.is_empty());

    let mut reader = InitialReader::new(&header).unwrap();
    let hello = reader
        .read(&datagram)
        .unwrap()
        .expect("complete ClientHello");
    assert_eq!(hello.public_hostname().as_str(), "example.com");
    assert!(hello.offers_alpn_protocol(b"alpn"));
    assert_eq!(reader.largest_packet_number(), Some(2));
}

#[test]
fn reads_the_rfc_9369_v2_client_initial() {
    let datagram = rfc9369_client_initial();

    let Header::Long(header) = parse_header(&datagram).unwrap() else {
        panic!("long header");
    };
    assert_eq!(header.version, Version::V2);
    assert_eq!(header.packet_type, PacketType::Initial);

    let hello = InitialReader::new(&header)
        .unwrap()
        .read(&datagram)
        .unwrap()
        .expect("complete ClientHello");
    assert_eq!(hello.public_hostname().as_str(), "example.com");
}

#[test]
fn parses_short_headers_and_rejects_unsupported_versions() {
    assert!(matches!(parse_header(&[0x40, 1, 2, 3]), Ok(Header::Short)));
    let mut draft = rfc9001_client_initial();
    draft[1..5].copy_from_slice(&0xff00_001d_u32.to_be_bytes());
    assert!(matches!(
        parse_header(&draft),
        Err(super::HeaderError::UnsupportedVersion)
    ));
    let mut negotiation = rfc9001_client_initial();
    negotiation[1..5].copy_from_slice(&0_u32.to_be_bytes());
    assert!(matches!(
        parse_header(&negotiation),
        Err(super::HeaderError::UnsupportedVersion)
    ));
    assert!(matches!(
        parse_header(&[]),
        Err(super::HeaderError::Malformed)
    ));
    assert!(matches!(
        parse_header(&[0xc0, 0, 0, 0, 1, 20]),
        Err(super::HeaderError::Malformed)
    ));
}

#[test]
fn reconstructs_truncated_packet_numbers() {
    // RFC 9000 Appendix A.3.
    assert_eq!(
        decode_packet_number(Some(0xa82f_30ea), 0x9b32, 16),
        0xa82f_9b32
    );
    assert_eq!(decode_packet_number(None, 2, 32), 2);
    assert_eq!(decode_packet_number(Some(0xff), 0x00, 8), 0x100);
    assert_eq!(decode_packet_number(Some(0x100), 0xfe, 8), 0xfe);
}

#[test]
fn decrypts_a_later_initial_with_a_truncated_packet_number() {
    let hello = quic_client_hello(Some("app.example.test"), &[b"h3"]);
    let (first, second) = hello.split_at(200);
    let mut first_packet = packet(300, padded(crypto_frame(0, first), 1162));
    first_packet.packet_number_length = 2;
    let mut second_packet = packet(301, padded(crypto_frame(200, second), 1162));
    // 301 = 0x12d, sent as the single byte 0x2d.
    second_packet.packet_number_length = 1;
    let first = first_packet.initial();
    let second = second_packet.initial();

    let mut reader = reader_for(&first);
    assert!(reader.read(&first).unwrap().is_none());
    let parsed = reader.read(&second).unwrap().expect("complete ClientHello");

    assert_eq!(parsed.public_hostname().as_str(), "app.example.test");
    assert_eq!(reader.largest_packet_number(), Some(301));
}

#[test]
fn reads_coalesced_initial_and_zero_rtt_packets() {
    let hello = quic_client_hello(Some("app.example.test"), &[b"h3"]);
    let (first, second) = hello.split_at(100);
    let mut datagram = packet(0, crypto_frame(0, first)).initial();
    datagram.extend(packet(1, crypto_frame(100, second)).initial());
    datagram.extend(packet(0, vec![0x01; 40]).zero_rtt());

    let parsed = reader_for(&datagram)
        .read(&datagram)
        .unwrap()
        .expect("complete ClientHello");

    assert_eq!(parsed.public_hostname().as_str(), "app.example.test");
}

#[test]
fn reassembles_out_of_order_and_duplicate_crypto_ranges() {
    let hello = quic_client_hello(Some("app.example.test"), &[b"h3"]);
    let tail = packet(0, crypto_frame(150, &hello[150..])).initial();
    let mut overlapping = crypto_frame(100, &hello[100..160]);
    overlapping.extend(crypto_frame(100, &hello[100..160]));
    let overlap = packet(1, overlapping).initial();
    let head = packet(2, crypto_frame(0, &hello[..120])).initial();

    let mut reader = reader_for(&tail);
    assert!(reader.read(&tail).unwrap().is_none());
    assert!(reader.read(&overlap).unwrap().is_none());
    let parsed = reader.read(&head).unwrap().expect("complete ClientHello");

    assert_eq!(parsed.public_hostname().as_str(), "app.example.test");
}

#[test]
fn reads_a_client_hello_split_across_datagrams() {
    let hello = quic_client_hello(Some("app.example.test"), &[b"h3"]);
    let middle = hello.len() / 2;
    let first = packet(0, padded(crypto_frame(0, &hello[..middle]), 1162)).initial();
    let second = packet(
        1,
        padded(crypto_frame(middle as u64, &hello[middle..]), 1162),
    )
    .initial();

    let mut reader = reader_for(&first);
    assert!(reader.read(&first).unwrap().is_none());
    let parsed = reader.read(&second).unwrap().expect("complete ClientHello");

    assert_eq!(parsed.public_hostname().as_str(), "app.example.test");
}

#[test]
fn bounds_crypto_data_at_16_kib() {
    let beyond = packet(0, crypto_frame(16 * 1024 - 4, &[0; 8])).initial();
    assert!(matches!(
        reader_for(&beyond).read(&beyond),
        Err(InitialError::CryptoTooLong)
    ));

    // A ClientHello header that announces more than the bound fails as soon as it arrives.
    let oversized = packet(0, crypto_frame(0, &[0x01, 0x00, 0x40, 0x00])).initial();
    assert!(matches!(
        reader_for(&oversized).read(&oversized),
        Err(InitialError::CryptoTooLong)
    ));
}

#[test]
fn reports_a_client_hello_without_sni() {
    let hello = quic_client_hello(None, &[b"h3"]);
    let datagram = packet(0, padded(crypto_frame(0, &hello), 1162)).initial();

    assert!(matches!(
        reader_for(&datagram).read(&datagram),
        Err(InitialError::InvalidClientHello)
    ));
}

#[test]
fn rejects_frames_an_initial_may_not_carry() {
    // STREAM frames belong to 1-RTT and 0-RTT packets only.
    let datagram = packet(0, vec![0x08, 0x00, 0x01, 0xaa]).initial();

    assert!(matches!(
        reader_for(&datagram).read(&datagram),
        Err(InitialError::Malformed)
    ));
}

#[test]
fn rejects_a_datagram_that_does_not_decrypt() {
    let mut datagram = rfc9001_client_initial();
    let last = datagram.len() - 1;
    datagram[last] ^= 0x01;

    assert!(matches!(
        reader_for(&datagram).read(&datagram),
        Err(InitialError::Undecryptable)
    ));
}

#[test]
fn a_datagram_that_fails_part_way_changes_nothing() {
    let hello = quic_client_hello(Some("app.example.test"), &[b"h3"]);
    let (first, second) = hello.split_at(100);
    let rest = packet(3, crypto_frame(100, second)).initial();

    // Valid CRYPTO data followed by a frame an Initial may not carry.
    let mut frames = crypto_frame(0, first);
    frames.extend([0x08, 0x00, 0x01, 0xaa]);
    let malformed = packet(0, frames).initial();
    let mut reader = reader_for(&malformed);
    assert!(matches!(
        reader.read(&malformed),
        Err(InitialError::Malformed)
    ));
    assert_eq!(reader.largest_packet_number(), None);
    assert!(reader.read(&rest).unwrap().is_none());

    // A valid Initial coalesced with one that does not decrypt.
    let mut coalesced = packet(1, crypto_frame(0, first)).initial();
    let mut corrupt = packet(2, vec![0x01; 40]).initial();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0x01;
    coalesced.extend(corrupt);
    let mut reader = reader_for(&coalesced);
    assert!(matches!(
        reader.read(&coalesced),
        Err(InitialError::Undecryptable)
    ));
    assert!(reader.read(&rest).unwrap().is_none());
}

#[test]
fn bounds_the_gaps_in_crypto_data() {
    let mut reader = None;
    let mut read = |frames: Vec<u8>, packet_number| {
        let datagram = packet(packet_number, frames).initial();
        reader
            .get_or_insert_with(|| reader_for(&datagram))
            .read(&datagram)
    };
    let spaced = |from: u64| -> Vec<u8> {
        (from..from + 32)
            .flat_map(|index| crypto_frame(index * 2 + 1, &[0]))
            .collect()
    };

    // 64 separate ranges are fine; a 65th is refused.
    assert!(read(spaced(0), 0).unwrap().is_none());
    assert!(read(spaced(32), 1).unwrap().is_none());
    assert!(matches!(
        read(crypto_frame(200, &[0]), 2),
        Err(InitialError::CryptoTooLong)
    ));
}

#[test]
fn counts_the_crypto_ranges_it_tracks_as_buffered() {
    let spaced: Vec<u8> = (0..32)
        .flat_map(|index| crypto_frame(index * 2 + 1, &[0]))
        .collect();
    let datagram = packet(0, spaced).initial();
    let mut reader = reader_for(&datagram);

    assert!(reader.read(&datagram).unwrap().is_none());

    // 64 bytes of data plus 32 ranges of two offsets each.
    assert!(reader.buffered_bytes() >= 64 + 32 * 2 * size_of::<usize>());
}

/// Opens a server Initial the way the client that sent `original_dcid` would.
fn open_server_initial(
    version: Version,
    original_dcid: &[u8],
    datagram: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let keys = client_keys(version, original_dcid);
    let Header::Long(header) = parse_header(datagram).unwrap() else {
        panic!("long header");
    };
    assert_eq!(header.version, version);
    assert_eq!(header.packet_type, PacketType::Initial);
    let dcid = header.dcid.to_vec();
    let mut position = 1 + 4 + 1 + header.dcid.len() + 1 + header.scid.len();
    let token_length = super::read_varint(datagram, &mut position).unwrap();
    position += token_length as usize;
    let length = super::read_varint(datagram, &mut position).unwrap() as usize;
    assert_eq!(
        position + length,
        datagram.len(),
        "one packet fills the datagram"
    );
    let mut packet = datagram.to_vec();
    let sample = packet[position + 4..position + 20].to_vec();
    let (head, rest) = packet.split_at_mut(position);
    keys.remote
        .header
        .decrypt_in_place(&sample, &mut head[0], &mut rest[..4])
        .unwrap();
    let pn_length = usize::from(packet[0] & 0x03) + 1;
    let mut packet_number = 0;
    for byte in &packet[position..position + pn_length] {
        packet_number = (packet_number << 8) | u64::from(*byte);
    }
    let (header_bytes, payload) = packet.split_at_mut(position + pn_length);
    let frames = keys
        .remote
        .packet
        .decrypt_in_place(packet_number, header_bytes, payload)
        .expect("the client decrypts the Initial close")
        .to_vec();
    (dcid, frames)
}

#[test]
fn builds_an_initial_close_the_client_can_decrypt() {
    for version in [Version::V1, Version::V2] {
        let close = initial_close(version, &DCID, &SCID);

        let (dcid, frames) = open_server_initial(version, &DCID, &close);

        assert_eq!(dcid, SCID, "addressed to the client's Source Connection ID");
        // CONNECTION_CLOSE (0x1c), CRYPTO_ERROR 0x0170 (unrecognized_name), frame type CRYPTO
        // (0x06), empty reason, then PADDING.
        assert_eq!(&frames[..5], &[0x1c, 0x41, 0x70, 0x06, 0x00]);
        assert!(frames[5..].iter().all(|byte| *byte == 0));
    }
}

#[tokio::test]
async fn a_quic_client_stops_at_once_on_the_initial_close() {
    use quinn::crypto::rustls::QuicClientConfig;

    let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut client_crypto = crate::crypto::client_config_builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    client_crypto.alpn_protocols = vec![b"h3".to_vec()];
    let client_config = quinn::ClientConfig::new(std::sync::Arc::new(
        QuicClientConfig::try_from(client_crypto).unwrap(),
    ));
    let client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let connecting = client
        .connect_with(
            client_config,
            relay.local_addr().unwrap(),
            "app.example.test",
        )
        .unwrap();

    let mut datagram = vec![0; 65_535];
    let (length, source) = relay.recv_from(&mut datagram).await.unwrap();
    let Header::Long(header) = parse_header(&datagram[..length]).unwrap() else {
        panic!("long header");
    };
    let close = initial_close(header.version, header.dcid, header.scid);
    relay.send_to(&close, source).await.unwrap();

    let error = tokio::time::timeout(std::time::Duration::from_secs(5), connecting)
        .await
        .expect("the client stops before its handshake timeout")
        .expect_err("the connection is refused");
    let quinn::ConnectionError::ConnectionClosed(close) = error else {
        panic!("expected a peer close, got {error:?}");
    };
    // TLS alert 112, unrecognized_name.
    assert_eq!(close.error_code, quinn::TransportErrorCode::crypto(112));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn arbitrary_datagrams_never_panic(datagram in proptest::collection::vec(any::<u8>(), 0..1400)) {
        if let Ok(Header::Long(header)) = parse_header(&datagram)
            && let Some(mut reader) = InitialReader::new(&header)
        {
            let _ = reader.read(&datagram);
        }
    }

    #[test]
    fn mutated_initials_never_panic(
        mutations in proptest::collection::vec((0usize..1200, any::<u8>()), 1..8),
        v2 in any::<bool>(),
    ) {
        let mut datagram = if v2 { rfc9369_client_initial() } else { rfc9001_client_initial() };
        for (index, value) in mutations {
            datagram[index] = value;
        }
        if let Ok(Header::Long(header)) = parse_header(&datagram)
            && let Some(mut reader) = InitialReader::new(&header)
        {
            let _ = reader.read(&datagram);
        }
    }
}
