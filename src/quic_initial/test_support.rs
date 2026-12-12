//! Builders for QUIC Initial test packets, using rustls's real QUIC client key schedule.

use std::sync::Arc;

use rustls::pki_types::ServerName;

/// The ClientHello handshake message a QUIC client sends, as carried in CRYPTO frames.
///
/// `server_name` of `None` sends no SNI.
pub(crate) fn quic_client_hello(server_name: Option<&str>, alpn: &[&[u8]]) -> Vec<u8> {
    let mut config = crate::crypto::client_config_builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    let name = match server_name {
        Some(name) => ServerName::try_from(name.to_owned()).expect("test server name"),
        None => ServerName::IpAddress(std::net::Ipv4Addr::LOCALHOST.into()),
    };
    let mut connection = rustls::quic::ClientConnection::new(
        Arc::new(config),
        rustls::quic::Version::V1,
        name,
        vec![0x01, 0x02, 0x40, 0x64],
    )
    .expect("QUIC client connection");
    let mut message = Vec::new();
    connection.write_hs(&mut message);
    message
}

/// Hex fixture bytes, ignoring `#` comment lines and whitespace.
pub(crate) fn hex_fixture(text: &str) -> Vec<u8> {
    let digits: String = text
        .lines()
        .filter(|line| !line.starts_with('#'))
        .flat_map(|line| line.chars().filter(|c| !c.is_whitespace()))
        .collect();
    (0..digits.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&digits[index..index + 2], 16).expect("hex fixture"))
        .collect()
}

/// RFC 9001 Appendix A.2: a protected QUIC v1 client Initial for `example.com`.
pub(crate) fn rfc9001_client_initial() -> Vec<u8> {
    hex_fixture(include_str!(
        "../../tests/fixtures/quic/rfc9001-client-initial.hex"
    ))
}

/// RFC 9369 Appendix A.2: the same client Initial as QUIC v2.
pub(crate) fn rfc9369_client_initial() -> Vec<u8> {
    hex_fixture(include_str!(
        "../../tests/fixtures/quic/rfc9369-client-initial.hex"
    ))
}

/// The client's original Destination Connection ID in both RFC fixtures.
pub(crate) const RFC_ORIGINAL_DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

pub(crate) fn write_varint(out: &mut Vec<u8>, value: u64) {
    if value < 1 << 6 {
        out.push(value as u8);
    } else if value < 1 << 14 {
        out.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes());
    } else if value < 1 << 30 {
        out.extend_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

/// A CRYPTO frame carrying `data` at `offset`.
pub(crate) fn crypto_frame(offset: u64, data: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x06];
    write_varint(&mut frame, offset);
    write_varint(&mut frame, data.len() as u64);
    frame.extend_from_slice(data);
    frame
}

fn rustls_version(version: super::Version) -> rustls::quic::Version {
    match version {
        super::Version::V1 => rustls::quic::Version::V1,
        super::Version::V2 => rustls::quic::Version::V2,
    }
}

fn wire_version(version: super::Version) -> u32 {
    match version {
        super::Version::V1 => super::QUIC_V1,
        super::Version::V2 => super::QUIC_V2,
    }
}

fn long_type_bits(version: super::Version, zero_rtt: bool) -> u8 {
    match (version, zero_rtt) {
        (super::Version::V1, false) => 0,
        (super::Version::V1, true) => 1,
        (super::Version::V2, false) => 1,
        (super::Version::V2, true) => 2,
    }
}

/// Client keys for `original_dcid`, as a real QUIC client derives them.
pub(crate) fn client_keys(version: super::Version, original_dcid: &[u8]) -> rustls::quic::Keys {
    initial_suite().keys(original_dcid, rustls::Side::Client, rustls_version(version))
}

fn initial_suite() -> rustls::quic::Suite {
    rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .and_then(|suite| suite.quic_suite())
        .expect("TLS_AES_128_GCM_SHA256 supports QUIC")
}

/// One protected client Initial packet, keyed by `original_dcid` and addressed to `dcid`.
///
/// `packet_number_length` is 1 to 4 bytes; the encoded value is the low bytes of
/// `packet_number`. `frames` are padded with PADDING to `pad_to` bytes of frames when given.
pub(crate) struct ClientPacket<'a> {
    pub(crate) version: super::Version,
    pub(crate) original_dcid: &'a [u8],
    pub(crate) dcid: &'a [u8],
    pub(crate) scid: &'a [u8],
    pub(crate) packet_number: u64,
    pub(crate) packet_number_length: usize,
    pub(crate) frames: Vec<u8>,
}

impl ClientPacket<'_> {
    pub(crate) fn initial(&self) -> Vec<u8> {
        self.protect(false)
    }

    /// A 0-RTT packet. Its payload is not encrypted with real 0-RTT keys; the Relay never
    /// decrypts one.
    pub(crate) fn zero_rtt(&self) -> Vec<u8> {
        self.protect(true)
    }

    fn protect(&self, zero_rtt: bool) -> Vec<u8> {
        let keys = client_keys(self.version, self.original_dcid);
        let pn_len = self.packet_number_length;
        assert!((1..=4).contains(&pn_len));
        let mut payload = self.frames.clone();
        // Header protection samples 16 bytes starting 4 bytes after the packet number.
        while pn_len + payload.len() < 4 {
            payload.push(0);
        }
        let mut packet =
            vec![0xc0 | (long_type_bits(self.version, zero_rtt) << 4) | (pn_len as u8 - 1)];
        packet.extend_from_slice(&wire_version(self.version).to_be_bytes());
        packet.push(self.dcid.len() as u8);
        packet.extend_from_slice(self.dcid);
        packet.push(self.scid.len() as u8);
        packet.extend_from_slice(self.scid);
        if !zero_rtt {
            write_varint(&mut packet, 0);
        }
        let length = (pn_len + payload.len() + 16) as u64;
        packet.extend_from_slice(&(length as u16 | 0x4000).to_be_bytes());
        let pn_offset = packet.len();
        let pn_bytes = self.packet_number.to_be_bytes();
        packet.extend_from_slice(&pn_bytes[8 - pn_len..]);
        let tag = keys
            .local
            .packet
            .encrypt_in_place(self.packet_number, &packet, &mut payload)
            .expect("encrypt client Initial");
        packet.extend_from_slice(&payload);
        packet.extend_from_slice(tag.as_ref());
        let sample = packet[pn_offset + 4..pn_offset + 20].to_vec();
        let (head, rest) = packet.split_at_mut(pn_offset);
        keys.local
            .header
            .encrypt_in_place(&sample, &mut head[0], &mut rest[..pn_len])
            .expect("protect client Initial header");
        packet
    }
}

/// `frames` followed by PADDING frames up to `length` bytes.
pub(crate) fn padded(mut frames: Vec<u8>, length: usize) -> Vec<u8> {
    if frames.len() < length {
        frames.resize(length, 0);
    }
    frames
}

/// Opens a server Initial the way the client that sent `original_dcid` would.
pub(crate) fn open_server_initial(
    version: super::Version,
    original_dcid: &[u8],
    datagram: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let keys = client_keys(version, original_dcid);
    let super::Header::Long(header) = super::parse_header(datagram).unwrap() else {
        panic!("long header");
    };
    assert_eq!(header.version, version);
    assert_eq!(header.packet_type, super::PacketType::Initial);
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
