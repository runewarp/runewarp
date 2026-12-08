//! PROTOTYPE wire helpers: QUIC v1/v2 long-header parsing, Initial decryption, bounded
//! ClientHello reassembly, and the one Relay-originated packet (an Initial CONNECTION_CLOSE).

use std::collections::BTreeMap;

use rustls::Side;
use rustls::quic::{Keys, Version};

pub const QUIC_V1: u32 = 1;
pub const QUIC_V2: u32 = 0x6b33_43cf;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LongType {
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
}

#[derive(Clone, Debug)]
pub struct LongHeader {
    pub ty: LongType,
    pub version: u32,
    pub dcid: Vec<u8>,
    pub scid: Vec<u8>,
    /// Offset of the Packet Number field (not for Retry).
    pub pn_offset: usize,
    /// End of this packet inside the datagram.
    pub end: usize,
}

pub fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *buf.get(*pos)?;
    let len = 1usize << (first >> 6);
    let bytes = buf.get(*pos..*pos + len)?;
    let mut value = u64::from(first & 0x3f);
    for byte in &bytes[1..] {
        value = (value << 8) | u64::from(*byte);
    }
    *pos += len;
    Some(value)
}

pub fn write_varint(out: &mut Vec<u8>, value: u64) {
    if value < 1 << 6 {
        out.push(value as u8);
    } else if value < 1 << 14 {
        out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else if value < 1 << 30 {
        out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

/// Parse one long-header packet at `start`. Returns `None` for short headers, Version
/// Negotiation, unknown versions, and truncated packets.
pub fn parse_long(datagram: &[u8], start: usize) -> Option<LongHeader> {
    let buf = datagram.get(start..)?;
    let first = *buf.first()?;
    if first & 0x80 == 0 {
        return None;
    }
    let version = u32::from_be_bytes(buf.get(1..5)?.try_into().ok()?);
    let raw_type = (first >> 4) & 0x03;
    let ty = match (version, raw_type) {
        (QUIC_V1, 0) | (QUIC_V2, 1) => LongType::Initial,
        (QUIC_V1, 1) | (QUIC_V2, 2) => LongType::ZeroRtt,
        (QUIC_V1, 2) | (QUIC_V2, 3) => LongType::Handshake,
        (QUIC_V1, 3) | (QUIC_V2, 0) => LongType::Retry,
        _ => return None,
    };
    let mut pos = 5;
    let dcid_len = usize::from(*buf.get(pos)?);
    pos += 1;
    let dcid = buf.get(pos..pos + dcid_len)?.to_vec();
    pos += dcid_len;
    let scid_len = usize::from(*buf.get(pos)?);
    pos += 1;
    let scid = buf.get(pos..pos + scid_len)?.to_vec();
    pos += scid_len;
    if ty == LongType::Retry {
        return Some(LongHeader {
            ty,
            version,
            dcid,
            scid,
            pn_offset: 0,
            end: datagram.len(),
        });
    }
    if ty == LongType::Initial {
        let token_len = read_varint(buf, &mut pos)? as usize;
        pos += token_len;
    }
    let length = read_varint(buf, &mut pos)? as usize;
    let end = start + pos + length;
    if end > datagram.len() {
        return None;
    }
    Some(LongHeader {
        ty,
        version,
        dcid,
        scid,
        pn_offset: start + pos,
        end,
    })
}

/// Every long-header packet coalesced in a datagram (stops at the first short header).
pub fn long_packets(datagram: &[u8]) -> Vec<LongHeader> {
    let mut out = Vec::new();
    let mut start = 0;
    while start < datagram.len() {
        match parse_long(datagram, start) {
            Some(header) => {
                start = header.end;
                let retry = header.ty == LongType::Retry;
                out.push(header);
                if retry {
                    break;
                }
            }
            None => break,
        }
    }
    out
}

fn suite() -> rustls::quic::Suite {
    rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .expect("TLS 1.3 suite")
        .quic_suite()
        .expect("QUIC suite")
}

fn rustls_version(version: u32) -> Version {
    if version == QUIC_V2 {
        Version::V2
    } else {
        Version::V1
    }
}

/// Initial keys keyed by the DCID of the client's first Initial.
pub fn initial_keys(original_dcid: &[u8], version: u32, side: Side) -> Keys {
    suite().keys(original_dcid, side, rustls_version(version))
}

/// Remove header and packet protection from a client Initial. Returns the plaintext frames.
pub fn decrypt_client_initial(datagram: &[u8], header: &LongHeader) -> Option<Vec<u8>> {
    let keys = initial_keys(&header.dcid, header.version, Side::Server);
    let mut packet = datagram.get(..header.end)?.to_vec();
    let pn_offset = header.pn_offset;
    let sample = packet.get(pn_offset + 4..pn_offset + 20)?.to_vec();
    let (head, rest) = packet.split_at_mut(pn_offset);
    let first = head.first_mut()?;
    keys.remote
        .header
        .decrypt_in_place(&sample, first, rest.get_mut(..4)?)
        .ok()?;
    let pn_len = usize::from(packet[0] & 0x03) + 1;
    let mut pn = 0u64;
    for byte in &packet[pn_offset..pn_offset + pn_len] {
        pn = (pn << 8) | u64::from(*byte);
    }
    // The Initial is always the first packet in its datagram, so the AAD starts at byte 0.
    let (aad, payload) = packet.split_at_mut(pn_offset + pn_len);
    let plain = keys
        .remote
        .packet
        .decrypt_in_place(pn, aad, &mut payload[..])
        .ok()?;
    Some(plain.to_vec())
}

/// CRYPTO frame fragments from decrypted Initial frames. Stops on frames an Initial may not carry.
pub fn crypto_fragments(frames: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < frames.len() {
        let Some(ty) = read_varint(frames, &mut pos) else {
            break;
        };
        match ty {
            0x00 | 0x01 => {}
            0x02 | 0x03 => {
                let parsed = (|| {
                    read_varint(frames, &mut pos)?;
                    read_varint(frames, &mut pos)?;
                    let ranges = read_varint(frames, &mut pos)?;
                    read_varint(frames, &mut pos)?;
                    for _ in 0..ranges {
                        read_varint(frames, &mut pos)?;
                        read_varint(frames, &mut pos)?;
                    }
                    if ty == 0x03 {
                        for _ in 0..3 {
                            read_varint(frames, &mut pos)?;
                        }
                    }
                    Some(())
                })();
                if parsed.is_none() {
                    break;
                }
            }
            0x06 => {
                let (Some(offset), Some(len)) =
                    (read_varint(frames, &mut pos), read_varint(frames, &mut pos))
                else {
                    break;
                };
                let Some(data) = frames.get(pos..pos + len as usize) else {
                    break;
                };
                out.push((offset, data.to_vec()));
                pos += len as usize;
            }
            _ => break,
        }
    }
    out
}

/// Bounded ClientHello reassembly across Initial datagrams (out-of-order CRYPTO allowed).
#[derive(Default)]
pub struct ClientHelloAssembly {
    fragments: BTreeMap<u64, Vec<u8>>,
    pub datagrams: usize,
    pub bytes: usize,
}

#[derive(Debug, Clone, Default)]
pub struct ClientHelloInfo {
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub ech: bool,
    pub length: usize,
}

pub const MAX_CLIENT_HELLO: usize = 16 * 1024;

impl ClientHelloAssembly {
    pub fn add(&mut self, fragments: Vec<(u64, Vec<u8>)>) {
        for (offset, data) in fragments {
            if (offset as usize) < MAX_CLIENT_HELLO {
                self.bytes += data.len();
                self.fragments.entry(offset).or_insert(data);
            }
        }
    }

    fn contiguous(&self) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        for (offset, data) in &self.fragments {
            let offset = *offset as usize;
            if offset > out.len() {
                break;
            }
            let skip = out.len() - offset;
            if skip < data.len() {
                out.extend_from_slice(&data[skip..]);
            }
        }
        out
    }

    /// `Some` once the whole ClientHello message is contiguous.
    pub fn complete(&self) -> Option<ClientHelloInfo> {
        let bytes = self.contiguous();
        if bytes.len() < 4 || bytes[0] != 1 {
            return None;
        }
        let len = 4
            + ((usize::from(bytes[1]) << 16)
                | (usize::from(bytes[2]) << 8)
                | usize::from(bytes[3]));
        if bytes.len() < len {
            return None;
        }
        parse_client_hello(&bytes[4..len]).map(|mut info| {
            info.length = len;
            info
        })
    }
}

fn parse_client_hello(body: &[u8]) -> Option<ClientHelloInfo> {
    let mut pos = 2 + 32;
    let sid = usize::from(*body.get(pos)?);
    pos += 1 + sid;
    let suites = usize::from(u16::from_be_bytes(body.get(pos..pos + 2)?.try_into().ok()?));
    pos += 2 + suites;
    let comp = usize::from(*body.get(pos)?);
    pos += 1 + comp;
    let ext_total = usize::from(u16::from_be_bytes(body.get(pos..pos + 2)?.try_into().ok()?));
    pos += 2;
    let end = pos + ext_total;
    let mut info = ClientHelloInfo::default();
    while pos + 4 <= end {
        let ty = u16::from_be_bytes(body.get(pos..pos + 2)?.try_into().ok()?);
        let len = usize::from(u16::from_be_bytes(
            body.get(pos + 2..pos + 4)?.try_into().ok()?,
        ));
        let data = body.get(pos + 4..pos + 4 + len)?;
        match ty {
            0 if data.len() >= 5 && data[2] == 0 => {
                let name_len = usize::from(u16::from_be_bytes([data[3], data[4]]));
                let name = data.get(5..5 + name_len)?;
                info.sni = Some(String::from_utf8_lossy(name).to_ascii_lowercase());
            }
            16 if data.len() >= 2 => {
                let mut p = 2;
                while p < data.len() {
                    let l = usize::from(data[p]);
                    if let Some(proto) = data.get(p + 1..p + 1 + l) {
                        info.alpn.push(String::from_utf8_lossy(proto).into_owned());
                    }
                    p += 1 + l;
                }
            }
            0xfe0d => info.ech = true,
            _ => {}
        }
        pos += 4 + len;
    }
    Some(info)
}

/// Build a server Initial carrying CONNECTION_CLOSE with CRYPTO_ERROR 0x0170
/// (`unrecognized_name`). `original_dcid` is the client's first DCID, `client_scid` its SCID.
pub fn initial_close_unrecognized_name(
    version: u32,
    original_dcid: &[u8],
    client_scid: &[u8],
) -> Vec<u8> {
    let keys = initial_keys(original_dcid, version, Side::Server);
    let server_scid: [u8; 8] = rand::random();
    // CONNECTION_CLOSE (transport): error 0x0170, frame type CRYPTO (0x06), empty reason.
    let mut payload = Vec::new();
    write_varint(&mut payload, 0x1c);
    write_varint(&mut payload, 0x0170);
    write_varint(&mut payload, 0x06);
    write_varint(&mut payload, 0);
    payload.resize(24, 0); // PADDING so the header-protection sample exists.

    let type_bits: u8 = if version == QUIC_V2 { 1 } else { 0 };
    let mut packet = vec![0xc0 | (type_bits << 4) | 0x01]; // two-byte packet number
    packet.extend_from_slice(&version.to_be_bytes());
    packet.push(client_scid.len() as u8);
    packet.extend_from_slice(client_scid);
    packet.push(server_scid.len() as u8);
    packet.extend_from_slice(&server_scid);
    write_varint(&mut packet, 0); // token length
    let length = 2 + payload.len() + 16;
    packet.extend_from_slice(&((length as u16) | 0x4000).to_be_bytes());
    let pn_offset = packet.len();
    packet.extend_from_slice(&[0, 0]);
    let tag = keys
        .local
        .packet
        .encrypt_in_place(0, &packet, &mut payload)
        .expect("encrypt Initial close");
    packet.extend_from_slice(&payload);
    packet.extend_from_slice(tag.as_ref());
    let sample = packet[pn_offset + 4..pn_offset + 20].to_vec();
    let (head, rest) = packet.split_at_mut(pn_offset);
    keys.local
        .header
        .encrypt_in_place(&sample, &mut head[0], &mut rest[..2])
        .expect("header protection");
    packet
}
