//! QUIC Initial packets on the Relay's shared Tunnel socket.
//!
//! The Relay reads only what it needs to route a new QUIC connection: the first packet's long
//! header, the client Initial packets (protected with keys anyone can derive from the client's
//! first Destination Connection ID), and the ClientHello their CRYPTO frames carry. It never
//! decrypts anything past the Initial packets. It also builds the one packet it ever sends toward
//! a Visitor on its own: an Initial carrying CONNECTION_CLOSE with `unrecognized_name`.

use std::ops::Range;

use rustls::Side;

use crate::client_hello::{ParsedClientHello, parse_client_hello_message};

pub(crate) const QUIC_V1: u32 = 0x0000_0001;
pub(crate) const QUIC_V2: u32 = 0x6b33_43cf;

/// The smallest UDP payload a client may send an Initial packet in (RFC 9000 section 14.1).
pub(crate) const MIN_INITIAL_DATAGRAM: usize = 1200;

/// The most CRYPTO data the Relay reassembles before it gives up on a ClientHello.
pub(crate) const MAX_CRYPTO_BYTES: usize = 16 * 1024;

/// The most separate CRYPTO ranges a ClientHello may arrive in before the Relay gives up. Clients
/// that split a ClientHello into shuffled frames leave a handful of gaps; this bounds the memory
/// and merge work a sender can force.
const MAX_CRYPTO_RANGES: usize = 64;

/// The longest connection ID QUIC v1 and v2 allow.
const MAX_CONNECTION_ID: usize = 20;

/// Header protection samples 16 bytes starting 4 bytes after the start of the packet number.
pub(super) const SAMPLE_OFFSET: usize = 4;
pub(super) const SAMPLE_LENGTH: usize = 16;
pub(super) const TAG_LENGTH: usize = 16;

/// QUIC versions the Relay reads. Tunnel connections use v1 only; Visitors may use either.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Version {
    V1,
    V2,
}

impl Version {
    fn from_wire(version: u32) -> Option<Self> {
        match version {
            QUIC_V1 => Some(Self::V1),
            QUIC_V2 => Some(Self::V2),
            _ => None,
        }
    }

    fn rustls(self) -> rustls::quic::Version {
        match self {
            Self::V1 => rustls::quic::Version::V1,
            Self::V2 => rustls::quic::Version::V2,
        }
    }

    /// v2 rotates the long-header packet type bits (RFC 9369 section 3.2).
    fn packet_type(self, bits: u8) -> PacketType {
        match (self, bits) {
            (Self::V1, 0) | (Self::V2, 1) => PacketType::Initial,
            (Self::V1, 1) | (Self::V2, 2) => PacketType::ZeroRtt,
            (Self::V1, 2) | (Self::V2, 3) => PacketType::Handshake,
            _ => PacketType::Retry,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PacketType {
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
}

/// The header of a datagram's first packet.
#[derive(Debug)]
pub(crate) enum Header<'a> {
    /// A short-header (1-RTT) packet. Its connection ID length is known only to whoever issued
    /// the connection ID.
    Short,
    Long(LongHeader<'a>),
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct LongHeader<'a> {
    pub(crate) version: Version,
    pub(crate) packet_type: PacketType,
    pub(crate) dcid: &'a [u8],
    pub(crate) scid: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HeaderError {
    Malformed,
    /// Any version other than v1 and v2, including Version Negotiation (version 0).
    UnsupportedVersion,
}

/// Parses the header of a datagram's first packet.
pub(crate) fn parse_header(datagram: &[u8]) -> Result<Header<'_>, HeaderError> {
    let first = *datagram.first().ok_or(HeaderError::Malformed)?;
    if first & 0x80 == 0 {
        return Ok(Header::Short);
    }
    let version = datagram
        .get(1..5)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_be_bytes)
        .ok_or(HeaderError::Malformed)?;
    let version = Version::from_wire(version).ok_or(HeaderError::UnsupportedVersion)?;
    let mut position = 5;
    let dcid = read_connection_id(datagram, &mut position).ok_or(HeaderError::Malformed)?;
    let scid = read_connection_id(datagram, &mut position).ok_or(HeaderError::Malformed)?;
    Ok(Header::Long(LongHeader {
        version,
        packet_type: version.packet_type((first >> 4) & 0x03),
        dcid,
        scid,
    }))
}

fn read_connection_id<'a>(datagram: &'a [u8], position: &mut usize) -> Option<&'a [u8]> {
    let length = usize::from(*datagram.get(*position)?);
    if length > MAX_CONNECTION_ID {
        return None;
    }
    let start = *position + 1;
    let id = datagram.get(start..start + length)?;
    *position = start + length;
    Some(id)
}

/// Reads a QUIC variable-length integer (RFC 9000 section 16).
pub(crate) fn read_varint(bytes: &[u8], position: &mut usize) -> Option<u64> {
    let first = *bytes.get(*position)?;
    let length = 1_usize << (first >> 6);
    let encoded = bytes.get(*position..*position + length)?;
    let value = encoded[1..]
        .iter()
        .fold(u64::from(first & 0x3f), |value, byte| {
            (value << 8) | u64::from(*byte)
        });
    *position += length;
    Some(value)
}

/// Reconstructs a full packet number from its truncated encoding (RFC 9000 Appendix A.3).
pub(crate) fn decode_packet_number(largest: Option<u64>, truncated: u64, bits: u32) -> u64 {
    let expected = largest.map_or(0, |largest| largest + 1);
    let window = 1_u64 << bits;
    let half_window = window / 2;
    let mask = window - 1;
    let candidate = (expected & !mask) | truncated;
    if candidate + half_window <= expected && candidate < (1 << 62) - window {
        candidate + window
    } else if candidate > expected + half_window && candidate >= window {
        candidate - window
    } else {
        candidate
    }
}

#[derive(Debug)]
pub(crate) enum InitialError {
    /// A client Initial packet in the datagram did not decrypt, or there was none.
    Undecryptable,
    /// The packets or frames break QUIC's framing rules for Initial packets.
    Malformed,
    /// CRYPTO data, or the ClientHello it announces, reaches past [`MAX_CRYPTO_BYTES`], or the
    /// data arrives in more than `MAX_CRYPTO_RANGES` separate ranges.
    CryptoTooLong,
    /// The complete ClientHello is not one the Relay can route, such as one without SNI.
    InvalidClientHello,
}

/// Reads one client's Initial datagrams, keyed by its original Destination Connection ID, until
/// the ClientHello is complete.
pub(crate) struct InitialReader {
    version: Version,
    original_dcid: Vec<u8>,
    keys: rustls::quic::Keys,
    largest_packet_number: Option<u64>,
    crypto: CryptoReassembly,
}

impl InitialReader {
    /// A reader for the connection `header` starts, or `None` when it is not an Initial.
    pub(crate) fn new(header: &LongHeader<'_>) -> Option<Self> {
        if header.packet_type != PacketType::Initial {
            return None;
        }
        Some(Self {
            version: header.version,
            original_dcid: header.dcid.to_vec(),
            keys: initial_keys(header.version, header.dcid, Side::Server),
            largest_packet_number: None,
            crypto: CryptoReassembly::default(),
        })
    }

    /// Reads every client Initial packet coalesced in `datagram`.
    ///
    /// Returns the ClientHello once its CRYPTO data is complete. Other long-header packets for
    /// the same connection, such as 0-RTT, are skipped; so is anything after a short header.
    ///
    /// A datagram that is `Undecryptable` or `Malformed` anywhere leaves the reader as it was.
    /// After any other error the reader is spent.
    pub(crate) fn read(
        &mut self,
        datagram: &[u8],
    ) -> Result<Option<ParsedClientHello>, InitialError> {
        let mut largest = self.largest_packet_number;
        let mut payloads = Vec::new();
        let mut start = 0;
        while start < datagram.len() {
            let Some(packet) = self.next_packet(datagram, start)? else {
                break;
            };
            if packet.packet_type == PacketType::Initial {
                let (frames, number) =
                    self.decrypt(&datagram[start..packet.end], packet.number_offset, largest)?;
                read_initial_frames(&frames, |_, _| Ok(()))?;
                largest = Some(largest.map_or(number, |largest| largest.max(number)));
                payloads.push(frames);
            }
            start = packet.end;
        }
        if payloads.is_empty() {
            return Err(InitialError::Undecryptable);
        }
        // The whole datagram is valid; only now does it change the reader.
        self.largest_packet_number = largest;
        for frames in &payloads {
            read_initial_frames(frames, |offset, data| self.crypto.insert(offset, data))?;
        }
        self.crypto.client_hello()
    }

    /// Bytes the reader holds for CRYPTO data so far: the data buffer, gaps included, and the
    /// received ranges.
    pub(crate) fn buffered_bytes(&self) -> usize {
        self.crypto.bytes.capacity()
            + self.crypto.received.capacity() * std::mem::size_of::<Range<usize>>()
    }

    #[cfg(test)]
    pub(crate) fn largest_packet_number(&self) -> Option<u64> {
        self.largest_packet_number
    }

    /// The next long-header packet of this connection at `start`, or `None` at a short header,
    /// padding, or a packet of another connection or version.
    fn next_packet(
        &self,
        datagram: &[u8],
        start: usize,
    ) -> Result<Option<CoalescedPacket>, InitialError> {
        let bytes = &datagram[start..];
        let header = match parse_header(bytes) {
            Ok(Header::Long(header)) => header,
            Ok(Header::Short) | Err(HeaderError::UnsupportedVersion) => return Ok(None),
            Err(HeaderError::Malformed) => return Err(InitialError::Malformed),
        };
        if header.version != self.version
            || header.dcid != self.original_dcid.as_slice()
            || header.packet_type == PacketType::Retry
        {
            return Ok(None);
        }
        let mut position = 1 + 4 + 1 + header.dcid.len() + 1 + header.scid.len();
        if header.packet_type == PacketType::Initial {
            let token_length = read_varint(bytes, &mut position).ok_or(InitialError::Malformed)?;
            position = usize::try_from(token_length)
                .ok()
                .and_then(|length| position.checked_add(length))
                .ok_or(InitialError::Malformed)?;
        }
        let length = read_varint(bytes, &mut position).ok_or(InitialError::Malformed)?;
        let end = usize::try_from(length)
            .ok()
            .and_then(|length| position.checked_add(length))
            .filter(|end| *end <= bytes.len())
            .ok_or(InitialError::Malformed)?;
        Ok(Some(CoalescedPacket {
            packet_type: header.packet_type,
            number_offset: position,
            end: start + end,
        }))
    }

    /// Removes header and packet protection from one client Initial packet, given the largest
    /// packet number seen before it. Returns the frames and the packet number.
    fn decrypt(
        &self,
        packet: &[u8],
        number_offset: usize,
        largest: Option<u64>,
    ) -> Result<(Vec<u8>, u64), InitialError> {
        let sample_start = number_offset + SAMPLE_OFFSET;
        let sample = packet
            .get(sample_start..sample_start + SAMPLE_LENGTH)
            .ok_or(InitialError::Undecryptable)?;
        let mut first = packet[0];
        // The sample lies past the longest packet number, so these four bytes exist.
        let mut number = [0_u8; 4];
        number.copy_from_slice(&packet[number_offset..number_offset + 4]);
        let remote = &self.keys.remote;
        remote
            .header
            .decrypt_in_place(sample, &mut first, &mut number)
            .map_err(|_| InitialError::Undecryptable)?;
        let number_length = usize::from(first & 0x03) + 1;
        let truncated = number[..number_length]
            .iter()
            .fold(0_u64, |value, byte| (value << 8) | u64::from(*byte));
        let packet_number = decode_packet_number(largest, truncated, 8 * number_length as u32);
        let payload_start = number_offset + number_length;
        if packet.len() < payload_start + TAG_LENGTH {
            return Err(InitialError::Undecryptable);
        }
        let mut header = packet[..payload_start].to_vec();
        header[0] = first;
        header[number_offset..].copy_from_slice(&number[..number_length]);
        let mut payload = packet[payload_start..].to_vec();
        let frames_length = remote
            .packet
            .decrypt_in_place(packet_number, &header, &mut payload)
            .map_err(|_| InitialError::Undecryptable)?
            .len();
        payload.truncate(frames_length);
        Ok((payload, packet_number))
    }
}

struct CoalescedPacket {
    packet_type: PacketType,
    /// Offset of the packet number within the packet.
    number_offset: usize,
    /// End of the packet within the datagram.
    end: usize,
}

/// Reads the frames of a decrypted Initial packet, passing each CRYPTO frame's offset and data to
/// `crypto`. Initial packets may carry only PADDING, PING, ACK, CRYPTO and CONNECTION_CLOSE
/// (RFC 9000 section 12.4).
fn read_initial_frames(
    frames: &[u8],
    mut crypto: impl FnMut(u64, &[u8]) -> Result<(), InitialError>,
) -> Result<(), InitialError> {
    let malformed = || InitialError::Malformed;
    let mut position = 0;
    while position < frames.len() {
        match read_varint(frames, &mut position).ok_or_else(malformed)? {
            0x00 | 0x01 => {}
            frame_type @ (0x02 | 0x03) => {
                // Largest Acknowledged, ACK Delay, ACK Range Count, First ACK Range.
                let mut fields = [0_u64; 4];
                for field in &mut fields {
                    *field = read_varint(frames, &mut position).ok_or_else(malformed)?;
                }
                let ranges = fields[2];
                // Each further range is a Gap and a Length, at least one byte each.
                if ranges > (frames.len() - position) as u64 {
                    return Err(malformed());
                }
                for _ in 0..ranges * 2 {
                    read_varint(frames, &mut position).ok_or_else(malformed)?;
                }
                if frame_type == 0x03 {
                    for _ in 0..3 {
                        read_varint(frames, &mut position).ok_or_else(malformed)?;
                    }
                }
            }
            0x06 => {
                let offset = read_varint(frames, &mut position).ok_or_else(malformed)?;
                let length = read_varint(frames, &mut position).ok_or_else(malformed)?;
                let data = usize::try_from(length)
                    .ok()
                    .and_then(|length| frames.get(position..position.checked_add(length)?))
                    .ok_or_else(malformed)?;
                position += data.len();
                crypto(offset, data)?;
            }
            0x1c => {
                // Error Code, Frame Type, Reason Phrase Length, Reason Phrase.
                read_varint(frames, &mut position).ok_or_else(malformed)?;
                read_varint(frames, &mut position).ok_or_else(malformed)?;
                let reason = read_varint(frames, &mut position).ok_or_else(malformed)?;
                position = usize::try_from(reason)
                    .ok()
                    .and_then(|reason| position.checked_add(reason))
                    .filter(|end| *end <= frames.len())
                    .ok_or_else(malformed)?;
            }
            _ => return Err(malformed()),
        }
    }
    Ok(())
}

/// CRYPTO stream bytes received so far, in any order and with any overlap, up to
/// [`MAX_CRYPTO_BYTES`].
#[derive(Default)]
struct CryptoReassembly {
    bytes: Vec<u8>,
    /// Received ranges, sorted and merged.
    received: Vec<Range<usize>>,
}

impl CryptoReassembly {
    fn insert(&mut self, offset: u64, data: &[u8]) -> Result<(), InitialError> {
        let start = usize::try_from(offset).map_err(|_| InitialError::CryptoTooLong)?;
        let end = start
            .checked_add(data.len())
            .filter(|end| *end <= MAX_CRYPTO_BYTES)
            .ok_or(InitialError::CryptoTooLong)?;
        if data.is_empty() {
            return Ok(());
        }
        if self.bytes.len() < end {
            self.bytes.resize(end, 0);
        }
        self.bytes[start..end].copy_from_slice(data);
        let mut merged = start..end;
        self.received.retain(|range| {
            let touches = range.start <= merged.end && merged.start <= range.end;
            if touches {
                merged = merged.start.min(range.start)..merged.end.max(range.end);
            }
            !touches
        });
        let index = self
            .received
            .partition_point(|range| range.start < merged.start);
        self.received.insert(index, merged);
        if self.received.len() > MAX_CRYPTO_RANGES {
            return Err(InitialError::CryptoTooLong);
        }
        Ok(())
    }

    fn contiguous(&self) -> &[u8] {
        match self.received.first() {
            Some(range) if range.start == 0 => &self.bytes[..range.end],
            _ => &[],
        }
    }

    /// The ClientHello once its handshake message is complete.
    fn client_hello(&self) -> Result<Option<ParsedClientHello>, InitialError> {
        let contiguous = self.contiguous();
        let Some(header) = contiguous.get(..4) else {
            return Ok(None);
        };
        const CLIENT_HELLO: u8 = 0x01;
        if header[0] != CLIENT_HELLO {
            return Err(InitialError::InvalidClientHello);
        }
        let length = 4
            + (usize::from(header[1]) << 16 | usize::from(header[2]) << 8 | usize::from(header[3]));
        if length > MAX_CRYPTO_BYTES {
            return Err(InitialError::CryptoTooLong);
        }
        match contiguous.get(..length) {
            Some(message) => parse_client_hello_message(message)
                .map(Some)
                .map_err(|_| InitialError::InvalidClientHello),
            None => Ok(None),
        }
    }
}

pub(super) fn initial_keys(
    version: Version,
    original_dcid: &[u8],
    side: Side,
) -> rustls::quic::Keys {
    // Every QUIC version derives Initial keys with TLS_AES_128_GCM_SHA256 (RFC 9001 section 5.2).
    rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .and_then(|suite| suite.quic_suite())
        .expect("TLS_AES_128_GCM_SHA256 is a TLS 1.3 suite with QUIC support")
        .keys(original_dcid, side, version.rustls())
}

mod close;
#[allow(unused_imports)] // Sent once Visitor QUIC refusals reach the shared socket.
pub(crate) use close::initial_close;

#[cfg(test)]
pub(crate) mod test_support;

#[cfg(test)]
mod tests;
