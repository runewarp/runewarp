//! The Initial close: the only packet the Relay ever sends toward a Visitor on its own.

// The Relay sends it once Visitor QUIC refusals reach the shared socket.
#![allow(dead_code)]

use rustls::Side;

use super::{QUIC_V1, QUIC_V2, SAMPLE_LENGTH, SAMPLE_OFFSET, TAG_LENGTH, Version, initial_keys};

/// CRYPTO_ERROR for the TLS `unrecognized_name` alert (0x0100 + 112).
const UNRECOGNIZED_NAME: u64 = 0x0170;
const CONNECTION_CLOSE: u64 = 0x1c;
const CRYPTO_FRAME: u64 = 0x06;
const CLOSE_SOURCE_CID_LENGTH: usize = 8;
const CLOSE_PACKET_NUMBER_LENGTH: usize = 2;

/// A server Initial carrying CONNECTION_CLOSE with CRYPTO_ERROR `unrecognized_name`.
///
/// It is protected with the server Initial keys for `original_dcid`, the client's first
/// Destination Connection ID, and addressed to `client_scid`. A client that receives it stops
/// trying QUIC for this connection at once, so a browser falls back to TCP without a timeout.
pub(crate) fn initial_close(version: Version, original_dcid: &[u8], client_scid: &[u8]) -> Vec<u8> {
    let keys = initial_keys(version, original_dcid, Side::Server);
    let mut frames = Vec::with_capacity(SAMPLE_LENGTH);
    write_varint(&mut frames, CONNECTION_CLOSE);
    write_varint(&mut frames, UNRECOGNIZED_NAME);
    write_varint(&mut frames, CRYPTO_FRAME);
    write_varint(&mut frames, 0);
    // PADDING if needed, so the header protection sample lies within the packet.
    let sampled = SAMPLE_OFFSET + SAMPLE_LENGTH - TAG_LENGTH - CLOSE_PACKET_NUMBER_LENGTH;
    frames.resize(frames.len().max(sampled), 0);

    let (wire_version, initial_type_bits) = match version {
        Version::V1 => (QUIC_V1, 0),
        Version::V2 => (QUIC_V2, 1),
    };
    let source_cid: [u8; CLOSE_SOURCE_CID_LENGTH] = rand::random();
    let mut packet = vec![0xc0 | (initial_type_bits << 4) | (CLOSE_PACKET_NUMBER_LENGTH as u8 - 1)];
    packet.extend_from_slice(&wire_version.to_be_bytes());
    packet.push(client_scid.len() as u8);
    packet.extend_from_slice(client_scid);
    packet.push(source_cid.len() as u8);
    packet.extend_from_slice(&source_cid);
    write_varint(&mut packet, 0);
    write_varint(
        &mut packet,
        (CLOSE_PACKET_NUMBER_LENGTH + frames.len() + TAG_LENGTH) as u64,
    );
    let number_offset = packet.len();
    packet.extend_from_slice(&[0; CLOSE_PACKET_NUMBER_LENGTH]);
    let tag = keys
        .local
        .packet
        .encrypt_in_place(0, &packet, &mut frames)
        .expect("AES-128-GCM encrypts any payload this short");
    packet.extend_from_slice(&frames);
    packet.extend_from_slice(tag.as_ref());
    let sample_start = number_offset + SAMPLE_OFFSET;
    let sample = packet[sample_start..sample_start + SAMPLE_LENGTH].to_vec();
    let (header, rest) = packet.split_at_mut(number_offset);
    keys.local
        .header
        .encrypt_in_place(
            &sample,
            &mut header[0],
            &mut rest[..CLOSE_PACKET_NUMBER_LENGTH],
        )
        .expect("the sample is the length AES header protection expects");
    packet
}

fn write_varint(out: &mut Vec<u8>, value: u64) {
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
