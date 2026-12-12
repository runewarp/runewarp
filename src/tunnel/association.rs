//! Visitor association framing: context IDs and the datagram payload.
//!
//! A Visitor association is one Visitor's UDP flow carried on a Tunnel connection. The Relay
//! issues each association a context ID on that connection. Every Tunnel datagram payload is a
//! QUIC varint context ID followed by exactly one Visitor UDP payload; `web-transport-quinn`
//! prefixes it with the session ID.

use bytes::{BufMut, Bytes, BytesMut};

/// The first context ID on a connection. `0` is reserved.
pub(crate) const FIRST_CONTEXT: u64 = 1;

/// The largest context ID: the largest value a 4-byte QUIC varint holds. A connection that has
/// issued it accepts no further associations.
pub(crate) const MAX_CONTEXT: u64 = (1 << 30) - 1;

/// Bytes a context ID can add in front of a Visitor payload. Framing and size gates assume the
/// 4-byte encoding.
pub(crate) const CONTEXT_OVERHEAD: usize = 4;

/// Context-ID bounds for one Tunnel connection. Tests lower `max_context` to reach exhaustion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AssociationLimits {
    pub(crate) max_context: u64,
}

impl Default for AssociationLimits {
    fn default() -> Self {
        Self {
            max_context: MAX_CONTEXT,
        }
    }
}

/// One Tunnel datagram payload: `context` as a QUIC varint, then `payload`.
pub(crate) fn encode_datagram(context: u64, payload: &[u8]) -> Bytes {
    let mut datagram = BytesMut::with_capacity(CONTEXT_OVERHEAD + payload.len());
    put_varint(&mut datagram, context);
    datagram.put_slice(payload);
    datagram.freeze()
}

/// Split a Tunnel datagram payload into its context ID and Visitor payload. `None` for a missing
/// or reserved context ID, or one above [`MAX_CONTEXT`].
pub(crate) fn decode_datagram(mut datagram: Bytes) -> Option<(u64, Bytes)> {
    let mut position = 0;
    let context = crate::quic_initial::read_varint(&datagram, &mut position)?;
    if !(FIRST_CONTEXT..=MAX_CONTEXT).contains(&context) {
        return None;
    }
    Some((context, datagram.split_off(position)))
}

/// The next association datagram on `session`, or `None` once the connection ends. Datagrams for
/// another session or without a valid context ID drop, so a peer cannot stop the reader.
pub(super) async fn next_datagram(session: &web_transport_quinn::Session) -> Option<(u64, Bytes)> {
    loop {
        match session.read_datagram().await {
            Ok(datagram) => {
                if let Some(decoded) = decode_datagram(datagram) {
                    return Some(decoded);
                }
            }
            Err(web_transport_quinn::SessionError::WebTransportError(
                web_transport_quinn::WebTransportError::UnknownSession,
            )) => {}
            Err(_) => return None,
        }
    }
}

fn put_varint(out: &mut BytesMut, value: u64) {
    if value < 1 << 6 {
        out.put_u8(value as u8);
    } else if value < 1 << 14 {
        out.put_u16(value as u16 | 0x4000);
    } else if value < 1 << 30 {
        out.put_u32(value as u32 | 0x8000_0000);
    } else {
        out.put_u64(value | 0xc000_0000_0000_0000);
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::{MAX_CONTEXT, decode_datagram, encode_datagram};

    #[test]
    fn datagrams_carry_a_varint_context_then_the_payload() {
        assert_eq!(&encode_datagram(1, b"hi")[..], b"\x01hi");
        assert_eq!(&encode_datagram(64, b"")[..], b"\x40\x40");
        assert_eq!(
            &encode_datagram(MAX_CONTEXT, b"x")[..],
            b"\xbf\xff\xff\xffx"
        );
        for context in [1, 63, 64, 16_383, 16_384, MAX_CONTEXT] {
            assert_eq!(
                decode_datagram(encode_datagram(context, b"payload")),
                Some((context, Bytes::from_static(b"payload")))
            );
        }
    }

    #[test]
    fn reserved_missing_and_oversized_contexts_are_refused() {
        for datagram in [
            &b""[..],
            b"\x00payload",
            b"\x40",
            b"\xc0\x00\x00\x00\x40\x00\x00\x00",
        ] {
            assert_eq!(decode_datagram(Bytes::copy_from_slice(datagram)), None);
        }
        // A longer encoding of an in-range value is still that value.
        assert_eq!(
            decode_datagram(Bytes::from_static(b"\x40\x07x")),
            Some((7, Bytes::from_static(b"x")))
        );
    }
}
