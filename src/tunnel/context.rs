//! Datagram contexts on one Tunnel connection: the datagram codec and the control messages.
//!
//! The Relay names each context with an ID of its own per connection. Every Tunnel datagram
//! payload is that ID as a QUIC varint followed by exactly one opaque packet;
//! `web-transport-quinn` prefixes it with the session ID.

use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};

/// The first context ID on a connection. `0` is reserved.
pub(super) const FIRST_CONTEXT: u64 = 1;

/// The largest context ID: the largest value a 4-byte QUIC varint holds. A connection that has
/// issued it opens no further contexts.
pub(super) const MAX_CONTEXT: u64 = (1 << 30) - 1;

/// Most bytes a context ID adds in front of a packet. Size gates always assume all of them, so
/// the largest packet does not depend on the ID.
pub(super) const CONTEXT_OVERHEAD: usize = 4;

/// A control message about one context. The Relay offers, the Endpoint answers once, and either
/// side may close.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", content = "context", rename_all = "lowercase")]
pub(super) enum ContextMessage {
    Offer(u64),
    Accept(u64),
    Reject(u64),
    Close(u64),
}

impl ContextMessage {
    /// Decode one of these messages. `None` without a valid context ID.
    pub(super) fn decode(line: &[u8]) -> Option<Self> {
        let message: Self = serde_json::from_slice(line).ok()?;
        (FIRST_CONTEXT..=MAX_CONTEXT)
            .contains(&message.context())
            .then_some(message)
    }

    pub(super) fn context(self) -> u64 {
        match self {
            Self::Offer(context)
            | Self::Accept(context)
            | Self::Reject(context)
            | Self::Close(context) => context,
        }
    }
}

/// One Tunnel datagram payload: `context` as a QUIC varint, then `packet`.
pub(super) fn encode_datagram(context: u64, packet: &[u8]) -> Bytes {
    debug_assert!((FIRST_CONTEXT..=MAX_CONTEXT).contains(&context));
    let mut datagram = BytesMut::with_capacity(CONTEXT_OVERHEAD + packet.len());
    if context < 1 << 6 {
        datagram.put_u8(context as u8);
    } else if context < 1 << 14 {
        datagram.put_u16(context as u16 | 0x4000);
    } else {
        datagram.put_u32(context as u32 | 0x8000_0000);
    }
    datagram.put_slice(packet);
    datagram.freeze()
}

/// Split a Tunnel datagram payload into its context ID and packet. `None` for a missing,
/// truncated or reserved ID, or one above [`MAX_CONTEXT`].
pub(super) fn decode_datagram(mut datagram: Bytes) -> Option<(u64, Bytes)> {
    let first = *datagram.first()?;
    let length = 1_usize << (first >> 6);
    let context = datagram
        .get(1..length)?
        .iter()
        .fold(u64::from(first & 0x3f), |value, byte| {
            (value << 8) | u64::from(*byte)
        });
    (FIRST_CONTEXT..=MAX_CONTEXT)
        .contains(&context)
        .then(|| (context, datagram.split_off(length)))
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::super::control::{ControlError, ControlMessage};
    use super::{ContextMessage, MAX_CONTEXT, decode_datagram, encode_datagram};

    #[test]
    fn datagrams_carry_a_varint_context_then_the_packet() {
        for (context, wire) in [
            (1, &b"\x01hi"[..]),
            (63, b"\x3fhi"),
            (64, b"\x40\x40hi"),
            (16_383, b"\x7f\xffhi"),
            (16_384, b"\x80\x00\x40\x00hi"),
            (1_073_741_823, b"\xbf\xff\xff\xffhi"),
        ] {
            assert_eq!(&encode_datagram(context, b"hi")[..], wire);
            assert_eq!(
                decode_datagram(Bytes::from_static(wire)),
                Some((context, Bytes::from_static(b"hi")))
            );
        }
        assert_eq!(MAX_CONTEXT, 1_073_741_823);
        // An empty packet is a packet, and a longer encoding of an ID is still that ID.
        assert_eq!(
            decode_datagram(Bytes::from_static(b"\x01")),
            Some((1, Bytes::new()))
        );
        assert_eq!(
            decode_datagram(Bytes::from_static(b"\xc0\0\0\0\0\0\0\x07x")),
            Some((7, Bytes::from_static(b"x")))
        );
    }

    #[test]
    fn missing_truncated_reserved_and_oversized_contexts_are_refused() {
        for wire in [
            &b""[..],
            b"\x00packet",
            b"\x40",
            b"\x80\x00\x40",
            b"\xc0\x00\x00\x00\x40\x00\x00",
            b"\xc0\x00\x00\x00\x40\x00\x00\x00packet",
            b"\xff\xff\xff\xff\xff\xff\xff\xffpacket",
        ] {
            assert_eq!(decode_datagram(Bytes::copy_from_slice(wire)), None);
        }
    }

    #[test]
    fn context_messages_have_fixed_wire_lines() {
        for (message, line) in [
            (ContextMessage::Offer(1), r#"{"type":"offer","context":1}"#),
            (
                ContextMessage::Accept(64),
                r#"{"type":"accept","context":64}"#,
            ),
            (
                ContextMessage::Reject(2),
                r#"{"type":"reject","context":2}"#,
            ),
            (
                ContextMessage::Close(1_073_741_823),
                r#"{"type":"close","context":1073741823}"#,
            ),
        ] {
            let message = ControlMessage::Context(message);
            assert_eq!(message.encode(), format!("{line}\n").into_bytes());
            assert_eq!(ControlMessage::decode(line.as_bytes()), Ok(message));
        }
        assert_eq!(
            ControlMessage::decode(br#"{"later":true,"context":3,"type":"offer"}"#),
            Ok(ControlMessage::Context(ContextMessage::Offer(3)))
        );
    }

    #[test]
    fn context_messages_need_a_context_in_range() {
        for line in [
            r#"{"type":"offer"}"#,
            r#"{"type":"offer","context":0}"#,
            r#"{"type":"accept","context":1073741824}"#,
            r#"{"type":"reject","context":-1}"#,
            r#"{"type":"close","context":"1"}"#,
            r#"{"type":"close","context":null}"#,
        ] {
            assert_eq!(
                ControlMessage::decode(line.as_bytes()),
                Err(ControlError::Malformed),
                "{line}"
            );
        }
    }
}
