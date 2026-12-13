//! Datagram contexts on one Tunnel connection: the datagram codec, and the control messages that
//! open and close links on them.
//!
//! The Relay names each context with an ID of its own per connection. Every Tunnel datagram
//! payload is that ID as a QUIC varint followed by exactly one opaque packet;
//! `web-transport-quinn` prefixes it with the session ID.

use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};

use crate::EndpointIdentity;

/// The first context ID on a connection. `0` is reserved.
pub(super) const FIRST_CONTEXT: u64 = 1;

/// The largest context ID: the largest value a 4-byte QUIC varint holds. A connection that has
/// issued it opens no further contexts.
pub(super) const MAX_CONTEXT: u64 = (1 << 30) - 1;

/// Most bytes a context ID adds in front of a packet. Size gates always assume all of them, so
/// the largest packet does not depend on the ID.
pub(super) const CONTEXT_OVERHEAD: usize = 4;

/// The packet every connection on a link's way must carry whole: a 1,200-byte UDP message, 8
/// bytes of flow ID, the inner session ID byte and 38 bytes of inner QUIC.
pub(crate) const LINK_PACKET: usize = 1_247;

/// The largest link request ID: the largest integer every JSON reader holds exactly. An Endpoint
/// that has sent it requests no further links on that connection.
pub(super) const MAX_REQUEST: u64 = (1 << 53) - 1;

/// A control message about links and the contexts that carry them.
///
/// A caller numbers its requests and the Relay numbers the contexts on each connection, so
/// neither peer ever picks an ID the other may also pick. Each `open` gets exactly one `opened`
/// or `failed`, and each `offer` exactly one `accept`, `reject` or `close`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub(super) enum ContextMessage {
    /// Caller to Relay: link to `target` within `timeout_ms` from now.
    Open {
        request: u64,
        #[serde(with = "identity_text")]
        target: EndpointIdentity,
        timeout_ms: u64,
    },
    /// Relay to caller: the link runs on `context`.
    Opened { request: u64, context: u64 },
    /// Relay to caller: there is no link.
    Failed { request: u64, reason: LinkRefusal },
    /// Caller to Relay: stop. It may cross either answer.
    Cancel { request: u64 },
    /// Relay to host: `caller` asks for a link on `context`.
    Offer {
        context: u64,
        #[serde(with = "identity_text")]
        caller: EndpointIdentity,
    },
    /// Host to Relay.
    Accept { context: u64 },
    /// Host to Relay.
    Reject { context: u64, reason: LinkRefusal },
    /// Either direction.
    Close { context: u64 },
    /// Relay to an Endpoint: a packet it sent on `context` was too large for the other leg.
    #[serde(rename = "too_small")]
    TooSmall { context: u64 },
}

/// Why there is no link. The values rank how much each tells the caller.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LinkRefusal {
    /// The caller gave up first.
    Cancelled = 0,
    /// Nobody answered in time.
    Timeout = 2,
    /// A limit is full.
    Busy = 3,
    /// A connection on the way does not carry [`LINK_PACKET`] bytes whole.
    TooSmall = 4,
    /// The target is unknown, denied or offline. The caller never learns which. A reason from a
    /// newer peer reads as this one too.
    #[serde(other)]
    Unavailable = 1,
}

mod identity_text {
    use serde::{Deserialize as _, Deserializer, Serializer, de::Error as _};

    use crate::EndpointIdentity;

    pub(super) fn serialize<S: Serializer>(
        identity: &EndpointIdentity,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_str(identity)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<EndpointIdentity, D::Error> {
        let text = std::borrow::Cow::<'de, str>::deserialize(deserializer)?;
        text.parse().map_err(D::Error::custom)
    }
}

impl ContextMessage {
    /// Decode one of these messages. `None` when a field is missing, malformed or out of range.
    pub(super) fn decode(line: &[u8]) -> Option<Self> {
        let message: Self = serde_json::from_slice(line).ok()?;
        let in_range = |id: Option<u64>, max| id.is_none_or(|id| (1..=max).contains(&id));
        let timed = !matches!(message, Self::Open { timeout_ms: 0, .. });
        (in_range(message.context(), MAX_CONTEXT)
            && in_range(message.request(), MAX_REQUEST)
            && timed)
            .then_some(message)
    }

    pub(super) fn context(&self) -> Option<u64> {
        match self {
            Self::Opened { context, .. }
            | Self::Offer { context, .. }
            | Self::Accept { context }
            | Self::Reject { context, .. }
            | Self::Close { context }
            | Self::TooSmall { context } => Some(*context),
            Self::Open { .. } | Self::Failed { .. } | Self::Cancel { .. } => None,
        }
    }

    fn request(&self) -> Option<u64> {
        match self {
            Self::Open { request, .. }
            | Self::Opened { request, .. }
            | Self::Failed { request, .. }
            | Self::Cancel { request } => Some(*request),
            _ => None,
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
    use super::{ContextMessage, LinkRefusal, MAX_CONTEXT, decode_datagram, encode_datagram};
    use crate::EndpointIdentity;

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

    fn peer() -> EndpointIdentity {
        EndpointIdentity::from_subject_public_key_info(b"peer")
    }

    /// Every message a link uses, with its exact line.
    fn wire_lines() -> Vec<(ContextMessage, String)> {
        let peer = peer();
        vec![
            (
                ContextMessage::Open {
                    request: 1,
                    target: peer.clone(),
                    timeout_ms: 5_000,
                },
                format!(r#"{{"type":"open","request":1,"target":"{peer}","timeout_ms":5000}}"#),
            ),
            (
                ContextMessage::Opened {
                    request: 9_007_199_254_740_991,
                    context: 64,
                },
                r#"{"type":"opened","request":9007199254740991,"context":64}"#.to_owned(),
            ),
            (
                ContextMessage::Failed {
                    request: 2,
                    reason: LinkRefusal::TooSmall,
                },
                r#"{"type":"failed","request":2,"reason":"too_small"}"#.to_owned(),
            ),
            (
                ContextMessage::Cancel { request: 3 },
                r#"{"type":"cancel","request":3}"#.to_owned(),
            ),
            (
                ContextMessage::Offer {
                    context: 1,
                    caller: peer.clone(),
                },
                format!(r#"{{"type":"offer","context":1,"caller":"{peer}"}}"#),
            ),
            (
                ContextMessage::Accept { context: 64 },
                r#"{"type":"accept","context":64}"#.to_owned(),
            ),
            (
                ContextMessage::Reject {
                    context: 2,
                    reason: LinkRefusal::Busy,
                },
                r#"{"type":"reject","context":2,"reason":"busy"}"#.to_owned(),
            ),
            (
                ContextMessage::Close {
                    context: 1_073_741_823,
                },
                r#"{"type":"close","context":1073741823}"#.to_owned(),
            ),
            (
                ContextMessage::TooSmall { context: 5 },
                r#"{"type":"too_small","context":5}"#.to_owned(),
            ),
        ]
    }

    #[test]
    fn link_messages_have_fixed_wire_lines() {
        for (message, line) in wire_lines() {
            let message = ControlMessage::Context(message);
            assert_eq!(message.encode(), format!("{line}\n").into_bytes());
            assert_eq!(ControlMessage::decode(line.as_bytes()), Ok(message.clone()));
            // A later field is ignored wherever it stands.
            let extended = line.replacen('{', r#"{"later":[1],"#, 1);
            assert_eq!(ControlMessage::decode(extended.as_bytes()), Ok(message));
        }
        for (reason, name) in [
            (LinkRefusal::Unavailable, "unavailable"),
            (LinkRefusal::Timeout, "timeout"),
            (LinkRefusal::Cancelled, "cancelled"),
            // A reason this build does not know says no more than that the link is unavailable.
            (LinkRefusal::Unavailable, "later"),
        ] {
            assert_eq!(
                ControlMessage::decode(
                    format!(r#"{{"type":"failed","request":1,"reason":"{name}"}}"#).as_bytes()
                ),
                Ok(ControlMessage::Context(ContextMessage::Failed {
                    request: 1,
                    reason
                }))
            );
        }
    }

    #[test]
    fn every_link_message_needs_each_field_in_range() {
        let peer = peer();
        let mut lines: Vec<String> = [
            r#"{"type":"offer","context":0,"caller":"PEER"}"#,
            r#"{"type":"offer","context":1}"#,
            r#"{"type":"offer","context":1,"caller":"home"}"#,
            r#"{"type":"accept"}"#,
            r#"{"type":"accept","context":1073741824}"#,
            r#"{"type":"reject","context":-1,"reason":"busy"}"#,
            r#"{"type":"reject","context":1}"#,
            r#"{"type":"close","context":"1"}"#,
            r#"{"type":"close","context":null}"#,
            r#"{"type":"too_small","context":0}"#,
            r#"{"type":"too_small"}"#,
            r#"{"type":"open","request":0,"target":"PEER","timeout_ms":1}"#,
            r#"{"type":"open","request":9007199254740992,"target":"PEER","timeout_ms":1}"#,
            r#"{"type":"open","request":1,"target":"PEER","timeout_ms":0}"#,
            r#"{"type":"open","request":1,"target":"PEER"}"#,
            r#"{"type":"open","request":1,"timeout_ms":1}"#,
            r#"{"type":"opened","request":1}"#,
            r#"{"type":"opened","request":1,"context":0}"#,
            r#"{"type":"opened","context":1}"#,
            r#"{"type":"failed","request":1}"#,
            r#"{"type":"failed","request":1,"reason":7}"#,
            r#"{"type":"cancel"}"#,
            r#"{"type":"cancel","request":1.5}"#,
        ]
        .map(|line| line.replace("PEER", &peer.to_string()))
        .to_vec();
        // The identity text form has one spelling.
        lines.push(format!(
            r#"{{"type":"offer","context":1,"caller":"{}"}}"#,
            peer.to_string().to_uppercase()
        ));
        for line in lines {
            assert_eq!(
                ControlMessage::decode(line.as_bytes()),
                Err(ControlError::Malformed),
                "{line}"
            );
        }
    }
}
