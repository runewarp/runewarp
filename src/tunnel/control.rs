//! Tunnel control stream framing: varint stream kinds and JSON Lines messages.
//!
//! Every WebTransport stream on a Tunnel connection starts with a QUIC varint kind. The Tunnel
//! control stream carries one compact JSON object per LF-terminated line, each with a string
//! `type`. Unknown types and unknown fields are ignored so later messages need no path change.

use std::borrow::Cow;
use std::io;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt};

use super::events::{RelayRuntimeGeneration, TunnelEventState};

/// Stream kind of the one Endpoint-opened Tunnel control stream.
pub(super) const KIND_CONTROL: u64 = 0x00;

/// Stream kind of a Relay-opened Visitor TCP stream.
pub(super) const KIND_VISITOR_TCP: u64 = 0x01;

/// Largest control line, including its LF terminator.
pub(super) const MAX_CONTROL_LINE: usize = 4 * 1024;

/// One control-stream message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum ControlMessage {
    /// Relay to Endpoint: the full current Relay state.
    Snapshot(TunnelEventState),
    /// Relay to Endpoint: placement is sealed and the Relay's local work on the connection is done.
    Drain,
    /// Endpoint to Relay: withdraw this connection from placement.
    Withdraw,
    /// Either direction: one step of a link or its context.
    #[cfg(test)]
    Context(super::context::ContextMessage),
    /// Endpoint to Relay, once: the generation it read and the work it can host.
    #[cfg(test)]
    Join {
        generation: RelayRuntimeGeneration,
        offer: super::join::Availability,
    },
    /// Relay to Endpoint, once per offer: the part of it the Relay accepts.
    #[cfg(test)]
    Joined(super::join::Availability),
    /// Relay to Endpoint: what the key of a joined connection may host after a policy change.
    #[cfg(test)]
    Grants(super::join::Availability),
    /// A message type this build does not know; ignored.
    Unknown,
}

/// Why a control line broke the protocol. Each closes the Tunnel connection with code 1.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ControlError {
    /// No LF within [`MAX_CONTROL_LINE`] bytes.
    LineTooLong,
    /// The stream ended inside a line.
    Truncated,
    /// Not a JSON object with a string `type`, or a known message with invalid fields.
    Malformed,
    /// A snapshot `generation` that is not a canonical UUIDv7.
    InvalidGeneration,
}

impl ControlError {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::LineTooLong => "control-line-too-long",
            Self::Truncated => "control-line-truncated",
            Self::Malformed => "malformed-control-message",
            Self::InvalidGeneration => "invalid-generation",
        }
    }
}

/// What reading the next control message produced.
#[derive(Debug)]
pub(super) enum ControlRead {
    Message(ControlMessage),
    /// The peer ended the stream cleanly between lines.
    Ended,
    /// The line broke the protocol.
    Invalid(ControlError),
    /// The stream failed, including a peer reset or connection loss.
    Failed,
}

#[derive(Serialize)]
struct WireOut<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    generation: Option<Cow<'a, str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    replacement_generation: Option<Cow<'a, str>>,
}

#[derive(Deserialize)]
struct Envelope<'a> {
    #[serde(rename = "type", borrow)]
    kind: Cow<'a, str>,
}

#[derive(Deserialize)]
struct WireSnapshot<'a> {
    #[serde(borrow)]
    generation: Cow<'a, str>,
    /// Absent means no hint; `null` or another type fails to deserialize.
    #[serde(default, borrow, deserialize_with = "present_string")]
    replacement_generation: Option<Cow<'a, str>>,
}

fn present_string<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Cow<'de, str>>, D::Error> {
    <Cow<'de, str>>::deserialize(deserializer).map(Some)
}

impl ControlMessage {
    /// One complete control line, LF included.
    pub(super) fn encode(&self) -> Vec<u8> {
        #[cfg(test)]
        match self {
            Self::Context(message) => {
                let mut line = serde_json::to_vec(message).expect("context messages serialize");
                line.push(b'\n');
                return line;
            }
            Self::Join { generation, offer } => {
                return super::join::encode_join(*generation, *offer);
            }
            Self::Joined(effective) => return super::join::encode_joined(*effective),
            Self::Grants(grants) => return super::join::encode_grants(*grants),
            _ => {}
        }
        let wire = match self {
            Self::Snapshot(state) => WireOut {
                kind: "snapshot",
                generation: Some(Cow::Owned(state.relay_generation.to_string())),
                replacement_generation: state
                    .replacement_generation
                    .map(|value| Cow::Owned(value.to_string())),
            },
            Self::Drain => WireOut {
                kind: "drain",
                generation: None,
                replacement_generation: None,
            },
            Self::Withdraw => WireOut {
                kind: "withdraw",
                generation: None,
                replacement_generation: None,
            },
            #[cfg(test)]
            Self::Context(_) | Self::Join { .. } | Self::Joined(_) | Self::Grants(_) => {
                unreachable!("encoded above")
            }
            Self::Unknown => unreachable!("unknown messages are never sent"),
        };
        let mut line = serde_json::to_vec(&wire).expect("control messages serialize");
        line.push(b'\n');
        line
    }

    /// Decode one line without its LF.
    pub(super) fn decode(line: &[u8]) -> Result<Self, ControlError> {
        // serde would map a JSON array onto the fields in order, so require an object first.
        if line.trim_ascii_start().first() != Some(&b'{') {
            return Err(ControlError::Malformed);
        }
        let envelope: Envelope<'_> =
            serde_json::from_slice(line).map_err(|_| ControlError::Malformed)?;
        match envelope.kind.as_ref() {
            "snapshot" => decode_snapshot(line).map(Self::Snapshot),
            "drain" => Ok(Self::Drain),
            "withdraw" => Ok(Self::Withdraw),
            #[cfg(test)]
            "open" | "opened" | "failed" | "cancel" | "offer" | "accept" | "reject" | "close"
            | "too_small" => super::context::ContextMessage::decode(line)
                .map(Self::Context)
                .ok_or(ControlError::Malformed),
            #[cfg(test)]
            "join" => super::join::decode_join(line)
                .map(|(generation, offer)| Self::Join { generation, offer })
                .ok_or(ControlError::Malformed),
            #[cfg(test)]
            "joined" => super::join::decode_availability(line)
                .map(Self::Joined)
                .ok_or(ControlError::Malformed),
            #[cfg(test)]
            "grants" => super::join::decode_availability(line)
                .map(Self::Grants)
                .ok_or(ControlError::Malformed),
            _ => Ok(Self::Unknown),
        }
    }
}

fn decode_snapshot(line: &[u8]) -> Result<TunnelEventState, ControlError> {
    let wire: WireSnapshot<'_> =
        serde_json::from_slice(line).map_err(|_| ControlError::Malformed)?;
    let relay_generation =
        RelayRuntimeGeneration::parse(&wire.generation).ok_or(ControlError::InvalidGeneration)?;
    let replacement_generation = wire
        .replacement_generation
        .map(|value| RelayRuntimeGeneration::parse(&value).ok_or(ControlError::Malformed))
        .transpose()?;
    Ok(TunnelEventState {
        relay_generation,
        replacement_generation,
    })
}

/// Read the next control message. The caller owns the buffer so a cancelled read never loses a
/// partial line.
pub(super) async fn read_control<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    line: &mut Vec<u8>,
) -> ControlRead {
    let limit = (MAX_CONTROL_LINE - line.len()) as u64;
    let read = (&mut *reader).take(limit).read_until(b'\n', line).await;
    match read {
        Err(_) => return ControlRead::Failed,
        Ok(0) if line.is_empty() => return ControlRead::Ended,
        Ok(_) => {}
    }
    if line.last() != Some(&b'\n') {
        if line.len() >= MAX_CONTROL_LINE {
            return ControlRead::Invalid(ControlError::LineTooLong);
        }
        // `take` stopped short of the limit without LF: the stream ended inside the line.
        return ControlRead::Invalid(ControlError::Truncated);
    }
    line.pop();
    let decoded = ControlMessage::decode(line);
    line.clear();
    match decoded {
        Ok(message) => ControlRead::Message(message),
        Err(error) => ControlRead::Invalid(error),
    }
}

/// One stream kind as a one-byte QUIC varint. Every kind defined today is below 64.
pub(super) fn kind_prefix(kind: u64) -> [u8; 1] {
    debug_assert!(kind < 0x40, "one-byte varint");
    [kind as u8]
}

/// Read one QUIC varint from the start of a stream.
pub(super) async fn read_varint<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<u64> {
    let first = reader.read_u8().await?;
    let length = 1_usize << (first >> 6);
    let mut value = u64::from(first & 0x3f);
    for _ in 1..length {
        value = (value << 8) | u64::from(reader.read_u8().await?);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use tokio::io::BufReader;

    use super::{
        ControlError, ControlMessage, ControlRead, MAX_CONTROL_LINE, read_control, read_varint,
    };
    use crate::tunnel::events::{RelayRuntimeGeneration, TunnelEventState};

    const GENERATION: &str = "01928f3e-7b6a-7c3d-8e4f-0123456789ab";
    const REPLACEMENT: &str = "01928f3e-9c1d-7fed-9cba-9876543210fe";

    fn generation(value: &str) -> RelayRuntimeGeneration {
        RelayRuntimeGeneration::parse(value).expect("valid generation")
    }

    async fn read_all(bytes: &[u8]) -> Vec<ControlRead> {
        let mut reader = BufReader::new(bytes);
        let mut line = Vec::new();
        let mut reads = Vec::new();
        loop {
            let read = read_control(&mut reader, &mut line).await;
            let last = !matches!(read, ControlRead::Message(_));
            reads.push(read);
            if last {
                return reads;
            }
        }
    }

    #[test]
    fn messages_have_the_documented_wire_lines() {
        let plain = ControlMessage::Snapshot(TunnelEventState::current(generation(GENERATION)));
        let hinted = ControlMessage::Snapshot(TunnelEventState {
            relay_generation: generation(GENERATION),
            replacement_generation: Some(generation(REPLACEMENT)),
        });

        assert_eq!(
            String::from_utf8(plain.encode()).expect("UTF-8"),
            format!("{{\"type\":\"snapshot\",\"generation\":\"{GENERATION}\"}}\n")
        );
        assert_eq!(
            String::from_utf8(hinted.encode()).expect("UTF-8"),
            format!(
                "{{\"type\":\"snapshot\",\"generation\":\"{GENERATION}\",\"replacement_generation\":\"{REPLACEMENT}\"}}\n"
            )
        );
        assert_eq!(ControlMessage::Drain.encode(), b"{\"type\":\"drain\"}\n");
        assert_eq!(
            ControlMessage::Withdraw.encode(),
            b"{\"type\":\"withdraw\"}\n"
        );
        for message in [
            plain,
            hinted,
            ControlMessage::Drain,
            ControlMessage::Withdraw,
        ] {
            let line = message.encode();
            assert_eq!(ControlMessage::decode(&line[..line.len() - 1]), Ok(message));
        }
    }

    #[test]
    fn every_context_message_survives_the_control_stream() {
        use super::super::context::ContextMessage;
        let caller = crate::generate_endpoint_identity()
            .expect("identity")
            .endpoint_identity;
        for message in [
            ContextMessage::Offer { context: 1, caller },
            ContextMessage::Accept { context: 1 },
            ContextMessage::Close { context: 1 },
            ContextMessage::TooSmall { context: 1 },
        ] {
            let message = ControlMessage::Context(message);
            let line = message.encode();
            assert_eq!(ControlMessage::decode(&line[..line.len() - 1]), Ok(message));
        }
    }

    #[test]
    fn unknown_types_and_fields_are_ignored() {
        let snapshot = format!(r#"{{"future":[1],"type":"snapshot","generation":"{GENERATION}"}}"#);
        assert_eq!(
            ControlMessage::decode(snapshot.as_bytes()),
            Ok(ControlMessage::Snapshot(TunnelEventState::current(
                generation(GENERATION)
            )))
        );
        assert_eq!(
            ControlMessage::decode(br#"{"type":"drain","reason":"x"}"#),
            Ok(ControlMessage::Drain)
        );
        assert_eq!(
            ControlMessage::decode(br#"{"type":"future","generation":7}"#),
            Ok(ControlMessage::Unknown)
        );
    }

    #[test]
    fn malformed_lines_and_invalid_snapshots_are_rejected() {
        let hint = |value: &str| {
            format!(
                r#"{{"type":"snapshot","generation":"{GENERATION}","replacement_generation":{value}}}"#
            )
        };
        for (line, expected) in [
            ("not json".to_owned(), ControlError::Malformed),
            ("[]".to_owned(), ControlError::Malformed),
            // serde maps a JSON array onto struct fields in order; a line must be an object.
            (r#"["withdraw"]"#.to_owned(), ControlError::Malformed),
            (r#"["drain"]"#.to_owned(), ControlError::Malformed),
            (
                format!(r#"["snapshot","{GENERATION}"]"#),
                ControlError::Malformed,
            ),
            ("{}".to_owned(), ControlError::Malformed),
            (r#"{"type":7}"#.to_owned(), ControlError::Malformed),
            (r#"{"type":"snapshot"}"#.to_owned(), ControlError::Malformed),
            (
                r#"{"type":"snapshot","generation":"abc"}"#.to_owned(),
                ControlError::InvalidGeneration,
            ),
            (
                r#"{"type":"snapshot","generation":"01928F3E-7B6A-7C3D-8E4F-0123456789AB"}"#
                    .to_owned(),
                ControlError::InvalidGeneration,
            ),
            (hint("null"), ControlError::Malformed),
            (hint("7"), ControlError::Malformed),
            (hint(r#""abc""#), ControlError::Malformed),
            (
                hint(r#""fedcba9876543210fedcba9876543210""#),
                ControlError::Malformed,
            ),
        ] {
            assert_eq!(
                ControlMessage::decode(line.as_bytes()),
                Err(expected),
                "{line}"
            );
        }
    }

    #[tokio::test]
    async fn reads_lines_until_a_clean_end_between_lines() {
        let mut bytes = ControlMessage::Drain.encode();
        bytes.extend_from_slice(b"{\"type\":\"other\"}\n");
        let reads = read_all(&bytes).await;
        assert!(matches!(
            reads.as_slice(),
            [
                ControlRead::Message(ControlMessage::Drain),
                ControlRead::Message(ControlMessage::Unknown),
                ControlRead::Ended,
            ]
        ));
    }

    #[tokio::test]
    async fn a_line_over_four_kib_or_ending_without_lf_is_invalid() {
        let mut fits = vec![b' '; MAX_CONTROL_LINE - 1 - 16];
        fits.extend_from_slice(b"{\"type\":\"drain\"}");
        fits.push(b'\n');
        assert_eq!(fits.len(), MAX_CONTROL_LINE);
        assert!(matches!(
            read_all(&fits).await.as_slice(),
            [
                ControlRead::Message(ControlMessage::Drain),
                ControlRead::Ended
            ]
        ));

        let mut over = vec![b' '; MAX_CONTROL_LINE - 16];
        over.extend_from_slice(b"{\"type\":\"drain\"}\n");
        assert!(matches!(
            read_all(&over).await.as_slice(),
            [ControlRead::Invalid(ControlError::LineTooLong)]
        ));

        assert!(matches!(
            read_all(b"{\"type\":\"drain\"}").await.as_slice(),
            [ControlRead::Invalid(ControlError::Truncated)]
        ));
    }

    #[tokio::test]
    async fn reads_every_varint_width() {
        for (bytes, value) in [
            (&[0x00][..], 0),
            (&[0x01][..], 1),
            (&[0x40, 0x41][..], 0x41),
            (&[0x80, 0x00, 0x40, 0x00][..], 0x4000),
            (&[0xc0, 0, 0, 0, 0x40, 0, 0, 0][..], 0x4000_0000),
        ] {
            let mut reader = bytes;
            assert_eq!(read_varint(&mut reader).await.expect("varint"), value);
        }
        let mut truncated: &[u8] = &[0x40];
        assert!(read_varint(&mut truncated).await.is_err());
    }
}
