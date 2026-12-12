//! Tunnel control stream framing: varint stream kinds and JSON Lines messages.
//!
//! Every WebTransport stream on a Tunnel connection starts with a QUIC varint kind. The Tunnel
//! control stream carries one compact JSON object per LF-terminated line, each with a string
//! `type`. Unknown types and unknown fields are ignored so later messages need no path change.

use std::borrow::Cow;
use std::io;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt};

use super::association::{FIRST_CONTEXT, MAX_CONTEXT};
use super::events::{RelayRuntimeGeneration, TunnelEventState};
use crate::PublicHostname;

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
    /// Relay to Endpoint: a Visitor association for `hostname` uses `context` from now on. There
    /// is no accept: its datagrams follow at once.
    AssociationOpen {
        context: u64,
        hostname: PublicHostname,
    },
    /// Endpoint to Relay: the Endpoint refused the association.
    AssociationReject {
        context: u64,
        reason: AssociationRejectReason,
    },
    /// Either direction: the association has ended. Idempotent.
    AssociationClose {
        context: u64,
        reason: AssociationCloseReason,
    },
    /// A message type this build does not know; ignored.
    Unknown,
}

/// Why the Endpoint refused an association.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AssociationRejectReason {
    /// No Service carries QUIC for the hostname.
    NoService,
    /// The Endpoint cannot take the association now: size gate, budget or backend socket.
    Unavailable,
}

impl AssociationRejectReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::NoService => "no_service",
            Self::Unavailable => "unavailable",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "no_service" => Some(Self::NoService),
            "unavailable" => Some(Self::Unavailable),
            _ => None,
        }
    }
}

/// Why an association ended. Informational: no peer acts on it, and an unknown reason reads as
/// [`Self::Other`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AssociationCloseReason {
    /// No datagram in either direction for the idle timeout.
    Idle,
    /// The Relay saw no confirmation from the Visitor in time, or had no room to confirm it.
    Unconfirmed,
    /// The Endpoint's backend socket failed.
    Backend,
    /// The local side is closing the association for its own reasons.
    Closed,
    /// A reason this build does not know.
    Other,
}

impl AssociationCloseReason {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Unconfirmed => "unconfirmed",
            Self::Backend => "backend",
            Self::Closed | Self::Other => "closed",
        }
    }

    fn parse(value: &str) -> Self {
        match value {
            "idle" => Self::Idle,
            "unconfirmed" => Self::Unconfirmed,
            "backend" => Self::Backend,
            "closed" => Self::Closed,
            _ => Self::Other,
        }
    }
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
struct WireAssociation<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    context: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    hostname: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
}

#[derive(Deserialize)]
struct WireOpen<'a> {
    context: u64,
    #[serde(borrow)]
    hostname: Cow<'a, str>,
}

#[derive(Deserialize)]
struct WireEnded<'a> {
    context: u64,
    #[serde(borrow)]
    reason: Cow<'a, str>,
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
        let association = |kind, context: &u64, hostname: Option<&PublicHostname>, reason| {
            serde_json::to_vec(&WireAssociation {
                kind,
                context: *context,
                hostname: hostname.map(PublicHostname::as_str),
                reason,
            })
        };
        let association = match self {
            Self::AssociationOpen { context, hostname } => Some(association(
                "association_open",
                context,
                Some(hostname),
                None,
            )),
            Self::AssociationReject { context, reason } => Some(association(
                "association_reject",
                context,
                None,
                Some(reason.as_str()),
            )),
            Self::AssociationClose { context, reason } => Some(association(
                "association_close",
                context,
                None,
                Some(reason.as_str()),
            )),
            _ => None,
        };
        if let Some(line) = association {
            let mut line = line.expect("control messages serialize");
            line.push(b'\n');
            return line;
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
            Self::AssociationOpen { .. }
            | Self::AssociationReject { .. }
            | Self::AssociationClose { .. } => unreachable!("encoded above"),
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
            "association_open" => {
                let wire: WireOpen<'_> =
                    serde_json::from_slice(line).map_err(|_| ControlError::Malformed)?;
                let hostname = PublicHostname::try_from(wire.hostname.as_ref())
                    .map_err(|_| ControlError::Malformed)?;
                Ok(Self::AssociationOpen {
                    context: context(wire.context)?,
                    hostname,
                })
            }
            "association_reject" => {
                let wire: WireEnded<'_> =
                    serde_json::from_slice(line).map_err(|_| ControlError::Malformed)?;
                Ok(Self::AssociationReject {
                    context: context(wire.context)?,
                    reason: AssociationRejectReason::parse(&wire.reason)
                        .ok_or(ControlError::Malformed)?,
                })
            }
            "association_close" => {
                let wire: WireEnded<'_> =
                    serde_json::from_slice(line).map_err(|_| ControlError::Malformed)?;
                Ok(Self::AssociationClose {
                    context: context(wire.context)?,
                    reason: AssociationCloseReason::parse(&wire.reason),
                })
            }
            _ => Ok(Self::Unknown),
        }
    }
}

fn context(value: u64) -> Result<u64, ControlError> {
    if (FIRST_CONTEXT..=MAX_CONTEXT).contains(&value) {
        Ok(value)
    } else {
        Err(ControlError::Malformed)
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
        AssociationCloseReason, AssociationRejectReason, ControlError, ControlMessage, ControlRead,
        MAX_CONTROL_LINE, read_control, read_varint,
    };
    use crate::PublicHostname;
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
    fn association_messages_have_the_documented_wire_lines() {
        let hostname = PublicHostname::try_from("photos.example.com").expect("hostname");
        for (message, line) in [
            (
                ControlMessage::AssociationOpen {
                    context: 1,
                    hostname,
                },
                r#"{"type":"association_open","context":1,"hostname":"photos.example.com"}"#,
            ),
            (
                ControlMessage::AssociationReject {
                    context: 2,
                    reason: AssociationRejectReason::NoService,
                },
                r#"{"type":"association_reject","context":2,"reason":"no_service"}"#,
            ),
            (
                ControlMessage::AssociationReject {
                    context: 3,
                    reason: AssociationRejectReason::Unavailable,
                },
                r#"{"type":"association_reject","context":3,"reason":"unavailable"}"#,
            ),
            (
                ControlMessage::AssociationClose {
                    context: 1_073_741_823,
                    reason: AssociationCloseReason::Idle,
                },
                r#"{"type":"association_close","context":1073741823,"reason":"idle"}"#,
            ),
        ] {
            assert_eq!(message.encode(), format!("{line}\n").into_bytes());
            assert_eq!(ControlMessage::decode(line.as_bytes()), Ok(message));
        }
        assert_eq!(
            ControlMessage::decode(
                br#"{"type":"association_close","context":4,"reason":"later","x":1}"#
            ),
            Ok(ControlMessage::AssociationClose {
                context: 4,
                reason: AssociationCloseReason::Other,
            })
        );
    }

    #[test]
    fn association_messages_need_a_valid_context_hostname_and_reason() {
        for line in [
            r#"{"type":"association_open","context":0,"hostname":"a.example"}"#,
            r#"{"type":"association_open","context":1073741824,"hostname":"a.example"}"#,
            r#"{"type":"association_open","context":-1,"hostname":"a.example"}"#,
            r#"{"type":"association_open","context":"1","hostname":"a.example"}"#,
            r#"{"type":"association_open","context":1}"#,
            r#"{"type":"association_open","context":1,"hostname":"*.example"}"#,
            r#"{"type":"association_open","context":1,"hostname":"not a host"}"#,
            r#"{"type":"association_reject","context":1,"reason":"busy"}"#,
            r#"{"type":"association_reject","context":1}"#,
            r#"{"type":"association_close","context":1}"#,
            r#"{"type":"association_close","context":1,"reason":7}"#,
            r#"{"type":"association_close","reason":"idle"}"#,
        ] {
            assert_eq!(
                ControlMessage::decode(line.as_bytes()),
                Err(ControlError::Malformed),
                "{line}"
            );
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
