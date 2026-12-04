//! v1 Managed-session snapshot envelope validation.
//!
//! Validates the shared envelope required to accept a downlink snapshot:
//! non-empty opaque revision plus a present `input` object. Role-specific
//! `input` schema checks live in [`super::input`]. Complete snapshot bytes are
//! bounded before any parsing. The envelope keeps `input` as raw JSON borrowed
//! from the event data, so no generic JSON tree is built, after checking it refuses
//! nothing a tree would refuse.

use std::fmt;

use crate::opaque_control_token::{OpaqueControlTokenError, validate_opaque_control_token};
use serde::Deserialize;
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;

use super::limits::{ManagedSessionLimitKind, ManagedSessionLimits};

/// Validated v1 snapshot envelope from an SSE `snapshot` event.
#[derive(Clone, Debug)]
pub(crate) struct SnapshotEnvelope<'a> {
    pub revision: String,
    /// Raw JSON text of the `input` object, borrowed from the event data.
    pub input: &'a RawValue,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum SnapshotError {
    InvalidJson,
    MissingRevision,
    EmptyRevision,
    InvalidRevision(OpaqueControlTokenError),
    MissingInput,
    /// The event type is not kept: it is Control-supplied text and errors reach logs.
    UnknownEventType,
    MissingEventType,
    LimitExceeded {
        limit: ManagedSessionLimitKind,
        value: usize,
        max: usize,
    },
}

impl fmt::Display for SnapshotError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJson => formatter.write_str("snapshot JSON was invalid"),
            Self::MissingRevision => formatter.write_str("snapshot omitted revision"),
            Self::EmptyRevision => formatter.write_str("snapshot revision was empty"),
            Self::InvalidRevision(error) => {
                write!(formatter, "snapshot revision was invalid: {error}")
            }
            Self::MissingInput => {
                formatter.write_str("snapshot input was missing or not an object")
            }
            Self::UnknownEventType => formatter.write_str("unknown SSE event type"),
            Self::MissingEventType => formatter.write_str("SSE event omitted event type"),
            Self::LimitExceeded { limit, value, max } => write!(
                formatter,
                "snapshot {} limit exceeded: value={value} max={max}",
                limit.as_str()
            ),
        }
    }
}

impl std::error::Error for SnapshotError {}

#[derive(Debug, Deserialize)]
struct RawSnapshot<'a> {
    revision: Option<String>,
    #[serde(borrow)]
    input: Option<&'a RawValue>,
}

/// Interpret a completed SSE event as a v1 snapshot envelope.
pub(crate) fn parse_snapshot_event<'a>(
    event_type: Option<&str>,
    data: &'a str,
    limits: &ManagedSessionLimits,
) -> Result<SnapshotEnvelope<'a>, SnapshotError> {
    match event_type {
        Some("snapshot") => {}
        Some(_) => return Err(SnapshotError::UnknownEventType),
        None => return Err(SnapshotError::MissingEventType),
    }

    if data.len() > limits.max_snapshot_bytes {
        return Err(SnapshotError::LimitExceeded {
            limit: ManagedSessionLimitKind::SnapshotBytes,
            value: data.len(),
            max: limits.max_snapshot_bytes,
        });
    }

    // Two passes over at most the byte limit: the first checks `input` as a JSON tree
    // would, the second borrows it raw.
    serde_json::from_str::<CheckedEnvelope>(data).map_err(|_| SnapshotError::InvalidJson)?;
    let raw: RawSnapshot = serde_json::from_str(data).map_err(|_| SnapshotError::InvalidJson)?;
    let revision = raw.revision.ok_or(SnapshotError::MissingRevision)?;
    let revision_chars = revision.chars().count();
    if revision_chars > limits.max_revision_chars {
        return Err(SnapshotError::LimitExceeded {
            limit: ManagedSessionLimitKind::RevisionChars,
            value: revision_chars,
            max: limits.max_revision_chars,
        });
    }
    validate_opaque_control_token(&revision).map_err(|error| match error {
        OpaqueControlTokenError::Empty => SnapshotError::EmptyRevision,
        other => SnapshotError::InvalidRevision(other),
    })?;
    // `null` decodes as absent. A raw value holds no surrounding whitespace, so an object
    // starts with `{`.
    let input = raw.input.ok_or(SnapshotError::MissingInput)?;
    if !input.get().starts_with('{') {
        return Err(SnapshotError::MissingInput);
    }

    Ok(SnapshotEnvelope { revision, input })
}

/// Reads a snapshot the way decoding `input` into a JSON tree would, keeping nothing. That
/// refuses the same `input` content a tree refuses: out-of-range numbers, invalid string
/// escapes and nesting past serde_json's depth limit. Other envelope fields are skipped
/// unread, as the envelope always skipped them.
struct CheckedEnvelope;

impl<'de> Deserialize<'de> for CheckedEnvelope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_struct("snapshot", &[], CheckedEnvelope)
    }
}

impl<'de> Visitor<'de> for CheckedEnvelope {
    type Value = Self;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a snapshot envelope")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self, A::Error> {
        while let Some(is_input) = map.next_key_seed(IsInput)? {
            if is_input {
                map.next_value::<Checked>()?;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(self)
    }

    /// serde also reads a struct from an array: `revision`, then `input`.
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self, A::Error> {
        if seq.next_element::<IgnoredAny>()?.is_some() {
            seq.next_element::<Checked>()?;
            while seq.next_element::<IgnoredAny>()?.is_some() {}
        }
        Ok(self)
    }
}

/// Whether an envelope key is `input`.
struct IsInput;

impl<'de> DeserializeSeed<'de> for IsInput {
    type Value = bool;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<bool, D::Error> {
        deserializer.deserialize_identifier(self)
    }
}

impl<'de> Visitor<'de> for IsInput {
    type Value = bool;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a field name")
    }

    fn visit_str<E: de::Error>(self, key: &str) -> Result<bool, E> {
        Ok(key == "input")
    }
}

/// Any JSON value, fully read as a JSON tree reads it but not kept.
pub(super) struct Checked;

impl<'de> Deserialize<'de> for Checked {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(Checked)
    }
}

impl<'de> Visitor<'de> for Checked {
    type Value = Self;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any JSON value")
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self, A::Error> {
        while seq.next_element::<Checked>()?.is_some() {}
        Ok(self)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self, A::Error> {
        while map.next_entry::<Checked, Checked>()?.is_some() {}
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::{SnapshotError, parse_snapshot_event};
    use crate::managed_session::limits::{ManagedSessionLimitKind, ManagedSessionLimits};

    fn limits() -> ManagedSessionLimits {
        ManagedSessionLimits::default()
    }

    #[test]
    fn accepts_snapshot_with_revision_and_input() {
        let envelope = parse_snapshot_event(
            Some("snapshot"),
            r#"{"revision":"rev-1","input":{"tunnels":[]},"extra":true}"#,
            &limits(),
        )
        .unwrap();
        assert_eq!(envelope.revision, "rev-1");
        assert_eq!(envelope.input.get(), r#"{"tunnels":[]}"#);
    }

    #[test]
    fn rejects_unknown_event_types_and_missing_type() {
        assert_eq!(
            parse_snapshot_event(Some("patch"), "{}", &limits()).unwrap_err(),
            SnapshotError::UnknownEventType
        );
        assert_eq!(
            parse_snapshot_event(None, "{}", &limits()).unwrap_err(),
            SnapshotError::MissingEventType
        );
    }

    #[test]
    fn rejects_invalid_json_missing_fields_and_empty_revision() {
        assert_eq!(
            parse_snapshot_event(Some("snapshot"), "{", &limits()).unwrap_err(),
            SnapshotError::InvalidJson
        );
        assert_eq!(
            parse_snapshot_event(Some("snapshot"), r#"{"input":{}}"#, &limits()).unwrap_err(),
            SnapshotError::MissingRevision
        );
        assert_eq!(
            parse_snapshot_event(Some("snapshot"), r#"{"revision":"","input":{}}"#, &limits())
                .unwrap_err(),
            SnapshotError::EmptyRevision
        );
        assert_eq!(
            parse_snapshot_event(Some("snapshot"), r#"{"revision":"rev-1"}"#, &limits())
                .unwrap_err(),
            SnapshotError::MissingInput
        );
        let invalid_input = parse_snapshot_event(
            Some("snapshot"),
            r#"{"revision":"rev-1","input":null}"#,
            &limits(),
        )
        .unwrap_err();
        assert_eq!(invalid_input, SnapshotError::MissingInput);
        for input in ["[]", "\"{}\"", "1", "true"] {
            let payload = format!(r#"{{"revision":"rev-1","input":{input}}}"#);
            assert_eq!(
                parse_snapshot_event(Some("snapshot"), &payload, &limits()).unwrap_err(),
                SnapshotError::MissingInput,
                "{input}"
            );
        }
        let spaced = parse_snapshot_event(
            Some("snapshot"),
            "{\"revision\":\"rev-1\",\"input\" : \n {\"tunnels\":[]} }",
            &limits(),
        )
        .unwrap();
        assert_eq!(spaced.input.get(), r#"{"tunnels":[]}"#);
        assert_eq!(
            invalid_input.to_string(),
            "snapshot input was missing or not an object"
        );
    }

    #[test]
    fn rejects_revision_with_whitespace_or_oversize() {
        assert!(matches!(
            parse_snapshot_event(
                Some("snapshot"),
                r#"{"revision":"bad rev","input":{}}"#,
                &limits()
            )
            .unwrap_err(),
            SnapshotError::InvalidRevision(_)
        ));
        let oversize = "a".repeat(crate::opaque_control_token::OPAQUE_CONTROL_TOKEN_MAX_CHARS + 1);
        let payload = format!(r#"{{"revision":"{oversize}","input":{{}}}}"#);
        assert!(matches!(
            parse_snapshot_event(Some("snapshot"), &payload, &limits()).unwrap_err(),
            SnapshotError::LimitExceeded {
                limit: ManagedSessionLimitKind::RevisionChars,
                ..
            }
        ));
    }

    #[test]
    fn rejects_oversize_snapshot_bytes_before_json_work() {
        let limits = ManagedSessionLimits {
            max_snapshot_bytes: 32,
            ..ManagedSessionLimits::default()
        };
        let payload = format!(
            r#"{{"revision":"rev-1","input":{{"pad":"{}"}}}}"#,
            "x".repeat(64)
        );
        assert_eq!(
            parse_snapshot_event(Some("snapshot"), &payload, &limits).unwrap_err(),
            SnapshotError::LimitExceeded {
                limit: ManagedSessionLimitKind::SnapshotBytes,
                value: payload.len(),
                max: 32,
            }
        );
    }

    #[test]
    fn rejects_a_snapshot_over_the_4_mib_default_before_parsing() {
        // Not JSON at all: only a check made before parsing can name the byte limit.
        let payload = "x".repeat(4 * 1024 * 1024 + 1);
        assert_eq!(
            parse_snapshot_event(Some("snapshot"), &payload, &limits()).unwrap_err(),
            SnapshotError::LimitExceeded {
                limit: ManagedSessionLimitKind::SnapshotBytes,
                value: 4 * 1024 * 1024 + 1,
                max: 4 * 1024 * 1024,
            }
        );
        let at_limit = "x".repeat(4 * 1024 * 1024);
        assert_eq!(
            parse_snapshot_event(Some("snapshot"), &at_limit, &limits()).unwrap_err(),
            SnapshotError::InvalidJson
        );
    }

    #[test]
    fn input_a_json_tree_refused_still_fails_the_session() {
        /// The envelope before #290, which decoded `input` into a `Value` tree.
        #[derive(serde::Deserialize)]
        struct Before {
            #[allow(dead_code)]
            revision: Option<String>,
            #[allow(dead_code)]
            input: Option<serde_json::Value>,
        }
        let nested = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
        let mut inputs = vec![
            r#"{"x":1e400}"#.to_owned(),
            r#"{"x":"\ud800"}"#.to_owned(),
            r#"{"\ud800":1}"#.to_owned(),
            r#"{"x":[1,2,{"y":-1e999}]}"#.to_owned(),
        ];
        inputs.extend((118..=132).map(|depth| format!(r#"{{"x":{}}}"#, nested(depth))));
        let mut refused = 0;
        for input in inputs {
            let payload = format!(r#"{{"revision":"rev-1","input":{input}}}"#);
            let before = serde_json::from_str::<Before>(&payload);
            let now = parse_snapshot_event(Some("snapshot"), &payload, &limits());
            match before {
                Ok(_) => assert!(now.is_ok(), "{input}"),
                Err(_) => {
                    refused += 1;
                    assert_eq!(now.unwrap_err(), SnapshotError::InvalidJson, "{input}");
                }
            }
        }
        assert!(
            refused > 4,
            "the depth range must cross the recursion limit"
        );

        // Unknown envelope fields were skipped unchecked before, and still are.
        let payload = format!(
            r#"{{"revision":"rev-1","input":{{}},"x":1e400,"y":{}}}"#,
            nested(200)
        );
        assert!(serde_json::from_str::<Before>(&payload).is_ok());
        parse_snapshot_event(Some("snapshot"), &payload, &limits()).unwrap();
    }
}
