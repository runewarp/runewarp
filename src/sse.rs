//! Server-Sent Events framing shared by Managed-session downlinks and the Tunnel event stream.
//!
//! Implements the framing half of Runewarp's SSE profile (`docs/sse.md`). Parses the standard SSE
//! wire format. Comment keepalives are reported as activity but never
//! dispatch an event. `id` and `retry` fields are accepted and ignored so they cannot steer
//! revision or reconnect behavior. Line, event-type, and accumulated data sizes are enforced
//! incrementally across fragmented chunks.

use std::fmt;

/// Size bounds enforced by [`SseParser`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SseLimits {
    pub max_line_bytes: usize,
    pub max_event_type_bytes: usize,
    pub max_event_data_bytes: usize,
}

/// Named SSE bound for rejection errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SseLimitKind {
    Line,
    EventType,
    EventData,
}

impl SseLimitKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Line => "line-bytes",
            Self::EventType => "event-type-bytes",
            Self::EventData => "event-data-bytes",
        }
    }
}

/// One complete SSE event after a blank-line dispatch boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SseEvent {
    pub event_type: Option<String>,
    pub data: String,
}

/// Incremental SSE framing parser.
#[derive(Debug)]
pub(crate) struct SseParser {
    limits: SseLimits,
    pending: Vec<u8>,
    event_type: Option<String>,
    data: String,
    has_data: bool,
    saw_cr: bool,
}

/// Outcome of feeding bytes into [`SseParser`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum SseParseItem {
    /// Colon-prefixed comment line (keepalive or other).
    Comment,
    /// Complete event dispatched by a blank line.
    Event(SseEvent),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum SseParseError {
    InvalidUtf8,
    LimitExceeded {
        limit: SseLimitKind,
        value: usize,
        max: usize,
    },
}

impl fmt::Display for SseParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUtf8 => formatter.write_str("SSE stream contained invalid UTF-8"),
            Self::LimitExceeded { limit, value, max } => write!(
                formatter,
                "SSE {} limit exceeded: value={value} max={max}",
                limit.as_str()
            ),
        }
    }
}

impl std::error::Error for SseParseError {}

impl SseParser {
    pub fn new(limits: SseLimits) -> Self {
        Self {
            limits,
            pending: Vec::new(),
            event_type: None,
            data: String::new(),
            has_data: false,
            saw_cr: false,
        }
    }

    /// Feed newly received SSE bytes and return any completed items in order.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<SseParseItem>, SseParseError> {
        let mut items = Vec::new();
        let mut rest = chunk;

        if self.saw_cr {
            let Some(&first) = rest.first() else {
                return Ok(items);
            };
            self.saw_cr = false;
            self.finish_line(&mut items)?;
            if first == b'\n' {
                rest = &rest[1..];
            }
        }

        while !rest.is_empty() {
            let split = rest.iter().position(|&byte| byte == b'\n' || byte == b'\r');
            let span = match split {
                Some(index) => &rest[..index],
                None => rest,
            };

            if !span.is_empty() {
                let next_len = self.pending.len().saturating_add(span.len());
                if next_len > self.limits.max_line_bytes {
                    return Err(SseParseError::LimitExceeded {
                        limit: SseLimitKind::Line,
                        value: self.limits.max_line_bytes.saturating_add(1),
                        max: self.limits.max_line_bytes,
                    });
                }
                self.pending.extend_from_slice(span);
            }

            let Some(index) = split else {
                break;
            };

            match rest[index] {
                b'\n' => {
                    self.finish_line(&mut items)?;
                    rest = &rest[index + 1..];
                }
                b'\r' => {
                    rest = &rest[index + 1..];
                    match rest.first() {
                        Some(&b'\n') => {
                            self.finish_line(&mut items)?;
                            rest = &rest[1..];
                        }
                        Some(_) => {
                            // Lone CR ends a line; the next byte starts the following line.
                            self.finish_line(&mut items)?;
                        }
                        None => {
                            // CR at chunk end may pair with a leading LF in the next chunk.
                            self.saw_cr = true;
                        }
                    }
                }
                _ => unreachable!("split only matches LF or CR"),
            }
        }

        Ok(items)
    }

    fn finish_line(&mut self, items: &mut Vec<SseParseItem>) -> Result<(), SseParseError> {
        let result = self.process_pending_line(items);
        self.pending.clear();
        result
    }

    fn process_pending_line(&mut self, items: &mut Vec<SseParseItem>) -> Result<(), SseParseError> {
        if self.pending.is_empty() {
            if self.event_type.is_some() || self.has_data {
                items.push(SseParseItem::Event(self.dispatch_event()));
            }
            return Ok(());
        }

        let line = std::str::from_utf8(&self.pending).map_err(|_| SseParseError::InvalidUtf8)?;
        if line.starts_with(':') {
            items.push(SseParseItem::Comment);
            return Ok(());
        }

        let (field, value) = match line.split_once(':') {
            Some((field, rest)) => {
                let value = rest.strip_prefix(' ').unwrap_or(rest);
                (field, value)
            }
            None => (line, ""),
        };

        match field {
            "event" => {
                if value.len() > self.limits.max_event_type_bytes {
                    return Err(SseParseError::LimitExceeded {
                        limit: SseLimitKind::EventType,
                        value: value.len(),
                        max: self.limits.max_event_type_bytes,
                    });
                }
                self.event_type = Some(value.to_owned());
            }
            "data" => {
                let next = self
                    .data
                    .len()
                    .saturating_add(usize::from(self.has_data))
                    .saturating_add(value.len());
                if next > self.limits.max_event_data_bytes {
                    return Err(SseParseError::LimitExceeded {
                        limit: SseLimitKind::EventData,
                        value: next,
                        max: self.limits.max_event_data_bytes,
                    });
                }
                if self.has_data {
                    self.data.push('\n');
                }
                self.data.push_str(value);
                self.has_data = true;
            }
            "id" | "retry" => {
                // Accepted and ignored: Core owns revision equality and reconnect timing.
            }
            _ => {
                // Unknown fields are ignored per the SSE grammar.
            }
        }
        Ok(())
    }

    fn dispatch_event(&mut self) -> SseEvent {
        let event_type = self.event_type.take();
        let data = std::mem::take(&mut self.data);
        self.has_data = false;
        SseEvent { event_type, data }
    }
}

#[cfg(test)]
mod tests {
    use super::{SseLimitKind, SseLimits, SseParseError, SseParseItem, SseParser};

    const DEFAULT_LIMITS: SseLimits = SseLimits {
        max_line_bytes: 4 * 1024,
        max_event_type_bytes: 64,
        max_event_data_bytes: 1024 * 1024,
    };

    fn tiny_limits() -> SseLimits {
        SseLimits {
            max_line_bytes: 16,
            max_event_type_bytes: 8,
            max_event_data_bytes: 32,
        }
    }

    #[test]
    fn parses_snapshot_event_with_data_and_ignores_id_retry() {
        let mut parser = SseParser::new(DEFAULT_LIMITS);
        let items = parser
            .push(
                b"id: ignored\n\
                  retry: 5000\n\
                  event: snapshot\n\
                  data: {\"revision\":\"rev-1\",\"input\":{}}\n\
                  \n",
            )
            .unwrap();

        assert_eq!(
            items,
            vec![SseParseItem::Event(super::SseEvent {
                event_type: Some("snapshot".to_owned()),
                data: "{\"revision\":\"rev-1\",\"input\":{}}".to_owned(),
            })]
        );
    }

    #[test]
    fn unknown_fields_are_ignored() {
        let mut parser = SseParser::new(DEFAULT_LIMITS);
        let items = parser
            .push(
                b"future: value
bare
event: snapshot
data: {}

",
            )
            .unwrap();

        assert_eq!(
            items,
            vec![SseParseItem::Event(super::SseEvent {
                event_type: Some("snapshot".to_owned()),
                data: "{}".to_owned(),
            })]
        );
    }

    #[test]
    fn comment_keepalives_are_reported_without_dispatching_an_event() {
        let mut parser = SseParser::new(DEFAULT_LIMITS);
        let items = parser.push(b": keepalive\n").unwrap();
        assert_eq!(items, vec![SseParseItem::Comment]);
        assert!(parser.push(b"event: snapshot\ndata: {}\n\n").unwrap().len() == 1);
    }

    #[test]
    fn joins_multiline_data_with_lf() {
        let mut parser = SseParser::new(DEFAULT_LIMITS);
        let items = parser
            .push(b"event: snapshot\ndata: {\"a\":1,\ndata: \"b\":2}\n\n")
            .unwrap();
        assert_eq!(
            items,
            vec![SseParseItem::Event(super::SseEvent {
                event_type: Some("snapshot".to_owned()),
                data: "{\"a\":1,\n\"b\":2}".to_owned(),
            })]
        );
    }

    #[test]
    fn accepts_crlf_line_endings() {
        let mut parser = SseParser::new(DEFAULT_LIMITS);
        let items = parser
            .push(b"event: snapshot\r\ndata: {\"revision\":\"r\"}\r\n\r\n")
            .unwrap();
        assert_eq!(
            items,
            vec![SseParseItem::Event(super::SseEvent {
                event_type: Some("snapshot".to_owned()),
                data: "{\"revision\":\"r\"}".to_owned(),
            })]
        );
    }

    #[test]
    fn rejects_invalid_utf8() {
        let mut parser = SseParser::new(DEFAULT_LIMITS);
        let error = parser.push(b"data: \xff\n\n").unwrap_err();
        assert_eq!(error, SseParseError::InvalidUtf8);
    }

    #[test]
    fn buffers_across_chunk_boundaries() {
        let mut parser = SseParser::new(DEFAULT_LIMITS);
        assert!(parser.push(b"event: snap").unwrap().is_empty());
        assert!(parser.push(b"shot\ndata: x").unwrap().is_empty());
        let items = parser.push(b"y\n\n").unwrap();
        assert_eq!(
            items,
            vec![SseParseItem::Event(super::SseEvent {
                event_type: Some("snapshot".to_owned()),
                data: "xy".to_owned(),
            })]
        );
    }

    #[test]
    fn rejects_oversize_line_across_fragments() {
        let mut parser = SseParser::new(tiny_limits());
        assert!(parser.push(b"data: 1234567890").unwrap().is_empty());
        let error = parser.push(b"abcdef\n").unwrap_err();
        assert_eq!(
            error,
            SseParseError::LimitExceeded {
                limit: SseLimitKind::Line,
                value: 17,
                max: 16,
            }
        );
    }

    #[test]
    fn rejects_oversize_event_type() {
        let mut parser = SseParser::new(tiny_limits());
        let error = parser.push(b"event: toolonggg\ndata: x\n\n").unwrap_err();
        assert_eq!(
            error,
            SseParseError::LimitExceeded {
                limit: SseLimitKind::EventType,
                value: 9,
                max: 8,
            }
        );
    }

    #[test]
    fn rejects_oversize_accumulated_data_across_lines() {
        let limits = SseLimits {
            max_line_bytes: 64,
            max_event_type_bytes: 8,
            max_event_data_bytes: 32,
        };
        let mut parser = SseParser::new(limits);
        assert!(parser.push(b"data: aaaaaaaaaaaaaaaa\n").unwrap().is_empty());
        let error = parser.push(b"data: bbbbbbbbbbbbbbbb\n\n").unwrap_err();
        assert!(matches!(
            error,
            SseParseError::LimitExceeded {
                limit: SseLimitKind::EventData,
                ..
            }
        ));
    }

    #[test]
    fn repeated_blank_lines_without_event_type_or_data_dispatch_nothing() {
        let mut parser = SseParser::new(DEFAULT_LIMITS);
        assert!(parser.push(b"\n\n\r\n\r\n").unwrap().is_empty());
        assert_eq!(
            parser.push(b": keepalive\n\n\n").unwrap(),
            vec![SseParseItem::Comment]
        );
    }

    #[test]
    fn blank_line_dispatches_when_event_type_or_empty_data_is_present() {
        let mut parser = SseParser::new(DEFAULT_LIMITS);
        assert_eq!(
            parser.push(b"event: snapshot\n\n").unwrap(),
            vec![SseParseItem::Event(super::SseEvent {
                event_type: Some("snapshot".to_owned()),
                data: String::new(),
            })]
        );
        assert_eq!(
            parser.push(b"data:\n\n").unwrap(),
            vec![SseParseItem::Event(super::SseEvent {
                event_type: None,
                data: String::new(),
            })]
        );
        assert!(parser.push(b"\n").unwrap().is_empty());
    }

    #[test]
    fn multiline_empty_data_enforces_limit_and_bounds_buffer_capacity() {
        let max_bytes = 4 * 1024;
        let limits = SseLimits {
            max_line_bytes: 64,
            max_event_type_bytes: 64,
            max_event_data_bytes: max_bytes,
        };
        let mut parser = SseParser::new(limits);

        // First empty `data:` line contributes 0 bytes; each subsequent line adds 1 `\n` byte.
        let mut chunk = Vec::with_capacity((max_bytes + 1) * b"data:\n".len() + 1);
        for _ in 0..=max_bytes {
            chunk.extend_from_slice(b"data:\n");
        }
        chunk.push(b'\n');

        let items = parser.push(&chunk).unwrap();
        assert_eq!(items.len(), 1);
        let SseParseItem::Event(event) = &items[0] else {
            panic!("expected dispatched event");
        };
        assert_eq!(event.event_type, None);
        assert_eq!(event.data.len(), max_bytes);
        assert!(event.data.bytes().all(|byte| byte == b'\n'));
        assert!(event.data.capacity() <= max_bytes * 2);

        // One more empty `data:` line exceeds `max_event_data_bytes` by 1.
        let mut oversize = Vec::with_capacity((max_bytes + 2) * b"data:\n".len());
        for _ in 0..=(max_bytes + 1) {
            oversize.extend_from_slice(b"data:\n");
        }
        let error = parser.push(&oversize).unwrap_err();
        assert_eq!(
            error,
            SseParseError::LimitExceeded {
                limit: SseLimitKind::EventData,
                value: max_bytes + 1,
                max: max_bytes,
            }
        );
    }

    #[test]
    fn multiline_one_byte_data_enforces_exact_byte_limit() {
        let limits = SseLimits {
            max_line_bytes: 64,
            max_event_type_bytes: 64,
            max_event_data_bytes: 31,
        };
        let mut parser = SseParser::new(limits);

        // 16 lines of "x" joined by 15 '\n' separators = 31 bytes (exact limit).
        let exact = "data: x\n".repeat(16) + "\n";
        let items = parser.push(exact.as_bytes()).unwrap();
        assert_eq!(
            items,
            vec![SseParseItem::Event(super::SseEvent {
                event_type: None,
                data: vec!["x"; 16].join("\n"),
            })]
        );

        // A 17th 1-byte line adds '\n' + 'x' = 2 bytes -> 33 > 31.
        let oversize = "data: x\n".repeat(17);
        let error = parser.push(oversize.as_bytes()).unwrap_err();
        assert_eq!(
            error,
            SseParseError::LimitExceeded {
                limit: SseLimitKind::EventData,
                value: 33,
                max: 31,
            }
        );
    }

    #[test]
    fn crlf_and_lone_cr_across_chunk_boundaries() {
        let mut parser = SseParser::new(DEFAULT_LIMITS);

        // CRLF split across chunks, including an empty chunk between CR and LF.
        assert!(parser.push(b"event: snapshot\r").unwrap().is_empty());
        assert!(parser.push(b"").unwrap().is_empty());
        assert!(parser.push(b"\ndata: a\r").unwrap().is_empty());
        assert!(parser.push(b"\ndata: b\r").unwrap().is_empty());
        assert!(parser.push(b"\n\r").unwrap().is_empty());
        let crlf_items = parser.push(b"\n").unwrap();
        assert_eq!(
            crlf_items,
            vec![SseParseItem::Event(super::SseEvent {
                event_type: Some("snapshot".to_owned()),
                data: "a\nb".to_owned(),
            })]
        );

        // Lone CR split across chunks and consecutive lone CRs within a chunk.
        assert!(parser.push(b"data: first\r").unwrap().is_empty());
        assert!(parser.push(b"data: second\r").unwrap().is_empty());
        assert!(parser.push(b"\r").unwrap().is_empty());
        let lone_cr_items = parser.push(b"data: third\r\rdata: fourth\r\n\r\n").unwrap();
        assert_eq!(
            lone_cr_items,
            vec![
                SseParseItem::Event(super::SseEvent {
                    event_type: None,
                    data: "first\nsecond".to_owned(),
                }),
                SseParseItem::Event(super::SseEvent {
                    event_type: None,
                    data: "third".to_owned(),
                }),
                SseParseItem::Event(super::SseEvent {
                    event_type: None,
                    data: "fourth".to_owned(),
                }),
            ]
        );
    }
}
