//! The per-Tunnel `visitor-protocols` list: which protocols its Visitors may use.

use std::fmt;

/// One way a Visitor reaches a Public hostname.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VisitorProtocol {
    /// TLS over TCP.
    Tls,
    Quic,
}

/// The protocols one Tunnel takes from Visitors. Never empty.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum VisitorProtocols {
    /// TLS over TCP only.
    #[default]
    Tls,
    /// QUIC only.
    Quic,
    TlsAndQuic,
}

/// Why a `visitor-protocols` list was rejected.
///
/// Display messages never include the raw input value, so Managed-mode rejection logs stay
/// value-free; Static config callers add the offending input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseVisitorProtocolsError {
    Empty,
    /// The entry at this position is not a protocol.
    Unknown(usize),
    /// The entry at this position repeats an earlier one.
    Duplicate(usize),
}

impl ParseVisitorProtocolsError {
    /// The list position at fault, unless the whole list is.
    pub(crate) fn position(self) -> Option<usize> {
        match self {
            Self::Empty => None,
            Self::Unknown(position) | Self::Duplicate(position) => Some(position),
        }
    }
}

impl fmt::Display for ParseVisitorProtocolsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Empty => "must not be empty",
            Self::Unknown(_) => "must be \"tls\" or \"quic\"",
            Self::Duplicate(_) => "must not repeat an earlier entry",
        })
    }
}

impl std::error::Error for ParseVisitorProtocolsError {}

impl VisitorProtocols {
    /// Parses a list of `tls` and `quic`, in any order.
    pub fn parse(values: &[impl AsRef<str>]) -> Result<Self, ParseVisitorProtocolsError> {
        let (mut tls, mut quic) = (false, false);
        for (position, value) in values.iter().enumerate() {
            let seen = match value.as_ref() {
                "tls" => &mut tls,
                "quic" => &mut quic,
                _ => return Err(ParseVisitorProtocolsError::Unknown(position)),
            };
            if std::mem::replace(seen, true) {
                return Err(ParseVisitorProtocolsError::Duplicate(position));
            }
        }
        match (tls, quic) {
            (true, true) => Ok(Self::TlsAndQuic),
            (true, false) => Ok(Self::Tls),
            (false, true) => Ok(Self::Quic),
            (false, false) => Err(ParseVisitorProtocolsError::Empty),
        }
    }

    /// Whether Visitors may use `protocol`.
    pub fn allows(self, protocol: VisitorProtocol) -> bool {
        match protocol {
            VisitorProtocol::Tls => matches!(self, Self::Tls | Self::TlsAndQuic),
            VisitorProtocol::Quic => matches!(self, Self::Quic | Self::TlsAndQuic),
        }
    }
}
