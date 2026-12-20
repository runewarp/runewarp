//! Encrypted links between Endpoints and the TCP and UDP flows they carry.
//!
//! A link is a QUIC connection inside a datagram context that the Relay pairs between two
//! Tunnel connections, so the Relay forwards packets it cannot read. Every link of this process,
//! called or hosted, shares one QUIC endpoint ([`carriage`]). Each end proves the other's exact
//! key ([`tls`]), the caller opens one WebTransport session on `/v1/link`, and both prove that
//! full-size packets cross before any flow starts ([`checks`]). Every packet that could carry a
//! full-size datagram crosses as exactly the largest packet the link sends, so that proof holds.
//!
//! Only the caller opens flows. Each is one bidirectional stream that names a transport and a
//! Service. The host checks both before it contacts a backend ([`flows`]). A UDP flow carries its
//! packets as datagrams prefixed with the stream's ID, and the stream marks its lifetime.
//! Forwards turn local TCP connections and UDP conversations into flows ([`forward`]).

mod bindings;
mod carriage;
mod checks;
mod flows;
mod forward;
mod link;
mod name;
mod tls;

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::endpoint::links::LinkSetup;
use crate::metrics::{LabelledCounter, label_enum};
use crate::tunnel::DatagramDrop;

pub(crate) use bindings::{Bindings, OneShotBinding, ReloadError, Retire, Selected, ServiceConfig};
#[cfg(test)]
pub(crate) use carriage::PAD_FROM;
pub(crate) use carriage::SharedEndpoint;
#[cfg(test)]
pub(crate) use checks::Health;
pub(crate) use checks::{CheckDrop, CheckEvent, CheckTiming};
#[cfg(test)]
pub(crate) use flows::{AllowPeers, PeerService, REFUSED};
pub(crate) use flows::{FlowError, Services, TcpFlow};
pub(crate) use forward::Forwards;
#[cfg(test)]
pub(crate) use forward::{ForwardTarget, TcpForward, UdpForward};
pub(crate) use link::{PeerAuthenticator, PeerLink};
pub(crate) use name::{
    INVALID_SERVICE_NAME, PeerName, TargetName, looks_like_key, valid_alias, valid_name,
};
pub(crate) use tls::{Credentials, LinkTransport};

/// The WebTransport resource a caller opens inside a link.
const LINK_PATH: &str = "/v1/link";

/// Flows one link carries at once.
pub(crate) const MAX_FLOWS: usize = 256;

/// UDP conversations one Forward carries at once.
pub(crate) const MAX_CONVERSATIONS: usize = 64;

/// The largest UDP message a link must carry whole in each direction.
pub(crate) const MESSAGE: usize = 1_200;

/// Bytes of flow ID in front of every UDP message: always the widest encoding of a stream ID.
const FLOW_ID: usize = 8;

/// A full-size datagram in the link's WebTransport session: a full message or a size check.
const SESSION_PAYLOAD: usize = FLOW_ID + MESSAGE;

/// How long a link and its flows may wait for things. Shortened only in tests that wait for them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PeerTiming {
    pub(crate) checks: CheckTiming,
    /// A UDP conversation or an empty link without application traffic for this long ends.
    pub(crate) idle: Duration,
}

impl Default for PeerTiming {
    fn default() -> Self {
        Self {
            checks: CheckTiming::default(),
            idle: Duration::from_secs(60),
        }
    }
}

label_enum!(
/// Why packets did not reach their flow. Counted per process, never with what they carried.
FlowDrop, "reason", {
    /// Arrived before its flow's header, which a datagram may overtake, or named a flow that was
    /// never opened. The two look the same.
    Early => "early",
    /// Arrived for a flow that ended.
    Late => "late",
    /// Larger than [`MESSAGE`], or than the link carries now.
    Oversized => "oversized",
    /// The flow's conversation was still being set up, and holds only one packet.
    Pending => "pending",
    /// The flow's socket or queue was full.
    Overrun => "overrun",
    /// No valid flow ID or size check.
    Malformed => "malformed",
});

label_enum!(
/// Why a flow was refused, as the refusing side counts it.
Refusal, "reason", {
    UnknownService => "unknown_service",
    Denied => "denied",
    MissingTransport => "missing_transport",
    /// The header was malformed or did not arrive in time.
    Header => "header",
    /// The link was not ready: unproven, recovering or withdrawn.
    Unready => "unready",
    /// A limit was full.
    Busy => "busy",
    /// The backend could not be reached.
    Backend => "backend",
    /// A replaced policy took away a flow that was already open.
    Revoked => "revoked",
});

/// Counters for every link of one process. They hold reasons and counts only, and the Endpoint
/// metrics export them.
#[derive(Clone, Debug, Default)]
pub(crate) struct PeerCounters {
    pub(crate) setups: LabelledCounter<LinkSetup>,
    pub(crate) drops: LabelledCounter<FlowDrop>,
    pub(crate) refusals: LabelledCounter<Refusal>,
    pub(crate) events: LabelledCounter<CheckEvent>,
    pub(crate) checks: LabelledCounter<CheckDrop>,
    /// What the Tunnel connections below drop.
    pub(crate) packets: LabelledCounter<DatagramDrop>,
}

impl PeerCounters {
    #[cfg(test)]
    pub(crate) fn dropped(&self, reason: FlowDrop) -> u64 {
        self.drops.get(reason).get()
    }

    #[cfg(test)]
    pub(crate) fn refused(&self, reason: Refusal) -> u64 {
        self.refusals.get(reason).get()
    }

    #[cfg(test)]
    pub(crate) fn checks_dropped(&self, reason: CheckDrop) -> u64 {
        self.checks.get(reason).get()
    }

    /// Links retired because a size check failed for too long.
    #[cfg(test)]
    pub(crate) fn retired_undersized(&self) -> u64 {
        self.events.get(CheckEvent::Retired).get()
    }

    fn drop_check(&self, reason: CheckDrop) {
        self.checks.inc(reason);
    }

    fn drop_for(&self, reason: FlowDrop) {
        self.drops.inc(reason);
    }

    fn refuse(&self, reason: Refusal) {
        self.refusals.inc(reason);
    }
}

/// `id` as an 8-byte QUIC varint.
fn encode_flow_id(id: u64) -> [u8; FLOW_ID] {
    (id | 0xc000_0000_0000_0000).to_be_bytes()
}

/// A flow ID in any QUIC varint encoding, and its length.
fn decode_flow_id(datagram: &[u8]) -> Option<(u64, usize)> {
    let first = *datagram.first()?;
    let length = 1_usize << (first >> 6);
    let id = datagram
        .get(1..length)?
        .iter()
        .fold(u64::from(first & 0x3f), |value, byte| {
            (value << 8) | u64::from(*byte)
        });
    Some((id, length))
}

/// A task that ends when this drops.
struct Owned(tokio::task::JoinHandle<()>);

impl Owned {
    fn spawn(task: impl Future<Output = ()> + Send + 'static) -> Self {
        Self(tokio::spawn(task))
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// When something last moved, for idle expiry.
struct Activity {
    base: tokio::time::Instant,
    last: AtomicU64,
}

impl Activity {
    fn new() -> Self {
        Self {
            base: tokio::time::Instant::now(),
            last: AtomicU64::new(0),
        }
    }

    fn touch(&self) {
        let elapsed = self.base.elapsed().as_millis();
        self.last.fetch_max(
            u64::try_from(elapsed).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    fn last(&self) -> tokio::time::Instant {
        self.base + Duration::from_millis(self.last.load(Ordering::Relaxed))
    }
}

#[cfg(test)]
mod tests {
    use super::{decode_flow_id, encode_flow_id};

    #[test]
    fn flow_ids_go_out_in_the_widest_encoding_and_read_in_any() {
        assert_eq!(encode_flow_id(0), *b"\xc0\0\0\0\0\0\0\0");
        assert_eq!(encode_flow_id(4), *b"\xc0\0\0\0\0\0\0\x04");
        let widest = (1 << 62) - 1;
        assert_eq!(decode_flow_id(&encode_flow_id(widest)), Some((widest, 8)));
        assert_eq!(decode_flow_id(b"\x04rest"), Some((4, 1)));
        assert_eq!(decode_flow_id(b"\x40\x04"), Some((4, 2)));
        assert_eq!(decode_flow_id(b"\xc0\0\0"), None);
        assert_eq!(decode_flow_id(b""), None);
    }
}
