//! WebTransport Tunnel connections.
//!
//! This module owns one authenticated Tunnel connection: one WebTransport session over HTTP/3,
//! built on `web-transport-quinn` over Quinn and rustls:
//!
//! - ALPN `h3` with a required, pinned Endpoint identity certificate and no application 0-RTT;
//! - Endpoint CONNECT to [`TUNNEL_PATH`] on its first bidirectional stream (session 0), offering
//!   exactly the WebTransport subprotocol `runewarp-tunnel.1`, which the Relay must select; no
//!   other HTTP/3 request is served;
//! - every WebTransport stream starts with a QUIC varint kind: the one Endpoint-opened Tunnel
//!   control stream carries JSON Lines `snapshot`, `join`, `joined`, `grants`, link context,
//!   `drain` and `withdraw` messages, and Relay-opened Visitor TCP streams carry one Visitor each;
//! - after the first valid snapshot the Endpoint sends `join` with what it can host, and the
//!   Relay answers `joined` with what its grants accept; no work and no Visitor credit precede it;
//! - datagrams carry Endpoint links, one Relay-issued context each, paced per connection;
//! - Relay drain and Endpoint placement withdrawal are control messages inside the session.
//!
//! Callers see Tunnel-level operations and never handle WebTransport types. No Runewarp peer acts
//! on a received session-close, STOP_SENDING or RESET_STREAM code: any stop or reset only ends
//! that direction or stream.
//!
//! Static and Managed runtimes use this module for every Tunnel connection.

mod config;
mod congestion;
mod context;
mod control;
mod credit;
mod datagrams;
mod endpoint;
mod events;
mod hosting;
mod join;
mod pacer;
mod relay;
mod stream;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;

use std::fmt;
use std::time::Duration;

use tokio::task::JoinHandle;

pub use config::{
    make_endpoint_tunnel_h3_config, make_relay_tunnel_h3_config,
    make_relay_tunnel_h3_config_with_resolver,
};
pub(crate) use context::{LINK_PACKET, LinkRefusal};
pub(crate) use datagrams::{
    ContextOffer, ContextSender, Contexts, DatagramContext, DatagramDrop, HostLeg,
    LINK_SETUP_BUDGET, LegCharge, LinkRequest, OpenContextError,
};
pub use endpoint::{
    EndpointTunnel, ProtocolFailure, ReplacementHint, UnconfirmedDrain, WithdrawalOutcome,
};
pub use events::{RelayRuntimeGeneration, RelayTunnelEvents, TunnelEventState};
pub(crate) use hosting::Hosting;
pub(crate) use join::{Availability, JoiningTunnel};
pub use relay::{OpenTunnelStreamError, RelayTunnel};
pub use stream::{
    EndpointTunnelStream, RelayTunnelStream, TunnelReadHalf, TunnelStream, TunnelWriteHalf,
};

/// ALPN for HTTP/3 Tunnel connections. There is no fallback to `runewarp/1`.
pub const TUNNEL_H3_ALPN: &[u8] = b"h3";

/// Idle Visitor credits one Endpoint connection reserves from its aggregate handler budget.
///
/// Each credit lets the Relay start one Visitor without an Endpoint acceptance exchange. Active
/// streams keep their permits separately, so concurrency can exceed this burst allowance.
pub const MAX_IDLE_VISITOR_CREDIT: usize = 256;

/// WebTransport session resource on the Relay hostname's HTTPS origin.
pub const TUNNEL_PATH: &str = "/v1/tunnel";

/// Session close code for every orderly close.
const CLOSE_ORDERLY: u32 = 0;

/// Session close code for a protocol error.
const CLOSE_PROTOCOL: u32 = 1;

/// Fixed runtime-owned deadlines for Tunnel signaling.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TunnelTiming {
    /// Each peer's one absolute bound from the start of Tunnel establishment through the first
    /// snapshot: WebTransport CONNECT, the control stream and its kind, and the snapshot itself.
    pub initial_state_deadline: Duration,
    /// Relay wait for the Endpoint to close a withdrawn connection, measured from Withdrawal
    /// quiescence, when `drain` is queued.
    pub post_quiescence_close: Duration,
}

impl Default for TunnelTiming {
    fn default() -> Self {
        Self {
            initial_state_deadline: Duration::from_secs(60),
            post_quiescence_close: Duration::from_secs(5),
        }
    }
}

/// Why a Tunnel connection could not be established.
#[derive(Debug)]
pub enum TunnelError {
    /// The authenticated connection exposed no pinned Endpoint identity.
    MissingEndpointIdentity,
    /// The QUIC connection ended during establishment.
    Transport(quinn::ConnectionError),
    /// HTTP/3 SETTINGS or the WebTransport CONNECT exchange failed.
    Session(Box<dyn std::error::Error + Send + Sync>),
    /// The Relay answered CONNECT with a status other than `200`, such as `404` from a Relay that
    /// does not speak this protocol.
    Rejected(u16),
    /// The Endpoint's CONNECT named another host or path; the Relay answered `404`.
    WrongResource,
    /// The control stream ended or failed before the first snapshot.
    ControlStreamEnded,
    /// Establishment did not reach the first snapshot before the deadline.
    InitialStateTimeout,
    /// The other side did not offer or select exactly the one Tunnel contract.
    WrongContract,
    /// The peer broke the Tunnel control protocol.
    Incompatible(&'static str),
    /// A candidate's first snapshot named a Relay runtime generation other than the hinted one.
    WrongGeneration,
}

impl TunnelError {
    pub(crate) fn is_unauthorized_endpoint_identity(&self) -> bool {
        matches!(self, Self::Transport(error) if crate::quic::is_tls_access_denied(error))
    }

    /// Whether a candidate reached a Relay runtime generation other than the hinted one.
    pub fn is_wrong_generation(&self) -> bool {
        matches!(self, Self::WrongGeneration)
    }
}

impl fmt::Display for TunnelError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingEndpointIdentity => {
                formatter.write_str("tunnel connection has no pinned endpoint identity")
            }
            Self::Transport(_) => {
                formatter.write_str("tunnel connection closed during establishment")
            }
            Self::Session(_) => formatter.write_str("tunnel WebTransport session failed"),
            Self::Rejected(status) => {
                write!(
                    formatter,
                    "relay rejected the tunnel session with status {status}"
                )
            }
            Self::WrongResource => {
                formatter.write_str("tunnel session requested another host or path")
            }
            Self::ControlStreamEnded => {
                formatter.write_str("tunnel control stream ended before its first state")
            }
            Self::InitialStateTimeout => {
                formatter.write_str("tunnel sent no state before its deadline")
            }
            // No colon: logs keep only what comes before the first one.
            Self::WrongContract => write!(
                formatter,
                "the other side must be upgraded because it does not speak {}",
                join::TUNNEL_CONTRACT
            ),
            Self::Incompatible(reason) => {
                write!(formatter, "incompatible tunnel control stream: {reason}")
            }
            Self::WrongGeneration => {
                formatter.write_str("tunnel candidate reached an unexpected relay generation")
            }
        }
    }
}

impl std::error::Error for TunnelError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            Self::Session(error) => Some(error.as_ref()),
            _ => None,
        }
    }
}

/// Background task aborted when its owner drops, so no connection task outlives its handle.
struct OwnedTask(JoinHandle<()>);

impl OwnedTask {
    fn spawn(future: impl Future<Output = ()> + Send + 'static) -> Self {
        Self(tokio::spawn(future))
    }
}

impl Drop for OwnedTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Close the QUIC connection at once with a WebTransport session close code, as the crate does
/// after a session close: the code mapped into the HTTP/3 application error space.
fn close_connection(connection: &quinn::Connection, code: u32, reason: &[u8]) {
    connection.close(session_close_code(code), reason);
}

/// QUIC application error code carrying WebTransport session close code `code`.
pub(crate) fn session_close_code(code: u32) -> quinn::VarInt {
    quinn::VarInt::from_u64(web_transport_quinn::proto::error_to_http3(code))
        .expect("mapped WebTransport codes are QUIC variable-length integers")
}
