//! The Tunnel contract both peers require on CONNECT, and the acknowledged join that follows the
//! first snapshot.
//!
//! The Endpoint names the Relay generation it read and offers the work it can host. The Relay
//! narrows that offer to its current grants and acknowledges the result. Until then the
//! connection is neither counted nor placed on, and the Endpoint reserves no Visitor credit.

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::time::{Instant, timeout_at};

use super::TunnelError;
use super::events::RelayRuntimeGeneration;
use super::relay::RelayTunnel;

/// The one WebTransport subprotocol an Endpoint offers and a Relay selects.
pub(crate) const TUNNEL_CONTRACT: &str = "runewarp-tunnel.1";

/// Hosted work one connection can receive. A connection with neither still carries the calls its
/// own Endpoint makes.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Availability {
    /// Visitor TCP streams.
    pub visitor: bool,
    /// Links from other Endpoints.
    pub peer: bool,
}

impl Availability {
    pub(crate) fn intersect(self, other: Self) -> Self {
        Self {
            visitor: self.visitor && other.visitor,
            peer: self.peer && other.peer,
        }
    }

    pub(crate) fn is_empty(self) -> bool {
        self == Self::default()
    }
}

#[derive(Deserialize, Serialize)]
struct WireJoin<'a> {
    #[serde(borrow)]
    generation: std::borrow::Cow<'a, str>,
    #[serde(flatten)]
    offer: Availability,
}

/// Encode `message` under its `type`, LF included.
fn encode(kind: &'static str, message: impl Serialize) -> Vec<u8> {
    #[derive(Serialize)]
    struct Tagged<T> {
        #[serde(rename = "type")]
        kind: &'static str,
        #[serde(flatten)]
        message: T,
    }
    let mut line = serde_json::to_vec(&Tagged { kind, message }).expect("join messages serialize");
    line.push(b'\n');
    line
}

pub(super) fn encode_join(generation: RelayRuntimeGeneration, offer: Availability) -> Vec<u8> {
    let generation = generation.to_string().into();
    encode("join", WireJoin { generation, offer })
}

pub(super) fn encode_joined(effective: Availability) -> Vec<u8> {
    encode("joined", effective)
}

pub(super) fn decode_join(line: &[u8]) -> Option<(RelayRuntimeGeneration, Availability)> {
    let wire: WireJoin<'_> = serde_json::from_slice(line).ok()?;
    Some((RelayRuntimeGeneration::parse(&wire.generation)?, wire.offer))
}

pub(super) fn decode_joined(line: &[u8]) -> Option<Availability> {
    serde_json::from_slice(line).ok()
}

/// How far the Relay side of one join has come.
#[derive(Clone, Copy, Debug)]
enum Stage {
    /// No `join` yet.
    Waiting,
    Offered(Availability),
    /// The Relay decided what it accepts; `joined` is not written yet.
    Admitted(Availability),
    /// `joined` is written, so work may follow it.
    Joined(Availability),
}

/// The Relay side of one connection's join, shared by its control tasks and its owner.
pub(super) struct RelayJoin(watch::Sender<Stage>);

impl RelayJoin {
    pub(super) fn new() -> Self {
        Self(watch::Sender::new(Stage::Waiting))
    }

    /// A `join` from the Endpoint. An error breaks the control protocol.
    pub(super) fn receive(&self, offer: Availability) -> Result<(), &'static str> {
        let first = self.0.send_if_modified(|stage| {
            let waiting = matches!(stage, Stage::Waiting);
            if waiting {
                *stage = Stage::Offered(offer);
            }
            waiting
        });
        first.then_some(()).ok_or("duplicate-join")
    }

    /// The acknowledgement to write, once. `None` when it is already written.
    pub(super) async fn acknowledgement(&self) -> Option<Availability> {
        let mut stage = self.0.subscribe();
        // The sender lives as long as `self`, so waiting never fails.
        let stage = stage
            .wait_for(|stage| matches!(stage, Stage::Admitted(_) | Stage::Joined(_)))
            .await;
        match stage.as_deref() {
            Ok(Stage::Admitted(effective)) => Some(*effective),
            _ => None,
        }
    }

    /// Whether the Relay accepted the join. The Endpoint may read `joined` a moment before this
    /// side notes that it is written.
    pub(super) fn is_admitted(&self) -> bool {
        matches!(*self.0.borrow(), Stage::Admitted(_) | Stage::Joined(_))
    }

    /// `joined` is written. Grants withdrawn during the write stay withdrawn.
    pub(super) fn acknowledged(&self) {
        self.0.send_modify(|stage| {
            if let Stage::Admitted(effective) = *stage {
                *stage = Stage::Joined(effective);
            }
        });
    }

    /// What may be placed here now. `None` before `joined` is written.
    pub(super) fn joined(&self) -> Option<Availability> {
        match *self.0.borrow() {
            Stage::Joined(effective) => Some(effective),
            _ => None,
        }
    }
}

/// A connection whose valid `join` arrived and awaits the Relay's decision. Dropping it closes
/// the connection.
pub(crate) struct JoiningTunnel {
    pub tunnel: RelayTunnel,
    /// What the Endpoint offers to host. Grants narrow it.
    pub offered: Availability,
    /// The end of the one window that started with establishment.
    pub deadline: Instant,
}

impl RelayTunnel {
    fn join(&self) -> &RelayJoin {
        self.join_state()
            .expect("only a connection accepted under the Tunnel contract joins")
    }

    /// Wait for the Endpoint's `join` until `deadline`.
    pub(super) async fn offered(self, deadline: Instant) -> Result<JoiningTunnel, TunnelError> {
        let mut stage = self.join().0.subscribe();
        let offered = async {
            tokio::select! {
                biased;
                error = self.closed() => Err(TunnelError::Transport(error)),
                stage = stage.wait_for(|stage| !matches!(stage, Stage::Waiting)) => {
                    match stage.as_deref() {
                        Ok(Stage::Offered(offered)) => Ok(*offered),
                        _ => Err(TunnelError::ControlStreamEnded),
                    }
                }
            }
        };
        let offered = self.within(deadline, offered).await??;
        Ok(JoiningTunnel {
            tunnel: self,
            offered,
            deadline,
        })
    }

    /// Accept the join with `effective` availability, the offer narrowed to current grants. The
    /// acknowledgement goes out behind the snapshot and ahead of any work.
    pub(crate) fn admit(&self, effective: Availability) {
        self.join().0.send_modify(|stage| {
            if let Stage::Offered(offered) = *stage {
                *stage = Stage::Admitted(offered.intersect(effective));
            }
        });
    }

    /// Narrow an accepted join to `grants` after a policy change. Nothing widens here: a role
    /// that was not admitted needs a fresh offer. Returns what is left, or `None` for a connection
    /// from before the contract.
    pub(crate) fn restrict(&self, grants: Availability) -> Option<Availability> {
        let mut left = Availability::default();
        self.join_state()?.0.send_modify(|stage| {
            if let Stage::Admitted(effective) | Stage::Joined(effective) = stage {
                *effective = effective.intersect(grants);
                left = *effective;
            }
        });
        Some(left)
    }

    /// Whether the acknowledgement is written.
    pub(crate) fn has_joined(&self) -> bool {
        self.join_state()
            .is_some_and(|join| join.joined().is_some())
    }

    /// Whether links from other Endpoints may be placed here.
    pub(crate) fn accepts_peers(&self) -> bool {
        self.accepts_placement()
            && self
                .join_state()
                .and_then(RelayJoin::joined)
                .is_some_and(|effective| effective.peer)
    }

    /// Wait until `deadline` for the acknowledgement of an admitted join to be written.
    pub(crate) async fn joined(&self, deadline: Instant) -> Result<(), TunnelError> {
        let mut stage = self.join().0.subscribe();
        let joined = async {
            tokio::select! {
                biased;
                error = self.closed() => Err(TunnelError::Transport(error)),
                _ = stage.wait_for(|stage| matches!(stage, Stage::Joined(_))) => Ok(()),
            }
        };
        self.within(deadline, joined).await?
    }

    async fn within<T>(
        &self,
        deadline: Instant,
        step: impl Future<Output = T>,
    ) -> Result<T, TunnelError> {
        timeout_at(deadline, step).await.map_err(|_| {
            self.close(b"tunnel establishment timed out");
            TunnelError::InitialStateTimeout
        })
    }
}

impl JoiningTunnel {
    /// Wait for the acknowledgement to be written, within the same window.
    pub(crate) async fn joined(&self) -> Result<(), TunnelError> {
        self.tunnel.joined(self.deadline).await
    }
}
