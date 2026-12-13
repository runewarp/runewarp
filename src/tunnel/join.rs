//! The Tunnel contract both peers require on CONNECT, and the acknowledged join that follows the
//! first snapshot.
//!
//! The Endpoint names the Relay generation it read and offers the work it can host. The Relay
//! narrows that offer to its current grants and acknowledges the result. Until then the
//! connection is neither counted nor placed on, and the Endpoint reserves no Visitor credit.
//!
//! Either side can change later. The Endpoint offers again when what it hosts changes. The Relay
//! says what the key is granted when a policy change alters that: a role that went is gone at
//! once, and one that came needs a fresh offer.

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

pub(super) fn encode_grants(grants: Availability) -> Vec<u8> {
    encode("grants", grants)
}

pub(super) fn decode_join(line: &[u8]) -> Option<(RelayRuntimeGeneration, Availability)> {
    let wire: WireJoin<'_> = serde_json::from_slice(line).ok()?;
    Some((RelayRuntimeGeneration::parse(&wire.generation)?, wire.offer))
}

pub(super) fn decode_availability(line: &[u8]) -> Option<Availability> {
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
    /// A joined connection offers again, for a live change of what its Endpoint hosts. What it
    /// joined with still holds meanwhile.
    Reoffered {
        joined: Availability,
        offered: Availability,
    },
    /// The Relay decided on a new offer; its `joined` is not written yet. Only what both allow
    /// may be placed until it is: a role leaves at once and arrives with the acknowledgement.
    Updating {
        joined: Availability,
        next: Availability,
    },
}

/// The Relay side of one connection's join, shared by its control tasks and its owner.
pub(super) struct RelayJoin {
    stage: watch::Sender<Stage>,
    told: watch::Sender<Told>,
}

/// What this side told the Endpoint of its grants, by answering an offer or naming them.
#[derive(Clone, Copy, Default)]
struct Told {
    latest: Availability,
    /// What every `latest` still to be written allowed. A role that went and came back is in
    /// `latest` but not in here, and the Endpoint has to hear of both: it needs a new offer.
    unwritten: Option<Availability>,
}

impl RelayJoin {
    pub(super) fn new() -> Self {
        Self {
            stage: watch::Sender::new(Stage::Waiting),
            told: watch::Sender::new(Told::default()),
        }
    }

    /// An offer was answered under the grants current now, which settles any notice of them.
    fn answered(&self, effective: Availability) {
        self.told.send_replace(Told {
            latest: effective,
            unwritten: None,
        });
    }

    /// Note what a policy change grants, for the Endpoint to hear once if it is news.
    fn regrant(&self, grants: Availability) {
        self.told.send_if_modified(|told| {
            let news = told.latest != grants;
            if news {
                let unwritten = told.unwritten.unwrap_or(grants);
                told.unwritten = Some(unwritten.intersect(grants));
                told.latest = grants;
            }
            news
        });
    }

    /// The next grants to write. Those of several changes at once come as at most two lines:
    /// what all of them allowed, then the latest.
    pub(super) async fn changed_grants(&self) -> Availability {
        let mut told = self.told.subscribe();
        loop {
            // The sender lives as long as `self`, so waiting never fails.
            let _ = told.wait_for(|told| told.unwritten.is_some()).await;
            let mut unwritten = None;
            self.told.send_if_modified(|told| {
                unwritten = told.unwritten.take();
                told.unwritten =
                    unwritten.and_then(|grants| (grants != told.latest).then_some(told.latest));
                false
            });
            // An answer may have settled the notice since the wait ended.
            if let Some(grants) = unwritten {
                return grants;
            }
        }
    }

    /// A `join` from the Endpoint: the first, or a new offer once the last one is acknowledged.
    /// An error breaks the control protocol.
    pub(super) fn receive(&self, offer: Availability) -> Result<(), &'static str> {
        let accepted = self.stage.send_if_modified(|stage| match *stage {
            Stage::Waiting => {
                *stage = Stage::Offered(offer);
                true
            }
            Stage::Joined(joined) => {
                *stage = Stage::Reoffered {
                    joined,
                    offered: offer,
                };
                true
            }
            _ => false,
        });
        accepted.then_some(()).ok_or("duplicate-join")
    }

    /// The next acknowledgement to write. `None` when it is already written.
    pub(super) async fn acknowledgement(&self) -> Option<Availability> {
        let mut stage = self.stage.subscribe();
        // The sender lives as long as `self`, so waiting never fails.
        let stage = stage
            .wait_for(|stage| !matches!(stage, Stage::Waiting | Stage::Offered(_)))
            .await;
        match stage.as_deref() {
            Ok(
                Stage::Admitted(effective)
                | Stage::Updating {
                    next: effective, ..
                },
            ) => Some(*effective),
            _ => None,
        }
    }

    /// The acknowledgement of the next new offer, once the Relay decided on it.
    pub(super) async fn update(&self) -> Availability {
        let mut stage = self.stage.subscribe();
        let stage = stage
            .wait_for(|stage| matches!(stage, Stage::Updating { .. }))
            .await;
        match stage.as_deref() {
            Ok(Stage::Updating { next, .. }) => *next,
            // The sender lives as long as `self`, so waiting never fails.
            _ => Availability::default(),
        }
    }

    /// Whether the Relay accepted the join. The Endpoint may read `joined` a moment before this
    /// side notes that it is written.
    pub(super) fn is_admitted(&self) -> bool {
        !matches!(*self.stage.borrow(), Stage::Waiting | Stage::Offered(_))
    }

    /// `joined` is written. Grants withdrawn during the write stay withdrawn.
    pub(super) fn acknowledged(&self) {
        self.stage.send_modify(|stage| {
            if let Stage::Admitted(effective)
            | Stage::Updating {
                next: effective, ..
            } = *stage
            {
                *stage = Stage::Joined(effective);
            }
        });
    }

    /// What may be placed here now. `None` before the first `joined` is written.
    pub(super) fn joined(&self) -> Option<Availability> {
        match *self.stage.borrow() {
            Stage::Joined(effective)
            | Stage::Reoffered {
                joined: effective, ..
            } => Some(effective),
            Stage::Updating { joined, next } => Some(joined.intersect(next)),
            Stage::Waiting | Stage::Offered(_) | Stage::Admitted(_) => None,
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
        let mut stage = self.join().stage.subscribe();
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
        self.join().stage.send_modify(|stage| {
            if let Stage::Offered(offered) = *stage {
                let effective = offered.intersect(effective);
                self.join().answered(effective);
                *stage = Stage::Admitted(effective);
            }
        });
    }

    /// Narrow an accepted join to `grants` after a policy change. Nothing widens here: a role
    /// that was not admitted needs a fresh offer. Returns what is left, or `None` for a connection
    /// from before the contract.
    pub(crate) fn restrict(&self, grants: Availability) -> Option<Availability> {
        let mut left = Availability::default();
        self.join_state()?.stage.send_modify(|stage| match stage {
            Stage::Admitted(effective) | Stage::Joined(effective) => {
                *effective = effective.intersect(grants);
                left = *effective;
            }
            Stage::Reoffered { joined, .. } => {
                *joined = joined.intersect(grants);
                left = *joined;
            }
            Stage::Updating { joined, next } => {
                *joined = joined.intersect(grants);
                *next = next.intersect(grants);
                left = *next;
            }
            Stage::Waiting | Stage::Offered(_) => {}
        });
        self.join_state()?.regrant(grants);
        Some(left)
    }

    /// The next offer this joined connection makes after its first, or `None` once it closed.
    pub(crate) async fn next_offer(&self) -> Option<Availability> {
        let mut stage = self.join_state()?.stage.subscribe();
        let offered = async {
            let stage = stage
                .wait_for(|stage| matches!(stage, Stage::Reoffered { .. }))
                .await;
            match stage.as_deref() {
                Ok(Stage::Reoffered { offered, .. }) => Some(*offered),
                _ => None,
            }
        };
        tokio::select! {
            offered = offered => offered,
            _ = self.closed() => None,
        }
    }

    /// Accept a new offer with `effective` availability, which may grant roles the connection
    /// did not join with. They arrive once the acknowledgement is written, behind any work
    /// already on the wire.
    pub(crate) fn readmit(&self, effective: Availability) {
        if let Some(join) = self.join_state() {
            join.stage.send_modify(|stage| {
                if let Stage::Reoffered { joined, offered } = *stage {
                    let next = offered.intersect(effective);
                    join.answered(next);
                    *stage = Stage::Updating { joined, next };
                }
            });
        }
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
        let mut stage = self.join().stage.subscribe();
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

#[cfg(test)]
mod tests {
    use super::*;

    const VISITOR: Availability = Availability {
        visitor: true,
        peer: false,
    };
    const PEER: Availability = Availability {
        visitor: false,
        peer: true,
    };

    /// An answer may settle a notice while the control writer, on another thread, goes to take it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_answered_offer_is_never_written_as_grants() {
        let join = std::sync::Arc::new(RelayJoin::new());
        let policy = tokio::task::spawn_blocking({
            let join = join.clone();
            move || {
                for _ in 0..200_000 {
                    join.regrant(PEER);
                    join.answered(VISITOR);
                }
                join.regrant(PEER);
                join.regrant(Availability::default());
            }
        });
        // Only the two changes at the end grant nothing.
        loop {
            match join.changed_grants().await {
                PEER => {}
                grants => {
                    assert_eq!(grants, Availability::default());
                    break;
                }
            }
        }
        policy.await.expect("policy changes");
    }
}
