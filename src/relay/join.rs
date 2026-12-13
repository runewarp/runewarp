//! Admission of connections that join under the shared Tunnel contract.
//!
//! One connection may host for its one Tunnel, call other Tunnels, or both. Each role has its own
//! explicit grant. Hosting membership makes a connection eligible for placement. A connection that
//! only calls belongs to no Tunnel. Either way it takes one slot from the session budget.

use std::sync::Arc;

use tokio::time::timeout_at;

use super::admission::{AdmissionRejection, RelayAdmissionPolicy};
use super::authorization::{AuthorizationSnapshot, PeerPolicy};
use super::tunnel_pool::{SelectedTunnelConnection, TakenPoolMember};
use super::tunnel_router::{LiveWorkDispatch, TunnelRouter};
use crate::quic::with_handshake_timeout;
use crate::tunnel::{JoiningTunnel, RelayTunnel, RelayTunnelEvents, TunnelError, TunnelTiming};
use crate::{EndpointIdentity, HANDSHAKE_TIMEOUT, RelayHostname, RelayTunnelConfig};

/// Why a connection did not join.
#[derive(Debug)]
pub(crate) enum JoinRefusal {
    /// A limit is full. Nothing already admitted gives way.
    Saturated(AdmissionRejection),
    /// Neither an offered role nor a call is granted to this key.
    Unauthorized,
    ShuttingDown,
    /// The handshake failed or timed out.
    Handshake,
    /// The join failed, timed out or lost its authorization before it was acknowledged.
    Failed(TunnelError),
}

/// Accept one connection through its acknowledged join, holding its establishment permit for that
/// whole time. A failure releases everything it took.
pub(crate) async fn accept_join(
    router: &TunnelRouter,
    policy: &RelayAdmissionPolicy,
    incoming: quinn::Incoming,
    relay_hostname: RelayHostname,
    events: RelayTunnelEvents,
    timing: TunnelTiming,
) -> Result<Arc<RelayTunnel>, JoinRefusal> {
    let _establishing = match policy.try_admit_handshake() {
        Ok(permit) => permit,
        Err(rejection) => {
            incoming.refuse();
            return Err(JoinRefusal::Saturated(rejection));
        }
    };
    let connecting = incoming.accept().map_err(|_| JoinRefusal::Handshake)?;
    let handshake = async { connecting.await.map_err(|_| JoinRefusal::Handshake) };
    let connection =
        with_handshake_timeout(handshake, HANDSHAKE_TIMEOUT, || JoinRefusal::Handshake).await?;
    let joining = RelayTunnel::accept_join_with_timing(connection, relay_hostname, events, timing)
        .await
        .map_err(JoinRefusal::Failed)?;
    router.join(joining).await
}

/// What a member may still do under a new policy.
pub(super) enum RemainingRole {
    Host(usize),
    Caller,
    None,
}

/// Narrow `member` to `next`, whose Tunnel for its key is `tunnel_index`. Nothing widens: a role
/// the member did not join with needs a new offer. Closes a member left with no role.
pub(super) fn remaining_role(
    member: &TakenPoolMember,
    tunnel_index: Option<usize>,
    next: &AuthorizationSnapshot,
) -> RemainingRole {
    let connection = member.connection();
    let hosted_work = tunnel_index.map(|index| next.hosted_work(index));
    let remaining = connection.restrict(hosted_work.unwrap_or_default());
    match (tunnel_index, remaining) {
        // A connection from before the contract hosts Visitors while its key is granted.
        (Some(index), None) => RemainingRole::Host(index),
        (Some(index), Some(remaining)) if !remaining.is_empty() => RemainingRole::Host(index),
        (_, Some(_)) if next.is_caller(&member.endpoint_identity) => RemainingRole::Caller,
        _ => {
            connection.close(b"authorization revoked");
            RemainingRole::None
        }
    }
}

impl TunnelRouter {
    /// Admit a connection whose offer arrived, and return once `joined` is written.
    ///
    /// The offer is narrowed to the policy current now, not the one that admitted the handshake.
    /// Taking a member place and a session slot reserves both, so a concurrent policy change
    /// finds the connection and narrows or closes it like any other member.
    pub(crate) async fn join(
        &self,
        joining: JoiningTunnel,
    ) -> Result<Arc<RelayTunnel>, JoinRefusal> {
        let JoiningTunnel {
            tunnel,
            offered,
            deadline,
        } = joining;
        let tunnel = Arc::new(tunnel);
        match timeout_at(deadline, self.admit(&tunnel, offered)).await {
            Ok(Ok(())) => {}
            Ok(Err(refusal)) => {
                tunnel.close(b"join refused");
                return Err(refusal);
            }
            Err(_) => {
                tunnel.close(b"tunnel establishment timed out");
                return Err(JoinRefusal::Failed(TunnelError::InitialStateTimeout));
            }
        }
        tunnel.joined(deadline).await.map_err(JoinRefusal::Failed)?;
        self.report_joined(&tunnel);
        Ok(tunnel)
    }

    /// The least active connection that hosts `target`, if `caller` may call its Tunnel. An
    /// unknown, denied and offline target all give `None`.
    pub(crate) async fn select_host(
        &self,
        caller: &EndpointIdentity,
        target: &EndpointIdentity,
    ) -> Option<SelectedTunnelConnection> {
        let pool = {
            let (pools, snapshot) = self.pools_and_authorization().await;
            let tunnel_index = snapshot.tunnel_index_for_endpoint_identity(target)?;
            if !snapshot.allows_caller(tunnel_index, caller) {
                return None;
            }
            pools.get(tunnel_index)?.clone()
        };
        pool.select_host(target).await
    }

    /// Replace the policy of every Tunnel, peer policies included. An invalid one changes nothing.
    pub(crate) async fn replace_shared_authorization(
        &self,
        relay_hostname: &RelayHostname,
        tunnels: &[(RelayTunnelConfig, PeerPolicy)],
    ) -> std::io::Result<LiveWorkDispatch> {
        let prepared = self
            .authorization()
            .prepare_shared_replacement(relay_hostname, tunnels)?;
        Ok(self.commit_authorization(prepared).await)
    }
}

#[cfg(test)]
mod tests;
