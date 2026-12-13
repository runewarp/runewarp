//! Admission of connections that join under the shared Tunnel contract.
//!
//! One connection may host for its one Tunnel, call other Tunnels, or both. Each role has its own
//! explicit grant. Hosting membership makes a connection eligible for placement. A connection that
//! only calls belongs to no Tunnel. Either way it takes one slot from the session budget.

use std::sync::Arc;

use tokio::time::timeout_at;

use super::admission::{AdmissionRejection, RelayAdmissionPolicy};
use super::authorization::AuthorizationSnapshot;
#[cfg(test)]
use super::authorization::PeerPolicy;
use super::tunnel_pool::TakenPoolMember;
#[cfg(test)]
use super::tunnel_router::LiveWorkDispatch;
use super::tunnel_router::TunnelRouter;
#[cfg(test)]
use crate::HANDSHAKE_TIMEOUT;
use crate::RelayHostname;
#[cfg(test)]
use crate::RelayTunnelConfig;
#[cfg(test)]
use crate::quic::with_handshake_timeout;
use crate::tunnel::{
    Availability, JoiningTunnel, RelayTunnel, RelayTunnelEvents, TunnelError, TunnelTiming,
};

/// Why a connection did not join.
#[derive(Debug)]
pub(crate) enum JoinRefusal {
    /// A limit is full. Nothing already admitted gives way.
    Saturated(AdmissionRejection),
    /// Neither an offered role nor a call is granted to this key.
    Unauthorized,
    ShuttingDown,
    /// The handshake failed or timed out.
    #[cfg(test)]
    Handshake,
    /// The join failed, timed out or lost its authorization before it was acknowledged.
    Failed(TunnelError),
}

/// Accept one connection through its acknowledged join, holding its establishment permit for that
/// whole time. A failure releases everything it took. From then on the Relay sets up the links the
/// connection's Endpoint asks for.
#[cfg(test)]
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
    join_connection(router, policy, connection, relay_hostname, events, timing).await
}

/// Join one connection whose QUIC handshake completed, then serve its offers and links until it
/// closes. The caller holds the establishment permit until this returns.
pub(crate) async fn join_connection(
    router: &TunnelRouter,
    policy: &RelayAdmissionPolicy,
    connection: quinn::Connection,
    relay_hostname: RelayHostname,
    events: RelayTunnelEvents,
    timing: TunnelTiming,
) -> Result<Arc<RelayTunnel>, JoinRefusal> {
    let joining = RelayTunnel::accept_join_with_timing(connection, relay_hostname, events, timing)
        .await
        .map_err(JoinRefusal::Failed)?;
    let tunnel = router.join(joining).await?;
    tunnel
        .contexts()
        .count_drops_in(router.metrics().link_packets_dropped());
    tokio::spawn(serve_offers(router.clone(), tunnel.clone()));
    tokio::spawn(super::links::serve_links(
        router.clone(),
        policy.clone(),
        tunnel.endpoint_identity().clone(),
        tunnel.contexts(),
    ));
    Ok(tunnel)
}

/// Decide each new offer a joined connection makes, until it closes.
async fn serve_offers(router: TunnelRouter, connection: Arc<RelayTunnel>) {
    while let Some(offered) = connection.next_offer().await {
        router.readmit(&connection, offered).await;
    }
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
    match tunnel_index {
        Some(index) if !remaining.is_empty() => RemainingRole::Host(index),
        _ if next.is_caller(&member.endpoint_identity) => RemainingRole::Caller,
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

    /// Decide a new offer from a joined connection as admission decides a first one: grants
    /// narrow it, a host that offers nothing granted leaves its Tunnel, and a caller joins its
    /// Tunnel only while that has room. A connection left with no role closes.
    pub(crate) async fn readmit(&self, connection: &Arc<RelayTunnel>, offered: Availability) {
        let (pools, snapshot) = self.pools_and_authorization().await;
        let identity = connection.endpoint_identity();
        let index = snapshot.tunnel_index_for_endpoint_identity(identity);
        let wanted = index
            .map(|index| offered.intersect(snapshot.hosted_work(index)))
            .unwrap_or_default();
        let pool = index.and_then(|index| pools.get(index));
        let hosting = match pool {
            Some(pool) => pool.has_member(connection).await,
            None => false,
        };
        let effective = match (hosting, pool) {
            (true, Some(_)) if !wanted.is_empty() => wanted,
            (true, Some(pool)) => {
                if !snapshot.is_caller(identity) {
                    connection.close(b"no role left");
                    return;
                }
                if let Some(member) = pool.take_member(connection).await {
                    self.callers().adopt_member(member).await;
                    self.reported_state_changed().notify_one();
                }
                Availability::default()
            }
            (false, Some(pool))
                if !wanted.is_empty() && pool.adopt_from(self.callers(), connection).await =>
            {
                self.reported_state_changed().notify_one();
                wanted
            }
            _ => Availability::default(),
        };
        connection.readmit(effective);
    }

    /// Replace the policy of every Tunnel, peer policies included, in the mode their Tunnel IDs
    /// imply. An invalid one changes nothing.
    #[cfg(test)]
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
