//! The Relay's part in a link: find the host a caller asks for, offer it the link and join both
//! connections' contexts.
//!
//! The caller names an exact Endpoint identity. It learns a limit or a size problem only once it
//! proved entitled to that target, and an unknown, a denied and an offline target all look the
//! same. The Relay never reads what the link carries.

use std::sync::Arc;

use tokio::task::JoinSet;
use tokio::time::Instant;

use super::admission::{LinkPermits, RelayAdmissionPolicy};
use super::authorization::AuthorizationSnapshot;
use super::tunnel_pool::{ActiveStreamGuard, SelectedTunnelConnection, TunnelPool};
use super::tunnel_router::{PendingLinkWork, TunnelRouter};
use crate::EndpointIdentity;
use crate::metrics::LinkOutcome;
use crate::tunnel::{Contexts, HostLeg, LegCharge, LinkRefusal, LinkRequest, OpenContextError};

/// Answer every link that `caller` asks for on one joined connection, until that ends.
pub(super) async fn serve_links(
    router: TunnelRouter,
    admission: RelayAdmissionPolicy,
    caller: EndpointIdentity,
    contexts: Arc<Contexts>,
) {
    // Dropped with the connection, and every setup with it.
    let mut setups = JoinSet::new();
    loop {
        let request = tokio::select! {
            request = contexts.next_request() => request,
            Some(_) = setups.join_next() => continue,
        };
        let Some(request) = request else { return };
        match admit(&router, &admission, &caller, &request).await {
            Ok((host, permits, pending)) => {
                let setup = Setup {
                    router: router.clone(),
                    caller: caller.clone(),
                    request,
                };
                setups.spawn(setup.run(host, permits, pending));
            }
            Err(refusal) => {
                router.metrics().link_request_answered(refusal);
                request.fail(refusal);
            }
        }
    }
}

/// Authorize a request, then take what it needs. Nothing is allocated for it before that.
async fn admit(
    router: &TunnelRouter,
    admission: &RelayAdmissionPolicy,
    caller: &EndpointIdentity,
    request: &LinkRequest,
) -> Result<(SelectedTunnelConnection, LinkPermits, PendingLinkWork), LinkRefusal> {
    if !request.is_serving() {
        return Err(LinkRefusal::Unavailable);
    }
    // A draining Relay asks no host: the link could not commit.
    if !router.admits_new_visitor_work() {
        return Err(LinkRefusal::Unavailable);
    }
    let (pool, snapshot) = router
        .callable_pool_with_snapshot(caller, request.target())
        .await
        .ok_or(LinkRefusal::Unavailable)?;
    let host = pool
        .select_host(request.target())
        .await
        .ok_or(LinkRefusal::Unavailable)?;
    request.check_caller()?;
    let pending =
        router.reserve_pending_link_work(&snapshot, caller.clone(), request.target().clone())?;
    if !request.is_serving() {
        return Err(LinkRefusal::Unavailable);
    }
    let permits = admission.try_admit_link().ok_or(LinkRefusal::Busy)?;
    Ok((host, permits, pending))
}

/// One admitted request until it is answered.
struct Setup {
    router: TunnelRouter,
    caller: EndpointIdentity,
    request: LinkRequest,
}

impl Setup {
    async fn run(
        self,
        host: SelectedTunnelConnection,
        permits: LinkPermits,
        pending: PendingLinkWork,
    ) {
        let router = self.router.clone();
        if pending.run(self.run_inner(host, permits)).await.is_err() {
            router
                .metrics()
                .link_request_answered(LinkRefusal::Unavailable);
        }
    }

    async fn run_inner(mut self, host: SelectedTunnelConnection, permits: LinkPermits) {
        match self.place(host, permits).await {
            Ok(()) => self
                .router
                .metrics()
                .link_request_answered(LinkOutcome::Opened),
            Err(refusal) => {
                self.router.metrics().link_request_answered(refusal);
                self.request.fail(refusal);
            }
        }
    }

    /// Offer the link to `host`. If that stays silent and another replica is there, the other gets
    /// the second half of the time. A refusal is an answer and is not tried elsewhere.
    async fn place(
        &mut self,
        host: SelectedTunnelConnection,
        permits: LinkPermits,
    ) -> Result<(), LinkRefusal> {
        let deadline = self.request.deadline();
        let now = Instant::now();
        let mut first_deadline = deadline;
        if self.callable_pool().await?.has_other_host(&host).await {
            first_deadline = now + deadline.saturating_duration_since(now) / 2;
        }
        match self.offer(&host, first_deadline).await {
            Err(OpenContextError::TimedOut) if first_deadline < deadline => {}
            Err(error) => return Err(error.refusal()),
            Ok(accepted) => return self.commit(accepted, permits).await,
        }
        // The policy and the replicas may have changed meanwhile.
        let other = self.callable_pool().await?.select_other_host(&host).await;
        let other = other.ok_or(LinkRefusal::Timeout)?;
        match self.offer(&other, deadline).await {
            Err(error) => Err(error.refusal().max(LinkRefusal::Timeout)),
            Ok(accepted) => self.commit(accepted, permits).await,
        }
    }

    /// The hosts of the target while the caller may still call it.
    async fn callable_pool(&self) -> Result<TunnelPool, LinkRefusal> {
        self.router
            .callable_pool(&self.caller, self.request.target())
            .await
            .ok_or(LinkRefusal::Unavailable)
    }

    async fn offer(
        &mut self,
        host: &SelectedTunnelConnection,
        deadline: Instant,
    ) -> Result<Accepted, OpenContextError> {
        let contexts = host.connection().contexts();
        contexts
            .check_packets()
            .map_err(OpenContextError::Rejected)?;
        // Counted from here, so simultaneous requests spread over the replicas.
        let load = host.record_open_stream();
        let leg = tokio::select! {
            biased;
            () = self.request.abandoned() => Err(OpenContextError::Rejected(LinkRefusal::Cancelled)),
            leg = contexts.offer(&self.caller, deadline) => leg,
        };
        if matches!(leg, Err(OpenContextError::TimedOut)) {
            contexts.suspect();
        }
        Ok(Accepted {
            host: host.clone(),
            leg: leg?,
            load,
        })
    }

    /// Join both contexts, if everything that allowed the link still holds. The setup permits go
    /// back however it ends.
    async fn commit(&self, accepted: Accepted, permits: LinkPermits) -> Result<(), LinkRefusal> {
        let Accepted { host, leg, load } = accepted;
        // Held throughout: a policy change comes before this and is seen, or finds the link made.
        let (_pools, snapshot) = self.router.pools_and_authorization().await;
        let allowed = snapshot
            .tunnel_index_for_endpoint_identity(self.request.target())
            .is_some_and(|index| snapshot.allows_caller(index, &self.caller));
        if !allowed || !host.connection().accepts_peers() {
            return Err(LinkRefusal::Unavailable);
        }
        // Charged before the link exists, so a drain that seals placement in between counts it.
        let legs = self.router.charge_link().ok_or(LinkRefusal::Unavailable)?;
        let legs = legs.map(|leg| Box::new(leg) as LegCharge);
        self.request
            .commit(&self.caller, leg, Arc::new((permits.link, load)), legs)
    }
}

/// A host that took the link, counted as its load.
struct Accepted {
    host: SelectedTunnelConnection,
    leg: HostLeg,
    load: ActiveStreamGuard,
}

impl TunnelRouter {
    /// The connections that host `target`'s Tunnel, if `caller` may call it.
    async fn callable_pool(
        &self,
        caller: &EndpointIdentity,
        target: &EndpointIdentity,
    ) -> Option<TunnelPool> {
        self.callable_pool_with_snapshot(caller, target)
            .await
            .map(|(pool, _)| pool)
    }

    /// The connections that host `target`'s Tunnel together with the Authorization snapshot that
    /// admitted the lookup, if `caller` may call it.
    async fn callable_pool_with_snapshot(
        &self,
        caller: &EndpointIdentity,
        target: &EndpointIdentity,
    ) -> Option<(TunnelPool, Arc<AuthorizationSnapshot>)> {
        let (pools, snapshot) = self.pools_and_authorization().await;
        let tunnel_index = snapshot.tunnel_index_for_endpoint_identity(target)?;
        if !snapshot.allows_caller(tunnel_index, caller) {
            return None;
        }
        Some((pools.get(tunnel_index)?.clone(), snapshot))
    }
}
