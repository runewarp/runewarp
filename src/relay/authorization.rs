//! Atomically replaceable Relay authorization state.
//!
//! Public-hostname routing and Endpoint-identity handshake admission consult one
//! immutable **Authorization snapshot**. Live **Authorization replacement** is
//! owned by the Tunnel router: validate a candidate beside the live snapshot,
//! commit routing and admission together, realign Tunnel pools, revoke selective
//! live work, and open first-success Relay readiness.
//!
//! Continuity is first-class at construction: static snapshots have no Tunnel
//! IDs (replaced on config reload, pools rebuilt by index); managed snapshots
//! carry Tunnel IDs (replaced by Control, ID-keyed pools). A replacement never
//! changes continuity.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use crate::hostname::PublicHostnameMap;
use crate::quic::EndpointIdentityAdmission;
use crate::{
    EndpointIdentity, PublicHostname, PublicHostnamePattern, RelayHostname, RelayTunnelConfig,
    TunnelId, VisitorNetwork,
};

/// One Tunnel's `allow-peers`: the exact keys that may call its hosts. `None` disables peer
/// ingress, and an empty list admits no caller.
pub type PeerPolicy = Option<Vec<EndpointIdentity>>;

/// Distinct caller keys on one Tunnel.
pub(crate) const MAX_CALLERS_PER_TUNNEL: usize = 256;

/// Distinct pairs of Tunnel and caller key on one Relay.
pub(crate) const MAX_CALLERS_PER_RELAY: usize = 16_384;

/// Shared Relay authorization handle used by routing and QUIC handshake admission.
#[derive(Clone, Debug)]
pub struct RelayAuthorization {
    state: Arc<AuthorizationState>,
}

impl RelayAuthorization {
    /// Static-mode startup authorization for Tunnels that admit no peers. Tunnels must not carry
    /// Tunnel IDs.
    pub fn from_static_tunnels(
        relay_hostname: &RelayHostname,
        tunnels: &[RelayTunnelConfig],
    ) -> io::Result<Self> {
        let tunnels = without_peers(tunnels);
        Self::from_static_policies(relay_hostname, &tunnels)
    }

    /// Static-mode startup authorization: each Tunnel with its `allow-peers`.
    pub fn from_static_policies(
        relay_hostname: &RelayHostname,
        tunnels: &[(RelayTunnelConfig, PeerPolicy)],
    ) -> io::Result<Self> {
        Ok(Self {
            state: Arc::new(AuthorizationState::from_static_config(
                relay_hostname,
                tunnels,
            )?),
        })
    }

    /// Managed-mode startup authorization: empty snapshot ready for live replacement.
    pub fn empty_managed() -> Self {
        Self {
            state: Arc::new(AuthorizationState::empty_managed()),
        }
    }

    /// Managed-mode authorization from tunnels that each carry a Tunnel ID.
    #[cfg(test)]
    pub(crate) fn from_managed_tunnels(
        relay_hostname: &RelayHostname,
        tunnels: &[RelayTunnelConfig],
    ) -> io::Result<Self> {
        Ok(Self {
            state: Arc::new(AuthorizationState::from_managed_config(
                relay_hostname,
                &without_peers(tunnels),
            )?),
        })
    }

    /// Authorization from Tunnels with their peer policies, in the mode their Tunnel IDs imply.
    #[cfg(test)]
    pub(crate) fn from_shared_tunnels(
        relay_hostname: &RelayHostname,
        tunnels: &[(RelayTunnelConfig, PeerPolicy)],
    ) -> io::Result<Self> {
        let snapshot = AuthorizationSnapshot::try_from_shared_tunnels(relay_hostname, tunnels)?;
        Ok(Self {
            state: Arc::new(AuthorizationState::from_snapshot_for_test(snapshot)),
        })
    }

    pub(crate) fn state(&self) -> &Arc<AuthorizationState> {
        &self.state
    }

    pub fn current_tunnel_count(&self) -> usize {
        self.state.current().tunnel_count()
    }

    pub fn trusted_endpoint_identities(&self) -> Vec<EndpointIdentity> {
        self.state
            .current()
            .trusted_endpoint_identities()
            .iter()
            .cloned()
            .collect()
    }
}

impl EndpointIdentityAdmission for RelayAuthorization {
    fn authorizes_endpoint_identity(&self, identity: &EndpointIdentity) -> bool {
        self.state.current().authorizes_endpoint_identity(identity)
    }
}

/// How Tunnel pools continue under an Authorization snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AuthorizationContinuity {
    /// Static mode: no Tunnel IDs; ordinal pool layout, rebuilt on each config reload.
    Static,
    /// Managed mode: Tunnel IDs key live pools across Authorization replacement.
    Managed(Vec<TunnelId>),
}

/// One Tunnel's grants with config order removed, for [`AuthorizationSnapshot::is_equivalent_to`].
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CanonicalTunnel {
    hostnames: BTreeSet<String>,
    identities: BTreeSet<String>,
    http_redirect: bool,
    visitor_networks: Option<BTreeSet<String>>,
    callers: Option<BTreeSet<String>>,
}

/// Immutable authorization facts consulted by routing and handshake admission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizationSnapshot {
    endpoint_identity_to_tunnel: HashMap<EndpointIdentity, usize>,
    public_hostname_to_tunnel: PublicHostnameMap<usize>,
    /// Each Tunnel's `http-redirect` flag, by Tunnel index.
    http_redirects: Vec<bool>,
    /// Each Tunnel's optional `visitor-networks` allowlist, by Tunnel index.
    visitor_networks: Vec<Option<Vec<VisitorNetwork>>>,
    /// Never routed, even under a covering wildcard; `None` only when no Tunnels exist.
    relay_hostname: Option<RelayHostname>,
    trusted_endpoint_identities: HashSet<EndpointIdentity>,
    peers: PeerIndex,
    continuity: AuthorizationContinuity,
    tunnel_count: usize,
}

impl AuthorizationSnapshot {
    pub(crate) fn try_from_static_tunnels(
        relay_hostname: &RelayHostname,
        tunnels: &[(RelayTunnelConfig, PeerPolicy)],
    ) -> io::Result<Self> {
        let (tunnels, peers): (Vec<_>, Vec<_>) = tunnels.iter().cloned().unzip();
        Self::build(
            relay_hostname,
            &tunnels,
            static_continuity(&tunnels)?,
            &peers,
        )
    }

    pub(crate) fn try_from_managed_tunnels(
        relay_hostname: &RelayHostname,
        tunnels: &[(RelayTunnelConfig, PeerPolicy)],
    ) -> io::Result<Self> {
        let (tunnels, peers): (Vec<_>, Vec<_>) = tunnels.iter().cloned().unzip();
        Self::build(
            relay_hostname,
            &tunnels,
            managed_continuity(&tunnels)?,
            &peers,
        )
    }

    /// Tunnels with their peer policies: Managed when they carry Tunnel IDs or there are none, as
    /// before a Relay's first Control input, and Static otherwise.
    #[cfg(test)]
    pub(crate) fn try_from_shared_tunnels(
        relay_hostname: &RelayHostname,
        tunnels: &[(RelayTunnelConfig, PeerPolicy)],
    ) -> io::Result<Self> {
        let (tunnels, peers): (Vec<_>, Vec<_>) = tunnels.iter().cloned().unzip();
        let continuity = if tunnels.is_empty() || tunnels.iter().any(|tunnel| tunnel.id.is_some()) {
            managed_continuity(&tunnels)?
        } else {
            static_continuity(&tunnels)?
        };
        Self::build(relay_hostname, &tunnels, continuity, &peers)
    }

    /// A Tunnel beyond the end of `peers` has no peer policy.
    fn build(
        relay_hostname: &RelayHostname,
        tunnels: &[RelayTunnelConfig],
        continuity: AuthorizationContinuity,
        peers: &[PeerPolicy],
    ) -> io::Result<Self> {
        let maps = build_authorization_maps(relay_hostname, tunnels, peers)?;
        Ok(Self {
            trusted_endpoint_identities: maps.trusted_endpoint_identities,
            peers: maps.peers,
            endpoint_identity_to_tunnel: maps.endpoint_identity_to_tunnel,
            public_hostname_to_tunnel: maps.public_hostname_to_tunnel,
            http_redirects: tunnels.iter().map(|tunnel| tunnel.http_redirect).collect(),
            visitor_networks: tunnels
                .iter()
                .map(|tunnel| tunnel.visitor_networks.clone())
                .collect(),
            relay_hostname: Some(relay_hostname.clone()),
            continuity,
            tunnel_count: tunnels.len(),
        })
    }

    pub(crate) fn empty_managed() -> Self {
        Self {
            endpoint_identity_to_tunnel: HashMap::new(),
            public_hostname_to_tunnel: PublicHostnameMap::default(),
            http_redirects: Vec::new(),
            visitor_networks: Vec::new(),
            relay_hostname: None,
            trusted_endpoint_identities: HashSet::new(),
            peers: PeerIndex::default(),
            continuity: AuthorizationContinuity::Managed(Vec::new()),
            tunnel_count: 0,
        }
    }

    /// Whether `other` grants the same access: the same Tunnels, each with the same hostnames,
    /// identities, `http-redirect` and `visitor-networks`, in any order and with any repeats.
    /// Derived equality is stricter because Tunnel indices follow config order.
    pub(crate) fn is_equivalent_to(&self, other: &Self) -> bool {
        self.relay_hostname == other.relay_hostname
            && self.continuity == other.continuity
            && self.trusted_endpoint_identities == other.trusted_endpoint_identities
            && self.canonical_tunnels() == other.canonical_tunnels()
    }

    fn canonical_tunnels(&self) -> Vec<CanonicalTunnel> {
        let mut tunnels = (0..self.tunnel_count)
            .map(|index| CanonicalTunnel {
                hostnames: BTreeSet::new(),
                identities: BTreeSet::new(),
                http_redirect: self.http_redirects.get(index).copied().unwrap_or_default(),
                visitor_networks: self
                    .visitor_networks
                    .get(index)
                    .and_then(Option::as_ref)
                    .map(|networks| networks.iter().map(ToString::to_string).collect()),
                callers: self
                    .peers
                    .callers(index)
                    .map(|callers| callers.iter().map(ToString::to_string).collect()),
            })
            .collect::<Vec<_>>();
        for (pattern, &index) in self.public_hostname_to_tunnel.entries() {
            if let Some(tunnel) = tunnels.get_mut(index) {
                tunnel.hostnames.insert(pattern.to_string());
            }
        }
        for (identity, &index) in &self.endpoint_identity_to_tunnel {
            if let Some(tunnel) = tunnels.get_mut(index) {
                tunnel.identities.insert(identity.to_string());
            }
        }
        tunnels.sort();
        tunnels
    }

    pub(super) fn shares_visitor_capacity(&self) -> bool {
        self.peers.shared_visitors
    }

    pub fn tunnel_count(&self) -> usize {
        self.tunnel_count
    }

    pub(crate) fn continuity(&self) -> &AuthorizationContinuity {
        &self.continuity
    }

    pub fn managed_tunnel_ids(&self) -> Option<&[TunnelId]> {
        match &self.continuity {
            AuthorizationContinuity::Managed(ids) => Some(ids),
            AuthorizationContinuity::Static => None,
        }
    }

    /// The final Tunnel for a concrete hostname: the exact entry, else the wildcard covering
    /// it. The Relay hostname never routes, whatever wildcard covers it.
    pub fn tunnel_index_for_public_hostname(
        &self,
        public_hostname: &PublicHostname,
    ) -> Option<usize> {
        if self
            .relay_hostname
            .as_ref()
            .is_some_and(|relay_hostname| relay_hostname.as_str() == public_hostname.as_str())
        {
            return None;
        }
        self.public_hostname_to_tunnel
            .get(public_hostname.as_str())
            .copied()
    }

    /// Whether `source` is allowed by the Tunnel at `tunnel_index`'s `visitor-networks` list.
    pub(crate) fn allows_visitor_source(&self, tunnel_index: usize, source: IpAddr) -> bool {
        let Some(networks) = self.visitor_networks.get(tunnel_index) else {
            return false;
        };
        VisitorNetwork::list_allows(networks.as_deref(), source)
    }

    /// The redirect decision for `public_hostname` and canonical `source` from this single
    /// snapshot: checks `visitor-networks` on the winning exact-or-wildcard route before
    /// `http-redirect`.
    pub(crate) fn http_redirect_for_public_hostname(
        &self,
        public_hostname: &PublicHostname,
        source: IpAddr,
    ) -> super::http_redirect::HostnameRedirect {
        let Some(index) = self.tunnel_index_for_public_hostname(public_hostname) else {
            return super::http_redirect::HostnameRedirect::Unknown;
        };
        if !self.allows_visitor_source(index, source) {
            return super::http_redirect::HostnameRedirect::SourceNotAllowed;
        }
        match self.http_redirects.get(index).copied() {
            Some(true) => super::http_redirect::HostnameRedirect::Enabled,
            Some(false) => super::http_redirect::HostnameRedirect::Disabled,
            None => super::http_redirect::HostnameRedirect::Unknown,
        }
    }

    pub fn tunnel_index_for_endpoint_identity(
        &self,
        endpoint_identity: &EndpointIdentity,
    ) -> Option<usize> {
        self.endpoint_identity_to_tunnel
            .get(endpoint_identity)
            .copied()
    }

    pub fn authorizes_endpoint_identity(&self, endpoint_identity: &EndpointIdentity) -> bool {
        self.trusted_endpoint_identities.contains(endpoint_identity)
    }

    /// Configured grants, exact and wildcard, in no particular order.
    pub fn authorized_public_hostnames(&self) -> impl Iterator<Item = PublicHostnamePattern> + '_ {
        self.public_hostname_to_tunnel.patterns()
    }

    pub fn trusted_endpoint_identities(&self) -> &HashSet<EndpointIdentity> {
        &self.trusted_endpoint_identities
    }

    #[cfg(test)]
    pub(crate) fn from_parts_for_test(
        endpoint_identity_to_tunnel: HashMap<EndpointIdentity, usize>,
        public_hostname_to_tunnel: PublicHostnameMap<usize>,
        trusted_endpoint_identities: HashSet<EndpointIdentity>,
        tunnel_count: usize,
    ) -> Self {
        Self {
            endpoint_identity_to_tunnel,
            http_redirects: vec![true; tunnel_count],
            visitor_networks: vec![None; tunnel_count],
            public_hostname_to_tunnel,
            relay_hostname: None,
            trusted_endpoint_identities,
            peers: PeerIndex::default(),
            continuity: AuthorizationContinuity::Static,
            tunnel_count,
        }
    }
}

impl AuthorizationSnapshot {
    /// Whether `caller` may call the hosts of the Tunnel at `tunnel_index`. Hosting that Tunnel
    /// grants no call, and calling it grants no hosting.
    pub(crate) fn allows_caller(&self, tunnel_index: usize, caller: &EndpointIdentity) -> bool {
        self.peers
            .callers(tunnel_index)
            .is_some_and(|callers| callers.contains(caller))
    }

    /// Whether `identity` may call any Tunnel.
    pub(crate) fn is_caller(&self, identity: &EndpointIdentity) -> bool {
        self.peers.identities.contains(identity)
    }

    /// The work the Tunnel at `tunnel_index` lets its hosts receive.
    pub(crate) fn hosted_work(&self, tunnel_index: usize) -> crate::tunnel::Availability {
        crate::tunnel::Availability {
            visitor: self.peers.visitor_tunnels.contains(&tunnel_index),
            peer: self.peers.callers(tunnel_index).is_some(),
        }
    }
}

fn static_continuity(tunnels: &[RelayTunnelConfig]) -> io::Result<AuthorizationContinuity> {
    if tunnels.iter().any(|tunnel| tunnel.id.is_some()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "static Relay authorization must not include Tunnel IDs",
        ));
    }
    Ok(AuthorizationContinuity::Static)
}

fn managed_continuity(tunnels: &[RelayTunnelConfig]) -> io::Result<AuthorizationContinuity> {
    let mut tunnel_ids = Vec::with_capacity(tunnels.len());
    let mut seen_tunnel_ids = HashSet::new();
    for tunnel in tunnels {
        let Some(id) = tunnel.id.clone() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "managed Relay authorization requires a Tunnel ID on every tunnel",
            ));
        };
        if !seen_tunnel_ids.insert(id.clone()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Tunnel IDs must be unique across all Relay Tunnels: {id}"),
            ));
        }
        tunnel_ids.push(id);
    }
    Ok(AuthorizationContinuity::Managed(tunnel_ids))
}

struct AuthorizationMaps {
    endpoint_identity_to_tunnel: HashMap<EndpointIdentity, usize>,
    public_hostname_to_tunnel: PublicHostnameMap<usize>,
    trusted_endpoint_identities: HashSet<EndpointIdentity>,
    peers: PeerIndex,
}

/// Each Tunnel as one with no peer policy.
pub(crate) fn without_peers(tunnels: &[RelayTunnelConfig]) -> Vec<(RelayTunnelConfig, PeerPolicy)> {
    tunnels
        .iter()
        .cloned()
        .map(|tunnel| (tunnel, None))
        .collect()
}

/// Who may call which Tunnel, and which Tunnels host Visitors.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct PeerIndex {
    /// Each Tunnel's caller keys, by Tunnel index. `None` disables peer ingress.
    callers: Vec<Option<HashSet<EndpointIdentity>>>,
    /// Every key that may call at least one Tunnel.
    identities: HashSet<EndpointIdentity>,
    visitor_tunnels: HashSet<usize>,
    shared_visitors: bool,
}

impl PeerIndex {
    fn callers(&self, tunnel_index: usize) -> Option<&HashSet<EndpointIdentity>> {
        self.callers.get(tunnel_index)?.as_ref()
    }
}

/// Each Tunnel's distinct caller keys, within both limits. Stops at the first excess key, so an
/// oversized policy never builds an oversized index.
fn index_callers(peers: &[PeerPolicy]) -> io::Result<Vec<Option<HashSet<EndpointIdentity>>>> {
    let exceeded = |limit: &str, maximum: usize| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{limit} exceeds its limit of {maximum}"),
        )
    };
    let mut total = 0;
    peers
        .iter()
        .map(|policy| {
            let Some(keys) = policy else { return Ok(None) };
            let mut callers = HashSet::new();
            for key in keys {
                if !callers.insert(key.clone()) {
                    continue;
                }
                total += 1;
                if callers.len() > MAX_CALLERS_PER_TUNNEL {
                    return Err(exceeded("allow-peers-per-tunnel", MAX_CALLERS_PER_TUNNEL));
                }
                if total > MAX_CALLERS_PER_RELAY {
                    return Err(exceeded("allow-peers-total", MAX_CALLERS_PER_RELAY));
                }
            }
            Ok(Some(callers))
        })
        .collect()
}

fn build_authorization_maps(
    relay_hostname: &RelayHostname,
    tunnels: &[RelayTunnelConfig],
    peers: &[PeerPolicy],
) -> io::Result<AuthorizationMaps> {
    let mut endpoint_identity_to_tunnel = HashMap::new();
    let mut public_hostname_to_tunnel = PublicHostnameMap::default();
    let mut seen_endpoint_identities = HashSet::new();

    for (index, tunnel) in tunnels.iter().enumerate() {
        let has_peer_policy = peers.get(index).is_some_and(Option::is_some);
        if tunnel.public_hostnames.is_empty() && !has_peer_policy {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tunnel[].visitor-hostnames must not be empty",
            ));
        }
        for endpoint_identity in &tunnel.authorized_endpoint_identities {
            if !seen_endpoint_identities.insert(endpoint_identity.clone()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "authorized Endpoint identities must be unique across all Relay Tunnels: {}",
                        endpoint_identity
                    ),
                ));
            }
            endpoint_identity_to_tunnel.insert(endpoint_identity.clone(), index);
        }
        for (position, hostname) in tunnel.public_hostnames.iter().enumerate() {
            if hostname.is_exactly(relay_hostname.as_str()) {
                // Managed rejections are logged, so name the position rather than the value.
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "tunnels[{index}].visitor_hostnames[{position}] must not be the Relay hostname"
                    ),
                ));
            }
            public_hostname_to_tunnel
                .insert(hostname.clone(), index)
                .map_err(|hostname| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "tunnel[].visitor-hostnames must be unique after normalization: {hostname}"
                        ),
                    )
                })?;
        }
    }
    let trusted = endpoint_identity_to_tunnel.keys().cloned();
    let peers = {
        let callers = index_callers(peers)?;
        let visitor_tunnels: HashSet<_> = public_hostname_to_tunnel
            .entries()
            .map(|(_, index)| *index)
            .collect();
        PeerIndex {
            identities: callers.iter().flatten().flatten().cloned().collect(),
            shared_visitors: visitor_tunnels.len() >= 2,
            visitor_tunnels,
            callers,
        }
    };
    let trusted = trusted.chain(peers.identities.iter().cloned());
    Ok(AuthorizationMaps {
        trusted_endpoint_identities: trusted.collect(),
        peers,
        endpoint_identity_to_tunnel,
        public_hostname_to_tunnel,
    })
}

/// Validated candidate ready to replace the live authorization snapshot.
///
/// Not a complete Authorization replacement by itself: callers must still
/// realign Tunnel pools, revoke live work, and open readiness through the
/// Tunnel router replacement operation.
#[derive(Clone, Debug)]
pub(crate) struct PreparedAuthorization {
    snapshot: Arc<AuthorizationSnapshot>,
}

impl PreparedAuthorization {
    pub(crate) fn snapshot(&self) -> &Arc<AuthorizationSnapshot> {
        &self.snapshot
    }
}

/// Live authorization state that readers observe as one coherent snapshot.
#[derive(Debug)]
pub(crate) struct AuthorizationState {
    current: RwLock<Arc<AuthorizationSnapshot>>,
}

impl AuthorizationState {
    pub(crate) fn from_static_config(
        relay_hostname: &RelayHostname,
        tunnels: &[(RelayTunnelConfig, PeerPolicy)],
    ) -> io::Result<Self> {
        let snapshot = AuthorizationSnapshot::try_from_static_tunnels(relay_hostname, tunnels)?;
        Ok(Self {
            current: RwLock::new(Arc::new(snapshot)),
        })
    }

    #[cfg(test)]
    pub(crate) fn from_managed_config(
        relay_hostname: &RelayHostname,
        tunnels: &[(RelayTunnelConfig, PeerPolicy)],
    ) -> io::Result<Self> {
        let snapshot = AuthorizationSnapshot::try_from_managed_tunnels(relay_hostname, tunnels)?;
        Ok(Self {
            current: RwLock::new(Arc::new(snapshot)),
        })
    }

    pub(crate) fn empty_managed() -> Self {
        Self {
            current: RwLock::new(Arc::new(AuthorizationSnapshot::empty_managed())),
        }
    }

    pub(crate) fn current(&self) -> Arc<AuthorizationSnapshot> {
        self.current
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Validate a managed replacement candidate beside the live snapshot.
    ///
    /// Rejects when the live snapshot is static (replaced only by config reload) or when the
    /// candidate fails managed Tunnel-ID validation. Does not mutate live state.
    pub(crate) fn prepare_managed_replacement(
        &self,
        relay_hostname: &RelayHostname,
        tunnels: &[(RelayTunnelConfig, PeerPolicy)],
    ) -> io::Result<PreparedAuthorization> {
        match self.current().continuity() {
            AuthorizationContinuity::Static => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "static Relay authorization does not support Managed replacement",
                ));
            }
            AuthorizationContinuity::Managed(_) => {}
        }
        let snapshot = AuthorizationSnapshot::try_from_managed_tunnels(relay_hostname, tunnels)?;
        Ok(PreparedAuthorization {
            snapshot: Arc::new(snapshot),
        })
    }

    /// Validate a Static replacement candidate (a config reload) beside the live snapshot.
    ///
    /// Rejects when the live snapshot is managed, or when the candidate fails Static
    /// validation. Does not mutate live state.
    pub(crate) fn prepare_static_replacement(
        &self,
        relay_hostname: &RelayHostname,
        tunnels: &[(RelayTunnelConfig, PeerPolicy)],
    ) -> io::Result<PreparedAuthorization> {
        if let AuthorizationContinuity::Managed(_) = self.current().continuity() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "managed Relay authorization comes from Control, not a Static replacement",
            ));
        }
        let snapshot = AuthorizationSnapshot::try_from_static_tunnels(relay_hostname, tunnels)?;
        Ok(PreparedAuthorization {
            snapshot: Arc::new(snapshot),
        })
    }

    /// Validate a replacement with peer policies beside the live snapshot, in the same mode.
    #[cfg(test)]
    pub(crate) fn prepare_shared_replacement(
        &self,
        relay_hostname: &RelayHostname,
        tunnels: &[(RelayTunnelConfig, PeerPolicy)],
    ) -> io::Result<PreparedAuthorization> {
        let snapshot = AuthorizationSnapshot::try_from_shared_tunnels(relay_hostname, tunnels)?;
        Ok(PreparedAuthorization {
            snapshot: Arc::new(snapshot),
        })
    }

    pub(crate) fn commit(&self, prepared: PreparedAuthorization) -> Arc<AuthorizationSnapshot> {
        let mut current = self
            .current
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *current = prepared.snapshot.clone();
        prepared.snapshot
    }

    #[cfg(test)]
    pub(crate) fn from_snapshot_for_test(snapshot: AuthorizationSnapshot) -> Self {
        Self {
            current: RwLock::new(Arc::new(snapshot)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::{AuthorizationContinuity, AuthorizationSnapshot};
    use crate::{
        EndpointIdentity, PublicHostname, RelayHostname, RelayTunnelConfig, TunnelId,
        generate_endpoint_identity,
    };

    fn public_hostname(hostname: &str) -> PublicHostname {
        PublicHostname::try_from(hostname).unwrap()
    }

    fn relay_hostname(hostname: &str) -> RelayHostname {
        RelayHostname::try_from(hostname).unwrap()
    }

    fn endpoint_identity() -> EndpointIdentity {
        generate_endpoint_identity().unwrap().endpoint_identity
    }

    fn tunnel_id(raw: &str) -> TunnelId {
        TunnelId::parse(raw).unwrap()
    }

    #[test]
    fn static_snapshot_builds_coherent_routing_without_tunnel_ids() -> io::Result<()> {
        let first_identity = endpoint_identity();
        let second_identity = endpoint_identity();
        let snapshot = AuthorizationSnapshot::try_from_static_tunnels(
            &relay_hostname("tunnel.example.test"),
            &[
                (
                    RelayTunnelConfig {
                        id: None,
                        public_hostnames: vec![public_hostname("app.example.test").into()],
                        authorized_endpoint_identities: vec![first_identity.clone()],
                        http_redirect: true,
                        visitor_networks: None,
                    },
                    None,
                ),
                (
                    RelayTunnelConfig {
                        id: None,
                        public_hostnames: vec![public_hostname("api.example.test").into()],
                        authorized_endpoint_identities: vec![second_identity.clone()],
                        http_redirect: true,
                        visitor_networks: None,
                    },
                    None,
                ),
            ],
        )?;

        assert_eq!(snapshot.tunnel_count(), 2);
        assert_eq!(snapshot.continuity(), &AuthorizationContinuity::Static);
        assert_eq!(snapshot.managed_tunnel_ids(), None);
        assert_eq!(
            snapshot.tunnel_index_for_public_hostname(&public_hostname("app.example.test")),
            Some(0)
        );
        assert_eq!(
            snapshot.tunnel_index_for_endpoint_identity(&first_identity),
            Some(0)
        );
        assert!(snapshot.authorizes_endpoint_identity(&first_identity));
        assert!(!snapshot.authorizes_endpoint_identity(&endpoint_identity()));
        Ok(())
    }

    #[test]
    fn static_snapshot_rejects_tunnel_ids() {
        let error = AuthorizationSnapshot::try_from_static_tunnels(
            &relay_hostname("tunnel.example.test"),
            &[(
                RelayTunnelConfig {
                    id: Some(tunnel_id("tunnel-a")),
                    public_hostnames: vec![public_hostname("app.example.test").into()],
                    authorized_endpoint_identities: vec![endpoint_identity()],
                    http_redirect: true,
                    visitor_networks: None,
                },
                None,
            )],
        )
        .expect_err("static construction must reject Tunnel IDs");

        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(
            error
                .to_string()
                .contains("static Relay authorization must not include Tunnel IDs")
        );
    }

    #[test]
    fn managed_snapshot_requires_tunnel_ids_and_keeps_empty_managed_continuity() -> io::Result<()> {
        let empty = AuthorizationSnapshot::empty_managed();
        assert_eq!(empty.tunnel_count(), 0);
        assert_eq!(
            empty.continuity(),
            &AuthorizationContinuity::Managed(Vec::new())
        );
        assert_eq!(empty.managed_tunnel_ids(), Some([].as_slice()));

        let identity = endpoint_identity();
        let id = tunnel_id("tunnel-a");
        let snapshot = AuthorizationSnapshot::try_from_managed_tunnels(
            &relay_hostname("tunnel.example.test"),
            &[(
                RelayTunnelConfig {
                    id: Some(id.clone()),
                    public_hostnames: vec![public_hostname("app.example.test").into()],
                    authorized_endpoint_identities: vec![identity.clone()],
                    http_redirect: true,
                    visitor_networks: None,
                },
                None,
            )],
        )?;
        assert_eq!(
            snapshot.continuity(),
            &AuthorizationContinuity::Managed(vec![id])
        );
        assert!(snapshot.authorizes_endpoint_identity(&identity));
        Ok(())
    }

    #[test]
    fn managed_snapshot_rejects_missing_tunnel_id() {
        let error = AuthorizationSnapshot::try_from_managed_tunnels(
            &relay_hostname("tunnel.example.test"),
            &[(
                RelayTunnelConfig {
                    id: None,
                    public_hostnames: vec![public_hostname("app.example.test").into()],
                    authorized_endpoint_identities: vec![endpoint_identity()],
                    http_redirect: true,
                    visitor_networks: None,
                },
                None,
            )],
        )
        .expect_err("managed construction must require Tunnel IDs");

        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(
            error
                .to_string()
                .contains("managed Relay authorization requires a Tunnel ID on every tunnel")
        );
    }

    #[test]
    fn static_snapshot_rejects_duplicate_public_hostnames_without_building() {
        let identity = endpoint_identity();
        let error = AuthorizationSnapshot::try_from_static_tunnels(
            &relay_hostname("tunnel.example.test"),
            &[
                (
                    RelayTunnelConfig {
                        id: None,
                        public_hostnames: vec![public_hostname("app.example.test").into()],
                        authorized_endpoint_identities: vec![identity.clone()],
                        http_redirect: true,
                        visitor_networks: None,
                    },
                    None,
                ),
                (
                    RelayTunnelConfig {
                        id: None,
                        public_hostnames: vec![public_hostname("app.example.test").into()],
                        authorized_endpoint_identities: vec![endpoint_identity()],
                        http_redirect: true,
                        visitor_networks: None,
                    },
                    None,
                ),
            ],
        )
        .expect_err("duplicate public hostnames must fail validation");

        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(
            error
                .to_string()
                .contains("tunnel[].visitor-hostnames must be unique after normalization")
        );
    }
}

#[cfg(test)]
mod wildcard_tests {
    use std::io;

    use super::AuthorizationSnapshot;
    use crate::{
        PublicHostname, PublicHostnamePattern, RelayHostname, RelayTunnelConfig,
        generate_endpoint_identity,
    };

    const RELAY_HOSTNAME: &str = "relay.example.test";

    fn tunnel(patterns: &[&str]) -> RelayTunnelConfig {
        RelayTunnelConfig {
            id: None,
            public_hostnames: patterns
                .iter()
                .map(|pattern| PublicHostnamePattern::try_from(*pattern).unwrap())
                .collect(),
            authorized_endpoint_identities: vec![
                generate_endpoint_identity().unwrap().endpoint_identity,
            ],
            http_redirect: true,
            visitor_networks: None,
        }
    }

    fn build(tunnels: &[RelayTunnelConfig]) -> io::Result<AuthorizationSnapshot> {
        AuthorizationSnapshot::try_from_static_tunnels(
            &RelayHostname::try_from(RELAY_HOSTNAME).unwrap(),
            &crate::relay::authorization::without_peers(tunnels),
        )
    }

    fn route(snapshot: &AuthorizationSnapshot, hostname: &str) -> Option<usize> {
        snapshot.tunnel_index_for_public_hostname(&PublicHostname::try_from(hostname).unwrap())
    }

    fn redirect_tunnel(patterns: &[&str], http_redirect: bool) -> RelayTunnelConfig {
        RelayTunnelConfig {
            http_redirect,
            ..tunnel(patterns)
        }
    }

    fn http_redirect(snapshot: &AuthorizationSnapshot, hostname: &str) -> Option<bool> {
        match snapshot.http_redirect_for_public_hostname(
            &PublicHostname::try_from(hostname).unwrap(),
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        ) {
            super::super::http_redirect::HostnameRedirect::Enabled => Some(true),
            super::super::http_redirect::HostnameRedirect::Disabled => Some(false),
            super::super::http_redirect::HostnameRedirect::Unknown
            | super::super::http_redirect::HostnameRedirect::SourceNotAllowed => None,
        }
    }

    #[test]
    fn an_opted_out_exact_hostname_under_an_enabled_wildcard_uses_its_own_flag() -> io::Result<()> {
        let snapshot = build(&[
            redirect_tunnel(&["*.preview.example.test"], true),
            redirect_tunnel(&["carve.preview.example.test"], false),
        ])?;

        assert_eq!(
            http_redirect(&snapshot, "carve.preview.example.test"),
            Some(false)
        );
        assert_eq!(
            http_redirect(&snapshot, "pr-1.preview.example.test"),
            Some(true)
        );
        assert_eq!(http_redirect(&snapshot, "a.b.preview.example.test"), None);
        Ok(())
    }

    #[test]
    fn an_enabled_exact_hostname_under_an_opted_out_wildcard_uses_its_own_flag() -> io::Result<()> {
        let snapshot = build(&[
            redirect_tunnel(&["*.preview.example.test"], false),
            redirect_tunnel(&["carve.preview.example.test"], true),
        ])?;

        assert_eq!(
            http_redirect(&snapshot, "carve.preview.example.test"),
            Some(true)
        );
        assert_eq!(
            http_redirect(&snapshot, "pr-1.preview.example.test"),
            Some(false)
        );
        Ok(())
    }

    #[test]
    fn the_relay_hostname_has_no_redirect_flag_under_a_covering_wildcard() -> io::Result<()> {
        let snapshot = build(&[redirect_tunnel(&["*.example.test"], true)])?;

        assert_eq!(http_redirect(&snapshot, RELAY_HOSTNAME), None);
        Ok(())
    }

    #[test]
    fn wildcards_route_one_label_and_exact_entries_on_other_tunnels_win() -> io::Result<()> {
        let snapshot = build(&[
            tunnel(&["*.preview.example.test"]),
            tunnel(&["carve.preview.example.test"]),
        ])?;

        assert_eq!(route(&snapshot, "pr-1.preview.example.test"), Some(0));
        assert_eq!(route(&snapshot, "carve.preview.example.test"), Some(1));
        assert_eq!(route(&snapshot, "preview.example.test"), None);
        assert_eq!(route(&snapshot, "a.b.preview.example.test"), None);
        Ok(())
    }

    #[test]
    fn accepts_exact_entries_under_the_same_tunnels_wildcard() -> io::Result<()> {
        let snapshot = build(&[tunnel(&["*.example.test", "app.example.test"])])?;

        assert_eq!(route(&snapshot, "app.example.test"), Some(0));
        Ok(())
    }

    #[test]
    fn rejects_the_same_wildcard_on_two_tunnels() {
        let error = build(&[tunnel(&["*.example.test"]), tunnel(&["*.Example.Test."])])
            .expect_err("identical wildcards must collide");

        assert_eq!(
            error.to_string(),
            "tunnel[].visitor-hostnames must be unique after normalization: *.example.test"
        );
    }

    #[test]
    fn never_routes_the_relay_hostname_through_a_covering_wildcard() -> io::Result<()> {
        let snapshot = build(&[tunnel(&["*.example.test"])])?;

        assert_eq!(route(&snapshot, RELAY_HOSTNAME), None);
        assert_eq!(route(&snapshot, "app.example.test"), Some(0));
        Ok(())
    }

    #[test]
    fn still_rejects_an_exact_relay_hostname_entry() {
        let error = build(&[tunnel(&["*.example.test", RELAY_HOSTNAME])])
            .expect_err("the Relay hostname stays reserved");

        assert_eq!(
            error.to_string(),
            "tunnels[0].visitor_hostnames[1] must not be the Relay hostname"
        );
    }

    #[test]
    fn lists_configured_grants_as_patterns() -> io::Result<()> {
        let snapshot = build(&[tunnel(&["*.example.test", "app.example.test"])])?;

        let mut grants = snapshot
            .authorized_public_hostnames()
            .map(|pattern| pattern.to_string())
            .collect::<Vec<_>>();
        grants.sort();
        assert_eq!(grants, ["*.example.test", "app.example.test"]);
        Ok(())
    }
}

#[cfg(test)]
#[path = "caller_grant_tests.rs"]
mod caller_grant_tests;
