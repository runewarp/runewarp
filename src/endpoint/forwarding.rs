//! One Endpoint process that calls and hosts other Endpoints: its Forwards, its Services and the
//! Relays it uses for both, kept in step across config reloads and Managed revisions.

use std::io;
use std::sync::Arc;

use tokio::sync::{Semaphore, mpsc, watch};

use super::StaticRelays;
use super::links::{JoinedRelays, Links, MAX_LINK_HANDSHAKES, host_links};
use super::peer::{
    Bindings, Credentials, Forwards, LinkTransport, PeerAuthenticator, PeerCounters, PeerName,
    PeerTiming, ReloadError, ServiceConfig, Services, SharedEndpoint,
};
use crate::config::peers::ForwardConfig;
use crate::metrics::LabelledCounter;
use crate::tunnel::{
    Availability, DatagramDrop, EndpointTunnel, EndpointTunnelStream, LINK_SETUP_BUDGET,
    WithdrawalOutcome,
};
use crate::{EndpointConfig, EndpointIdentity, OrderlyShutdown, RelayAddress};

/// The part of the local config that reloads live.
pub(crate) struct LocalConfig {
    pub(crate) pins: Vec<(String, EndpointIdentity)>,
    pub(crate) services: Vec<ServiceConfig>,
    /// Sorted opted-in managed Service names (`service[].managed-hostnames = true`).
    pub(crate) managed_services: Vec<String>,
    /// Whether any Service takes Visitors.
    pub(crate) visitors: bool,
}

impl LocalConfig {
    pub(crate) fn of(config: &EndpointConfig) -> Self {
        Self {
            pins: config.peers.pins.clone(),
            services: config.peers.services.clone(),
            managed_services: config.managed_services.keys().cloned().collect(),
            visitors: !config.services.is_empty(),
        }
    }

    /// What this process can host. A Service that admits nobody hosts nothing.
    fn offer(&self) -> Availability {
        Availability {
            visitor: self.visitors,
            peer: self
                .services
                .iter()
                .any(|service| service.allow.as_ref().is_none_or(|allow| !allow.is_empty())),
        }
    }
}

/// Everything one `runewarp run` process uses to call and host peers, for its whole life.
pub(crate) struct Peering {
    pub(crate) forwarding: Arc<Forwarding>,
    counters: Arc<PeerCounters>,
    descriptors: Arc<Semaphore>,
}

impl Peering {
    /// Start from `config` with this process's identity. Forwards and peer Services together may
    /// hold `descriptors` sockets at once, and every link adds to `counters`.
    pub(crate) fn start(
        config: &EndpointConfig,
        credentials: Credentials,
        descriptors: usize,
        counters: Arc<PeerCounters>,
    ) -> io::Result<Self> {
        let endpoint = SharedEndpoint::new(credentials, LinkTransport::default())?;
        let descriptors = Arc::new(Semaphore::new(descriptors));
        let forwarding = Forwarding::start(
            &endpoint,
            PeerTiming::default(),
            &counters,
            descriptors.clone(),
            &config.peers.names(),
            LocalConfig::of(config),
            Vec::new(),
        )
        .map_err(io::Error::other)?;
        if config.admission == crate::EndpointAdmission::Static {
            forwarding.relays.assign(config.relay_addresses.clone());
        }
        Ok(Self {
            forwarding: Arc::new(forwarding),
            counters,
            descriptors,
        })
    }

    /// Bind every listener of `forwards`, or none of them.
    pub(crate) fn bind(&self, forwards: &[ForwardConfig]) -> io::Result<Forwards> {
        Forwards::bind(
            forwards,
            &self.forwarding.bindings,
            &self.forwarding.links,
            &self.counters,
            &self.descriptors,
        )
    }
}

pub(crate) struct Forwarding {
    pub(crate) relays: Arc<JoinedRelays>,
    pub(crate) links: Arc<Links<PeerAuthenticator>>,
    pub(crate) bindings: Bindings,
    host: Arc<PeerAuthenticator>,
    services: Arc<Services>,
    handshakes: Arc<Semaphore>,
    offer: watch::Sender<Availability>,
    packet_drops: LabelledCounter<DatagramDrop>,
}

impl Forwarding {
    /// Start from this process's own inputs: its config and, in Managed mode, a fresh `directory`.
    pub(crate) fn start(
        endpoint: &Arc<SharedEndpoint>,
        timing: PeerTiming,
        counters: &Arc<PeerCounters>,
        descriptors: Arc<Semaphore>,
        forwards: &[PeerName],
        config: LocalConfig,
        directory: Vec<(String, EndpointIdentity)>,
    ) -> Result<Self, ReloadError> {
        let relays = Arc::new(JoinedRelays::default());
        let handshakes = Arc::new(Semaphore::new(MAX_LINK_HANDSHAKES));
        let services = Services::new(Vec::new(), descriptors);
        let caller = PeerAuthenticator::caller(endpoint.clone(), timing, counters.clone());
        let links = Links::new(
            relays.clone(),
            caller,
            handshakes.clone(),
            LINK_SETUP_BUDGET,
            counters.setups.clone(),
        );
        let bindings = Bindings::start(
            config.pins.clone(),
            directory,
            forwards,
            services.clone(),
            links.clone(),
        );
        let host =
            PeerAuthenticator::host(endpoint.clone(), timing, counters.clone(), services.clone());
        let forwarding = Self {
            relays,
            links,
            bindings,
            host: Arc::new(host),
            services,
            handshakes,
            offer: watch::Sender::new(Availability::default()),
            packet_drops: counters.packets.clone(),
        };
        forwarding.reload(config)?;
        Ok(forwarding)
    }

    /// Apply a reloaded config whole, or change nothing. Every connection then offers what this
    /// process hosts now.
    pub(crate) fn reload(&self, config: LocalConfig) -> Result<(), ReloadError> {
        let offer = config.offer();
        let managed_services = config.managed_services;
        self.bindings.reload(config.pins, config.services)?;
        self.relays.set_managed_services(managed_services);
        self.offer
            .send_if_modified(|current| std::mem::replace(current, offer) != offer);
        Ok(())
    }

    /// [`Self::reload`] in Static mode, where the config also names the Relay addresses that
    /// `controller` maintains. They change with the rest or not at all.
    pub(crate) fn reload_static(
        &self,
        config: LocalConfig,
        relays: Vec<RelayAddress>,
        controller: &StaticRelays,
    ) -> Result<(), ReloadError> {
        self.reload(config)?;
        // Only a process that is stopping no longer takes them.
        let _ = controller.replace(relays.clone());
        self.relays.assign(relays);
        Ok(())
    }

    /// Apply a complete Managed revision: the Relay addresses to maintain and the directory.
    pub(crate) fn apply_managed(
        &self,
        relays: Vec<RelayAddress>,
        directory: Vec<(String, EndpointIdentity)>,
    ) {
        self.relays.assign(relays);
        self.bindings.apply_managed(directory);
    }

    /// What a new connection offers to host.
    pub(crate) fn offer(&self) -> Availability {
        *self.offer.borrow()
    }

    /// Call and host on one joined connection to `address` until it ends or `shutdown` withdraws
    /// it. Each Visitor goes to `on_visitor`.
    pub(crate) async fn run(
        &self,
        address: RelayAddress,
        tunnel: &mut EndpointTunnel,
        shutdown: &OrderlyShutdown,
        on_visitor: impl FnMut(&EndpointTunnel, EndpointTunnelStream),
    ) -> Result<Option<WithdrawalOutcome>, quinn::ConnectionError> {
        let (hosting, contexts) = (tunnel.hosting(), tunnel.contexts());
        contexts.count_drops_in(self.packet_drops.clone());
        let _joined = self.relays.join(
            address,
            tunnel.relay_generation(),
            contexts.clone(),
            hosting.availability(),
        );
        let services = self.services.clone();
        // An authenticated link runs on its own from here.
        let (ready, _) = mpsc::unbounded_channel();
        let hosted = host_links(
            contexts,
            move |caller: &EndpointIdentity| services.admits(caller),
            self.handshakes.clone(),
            self.host.clone(),
            ready,
        );
        let alongside = async {
            tokio::join!(hosted, hosting.follow(self.offer.subscribe()));
            std::future::pending().await
        };
        tokio::select! {
            ended = super::run_tunnel(tunnel, shutdown, on_visitor) => ended,
            never = alongside => never,
        }
    }
}
