//! Admission through the real Relay policy and a real authenticated connection. Tests observe who
//! receives Visitor bytes and link offers, and which peer sees a connection end.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::{Mutex, Semaphore, mpsc};
use tokio::time::{sleep, timeout};

use super::{JoinRefusal, accept_join};
use crate::relay::admission::{AdmissionLimit, RelayAdmissionLimits, RelayAdmissionPolicy};
use crate::relay::authorization::PeerPolicy;
use crate::relay::tunnel_router::{TunnelRouteOutcome, TunnelRouter};
use crate::tls_material::{certificate_chain_from_pem, private_key_from_pem};
use crate::tunnel::test_support::StalledJoin;
use crate::tunnel::{
    Availability, EndpointTunnel, RelayRuntimeGeneration, RelayTunnel, RelayTunnelEvents,
    TunnelError, TunnelTiming,
};
use crate::{
    EndpointIdentity, GeneratedEndpointIdentity, PublicHostname, PublicHostnamePattern,
    RelayAuthorization, RelayHostname, RelayTunnelConfig, TunnelId, generate_endpoint_identity,
    make_endpoint_tunnel_h3_config, make_relay_tunnel_h3_config,
};

mod policy;
mod replacement;
mod roles;
mod saturation;
mod stalled;

const RELAY_NAME: &str = "tunnel.example.test";
const STEP: Duration = Duration::from_secs(5);
const BRIEF: Duration = Duration::from_millis(150);

const VISITOR: Availability = Availability {
    visitor: true,
    peer: false,
};
const PEER: Availability = Availability {
    visitor: false,
    peer: true,
};
const BOTH: Availability = Availability {
    visitor: true,
    peer: true,
};
/// What a one-shot `connect` and a daemon with only Forwards offer.
const NONE: Availability = Availability {
    visitor: false,
    peer: false,
};

fn relay_hostname() -> RelayHostname {
    RelayHostname::try_from(RELAY_NAME).expect("valid hostname")
}

fn key() -> GeneratedEndpointIdentity {
    generate_endpoint_identity().expect("identity")
}

/// One Tunnel's policy. Peer-only without a `hostname`.
fn tunnel(
    id: &str,
    hostname: Option<&str>,
    hosts: &[&GeneratedEndpointIdentity],
    callers: Option<&[&GeneratedEndpointIdentity]>,
) -> (RelayTunnelConfig, PeerPolicy) {
    let keys = |keys: &[&GeneratedEndpointIdentity]| -> Vec<EndpointIdentity> {
        keys.iter()
            .map(|key| key.endpoint_identity.clone())
            .collect()
    };
    (
        RelayTunnelConfig {
            id: Some(TunnelId::parse(id).expect("valid ID")),
            public_hostnames: hostname
                .map(|name| PublicHostnamePattern::try_from(name).expect("valid hostname"))
                .into_iter()
                .collect(),
            authorized_endpoint_identities: keys(hosts),
            http_redirect: true,
            visitor_networks: None,
        },
        callers.map(keys),
    )
}

/// A Relay accepting joins on loopback under a replaceable policy.
struct Harness {
    router: TunnelRouter,
    admission: RelayAdmissionPolicy,
    generation: RelayRuntimeGeneration,
    events: RelayTunnelEvents,
    address: SocketAddr,
    certificate: CertificateDer<'static>,
    refusals: Mutex<mpsc::UnboundedReceiver<JoinRefusal>>,
    accepting: tokio::task::JoinHandle<()>,
}

/// The accept loop and its joins end with the harness.
impl Drop for Harness {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

impl Harness {
    fn new(tunnels: &[(RelayTunnelConfig, PeerPolicy)]) -> Self {
        Self::with(
            tunnels,
            RelayAdmissionLimits::default(),
            TunnelTiming::default(),
        )
    }

    fn limited(tunnels: &[(RelayTunnelConfig, PeerPolicy)], limits: RelayAdmissionLimits) -> Self {
        Self::with(tunnels, limits, TunnelTiming::default())
    }

    fn with(
        tunnels: &[(RelayTunnelConfig, PeerPolicy)],
        limits: RelayAdmissionLimits,
        timing: TunnelTiming,
    ) -> Self {
        let authorization = RelayAuthorization::from_shared_tunnels(&relay_hostname(), tunnels)
            .expect("valid policy");
        let admission = RelayAdmissionPolicy::new(limits);
        let router = TunnelRouter::from_authorization_with_admission(
            authorization.clone(),
            admission.tunnel_connections(),
            crate::metrics::RelayMetrics::for_test(),
        )
        .expect("router");
        let relay = rcgen::generate_simple_self_signed(vec![RELAY_NAME.to_owned()])
            .expect("Relay certificate");
        let certificate = CertificateDer::from(relay.cert);
        let key = PrivatePkcs8KeyDer::from(relay.signing_key.serialize_der()).into();
        let config =
            make_relay_tunnel_h3_config(vec![certificate.clone()], key, Arc::new(authorization))
                .expect("Relay config");
        let quic = quinn::Endpoint::server(config, SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .expect("Relay socket");
        let address = quic.local_addr().expect("address");
        let generation = RelayRuntimeGeneration::generate();
        let events = RelayTunnelEvents::new(generation);
        let (refused, refusals) = mpsc::unbounded_channel();
        let accepting = tokio::spawn({
            let (router, admission, events) = (router.clone(), admission.clone(), events.clone());
            async move {
                let mut joins = tokio::task::JoinSet::new();
                while let Some(incoming) = quic.accept().await {
                    let (router, admission, events, refused) = (
                        router.clone(),
                        admission.clone(),
                        events.clone(),
                        refused.clone(),
                    );
                    joins.spawn(async move {
                        let joined = accept_join(
                            &router,
                            &admission,
                            incoming,
                            relay_hostname(),
                            events,
                            timing,
                        )
                        .await;
                        if let Err(refusal) = joined {
                            let _ = refused.send(refusal);
                        }
                    });
                }
            }
        });
        Self {
            router,
            admission,
            generation,
            events,
            address,
            certificate,
            refusals: Mutex::new(refusals),
            accepting,
        }
    }

    async fn replace(&self, tunnels: &[(RelayTunnelConfig, PeerPolicy)]) {
        self.router
            .replace_shared_authorization(&relay_hostname(), tunnels)
            .await
            .expect("valid policy");
    }

    /// Complete the authenticated QUIC handshake as `key`.
    async fn dial(
        &self,
        key: &GeneratedEndpointIdentity,
        transport: Option<quinn::TransportConfig>,
    ) -> Result<(quinn::Endpoint, quinn::Connection), quinn::ConnectionError> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.certificate.clone()).expect("root");
        let mut config = make_endpoint_tunnel_h3_config(
            roots,
            certificate_chain_from_pem(key.certificate_pem.as_bytes()).expect("chain"),
            private_key_from_pem(key.private_key_pem.as_bytes()).expect("key"),
        )
        .expect("Endpoint config");
        if let Some(transport) = transport {
            config.transport_config(Arc::new(transport));
        }
        let quic = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .expect("Endpoint socket");
        let connection = timeout(
            STEP,
            quic.connect_with(config, self.address, RELAY_NAME)
                .expect("connect"),
        )
        .await
        .expect("handshake finishes")?;
        Ok((quic, connection))
    }

    async fn try_join(
        &self,
        key: &GeneratedEndpointIdentity,
        offer: Availability,
    ) -> Result<Peer, TunnelError> {
        self.try_join_generation(key, offer, None).await
    }

    /// Join as a candidate for `expected` when it names a generation.
    async fn try_join_generation(
        &self,
        key: &GeneratedEndpointIdentity,
        offer: Availability,
        expected: Option<RelayRuntimeGeneration>,
    ) -> Result<Peer, TunnelError> {
        let (quic, connection) = self.dial(key, None).await.map_err(TunnelError::Transport)?;
        let tunnel = timeout(
            STEP,
            EndpointTunnel::join_with_timing(
                connection,
                &relay_hostname(),
                Arc::new(Semaphore::new(8)),
                offer,
                expected,
                TunnelTiming::default(),
            ),
        )
        .await
        .expect("join finishes")?;
        Ok(Peer {
            tunnel,
            _quic: quic,
        })
    }

    async fn join(&self, key: &GeneratedEndpointIdentity, offer: Availability) -> Peer {
        self.try_join(key, offer).await.expect("joins")
    }

    async fn refused(&self, key: &GeneratedEndpointIdentity, offer: Availability) -> JoinRefusal {
        assert!(self.try_join(key, offer).await.is_err());
        self.refusal().await
    }

    async fn refusal(&self) -> JoinRefusal {
        timeout(STEP, self.refusals.lock().await.recv())
            .await
            .expect("the Relay refuses")
            .expect("accept loop")
    }

    /// Wait until a closed connection has returned its place and its slot.
    async fn settled(&self, sessions: usize) {
        timeout(STEP, async {
            while self.router.active_connection_count().await != sessions {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("closed connections leave");
    }

    /// The connection the next Visitor for `hostname` is placed on.
    async fn visitor_route(&self, hostname: &str) -> Option<Arc<RelayTunnel>> {
        let hostname = PublicHostname::try_from(hostname).expect("valid hostname");
        match self
            .router
            .route_tunnel_connection(&hostname, IpAddr::V4(Ipv4Addr::LOCALHOST))
            .await
        {
            TunnelRouteOutcome::Connected(route) => Some(route.connection()),
            _ => None,
        }
    }

    /// Send one Visitor with `payload` to `hostname` and require `host` to receive it.
    async fn visitor_reaches(&self, hostname: &str, host: &mut Peer, payload: &[u8]) {
        let connection = self
            .visitor_route(hostname)
            .await
            .expect("a placeable host");
        let mut visitor = connection
            .open_tunnel_stream(STEP)
            .await
            .expect("Visitor credit");
        visitor.write_all(payload).await.expect("Visitor bytes");
        let mut received = timeout(STEP, host.tunnel.accept_tunnel_stream())
            .await
            .expect("the Visitor arrives")
            .expect("host connected");
        let mut bytes = vec![0; payload.len()];
        received.read_exact(&mut bytes).await.expect("payload");
        assert_eq!(bytes, payload);
    }

    /// Place one link from `caller` on `target` and require `host` to receive its offer.
    async fn link_reaches(
        &self,
        caller: &GeneratedEndpointIdentity,
        target: &GeneratedEndpointIdentity,
        host: &Peer,
    ) {
        let connection = self
            .router
            .select_host(&caller.endpoint_identity, &target.endpoint_identity)
            .await
            .expect("a placeable host")
            .connection();
        let (contexts, offers) = (connection.contexts(), host.tunnel.contexts());
        let (opened, accepted) = tokio::join!(contexts.open(STEP), async {
            timeout(STEP, offers.next_offer())
                .await
                .expect("the offer arrives")
                .expect("host connected")
                .accept()
        });
        assert!(opened.is_ok() && accepted.is_some());
    }

    async fn links_to(
        &self,
        caller: &GeneratedEndpointIdentity,
        target: &GeneratedEndpointIdentity,
    ) -> bool {
        self.router
            .select_host(&caller.endpoint_identity, &target.endpoint_identity)
            .await
            .is_some()
    }
}

/// A connection whose window takes the first snapshot and then blocks `joined` behind it until the
/// peer reads. Returns once the Relay accepted `offer`.
async fn unread_acknowledgement(
    harness: &Harness,
    key: &GeneratedEndpointIdentity,
    offer: Availability,
) -> (quinn::Endpoint, StalledJoin) {
    let sessions = harness.router.active_connection_count().await;
    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window(96_u32.into());
    let (quic, connection) = harness.dial(key, Some(transport)).await.expect("handshake");
    let mut stalled = StalledJoin::connect(connection, &relay_hostname()).await;
    stalled.offer(harness.generation, offer).await;
    // The place and the slot are reserved as soon as the offer is accepted.
    harness.settled(sessions + 1).await;
    (quic, stalled)
}

/// A joined Endpoint and the socket it runs on.
struct Peer {
    tunnel: EndpointTunnel,
    _quic: quinn::Endpoint,
}

impl Peer {
    /// Require that no Visitor and no link offer is waiting or arrives soon.
    async fn receives_nothing(&mut self) {
        let offers = self.tunnel.contexts();
        tokio::select! {
            _ = self.tunnel.accept_tunnel_stream() => panic!("a Visitor, or the connection ended"),
            _ = offers.next_offer() => panic!("a link offer, or the connection ended"),
            () = sleep(BRIEF) => {}
        }
    }

    async fn closed(&self) {
        timeout(STEP, self.tunnel.closed())
            .await
            .expect("the connection ends");
    }
}

fn saturated(refusal: JoinRefusal) -> AdmissionLimit {
    match refusal {
        JoinRefusal::Saturated(rejection) => rejection.limit,
        other => panic!("expected saturation, got {other:?}"),
    }
}
