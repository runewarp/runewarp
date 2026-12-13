//! Relays and Endpoint processes under real Managed sessions. A Control stand-in serves complete
//! revisions and records every state document; the tests watch real connections and flows.

use std::collections::HashMap;
use std::sync::Mutex as StdMutex;

use futures_util::future::BoxFuture;
use serde_json::{Value, json};

use super::*;
use crate::endpoint::forwarding::{Forwarding, LocalConfig};
use crate::endpoint::peer::{PeerName, ServiceConfig};
use crate::endpoint::{connected_session_until, production_address_worker_factory};
use crate::managed_session::contract::tests::Fixture;
use crate::managed_session::{
    ApplyError, EndpointManagedInput, InputError, ManagedSession, ManagedSessionEvent,
    ManagedSessionLimits, ManagedSessionRole, RoleAdapter, RoleState,
};
use crate::relay::drain::RelayDrain;
use crate::relay::managed_adapter::RelayAuthorizationAdapter;
use crate::tunnel::EndpointTunnelStream;
use crate::{
    AddressController, AddressControllerShutdown, AddressControllerView, AddressWorkerDial,
    AddressWorkerFactory, EndpointAssignmentAdapter, OrderlyShutdown, ShutdownMode,
    SilentAddressWorkerHooks, TunnelAttemptFailure, TunnelAttemptOutcome, TunnelConnectionEnd,
};

mod addresses;
mod drain;
mod oneshot;
mod reload;
mod reports;
mod restart;
mod revisions;

/// How long a daemon lets admitted work go on once it withdraws.
const GRACE: Duration = Duration::from_secs(30);

const APP: &str = "app.example.test";

/// Reads input fields as Control sends them. Full validation of peer input arrives with the
/// operator-facing contract; what matters here is what a revision does once it is valid.
fn fields<T: serde::de::DeserializeOwned>(input: &str) -> Result<T, InputError> {
    serde_json::from_str(input).map_err(|_| InputError::InvalidShape("invalid input".to_owned()))
}

fn identity(text: &str) -> Result<EndpointIdentity, InputError> {
    text.parse()
        .map_err(|_| InputError::InvalidShape("invalid identity".to_owned()))
}

/// A running Managed session of either role.
struct Session {
    events: Arc<StdMutex<Vec<ManagedSessionEvent>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Session {
    fn start<A: RoleAdapter + 'static>(session: ManagedSession, mut adapter: A) -> Self {
        let events = Arc::new(StdMutex::new(Vec::new()));
        let task = tokio::spawn({
            let events = events.clone();
            let mut session = session.with_contract();
            async move {
                let record = |event| {
                    events.lock().expect("events").push(event);
                    std::future::ready(())
                };
                let never = std::future::pending::<()>();
                session.run(&mut adapter, record, never).await;
            }
        });
        Self { events, task }
    }

    async fn applied(&self, revision: &str) {
        let revision = revision.to_owned();
        self.sees(ManagedSessionEvent::Applied { revision }).await;
    }

    async fn rejected(&self, revision: &str) {
        let revision = revision.to_owned();
        self.sees(ManagedSessionEvent::Rejected { revision }).await;
    }

    async fn sees(&self, event: ManagedSessionEvent) {
        timeout(STEP, async {
            while !self.events.lock().expect("events").contains(&event) {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("expected {event:?}"));
    }
}

/// The last state document that `control` got on its connection `session`, once it satisfies
/// `expected`.
async fn report(control: &Fixture, session: usize, expected: impl Fn(&Value) -> bool) -> Value {
    let latest = || {
        let states = control.states();
        let latest = states
            .iter()
            .rfind(|state| state.connection == session)
            .and_then(|state| state.body.clone());
        latest.unwrap_or_default()
    };
    timeout(2 * STEP, async {
        loop {
            let latest = latest();
            if expected(&latest) {
                return latest;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("last report: {}", latest()))
}

/// Wait until the last report on connection `session` is exactly `body`.
async fn reports(control: &Fixture, session: usize, body: Value) {
    report(control, session, |latest| *latest == body).await;
}

/// One Tunnel in a Relay's input. Peer-only without a `hostname`, closed to peers without
/// `callers`.
fn granted(
    id: &str,
    hostname: Option<&str>,
    hosts: &[&GeneratedEndpointIdentity],
    callers: Option<&[&GeneratedEndpointIdentity]>,
) -> Value {
    let keys = |keys: &[&GeneratedEndpointIdentity]| -> Vec<String> {
        keys.iter()
            .map(|key| key.endpoint_identity.to_string())
            .collect()
    };
    let mut tunnel = json!({"id": id, "allow_hosts": keys(hosts)});
    if let Some(hostname) = hostname {
        tunnel["visitor_hostnames"] = json!([hostname]);
    }
    if let Some(callers) = callers {
        tunnel["allow_peers"] = json!(keys(callers));
    }
    tunnel
}

struct RelayPolicy {
    tunnels: Vec<(RelayTunnelConfig, PeerPolicy)>,
    replacement: Option<RelayRuntimeGeneration>,
    drain: bool,
}

struct RelayRole(RelayAuthorizationAdapter);

impl RoleAdapter for RelayRole {
    type Input = RelayPolicy;

    fn parse_input(input: &str, _: &ManagedSessionLimits) -> Result<RelayPolicy, InputError> {
        #[derive(serde::Deserialize)]
        struct Input {
            tunnels: Vec<Tunnel>,
            replacement_generation: Option<String>,
            #[serde(default)]
            drain: bool,
        }
        #[derive(serde::Deserialize)]
        struct Tunnel {
            id: String,
            #[serde(default)]
            visitor_hostnames: Vec<String>,
            allow_hosts: Vec<String>,
            allow_peers: Option<Vec<String>>,
        }
        let input: Input = fields(input)?;
        let invalid = || InputError::InvalidShape("invalid tunnel".to_owned());
        let identities = |keys: Vec<String>| keys.iter().map(|key| identity(key)).collect();
        let mut tunnels = Vec::new();
        for tunnel in input.tunnels {
            let config = RelayTunnelConfig {
                id: Some(TunnelId::parse(&tunnel.id).map_err(|_| invalid())?),
                public_hostnames: tunnel
                    .visitor_hostnames
                    .iter()
                    .map(|name| PublicHostnamePattern::try_from(name.as_str()))
                    .collect::<Result<_, _>>()
                    .map_err(|_| invalid())?,
                authorized_endpoint_identities: identities(tunnel.allow_hosts)?,
                http_redirect: true,
                visitor_networks: None,
            };
            tunnels.push((config, tunnel.allow_peers.map(identities).transpose()?));
        }
        Ok(RelayPolicy {
            tunnels,
            replacement: input
                .replacement_generation
                .and_then(|generation| RelayRuntimeGeneration::parse(&generation)),
            drain: input.drain,
        })
    }

    async fn apply(&mut self, input: RelayPolicy) -> Result<(), ApplyError> {
        self.0
            .apply_shared(&input.tunnels, input.replacement, input.drain)
            .await
    }

    fn role_state(&self) -> Option<Arc<dyn RoleState>> {
        self.0.role_state()
    }
}

/// A Managed Relay with its own Control session.
struct ManagedRelay {
    harness: Arc<Harness>,
    control: Fixture,
    session: Session,
    /// The process's own shutdown, which a Managed drain runs beside.
    shutdown: OrderlyShutdown,
    ended: tokio::task::JoinHandle<Instant>,
}

impl ManagedRelay {
    async fn start(tunnels: &[Value]) -> Self {
        Self::with(tunnels, RelayAdmissionLimits::default(), graceful(30)).await
    }

    async fn with(
        tunnels: &[Value],
        limits: RelayAdmissionLimits,
        shutdown: OrderlyShutdown,
    ) -> Self {
        let harness = Arc::new(Harness::limited(&[], limits));
        let drain = RelayDrain::new();
        let control = Fixture::speaking().await;
        let revision = control.publish(&json!({"tunnels": tunnels}).to_string());
        let adapter = RelayRole(RelayAuthorizationAdapter::new(
            relay_hostname(),
            harness.router.clone(),
            harness.events.clone(),
            drain.clone(),
        ));
        let session = Session::start(control.session(ManagedSessionRole::Relay), adapter);
        session.applied(&revision).await;
        let ended = harness.end_after(&shutdown, &drain);
        Self {
            harness,
            control,
            session,
            shutdown,
            ended,
        }
    }

    /// Serve a revision with exactly `tunnels` and wait until the Relay applied it.
    async fn apply(&self, tunnels: &[Value]) -> String {
        let revision = self
            .control
            .publish(&json!({"tunnels": tunnels}).to_string());
        self.session.applied(&revision).await;
        revision
    }

    /// Ask for the one-way drain under the policy in `tunnels`.
    async fn drain(&self, tunnels: &[Value]) -> String {
        let revision = self
            .control
            .publish(&json!({"tunnels": tunnels, "drain": true}).to_string());
        self.session.applied(&revision).await;
        revision
    }

    /// Wait until this Relay reports `tunnels` and `visitors` under `revision`.
    async fn reports(&self, revision: &str, draining: bool, tunnels: Value, visitors: usize) {
        let body = json!({
            "revision": revision,
            "generation": self.harness.generation.to_string(),
            "draining": draining,
            "tunnels": tunnels,
            "visitors": visitors,
        });
        reports(&self.control, 0, body).await;
    }
}

fn graceful(seconds: u64) -> OrderlyShutdown {
    OrderlyShutdown::new(Duration::from_secs(seconds), Duration::ZERO)
}

struct Assignment {
    relays: Vec<RelayAddress>,
    peers: Vec<(String, EndpointIdentity)>,
}

impl Assignment {
    fn parse(input: &str) -> Result<Self, InputError> {
        #[derive(serde::Deserialize)]
        struct Input {
            relays: Vec<String>,
            #[serde(default)]
            peers: std::collections::BTreeMap<String, String>,
        }
        let input: Input = fields(input)?;
        Ok(Self {
            relays: input
                .relays
                .iter()
                .map(|relay| RelayAddress::parse(relay))
                .collect::<Result<_, _>>()
                .map_err(|_| InputError::InvalidShape("invalid relay".to_owned()))?,
            peers: input
                .peers
                .into_iter()
                .map(|(name, key)| Ok((name, identity(&key)?)))
                .collect::<Result<_, InputError>>()?,
        })
    }
}

/// A daemon's Endpoint role.
struct DaemonRole {
    controller: EndpointAssignmentAdapter,
    forwarding: Arc<Forwarding>,
}

impl RoleAdapter for DaemonRole {
    type Input = Assignment;

    fn parse_input(input: &str, _: &ManagedSessionLimits) -> Result<Assignment, InputError> {
        Assignment::parse(input)
    }

    async fn apply(&mut self, input: Assignment) -> Result<(), ApplyError> {
        let relays = input.relays.clone();
        // Its only error is a process that is already stopping.
        self.controller
            .apply(EndpointManagedInput { relays })
            .await?;
        self.forwarding.apply_managed(input.relays, input.peers);
        Ok(())
    }

    fn role_state(&self) -> Option<Arc<dyn RoleState>> {
        Some(self.forwarding.relays.clone())
    }
}

/// The Relays behind each address. The first takes ordinary dials, and any may be the replacement
/// a candidate looks for.
#[derive(Clone, Default)]
struct Network(Arc<StdMutex<HashMap<RelayAddress, Vec<Arc<Harness>>>>>);

/// Addresses whose name starts with this connect to nothing and stay up, to fill a process
/// without a socket each.
const FILLER: &str = "filler";

impl Network {
    fn serve(&self, name: &str, relays: &[&Arc<Harness>]) {
        let relays = relays.iter().copied().cloned().collect();
        self.0
            .lock()
            .expect("network")
            .insert(address(name), relays);
    }

    fn behind(
        &self,
        address: &RelayAddress,
        expected: Option<RelayRuntimeGeneration>,
    ) -> Option<Arc<Harness>> {
        let network = self.0.lock().expect("network");
        let relays = network.get(address)?;
        relays
            .iter()
            .find(|relay| expected.is_none_or(|expected| relay.generation == expected))
            .cloned()
    }
}

/// What happened to a process's connections.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Event {
    Dialed,
    Failed(String),
    Joined,
    Ended(String),
}

/// Everything that happened at each address, in order.
#[derive(Clone, Default)]
struct Journal(Arc<StdMutex<Vec<(Instant, RelayAddress, Event)>>>);

impl Journal {
    fn note(&self, address: &RelayAddress, event: Event) {
        let mut entries = self.0.lock().expect("journal");
        entries.push((Instant::now(), address.clone(), event));
    }

    fn entries(&self) -> Vec<(Instant, RelayAddress, Event)> {
        self.0.lock().expect("journal").clone()
    }
}

/// Joins Relays for the production address worker.
struct Dialer {
    key: GeneratedEndpointIdentity,
    network: Network,
    forwarding: Arc<Forwarding>,
    visitors: mpsc::UnboundedSender<EndpointTunnelStream>,
    paths: HashMap<RelayAddress, SocketAddr>,
    journal: Journal,
}

impl Dialer {
    fn dial(
        &self,
        address: RelayAddress,
        expected: Option<RelayRuntimeGeneration>,
    ) -> BoxFuture<'static, TunnelAttemptOutcome> {
        self.journal.note(&address, Event::Dialed);
        if address.hostname().as_str().starts_with(FILLER) {
            let up = connected_session_until(FILLER.to_owned(), Box::pin(std::future::pending()));
            return Box::pin(std::future::ready(up));
        }
        let (key, forwarding, visitors) = (
            self.key.clone(),
            self.forwarding.clone(),
            self.visitors.clone(),
        );
        let relay = self.network.behind(&address, expected);
        let path = self.paths.get(&address).copied();
        let journal = self.journal.clone();
        Box::pin(async move {
            let failed = |reason: String| {
                journal.note(&address, Event::Failed(reason.clone()));
                TunnelAttemptOutcome::Retryable(TunnelAttemptFailure::unclassified(reason))
            };
            let Some(relay) = relay else {
                return failed("nothing listens".to_owned());
            };
            let offer = forwarding.offer();
            let at = path.unwrap_or(relay.address);
            let mut peer = match relay.try_join_at(at, &key, offer, expected).await {
                Ok(peer) => peer,
                Err(error) => return failed(error.to_string()),
            };
            journal.note(&address, Event::Joined);
            TunnelAttemptOutcome::Connected {
                configured_relay_addr: address.hostname().as_str().to_owned(),
                resolved_relay_addr: None,
                hints: peer.tunnel.replacement_hint(),
                generation: peer.tunnel.relay_generation(),
                run: Box::new(move |shutdown| {
                    Box::pin(async move {
                        let visited = |_: &EndpointTunnel, stream| {
                            let _ = visitors.send(stream);
                        };
                        let ended = forwarding
                            .run(address.clone(), &mut peer.tunnel, &shutdown, visited)
                            .await;
                        let reason = ended
                            .as_ref()
                            .map_or_else(ToString::to_string, |_| "withdrawn".to_owned());
                        journal.note(&address, Event::Ended(reason));
                        ended
                            .map(|_| ())
                            .map_err(|end| TunnelConnectionEnd::unclassified(end.to_string()))
                    })
                }),
            }
        })
    }
}

impl AddressWorkerDial for Dialer {
    fn establish(&self, address: RelayAddress) -> BoxFuture<'static, TunnelAttemptOutcome> {
        self.dial(address, None)
    }

    fn establish_candidate(
        &self,
        address: RelayAddress,
        expected: RelayRuntimeGeneration,
    ) -> BoxFuture<'static, TunnelAttemptOutcome> {
        self.dial(address, Some(expected))
    }
}

/// What a process's own config says.
#[derive(Clone, Default)]
struct Local {
    pins: Vec<(String, EndpointIdentity)>,
    services: Vec<ServiceConfig>,
    visitors: bool,
    forwards: Vec<PeerName>,
    /// Where its packets for an address go, if not straight to the Relay.
    paths: HashMap<RelayAddress, SocketAddr>,
}

impl Local {
    fn hosting(services: Vec<ServiceConfig>, visitors: bool) -> Self {
        Self {
            services,
            visitors,
            ..Self::default()
        }
    }

    /// Only Forwards to the aliases in `names`.
    fn calling(names: &[&str]) -> Self {
        Self {
            forwards: names.iter().map(|name| alias(name)).collect(),
            ..Self::default()
        }
    }

    fn config(&self) -> LocalConfig {
        LocalConfig {
            pins: self.pins.clone(),
            services: self.services.clone(),
            visitors: self.visitors,
        }
    }
}

fn alias(name: &str) -> PeerName {
    PeerName::Alias(name.to_owned())
}

/// `name` at `backend` for exactly `callers`.
fn offered(
    name: &str,
    backend: &TcpBackend,
    callers: &[&GeneratedEndpointIdentity],
) -> ServiceConfig {
    let callers = callers.iter().map(|key| key.endpoint_identity.clone());
    ServiceConfig {
        name: name.to_owned(),
        tcp: Some(backend.address),
        udp: None,
        allow: Some(callers.map(PeerName::Key).collect()),
    }
}

/// A Managed Endpoint input.
fn assigned(relays: &[&str], peers: &[(&str, &GeneratedEndpointIdentity)]) -> Value {
    let peers: serde_json::Map<String, Value> = peers
        .iter()
        .map(|(name, key)| ((*name).to_owned(), json!(key.endpoint_identity.to_string())))
        .collect();
    json!({"relays": relays, "peers": peers})
}

/// An Endpoint daemon: the real address controller and workers, over real joins.
struct Daemon {
    forwarding: Arc<Forwarding>,
    counters: Arc<PeerCounters>,
    descriptors: Arc<Semaphore>,
    visitors: mpsc::UnboundedReceiver<EndpointTunnelStream>,
    journal: Journal,
    view: AddressControllerView,
    shutdown: AddressControllerShutdown,
    running: tokio::task::JoinHandle<Result<(), String>>,
    session: Option<Session>,
}

/// Its address workers are tasks of their own, so the process has to shut down to end them.
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.shutdown.begin(ShutdownMode::Fast);
    }
}

impl Daemon {
    async fn start(
        key: &GeneratedEndpointIdentity,
        control: &Fixture,
        network: &Network,
        local: Local,
    ) -> Self {
        let (mut daemon, role) = Self::unassigned(key, network, local);
        let session = control.session(ManagedSessionRole::Endpoint);
        daemon.session = Some(Session::start(session, role));
        daemon
    }

    /// A daemon without Control, which uses whatever is applied to the role.
    fn unassigned(
        key: &GeneratedEndpointIdentity,
        network: &Network,
        local: Local,
    ) -> (Self, DaemonRole) {
        let (daemon, controller) = Self::under(key, network, local, |factory| {
            let (controller, adapter) = AddressController::for_managed(factory);
            (controller.with_graceful_shutdown_duration(GRACE), adapter)
        });
        let role = DaemonRole {
            controller,
            forwarding: daemon.forwarding.clone(),
        };
        (daemon, role)
    }

    /// A process whose Relay addresses come through the handle that `controlled` makes.
    fn under<C>(
        key: &GeneratedEndpointIdentity,
        network: &Network,
        local: Local,
        controlled: impl FnOnce(AddressWorkerFactory) -> (AddressController, C),
    ) -> (Self, C) {
        let endpoint = SharedEndpoint::new(credentials(key), LinkTransport::default())
            .expect("shared endpoint");
        let counters = Arc::new(PeerCounters::default());
        let descriptors = Arc::new(Semaphore::new(1_024));
        let forwarding = Arc::new(
            Forwarding::start(
                &endpoint,
                PeerTiming::default(),
                &counters,
                descriptors.clone(),
                &local.forwards,
                local.config(),
                Vec::new(),
            )
            .expect("valid config"),
        );
        let (arrived, visitors) = mpsc::unbounded_channel();
        let journal = Journal::default();
        let dialer = Dialer {
            key: key.clone(),
            network: network.clone(),
            forwarding: forwarding.clone(),
            visitors: arrived,
            paths: local.paths,
            journal: journal.clone(),
        };
        let (mut controller, handle) = controlled(production_address_worker_factory(
            Arc::new(dialer),
            Arc::new(SilentAddressWorkerHooks),
        ));
        let (view, shutdown) = (controller.view(), controller.shutdown_handle());
        let running = tokio::spawn(async move { controller.run().await });
        let daemon = Self {
            forwarding,
            counters,
            descriptors,
            visitors,
            journal,
            view,
            shutdown,
            running,
            session: None,
        };
        (daemon, handle)
    }

    /// Shut down at once and wait until nothing of this process runs.
    async fn stop(mut self) {
        let _ = self.shutdown.begin(ShutdownMode::Fast);
        let stopped = timeout(STEP, &mut self.running).await.expect("stops");
        stopped.expect("running").expect("a clean stop");
    }

    fn session(&self) -> &Session {
        self.session.as_ref().expect("a Managed daemon")
    }

    /// Every address this process dialed, in order.
    fn dialed(&self) -> Vec<RelayAddress> {
        let entries = self.journal.entries().into_iter();
        entries
            .filter(|(_, _, event)| *event == Event::Dialed)
            .map(|(_, address, _)| address)
            .collect()
    }

    async fn forward(&self, name: &str, service: &str) -> TcpForward {
        let bindings = &self.forwarding.bindings;
        let target = bindings.target(&alias(name), service).expect("configured");
        TcpForward::bind(
            localhost(),
            target,
            self.forwarding.links.clone(),
            self.counters.clone(),
            self.descriptors.clone(),
        )
        .await
        .expect("listener")
    }

    /// Require this process to receive one Visitor placed through `relay`.
    async fn visited(&mut self, relay: &Harness, payload: &[u8]) {
        let connection = relay.visitor_route(APP).await.expect("a placeable host");
        let mut visitor = connection.open_tunnel_stream(STEP).await.expect("credit");
        visitor.write_all(payload).await.expect("Visitor bytes");
        let mut received = timeout(STEP, self.visitors.recv())
            .await
            .expect("the Visitor arrives")
            .expect("running");
        let mut bytes = vec![0; payload.len()];
        received.read_exact(&mut bytes).await.expect("payload");
        assert_eq!(bytes, payload);
    }
}

/// The report of a connection to `relay` under `name` that hosts `visitor` and `peer` work.
fn joined(relay: &Harness, hosts: Availability) -> Value {
    let generation = relay.generation.to_string();
    let when = |hosts: bool| match hosts {
        true => json!([generation]),
        false => json!([]),
    };
    json!({"joined": [generation], "visitor": when(hosts.visitor), "peer": when(hosts.peer)})
}

/// The report of an assigned address with nothing joined.
fn empty() -> Value {
    json!({"joined": [], "visitor": [], "peer": []})
}
