//! Links this Endpoint calls on others and hosts for them, over the Relays it has joined.
//!
//! A caller keeps one ready link per Relay instance and destination key and shares it. A new link
//! tries the joined Relays one after another inside one budget. Nothing is ever sent twice: a link
//! that fails takes what it carried with it, and only new demand sets up another.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures_util::FutureExt as _;
use futures_util::future::{BoxFuture, WeakShared};
use tokio::sync::{Notify, Semaphore, mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, timeout_at};

use crate::managed_session::{RoleState, StateFields};
use crate::metrics::{LabelledCounter, label_enum};
use crate::tunnel::{
    Availability, ContextOffer, Contexts, DatagramContext, LINK_SETUP_BUDGET, LinkRefusal,
    OpenContextError, RelayRuntimeGeneration,
};
use crate::{EndpointIdentity, RelayAddress};

/// Links this process authenticates at once, called and hosted together.
pub(crate) const MAX_LINK_HANDSHAKES: usize = 256;

/// Proves who is at the other end of a fresh link and that both ends are ready for flows.
pub(crate) trait Authenticate: Send + Sync + 'static {
    /// A link that is ready for flows.
    type Link: Send + Sync + 'static;

    /// Dropping the future abandons the link.
    fn authenticate(
        &self,
        peer: &EndpointIdentity,
        context: DatagramContext,
    ) -> impl Future<Output = Result<Self::Link, AuthenticateError>> + Send;

    fn is_open(link: &Self::Link) -> bool;

    /// End a link that was set up but will carry nothing. Dropping it is enough unless something
    /// else keeps it running.
    fn abandon(_link: &Self::Link) {}
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AuthenticateError {
    /// Another key answered. Trying elsewhere would hide that.
    Mismatch,
    /// The link ended first.
    Closed,
}

/// Why there is no link to a destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LinkError {
    /// No joined Relay produced one. It carries the most telling reason.
    Refused(LinkRefusal),
    /// Another key answered for the destination.
    Mismatch,
}

label_enum!(
    /// How setting up a link ended, over every Relay it tried.
    LinkSetup, "outcome", {
        Ready => "ready",
        Unavailable => "unavailable",
        Timeout => "timeout",
        Busy => "busy",
        TooSmall => "too_small",
        Mismatch => "mismatch",
    }
);

impl<L> From<&Outcome<L>> for LinkSetup {
    fn from(outcome: &Outcome<L>) -> Self {
        match outcome {
            Ok(_) => Self::Ready,
            Err(LinkError::Mismatch) => Self::Mismatch,
            Err(LinkError::Refused(refusal)) => match refusal {
                LinkRefusal::Unavailable | LinkRefusal::Cancelled => Self::Unavailable,
                LinkRefusal::Timeout => Self::Timeout,
                LinkRefusal::Busy => Self::Busy,
                LinkRefusal::TooSmall => Self::TooSmall,
            },
        }
    }
}

/// The Relays this Endpoint has joined, in the order new links try them.
#[derive(Default)]
pub(crate) struct JoinedRelays {
    relays: Mutex<Relays>,
    /// Keeps a change to what [`Self::reported`] says until the next report waits for it.
    changed: Arc<Notify>,
}

#[derive(Default)]
struct Relays {
    /// The addresses to maintain, in assignment order. Any other is Retiring.
    assigned: Vec<RelayAddress>,
    /// In join order, so an address's primary comes before its replacement.
    joined: Vec<JoinedRelay>,
    /// Sorted opted-in managed Service names currently loaded.
    managed_services: Vec<String>,
}

#[derive(Clone)]
struct JoinedRelay {
    address: RelayAddress,
    generation: RelayRuntimeGeneration,
    contexts: Arc<Contexts>,
    /// What this connection hosts.
    availability: watch::Receiver<Availability>,
}

impl JoinedRelays {
    fn lock(&self) -> MutexGuard<'_, Relays> {
        self.relays.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Replace the addresses to maintain.
    pub(crate) fn assign(&self, addresses: Vec<RelayAddress>) {
        self.lock().assigned = addresses;
        self.changed.notify_one();
    }

    /// Replace the sorted opted-in managed Service names. Notifies waiters only when the list
    /// actually changes.
    pub(crate) fn set_managed_services(&self, names: Vec<String>) {
        let mut relays = self.lock();
        if relays.managed_services != names {
            relays.managed_services = names;
            drop(relays);
            self.changed.notify_one();
        }
    }

    /// Sorted opted-in managed Service names currently loaded.
    pub(crate) fn managed_services(&self) -> Vec<String> {
        self.lock().managed_services.clone()
    }

    /// Offer a joined connection for links until the guard drops. `availability` follows what it
    /// hosts.
    pub(crate) fn join(
        self: &Arc<Self>,
        address: RelayAddress,
        generation: RelayRuntimeGeneration,
        contexts: Arc<Contexts>,
        availability: watch::Receiver<Availability>,
    ) -> JoinedGuard {
        let watching = tokio::spawn({
            let (changed, mut availability) = (self.changed.clone(), availability.clone());
            let mut sealed = contexts.sealed();
            async move {
                loop {
                    tokio::select! {
                        Ok(()) = availability.changed() => changed.notify_one(),
                        Ok(()) = sealed.changed() => changed.notify_one(),
                        else => return,
                    }
                }
            }
        });
        self.lock().joined.push(JoinedRelay {
            address,
            generation,
            contexts: contexts.clone(),
            availability,
        });
        self.changed.notify_one();
        JoinedGuard {
            relays: self.clone(),
            contexts,
            watching,
        }
    }

    /// The `relays` of this Endpoint's Managed state: every assigned address, Retiring ones left
    /// out, each with the generations joined there and the subsets that host Visitors and links.
    /// A connection that is draining or withdrawn still counts as joined but hosts nothing new.
    pub(crate) fn reported(&self) -> serde_json::Value {
        let relays = self.lock();
        let joined = relays
            .joined
            .iter()
            .map(|relay| (&relay.address, relay.generation, relay.hosts()));
        reported_relays(&relays.assigned, joined)
    }

    /// Every joined connection on a maintained address, in the order to try them.
    fn candidates(&self) -> Vec<JoinedRelay> {
        let relays = self.lock();
        let mut candidates = Vec::new();
        for address in &relays.assigned {
            let on_it = relays
                .joined
                .iter()
                .filter(|relay| relay.address == *address);
            candidates.extend(on_it.cloned());
        }
        candidates
    }

    /// Whether links over `relay` may take new flows.
    fn is_usable(&self, relay: &JoinedRelay) -> bool {
        let relays = self.lock();
        relays.assigned.contains(&relay.address)
            && relays
                .joined
                .iter()
                .any(|joined| joined.is(&relay.contexts))
            && !relay.contexts.is_sealed()
    }

    /// Whether `relay` may carry a new link too. A connection that spent its IDs may not, but the
    /// links it has stay good.
    fn is_eligible(&self, relay: &JoinedRelay) -> bool {
        self.is_usable(relay) && relay.contexts.accepts_links()
    }
}

impl RoleState for JoinedRelays {
    fn fields(&self) -> BoxFuture<'_, StateFields> {
        Box::pin(std::future::ready(vec![("relays", self.reported())]))
    }

    fn changed(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.changed.notified())
    }

    fn hosted_services(&self) -> BoxFuture<'_, Option<Vec<String>>> {
        Box::pin(std::future::ready(Some(self.managed_services())))
    }
}

impl JoinedRelay {
    fn hosts(&self) -> Availability {
        match self.contexts.is_sealed() {
            true => Availability::default(),
            false => *self.availability.borrow(),
        }
    }

    fn is(&self, contexts: &Arc<Contexts>) -> bool {
        Arc::ptr_eq(&self.contexts, contexts)
    }
}

/// Keeps one joined connection on offer.
pub(crate) struct JoinedGuard {
    relays: Arc<JoinedRelays>,
    contexts: Arc<Contexts>,
    watching: JoinHandle<()>,
}

/// Build the `relays` object of an Endpoint's Managed state from what is `assigned` and what is
/// `joined`. Each assigned address, normalized, maps to three sorted, duplicate-free arrays of
/// generations: every joined connection, those that host Visitors and those that host links. A
/// connection reports what the Relay acknowledged, whatever credit it holds at the moment. An
/// address with nothing joined reports three empty arrays, and no assignment an empty object.
pub(crate) fn reported_relays<'a>(
    assigned: &[RelayAddress],
    joined: impl Iterator<Item = (&'a RelayAddress, RelayRuntimeGeneration, Availability)>,
) -> serde_json::Value {
    let mut relays: std::collections::BTreeMap<String, [std::collections::BTreeSet<String>; 3]> =
        assigned
            .iter()
            .map(|address| (normalized(address), Default::default()))
            .collect();
    for (address, generation, availability) in joined {
        let Some([all, visitor, peer]) = relays.get_mut(&normalized(address)) else {
            continue;
        };
        let generation = generation.to_string();
        all.insert(generation.clone());
        if availability.visitor {
            visitor.insert(generation.clone());
        }
        if availability.peer {
            peer.insert(generation);
        }
    }
    let relays = relays
        .into_iter()
        .map(|(address, [joined, visitor, peer])| {
            let value = serde_json::json!({"joined": joined, "visitor": visitor, "peer": peer});
            (address, value)
        })
        .collect();
    serde_json::Value::Object(relays)
}

fn normalized(address: &RelayAddress) -> String {
    format!("{}:{}", address.hostname().as_str(), address.port())
}

impl Drop for JoinedGuard {
    fn drop(&mut self) {
        let mut relays = self.relays.lock();
        relays.joined.retain(|joined| !joined.is(&self.contexts));
        drop(relays);
        self.watching.abort();
        self.relays.changed.notify_one();
    }
}

type Outcome<L> = Result<Arc<L>, LinkError>;

/// The links this Endpoint calls.
pub(crate) struct Links<A: Authenticate> {
    relays: Arc<JoinedRelays>,
    authenticator: A,
    handshakes: Arc<Semaphore>,
    budget: Duration,
    outcomes: LabelledCounter<LinkSetup>,
    state: Mutex<State<A::Link>>,
}

struct State<L> {
    ready: Vec<ReadyLink<L>>,
    /// The one running setup per destination. It runs only while someone waits for it.
    setups: HashMap<EndpointIdentity, Setup<L>>,
    /// Numbers the setups.
    next_setup: u64,
}

struct Setup<L> {
    /// Tells this setup from an earlier one to the same key that was retired.
    id: u64,
    running: WeakShared<BoxFuture<'static, Outcome<L>>>,
}

impl<L> State<L> {
    /// Whether setup `id` is still the one to `target`, so that nobody retired that key since.
    fn wants(&self, target: &EndpointIdentity, id: u64) -> bool {
        self.setups.get(target).is_some_and(|setup| setup.id == id)
    }
}

struct ReadyLink<L> {
    target: EndpointIdentity,
    relay: JoinedRelay,
    link: Arc<L>,
}

impl<A: Authenticate> Links<A> {
    /// `budget` is what one setup may take, every wait and retry included.
    pub(crate) fn new(
        relays: Arc<JoinedRelays>,
        authenticator: A,
        handshakes: Arc<Semaphore>,
        budget: Duration,
        outcomes: LabelledCounter<LinkSetup>,
    ) -> Arc<Self> {
        Arc::new(Self {
            relays,
            authenticator,
            handshakes,
            budget,
            outcomes,
            state: Mutex::new(State {
                ready: Vec::new(),
                setups: HashMap::new(),
                next_setup: 0,
            }),
        })
    }

    fn state(&self) -> MutexGuard<'_, State<A::Link>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A link to exactly `target` that is ready for a new flow: one that is there, the one being
    /// set up, or a new one. Whoever joins a running setup shares its result and its deadline.
    pub(crate) async fn link(self: &Arc<Self>, target: &EndpointIdentity) -> Outcome<A::Link> {
        let setup = {
            let mut state = self.state();
            // A link over a Retiring address takes no new flow, but it stays known: the address
            // may come back, and a binding that leaves its key still has to end it.
            state.ready.retain(|ready| A::is_open(&ready.link));
            let usable = |ready: &&ReadyLink<A::Link>| {
                ready.target == *target && self.relays.is_usable(&ready.relay)
            };
            if let Some(ready) = state.ready.iter().find(usable) {
                return Ok(ready.link.clone());
            }
            state
                .setups
                .retain(|_, setup| setup.running.upgrade().is_some());
            let running = state.setups.get(target);
            let running = running.and_then(|setup| setup.running.upgrade());
            // A finished setup that someone still holds is an old answer.
            match running.filter(|setup| setup.peek().is_none()) {
                Some(running) => running,
                None => {
                    let deadline = Instant::now() + self.budget;
                    let id = state.next_setup;
                    state.next_setup += 1;
                    let setup = self.clone().set_up(id, target.clone(), deadline);
                    let outcomes = self.outcomes.clone();
                    let setup = setup
                        .inspect(move |outcome| outcomes.inc(outcome.into()))
                        .boxed()
                        .shared();
                    if let Some(running) = setup.downgrade() {
                        state.setups.insert(target.clone(), Setup { id, running });
                    }
                    setup
                }
            }
        };
        setup.await
    }

    /// Try each eligible Relay instance once, one at a time, until `deadline`.
    async fn set_up(
        self: Arc<Self>,
        id: u64,
        target: EndpointIdentity,
        deadline: Instant,
    ) -> Outcome<A::Link> {
        let _handshake = self
            .handshakes
            .try_acquire()
            .map_err(|_| LinkError::Refused(LinkRefusal::Busy))?;
        let candidates = self.relays.candidates();
        let mut tried = HashSet::new();
        let mut refusal = LinkRefusal::Unavailable;
        for (index, relay) in candidates.iter().enumerate() {
            // Checked again at each turn: any of them may have left meanwhile.
            if tried.contains(&relay.generation) || !self.relays.is_eligible(relay) {
                continue;
            }
            tried.insert(relay.generation);
            if !self.state().wants(&target, id) {
                break;
            }
            let now = Instant::now();
            if now >= deadline {
                refusal = refusal.max(LinkRefusal::Timeout);
                break;
            }
            let another = candidates[index + 1..]
                .iter()
                .any(|other| !tried.contains(&other.generation) && self.relays.is_eligible(other));
            let attempt_deadline = match another {
                true => now + deadline.saturating_duration_since(now) / 2,
                false => deadline,
            };
            match self.attempt(id, relay, &target, attempt_deadline).await {
                Ok(link) => return Ok(link),
                Err(LinkError::Refused(reason)) => refusal = refusal.max(reason),
                Err(LinkError::Mismatch) => return Err(LinkError::Mismatch),
            }
        }
        Err(LinkError::Refused(refusal))
    }

    async fn attempt(
        &self,
        id: u64,
        relay: &JoinedRelay,
        target: &EndpointIdentity,
        deadline: Instant,
    ) -> Outcome<A::Link> {
        relay.contexts.check_packets().map_err(LinkError::Refused)?;
        let context = relay
            .contexts
            .open_link(target, deadline)
            .await
            .map_err(|error: OpenContextError| LinkError::Refused(error.refusal()))?;
        let authenticated = self.authenticator.authenticate(target, context);
        let link = match timeout_at(deadline, authenticated).await {
            Ok(Ok(link)) => Arc::new(link),
            Ok(Err(AuthenticateError::Mismatch)) => return Err(LinkError::Mismatch),
            Ok(Err(AuthenticateError::Closed)) => {
                return Err(LinkError::Refused(LinkRefusal::Unavailable));
            }
            Err(_) => return Err(LinkError::Refused(LinkRefusal::Timeout)),
        };
        let mut state = self.state();
        // A Relay that left while the peer answered gets no flows, nor does a key that did.
        if !state.wants(target, id) || !self.relays.is_usable(relay) {
            drop(state);
            A::abandon(&link);
            return Err(LinkError::Refused(LinkRefusal::Unavailable));
        }
        state.ready.push(ReadyLink {
            target: target.clone(),
            relay: relay.clone(),
            link: link.clone(),
        });
        Ok(link)
    }
}

/// A binding left `key`: stop setting up links to it and end the ready ones. Flows on them end
/// with them.
impl<A: Authenticate> crate::endpoint::peer::Retire for Links<A> {
    fn retire(&self, key: &EndpointIdentity) {
        let mut state = self.state();
        state.setups.remove(key);
        let (gone, kept) = std::mem::take(&mut state.ready)
            .into_iter()
            .partition(|ready| ready.target == *key);
        state.ready = kept;
        drop(state);
        for ready in gone {
            A::abandon(&ready.link);
        }
    }
}

/// Take the links others call on one joined connection, until that ends. `admits` says whether any
/// local Service could admit a caller at all. Each authenticated link goes to `ready`.
pub(crate) async fn host_links<A: Authenticate>(
    contexts: Arc<Contexts>,
    admits: impl Fn(&EndpointIdentity) -> bool,
    handshakes: Arc<Semaphore>,
    authenticator: Arc<A>,
    ready: mpsc::UnboundedSender<A::Link>,
) {
    // Dropped with the connection, and every unfinished handshake with it.
    let mut setups = JoinSet::new();
    loop {
        let offer = tokio::select! {
            offer = contexts.next_offer() => offer,
            Some(_) = setups.join_next() => continue,
        };
        let Some(offer) = offer else { return };
        if !admits(offer.caller()) {
            offer.reject(LinkRefusal::Unavailable);
            continue;
        }
        let Ok(handshake) = handshakes.clone().try_acquire_owned() else {
            offer.reject(LinkRefusal::Busy);
            continue;
        };
        if let Err(refusal) = contexts.check_packets() {
            offer.reject(refusal);
            continue;
        }
        let (authenticator, ready) = (authenticator.clone(), ready.clone());
        setups.spawn(async move {
            let _handshake = handshake;
            if let Some(link) = accept(&*authenticator, offer).await {
                let _ = ready.send(link);
            }
        });
    }
}

async fn accept<A: Authenticate>(authenticator: &A, offer: ContextOffer) -> Option<A::Link> {
    let caller = offer.caller().clone();
    let context = offer.accept()?;
    let authenticated = authenticator.authenticate(&caller, context);
    timeout_at(Instant::now() + LINK_SETUP_BUDGET, authenticated)
        .await
        .ok()?
        .ok()
}
