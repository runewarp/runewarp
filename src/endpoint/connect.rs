//! A one-shot call: one TCP flow to one Service on one pinned key, through the first assigned
//! Relay address that carries it.
//!
//! It tries the addresses in the order it was given, one at a time, and closes an attempt before
//! it starts the next. Every dial, join and link setup shares one five-second budget, which starts
//! before the first dial, and an attempt with another address after it gets at most half of what
//! is left. An address that leaves the assignment is skipped, or abandoned mid-attempt. A changed
//! pin or another key answering ends the call. The first link that is ready carries the flow or
//! fails it: nothing is ever retried elsewhere once a flow may have left. The call joins as a
//! caller only and never offers to host, so it can never take hosted work or promote itself later.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use futures_util::future::BoxFuture;
use tokio::sync::{Notify, watch};
use tokio::time::{Instant, timeout, timeout_at};

use super::links::{Authenticate, AuthenticateError, reported_relays};
use super::peer::{
    Bindings, FlowError, PeerAuthenticator, PeerLink, Retire, Selected, Services, TargetName,
    TcpFlow,
};
use crate::managed_session::{
    ApplyError, EndpointManagedInput, FIRST_SNAPSHOT_DEADLINE, InputError, ManagedSessionLimits,
    RoleAdapter, RoleState, StateFields, parse_endpoint_input,
};
use crate::tunnel::{
    Availability, Contexts, DatagramContext, LINK_SETUP_BUDGET, LinkRefusal, OpenContextError,
    RelayRuntimeGeneration,
};
use crate::{EndpointConfig, EndpointIdentity, RelayAddress};

/// One joined, caller-only Tunnel connection. Dropping it closes the connection.
pub(crate) struct Joined {
    generation: RelayRuntimeGeneration,
    contexts: Arc<Contexts>,
    _connection: Box<dyn Send + Sync>,
}

impl Joined {
    /// `connection` closes the Tunnel connection when it drops.
    pub(crate) fn new(
        generation: RelayRuntimeGeneration,
        contexts: Arc<Contexts>,
        connection: Box<dyn Send + Sync>,
    ) -> Self {
        Self {
            generation,
            contexts,
            _connection: connection,
        }
    }
}

/// Dials one Relay address and joins it offering nothing to host.
pub(crate) trait Dial: Send + Sync {
    fn dial(
        &self,
        address: &RelayAddress,
        deadline: Instant,
    ) -> impl Future<Output = Option<Joined>> + Send;
}

/// Why a call got no flow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CallError {
    /// Control sent no valid input in time.
    NoInput,
    /// No pin or directory entry selects a key.
    Unresolved,
    /// The effective pin changed during setup.
    PinChanged,
    /// Another key answered for the pin.
    Mismatch,
    /// Every assigned address was tried, or the budget ran out. It carries the most telling
    /// reason an address that joined gave for no link, or `None` if none joined.
    Exhausted(Option<LinkRefusal>),
    /// The link was ready but the flow could not be opened. It may have left, so nothing retries.
    Flow(FlowError),
}

/// A call whose flow is open. Its Tunnel connection stays until this drops.
pub(crate) struct Call {
    flow: TcpFlow,
    linked: Linked,
    /// The link's QUIC endpoint stops carrying packets once its last owner drops.
    _authenticator: Arc<PeerAuthenticator>,
}

/// The one link of a call, ready for its flow, and the connection that carries it.
struct Linked {
    link: PeerLink,
    address: RelayAddress,
    _joined: Joined,
    _current: Current,
}

impl Call {
    /// The Relay address that carries it.
    pub(crate) fn address(&self) -> &RelayAddress {
        &self.linked.address
    }

    /// Carry `reader` and `writer` over the flow until both directions finish, then close the
    /// connection. An error means a direction failed, such as the host resetting the flow.
    pub(crate) async fn proxy<R, W>(self, reader: R, writer: W) -> std::io::Result<()>
    where
        R: tokio::io::AsyncRead + Send + Unpin,
        W: tokio::io::AsyncWrite + Send + Unpin,
    {
        self.flow.proxy(reader, writer, &self.linked.link).await
    }

    /// The code the host reset the flow with, if it refused it.
    #[cfg(test)]
    pub(crate) async fn reset_code(self) -> Option<u32> {
        self.flow.reset_code().await
    }
}

/// The Relay addresses assigned to a one-shot call, and what it reports of them: every assigned
/// address, the current joined connection's generation alone in `joined`, and nothing else.
pub(crate) struct CallRelays {
    assigned: watch::Sender<Vec<RelayAddress>>,
    current: Mutex<Option<(RelayAddress, RelayRuntimeGeneration)>>,
    /// Keeps a change to the report until the next one waits for it.
    changed: Notify,
}

impl CallRelays {
    pub(crate) fn new(assigned: Vec<RelayAddress>) -> Arc<Self> {
        Arc::new(Self {
            assigned: watch::Sender::new(assigned),
            current: Mutex::default(),
            changed: Notify::new(),
        })
    }

    /// Replace the assignment. The running call skips or abandons an address that left and never
    /// tries one that came.
    pub(crate) fn assign(&self, addresses: Vec<RelayAddress>) {
        self.assigned.send_replace(addresses);
        self.changed.notify_one();
    }

    pub(crate) fn reported(&self) -> serde_json::Value {
        let current = self.current();
        let joined = current
            .iter()
            .map(|(address, generation)| (address, *generation, Availability::default()));
        reported_relays(&self.assigned.borrow(), joined)
    }

    fn current(&self) -> MutexGuard<'_, Option<(RelayAddress, RelayRuntimeGeneration)>> {
        self.current.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn set_current(&self, current: Option<(RelayAddress, RelayRuntimeGeneration)>) {
        *self.current() = current;
        self.changed.notify_one();
    }
}

impl RoleState for CallRelays {
    fn fields(&self) -> BoxFuture<'_, StateFields> {
        Box::pin(std::future::ready(vec![("relays", self.reported())]))
    }

    fn changed(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.changed.notified())
    }
}

/// Nothing a one-shot call holds outlives it, so leaving a key ends no other links.
struct NoLinks;

impl Retire for NoLinks {
    fn retire(&self, _key: &EndpointIdentity) {}
}

/// The Managed role of a `runewarp connect` process: each revision assigns its Relay addresses and
/// directory, and it reports its own call alone.
pub(crate) struct CallRole {
    relays: Arc<CallRelays>,
    bindings: Arc<Bindings>,
    /// Set by the first revision this process applied.
    fresh: watch::Sender<bool>,
}

impl RoleAdapter for CallRole {
    type Input = EndpointManagedInput;

    fn parse_input(
        input: &str,
        limits: &ManagedSessionLimits,
    ) -> Result<EndpointManagedInput, InputError> {
        parse_endpoint_input(input, limits)
    }

    async fn apply(&mut self, input: EndpointManagedInput) -> Result<(), ApplyError> {
        self.relays.assign(input.relays);
        self.bindings.apply_managed(input.peers);
        self.fresh.send_replace(true);
        Ok(())
    }

    fn role_state(&self) -> Option<Arc<dyn RoleState>> {
        Some(self.relays.clone())
    }
}

/// One `runewarp connect` invocation: its target, the Relay addresses it may try and the pins that
/// resolve the target. A Managed one waits for its own session's first revision.
pub(crate) struct OneShot {
    target: TargetName,
    relays: Arc<CallRelays>,
    bindings: Arc<Bindings>,
    fresh: watch::Receiver<bool>,
}

impl OneShot {
    /// The call `config` names, and in Managed mode the role its session applies revisions to.
    pub(crate) fn configured(config: &EndpointConfig) -> Option<(Self, Option<CallRole>)> {
        let target = config.peers.call.clone()?;
        let managed = config.admission == crate::EndpointAdmission::Managed;
        let relays = match managed {
            true => Vec::new(),
            false => config.relay_addresses.clone(),
        };
        Some(Self::new(
            target,
            config.peers.pins.clone(),
            relays,
            managed,
        ))
    }

    /// A call to `target` with these pins. Static, it calls through `relays` at once. Managed, it
    /// waits for its session's first revision, which the returned role applies.
    pub(crate) fn new(
        target: TargetName,
        pins: Vec<(String, crate::EndpointIdentity)>,
        relays: Vec<RelayAddress>,
        managed: bool,
    ) -> (Self, Option<CallRole>) {
        let services = Services::new(Vec::new(), Arc::new(tokio::sync::Semaphore::new(1)));
        let bindings = Bindings::start(
            pins,
            Vec::new(),
            std::slice::from_ref(&target.peer),
            services,
            Arc::new(NoLinks),
        );
        let (applied, fresh) = watch::channel(!managed);
        let one_shot = Self {
            target,
            relays: CallRelays::new(relays),
            bindings: Arc::new(bindings),
            fresh,
        };
        let role = managed.then(|| CallRole {
            relays: one_shot.relays.clone(),
            bindings: one_shot.bindings.clone(),
            fresh: applied,
        });
        (one_shot, role)
    }

    /// Wait for this process's own input, at most as long as one session does, then open the call's one flow.
    pub(crate) async fn call(
        &self,
        dial: &impl Dial,
        authenticator: Arc<PeerAuthenticator>,
    ) -> Result<Call, CallError> {
        let mut fresh = self.fresh.clone();
        let input = timeout(FIRST_SNAPSHOT_DEADLINE, fresh.wait_for(|fresh| *fresh)).await;
        if !matches!(input, Ok(Ok(_))) {
            return Err(CallError::NoInput);
        }
        let TargetName { peer, service } = &self.target;
        let pin = self
            .bindings
            .target(peer, service)
            .ok_or(CallError::Unresolved)?;
        call(
            self.relays.clone(),
            pin.binding,
            service,
            dial,
            authenticator,
        )
        .await
    }
}

/// Clears the current address from the report when the attempt or the call ends.
struct Current(Arc<CallRelays>);

impl Drop for Current {
    fn drop(&mut self) {
        self.0.set_current(None);
    }
}

/// Open one TCP flow to `service` on the key `pin` selects, through the addresses assigned to
/// `relays` now, in their order.
pub(crate) async fn call(
    relays: Arc<CallRelays>,
    mut pin: watch::Receiver<Selected>,
    service: &str,
    dial: &impl Dial,
    authenticator: Arc<PeerAuthenticator>,
) -> Result<Call, CallError> {
    let deadline = Instant::now() + LINK_SETUP_BUDGET;
    let assigned = relays.assigned.subscribe();
    let addresses = assigned.borrow().clone();
    let key = pin
        .borrow_and_update()
        .key()
        .cloned()
        .ok_or(CallError::Unresolved)?;
    let still_assigned = |address: &RelayAddress| assigned.borrow().contains(address);
    let mut refusal = None;
    for (index, address) in addresses.iter().enumerate() {
        if !still_assigned(address) {
            continue;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let another = addresses[index + 1..].iter().any(still_assigned);
        let attempt_deadline = match another {
            true => now + deadline.saturating_duration_since(now) / 2,
            false => deadline,
        };
        let attempt = Attempt {
            address,
            key: &key,
            deadline: attempt_deadline,
            relays: &relays,
        };
        let mut removed = assigned.clone();
        // A closed channel never changes again, so it neither removes nor repins.
        let removed = async {
            if removed
                .wait_for(|now| !now.contains(address))
                .await
                .is_err()
            {
                std::future::pending::<()>().await;
            }
        };
        let repinned = async {
            if pin.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        };
        tokio::pin!(repinned);
        let outcome = tokio::select! {
            outcome = attempt.run(dial, &authenticator) => outcome,
            () = removed => Outcome::Retry(None),
            () = &mut repinned => return Err(CallError::PinChanged),
        };
        let linked = match outcome {
            Outcome::Linked(linked) => linked,
            Outcome::Stop(error) => return Err(error),
            // The attempt and its connection are gone before the next starts.
            Outcome::Retry(reason) => {
                refusal = refusal.max(reason);
                continue;
            }
        };
        let opened = tokio::select! {
            opened = timeout_at(deadline, linked.link.open_tcp(service)) => opened,
            () = repinned => return Err(CallError::PinChanged),
        };
        return match opened {
            Ok(Ok(flow)) => Ok(Call {
                flow,
                linked: *linked,
                _authenticator: authenticator,
            }),
            Ok(Err(error)) => Err(CallError::Flow(error)),
            Err(_) => Err(CallError::Exhausted(Some(LinkRefusal::Timeout))),
        };
    }
    Err(CallError::Exhausted(refusal))
}

/// Wait until path discovery on a fresh connection lets one datagram carry a link packet whole.
/// Quinn starts below that size and gives no event when it grows, so this looks every few
/// milliseconds, never past `deadline`.
async fn carries_links(contexts: &Contexts, deadline: Instant) -> bool {
    const LOOK: std::time::Duration = std::time::Duration::from_millis(5);
    while contexts.check_packets().is_err() {
        if Instant::now() + LOOK > deadline {
            return false;
        }
        tokio::time::sleep(LOOK).await;
    }
    true
}

/// Ask the Relay for a link to `key` until `deadline`. The Relay finds out for itself which packets
/// its way to this new connection carries, and refuses links until it knows, so `too_small` is only
/// final at the deadline.
async fn open_link(
    contexts: &Arc<Contexts>,
    key: &EndpointIdentity,
    deadline: Instant,
) -> Result<DatagramContext, LinkRefusal> {
    const ASK_AGAIN: std::time::Duration = std::time::Duration::from_millis(100);
    let mut too_small = false;
    loop {
        match contexts.open_link(key, deadline).await {
            Ok(context) => return Ok(context),
            Err(OpenContextError::Rejected(LinkRefusal::TooSmall)) => too_small = true,
            // The deadline cut this ask short, so the last answer stands.
            Err(OpenContextError::TimedOut) if too_small => return Err(LinkRefusal::TooSmall),
            Err(error) => return Err(error.refusal()),
        }
        if Instant::now() + ASK_AGAIN > deadline {
            return Err(LinkRefusal::TooSmall);
        }
        tokio::time::sleep(ASK_AGAIN).await;
    }
}

enum Outcome {
    Linked(Box<Linked>),
    Retry(Option<LinkRefusal>),
    Stop(CallError),
}

struct Attempt<'a> {
    address: &'a RelayAddress,
    key: &'a EndpointIdentity,
    deadline: Instant,
    relays: &'a Arc<CallRelays>,
}

impl Attempt<'_> {
    async fn run(self, dial: &impl Dial, authenticator: &Arc<PeerAuthenticator>) -> Outcome {
        let Some(joined) = dial.dial(self.address, self.deadline).await else {
            return Outcome::Retry(None);
        };
        let address = self.address.clone();
        self.relays.set_current(Some((address, joined.generation)));
        let current = Current(self.relays.clone());
        if !carries_links(&joined.contexts, self.deadline).await {
            return Outcome::Retry(Some(LinkRefusal::TooSmall));
        }
        let context = match open_link(&joined.contexts, self.key, self.deadline).await {
            Ok(context) => context,
            Err(refusal) => return Outcome::Retry(Some(refusal)),
        };
        let authenticated = authenticator.authenticate(self.key, context);
        match timeout_at(self.deadline, authenticated).await {
            Ok(Ok(link)) => Outcome::Linked(Box::new(Linked {
                link,
                address: self.address.clone(),
                _joined: joined,
                _current: current,
            })),
            Ok(Err(AuthenticateError::Mismatch)) => Outcome::Stop(CallError::Mismatch),
            Ok(Err(AuthenticateError::Closed)) => Outcome::Retry(Some(LinkRefusal::Unavailable)),
            Err(_) => Outcome::Retry(Some(LinkRefusal::Timeout)),
        }
    }
}
