//! Links between two Endpoints through one Relay: the caller's request, the Relay's part in it and
//! the pair of contexts that results.
//!
//! The caller asks with `open`. The Relay offers the link to a host and, once that accepts, commits
//! both connections' contexts in one step and answers `opened`. Until then neither context
//! delivers anything. When either context ends, for whatever reason, the Relay ends the other.

use std::convert::Infallible;
use std::time::Duration;

use super::*;
use crate::tunnel::context::{LINK_PACKET, MAX_REQUEST};

/// How long one link may take from local demand to an authenticated peer, every wait and retry
/// included. The Relay lets no single request take longer either.
pub(crate) const LINK_SETUP_BUDGET: Duration = Duration::from_secs(5);

/// Links one connection calls at once, including requests whose answer is still to come.
const MAX_CALLED: usize = 64;

/// What a committed link holds until it ends.
type LinkCharge = Arc<dyn Send + Sync>;

/// What one leg of a committed link holds until it has retired.
pub(crate) type LegCharge = Box<dyn Send + Sync>;

/// The link requests of one connection: the Endpoint's own, or those the Relay received.
#[derive(Default)]
pub(super) struct Requests {
    /// The highest ID sent or received. IDs at or below it are never used again.
    high_water: u64,
    places: HashMap<u64, Place>,
    /// Relay: requests nobody has taken yet.
    arrived: VecDeque<Arrived>,
}

struct Place {
    state: Request,
    work: Option<VisitorWork>,
    /// Relay: the key the request asks for, so a policy change can end it.
    target: Option<EndpointIdentity>,
}

enum Request {
    /// Endpoint: an open waits for the answer.
    Waiting(oneshot::Sender<Result<DatagramContext, OpenContextError>>),
    /// Relay: a setup is at work. It stops when this drops.
    Serving {
        _abandoned: oneshot::Sender<Infallible>,
    },
    /// Over here. The Endpoint still expects the answer; the Relay has still to write it.
    Ended,
}

struct Arrived {
    id: u64,
    target: EndpointIdentity,
    deadline: Instant,
    abandoned: oneshot::Receiver<Infallible>,
}

impl Requests {
    pub(super) fn free(&mut self, id: u64) {
        self.places.remove(&id);
    }

    /// Forget every request. Whoever waits for one sees it closed.
    pub(super) fn clear(&mut self) {
        self.places.clear();
        self.arrived.clear();
    }
}

impl Table {
    /// End every open request, for a connection that takes no more links.
    pub(super) fn refuse_requests(&mut self, role: &Role) {
        let open: Vec<u64> = self.requests.places.keys().copied().collect();
        for id in open {
            match role {
                Role::Endpoint => self.abandon_request(id),
                Role::Relay { .. } => self.fail_request(id, LinkRefusal::Unavailable),
            }
        }
    }

    /// Endpoint: stop waiting for `id` and tell the Relay, unless the answer is in.
    fn abandon_request(&mut self, id: u64) {
        let Some(place) = self.requests.places.get_mut(&id) else {
            return;
        };
        if matches!(place.state, Request::Ended) {
            return;
        }
        // Dropping the waiting open's sender ends it.
        place.state = Request::Ended;
        // Like an offer, a request the writer has not taken leaves only a skipped ID.
        let unwritten = self.outbox.iter().position(
            |queued| matches!(queued, ContextMessage::Open { request, .. } if *request == id),
        );
        if let Some(unwritten) = unwritten {
            self.outbox.remove(unwritten);
            self.requests.free(id);
        } else {
            self.outbox
                .push_back(ContextMessage::Cancel { request: id });
        }
    }

    /// Relay: answer `id` with `reason`, unless it is already answered.
    fn fail_request(&mut self, id: u64, reason: LinkRefusal) {
        let Some(place) = self.requests.places.get_mut(&id) else {
            return;
        };
        if matches!(place.state, Request::Ended) {
            return;
        }
        place.state = Request::Ended;
        self.requests.arrived.retain(|arrived| arrived.id != id);
        self.outbox.push_back(ContextMessage::Failed {
            request: id,
            reason,
        });
    }

    /// Links and requests that hold one of [`MAX_CALLED`] places.
    fn called(&self) -> usize {
        self.held(Leg::Caller) + self.requests.places.len()
    }
}

impl Contexts {
    /// Relay: end every link (whether this connection is its caller or host) and every request
    /// this connection's Endpoint made whose `(caller, target)` pair `allowed` no longer admits,
    /// in one step. Both legs of each link end before this returns. An `opened` still queued for
    /// one goes out ahead of its `close`, which the Endpoint takes only for a context it was told
    /// of. A request whose setup runs stops it, and an offer its host has yet to answer is
    /// withdrawn. Returns how many links and requests ended.
    pub(crate) fn revoke_calls(
        &self,
        identity: &EndpointIdentity,
        allowed: impl Fn(&EndpointIdentity, &EndpointIdentity) -> bool,
    ) -> usize {
        let mut table = self.table();
        let links: Vec<u64> = table
            .entries
            .iter()
            .filter(|(_, entry)| match (&entry.leg, &entry.phase) {
                (Leg::Caller, Phase::Live(Delivery::Forward(route))) => {
                    !allowed(identity, &route.peer)
                }
                (Leg::Host, Phase::Live(Delivery::Forward(route))) => {
                    !allowed(&route.peer, identity)
                }
                _ => false,
            })
            .map(|(id, _)| *id)
            .collect();
        let requests: Vec<u64> = table
            .requests
            .places
            .iter()
            .filter(|(_, place)| {
                matches!(place.state, Request::Serving { .. })
                    && place
                        .target
                        .as_ref()
                        .is_some_and(|target| !allowed(identity, target))
            })
            .map(|(id, _)| *id)
            .collect();
        let mut routes = Vec::new();
        for id in &links {
            routes.extend(table.retire(*id, &self.role, LinkRefusal::Unavailable));
        }
        for id in &requests {
            table.fail_request(*id, LinkRefusal::Unavailable);
        }
        drop(table);
        self.lines_ready.notify_one();
        routes.into_iter().for_each(Route::retire);
        links.len() + requests.len()
    }

    /// Whether this connection stopped taking links. Those it carries go on.
    pub(crate) fn is_sealed(&self) -> bool {
        self.table().sealed
    }

    /// Follows [`Self::is_sealed`].
    pub(crate) fn sealed(&self) -> watch::Receiver<bool> {
        self.sealed.subscribe()
    }

    /// Endpoint: whether this connection can still ask for another link.
    pub(crate) fn accepts_links(&self) -> bool {
        let table = self.table();
        !table.sealed && table.high_water < MAX_CONTEXT && table.requests.high_water < MAX_REQUEST
    }

    /// Jump this Endpoint's request IDs forward, to reach the end of the namespace.
    #[cfg(test)]
    pub(crate) fn spend_requests_through(&self, id: u64) {
        self.table().requests.high_water = id;
    }

    /// Endpoint: ask the Relay for a link to exactly `target` and wait until `deadline`. Giving
    /// up, including by dropping this future, cancels the request.
    pub(crate) async fn open_link(
        self: &Arc<Self>,
        target: &EndpointIdentity,
        deadline: Instant,
    ) -> Result<DatagramContext, OpenContextError> {
        let (answer, answered) = oneshot::channel();
        let _request = self.request(target, deadline, answer)?;
        match timeout_at(deadline, answered).await {
            Ok(Ok(answer)) => answer,
            Ok(Err(_)) => Err(OpenContextError::Closed),
            Err(_) => Err(OpenContextError::TimedOut),
        }
    }

    fn request(
        self: &Arc<Self>,
        target: &EndpointIdentity,
        deadline: Instant,
        answer: oneshot::Sender<Result<DatagramContext, OpenContextError>>,
    ) -> Result<OpenRequest, OpenContextError> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let timeout_ms = u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX);
        if timeout_ms == 0 {
            return Err(OpenContextError::TimedOut);
        }
        let mut table = self.table();
        if table.sealed {
            return Err(OpenContextError::Closed);
        }
        if table.requests.high_water == MAX_REQUEST {
            return Err(OpenContextError::Exhausted);
        }
        if table.called() >= MAX_CALLED {
            return Err(OpenContextError::Busy);
        }
        table.requests.high_water += 1;
        let id = table.requests.high_water;
        if id == MAX_REQUEST {
            self.exhausted.send_replace(true);
        }
        table.requests.places.insert(
            id,
            Place {
                state: Request::Waiting(answer),
                work: None,
                target: None,
            },
        );
        table.outbox.push_back(ContextMessage::Open {
            request: id,
            target: target.clone(),
            timeout_ms,
        });
        drop(table);
        self.lines_ready.notify_one();
        Ok(OpenRequest {
            id,
            contexts: self.clone(),
        })
    }

    pub(super) fn receive_opened(
        self: &Arc<Self>,
        request: u64,
        id: u64,
    ) -> Result<(), &'static str> {
        let mut table = self.table();
        self.spend_announced(&mut table, id)?;
        if table.ended {
            return Ok(());
        }
        let place = table
            .requests
            .places
            .remove(&request)
            .ok_or("unknown-request")?;
        let (delivery, inbox) = Reader::pair();
        table.entries.insert(
            id,
            Entry {
                leg: Leg::Caller,
                phase: Phase::Live(delivery),
                _work: None,
                _charge: None,
            },
        );
        drop(table);
        let context = inbox.into_context(id, self.clone());
        // The answer crossed a cancel, or the open is just giving up: the context closes unused.
        if let Request::Waiting(answer) = place.state {
            let _ = answer.send(Ok(context));
        }
        Ok(())
    }

    pub(super) fn receive_failed(
        &self,
        request: u64,
        reason: LinkRefusal,
    ) -> Result<(), &'static str> {
        let mut table = self.table();
        if table.ended {
            return Ok(());
        }
        let place = table
            .requests
            .places
            .remove(&request)
            .ok_or("unknown-request")?;
        if let Request::Waiting(answer) = place.state {
            let _ = answer.send(Err(OpenContextError::Rejected(reason)));
        }
        Ok(())
    }

    pub(super) fn receive_open(
        &self,
        id: u64,
        target: EndpointIdentity,
        timeout_ms: u64,
        placed_work: &Arc<watch::Sender<usize>>,
    ) -> Result<(), &'static str> {
        let mut table = self.table();
        if id <= table.requests.high_water {
            return Err("request-reused");
        }
        // An honest Endpoint counts the same requests, so it never gets here.
        if table.requests.places.len() == MAX_CALLED {
            return Err("too-many-requests");
        }
        table.requests.high_water = id;
        if table.ended {
            return Ok(());
        }
        if table.sealed {
            // `drain` may be out already, so this must not count as work.
            let ended = Place {
                state: Request::Ended,
                work: None,
                target: None,
            };
            table.requests.places.insert(id, ended);
            table.outbox.push_back(ContextMessage::Failed {
                request: id,
                reason: LinkRefusal::Unavailable,
            });
            self.lines_ready.notify_one();
            return Ok(());
        }
        let budget = LINK_SETUP_BUDGET.min(Duration::from_millis(timeout_ms));
        let (sender, abandoned) = oneshot::channel();
        table.requests.places.insert(
            id,
            Place {
                state: Request::Serving { _abandoned: sender },
                work: Some(VisitorWork::start(placed_work)),
                target: Some(target.clone()),
            },
        );
        table.requests.arrived.push_back(Arrived {
            id,
            target,
            deadline: Instant::now() + budget,
            abandoned,
        });
        self.arrived.notify_one();
        Ok(())
    }

    pub(super) fn receive_cancel(&self, id: u64) -> Result<(), &'static str> {
        let mut table = self.table();
        if id > table.requests.high_water {
            return Err("unknown-request");
        }
        table.fail_request(id, LinkRefusal::Cancelled);
        drop(table);
        self.lines_ready.notify_one();
        Ok(())
    }

    /// Relay: the next link this connection's Endpoint asks for, or `None` once it ended.
    pub(crate) async fn next_request(self: &Arc<Self>) -> Option<LinkRequest> {
        loop {
            {
                let mut table = self.table();
                if let Some(arrived) = table.requests.arrived.pop_front() {
                    return Some(LinkRequest {
                        id: arrived.id,
                        target: arrived.target,
                        deadline: arrived.deadline,
                        abandoned: arrived.abandoned,
                        contexts: self.clone(),
                    });
                }
                if table.ended {
                    return None;
                }
            }
            self.arrived.notified().await;
        }
    }
}

/// The caller's unanswered request. Dropping it cancels the request.
struct OpenRequest {
    id: u64,
    contexts: Arc<Contexts>,
}

impl Drop for OpenRequest {
    fn drop(&mut self) {
        self.contexts.table().abandon_request(self.id);
        self.contexts.lines_ready.notify_one();
    }
}

/// Relay: a request to answer. Dropping it answers `unavailable`.
pub(crate) struct LinkRequest {
    id: u64,
    target: EndpointIdentity,
    deadline: Instant,
    abandoned: oneshot::Receiver<Infallible>,
    contexts: Arc<Contexts>,
}

impl LinkRequest {
    pub(crate) fn target(&self) -> &EndpointIdentity {
        &self.target
    }

    /// When the caller stops waiting, as far as the Relay can tell.
    pub(crate) fn deadline(&self) -> Instant {
        self.deadline
    }

    /// Why the caller's own connection cannot carry this link. Tell only an authorized caller.
    pub(crate) fn check_caller(&self) -> Result<(), LinkRefusal> {
        if self.contexts.table().called() > MAX_CALLED {
            return Err(LinkRefusal::Busy);
        }
        self.contexts.check_packets()
    }

    /// Whether this request is still open and has not been cancelled, revoked, sealed or answered.
    pub(crate) fn is_serving(&self) -> bool {
        matches!(
            self.contexts.table().requests.places.get(&self.id),
            Some(Place {
                state: Request::Serving { .. },
                ..
            })
        )
    }

    /// Resolve once the request is over: cancelled, sealed or its connection gone.
    pub(crate) async fn abandoned(&mut self) {
        let _ = (&mut self.abandoned).await;
    }

    pub(crate) fn fail(self, refusal: LinkRefusal) {
        self.answer(refusal);
    }

    fn answer(&self, refusal: LinkRefusal) {
        self.contexts.table().fail_request(self.id, refusal);
        self.contexts.lines_ready.notify_one();
    }

    /// Join this request's connection to the accepted `host` leg and answer `opened`, or change
    /// nothing. Both connections are checked and changed under both their locks, so neither can
    /// seal, end or cancel halfway. `charge` lives as long as the link, and each of
    /// `leg_charges`, the caller's first, until that leg has retired.
    pub(crate) fn commit(
        &self,
        caller_identity: &EndpointIdentity,
        mut host: HostLeg,
        charge: LinkCharge,
        leg_charges: [LegCharge; 2],
    ) -> Result<(), LinkRefusal> {
        let [caller_charge, host_charge] = leg_charges;
        self.contexts.check_packets()?;
        host.contexts.check_packets()?;
        let mut legs = Legs::lock(&self.contexts, &host.contexts);
        let caller = legs.caller();
        if !matches!(
            caller.requests.places.get(&self.id),
            Some(Place {
                state: Request::Serving { .. },
                ..
            })
        ) {
            return Err(LinkRefusal::Cancelled);
        }
        if caller.sealed || caller.high_water == MAX_CONTEXT {
            return Err(LinkRefusal::Unavailable);
        }
        let host_table = legs.host();
        let accepted = matches!(
            host_table.entries.get(&host.id),
            Some(Entry {
                phase: Phase::Accepted,
                ..
            })
        );
        if host_table.sealed || !accepted {
            return Err(LinkRefusal::Unavailable);
        }

        let caller = legs.caller();
        let work = caller
            .requests
            .places
            .remove(&self.id)
            .and_then(|place| place.work);
        let id = self.contexts.next_id(caller);
        caller.entries.insert(
            id,
            Entry {
                leg: Leg::Caller,
                phase: Phase::Live(Delivery::Forward(Route {
                    contexts: host.contexts.clone(),
                    id: host.id,
                    peer: self.target.clone(),
                    next_notice: None,
                    notice_waiting: false,
                    _charge: charge.clone(),
                })),
                _work: work,
                _charge: Some(caller_charge),
            },
        );
        caller.outbox.push_back(ContextMessage::Opened {
            request: self.id,
            context: id,
        });
        if let Some(entry) = legs.host().entries.get_mut(&host.id) {
            entry.phase = Phase::Live(Delivery::Forward(Route {
                contexts: self.contexts.clone(),
                id,
                peer: caller_identity.clone(),
                next_notice: None,
                notice_waiting: false,
                _charge: charge,
            }));
            entry._charge = Some(host_charge);
        }
        drop(legs);
        host.settled = true;
        self.contexts.lines_ready.notify_one();
        Ok(())
    }
}

impl Drop for LinkRequest {
    fn drop(&mut self) {
        self.answer(LinkRefusal::Unavailable);
    }
}

impl Contexts {
    /// Relay: this Endpoint let an offer time out. It stays suspect until it sends something new.
    /// Bare acknowledgements and pings do not count, since a stuck peer's QUIC stack sends them.
    pub(crate) fn suspect(&self) {
        let received = self.frames_received();
        self.table().suspect_since = Some(received);
    }

    /// Relay: whether this connection has a context ID and a place left and a path that carries
    /// links. Another link can take the last one before an offer does, so that checks again.
    pub(crate) fn can_host_link(&self) -> bool {
        let table = self.table();
        let has_room = table.high_water < MAX_CONTEXT && table.held(Leg::Host) < MAX_HOSTED;
        drop(table);
        has_room && self.check_packets().is_ok()
    }

    pub(crate) fn is_suspect(&self) -> bool {
        let suspect_since = self.table().suspect_since;
        suspect_since.is_some_and(|then| self.frames_received() <= then)
    }

    fn frames_received(&self) -> u64 {
        let received = self.connection.stats().frame_rx;
        received.stream + received.datagram
    }

    /// Whether this side can send a link's largest packets whole now.
    pub(crate) fn check_packets(&self) -> Result<(), LinkRefusal> {
        if self.max_packet() < LINK_PACKET {
            return Err(LinkRefusal::TooSmall);
        }
        Ok(())
    }
}

/// Both connections of a link, always locked in the same order. One connection can be both: an
/// Endpoint may call its own key.
struct Legs<'a> {
    caller: Option<MutexGuard<'a, Table>>,
    host: MutexGuard<'a, Table>,
}

impl<'a> Legs<'a> {
    fn lock(caller: &'a Arc<Contexts>, host: &'a Arc<Contexts>) -> Self {
        if Arc::ptr_eq(caller, host) {
            return Self {
                caller: None,
                host: host.table(),
            };
        }
        if Arc::as_ptr(caller) < Arc::as_ptr(host) {
            let caller = caller.table();
            Self {
                caller: Some(caller),
                host: host.table(),
            }
        } else {
            let host = host.table();
            Self {
                caller: Some(caller.table()),
                host,
            }
        }
    }

    fn caller(&mut self) -> &mut Table {
        match &mut self.caller {
            Some(caller) => caller,
            None => &mut self.host,
        }
    }

    fn host(&mut self) -> &mut Table {
        &mut self.host
    }
}

/// Relay: a context its host accepted and nothing uses yet. Dropping it closes the context.
pub(crate) struct HostLeg {
    id: u64,
    contexts: Arc<Contexts>,
    settled: bool,
}

impl HostLeg {
    pub(super) fn new(id: u64, contexts: Arc<Contexts>) -> Self {
        Self {
            id,
            contexts,
            settled: false,
        }
    }

    /// End the context here instead of on another connection, to exercise one Tunnel connection
    /// alone. The host may already have closed it again.
    #[cfg(test)]
    pub(crate) fn terminate(mut self) -> DatagramContext {
        let (delivery, inbox) = Reader::pair();
        if let Some(entry) = self.contexts.table().entries.get_mut(&self.id)
            && matches!(entry.phase, Phase::Accepted)
        {
            entry.phase = Phase::Live(delivery);
        }
        self.settled = true;
        inbox.into_context(self.id, self.contexts.clone())
    }
}

impl Drop for HostLeg {
    fn drop(&mut self) {
        if !self.settled {
            self.contexts.retire(self.id, LinkRefusal::Unavailable);
        }
    }
}

/// Where the Relay sends what arrives on one leg of a link.
pub(super) struct Route {
    contexts: Arc<Contexts>,
    id: u64,
    /// The other Endpoint's identity: the target on the caller's leg, the caller on the host's.
    peer: EndpointIdentity,
    /// When this leg's sender may next hear that its packets do not fit the other leg.
    next_notice: Option<Instant>,
    /// A notice is queued and not yet written, so another would say nothing new.
    notice_waiting: bool,
    _charge: LinkCharge,
}

impl Route {
    /// Whether a notice may go out now, and if so, hold back the next one for `interval` and
    /// until this one is written.
    pub(super) fn notice_due(&mut self, now: Instant, interval: Duration) -> bool {
        if self.notice_waiting || self.next_notice.is_some_and(|due| now < due) {
            return false;
        }
        self.next_notice = Some(now + interval);
        self.notice_waiting = true;
        true
    }

    /// The queued notice was written.
    pub(super) fn notice_written(&mut self) {
        self.notice_waiting = false;
    }

    pub(super) fn next_hop(&self) -> (Arc<Contexts>, u64) {
        (self.contexts.clone(), self.id)
    }

    /// End the other leg after this one.
    pub(super) fn retire(self) {
        self.contexts.retire(self.id, LinkRefusal::Unavailable);
    }
}
