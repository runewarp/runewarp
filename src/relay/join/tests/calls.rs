//! Calls between whole Endpoints over one or more Relays. A witness stands in for the inner
//! handshake: the host names its key over the link, and the caller compares it with its pin.

use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::Notify;

use super::*;
use crate::RelayAddress;
use crate::endpoint::links::{
    Authenticate, AuthenticateError, JoinedGuard, JoinedRelays, LinkError, Links,
    MAX_LINK_HANDSHAKES, host_links,
};
use crate::endpoint::peer::Retire as _;
use crate::metrics::LabelledCounter;

/// How one end behaves once a link is open.
#[derive(Clone)]
pub(super) enum Witness {
    /// Ask for the host's key and compare it, and count the links set up but abandoned.
    Caller(Arc<AtomicUsize>),
    /// Answer with this key.
    Host(EndpointIdentity),
    /// Answer with this key once told to.
    OnCue(EndpointIdentity, Arc<Notify>),
    /// Take the link and never answer.
    Silent,
}

pub(super) struct Witnessed(
    tokio::sync::Mutex<DatagramContext>,
    Option<Arc<AtomicUsize>>,
);

impl Witnessed {
    pub(super) async fn exchanges_with(&self, host: &Self) {
        exchange(&mut *self.0.lock().await, &mut *host.0.lock().await).await;
    }

    pub(super) async fn ended(&self) {
        timeout(STEP, async {
            while self.0.lock().await.recv().await.is_some() {}
        })
        .await
        .expect("the link ends");
    }
}

impl Authenticate for Witness {
    type Link = Witnessed;

    async fn authenticate(
        &self,
        peer: &EndpointIdentity,
        mut context: DatagramContext,
    ) -> Result<Witnessed, AuthenticateError> {
        match self {
            Self::Caller(_) => {
                context
                    .send(b"who are you?")
                    .map_err(|_| AuthenticateError::Closed)?;
                let answer = context.recv().await.ok_or(AuthenticateError::Closed)?;
                if answer != peer.to_string().as_bytes() {
                    return Err(AuthenticateError::Mismatch);
                }
            }
            Self::Host(key) => {
                context.recv().await.ok_or(AuthenticateError::Closed)?;
                context
                    .send(key.to_string().as_bytes())
                    .map_err(|_| AuthenticateError::Closed)?;
            }
            Self::OnCue(key, cue) => {
                cue.notified().await;
                context
                    .send(key.to_string().as_bytes())
                    .map_err(|_| AuthenticateError::Closed)?;
            }
            Self::Silent => while context.recv().await.is_some() {},
        }
        let abandoned = match self {
            Self::Caller(abandoned) => Some(abandoned.clone()),
            _ => None,
        };
        Ok(Witnessed(tokio::sync::Mutex::new(context), abandoned))
    }

    fn is_open(link: &Witnessed) -> bool {
        // A locked link is in use.
        link.0.try_lock().map_or(true, |context| context.is_open())
    }

    fn abandon(link: &Witnessed) {
        if let Some(abandoned) = &link.1 {
            abandoned.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn address(name: &str) -> RelayAddress {
    RelayAddress::parse(name).expect("valid address")
}

/// An Endpoint that hosts links on one Relay.
pub(super) struct Host {
    offers: Arc<AtomicUsize>,
    links: mpsc::UnboundedReceiver<Witnessed>,
    peer: Peer,
    _serving: tokio::task::JoinHandle<()>,
}

impl Host {
    async fn join(relay: &Harness, key: &GeneratedEndpointIdentity, witness: Witness) -> Self {
        Self::join_with(relay, key, witness, true, MAX_LINK_HANDSHAKES).await
    }

    pub(super) async fn honest(relay: &Harness, key: &GeneratedEndpointIdentity) -> Self {
        Self::join(relay, key, Witness::Host(key.endpoint_identity.clone())).await
    }

    async fn join_with(
        relay: &Harness,
        key: &GeneratedEndpointIdentity,
        witness: Witness,
        admits: bool,
        handshakes: usize,
    ) -> Self {
        let peer = relay.join_ready(key, PEER).await;
        let offers = Arc::new(AtomicUsize::new(0));
        let (ready, links) = mpsc::unbounded_channel();
        let serving = tokio::spawn(host_links(
            peer.tunnel.contexts(),
            {
                let offers = offers.clone();
                move |_: &EndpointIdentity| {
                    offers.fetch_add(1, Ordering::SeqCst);
                    admits
                }
            },
            Arc::new(Semaphore::new(handshakes)),
            Arc::new(witness),
            ready,
        ));
        Self {
            offers,
            links,
            peer,
            _serving: serving,
        }
    }

    fn offers(&self) -> usize {
        self.offers.load(Ordering::SeqCst)
    }

    async fn offered(&self, count: usize) {
        timeout(STEP, async {
            while self.offers() < count {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the offer arrives");
    }

    pub(super) async fn link(&mut self) -> Witnessed {
        timeout(STEP, self.links.recv())
            .await
            .expect("a link is ready")
            .expect("hosting")
    }
}

/// An Endpoint that calls, joined to any number of Relays.
pub(super) struct Caller {
    key: GeneratedEndpointIdentity,
    pub(super) relays: Arc<JoinedRelays>,
    links: Arc<Links<Witness>>,
    joined: Vec<(Peer, JoinedGuard)>,
    abandoned: Arc<AtomicUsize>,
}

impl Caller {
    pub(super) fn new(key: &GeneratedEndpointIdentity) -> Self {
        Self::with(key, MAX_LINK_HANDSHAKES, LINK_SETUP_BUDGET)
    }

    fn with(key: &GeneratedEndpointIdentity, handshakes: usize, budget: Duration) -> Self {
        let relays = Arc::new(JoinedRelays::default());
        let abandoned = Arc::new(AtomicUsize::new(0));
        let links = Links::new(
            relays.clone(),
            Witness::Caller(abandoned.clone()),
            Arc::new(Semaphore::new(handshakes)),
            budget,
            LabelledCounter::default(),
        );
        Self {
            key: key.clone(),
            relays,
            links,
            joined: Vec::new(),
            abandoned,
        }
    }

    /// How many links were set up but given up before any use.
    fn abandoned(&self) -> usize {
        self.abandoned.load(Ordering::Relaxed)
    }

    pub(super) fn assign(&self, addresses: &[&str]) {
        self.relays
            .assign(addresses.iter().map(|name| address(name)).collect());
    }

    async fn join(&mut self, relay: &Harness, name: &str) {
        let peer = relay.join_ready(&self.key, NONE).await;
        let guard = self.relays.join(
            address(name),
            peer.tunnel.relay_generation(),
            peer.tunnel.contexts(),
            peer.tunnel.hosting().availability(),
        );
        self.joined.push((peer, guard));
    }

    pub(super) async fn link(
        &self,
        target: &GeneratedEndpointIdentity,
    ) -> Result<Arc<Witnessed>, LinkError> {
        timeout(
            Duration::from_secs(10),
            self.links.link(&target.endpoint_identity),
        )
        .await
        .expect("answered")
    }

    fn linking(
        &self,
        target: &GeneratedEndpointIdentity,
    ) -> tokio::task::JoinHandle<Result<Arc<Witnessed>, LinkError>> {
        let (links, target) = (self.links.clone(), target.endpoint_identity.clone());
        tokio::spawn(async move { links.link(&target).await })
    }
}

/// Two Relays with one policy: `caller` may call `host`, and both know `other` as a host too.
fn relays(
    caller: &GeneratedEndpointIdentity,
    hosts: &[&GeneratedEndpointIdentity],
) -> [Harness; 2] {
    let policy = [tunnel("home", None, hosts, Some(&[caller]))];
    [Harness::new(&policy), Harness::new(&policy)]
}

fn refused(outcome: Result<Arc<Witnessed>, LinkError>) -> LinkRefusal {
    match outcome {
        Err(LinkError::Refused(refusal)) => refusal,
        Err(LinkError::Mismatch) => panic!("expected a refusal, got a mismatch"),
        Ok(_) => panic!("expected a refusal, got a link"),
    }
}

#[tokio::test]
async fn every_user_of_a_destination_shares_one_link() {
    let (caller_key, host_key) = (key(), key());
    let [relay, _] = relays(&caller_key, &[&host_key]);
    let mut host = Host::honest(&relay, &host_key).await;
    let mut caller = Caller::new(&caller_key);
    caller.assign(&["a.test"]);
    caller.join(&relay, "a.test").await;

    // At once, and again later.
    let outcomes = futures_util::future::join_all((0..8).map(|_| caller.link(&host_key))).await;
    let mut links: Vec<_> = outcomes
        .into_iter()
        .map(|link| link.unwrap_or_else(|error| panic!("{error:?}")))
        .collect();
    links.push(caller.link(&host_key).await.expect("ready"));
    assert!(links.iter().all(|link| Arc::ptr_eq(link, &links[0])));
    assert_eq!(host.offers(), 1);
    let hosted = host.link().await;
    links[0].exchanges_with(&hosted).await;

    // The host ends it. The next user gets a new one.
    drop(hosted);
    links[0].ended().await;
    let fresh = caller.link(&host_key).await.expect("a new link");
    assert!(!Arc::ptr_eq(&fresh, &links[0]));
    assert_eq!(host.offers(), 2);
    fresh.exchanges_with(&host.link().await).await;
}

#[tokio::test]
async fn a_link_nobody_waits_for_is_cancelled() {
    let (caller_key, host_key) = (key(), key());
    let [relay, _] = relays(&caller_key, &[&host_key]);
    let host = Host::join(&relay, &host_key, Witness::Silent).await;
    let mut caller = Caller::new(&caller_key);
    caller.assign(&["a.test"]);
    caller.join(&relay, "a.test").await;
    let (first, second) = (caller.linking(&host_key), caller.linking(&host_key));
    host.offered(1).await;
    first.abort();
    sleep(BRIEF).await;
    assert!(!second.is_finished(), "the other still waits");
    second.abort();
    // Back to nothing held on the Relay, so a fresh attempt starts over.
    let third = caller.linking(&host_key);
    host.offered(2).await;
    third.abort();
}

#[tokio::test]
async fn a_host_on_another_relay_is_found_there() {
    let (caller_key, host_key) = (key(), key());
    let [first, second] = relays(&caller_key, &[&host_key]);
    let mut caller = Caller::new(&caller_key);
    caller.assign(&["a.test", "b.test"]);
    caller.join(&first, "a.test").await;
    caller.join(&second, "b.test").await;
    // Attached nowhere, then only to the caller's second Relay.
    assert_eq!(
        refused(caller.link(&host_key).await),
        LinkRefusal::Unavailable
    );
    let mut host = Host::honest(&second, &host_key).await;
    let link = caller.link(&host_key).await.expect("through the second");
    link.exchanges_with(&host.link().await).await;

    // Disjoint attachments stay apart: no Relay passes a link to another.
    let mut apart = Caller::new(&caller_key);
    apart.assign(&["a.test"]);
    apart.join(&first, "a.test").await;
    assert_eq!(
        refused(apart.link(&host_key).await),
        LinkRefusal::Unavailable
    );
    assert_eq!(host.offers(), 1);
}

#[tokio::test]
async fn relays_are_tried_one_at_a_time_in_assignment_order() {
    let (caller_key, host_key) = (key(), key());
    let [first, second] = relays(&caller_key, &[&host_key]);
    let silent = Host::join(&first, &host_key, Witness::Silent).await;
    let mut honest = Host::honest(&second, &host_key).await;
    let budget = Duration::from_secs(2);
    let mut caller = Caller::with(&caller_key, MAX_LINK_HANDSHAKES, budget);
    // Joined the other way round.
    caller.assign(&["a.test", "b.test"]);
    caller.join(&second, "b.test").await;
    caller.join(&first, "a.test").await;

    let started = Instant::now();
    let linking = caller.linking(&host_key);
    silent.offered(1).await;
    sleep(budget / 4).await;
    assert_eq!(honest.offers(), 0, "one at a time");
    let link = linking.await.expect("task").expect("through the second");
    let waited = started.elapsed();
    assert!(waited >= budget * 49 / 100 && waited < budget, "{waited:?}");
    link.exchanges_with(&honest.link().await).await;
    assert_eq!((silent.offers(), honest.offers()), (1, 1));
}

#[tokio::test]
async fn one_budget_covers_every_relay() {
    let (caller_key, host_key) = (key(), key());
    let [first, second] = relays(&caller_key, &[&host_key]);
    let hosts = [
        Host::join(&first, &host_key, Witness::Silent).await,
        Host::join(&second, &host_key, Witness::Silent).await,
    ];
    let mut caller = Caller::with(&caller_key, 1, Duration::from_millis(600));
    caller.assign(&["a.test", "b.test"]);
    caller.join(&first, "a.test").await;
    caller.join(&second, "b.test").await;
    for attempt in 1..=2 {
        let started = Instant::now();
        assert_eq!(refused(caller.link(&host_key).await), LinkRefusal::Timeout);
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_millis(590) && waited < Duration::from_millis(1_200),
            "{waited:?}"
        );
        assert_eq!(hosts.each_ref().map(Host::offers), [attempt; 2]);
    }
}

#[tokio::test]
async fn another_key_at_the_destination_ends_the_attempt() {
    let (caller_key, host_key, impostor) = (key(), key(), key());
    let [first, second] = relays(&caller_key, &[&host_key]);
    let wrong = Witness::Host(impostor.endpoint_identity.clone());
    let lying = Host::join(&first, &host_key, wrong).await;
    let honest = Host::honest(&second, &host_key).await;
    let mut caller = Caller::new(&caller_key);
    caller.assign(&["a.test", "b.test"]);
    caller.join(&first, "a.test").await;
    caller.join(&second, "b.test").await;
    assert_eq!(
        caller.link(&host_key).await.err(),
        Some(LinkError::Mismatch)
    );
    sleep(BRIEF).await;
    assert_eq!((lying.offers(), honest.offers()), (1, 0));
}

#[tokio::test]
async fn a_retiring_address_gets_no_new_flows() {
    let (caller_key, host_key) = (key(), key());
    let [first, second] = relays(&caller_key, &[&host_key]);
    let mut on_first = Host::honest(&first, &host_key).await;
    let mut on_second = Host::honest(&second, &host_key).await;
    let mut caller = Caller::new(&caller_key);
    caller.assign(&["a.test", "b.test"]);
    caller.join(&first, "a.test").await;
    caller.join(&second, "b.test").await;
    let old = caller.link(&host_key).await.expect("through the first");
    let old_host = on_first.link().await;

    caller.assign(&["b.test"]);
    let new = caller.link(&host_key).await.expect("through the second");
    assert!(!Arc::ptr_eq(&old, &new));
    new.exchanges_with(&on_second.link().await).await;
    // Flows on the old link stay where they are.
    old.exchanges_with(&old_host).await;

    caller.assign(&[]);
    assert_eq!(
        refused(caller.link(&host_key).await),
        LinkRefusal::Unavailable
    );
    assert_eq!((on_first.offers(), on_second.offers()), (1, 1));
}

#[tokio::test]
async fn a_relay_that_leaves_during_the_attempts_is_skipped() {
    let (caller_key, host_key) = (key(), key());
    let [first, second] = relays(&caller_key, &[&host_key]);
    let silent = Host::join(&first, &host_key, Witness::Silent).await;
    let honest = Host::honest(&second, &host_key).await;
    let mut caller = Caller::with(&caller_key, 1, Duration::from_millis(800));
    caller.assign(&["a.test", "b.test"]);
    caller.join(&first, "a.test").await;
    caller.join(&second, "b.test").await;
    let linking = caller.linking(&host_key);
    silent.offered(1).await;
    caller.assign(&["a.test"]);
    assert_eq!(refused(linking.await.expect("task")), LinkRefusal::Timeout);
    assert_eq!(honest.offers(), 0);
}

#[tokio::test]
async fn a_relay_that_leaves_during_the_handshake_carries_no_flows() {
    let (caller_key, host_key) = (key(), key());
    let [first, second] = relays(&caller_key, &[&host_key]);
    let cue = Arc::new(Notify::new());
    let witness = Witness::OnCue(host_key.endpoint_identity.clone(), cue.clone());
    let mut on_first = Host::join(&first, &host_key, witness).await;
    let mut on_second = Host::honest(&second, &host_key).await;
    let mut caller = Caller::new(&caller_key);
    caller.assign(&["a.test", "b.test"]);
    caller.join(&first, "a.test").await;
    caller.join(&second, "b.test").await;
    let linking = caller.linking(&host_key);
    on_first.offered(1).await;
    caller.assign(&["b.test"]);
    cue.notify_one();
    let link = linking.await.expect("task").expect("through the second");
    link.exchanges_with(&on_second.link().await).await;
    on_first.link().await.ended().await;
    assert_eq!(caller.abandoned(), 1);
}

#[tokio::test]
async fn a_link_to_a_key_retired_during_the_handshake_carries_no_flows() {
    let (caller_key, host_key) = (key(), key());
    let [relay, second] = relays(&caller_key, &[&host_key]);
    let cue = Arc::new(Notify::new());
    let witness = Witness::OnCue(host_key.endpoint_identity.clone(), cue.clone());
    let mut host = Host::join(&relay, &host_key, witness).await;
    let on_second = Host::honest(&second, &host_key).await;
    let mut caller = Caller::new(&caller_key);
    caller.assign(&["a.test", "b.test"]);
    caller.join(&relay, "a.test").await;
    caller.join(&second, "b.test").await;
    // Its user has yet to notice that the binding moved.
    let late = caller.linking(&host_key);
    host.offered(1).await;

    caller.links.retire(&host_key.endpoint_identity);
    // The binding comes back, and new demand with it.
    let fresh = caller.linking(&host_key);
    host.offered(2).await;
    cue.notify_waiters();

    assert_eq!(refused(late.await.expect("task")), LinkRefusal::Unavailable);
    assert_eq!(caller.abandoned(), 1);
    let fresh = fresh.await.expect("task").expect("a new link");
    let ready = caller.link(&host_key).await.expect("ready");
    assert!(Arc::ptr_eq(&fresh, &ready));
    assert_eq!((host.offers(), on_second.offers()), (2, 0));
    let _ = (host.link().await, host.link().await);
}

#[tokio::test]
async fn new_demand_never_gets_an_old_failure() {
    let (caller_key, host_key) = (key(), key());
    let [relay, _] = relays(&caller_key, &[&host_key]);
    let host = Host::join(&relay, &host_key, Witness::Silent).await;
    let mut caller = Caller::with(&caller_key, 1, Duration::from_millis(200));
    caller.assign(&["a.test"]);
    caller.join(&relay, "a.test").await;
    let mut first = Box::pin(caller.link(&host_key));
    let mut second = Box::pin(caller.link(&host_key));
    assert!(futures_util::poll!(&mut first).is_pending());
    assert!(futures_util::poll!(&mut second).is_pending());
    assert_eq!(refused(first.await), LinkRefusal::Timeout);
    // The second still holds the finished setup, unread.
    assert_eq!(refused(caller.link(&host_key).await), LinkRefusal::Timeout);
    assert_eq!(host.offers(), 2);
    assert_eq!(refused(second.await), LinkRefusal::Timeout);
}

#[tokio::test]
async fn an_address_prefers_its_primary_and_falls_back_to_its_replacement() {
    let (caller_key, host_key) = (key(), key());
    let [old, new] = relays(&caller_key, &[&host_key]);
    let mut on_old = Host::honest(&old, &host_key).await;
    let mut on_new = Host::honest(&new, &host_key).await;
    let mut caller = Caller::new(&caller_key);
    caller.assign(&["a.test"]);
    caller.join(&old, "a.test").await;
    caller.join(&new, "a.test").await;
    let first = caller.link(&host_key).await.expect("primary");
    let hosted = on_old.link().await;
    assert_eq!((on_old.offers(), on_new.offers()), (1, 0));

    // The primary drains: its links go on, and new flows use the replacement.
    let withdrawal = tokio::spawn(caller.joined[0].0.tunnel.withdrawal());
    timeout(STEP, async {
        while caller.joined[0].0.tunnel.contexts().accepts_links() {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("sealed");
    let second = caller.link(&host_key).await.expect("replacement");
    second.exchanges_with(&on_new.link().await).await;
    first.exchanges_with(&hosted).await;
    assert_eq!((on_old.offers(), on_new.offers()), (1, 1));
    withdrawal.abort();
}

#[tokio::test]
async fn one_relay_instance_is_tried_once_whatever_its_addresses() {
    let (caller_key, host_key) = (key(), key());
    let [relay, _] = relays(&caller_key, &[&host_key]);
    let witness = Witness::Host(host_key.endpoint_identity.clone());
    let refusing = Host::join_with(&relay, &host_key, witness, false, 1).await;
    let mut caller = Caller::new(&caller_key);
    caller.assign(&["a.test", "b.test"]);
    caller.join(&relay, "a.test").await;
    caller.join(&relay, "b.test").await;
    assert_eq!(
        refused(caller.link(&host_key).await),
        LinkRefusal::Unavailable,
        "no local Service admits the caller"
    );
    assert_eq!(refusing.offers(), 1);
}

#[tokio::test]
async fn a_full_relay_is_passed_over_and_reported_when_nothing_else_helps() {
    let (caller_key, host_key) = (key(), key());
    let policy = [tunnel("home", None, &[&host_key], Some(&[&caller_key]))];
    let full = Harness::limited(
        &policy,
        RelayAdmissionLimits {
            max_pending_stream_opens: 1,
            ..RelayAdmissionLimits::default()
        },
    );
    let open = Harness::new(&policy);
    let on_full = Host::honest(&full, &host_key).await;
    let mut caller = Caller::new(&caller_key);
    caller.assign(&["a.test", "b.test"]);
    caller.join(&full, "a.test").await;
    caller.join(&open, "b.test").await;
    // The second Relay has no such host. The first one's reason says more.
    assert_eq!(refused(caller.link(&host_key).await), LinkRefusal::Busy);
    let mut on_open = Host::honest(&open, &host_key).await;
    let link = caller.link(&host_key).await.expect("through the second");
    link.exchanges_with(&on_open.link().await).await;
    assert_eq!(on_full.offers(), 0);
}

#[tokio::test]
async fn a_path_too_small_at_either_end_is_passed_over() {
    let (caller_key, host_key) = (key(), key());
    let [first, second] = relays(&caller_key, &[&host_key]);
    let on_first = Host::honest(&first, &host_key).await;
    let mut caller = Caller::new(&caller_key);
    caller.assign(&["a.test", "b.test"]);
    caller.join(&first, "a.test").await;
    caller.join(&second, "b.test").await;
    let caller_side = caller.joined[0].0.tunnel.contexts();
    let host_side = on_first.peer.tunnel.contexts();
    for narrow in [&caller_side, &host_side] {
        narrow.limit_packets(LINK_PACKET - 1);
        assert_eq!(refused(caller.link(&host_key).await), LinkRefusal::TooSmall);
        narrow.limit_packets(usize::MAX);
    }
    let mut on_second = Host::honest(&second, &host_key).await;
    host_side.limit_packets(LINK_PACKET - 1);
    let link = caller.link(&host_key).await.expect("through the second");
    link.exchanges_with(&on_second.link().await).await;
}

#[tokio::test]
async fn a_lost_relay_ends_its_links_and_moves_nothing() {
    let (caller_key, host_key) = (key(), key());
    let [first, second] = relays(&caller_key, &[&host_key]);
    let mut on_first = Host::honest(&first, &host_key).await;
    let mut on_second = Host::honest(&second, &host_key).await;
    let mut caller = Caller::new(&caller_key);
    caller.assign(&["a.test", "b.test"]);
    caller.join(&first, "a.test").await;
    caller.join(&second, "b.test").await;
    let link = caller.link(&host_key).await.expect("through the first");
    let hosted = on_first.link().await;
    link.exchanges_with(&hosted).await;

    first.router.close_all(b"gone").await;
    link.ended().await;
    hosted.ended().await;
    sleep(BRIEF).await;
    assert_eq!(on_second.offers(), 0, "what was sent is not sent again");
    // Only new demand sets up another link.
    let fresh = caller.link(&host_key).await.expect("through the second");
    fresh.exchanges_with(&on_second.link().await).await;
}

#[tokio::test]
async fn unfinished_handshakes_are_bounded_at_both_ends() {
    let (caller_key, slow_key, host_key) = (key(), key(), key());
    let [relay, _] = relays(&caller_key, &[&slow_key, &host_key]);
    let slow = Host::join(&relay, &slow_key, Witness::Silent).await;
    let mut host = Host::honest(&relay, &host_key).await;
    let mut caller = Caller::with(&caller_key, 1, Duration::from_secs(5));
    caller.assign(&["a.test"]);
    caller.join(&relay, "a.test").await;

    // The Relay is done with this link. Its handshake still counts here.
    let stuck = caller.linking(&slow_key);
    slow.offered(1).await;
    sleep(BRIEF).await;
    assert_eq!(refused(caller.link(&host_key).await), LinkRefusal::Busy);
    assert_eq!(host.offers(), 0);
    stuck.abort();
    let _ = stuck.await;
    let link = caller.link(&host_key).await.expect("the place is back");
    link.exchanges_with(&host.link().await).await;
}

#[tokio::test]
async fn a_host_refuses_handshakes_above_its_bound_and_recovers() {
    let (caller_key, host_key) = (key(), key());
    let [relay, _] = relays(&caller_key, &[&host_key]);
    let host = Host::join_with(&relay, &host_key, Witness::Silent, true, 1).await;
    let mut first = Caller::new(&caller_key);
    let mut second = Caller::new(&caller_key);
    for caller in [&mut first, &mut second] {
        caller.assign(&["a.test"]);
        caller.join(&relay, "a.test").await;
    }
    let stuck = first.linking(&host_key);
    host.offered(1).await;
    sleep(BRIEF).await;
    assert_eq!(refused(second.link(&host_key).await), LinkRefusal::Busy);
    stuck.abort();
    let _ = stuck.await;
    sleep(BRIEF).await;
    let again = second.linking(&host_key);
    host.offered(3).await;
    sleep(BRIEF).await;
    assert!(!again.is_finished(), "admitted, and waiting for the host");
    again.abort();
}

#[tokio::test]
async fn the_last_ids_of_a_connection_leave_its_links_usable() {
    let last_request = (1 << 53) - 1;
    let last_context = (1 << 30) - 1;
    for spend_requests in [true, false] {
        let (caller_key, host_key, other_key) = (key(), key(), key());
        let [first, second] = relays(&caller_key, &[&host_key, &other_key]);
        let mut host = Host::honest(&first, &host_key).await;
        let unreachable = Host::honest(&first, &other_key).await;
        let mut other = Host::honest(&second, &other_key).await;
        let mut caller = Caller::new(&caller_key);
        caller.assign(&["a.test", "b.test"]);
        caller.join(&first, "a.test").await;
        caller.join(&second, "b.test").await;
        let peer = &caller.joined[0].0;
        if spend_requests {
            let contexts = peer.tunnel.contexts();
            contexts.spend_requests_through(last_request - 1);
        } else {
            let relay_side = first.relay_side(&caller_key, &peer._quic).await;
            relay_side.spend_ids_through(last_context - 1);
        }
        let link = caller.link(&host_key).await.expect("the last link");
        let hosted = host.link().await;
        link.exchanges_with(&hosted).await;
        let again = caller.link(&host_key).await.expect("ready");
        assert!(Arc::ptr_eq(&link, &again), "still shared");
        // Only a new link has to go elsewhere.
        let elsewhere = caller.link(&other_key).await.expect("another Relay");
        elsewhere.exchanges_with(&other.link().await).await;
        assert_eq!((host.offers(), unreachable.offers()), (1, 0));
        link.exchanges_with(&hosted).await;
    }
}
