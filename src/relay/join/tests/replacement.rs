//! One primary per Relay address whatever its roles, and the candidate that replaces it, run by
//! the production address worker over real joins.

use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use futures_util::future::BoxFuture;

use super::calls::{Caller, Host};
use super::*;
use crate::managed_session::{EndpointManagedInput, RoleAdapter as _};
use crate::{
    AddressController, AddressControllerView, AddressWorkerDial, EndpointAssignmentAdapter,
    EndpointAssignmentConvergence, FixedBackoff, RelayAddress, SilentAddressWorkerHooks,
    TunnelAttemptFailure, TunnelAttemptOutcome, TunnelConnectionEnd, run_address_worker,
};

/// A joined connection the worker runs: it owns the Tunnel, and tests read what arrived.
struct Running {
    generation: RelayRuntimeGeneration,
    availability: tokio::sync::watch::Receiver<Availability>,
    contexts: Arc<crate::tunnel::Contexts>,
    visitors: mpsc::UnboundedReceiver<crate::tunnel::EndpointTunnelStream>,
}

/// Joins `old` for the primary and `new` for candidates, as one Relay address fronting a rollout.
struct RolloutDial {
    key: GeneratedEndpointIdentity,
    offer: Availability,
    old: Arc<Harness>,
    new: Arc<Harness>,
    primary_dials: AtomicUsize,
    running: mpsc::UnboundedSender<Running>,
    candidate_failures: Arc<StdMutex<Vec<bool>>>,
    /// What the Endpoint reports, joined as its Forwarding joins them.
    relays: Arc<crate::endpoint::links::JoinedRelays>,
}

impl RolloutDial {
    fn dial(
        &self,
        relay: &Arc<Harness>,
        expected: Option<RelayRuntimeGeneration>,
    ) -> BoxFuture<'static, TunnelAttemptOutcome> {
        let (relay, key, offer, running, failures, relays) = (
            relay.clone(),
            self.key.clone(),
            self.offer,
            self.running.clone(),
            self.candidate_failures.clone(),
            self.relays.clone(),
        );
        Box::pin(async move {
            let mut peer = match relay.try_join_generation(&key, offer, expected).await {
                Ok(peer) => peer,
                Err(error) => {
                    failures
                        .lock()
                        .expect("failures")
                        .push(error.is_wrong_generation());
                    return TunnelAttemptOutcome::Retryable(TunnelAttemptFailure::unclassified(
                        error.to_string(),
                    ));
                }
            };
            TunnelAttemptOutcome::Connected {
                configured_relay_addr: RELAY_NAME.to_owned(),
                resolved_relay_addr: None,
                hints: peer.tunnel.replacement_hint(),
                run: Box::new(move |shutdown| {
                    Box::pin(async move {
                        peer.tunnel.release_credit();
                        let _joined = relays.join(
                            address(),
                            peer.tunnel.relay_generation(),
                            peer.tunnel.contexts(),
                            peer.tunnel.hosting().availability(),
                        );
                        let (arrived, visitors) = mpsc::unbounded_channel();
                        let _ = running.send(Running {
                            generation: peer.tunnel.relay_generation(),
                            availability: peer.tunnel.hosting().availability(),
                            contexts: peer.tunnel.contexts(),
                            visitors,
                        });
                        loop {
                            tokio::select! {
                                _ = shutdown.wait_started() => return Ok(()),
                                visitor = peer.tunnel.accept_tunnel_stream() => match visitor {
                                    Some(visitor) => { let _ = arrived.send(visitor); }
                                    None => {
                                        return Err(TunnelConnectionEnd::unclassified("closed"));
                                    }
                                }
                            }
                        }
                    })
                }),
            }
        })
    }
}

impl AddressWorkerDial for RolloutDial {
    fn establish(&self, _address: RelayAddress) -> BoxFuture<'static, TunnelAttemptOutcome> {
        self.primary_dials.fetch_add(1, Ordering::SeqCst);
        self.dial(&self.old, None)
    }

    fn establish_candidate(
        &self,
        _address: RelayAddress,
        expected: RelayRuntimeGeneration,
    ) -> BoxFuture<'static, TunnelAttemptOutcome> {
        self.dial(&self.new, Some(expected))
    }
}

fn address() -> RelayAddress {
    RelayAddress::parse(RELAY_NAME).expect("valid address")
}

/// A Managed Endpoint assigned one address, with both of its Relay runtimes.
struct Rollout {
    old: Arc<Harness>,
    new: Arc<Harness>,
    dial: Arc<RolloutDial>,
    running: mpsc::UnboundedReceiver<Running>,
    view: AddressControllerView,
    adapter: EndpointAssignmentAdapter,
    runtime: tokio::task::JoinHandle<Result<(), String>>,
}

impl Drop for Rollout {
    fn drop(&mut self) {
        self.runtime.abort();
    }
}

impl Rollout {
    async fn start(
        tunnels: &[(RelayTunnelConfig, PeerPolicy)],
        key: &GeneratedEndpointIdentity,
        offer: Availability,
    ) -> Self {
        Self::start_on(Arc::new(Harness::new(tunnels)), tunnels, key, offer).await
    }

    async fn start_on(
        old: Arc<Harness>,
        tunnels: &[(RelayTunnelConfig, PeerPolicy)],
        key: &GeneratedEndpointIdentity,
        offer: Availability,
    ) -> Self {
        let new = Arc::new(Harness::new(tunnels));
        let (started, running) = mpsc::unbounded_channel();
        let dial = Arc::new(RolloutDial {
            key: key.clone(),
            offer,
            old: old.clone(),
            new: new.clone(),
            primary_dials: AtomicUsize::new(0),
            running: started,
            candidate_failures: Arc::default(),
            relays: Arc::default(),
        });
        dial.relays.assign(vec![address()]);
        let worker_dial = dial.clone();
        let (mut controller, mut adapter) =
            AddressController::for_managed(Arc::new(move |address, control| {
                let dial = worker_dial.clone();
                Box::pin(run_address_worker(
                    address,
                    control,
                    dial,
                    Arc::new(SilentAddressWorkerHooks),
                    FixedBackoff(Duration::from_millis(20)),
                ))
            }));
        let view = controller.view();
        let runtime = tokio::spawn(async move { controller.run().await });
        adapter
            .apply(EndpointManagedInput {
                routing: crate::EndpointRouting::Local,
                relays: vec![address()],
                peers: Vec::new(),
            })
            .await
            .expect("applied");
        Self {
            old,
            new,
            dial,
            running,
            view,
            adapter,
            runtime,
        }
    }

    async fn next_running(&mut self) -> Running {
        timeout(STEP, self.running.recv())
            .await
            .expect("a connection joins")
            .expect("dial alive")
    }

    /// The generations the Managed state document names as joined at the one assigned address.
    async fn reported(&self) -> Vec<String> {
        let relays = self.dial.relays.reported();
        relays[format!("{RELAY_NAME}:443")]["joined"]
            .as_array()
            .expect("assigned address")
            .iter()
            .map(|generation| generation.as_str().expect("generation").to_owned())
            .collect()
    }

    fn converged(&self) -> bool {
        self.view.assignment_convergence() == EndpointAssignmentConvergence::Converged
    }

    fn primary_dials(&self) -> usize {
        self.dial.primary_dials.load(Ordering::SeqCst)
    }
}

/// Place one Visitor through `relay` and require `host` to receive it.
async fn visitor_reaches(relay: &Harness, host: &mut Running) {
    let connection = timeout(STEP, async {
        loop {
            if let Some(connection) = relay.visitor_route("home.example.test").await {
                return connection;
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("a placeable host");
    let mut visitor = connection.open_tunnel_stream(STEP).await.expect("credit");
    visitor.write_all(b"visitor").await.expect("write");
    let mut received = timeout(STEP, host.visitors.recv())
        .await
        .expect("the Visitor arrives")
        .expect("running");
    let mut bytes = [0; 7];
    received.read_exact(&mut bytes).await.expect("read");
    assert_eq!(&bytes, b"visitor");
}

#[tokio::test]
async fn one_connection_per_address_carries_every_role_through_a_replacement() {
    let (home, laptop) = (key(), key());
    let tunnels = [tunnel(
        "home",
        Some("home.example.test"),
        &[&home],
        Some(&[&laptop, &home]),
    )];
    let mut rollout = Rollout::start(&tunnels, &home, BOTH).await;
    let mut primary = rollout.next_running().await;
    assert_eq!(*primary.availability.borrow(), BOTH);
    visitor_reaches(&rollout.old, &mut primary).await;
    let caller = rollout.old.join(&laptop, NONE).await;
    caller.reaches_on(&home, &primary.contexts).await;
    assert_eq!(
        rollout.old.router.active_connection_count().await,
        2,
        "Visitors and links share one primary beside the caller"
    );

    rollout
        .old
        .events
        .set_replacement_generation(Some(rollout.new.generation));
    let mut joined = rollout.next_running().await;
    assert_eq!(joined.generation, rollout.new.generation);
    // Both carry work during the overlap, and each takes a slot.
    visitor_reaches(&rollout.old, &mut primary).await;
    visitor_reaches(&rollout.new, &mut joined).await;
    let caller = rollout.new.join(&laptop, NONE).await;
    caller.reaches_on(&home, &joined.contexts).await;
    let mut both = [rollout.old.generation, rollout.new.generation].map(|g| g.to_string());
    both.sort_unstable();
    assert_eq!(rollout.reported().await, both);

    // The old Relay goes away. The replacement takes over without another dial.
    rollout.old.router.close_all(b"replaced").await;
    rollout.old.settled(0).await;
    timeout(STEP, async {
        while rollout.reported().await != [rollout.new.generation.to_string()] {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("only the replacement is reported");
    assert!(rollout.converged());
    assert_eq!(rollout.primary_dials(), 1);
    visitor_reaches(&rollout.new, &mut joined).await;
    caller.reaches_on(&home, &joined.contexts).await;
}

#[tokio::test]
async fn another_spelling_of_the_address_is_the_same_primary() {
    let home = key();
    let tunnels = [tunnel(
        "home",
        Some("home.example.test"),
        &[&home],
        Some(&[]),
    )];
    let mut rollout = Rollout::start(&tunnels, &home, BOTH).await;
    let mut primary = rollout.next_running().await;
    for spelling in [
        format!("{RELAY_NAME}:443"),
        RELAY_NAME.to_uppercase(),
        format!("{}:443", RELAY_NAME.to_uppercase()),
    ] {
        rollout
            .adapter
            .apply(EndpointManagedInput {
                routing: crate::EndpointRouting::Local,
                relays: vec![RelayAddress::parse(&spelling).expect("valid address")],
                peers: Vec::new(),
            })
            .await
            .expect("applied");
        assert!(
            timeout(BRIEF, rollout.running.recv()).await.is_err(),
            "{spelling}: no second connection"
        );
    }
    assert_eq!(rollout.primary_dials(), 1);
    assert_eq!(rollout.old.router.active_connection_count().await, 1);
    visitor_reaches(&rollout.old, &mut primary).await;
}

#[tokio::test]
async fn a_caller_is_replaced_the_same_way_and_hosts_nothing() {
    let (home, laptop) = (key(), key());
    let tunnels = [tunnel("home", None, &[&home], Some(&[&laptop]))];
    let mut rollout = Rollout::start(&tunnels, &laptop, NONE).await;
    assert_eq!(*rollout.next_running().await.availability.borrow(), NONE);
    rollout
        .old
        .events
        .set_replacement_generation(Some(rollout.new.generation));
    let joined = rollout.next_running().await;
    assert_eq!(
        (joined.generation, *joined.availability.borrow()),
        (rollout.new.generation, NONE)
    );
    let host = rollout.new.join(&home, PEER).await;
    let caller = rollout.new.join(&laptop, NONE).await;
    caller.reaches(&home, &host).await;
    assert_eq!(
        rollout.new.router.reported_tunnel_connections().await,
        [("home".to_owned(), 1)]
    );
}

/// Wait until both ends of `key`'s one connection to `relay` carry links.
async fn links_ready(relay: &Harness, key: &GeneratedEndpointIdentity, endpoint: &Contexts) {
    carries_links(endpoint).await;
    for connection in relay.router.connections_of(&key.endpoint_identity).await {
        carries_links(&connection.contexts()).await;
    }
}

#[tokio::test]
async fn a_call_follows_its_address_to_the_replacement() {
    let (home, laptop) = (key(), key());
    let tunnels = [tunnel("home", None, &[&home], Some(&[&laptop]))];
    let mut rollout = Rollout::start(&tunnels, &laptop, NONE).await;
    let mut on_old = Host::honest(&rollout.old, &home).await;
    let mut on_new = Host::honest(&rollout.new, &home).await;
    let caller = Caller::new(&laptop);
    caller.assign(&[RELAY_NAME]);
    let primary = rollout.next_running().await;
    let _primary = caller.relays.join(
        address(),
        primary.generation,
        primary.contexts.clone(),
        primary.availability.clone(),
    );
    links_ready(&rollout.old, &laptop, &primary.contexts).await;
    let first = caller.link(&home).await.expect("through the primary");
    let hosted = on_old.link().await;

    rollout
        .old
        .events
        .set_replacement_generation(Some(rollout.new.generation));
    let joined = rollout.next_running().await;
    let _joined = caller.relays.join(
        address(),
        joined.generation,
        joined.contexts.clone(),
        joined.availability.clone(),
    );
    links_ready(&rollout.new, &laptop, &joined.contexts).await;
    let shared = caller.link(&home).await.expect("ready");
    assert!(Arc::ptr_eq(&first, &shared), "the primary still works");
    first.exchanges_with(&hosted).await;

    rollout.old.router.close_all(b"replaced").await;
    first.ended().await;
    let second = caller.link(&home).await.expect("through the replacement");
    second.exchanges_with(&on_new.link().await).await;
    assert_eq!(rollout.primary_dials(), 1);
}

#[tokio::test]
async fn a_hint_withdrawn_during_the_join_abandons_the_candidate() {
    let (home, laptop) = (key(), key());
    let tunnels = [tunnel(
        "home",
        Some("home.example.test"),
        &[&home],
        Some(&[&laptop]),
    )];
    let mut rollout = Rollout::start(&tunnels, &home, BOTH).await;
    let mut primary = rollout.next_running().await;

    // The new Relay holds the offer undecided.
    let (reached, resume) = rollout.new.router.pause_next_registration();
    rollout
        .old
        .events
        .set_replacement_generation(Some(rollout.new.generation));
    timeout(STEP, reached)
        .await
        .expect("the candidate offers")
        .expect("paused");
    assert_eq!(
        rollout.reported().await,
        [rollout.old.generation.to_string()],
        "an unacknowledged candidate is not reported"
    );
    rollout.old.events.set_replacement_generation(None);
    assert!(
        timeout(BRIEF, rollout.running.recv()).await.is_err(),
        "never ready"
    );
    resume.send(()).expect("resume");
    assert!(matches!(
        rollout.new.refusal().await,
        JoinRefusal::Failed(_)
    ));
    rollout.new.settled(0).await;
    assert!(
        rollout
            .new
            .visitor_route("home.example.test")
            .await
            .is_none()
    );
    assert!(rollout.converged());
    visitor_reaches(&rollout.old, &mut primary).await;
    assert_eq!(rollout.primary_dials(), 1);
}

#[tokio::test]
async fn a_candidate_that_reaches_another_generation_never_offers() {
    let home = key();
    let tunnels = [tunnel("home", Some("home.example.test"), &[&home], None)];
    let mut rollout = Rollout::start(&tunnels, &home, VISITOR).await;
    let mut primary = rollout.next_running().await;
    rollout
        .old
        .events
        .set_replacement_generation(Some(RelayRuntimeGeneration::generate()));
    // Two failures, so at least one whole attempt ended and was retried.
    for _ in 0..2 {
        assert!(matches!(
            rollout.new.refusal().await,
            JoinRefusal::Failed(_)
        ));
    }
    assert!(
        rollout
            .dial
            .candidate_failures
            .lock()
            .expect("failures")
            .iter()
            .all(|wrong_generation| *wrong_generation)
    );
    assert_eq!(rollout.new.router.active_connection_count().await, 0);
    assert_eq!(
        rollout.reported().await,
        [rollout.old.generation.to_string()]
    );
    visitor_reaches(&rollout.old, &mut primary).await;
}

#[tokio::test]
async fn an_unacknowledged_primary_is_not_ready() {
    let home = key();
    let tunnels = [tunnel("home", Some("home.example.test"), &[&home], None)];
    let old = Arc::new(Harness::new(&tunnels));
    let (reached, resume) = old.router.pause_next_registration();
    let mut rollout = Rollout::start_on(old, &tunnels, &home, VISITOR).await;
    timeout(STEP, reached)
        .await
        .expect("the primary offers")
        .expect("paused");
    assert!(!rollout.converged());
    assert!(rollout.reported().await.is_empty());
    assert!(
        rollout
            .old
            .visitor_route("home.example.test")
            .await
            .is_none()
    );
    resume.send(()).expect("resume");
    let mut primary = rollout.next_running().await;
    assert!(rollout.converged());
    visitor_reaches(&rollout.old, &mut primary).await;
}
