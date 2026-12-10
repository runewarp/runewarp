//! Endpoint **Address controller** owning the complete assigned **Relay address**
//! lifecycle: maintenance intent, address workers, **Retiring**, **Assignment
//! convergence**, managed apply acknowledgment, fatal worker completion, static
//! **Endpoint readiness** policy, the address-worker budget, and shutdown draining.
//!
//! Static Endpoint startup seeds the controller from configured **Relay addresses**
//! via [`AddressController::for_static`] and [`AddressController::seed_configured`].
//! Managed-session reconciliation drives the same seam through
//! [`AddressController::for_managed`], which returns a
//! [`crate::EndpointAssignmentAdapter`] wired to the controller's internal apply loop.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use futures_util::future::BoxFuture;
use futures_util::stream::{FuturesUnordered, StreamExt};
use tokio::sync::{mpsc, watch};

use super::assignment_convergence::{
    CarryingCredit, EndpointAssignmentConvergence, EndpointAssignmentConvergenceTracker,
};
use super::managed_adapter::EndpointAssignmentApply;
use crate::RelayAddress;
use crate::shutdown::{OrderlyShutdown, ShutdownMode, ShutdownTransition};

/// Most address workers, Maintaining and Retiring together, one controller keeps: twice the
/// largest assignment, so an assignment always fits beside the Retiring workers of the one
/// before it.
pub(crate) const MAX_ADDRESS_WORKERS: usize =
    2 * crate::relay_address::MAX_ENDPOINT_RELAY_ADDRESSES;

/// Spawns one address worker for a normalized **Relay address**.
pub type AddressWorkerFactory = Arc<
    dyn Fn(RelayAddress, AddressWorkerControl) -> BoxFuture<'static, Result<(), String>>
        + Send
        + Sync,
>;

/// Whether the controller should keep maintaining a Tunnel connection for an address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MaintenanceIntent {
    /// Dial and reconnect as needed.
    Maintain,
    /// Stop dialing and reconnecting. In Managed mode, leave any live connection until remote
    /// close, process shutdown, or the controller closes it to stay within
    /// [`MAX_ADDRESS_WORKERS`]. In Static mode, withdraw it gracefully and then close it (see
    /// [`AddressWorkerControl::retire_withdraws`]).
    Retire,
}

/// Per-worker control channels observed by an address worker.
#[derive(Clone, Debug)]
pub struct AddressWorkerControl {
    maintenance: watch::Receiver<MaintenanceIntent>,
    shutdown: watch::Receiver<bool>,
    orderly: OrderlyShutdown,
    ready_logged: Arc<AtomicBool>,
    endpoint_ready_enabled: bool,
    convergence: Option<EndpointAssignmentConvergenceTracker>,
    retire_withdraws: bool,
}

impl AddressWorkerControl {
    /// Endpoint-instance shutdown mode and graceful deadline shared by every worker. It starts
    /// before [`Self::shutdown_requested`] becomes true.
    pub fn orderly_shutdown(&self) -> OrderlyShutdown {
        self.orderly.clone()
    }

    pub fn maintenance_intent(&self) -> MaintenanceIntent {
        *self.maintenance.borrow()
    }

    /// Whether Retire withdraws a live Tunnel connection from placement and then closes it, as
    /// Static mode does for an address a config reload removed. Otherwise a Retiring connection
    /// stays live until remote close, process shutdown, or a budget close.
    pub fn retire_withdraws(&self) -> bool {
        self.retire_withdraws
    }

    /// A receiver whose `changed()` fires only for intent changes after this call.
    ///
    /// A plain clone would inherit this handle's never-advanced version and report earlier
    /// Retire / re-adopt transitions as fresh changes.
    pub fn subscribe_maintenance(&self) -> watch::Receiver<MaintenanceIntent> {
        let mut maintenance = self.maintenance.clone();
        maintenance.mark_unchanged();
        maintenance
    }

    pub fn shutdown_requested(&self) -> bool {
        *self.shutdown.borrow()
    }

    /// A receiver whose `changed()` fires only for shutdown requests after this call.
    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        let mut shutdown = self.shutdown.clone();
        shutdown.mark_unchanged();
        shutdown
    }

    /// Returns true exactly once across all workers for the one-shot Endpoint-ready log.
    ///
    /// Managed mode disables this so **Endpoint assignment convergence** replaces the static
    /// one-shot Endpoint-ready event.
    pub fn claim_endpoint_ready_log(&self) -> bool {
        self.endpoint_ready_enabled && !self.ready_logged.swap(true, Ordering::SeqCst)
    }

    /// Record that this worker reached Connected. Returns the new **Endpoint assignment
    /// convergence** when it changed. No-op in static mode (no tracker).
    pub fn observe_connected(
        &self,
        address: &RelayAddress,
    ) -> Option<EndpointAssignmentConvergence> {
        self.convergence
            .as_ref()
            .and_then(|tracker| tracker.mark_connected(address))
    }

    /// Record a connection carrying Visitor credit for the Managed state document until the
    /// guard drops. `None` in static mode, which reports nothing.
    pub(crate) fn carrying_credit(
        &self,
        address: &RelayAddress,
        generation: crate::tunnel::RelayRuntimeGeneration,
    ) -> Option<CarryingCredit> {
        self.convergence
            .as_ref()
            .map(|tracker| tracker.carrying_credit(address, generation))
    }

    /// Record that this worker lost Connected. Returns the new **Endpoint assignment
    /// convergence** when it changed. No-op in static mode (no tracker).
    pub fn observe_disconnected(
        &self,
        address: &RelayAddress,
    ) -> Option<EndpointAssignmentConvergence> {
        self.convergence
            .as_ref()
            .and_then(|tracker| tracker.mark_disconnected(address))
    }
}

struct WorkerSlot {
    maintenance_tx: watch::Sender<MaintenanceIntent>,
    generation: u64,
    /// Order in which the worker last became Retiring; `None` while Maintaining.
    retired: Option<u64>,
    task: tokio::task::AbortHandle,
}

type RunningWorker = BoxFuture<'static, (RelayAddress, u64, Result<(), String>)>;

/// How the controller was constructed and which subsystems are active.
enum ControllerMode {
    /// Lightweight intent/slot tests via [`AddressController::new`] + [`AddressController::add`]
    /// / [`AddressController::seed_static`].
    Manual {
        endpoint_ready_enabled: bool,
        convergence: Option<EndpointAssignmentConvergenceTracker>,
    },
    /// Static Endpoint startup via [`AddressController::for_static`]: factory-driven seeding,
    /// **Endpoint readiness** enabled, and a config-reload apply channel with no convergence
    /// acknowledgement.
    Static {
        factory: AddressWorkerFactory,
        apply_tx: mpsc::UnboundedSender<Vec<RelayAddress>>,
        apply_rx: Option<mpsc::UnboundedReceiver<Vec<RelayAddress>>>,
    },
    /// Managed-session reconciliation via [`AddressController::for_managed`]: factory,
    /// apply channel, and **Endpoint assignment convergence**; **Endpoint readiness** disabled.
    Managed {
        factory: AddressWorkerFactory,
        apply_rx: Option<mpsc::UnboundedReceiver<EndpointAssignmentApply>>,
        convergence: EndpointAssignmentConvergenceTracker,
    },
}

/// Owns address-worker lifecycle keyed by normalized **Relay address**.
pub struct AddressController {
    workers: HashMap<RelayAddress, WorkerSlot>,
    running: FuturesUnordered<RunningWorker>,
    ready_logged: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
    orderly: OrderlyShutdown,
    next_generation: u64,
    next_retirement: u64,
    mode: ControllerMode,
    shared_worker_count: Arc<AtomicUsize>,
}

/// Read-only observation handle for integration tests and harnesses.
#[derive(Clone, Debug)]
pub struct AddressControllerView {
    convergence: Option<EndpointAssignmentConvergenceTracker>,
    worker_count: Arc<AtomicUsize>,
}

impl AddressControllerView {
    /// Current **Endpoint assignment convergence**. Static mode without a tracker is always
    /// [`EndpointAssignmentConvergence::Converged`].
    pub fn assignment_convergence(&self) -> EndpointAssignmentConvergence {
        self.convergence
            .as_ref()
            .map(EndpointAssignmentConvergenceTracker::current)
            .unwrap_or(EndpointAssignmentConvergence::Converged)
    }

    /// Number of live address-worker slots.
    pub fn worker_count(&self) -> usize {
        self.worker_count.load(Ordering::SeqCst)
    }
}

/// Signals process shutdown to every address worker without borrowing the controller mutably.
#[derive(Clone, Debug)]
pub struct AddressControllerShutdown {
    shutdown_tx: watch::Sender<bool>,
    orderly: OrderlyShutdown,
}

impl AddressControllerShutdown {
    /// Stop immediately unless shutdown already started.
    pub fn request(self) {
        request_shutdown(&self.shutdown_tx, &self.orderly);
    }

    /// Start or escalate Endpoint shutdown in `mode`. Graceful withdraws every live Tunnel
    /// connection under one deadline; Fast closes at once and supersedes Graceful.
    pub fn begin(&self, mode: ShutdownMode) -> ShutdownTransition {
        let transition = match mode {
            ShutdownMode::Graceful => self.orderly.begin_graceful(),
            ShutdownMode::Fast => self.orderly.begin_fast(),
        };
        let _ = self.shutdown_tx.send(true);
        transition
    }

    /// The orderly shutdown this handle starts, for work that must stop once it does.
    pub(crate) fn orderly(&self) -> &OrderlyShutdown {
        &self.orderly
    }
}

/// Internal stops close at once, but never escalate a shutdown that already started: a failed
/// worker must not cut short the graceful drain of the others.
fn request_shutdown(shutdown_tx: &watch::Sender<bool>, orderly: &OrderlyShutdown) {
    if orderly.mode().is_none() {
        let _ = orderly.begin_fast();
    }
    let _ = shutdown_tx.send(true);
}

impl Default for AddressController {
    fn default() -> Self {
        Self::new()
    }
}

impl AddressController {
    fn new_with_mode(mode: ControllerMode) -> Self {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        Self {
            workers: HashMap::new(),
            running: FuturesUnordered::new(),
            ready_logged: Arc::new(AtomicBool::new(false)),
            shutdown_tx,
            shutdown_rx,
            orderly: OrderlyShutdown::new(
                std::time::Duration::ZERO,
                crate::relay::QUIC_CLOSE_FLUSH_DURATION,
            ),
            next_generation: 1,
            next_retirement: 0,
            mode,
            shared_worker_count: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn new() -> Self {
        Self::new_with_mode(ControllerMode::Manual {
            endpoint_ready_enabled: true,
            convergence: None,
        })
    }

    /// Static Endpoint controller with **Endpoint readiness** enabled. Config reloads replace
    /// its addresses through `static_relays`.
    pub fn for_static(factory: AddressWorkerFactory) -> Self {
        let (apply_tx, apply_rx) = mpsc::unbounded_channel();
        Self::new_with_mode(ControllerMode::Static {
            factory,
            apply_tx,
            apply_rx: Some(apply_rx),
        })
    }

    /// Handle that replaces a Static controller's configured **Relay addresses** while
    /// [`Self::run`] drives it. `None` outside Static mode.
    pub(crate) fn static_relays(&self) -> Option<StaticRelays> {
        match &self.mode {
            ControllerMode::Static { apply_tx, .. } => Some(StaticRelays {
                apply_tx: apply_tx.clone(),
            }),
            ControllerMode::Manual { .. } | ControllerMode::Managed { .. } => None,
        }
    }

    /// Managed Endpoint controller with **Endpoint assignment convergence** tracking and an apply
    /// channel owned by [`Self::run`]. Disables the static one-shot **Endpoint readiness** log.
    ///
    /// Production obtains [`crate::EndpointAssignmentAdapter`] only through this constructor.
    pub fn for_managed(factory: AddressWorkerFactory) -> (Self, crate::EndpointAssignmentAdapter) {
        let (apply_tx, apply_rx) = mpsc::unbounded_channel();
        let convergence = EndpointAssignmentConvergenceTracker::new();
        let adapter = crate::EndpointAssignmentAdapter::new(apply_tx, convergence.clone());
        let controller = Self::new_with_mode(ControllerMode::Managed {
            factory,
            apply_rx: Some(apply_rx),
            convergence,
        });
        (controller, adapter)
    }

    /// Set the Endpoint-instance graceful withdrawal window. Call before seeding workers.
    pub fn with_graceful_shutdown_duration(mut self, duration: std::time::Duration) -> Self {
        self.orderly = OrderlyShutdown::new(duration, crate::relay::QUIC_CLOSE_FLUSH_DURATION);
        self
    }

    fn factory(&self) -> Option<&AddressWorkerFactory> {
        match &self.mode {
            ControllerMode::Manual { .. } => None,
            ControllerMode::Static { factory, .. } | ControllerMode::Managed { factory, .. } => {
                Some(factory)
            }
        }
    }

    fn convergence_tracker(&self) -> Option<&EndpointAssignmentConvergenceTracker> {
        match &self.mode {
            ControllerMode::Manual { convergence, .. } => convergence.as_ref(),
            ControllerMode::Static { .. } => None,
            ControllerMode::Managed { convergence, .. } => Some(convergence),
        }
    }

    fn endpoint_ready_enabled(&self) -> bool {
        match &self.mode {
            ControllerMode::Manual {
                endpoint_ready_enabled,
                ..
            } => *endpoint_ready_enabled,
            ControllerMode::Static { .. } => true,
            ControllerMode::Managed { .. } => false,
        }
    }

    /// Clone a read-only view for observing worker count and **Endpoint assignment convergence**
    /// from another task (for example integration-test harnesses).
    pub fn view(&self) -> AddressControllerView {
        AddressControllerView {
            convergence: self.convergence_tracker().cloned(),
            worker_count: Arc::clone(&self.shared_worker_count),
        }
    }

    pub fn worker_count(&self) -> usize {
        self.workers.len()
    }

    /// Current **Endpoint assignment convergence**. Static mode without a tracker is always
    /// [`EndpointAssignmentConvergence::Converged`].
    pub fn assignment_convergence(&self) -> EndpointAssignmentConvergence {
        self.convergence_tracker()
            .map(EndpointAssignmentConvergenceTracker::current)
            .unwrap_or(EndpointAssignmentConvergence::Converged)
    }

    /// True while at least one address-worker future is still outstanding.
    pub fn has_inflight_workers(&self) -> bool {
        !self.running.is_empty()
    }

    pub fn contains(&self, address: &RelayAddress) -> bool {
        self.workers.contains_key(address)
    }

    pub fn maintenance_intent(&self, address: &RelayAddress) -> Option<MaintenanceIntent> {
        self.workers
            .get(address)
            .map(|slot| *slot.maintenance_tx.borrow())
    }

    /// Seed workers from the configured **Relay address** set using the stored factory.
    ///
    /// No-op when no factory was configured (for example outside [`Self::for_static`]).
    pub fn seed_configured(&mut self, addresses: impl IntoIterator<Item = RelayAddress>) {
        let Some(factory) = self.factory() else {
            return;
        };
        let factory = factory.clone();
        for address in addresses {
            let _ = self.add_with_factory(address, &factory);
        }
    }

    /// Seed workers from the static configured Relay address set.
    pub fn seed_static<F, Fut>(
        &mut self,
        addresses: impl IntoIterator<Item = RelayAddress>,
        mut spawn: F,
    ) where
        F: FnMut(RelayAddress, AddressWorkerControl) -> Fut,
        Fut: Future<Output = Result<(), String>> + Send + 'static,
    {
        for address in addresses {
            let _ = self.add(address, &mut spawn);
        }
    }

    /// Start maintaining `address`, or re-adopt a live Retiring worker for it.
    ///
    /// Returns `false` when a live Maintain worker already exists (duplicate prevention).
    /// If a previous worker has already exited but has not been reaped yet, the stale
    /// slot is replaced by a newly spawned worker.
    pub fn add<F, Fut>(&mut self, address: RelayAddress, spawn: F) -> bool
    where
        F: FnOnce(RelayAddress, AddressWorkerControl) -> Fut,
        Fut: Future<Output = Result<(), String>> + Send + 'static,
    {
        if let Some(slot) = self.workers.get(&address) {
            if slot.is_live() {
                let current = *slot.maintenance_tx.borrow();
                if current == MaintenanceIntent::Maintain {
                    return false;
                }
                if self.re_adopt(&address) {
                    return true;
                }
            }
            // The slot's worker has exited, or is withdrawing and cannot be re-adopted. A
            // withdrawing worker runs on untracked until it ends.
            self.workers.remove(&address);
            self.decrement_shared_worker_count();
        }

        self.spawn_worker(address, spawn);
        true
    }

    fn add_with_factory(&mut self, address: RelayAddress, factory: &AddressWorkerFactory) -> bool {
        let factory = factory.clone();
        self.add(address, move |addr, control| factory(addr, control))
    }

    /// Stop maintaining `address`.
    ///
    /// Establishing / reconnecting workers should exit after observing
    /// [`MaintenanceIntent::Retire`]. Connected workers stay Retiring until remote
    /// closure, process shutdown, or a budget close. Returns `false` when no live worker
    /// exists.
    pub fn remove(&mut self, address: &RelayAddress) -> bool {
        let Some(slot) = self.workers.get_mut(address) else {
            return false;
        };
        if !slot.is_live() {
            return false;
        }
        if slot.retired.is_none() {
            slot.retired = Some(self.next_retirement);
            self.next_retirement += 1;
        }
        let _ = slot.maintenance_tx.send(MaintenanceIntent::Retire);
        true
    }

    /// Restore maintenance for a live Retiring address without starting a second dial loop.
    ///
    /// Returns `false` when no live Retiring worker exists for `address`, and always in Static
    /// mode: a Retiring Static worker is withdrawing its Tunnel connections, which cannot be
    /// undone, so adding the address back starts a fresh worker beside it.
    pub fn re_adopt(&mut self, address: &RelayAddress) -> bool {
        if matches!(self.mode, ControllerMode::Static { .. }) {
            return false;
        }
        let Some(slot) = self.workers.get_mut(address) else {
            return false;
        };
        if !slot.is_live() || *slot.maintenance_tx.borrow() != MaintenanceIntent::Retire {
            return false;
        }
        slot.retired = None;
        let _ = slot.maintenance_tx.send(MaintenanceIntent::Maintain);
        true
    }

    /// Replace maintenance intent with `desired` using the stored factory.
    fn replace_intent_with_factory(
        &mut self,
        desired: &[RelayAddress],
        factory: &AddressWorkerFactory,
    ) {
        let factory = factory.clone();
        self.replace_intent(desired, move |addr, control| factory(addr, control));
    }

    /// Replace maintenance intent with `desired`.
    ///
    /// Dispatches removals, re-adoptions, and additions without waiting for network
    /// convergence. Addresses already Retiring and absent from `desired` stay Retiring.
    pub fn replace_intent<F, Fut>(&mut self, desired: &[RelayAddress], mut spawn: F)
    where
        F: FnMut(RelayAddress, AddressWorkerControl) -> Fut,
        Fut: Future<Output = Result<(), String>> + Send + 'static,
    {
        let desired_set: HashSet<RelayAddress> = desired.iter().cloned().collect();
        let existing: Vec<RelayAddress> = self.workers.keys().cloned().collect();
        for address in existing {
            if desired_set.contains(&address) {
                if self.maintenance_intent(&address) == Some(MaintenanceIntent::Retire)
                    && !self.re_adopt(&address)
                {
                    self.workers.remove(&address);
                    self.decrement_shared_worker_count();
                }
            } else if self.maintenance_intent(&address) == Some(MaintenanceIntent::Maintain) {
                let _ = self.remove(&address);
            }
        }
        for address in desired {
            if !self.contains(address) || !self.worker_is_live(address) {
                let _ = self.add(address.clone(), &mut spawn);
            }
        }
    }

    pub fn request_shutdown(&self) {
        request_shutdown(&self.shutdown_tx, &self.orderly);
    }

    /// Cloneable handle for signaling process shutdown without borrowing the controller mutably.
    pub fn shutdown_handle(&self) -> AddressControllerShutdown {
        AddressControllerShutdown {
            shutdown_tx: self.shutdown_tx.clone(),
            orderly: self.orderly.clone(),
        }
    }

    /// Drive the controller event loop.
    ///
    /// Manual mode is equivalent to [`Self::run_until_idle`]. Static mode selects on config
    /// reload applies, worker completions, and shutdown. Managed mode selects on assignment
    /// applies, worker completions, and shutdown.
    pub async fn run(&mut self) -> Result<(), String> {
        match &mut self.mode {
            ControllerMode::Static {
                factory, apply_rx, ..
            } => {
                let Some(mut apply_rx) = apply_rx.take() else {
                    return self.run_until_idle().await;
                };
                let factory = factory.clone();
                let mut shutdown_rx = self.shutdown_rx.clone();
                loop {
                    if !self.has_inflight_workers() {
                        return Ok(());
                    }
                    tokio::select! {
                        biased;
                        Some(addresses) = apply_rx.recv() => {
                            self.replace_intent_with_factory(&addresses, &factory);
                        }
                        completion = self.next_completion() => {
                            if let Some(Err((_address, error))) = completion {
                                self.request_shutdown();
                                return self.drain_workers_preserving(Some(error)).await;
                            }
                        }
                        changed = shutdown_rx.changed() => {
                            if changed.is_err() || *shutdown_rx.borrow() {
                                return self.run_until_idle().await;
                            }
                        }
                    }
                }
            }
            ControllerMode::Managed {
                factory,
                apply_rx,
                convergence,
            } => {
                let Some(mut apply_rx) = apply_rx.take() else {
                    return self.run_until_idle().await;
                };
                let factory = factory.clone();
                let convergence = convergence.clone();
                let mut shutdown_rx = self.shutdown_rx.clone();

                loop {
                    let drive_workers = self.has_inflight_workers();
                    tokio::select! {
                        biased;
                        apply = apply_rx.recv() => {
                            let Some(EndpointAssignmentApply { addresses, done }) = apply else {
                                self.request_shutdown();
                                return self.run_until_idle().await;
                            };
                            let status = convergence
                                .set_assigned(&addresses)
                                .unwrap_or_else(|| convergence.current());
                            crate::runtime_log::endpoint_assignment_convergence(status);
                            self.replace_intent_with_factory(&addresses, &factory);
                            let _ = done.send(Ok(()));
                        }
                        completion = self.next_completion(), if drive_workers => {
                            match completion {
                                Some(Ok(_)) => {}
                                Some(Err((_address, error))) => {
                                    self.request_shutdown();
                                    return self.drain_workers_preserving(Some(error)).await;
                                }
                                None => {}
                            }
                        }
                        changed = shutdown_rx.changed() => {
                            if changed.is_err() || *shutdown_rx.borrow() {
                                return self.run_until_idle().await;
                            }
                        }
                    }
                }
            }
            ControllerMode::Manual { .. } => self.run_until_idle().await,
        }
    }

    /// Wait for the next current worker completion and drop its slot.
    ///
    /// Completions from workers that were already replaced are ignored so a stale
    /// exit cannot clear a respawned slot. Unexpected worker failures are returned
    /// as `Err`. Clean completion is `Ok`.
    pub async fn next_completion(
        &mut self,
    ) -> Option<Result<RelayAddress, (RelayAddress, String)>> {
        while let Some((address, generation, result)) = self.running.next().await {
            let is_current = self
                .workers
                .get(&address)
                .is_some_and(|slot| slot.generation == generation);
            if !is_current {
                continue;
            }
            self.workers.remove(&address);
            self.decrement_shared_worker_count();
            return Some(match result {
                Ok(()) => Ok(address),
                Err(error) => Err((address, error)),
            });
        }
        None
    }

    /// Drive workers until every slot has completed, or one fails unexpectedly.
    pub async fn run_until_idle(&mut self) -> Result<(), String> {
        self.drain_workers_preserving(None).await
    }

    async fn drain_workers_preserving(
        &mut self,
        mut first_error: Option<String>,
    ) -> Result<(), String> {
        while self.worker_count() > 0 || !self.running.is_empty() {
            match self.next_completion().await {
                Some(Ok(_)) => {}
                Some(Err((_address, error))) => {
                    if first_error.is_none() {
                        self.request_shutdown();
                    }
                    first_error.get_or_insert(error);
                }
                None => break,
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    fn worker_is_live(&self, address: &RelayAddress) -> bool {
        self.workers.get(address).is_some_and(WorkerSlot::is_live)
    }

    fn increment_shared_worker_count(&self) {
        self.shared_worker_count.fetch_add(1, Ordering::SeqCst);
    }

    fn decrement_shared_worker_count(&self) {
        self.shared_worker_count.fetch_sub(1, Ordering::SeqCst);
    }

    fn spawn_worker<F, Fut>(&mut self, address: RelayAddress, spawn: F)
    where
        F: FnOnce(RelayAddress, AddressWorkerControl) -> Fut,
        Fut: Future<Output = Result<(), String>> + Send + 'static,
    {
        let generation = self.next_generation;
        self.next_generation = self.next_generation.saturating_add(1);

        let (maintenance_tx, maintenance_rx) = watch::channel(MaintenanceIntent::Maintain);
        let control = AddressWorkerControl {
            maintenance: maintenance_rx,
            shutdown: self.shutdown_rx.clone(),
            orderly: self.orderly.clone(),
            ready_logged: Arc::clone(&self.ready_logged),
            endpoint_ready_enabled: self.endpoint_ready_enabled(),
            convergence: self.convergence_tracker().cloned(),
            retire_withdraws: matches!(self.mode, ControllerMode::Static { .. }),
        };
        let worker_address = address.clone();
        let future = spawn(address.clone(), control);
        let join = tokio::spawn(future);
        let task = join.abort_handle();
        self.running.push(Box::pin(async move {
            let result = match join.await {
                Ok(result) => result,
                Err(join_error) => Err(join_error.to_string()),
            };
            (worker_address, generation, result)
        }));
        self.workers.insert(
            address,
            WorkerSlot {
                maintenance_tx,
                generation,
                retired: None,
                task,
            },
        );
        self.increment_shared_worker_count();
        self.close_retiring_over_budget();
    }

    /// Close the oldest Retiring workers, by retirement order, until live workers fit
    /// [`MAX_ADDRESS_WORKERS`]. Maintaining workers are never closed here.
    ///
    /// Aborting the worker drops its Tunnel connections, which closes them at once. Its slot
    /// goes now, so a later assignment of the address starts a fresh worker.
    fn close_retiring_over_budget(&mut self) {
        let mut live = self.workers.values().filter(|slot| slot.is_live()).count();
        while live > MAX_ADDRESS_WORKERS {
            let Some(address) = self
                .workers
                .iter()
                .filter(|(_, slot)| slot.is_live())
                .filter_map(|(address, slot)| slot.retired.map(|retired| (retired, address)))
                .min_by_key(|(retired, _)| *retired)
                .map(|(_, address)| address.clone())
            else {
                return;
            };
            if let Some(slot) = self.workers.remove(&address) {
                slot.task.abort();
            }
            self.decrement_shared_worker_count();
            live -= 1;
            if let Some(tracker) = self.convergence_tracker()
                && let Some(status) = tracker.mark_disconnected(&address)
            {
                crate::runtime_log::endpoint_assignment_convergence(status);
            }
            crate::runtime_log::endpoint_tunnel_retiring_closed(&format!(
                "{}:{}",
                address.hostname().as_str(),
                address.port()
            ));
        }
    }
}

/// Replaces a Static controller's configured **Relay addresses**: added addresses start
/// dialing, kept ones are untouched, and removed ones retire. A Static worker that retires while
/// Connected withdraws its Tunnel connections from placement under the graceful shutdown
/// duration, then closes them.
#[derive(Clone, Debug)]
pub(crate) struct StaticRelays {
    apply_tx: mpsc::UnboundedSender<Vec<RelayAddress>>,
}

impl StaticRelays {
    /// A handle and the receiving end the controller would own, for tests of the sender.
    #[cfg(test)]
    pub(crate) fn channel() -> (Self, mpsc::UnboundedReceiver<Vec<RelayAddress>>) {
        let (apply_tx, apply_rx) = mpsc::unbounded_channel();
        (Self { apply_tx }, apply_rx)
    }

    /// Queue `addresses` as the new configured set. `false` once the controller has stopped.
    #[must_use]
    pub(crate) fn replace(&self, addresses: Vec<RelayAddress>) -> bool {
        self.apply_tx.send(addresses).is_ok()
    }
}

impl WorkerSlot {
    fn is_live(&self) -> bool {
        self.maintenance_tx.receiver_count() > 0
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use futures_util::FutureExt;
    use tokio::sync::{mpsc, oneshot, watch};
    use tokio::time::{sleep, timeout};

    use super::{
        AddressController, AddressWorkerControl, AddressWorkerFactory,
        EndpointAssignmentConvergence, MaintenanceIntent,
    };
    use crate::RelayAddress;
    use crate::managed_session::{ManagedSessionLimits, RoleAdapter};

    fn address(value: &str) -> RelayAddress {
        RelayAddress::parse(value).expect("test Relay address should parse")
    }

    async fn wait_until_or(label: &'static str, mut predicate: impl FnMut() -> bool) {
        if let Err(error) = timeout(Duration::from_secs(2), async {
            loop {
                if predicate() {
                    return;
                }
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        {
            panic!("{label}: {error}");
        }
    }

    async fn wait_until(predicate: impl FnMut() -> bool) {
        wait_until_or("condition", predicate).await;
    }

    fn shutdown_waiting_factory() -> AddressWorkerFactory {
        Arc::new(|_address, control| {
            async move {
                wait_for_shutdown(&control).await;
                Ok(())
            }
            .boxed()
        })
    }

    fn intent_echo_factory(
        intent_tx: mpsc::UnboundedSender<MaintenanceIntent>,
    ) -> AddressWorkerFactory {
        Arc::new(move |_address, control| {
            let intent_tx = intent_tx.clone();
            async move {
                let mut maintenance = control.subscribe_maintenance();
                let _ = intent_tx.send(control.maintenance_intent());
                loop {
                    if control.shutdown_requested() {
                        return Ok(());
                    }
                    tokio::select! {
                        changed = maintenance.changed() => {
                            if changed.is_err() {
                                return Ok(());
                            }
                            let _ = intent_tx.send(*maintenance.borrow());
                        }
                        _ = wait_for_shutdown(&control) => return Ok(()),
                    }
                }
            }
            .boxed()
        })
    }

    fn started_control_factory(
        started_tx: mpsc::UnboundedSender<AddressWorkerControl>,
    ) -> AddressWorkerFactory {
        Arc::new(move |_address, control| {
            let started_tx = started_tx.clone();
            async move {
                let observed = control.clone();
                let _ = started_tx.send(observed);
                wait_until_retired_or_shutdown(&control).await;
                Ok(())
            }
            .boxed()
        })
    }

    fn retention_tracking_factory(
        starts: Arc<AtomicUsize>,
        intent_tx: mpsc::UnboundedSender<MaintenanceIntent>,
    ) -> AddressWorkerFactory {
        Arc::new(move |_address, control| {
            let starts = Arc::clone(&starts);
            let intent_tx = intent_tx.clone();
            async move {
                starts.fetch_add(1, Ordering::SeqCst);
                let _ = intent_tx.send(control.maintenance_intent());
                let mut maintenance = control.subscribe_maintenance();
                loop {
                    if control.shutdown_requested()
                        || control.maintenance_intent() == MaintenanceIntent::Retire
                    {
                        return Ok(());
                    }
                    tokio::select! {
                        changed = maintenance.changed() => {
                            if changed.is_err() {
                                return Ok(());
                            }
                            let _ = intent_tx.send(*maintenance.borrow());
                        }
                        _ = wait_for_shutdown(&control) => return Ok(()),
                    }
                }
            }
            .boxed()
        })
    }

    async fn wait_for_connect_gate(
        control: &AddressWorkerControl,
        connect_tx: &watch::Sender<bool>,
    ) -> bool {
        let mut connect_rx = connect_tx.subscribe();
        loop {
            if control.shutdown_requested() {
                return false;
            }
            if *connect_rx.borrow_and_update() {
                return true;
            }
            if connect_rx.changed().await.is_err() {
                return false;
            }
        }
    }

    async fn wait_for_disconnect_gate(disconnect_tx: &watch::Sender<bool>) -> bool {
        let mut disconnect_rx = disconnect_tx.subscribe();
        loop {
            if *disconnect_rx.borrow_and_update() {
                return true;
            }
            if disconnect_rx.changed().await.is_err() {
                return false;
            }
        }
    }

    fn convergence_gated_factory(
        connect_gates: Arc<tokio::sync::Mutex<HashMap<RelayAddress, watch::Sender<bool>>>>,
        disconnect_gates: Arc<tokio::sync::Mutex<HashMap<RelayAddress, watch::Sender<bool>>>>,
    ) -> AddressWorkerFactory {
        Arc::new(move |relay_address, control| {
            let connect_gates = Arc::clone(&connect_gates);
            let disconnect_gates = Arc::clone(&disconnect_gates);
            async move {
                if let Some(connect_tx) = connect_gates.lock().await.get(&relay_address).cloned()
                    && !wait_for_connect_gate(&control, &connect_tx).await
                {
                    return Ok(());
                }
                let _ = control.observe_connected(&relay_address);

                let mut maintenance = control.subscribe_maintenance();
                loop {
                    if control.shutdown_requested()
                        || control.maintenance_intent() == MaintenanceIntent::Retire
                    {
                        let _ = control.observe_disconnected(&relay_address);
                        return Ok(());
                    }

                    let disconnect_tx = disconnect_gates.lock().await.get(&relay_address).cloned();

                    tokio::select! {
                        changed = maintenance.changed() => {
                            if changed.is_err()
                                || control.maintenance_intent() == MaintenanceIntent::Retire
                            {
                                let _ = control.observe_disconnected(&relay_address);
                                return Ok(());
                            }
                        }
                        _ = async {
                            match disconnect_tx {
                                Some(tx) => wait_for_disconnect_gate(&tx).await,
                                None => std::future::pending::<bool>().await,
                            }
                        } => {
                            let _ = control.observe_disconnected(&relay_address);
                        }
                        _ = wait_for_shutdown(&control) => {
                            let _ = control.observe_disconnected(&relay_address);
                            return Ok(());
                        }
                    }
                }
            }
            .boxed()
        })
    }

    async fn register_connect_gate(
        gates: &Arc<tokio::sync::Mutex<HashMap<RelayAddress, watch::Sender<bool>>>>,
        address: RelayAddress,
    ) -> watch::Sender<bool> {
        let (tx, _rx) = watch::channel(false);
        gates.lock().await.insert(address, tx.clone());
        tx
    }

    async fn parse_relays(addresses: &[RelayAddress]) -> Vec<RelayAddress> {
        let json_addresses: Vec<String> = addresses
            .iter()
            .map(|address| format!("{}:{}", address.hostname(), address.port()))
            .collect();
        crate::EndpointAssignmentAdapter::parse_input(
            &serde_json::json!({ "relays": json_addresses }).to_string(),
            &ManagedSessionLimits::default(),
        )
        .expect("input should parse")
        .relays
    }

    async fn apply_relays(
        adapter: &mut crate::EndpointAssignmentAdapter,
        addresses: &[RelayAddress],
    ) -> Vec<RelayAddress> {
        let applied = parse_relays(addresses).await;
        adapter
            .apply(crate::managed_session::EndpointManagedInput {
                relays: applied.clone(),
            })
            .await
            .expect("apply ok");
        applied
    }

    // --- existing low-level unit tests ---

    #[tokio::test]
    async fn seed_static_starts_one_worker_per_normalized_address() {
        let starts = Arc::new(AtomicUsize::new(0));
        let mut controller = AddressController::new();
        let starts_for_spawn = Arc::clone(&starts);
        controller.seed_static(
            [address("a.example.test"), address("b.example.test:9443")],
            move |_address, control| {
                starts_for_spawn.fetch_add(1, Ordering::SeqCst);
                async move {
                    wait_for_shutdown(&control).await;
                    Ok(())
                }
            },
        );

        assert_eq!(controller.worker_count(), 2);
        wait_until(|| starts.load(Ordering::SeqCst) == 2).await;

        controller.request_shutdown();
        controller
            .run_until_idle()
            .await
            .expect("shutdown should drain workers");
        assert_eq!(controller.worker_count(), 0);
    }

    #[tokio::test]
    async fn new_subscriptions_start_at_the_current_intent_and_shutdown() {
        use futures_util::FutureExt;
        let mut controller = AddressController::new();
        let target = address("tunnel.example.test");
        let (control_tx, control_rx) = tokio::sync::oneshot::channel();
        assert!(controller.add(target.clone(), move |_address, control| {
            let _ = control_tx.send(control.clone());
            async move {
                wait_for_shutdown(&control).await;
                Ok(())
            }
        }));
        let control = control_rx.await.unwrap();

        assert!(controller.remove(&target));
        assert!(controller.re_adopt(&target));
        let mut maintenance = control.subscribe_maintenance();
        assert!(
            maintenance.changed().now_or_never().is_none(),
            "an earlier Retire and re-adoption is not a change for a new subscriber"
        );

        controller.request_shutdown();
        let mut shutdown = control.subscribe_shutdown();
        assert!(shutdown.changed().now_or_never().is_none());
        assert!(control.shutdown_requested());
        controller.run_until_idle().await.unwrap();
    }

    #[tokio::test]
    async fn add_rejects_a_second_maintain_worker_for_the_same_address() {
        let starts = Arc::new(AtomicUsize::new(0));
        let mut controller = AddressController::new();
        let target = address("tunnel.example.test");
        let starts_for_spawn = Arc::clone(&starts);

        assert!(controller.add(target.clone(), {
            let starts_for_spawn = Arc::clone(&starts_for_spawn);
            move |_address, control| {
                starts_for_spawn.fetch_add(1, Ordering::SeqCst);
                async move {
                    wait_for_shutdown(&control).await;
                    Ok(())
                }
            }
        }));
        assert!(!controller.add(target.clone(), {
            let starts_for_spawn = Arc::clone(&starts_for_spawn);
            move |_address, control| {
                starts_for_spawn.fetch_add(1, Ordering::SeqCst);
                async move {
                    wait_for_shutdown(&control).await;
                    Ok(())
                }
            }
        }));

        wait_until(|| starts.load(Ordering::SeqCst) == 1).await;
        assert_eq!(controller.worker_count(), 1);
        assert_eq!(
            controller.maintenance_intent(&target),
            Some(MaintenanceIntent::Maintain)
        );

        controller.request_shutdown();
        controller
            .run_until_idle()
            .await
            .expect("shutdown should drain workers");
    }

    #[tokio::test]
    async fn add_respawns_after_a_worker_exits_before_completion_is_reaped() {
        let starts = Arc::new(AtomicUsize::new(0));
        let (exit_tx, exit_rx) = oneshot::channel::<()>();
        let mut controller = AddressController::new();
        let target = address("tunnel.example.test");
        let starts_for_spawn = Arc::clone(&starts);

        assert!(controller.add(target.clone(), {
            let starts_for_spawn = Arc::clone(&starts_for_spawn);
            move |_address, control| {
                starts_for_spawn.fetch_add(1, Ordering::SeqCst);
                async move {
                    let _ = exit_tx.send(());
                    drop(control);
                    Ok(())
                }
            }
        }));
        exit_rx.await.expect("first worker should exit");
        wait_until(|| starts.load(Ordering::SeqCst) == 1).await;
        assert!(controller.contains(&target));

        assert!(controller.add(target.clone(), {
            let starts_for_spawn = Arc::clone(&starts_for_spawn);
            move |_address, control| {
                starts_for_spawn.fetch_add(1, Ordering::SeqCst);
                async move {
                    wait_for_shutdown(&control).await;
                    Ok(())
                }
            }
        }));
        wait_until(|| starts.load(Ordering::SeqCst) == 2).await;
        assert_eq!(
            controller.maintenance_intent(&target),
            Some(MaintenanceIntent::Maintain)
        );

        controller.request_shutdown();
        controller
            .run_until_idle()
            .await
            .expect("shutdown should drain workers");
        assert_eq!(controller.worker_count(), 0);
    }

    #[tokio::test]
    async fn remove_cancels_an_establishing_worker() {
        let (started_tx, started_rx) = oneshot::channel::<AddressWorkerControl>();
        let mut controller = AddressController::new();
        let target = address("tunnel.example.test");

        assert!(controller.add(target.clone(), move |_address, control| {
            async move {
                let observed = control.clone();
                let _ = started_tx.send(observed);
                wait_until_retired_or_shutdown(&control).await;
                Ok(())
            }
        }));

        let control = started_rx.await.expect("worker should start");
        assert_eq!(control.maintenance_intent(), MaintenanceIntent::Maintain);
        assert!(controller.remove(&target));
        wait_until(|| control.maintenance_intent() == MaintenanceIntent::Retire).await;

        timeout(Duration::from_secs(2), controller.next_completion())
            .await
            .expect("cancelled worker should complete")
            .expect("controller should observe completion")
            .expect("cancellation is a clean completion");
        assert!(!controller.contains(&target));
    }

    #[tokio::test]
    async fn re_adopt_restores_maintenance_for_a_retiring_worker_without_spawning() {
        let starts = Arc::new(AtomicUsize::new(0));
        let (intent_tx, mut intent_rx) = mpsc::unbounded_channel::<MaintenanceIntent>();
        let mut controller = AddressController::new();
        let target = address("tunnel.example.test");
        let starts_for_spawn = Arc::clone(&starts);

        assert!(controller.add(target.clone(), move |_address, control| {
            starts_for_spawn.fetch_add(1, Ordering::SeqCst);
            let intent_tx = intent_tx.clone();
            async move {
                let mut maintenance = control.subscribe_maintenance();
                let _ = intent_tx.send(control.maintenance_intent());
                loop {
                    if control.shutdown_requested() {
                        return Ok(());
                    }
                    tokio::select! {
                        changed = maintenance.changed() => {
                            if changed.is_err() {
                                return Ok(());
                            }
                            let _ = intent_tx.send(*maintenance.borrow());
                        }
                        _ = wait_for_shutdown(&control) => return Ok(()),
                    }
                }
            }
        }));

        wait_until(|| starts.load(Ordering::SeqCst) == 1).await;
        assert_eq!(intent_rx.recv().await, Some(MaintenanceIntent::Maintain));
        assert!(controller.remove(&target));
        assert_eq!(intent_rx.recv().await, Some(MaintenanceIntent::Retire));
        assert!(controller.re_adopt(&target));
        assert_eq!(intent_rx.recv().await, Some(MaintenanceIntent::Maintain));
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        assert_eq!(controller.worker_count(), 1);

        controller.request_shutdown();
        controller
            .run_until_idle()
            .await
            .expect("shutdown should drain workers");
    }

    #[tokio::test]
    async fn unexpected_worker_failure_surfaces_through_the_controller() {
        let mut controller = AddressController::new();
        let target = address("tunnel.example.test");
        assert!(controller.add(target.clone(), |_address, _control| async {
            Err("worker exploded".to_owned())
        }));

        let err = timeout(Duration::from_secs(2), controller.run_until_idle())
            .await
            .expect("failure should surface")
            .expect_err("unexpected worker failure should not look clean");
        assert_eq!(err, "worker exploded");
        assert!(!controller.contains(&target));
    }

    #[tokio::test]
    async fn replace_intent_dispatches_add_remove_and_re_adopt() {
        let starts = Arc::new(AtomicUsize::new(0));
        let mut controller = AddressController::new();
        let a = address("a.example.test");
        let b = address("b.example.test");
        let c = address("c.example.test");
        let starts_for_spawn = Arc::clone(&starts);

        controller.seed_static([a.clone(), b.clone()], {
            let starts_for_spawn = Arc::clone(&starts_for_spawn);
            move |_address, control| {
                starts_for_spawn.fetch_add(1, Ordering::SeqCst);
                async move {
                    let mut maintenance = control.subscribe_maintenance();
                    loop {
                        if control.shutdown_requested() {
                            return Ok(());
                        }
                        tokio::select! {
                            changed = maintenance.changed() => {
                                if changed.is_err() {
                                    return Ok(());
                                }
                            }
                            _ = wait_for_shutdown(&control) => return Ok(()),
                        }
                    }
                }
            }
        });
        wait_until(|| starts.load(Ordering::SeqCst) == 2).await;
        assert!(controller.remove(&b));
        assert_eq!(
            controller.maintenance_intent(&b),
            Some(MaintenanceIntent::Retire)
        );

        controller.replace_intent(&[b.clone(), c.clone()], {
            let starts_for_spawn = Arc::clone(&starts_for_spawn);
            move |_address, control| {
                starts_for_spawn.fetch_add(1, Ordering::SeqCst);
                async move {
                    wait_until_retired_or_shutdown(&control).await;
                    Ok(())
                }
            }
        });

        assert_eq!(
            controller.maintenance_intent(&a),
            Some(MaintenanceIntent::Retire)
        );
        assert_eq!(
            controller.maintenance_intent(&b),
            Some(MaintenanceIntent::Maintain)
        );
        assert_eq!(
            controller.maintenance_intent(&c),
            Some(MaintenanceIntent::Maintain)
        );
        wait_until(|| starts.load(Ordering::SeqCst) == 3).await;

        controller.request_shutdown();
        controller
            .run_until_idle()
            .await
            .expect("shutdown should drain workers");
    }

    #[tokio::test]
    async fn remove_during_backoff_then_re_add_does_not_duplicate_workers() {
        let starts = Arc::new(AtomicUsize::new(0));
        let backoff_entered = Arc::new(AtomicUsize::new(0));
        let mut controller = AddressController::new();
        let target = address("tunnel.example.test");
        let starts_for_spawn = Arc::clone(&starts);
        let backoff_for_spawn = Arc::clone(&backoff_entered);

        assert!(controller.add(target.clone(), move |_address, control| {
            starts_for_spawn.fetch_add(1, Ordering::SeqCst);
            let backoff_for_spawn = Arc::clone(&backoff_for_spawn);
            async move {
                backoff_for_spawn.fetch_add(1, Ordering::SeqCst);
                let mut maintenance = control.subscribe_maintenance();
                loop {
                    if control.shutdown_requested() {
                        return Ok(());
                    }
                    tokio::select! {
                        changed = maintenance.changed() => {
                            if changed.is_err() {
                                return Ok(());
                            }
                        }
                        _ = wait_for_shutdown(&control) => return Ok(()),
                    }
                }
            }
        }));

        wait_until(|| backoff_entered.load(Ordering::SeqCst) == 1).await;
        assert!(controller.remove(&target));
        wait_until(|| controller.maintenance_intent(&target) == Some(MaintenanceIntent::Retire))
            .await;
        assert!(controller.re_adopt(&target));
        assert_eq!(
            controller.maintenance_intent(&target),
            Some(MaintenanceIntent::Maintain)
        );
        assert_eq!(starts.load(Ordering::SeqCst), 1);

        assert!(controller.remove(&target));
        assert!(controller.re_adopt(&target));
        assert!(controller.remove(&target));
        assert_eq!(controller.worker_count(), 1);
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        assert_eq!(
            controller.maintenance_intent(&target),
            Some(MaintenanceIntent::Retire)
        );

        controller.request_shutdown();
        controller
            .run_until_idle()
            .await
            .expect("shutdown should drain workers");
    }

    #[tokio::test]
    async fn empty_desired_set_leaves_retiring_workers_live() {
        let starts = Arc::new(AtomicUsize::new(0));
        let mut controller = AddressController::new();
        let target = address("tunnel.example.test");
        let starts_for_spawn = Arc::clone(&starts);

        assert!(controller.add(target.clone(), move |_address, control| {
            starts_for_spawn.fetch_add(1, Ordering::SeqCst);
            async move {
                let mut maintenance = control.subscribe_maintenance();
                loop {
                    if control.shutdown_requested() {
                        return Ok(());
                    }
                    tokio::select! {
                        changed = maintenance.changed() => {
                            if changed.is_err() {
                                return Ok(());
                            }
                        }
                        _ = wait_for_shutdown(&control) => return Ok(()),
                    }
                }
            }
        }));
        wait_until(|| starts.load(Ordering::SeqCst) == 1).await;

        controller.replace_intent(&[], |_address, _control| async { Ok(()) });
        assert_eq!(
            controller.maintenance_intent(&target),
            Some(MaintenanceIntent::Retire)
        );
        assert_eq!(controller.worker_count(), 1);
        assert_eq!(starts.load(Ordering::SeqCst), 1);

        controller.request_shutdown();
        controller
            .run_until_idle()
            .await
            .expect("shutdown should drain workers");
    }

    // --- deep-interface characterization tests ---

    #[tokio::test]
    async fn for_static_seed_configured_starts_workers_and_endpoint_ready_once() {
        let ready_claims = Arc::new(AtomicUsize::new(0));
        let factory = {
            let ready_claims = Arc::clone(&ready_claims);
            Arc::new(
                move |_address: RelayAddress, control: AddressWorkerControl| {
                    let ready_claims = Arc::clone(&ready_claims);
                    async move {
                        if control.claim_endpoint_ready_log() {
                            ready_claims.fetch_add(1, Ordering::SeqCst);
                        }
                        wait_for_shutdown(&control).await;
                        Ok(())
                    }
                    .boxed()
                },
            ) as AddressWorkerFactory
        };
        let mut controller = AddressController::for_static(factory);
        let view = controller.view();
        controller.seed_configured([address("a.example.test"), address("b.example.test")]);
        wait_until(|| view.worker_count() == 2).await;
        wait_until(|| ready_claims.load(Ordering::SeqCst) == 1).await;
        assert_eq!(ready_claims.load(Ordering::SeqCst), 1);

        controller.request_shutdown();
        controller
            .run()
            .await
            .expect("static run should drain on shutdown");
        assert_eq!(view.worker_count(), 0);
    }

    type StartedWorkers = Arc<std::sync::Mutex<HashMap<RelayAddress, Vec<AddressWorkerControl>>>>;

    /// Records each started worker's control by address; workers stay live until shutdown, as a
    /// Connected worker does while it withdraws.
    fn recording_factory() -> (AddressWorkerFactory, StartedWorkers) {
        let started = StartedWorkers::default();
        let factory = {
            let started = Arc::clone(&started);
            Arc::new(
                move |address: RelayAddress, control: AddressWorkerControl| {
                    started
                        .lock()
                        .unwrap()
                        .entry(address)
                        .or_default()
                        .push(control.clone());
                    async move {
                        wait_for_shutdown(&control).await;
                        Ok(())
                    }
                    .boxed()
                },
            ) as AddressWorkerFactory
        };
        (factory, started)
    }

    #[tokio::test]
    async fn static_relays_apply_adds_keeps_and_retires_addresses() {
        let (factory, started) = recording_factory();
        let (a, b, c) = (
            address("a.example.test"),
            address("b.example.test"),
            address("c.example.test"),
        );
        let mut controller = AddressController::for_static(factory);
        let relays = controller
            .static_relays()
            .expect("Static controllers apply relays");
        let shutdown = controller.shutdown_handle();
        controller.seed_configured([a.clone(), b.clone()]);
        let runtime = tokio::spawn(async move { controller.run().await });
        let starts =
            |address: &RelayAddress| started.lock().unwrap().get(address).map_or(0, Vec::len);
        let intent = |address: &RelayAddress, worker: usize| {
            started.lock().unwrap()[address][worker].maintenance_intent()
        };

        assert!(relays.replace(vec![b.clone(), c.clone()]));
        wait_until(|| starts(&c) == 1).await;
        wait_until(|| intent(&a, 0) == MaintenanceIntent::Retire).await;
        assert_eq!(starts(&b), 1);
        assert_eq!(intent(&b, 0), MaintenanceIntent::Maintain);

        // A withdrawal cannot be undone: adding the address back starts a fresh worker.
        assert!(relays.replace(vec![a.clone(), b.clone(), c.clone()]));
        wait_until(|| starts(&a) == 2).await;
        assert_eq!(intent(&a, 0), MaintenanceIntent::Retire);
        assert_eq!(intent(&a, 1), MaintenanceIntent::Maintain);
        assert_eq!((starts(&b), starts(&c)), (1, 1));

        shutdown.request();
        runtime
            .await
            .expect("runtime join")
            .expect("static run drains on shutdown");
        assert!(
            !relays.replace(vec![a]),
            "a stopped controller applies nothing"
        );
    }

    #[tokio::test]
    async fn for_managed_starts_with_no_workers_and_disables_endpoint_ready() {
        let ready_claims = Arc::new(AtomicUsize::new(0));
        let factory = {
            let ready_claims = Arc::clone(&ready_claims);
            Arc::new(
                move |_address: RelayAddress, control: AddressWorkerControl| {
                    let ready_claims = Arc::clone(&ready_claims);
                    async move {
                        if control.claim_endpoint_ready_log() {
                            ready_claims.fetch_add(1, Ordering::SeqCst);
                        }
                        wait_for_shutdown(&control).await;
                        Ok(())
                    }
                    .boxed()
                },
            ) as AddressWorkerFactory
        };
        let (mut controller, mut adapter) = AddressController::for_managed(factory);
        let view = controller.view();
        let shutdown = controller.shutdown_handle();

        assert_eq!(controller.worker_count(), 0);
        assert_eq!(
            controller.assignment_convergence(),
            EndpointAssignmentConvergence::Converged
        );

        let runtime = tokio::spawn(async move { controller.run().await });
        apply_relays(&mut adapter, &[address("a.example.test")]).await;
        wait_until(|| view.worker_count() == 1).await;
        assert_eq!(ready_claims.load(Ordering::SeqCst), 0);

        shutdown.request();
        runtime
            .await
            .expect("runtime join")
            .expect("managed run should drain");
    }

    #[tokio::test]
    async fn managed_apply_acks_before_worker_connects_and_marks_unconverged() {
        let (gate_tx, gate_rx) = oneshot::channel::<()>();
        let gate_rx = Arc::new(tokio::sync::Mutex::new(Some(gate_rx)));
        let factory = {
            let gate_rx = Arc::clone(&gate_rx);
            Arc::new(
                move |relay_address: RelayAddress, control: AddressWorkerControl| {
                    let gate_rx = Arc::clone(&gate_rx);
                    async move {
                        if let Some(rx) = gate_rx.lock().await.take() {
                            let _ = rx.await;
                        }
                        let _ = control.observe_connected(&relay_address);
                        wait_for_shutdown(&control).await;
                        Ok(())
                    }
                    .boxed()
                },
            ) as AddressWorkerFactory
        };
        let (mut controller, mut adapter) = AddressController::for_managed(factory);
        let view = controller.view();
        let shutdown = controller.shutdown_handle();
        let runtime = tokio::spawn(async move { controller.run().await });

        let apply = tokio::spawn(async move {
            adapter
                .apply(
                    crate::EndpointAssignmentAdapter::parse_input(
                        &serde_json::json!({ "relays": ["tunnel.example.test"] }).to_string(),
                        &ManagedSessionLimits::default(),
                    )
                    .expect("input should parse"),
                )
                .await
        });

        timeout(Duration::from_secs(2), apply)
            .await
            .expect("apply should ack without waiting for connect")
            .expect("apply join")
            .expect("apply ok");
        assert_eq!(view.worker_count(), 1);
        assert_eq!(
            view.assignment_convergence(),
            EndpointAssignmentConvergence::Unconverged
        );

        let _ = gate_tx.send(());
        shutdown.request();
        runtime
            .await
            .expect("runtime join")
            .expect("managed run should drain");
    }

    async fn register_convergence_gates(
        connect_gates: &Arc<tokio::sync::Mutex<HashMap<RelayAddress, watch::Sender<bool>>>>,
        disconnect_gates: &Arc<tokio::sync::Mutex<HashMap<RelayAddress, watch::Sender<bool>>>>,
        address: RelayAddress,
    ) -> (watch::Sender<bool>, watch::Sender<bool>) {
        let connect = register_connect_gate(connect_gates, address.clone()).await;
        let disconnect = register_connect_gate(disconnect_gates, address).await;
        (connect, disconnect)
    }

    #[tokio::test]
    async fn assignment_convergence_transitions_exclude_retiring() {
        let connect_gates = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
        let disconnect_gates = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
        let factory =
            convergence_gated_factory(Arc::clone(&connect_gates), Arc::clone(&disconnect_gates));
        let (mut controller, mut adapter) = AddressController::for_managed(factory);
        let view = controller.view();
        let shutdown = controller.shutdown_handle();
        let runtime = tokio::spawn(async move { controller.run().await });

        let a = address("a.example.test");
        let b = address("b.example.test");
        let c = address("c.example.test");
        let d = address("d.example.test");

        assert_eq!(
            view.assignment_convergence(),
            EndpointAssignmentConvergence::Converged
        );

        let ab = parse_relays(&[a.clone(), b.clone()]).await;
        let (connect_a, _) =
            register_convergence_gates(&connect_gates, &disconnect_gates, ab[0].clone()).await;
        let (connect_b, _) =
            register_convergence_gates(&connect_gates, &disconnect_gates, ab[1].clone()).await;
        apply_relays(&mut adapter, &[a.clone(), b.clone()]).await;
        assert_eq!(
            view.assignment_convergence(),
            EndpointAssignmentConvergence::Unconverged
        );
        wait_until_or("workers for a and b spawned", || view.worker_count() == 2).await;

        connect_a.send(true).expect("connect a");
        wait_until_or("connect a -> partially converged", || {
            view.assignment_convergence() == EndpointAssignmentConvergence::PartiallyConverged
        })
        .await;

        connect_b.send(true).expect("connect b");
        wait_until_or("connect b -> converged", || {
            view.assignment_convergence() == EndpointAssignmentConvergence::Converged
        })
        .await;

        // Retiring: remove a connected address from assignment; convergence stays
        // Converged for the remaining connected Maintain worker.
        apply_relays(&mut adapter, std::slice::from_ref(&b)).await;
        assert_eq!(
            view.assignment_convergence(),
            EndpointAssignmentConvergence::Converged
        );

        let cd = parse_relays(&[c.clone(), d.clone()]).await;
        let (connect_c, disconnect_c) =
            register_convergence_gates(&connect_gates, &disconnect_gates, cd[0].clone()).await;
        let (connect_d, disconnect_d) =
            register_convergence_gates(&connect_gates, &disconnect_gates, cd[1].clone()).await;
        apply_relays(&mut adapter, &[c.clone(), d.clone()]).await;
        assert_eq!(
            view.assignment_convergence(),
            EndpointAssignmentConvergence::Unconverged
        );

        connect_c.send(true).expect("connect c");
        wait_until_or("connect c -> partially converged", || {
            view.assignment_convergence() == EndpointAssignmentConvergence::PartiallyConverged
        })
        .await;

        connect_d.send(true).expect("connect d");
        wait_until_or("connect d -> converged", || {
            view.assignment_convergence() == EndpointAssignmentConvergence::Converged
        })
        .await;

        disconnect_c.send(true).expect("disconnect c");
        wait_until_or("disconnect c -> partially converged", || {
            view.assignment_convergence() == EndpointAssignmentConvergence::PartiallyConverged
        })
        .await;

        disconnect_d.send(true).expect("disconnect d");
        wait_until_or("disconnect d -> unconverged", || {
            view.assignment_convergence() == EndpointAssignmentConvergence::Unconverged
        })
        .await;

        shutdown.request();
        runtime.await.expect("runtime join").expect("drain");
    }

    #[tokio::test]
    async fn remove_establishing_worker_completes_cleanly_via_factory() {
        let (started_tx, mut started_rx) = mpsc::unbounded_channel();
        let factory = started_control_factory(started_tx);
        let mut controller = AddressController::for_static(factory);
        let target = address("tunnel.example.test");
        controller.seed_configured([target.clone()]);
        let control = started_rx.recv().await.expect("worker started");
        assert!(controller.remove(&target));
        wait_until(|| control.maintenance_intent() == MaintenanceIntent::Retire).await;
        controller
            .run()
            .await
            .expect("establishing worker should exit cleanly");
        assert_eq!(controller.worker_count(), 0);
    }

    #[tokio::test]
    async fn connected_remove_retires_and_re_adopt_restores_without_second_spawn() {
        let starts = Arc::new(AtomicUsize::new(0));
        let (intent_tx, mut intent_rx) = mpsc::unbounded_channel();
        let factory = intent_echo_factory(intent_tx);
        // Count spawns via custom factory wrapper
        let factory = {
            let inner = factory;
            let starts = Arc::clone(&starts);
            Arc::new(
                move |address: RelayAddress, control: AddressWorkerControl| {
                    starts.fetch_add(1, Ordering::SeqCst);
                    inner(address, control)
                },
            ) as AddressWorkerFactory
        };
        // Managed retirement leaves the Tunnel open, so it can be re-adopted.
        let (mut controller, _adapter) = AddressController::for_managed(factory);
        let target = address("tunnel.example.test");
        controller.seed_configured([target.clone()]);
        wait_until(|| starts.load(Ordering::SeqCst) == 1).await;
        assert_eq!(intent_rx.recv().await, Some(MaintenanceIntent::Maintain));

        assert!(controller.remove(&target));
        assert_eq!(intent_rx.recv().await, Some(MaintenanceIntent::Retire));
        assert_eq!(starts.load(Ordering::SeqCst), 1);

        assert!(controller.re_adopt(&target));
        assert_eq!(intent_rx.recv().await, Some(MaintenanceIntent::Maintain));
        assert_eq!(starts.load(Ordering::SeqCst), 1);

        controller.request_shutdown();
        controller.run().await.expect("drain");
    }

    #[tokio::test]
    async fn fatal_worker_makes_run_return_err() {
        let factory =
            Arc::new(|_address, _control| async { Err("worker exploded".to_owned()) }.boxed())
                as AddressWorkerFactory;
        let (mut controller, mut adapter) = AddressController::for_managed(factory);
        let runtime = tokio::spawn(async move { controller.run().await });

        adapter
            .apply(
                crate::EndpointAssignmentAdapter::parse_input(
                    &serde_json::json!({ "relays": ["tunnel.example.test"] }).to_string(),
                    &ManagedSessionLimits::default(),
                )
                .expect("input should parse"),
            )
            .await
            .expect("apply acks before worker failure");

        let err = timeout(Duration::from_secs(2), runtime)
            .await
            .expect("runtime should end")
            .expect("join")
            .expect_err("fatal worker");
        assert_eq!(err, "worker exploded");
    }

    #[tokio::test]
    async fn shutdown_during_managed_run_drains_workers() {
        let factory = shutdown_waiting_factory();
        let (mut controller, mut adapter) = AddressController::for_managed(factory);
        let view = controller.view();
        let shutdown = controller.shutdown_handle();
        let runtime = tokio::spawn(async move { controller.run().await });

        adapter
            .apply(
                crate::EndpointAssignmentAdapter::parse_input(
                    &serde_json::json!({ "relays": ["a.example.test", "b.example.test"] })
                        .to_string(),
                    &ManagedSessionLimits::default(),
                )
                .expect("input should parse"),
            )
            .await
            .expect("apply ok");
        wait_until(|| view.worker_count() == 2).await;

        shutdown.request();
        runtime
            .await
            .expect("runtime join")
            .expect("shutdown should drain managed workers");
        assert_eq!(view.worker_count(), 0);
    }

    #[tokio::test]
    async fn control_loss_retention_keeps_workers_on_last_assignment() {
        let starts = Arc::new(AtomicUsize::new(0));
        let (intent_tx, mut intent_rx) = mpsc::unbounded_channel();
        let factory = retention_tracking_factory(Arc::clone(&starts), intent_tx);
        let (mut controller, mut adapter) = AddressController::for_managed(factory);
        let view = controller.view();
        let shutdown = controller.shutdown_handle();
        let runtime = tokio::spawn(async move { controller.run().await });

        apply_relays(&mut adapter, &[address("tunnel.example.test")]).await;
        wait_until(|| view.worker_count() == 1 && starts.load(Ordering::SeqCst) == 1).await;
        assert_eq!(intent_rx.recv().await, Some(MaintenanceIntent::Maintain));

        sleep(Duration::from_millis(100)).await;
        assert_eq!(view.worker_count(), 1);
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        assert!(
            intent_rx.try_recv().is_err(),
            "worker should stay on Maintain without further applies"
        );

        shutdown.request();
        runtime.await.expect("runtime join").expect("drain");
    }

    #[tokio::test]
    async fn successive_disjoint_assignments_close_the_oldest_retiring_workers_first() {
        let workers = ConnectedWorkers::default();
        let (mut controller, mut adapter) = AddressController::for_managed(workers.factory());
        let view = controller.view();
        let shutdown = controller.shutdown_handle();
        let runtime = tokio::spawn(async move { controller.run().await });

        let first = addresses("first", 256);
        let second = addresses("second", 255);
        let third = addresses("third", 256);
        let fourth = addresses("fourth", 256);
        let kept = first[0].clone();

        workers.apply(&mut adapter, &view, &first, 256).await;
        // `kept` stays assigned while the rest of `first` retires.
        let second_assignment: Vec<_> = std::iter::once(kept.clone())
            .chain(second.iter().cloned())
            .collect();
        workers
            .apply(&mut adapter, &view, &second_assignment, 511)
            .await;
        // 767 workers would exceed the budget: the 255 retired first close, not `kept` or
        // `second`, which retired later.
        workers.apply(&mut adapter, &view, &third, 512).await;
        workers
            .wait_for_live(&[second_assignment.as_slice(), third.as_slice()].concat())
            .await;
        workers.apply(&mut adapter, &view, &fourth, 512).await;
        workers
            .wait_for_live(&[third.as_slice(), fourth.as_slice()].concat())
            .await;

        shutdown.request();
        runtime.await.expect("runtime join").expect("drain");
    }

    #[tokio::test]
    async fn retiring_workers_re_adopt_close_remotely_and_recover_within_the_budget() {
        let workers = ConnectedWorkers::default();
        let (mut controller, mut adapter) = AddressController::for_managed(workers.factory());
        let view = controller.view();
        let shutdown = controller.shutdown_handle();
        let runtime = tokio::spawn(async move { controller.run().await });

        let first = addresses("first", 256);
        let second = addresses("second", 256);
        let third = addresses("third", 256);
        let readopted = first[0].clone();
        let remotely_closed = first[1].clone();

        workers.apply(&mut adapter, &view, &first, 256).await;
        workers.apply(&mut adapter, &view, &second, 512).await;

        // Re-adoption: a Retiring address returns without a second worker, and the address it
        // replaces retires in its place. The total stays at the budget.
        let mut readopting = second.clone();
        let swapped_out = readopting[0].clone();
        readopting[0] = readopted.clone();
        workers.apply(&mut adapter, &view, &readopting, 512).await;
        assert_eq!(workers.starts(&readopted), 1);

        // Remote closure ends a Retiring worker and frees its place.
        workers.close_remotely(&remotely_closed);
        wait_until_or("the remotely closed worker is reaped", || {
            view.worker_count() == 511
        })
        .await;

        // 767 workers would exceed the budget. The 254 workers retired with `first` and
        // `swapped_out`, retired next, close; `readopting` retired last and stays.
        workers.apply(&mut adapter, &view, &third, 512).await;
        workers
            .wait_for_live(&[readopting.as_slice(), third.as_slice()].concat())
            .await;
        assert_eq!(workers.starts(&swapped_out), 1);

        // Recovery: `first` returns. `readopted` re-adopts its live worker; closed addresses
        // start fresh workers. A closed worker's connection no longer counts, so a fresh worker
        // that has not connected keeps the assignment from converging.
        let reconnecting = first[2].clone();
        workers.stall_connect(&reconnecting);
        workers.apply(&mut adapter, &view, &first, 512).await;
        assert_eq!(workers.starts(&readopted), 1);
        assert_eq!(workers.starts(&remotely_closed), 2);
        assert_eq!(workers.starts(&reconnecting), 2);
        workers
            .wait_for_live(&[first.as_slice(), third.as_slice()].concat())
            .await;
        let connected: Vec<_> = first
            .iter()
            .filter(|address| **address != reconnecting)
            .cloned()
            .collect();
        workers.wait_for_connected(&connected).await;
        assert_eq!(
            view.assignment_convergence(),
            EndpointAssignmentConvergence::PartiallyConverged
        );
        workers.release_connect(&reconnecting);
        wait_until_or("the recovered assignment converges", || {
            view.assignment_convergence() == EndpointAssignmentConvergence::Converged
        })
        .await;

        shutdown.request();
        runtime.await.expect("runtime join").expect("drain");
    }

    #[tokio::test]
    async fn budget_close_logs_the_closed_relay_address() {
        // A parallel test can disable this callsite's process-wide interest.
        if !crate::trace_export::test_support::isolated(
            module_path!(),
            "budget_close_logs_the_closed_relay_address",
        ) {
            return;
        }
        let mut controller = AddressController::new();
        let spawn_live = |_address, control: AddressWorkerControl| async move {
            wait_for_shutdown(&control).await;
            Ok(())
        };
        let first = addresses("first", 256);
        let second = addresses("second", 256);
        controller.replace_intent(&first, spawn_live);
        controller.replace_intent(&second, spawn_live);
        // `second[0]` retires last, so a `first` address is the oldest Retiring one.
        let mut third = second.clone();
        third[0] = address("third.example.test");

        let logs = LogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            controller.replace_intent(&third, spawn_live);
        });

        assert_eq!(controller.worker_count(), super::MAX_ADDRESS_WORKERS);
        let logs = logs.read();
        let closed: Vec<_> = logs
            .lines()
            .filter(|line| line.contains("endpoint tunnel connection closed"))
            .collect();
        let removed: Vec<_> = first
            .iter()
            .filter(|address| !controller.contains(address))
            .collect();
        assert_eq!(removed.len(), 1);
        assert!(controller.contains(&second[0]));
        assert_eq!(closed.len(), 1, "{logs}");
        assert!(
            closed[0].ends_with(&format!(
                "relay-address={}:{} reason=worker-budget",
                removed[0].hostname().as_str(),
                removed[0].port()
            )),
            "{logs}"
        );

        controller.request_shutdown();
        controller.run_until_idle().await.expect("drain");
    }

    #[derive(Clone, Default)]
    struct LogBuffer(Arc<std::sync::Mutex<Vec<u8>>>);

    impl LogBuffer {
        fn read(&self) -> String {
            String::from_utf8(self.0.lock().expect("log buffer").clone()).expect("UTF-8 logs")
        }
    }

    impl std::io::Write for LogBuffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log buffer").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'writer> tracing_subscriber::fmt::MakeWriter<'writer> for LogBuffer {
        type Writer = Self;

        fn make_writer(&'writer self) -> Self::Writer {
            self.clone()
        }
    }

    fn addresses(prefix: &str, count: usize) -> Vec<RelayAddress> {
        (0..count)
            .map(|index| address(&format!("{prefix}-{index}.example.test")))
            .collect()
    }

    /// Workers that connect at once and, like a Connected Retiring worker, stay live after
    /// Retire until remote closure or shutdown.
    #[derive(Clone, Default)]
    struct ConnectedWorkers {
        state: Arc<std::sync::Mutex<ConnectedWorkersState>>,
    }

    #[derive(Default)]
    struct ConnectedWorkersState {
        starts: HashMap<RelayAddress, usize>,
        live: HashMap<RelayAddress, usize>,
        /// Live workers that reported Connected.
        connected: HashMap<RelayAddress, usize>,
        remote_closures: HashMap<RelayAddress, Arc<tokio::sync::Notify>>,
        /// Addresses whose next worker waits to connect until released.
        stalled: HashMap<RelayAddress, Arc<tokio::sync::Notify>>,
    }

    /// Counts a worker live until its task ends, however it ends.
    struct LiveWorker {
        workers: ConnectedWorkers,
        address: RelayAddress,
        connected: bool,
    }

    impl LiveWorker {
        fn mark_connected(&mut self) {
            *self
                .workers
                .lock()
                .connected
                .entry(self.address.clone())
                .or_default() += 1;
            self.connected = true;
        }
    }

    fn decrement(counts: &mut HashMap<RelayAddress, usize>, address: &RelayAddress) {
        if let Some(count) = counts.get_mut(address) {
            *count -= 1;
            if *count == 0 {
                counts.remove(address);
            }
        }
    }

    impl Drop for LiveWorker {
        fn drop(&mut self) {
            let mut state = self.workers.lock();
            decrement(&mut state.live, &self.address);
            if self.connected {
                decrement(&mut state.connected, &self.address);
            }
        }
    }

    impl ConnectedWorkers {
        fn lock(&self) -> std::sync::MutexGuard<'_, ConnectedWorkersState> {
            self.state.lock().expect("worker state")
        }

        fn factory(&self) -> AddressWorkerFactory {
            let workers = self.clone();
            Arc::new(move |relay_address, control| {
                let remote_closure = Arc::new(tokio::sync::Notify::new());
                let stalled;
                {
                    let mut state = workers.lock();
                    *state.starts.entry(relay_address.clone()).or_default() += 1;
                    *state.live.entry(relay_address.clone()).or_default() += 1;
                    state
                        .remote_closures
                        .insert(relay_address.clone(), Arc::clone(&remote_closure));
                    stalled = state.stalled.get(&relay_address).cloned();
                }
                let mut live = LiveWorker {
                    workers: workers.clone(),
                    address: relay_address.clone(),
                    connected: false,
                };
                async move {
                    if let Some(stalled) = stalled {
                        tokio::select! {
                            _ = wait_for_shutdown(&control) => return Ok(()),
                            _ = stalled.notified() => {}
                        }
                    }
                    let _ = control.observe_connected(&relay_address);
                    live.mark_connected();
                    tokio::select! {
                        _ = wait_for_shutdown(&control) => {}
                        _ = remote_closure.notified() => {}
                    }
                    drop(live);
                    let _ = control.observe_disconnected(&relay_address);
                    Ok(())
                }
                .boxed()
            })
        }

        fn starts(&self, address: &RelayAddress) -> usize {
            self.lock().starts.get(address).copied().unwrap_or(0)
        }

        fn stall_connect(&self, address: &RelayAddress) {
            self.lock()
                .stalled
                .insert(address.clone(), Arc::new(tokio::sync::Notify::new()));
        }

        fn release_connect(&self, address: &RelayAddress) {
            let stalled = self.lock().stalled.remove(address);
            stalled.expect("stalled address").notify_one();
        }

        fn close_remotely(&self, address: &RelayAddress) {
            let closure = self.lock().remote_closures.get(address).cloned();
            closure.expect("worker started").notify_one();
        }

        /// Apply `assignment`, then check the controller holds `workers` slots with every
        /// assigned address live: Maintaining workers never close for the budget.
        async fn apply(
            &self,
            adapter: &mut crate::EndpointAssignmentAdapter,
            view: &super::AddressControllerView,
            assignment: &[RelayAddress],
            workers: usize,
        ) {
            apply_relays(adapter, assignment).await;
            assert_eq!(view.worker_count(), workers);
            assert!(view.worker_count() <= super::MAX_ADDRESS_WORKERS);
            let live = || {
                let state = self.lock();
                assignment
                    .iter()
                    .all(|address| state.live.get(address) == Some(&1))
            };
            wait_until_or("every assigned address is live", live).await;
        }

        /// Wait until every address in `expected` has a live Connected worker.
        async fn wait_for_connected(&self, expected: &[RelayAddress]) {
            wait_until_or("the expected workers are connected", || {
                let state = self.lock();
                expected
                    .iter()
                    .all(|address| state.connected.get(address) == Some(&1))
            })
            .await;
        }

        /// Wait until exactly `expected` addresses have live workers.
        async fn wait_for_live(&self, expected: &[RelayAddress]) {
            let expected: std::collections::HashSet<_> = expected.iter().cloned().collect();
            wait_until_or("only the expected workers are live", || {
                let state = self.lock();
                state.live.len() == expected.len()
                    && expected
                        .iter()
                        .all(|address| state.live.get(address) == Some(&1))
            })
            .await;
        }
    }

    async fn wait_for_shutdown(control: &AddressWorkerControl) {
        crate::endpoint::wait_for_shutdown(control).await;
    }

    async fn wait_until_retired_or_shutdown(control: &AddressWorkerControl) {
        let mut maintenance = control.subscribe_maintenance();
        let mut shutdown = control.subscribe_shutdown();
        loop {
            if control.shutdown_requested()
                || control.maintenance_intent() == MaintenanceIntent::Retire
            {
                return;
            }
            tokio::select! {
                changed = maintenance.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
                changed = shutdown.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
            }
        }
    }
}
