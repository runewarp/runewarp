use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use futures_util::StreamExt;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_acme::{AcmeConfig, EventOk};
use tokio::sync::{Notify, watch};

use super::{
    CertificateOwner, CertificateStore, CertificateValidation, ChallengeRouteObserver,
    ChallengeRouteRequest, RelayCertificateSnapshot, TcpChallengeRoute, hex_digest,
};

/// Inputs owned by the embedding process. Default CLI operation observes the public
/// Relay-hostname TCP 443 route itself. Controlled operation requests ownership only
/// when its caller has committed to takeover and supplies an external routing witness.
#[derive(Clone)]
pub struct RelayAcmeOptions {
    pub validation: CertificateValidation,
    pub directory_url: String,
    pub client_config: Arc<rustls::ClientConfig>,
    pub route_observer: Arc<dyn ChallengeRouteObserver>,
    pub recovery_timeout: Duration,
    pub retry_interval: Duration,
    pub request_ownership_on_start: bool,
    pub storage_io: Arc<dyn super::CertificateStoreIo>,
}

impl RelayAcmeOptions {
    /// Explicit controller mode. No ACME work starts until `request_ownership`.
    pub fn new(
        validation: CertificateValidation,
        directory_url: &str,
        client_config: Arc<rustls::ClientConfig>,
        route_observer: Arc<dyn ChallengeRouteObserver>,
    ) -> io::Result<Self> {
        crate::acme::validate_directory_url(directory_url)
            .map_err(|_| io::Error::other("ACME directory requires HTTPS"))?;
        Ok(Self {
            validation,
            directory_url: directory_url.to_owned(),
            client_config,
            route_observer,
            recovery_timeout: Duration::from_secs(300),
            retry_interval: Duration::from_secs(1),
            request_ownership_on_start: false,
            storage_io: Arc::new(super::LocalCertificateStoreIo),
        })
    }

    /// The default CLI mode for a Relay's `[acme]` settings: the configured directory, trusted
    /// through `acme.directory-ca-file` or system roots, and the public Relay-hostname TCP 443
    /// challenge route. The issued chain validates against system roots plus that bundle.
    /// Requests ownership at start.
    pub fn from_config(config: &crate::RelayConfig) -> io::Result<Self> {
        let crate::RelayCertificateConfig::Acme {
            directory,
            directory_ca_file,
            ..
        } = &config.certificate
        else {
            return Err(io::Error::other(
                "ACME controller requires Relay ACME configuration",
            ));
        };
        let client_config =
            crate::acme::acme_directory_client_config(directory_ca_file.as_deref())?;
        let issued_roots =
            crate::acme::acme_issued_certificate_roots(directory_ca_file.as_deref())?;
        let validation = CertificateValidation::new(
            config.hostname.clone(),
            Arc::new(issued_roots),
            Duration::from_secs(24 * 3600),
            Duration::from_secs(3600),
        )?;
        let mut options = Self::new(
            validation,
            directory,
            client_config,
            Arc::new(TcpChallengeRoute::default()),
        )?;
        options.request_ownership_on_start = true;
        Ok(options)
    }
}

/// Sanitized runtime facts. `serving` is independent of ACME ownership and driving.
#[derive(Clone, Debug)]
pub struct RelayCertificateStatus {
    pub serving: bool,
    pub owns_acme: bool,
    pub driving_acme: bool,
    pub maintenance: bool,
    pub fingerprint: Option<String>,
    pub expires_at: Option<SystemTime>,
    pub route_version: Option<String>,
    pub failure: Option<&'static str>,
}

struct State {
    snapshot: Option<RelayCertificateSnapshot>,
    challenge: Option<Arc<dyn ResolvesServerCert>>,
    owner: bool,
    driving: bool,
    maintenance: bool,
    route_version: Option<String>,
    failure: Option<&'static str>,
    store: Option<CertificateStore>,
    recovery_started: Option<tokio::time::Instant>,
    failed_renewal_fingerprint: Option<String>,
}

struct Controller {
    directory: PathBuf,
    /// ACME account contact email; `None` registers the account without a contact.
    email: Option<String>,
    options: RelayAcmeOptions,
    state: Mutex<State>,
    requested: AtomicBool,
    route_lost: AtomicBool,
    running: AtomicBool,
    notify: Notify,
    ready: watch::Sender<bool>,
    /// The bound Relay runtime's metrics, attached once at bind.
    metrics: std::sync::OnceLock<crate::metrics::RelayMetrics>,
}

/// Shared handle used by Relay startup, TLS resolvers and the owning rollout caller.
/// It grants no rollout authority and never resumes a drained Relay.
#[derive(Clone)]
pub struct RelayCertificateController {
    inner: Arc<Controller>,
}

impl RelayCertificateController {
    pub(crate) fn new(
        directory: PathBuf,
        email: Option<String>,
        options: RelayAcmeOptions,
    ) -> io::Result<Self> {
        if options.recovery_timeout.is_zero() || options.retry_interval.is_zero() {
            return Err(io::Error::other(
                "certificate recovery deadlines must be finite and positive",
            ));
        }
        let (snapshot, failure) = match CertificateStore::read_snapshot(
            &directory,
            &options.validation,
            options.validation.now(),
        ) {
            Ok(snapshot) => (snapshot, None),
            Err(_) => (
                None,
                Some("committed Relay certificate snapshot unavailable"),
            ),
        };
        let ready = snapshot.is_some();
        let requested = options.request_ownership_on_start;
        Ok(Self {
            inner: Arc::new(Controller {
                directory,
                email,
                options,
                state: Mutex::new(State {
                    snapshot,
                    challenge: None,
                    owner: false,
                    driving: false,
                    maintenance: false,
                    route_version: None,
                    failure,
                    store: None,
                    recovery_started: requested.then(tokio::time::Instant::now),
                    failed_renewal_fingerprint: None,
                }),
                requested: AtomicBool::new(requested),
                route_lost: AtomicBool::new(false),
                running: AtomicBool::new(false),
                notify: Notify::new(),
                ready: watch::Sender::new(ready),
                metrics: std::sync::OnceLock::new(),
            }),
        })
    }

    /// Install an authenticated owner-exported immutable snapshot. Validation is repeated
    /// against this runtime's hostname, roots and full minimum-lifetime budget.
    pub fn install_snapshot(&self, snapshot: RelayCertificateSnapshot) -> io::Result<()> {
        let snapshot = RelayCertificateSnapshot::validate(
            &snapshot.pem,
            &self.inner.options.validation,
            self.inner.options.validation.now(),
        )?;
        let mut state = self
            .inner
            .state
            .lock()
            .expect("certificate controller mutex poisoned");
        if state.maintenance {
            return Err(io::Error::other("certificate maintenance is terminal"));
        }
        if state
            .snapshot
            .as_ref()
            .is_none_or(|current| current.fingerprint() != snapshot.fingerprint())
        {
            tracing::info!(
                "relay_hostname" = %self.inner.options.validation.hostname,
                fingerprint = snapshot.fingerprint(),
                expires_at = ?snapshot.expires_at(),
                "Relay serving certificate validated"
            );
            self.record(crate::metrics::AcmeMetricEvent::CertificateInstalled);
        }
        if let Some(metrics) = self.inner.metrics.get() {
            metrics.set_certificate_expiry(snapshot.expires_at);
        }
        state.snapshot = Some(snapshot);
        self.inner.ready.send_replace(true);
        Ok(())
    }

    /// Report certificate expiry and ACME events to the bound Relay runtime. Later calls are
    /// ignored: one controller serves one runtime.
    pub(crate) fn attach_metrics(&self, metrics: crate::metrics::RelayMetrics) {
        let state = self
            .inner
            .state
            .lock()
            .expect("certificate controller mutex poisoned");
        if let Some(snapshot) = state.snapshot.as_ref() {
            metrics.set_certificate_expiry(snapshot.expires_at);
        }
        let _ = self.inner.metrics.set(metrics);
    }

    fn record(&self, event: crate::metrics::AcmeMetricEvent) {
        if let Some(metrics) = self.inner.metrics.get() {
            metrics.acme_event(event);
        }
    }

    /// Begin bounded takeover. The stable process lock, then a fresh consumed-route
    /// observation, still gate every ACME request. The caller owns irreversible-drain policy.
    pub fn request_ownership(&self) {
        {
            let mut state = self
                .inner
                .state
                .lock()
                .expect("certificate controller mutex poisoned");
            if !state.driving && state.recovery_started.is_none() {
                state.recovery_started = Some(tokio::time::Instant::now());
            }
        }
        self.inner.requested.store(true, Ordering::SeqCst);
        self.inner.notify.notify_one();
    }

    /// Revoke routing evidence immediately. Ordinary snapshot serving continues during
    /// bounded recovery; ACME polling and challenge ownership require a fresh observation.
    pub fn challenge_route_lost(&self) {
        self.inner.route_lost.store(true, Ordering::SeqCst);
        let mut state = self
            .inner
            .state
            .lock()
            .expect("certificate controller mutex poisoned");
        state.challenge = None;
        state.driving = false;
        state.route_version = None;
        state
            .recovery_started
            .get_or_insert_with(tokio::time::Instant::now);
        self.inner.notify.notify_one();
    }

    /// The pre-drain gate. Failure leaves the running Relay and its last-good serving
    /// certificate untouched. This does not promise completion of an in-flight renewal.
    pub fn export_snapshot(
        &self,
        required_remaining: Duration,
    ) -> io::Result<RelayCertificateSnapshot> {
        let store = self
            .inner
            .state
            .lock()
            .expect("certificate controller mutex poisoned")
            .store
            .clone()
            .ok_or_else(|| io::Error::other("no durable owner snapshot available"))?;
        store.export_snapshot(required_remaining)
    }

    pub fn status(&self) -> RelayCertificateStatus {
        let state = self
            .inner
            .state
            .lock()
            .expect("certificate controller mutex poisoned");
        RelayCertificateStatus {
            serving: usable(&state, &self.inner.options.validation),
            owns_acme: state.owner,
            driving_acme: state.driving,
            maintenance: state.maintenance,
            fingerprint: state.snapshot.as_ref().map(|s| s.fingerprint.clone()),
            expires_at: state.snapshot.as_ref().map(|s| s.expires_at),
            route_version: state.route_version.clone(),
            failure: state.failure,
        }
    }

    pub(crate) fn is_serving(&self) -> bool {
        let state = self
            .inner
            .state
            .lock()
            .expect("certificate controller mutex poisoned");
        usable(&state, &self.inner.options.validation)
    }

    pub(crate) fn readiness(&self) -> watch::Receiver<bool> {
        self.inner.ready.subscribe()
    }
    pub(crate) fn serving_resolver(&self) -> Arc<dyn ResolvesServerCert> {
        Arc::new(Resolver {
            controller: self.clone(),
            challenge: false,
        })
    }
    pub(crate) fn challenge_config(&self) -> Arc<rustls::ServerConfig> {
        let mut config = crate::crypto::server_config_builder()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Resolver {
                controller: self.clone(),
                challenge: true,
            }));
        config.alpn_protocols = vec![crate::acme::ACME_TLS_ALPN.to_vec()];
        Arc::new(config)
    }

    pub(crate) async fn run(&self) -> io::Result<()> {
        if self.inner.running.swap(true, Ordering::SeqCst) {
            return Err(io::Error::other("certificate controller already running"));
        }
        let _running = Running(self.clone());
        let drive = self.drive();
        tokio::pin!(drive);
        loop {
            tokio::select! {
                result = &mut drive => return result,
                _ = tokio::time::sleep(Duration::from_millis(100)) => {
                    let status = self.status();
                    self.inner.ready.send_replace(status.serving);
                    if status.expires_at.is_some() && !status.serving { return self.maintenance("certificate safety deadline reached"); }
                    let overdue = self.inner.state.lock().expect("certificate controller mutex poisoned").recovery_started.is_some_and(|started| started.elapsed() >= self.inner.options.recovery_timeout);
                    if overdue { return self.maintenance("certificate takeover recovery deadline reached"); }
                }
            }
        }
    }

    async fn drive(&self) -> io::Result<()> {
        let mut owner = None;
        // Retries run every `retry_interval`, so a cause is logged once per recovery episode
        // and again only when it changes.
        let mut logged: Option<String> = None;
        loop {
            if !self.inner.requested.load(Ordering::SeqCst) {
                self.inner.notify.notified().await;
                continue;
            }
            let cause = self
                .activate(&mut owner)
                .await
                .err()
                .map(|error| crate::runtime_log::error_chain(&error));
            {
                let mut state = self
                    .inner
                    .state
                    .lock()
                    .expect("certificate controller mutex poisoned");
                // A clean return, or a recovery start cleared by a stored certificate, ends the
                // episode, so the next failure logs even if its cause repeats.
                if cause.is_none() || state.recovery_started.is_none() {
                    logged = None;
                }
                state.challenge = None;
                state.driving = false;
                state.store = None;
                state.route_version = None;
                if state.failure.is_none() {
                    state.failure = Some("certificate activation failed");
                }
                state
                    .recovery_started
                    .get_or_insert_with(tokio::time::Instant::now);
            }
            if let Some(cause) = cause
                && logged.as_ref() != Some(&cause)
            {
                crate::runtime_log::acme(
                    crate::runtime_log::AcmeRole::Relay {
                        relay_hostname: self.inner.options.validation.hostname.as_str(),
                    },
                    crate::runtime_log::AcmeEvent::RecoverableFailure { error: &cause },
                );
                logged = Some(cause);
            }
            tokio::time::sleep(self.inner.options.retry_interval).await;
        }
    }

    async fn activate(&self, owner: &mut Option<CertificateOwner>) -> io::Result<()> {
        if owner.is_none() {
            let directory = self.inner.directory.clone();
            *owner = tokio::task::spawn_blocking(move || CertificateOwner::try_acquire(&directory))
                .await
                .map_err(io::Error::other)?
                .map_err(|error| self.fail("certificate ownership unavailable", &error))?;
            if owner.is_none() {
                self.failure("certificate owner is still running");
                return Err(io::Error::other("certificate owner is still running"));
            }
            self.inner
                .state
                .lock()
                .expect("certificate controller mutex poisoned")
                .owner = true;
            self.record(crate::metrics::AcmeMetricEvent::OwnershipAcquired);
            tracing::info!(
                "relay_hostname" = %self.inner.options.validation.hostname,
                "Relay certificate ownership acquired"
            );
        }
        let owner = owner.as_ref().expect("owner was acquired").clone();
        let policy = self.inner.options.validation.clone();
        let contact = self
            .inner
            .email
            .as_ref()
            .map(|email| format!("mailto:{email}"));
        let url = self.inner.options.directory_url.clone();
        let storage_io = self.inner.options.storage_io.clone();
        let store_contact = contact.clone();
        let store = tokio::task::spawn_blocking(move || {
            CertificateStore::open_with_io(
                owner,
                policy,
                store_contact.as_deref(),
                &url,
                storage_io,
            )
        })
        .await
        .map_err(io::Error::other)?
        .map_err(|error| self.fail("certificate storage unavailable", &error))?;
        if let Ok(snapshot) = self.durable_snapshot(store.clone()).await {
            self.install_snapshot(snapshot)?;
        }
        self.inner
            .state
            .lock()
            .expect("certificate controller mutex poisoned")
            .store = Some(store.clone());
        let (request, proof) = route_proof(self.inner.options.validation.hostname.clone())?;
        self.inner.route_lost.store(false, Ordering::SeqCst);
        self.inner
            .state
            .lock()
            .expect("certificate controller mutex poisoned")
            .challenge = Some(Arc::new(proof));
        let observation = self
            .inner
            .options
            .route_observer
            .observe(request.clone())
            .await
            .map_err(|error| self.fail("challenge route not consumed", &error))?;
        super::route::validate_version(&observation.version)?;
        if observation.fingerprint != request.fingerprint
            || self.inner.route_lost.load(Ordering::SeqCst)
        {
            return Err(io::Error::other("stale challenge route observation"));
        }
        let mut acme = AcmeConfig::new_with_client_config(
            [self.inner.options.validation.hostname.as_str()],
            self.inner.options.client_config.clone(),
        )
        .contact(contact)
        .directory(&self.inner.options.directory_url)
        .cache(store.clone())
        .state();
        {
            let mut state = self
                .inner
                .state
                .lock()
                .expect("certificate controller mutex poisoned");
            state.challenge = Some(acme.resolver());
            state.driving = true;
            state.route_version = Some(observation.version);
            state.failure = None;
        }
        loop {
            if self.inner.route_lost.load(Ordering::SeqCst) {
                return Err(io::Error::other("challenge route lost"));
            }
            let event = tokio::select! {
                biased;
                _ = self.inner.notify.notified() => {
                    if self.inner.route_lost.load(Ordering::SeqCst) { return Err(io::Error::other("challenge route lost")); }
                    continue;
                }
                event = acme.next() => event,
            };
            match event {
                Some(Ok(event @ (EventOk::DeployedCachedCert | EventOk::CertCacheStore))) => {
                    let snapshot = self.durable_snapshot(store.clone()).await?;
                    {
                        let mut state = self
                            .inner
                            .state
                            .lock()
                            .expect("certificate controller mutex poisoned");
                        // Reopening the same due certificate does not repair a failed renewal.
                        // Route-only recovery or a durable renewed certificate can end recovery.
                        if matches!(event, EventOk::CertCacheStore)
                            || state.failed_renewal_fingerprint.as_deref()
                                != Some(snapshot.fingerprint())
                        {
                            state.recovery_started = None;
                            state.failed_renewal_fingerprint = None;
                        }
                    }
                    self.install_snapshot(snapshot)?;
                    let result = self.drive_active(acme, store).await;
                    if result.is_err() {
                        let mut state = self
                            .inner
                            .state
                            .lock()
                            .expect("certificate controller mutex poisoned");
                        state.failed_renewal_fingerprint = state
                            .snapshot
                            .as_ref()
                            .map(|snapshot| snapshot.fingerprint.clone());
                    }
                    return result;
                }
                Some(Ok(_)) => {}
                Some(Err(error)) => {
                    return Err(self.fail("ACME acquisition or persistence failed", &error));
                }
                None => {
                    return Err(self.fail("ACME acquisition or persistence failed", &stopped()));
                }
            }
        }
    }

    async fn durable_snapshot(
        &self,
        store: CertificateStore,
    ) -> io::Result<RelayCertificateSnapshot> {
        let minimum = self.inner.options.validation.minimum_remaining;
        tokio::task::spawn_blocking(move || store.export_snapshot(minimum))
            .await
            .map_err(io::Error::other)?
    }

    async fn drive_active(
        &self,
        mut acme: rustls_acme::AcmeState<io::Error>,
        store: CertificateStore,
    ) -> io::Result<()> {
        // The independent watchdog still enforces certificate safety. Recovery timeout is
        // applied only after this active loop returns an error, not to ordinary renewal sleep.
        loop {
            if self.inner.route_lost.load(Ordering::SeqCst) {
                return Ok(());
            }
            tokio::select! {
                biased;
                _ = self.inner.notify.notified() => if self.inner.route_lost.load(Ordering::SeqCst) { return Ok(()); },
                event = acme.next() => match event {
                    Some(Ok(EventOk::CertCacheStore)) => {
                        self.install_snapshot(self.durable_snapshot(store.clone()).await?)?;
                        let mut state = self.inner.state.lock().expect("certificate controller mutex poisoned");
                        state.recovery_started = None;
                        state.failed_renewal_fingerprint = None;
                    },
                    Some(Ok(_)) => {},
                    Some(Err(error)) => return Err(self.fail("ACME renewal or persistence failed", &error)),
                    None => return Err(self.fail("ACME renewal or persistence failed", &stopped())),
                },
            }
        }
    }

    fn failure(&self, reason: &'static str) {
        self.record(crate::metrics::AcmeMetricEvent::Failure);
        self.inner
            .state
            .lock()
            .expect("certificate controller mutex poisoned")
            .failure = Some(reason);
    }
    /// Records `reason` as the sanitized status failure and returns an error that also
    /// carries the cause, for the activation log line.
    fn fail(&self, reason: &'static str, cause: &(dyn std::error::Error + 'static)) -> io::Error {
        self.failure(reason);
        stage_error(reason, cause)
    }
    fn maintenance(&self, reason: &'static str) -> io::Result<()> {
        let mut state = self
            .inner
            .state
            .lock()
            .expect("certificate controller mutex poisoned");
        state.maintenance = true;
        state.challenge = None;
        state.driving = false;
        state.failure = Some(reason);
        tracing::warn!(
            "relay_hostname" = %self.inner.options.validation.hostname,
            reason,
            "Relay certificate maintenance started"
        );
        drop(state);
        self.record(crate::metrics::AcmeMetricEvent::MaintenanceStarted);
        self.inner.ready.send_replace(false);
        Err(io::Error::other(reason))
    }
}

struct Running(RelayCertificateController);
impl Drop for Running {
    fn drop(&mut self) {
        let mut state = self
            .0
            .inner
            .state
            .lock()
            .expect("certificate controller mutex poisoned");
        state.challenge = None;
        state.driving = false;
    }
}

fn stopped() -> io::Error {
    io::Error::other("certificate manager stopped")
}

/// An activation error naming its stage, with the cause and its source chain.
fn stage_error(stage: &str, cause: &(dyn std::error::Error + 'static)) -> io::Error {
    io::Error::other(format!(
        "{stage}: {}",
        crate::runtime_log::error_chain(cause)
    ))
}

fn usable(state: &State, policy: &CertificateValidation) -> bool {
    let now = policy.now();
    !state.maintenance
        && state.snapshot.as_ref().is_some_and(|s| {
            now >= s.valid_from
                && s.expires_at
                    .duration_since(now)
                    .is_ok_and(|remaining| remaining > policy.safety_margin)
        })
}

struct Resolver {
    controller: RelayCertificateController,
    challenge: bool,
}
impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayCertificateResolver")
            .field("challenge", &self.challenge)
            .finish()
    }
}
impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let controller = &self.controller.inner;
        if hello.server_name() != Some(controller.options.validation.hostname.as_str()) {
            return None;
        }
        let state = controller
            .state
            .lock()
            .expect("certificate controller mutex poisoned");
        if self.challenge {
            if !rustls_acme::is_tls_alpn_challenge(&hello) || !state.owner || state.maintenance {
                return None;
            }
            state.challenge.as_ref()?.resolve(hello)
        } else {
            if hello
                .alpn()
                .is_some_and(|mut protocols| protocols.any(|p| p == crate::acme::ACME_TLS_ALPN))
                || !usable(&state, &controller.options.validation)
            {
                return None;
            }
            state.snapshot.as_ref().map(|s| s.key.clone())
        }
    }
}

#[derive(Debug)]
struct Proof(Arc<CertifiedKey>);
impl ResolvesServerCert for Proof {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

fn route_proof(hostname: crate::RelayHostname) -> io::Result<(ChallengeRouteRequest, Proof)> {
    let generated = rcgen::generate_simple_self_signed(vec![hostname.as_str().to_owned()])
        .map_err(io::Error::other)?;
    let certificate = generated.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::try_from(generated.signing_key.serialize_der())
        .map_err(io::Error::other)?;
    let key = CertifiedKey::from_der(vec![certificate.clone()], key, &crate::crypto::provider())
        .map_err(io::Error::other)?;
    let fingerprint = hex_digest(certificate.as_ref());
    Ok((
        ChallengeRouteRequest {
            hostname,
            certificate,
            fingerprint,
        },
        Proof(Arc::new(key)),
    ))
}
