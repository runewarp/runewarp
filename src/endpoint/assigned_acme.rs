//! Authority-gated automatic Endpoint ACME for exact assigned Terminate-mode hostnames.

use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use futures_util::StreamExt;
use rustls::RootCertStore;
use rustls::client::{WebPkiServerVerifier, danger::ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_acme::{AccountCache, AcmeConfig, CertCache, EventError, EventOk};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;

use super::LiveServices;
use crate::acme::ACME_TLS_ALPN;
use crate::acme_cache::EndpointAcmeCache;
use crate::relay_certificate::CertificateClock;
use crate::runtime_log::{self, AcmeEvent, AcmeRole};
use crate::{EndpointAcmeConfig, PublicHostname, PublicHostnamePattern};

/// Default retry delay after an assigned ACME failure before building a fresh ACME state.
const DEFAULT_INITIAL_RETRY_DELAY: Duration = Duration::from_secs(1);
/// Maximum retry backoff between failed assigned ACME attempts.
const MAX_RETRY_DELAY: Duration = Duration::from_secs(60);

struct SystemClock;
impl CertificateClock for SystemClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

pub(crate) fn system_clock() -> Arc<dyn CertificateClock> {
    Arc::new(SystemClock)
}

/// Local certificate source reported by Endpoint certificate diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalCertificateSource {
    Supplied,
    Acme,
}

impl LocalCertificateSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Supplied => "supplied",
            Self::Acme => "acme",
        }
    }
}

/// Local certificate state for one assigned Terminate-mode hostname, reported separately from
/// routing and without claiming external reachability.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalCertificateStatus {
    pub public_hostname: PublicHostnamePattern,
    pub service: String,
    pub source: LocalCertificateSource,
    pub ready: bool,
    pub expires_at: Option<SystemTime>,
    pub expired: bool,
    pub last_error: Option<String>,
}

/// Prepared Endpoint `[acme]` settings and trust stores shared by assigned ACME grants.
#[derive(Clone)]
pub(crate) struct AssignedAcmeContext {
    pub(crate) acme: EndpointAcmeConfig,
    pub(crate) directory_client_config: Arc<rustls::ClientConfig>,
    pub(crate) issued_roots: Arc<RootCertStore>,
    pub(crate) clock: Arc<dyn CertificateClock>,
    pub(crate) initial_retry_delay: Duration,
}

impl AssignedAcmeContext {
    pub(crate) fn from_config(acme: &EndpointAcmeConfig) -> Result<Self, String> {
        let directory_client_config = super::acme_directory_client_config(acme)?;
        let issued_roots =
            crate::acme::acme_issued_certificate_roots(acme.directory_ca_file.as_deref())
                .map_err(|error| format!("ACME issued certificate trust: {error}"))?;
        Ok(Self {
            acme: acme.clone(),
            directory_client_config,
            issued_roots: Arc::new(issued_roots),
            clock: system_clock(),
            initial_retry_delay: DEFAULT_INITIAL_RETRY_DELAY,
        })
    }
}

struct AssignedAcmeSlotState {
    installed: Option<ValidatedAcmeCertificate>,
    challenge: Option<Arc<dyn ResolvesServerCert>>,
    challenge_stop: Option<watch::Sender<()>>,
    active_session: Option<u64>,
    attempt_generation: u64,
    revoked: bool,
    last_error: Option<String>,
    expired_logged_fingerprint: Option<String>,
}

/// Per-grant Endpoint ACME state for one exact assigned Terminate-mode hostname.
pub(crate) struct AssignedAcmeSlot {
    pub(crate) hostname: PublicHostname,
    pub(crate) service_name: String,
    pub(crate) grant_id: u64,
    clock: Arc<dyn CertificateClock>,
    state: Mutex<AssignedAcmeSlotState>,
    task: Mutex<Option<JoinHandle<()>>>,
}

pub(crate) struct AssignedAcmeHandles {
    pub(crate) slot: Arc<AssignedAcmeSlot>,
    pub(crate) serving_config: Arc<rustls::ServerConfig>,
    pub(crate) challenge_config: Arc<rustls::ServerConfig>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InstallOutcome {
    Installed {
        replaced_prior: bool,
        same_fingerprint: bool,
    },
    Fenced,
}

impl AssignedAcmeSlot {
    pub(crate) fn create(
        hostname: PublicHostname,
        service_name: String,
        grant_id: u64,
        clock: Arc<dyn CertificateClock>,
    ) -> AssignedAcmeHandles {
        let slot = Arc::new(Self {
            hostname,
            service_name,
            grant_id,
            clock,
            state: Mutex::new(AssignedAcmeSlotState {
                installed: None,
                challenge: None,
                challenge_stop: None,
                active_session: None,
                attempt_generation: 0,
                revoked: false,
                last_error: None,
                expired_logged_fingerprint: None,
            }),
            task: Mutex::new(None),
        });
        let serving_config = Arc::new(
            crate::crypto::server_config_builder()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(AssignedAcmeServingResolver {
                    slot: Arc::clone(&slot),
                })),
        );
        let mut challenge = crate::crypto::server_config_builder()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(AssignedAcmeChallengeResolver {
                slot: Arc::clone(&slot),
            }));
        challenge.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];
        AssignedAcmeHandles {
            slot,
            serving_config,
            challenge_config: Arc::new(challenge),
        }
    }

    pub(crate) fn is_running_for_session(&self, session_id: u64) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        !state.revoked && state.active_session == Some(session_id)
    }

    pub(crate) fn has_active_challenge(&self) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        !state.revoked && state.active_session.is_some() && state.challenge.is_some()
    }

    pub(crate) fn challenge_cancelled_receiver(&self) -> Option<watch::Receiver<()>> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.challenge_stop.as_ref().map(watch::Sender::subscribe)
    }

    pub(crate) fn has_installed(&self) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.installed.is_some()
    }

    /// Start or restart automatic ACME work for this grant under live hosting session `session_id`.
    /// Any prior in-flight task is aborted and fenced by incrementing `attempt_generation`.
    pub(crate) fn start_for_session(
        self: &Arc<Self>,
        services: LiveServices,
        ctx: AssignedAcmeContext,
        session_id: u64,
    ) {
        let attempt_generation = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.revoked {
                return;
            }
            state.attempt_generation = state.attempt_generation.saturating_add(1);
            state.active_session = Some(session_id);
            state.challenge = None;
            state.challenge_stop = Some(watch::Sender::new(()));
            state.attempt_generation
        };
        let mut task = self.task.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(old) = task.take() {
            old.abort();
        }
        let slot = Arc::clone(self);
        *task = Some(tokio::spawn(async move {
            run_assigned_acme_slot(services, slot, ctx, session_id, attempt_generation).await;
        }));
    }

    /// Immediately stop automatic ACME work and remove temporary challenge handling on hosting
    /// session disconnect while preserving any valid installed certificate for ordinary TLS.
    pub(crate) fn pause_for_authority_loss(&self) {
        let had_active = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let active = state.active_session.is_some() || state.challenge.is_some();
            state.active_session = None;
            state.challenge = None;
            state.challenge_stop = None;
            state.attempt_generation = state.attempt_generation.saturating_add(1);
            active
        };
        if let Some(old) = self
            .task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            old.abort();
        }
        if had_active {
            runtime_log::acme(
                AcmeRole::Endpoint {
                    public_hostname: self.hostname.as_str(),
                },
                AcmeEvent::Paused {
                    reason: "hosting-session-disconnected",
                },
            );
        }
    }

    /// Permanently revoke this grant (withdrawal, Service opt-out/removal, or target/source change).
    pub(crate) fn revoke(&self) {
        let had_task = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.revoked = true;
            state.active_session = None;
            state.challenge = None;
            state.challenge_stop = None;
            state.attempt_generation = state.attempt_generation.saturating_add(1);
            self.task
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
        };
        if let Some(old) = had_task {
            old.abort();
            runtime_log::acme(
                AcmeRole::Endpoint {
                    public_hostname: self.hostname.as_str(),
                },
                AcmeEvent::Removed,
            );
        }
    }

    /// Stop and take the running task handle so shutdown can await task termination.
    pub(crate) fn take_task_for_stop(&self) -> Option<JoinHandle<()>> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.active_session = None;
        state.challenge = None;
        state.challenge_stop = None;
        state.attempt_generation = state.attempt_generation.saturating_add(1);
        self.task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    #[cfg(test)]
    pub(crate) fn current_attempt_generation(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .attempt_generation
    }

    /// Verify that this slot's own fence state matches `(session_id, attempt_generation)`.
    pub(crate) fn matches_attempt(&self, session_id: u64, attempt_generation: u64) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        !state.revoked
            && state.active_session == Some(session_id)
            && state.attempt_generation == attempt_generation
    }

    /// Atomically install a validated certificate if this slot's fence state still matches.
    /// Callers must hold `LiveServices`'s lock so grant & hosting-session authority cannot change
    /// between the check and the swap.
    pub(crate) fn install_validated_locked(
        &self,
        session_id: u64,
        attempt_generation: u64,
        cert: ValidatedAcmeCertificate,
    ) -> InstallOutcome {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.revoked
            || state.active_session != Some(session_id)
            || state.attempt_generation != attempt_generation
        {
            return InstallOutcome::Fenced;
        }
        let same_fingerprint = state
            .installed
            .as_ref()
            .is_some_and(|prior| prior.fingerprint == cert.fingerprint);
        let replaced_prior = state.installed.is_some() && !same_fingerprint;
        state.installed = Some(cert);
        state.last_error = None;
        state.expired_logged_fingerprint = None;
        InstallOutcome::Installed {
            replaced_prior,
            same_fingerprint,
        }
    }

    fn install_challenge_resolver(
        &self,
        session_id: u64,
        attempt_generation: u64,
        resolver: Arc<dyn ResolvesServerCert>,
    ) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.revoked
            || state.active_session != Some(session_id)
            || state.attempt_generation != attempt_generation
        {
            return false;
        }
        state.challenge = Some(resolver);
        true
    }

    fn clear_challenge(&self, attempt_generation: u64) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.attempt_generation == attempt_generation {
            state.challenge = None;
        }
    }

    fn record_error(&self, attempt_generation: u64, error: &str, log_acme: bool) {
        let (should_log, expires_at) = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.revoked || state.attempt_generation != attempt_generation {
                return;
            }
            state.last_error = Some(error.to_owned());
            (true, state.installed.as_ref().map(|cert| cert.expires_at))
        };
        if should_log {
            if log_acme {
                runtime_log::acme(
                    AcmeRole::Endpoint {
                        public_hostname: self.hostname.as_str(),
                    },
                    AcmeEvent::RecoverableFailure { error },
                );
            }
            runtime_log::endpoint_certificate_error(
                self.hostname.as_str(),
                LocalCertificateSource::Acme.as_str(),
                expires_at,
                error,
            );
        }
    }

    pub(crate) fn status(&self) -> LocalCertificateStatus {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = self.clock.now();
        let (ready, expires_at, expired) = match &state.installed {
            Some(cert) if !state.revoked => (
                cert.is_valid_at(now),
                Some(cert.expires_at),
                now >= cert.expires_at,
            ),
            _ => (false, None, false),
        };
        LocalCertificateStatus {
            public_hostname: PublicHostnamePattern::Exact(self.hostname.clone()),
            service: self.service_name.clone(),
            source: LocalCertificateSource::Acme,
            ready,
            expires_at,
            expired,
            last_error: state.last_error.clone(),
        }
    }
}

impl Drop for AssignedAcmeSlot {
    fn drop(&mut self) {
        if let Some(handle) = self
            .task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            handle.abort();
        }
    }
}

#[derive(Debug)]
struct AssignedAcmeServingResolver {
    slot: Arc<AssignedAcmeSlot>,
}

impl ResolvesServerCert for AssignedAcmeServingResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if rustls_acme::is_tls_alpn_challenge(&hello) {
            return None;
        }
        if !hello
            .server_name()
            .is_some_and(|sni| sni.eq_ignore_ascii_case(self.slot.hostname.as_str()))
        {
            return None;
        }
        let mut state = self
            .slot
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.revoked {
            return None;
        }
        let cert = state.installed.as_ref()?;
        let now = self.slot.clock.now();
        if !cert.is_valid_at(now) {
            if now >= cert.expires_at
                && state.expired_logged_fingerprint.as_deref() != Some(cert.fingerprint.as_str())
            {
                let expires_at = cert.expires_at;
                state.expired_logged_fingerprint = Some(cert.fingerprint.clone());
                drop(state);
                runtime_log::endpoint_certificate_expired(
                    self.slot.hostname.as_str(),
                    LocalCertificateSource::Acme.as_str(),
                    expires_at,
                );
            }
            return None;
        }
        Some(Arc::clone(&cert.certified_key))
    }
}

#[derive(Debug)]
struct AssignedAcmeChallengeResolver {
    slot: Arc<AssignedAcmeSlot>,
}

impl ResolvesServerCert for AssignedAcmeChallengeResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if !rustls_acme::is_tls_alpn_challenge(&hello) {
            return None;
        }
        if !hello
            .server_name()
            .is_some_and(|sni| sni.eq_ignore_ascii_case(self.slot.hostname.as_str()))
        {
            return None;
        }
        let resolver = {
            let state = self
                .slot
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if state.revoked || state.active_session.is_none() {
                return None;
            }
            Arc::clone(state.challenge.as_ref()?)
        };
        resolver.resolve(hello)
    }
}

#[derive(Clone)]
struct GatedEndpointAcmeCache {
    inner: EndpointAcmeCache,
    services: LiveServices,
    slot: Arc<AssignedAcmeSlot>,
    roots: Arc<RootCertStore>,
    session_id: u64,
    attempt_generation: u64,
    logged_start: Arc<AtomicBool>,
    expected_local_spki: Option<Arc<[u8]>>,
}

impl GatedEndpointAcmeCache {
    fn log_fenced(&self, reason: &str) {
        runtime_log::acme(
            AcmeRole::Endpoint {
                public_hostname: self.slot.hostname.as_str(),
            },
            AcmeEvent::Fenced { reason },
        );
    }
}

#[async_trait::async_trait]
impl CertCache for GatedEndpointAcmeCache {
    type EC = io::Error;

    async fn load_cert(
        &self,
        domains: &[String],
        directory_url: &str,
    ) -> Result<Option<Vec<u8>>, Self::EC> {
        if !self.services.is_acme_attempt_authorized(
            self.slot.grant_id,
            self.session_id,
            self.attempt_generation,
        ) {
            self.log_fenced("authority-lost-before-cache-load");
            return Err(io::Error::other(
                "ACME attempt fenced: hosting authority or Terminate demand no longer active",
            ));
        }
        let Some(pem) = self.inner.load_cert(domains, directory_url).await? else {
            if !self.logged_start.swap(true, Ordering::SeqCst) {
                runtime_log::acme(
                    AcmeRole::Endpoint {
                        public_hostname: self.slot.hostname.as_str(),
                    },
                    AcmeEvent::FirstIssuanceStarting {
                        reason: "no-ready-cached-certificate",
                    },
                );
            }
            return Ok(None);
        };
        let now = self.slot.clock.now();
        match validate_assigned_acme_certificate(
            &pem,
            &self.slot.hostname,
            &self.roots,
            self.expected_local_spki.as_deref(),
            now,
        ) {
            Ok(validated) => {
                let remaining = validated
                    .remaining_at(now)
                    .map(|dur| {
                        crate::acme::format_remaining_validity(
                            time::Duration::try_from(dur).unwrap_or(time::Duration::ZERO),
                        )
                    })
                    .unwrap_or_else(|| "0s".to_owned());
                let renewal_due = validated.renewal_due_at(now);
                let expires_at = validated.expires_at;
                let canonical = validated.canonical_pem.to_vec();
                match self.services.install_validated_acme_cert(
                    self.slot.grant_id,
                    self.session_id,
                    self.attempt_generation,
                    validated,
                ) {
                    InstallOutcome::Fenced => {
                        self.log_fenced("authority-lost-before-cached-install");
                        Err(io::Error::other(
                            "ACME cached certificate installation fenced",
                        ))
                    }
                    InstallOutcome::Installed {
                        same_fingerprint, ..
                    } => {
                        self.logged_start.store(true, Ordering::SeqCst);
                        if !same_fingerprint {
                            runtime_log::acme(
                                AcmeRole::Endpoint {
                                    public_hostname: self.slot.hostname.as_str(),
                                },
                                AcmeEvent::CachedCertificateReady {
                                    remaining_validity: &remaining,
                                    renewal_due,
                                },
                            );
                            runtime_log::endpoint_certificate_ready(
                                self.slot.hostname.as_str(),
                                LocalCertificateSource::Acme.as_str(),
                                Some(expires_at),
                            );
                        }
                        Ok(Some(canonical))
                    }
                }
            }
            Err(error) => {
                let reason = error.to_string();
                self.slot
                    .record_error(self.attempt_generation, &reason, false);
                if !self.logged_start.swap(true, Ordering::SeqCst) {
                    let start_reason = match error {
                        AcmeCertificateValidationError::InvalidValidity(_) => {
                            "expired-cached-certificate"
                        }
                        _ => "unusable-cached-certificate",
                    };
                    runtime_log::acme(
                        AcmeRole::Endpoint {
                            public_hostname: self.slot.hostname.as_str(),
                        },
                        AcmeEvent::RenewalStarting {
                            reason: start_reason,
                        },
                    );
                }
                Ok(None)
            }
        }
    }

    async fn store_cert(
        &self,
        domains: &[String],
        directory_url: &str,
        cert: &[u8],
    ) -> Result<(), Self::EC> {
        // Recheck live hosting authority and published Terminate demand before persisting or installing.
        if !self.services.is_acme_attempt_authorized(
            self.slot.grant_id,
            self.session_id,
            self.attempt_generation,
        ) {
            self.log_fenced("authority-lost-before-install");
            return Err(io::Error::other(
                "ACME installation fenced: hosting authority or Terminate demand no longer active",
            ));
        }

        let validated = match validate_assigned_acme_certificate(
            cert,
            &self.slot.hostname,
            &self.roots,
            self.expected_local_spki.as_deref(),
            self.slot.clock.now(),
        ) {
            Ok(validated) => validated,
            Err(error) => {
                let reason = error.to_string();
                self.slot
                    .record_error(self.attempt_generation, &reason, true);
                return Err(io::Error::new(io::ErrorKind::InvalidData, reason));
            }
        };

        let expires_at = validated.expires_at;
        let canonical = validated.canonical_pem.clone();
        if let Err(error) = self
            .inner
            .store_cert(domains, directory_url, &canonical)
            .await
        {
            let reason = format!("cert cache store: {error}");
            self.slot
                .record_error(self.attempt_generation, &reason, true);
            return Err(error);
        }

        match self.services.install_validated_acme_cert(
            self.slot.grant_id,
            self.session_id,
            self.attempt_generation,
            validated,
        ) {
            InstallOutcome::Fenced => {
                self.log_fenced("authority-lost-at-atomic-install");
                Err(io::Error::other(
                    "ACME installation fenced at atomic activation",
                ))
            }
            InstallOutcome::Installed { replaced_prior, .. } => {
                let acme_event = if replaced_prior {
                    AcmeEvent::CertificateRenewed
                } else {
                    AcmeEvent::CertificateIssued
                };
                runtime_log::acme(
                    AcmeRole::Endpoint {
                        public_hostname: self.slot.hostname.as_str(),
                    },
                    acme_event,
                );
                runtime_log::endpoint_certificate_ready(
                    self.slot.hostname.as_str(),
                    LocalCertificateSource::Acme.as_str(),
                    Some(expires_at),
                );
                Ok(())
            }
        }
    }
}

#[async_trait::async_trait]
impl AccountCache for GatedEndpointAcmeCache {
    type EA = io::Error;

    async fn load_account(
        &self,
        contact: &[String],
        directory_url: &str,
    ) -> Result<Option<Vec<u8>>, Self::EA> {
        if !self.services.is_acme_attempt_authorized(
            self.slot.grant_id,
            self.session_id,
            self.attempt_generation,
        ) {
            return Err(io::Error::other("ACME account load fenced"));
        }
        self.inner.load_account(contact, directory_url).await
    }

    async fn store_account(
        &self,
        contact: &[String],
        directory_url: &str,
        account: &[u8],
    ) -> Result<(), Self::EA> {
        if !self.services.is_acme_attempt_authorized(
            self.slot.grant_id,
            self.session_id,
            self.attempt_generation,
        ) {
            return Err(io::Error::other("ACME account store fenced"));
        }
        self.inner
            .store_account(contact, directory_url, account)
            .await
    }
}

async fn run_assigned_acme_slot(
    services: LiveServices,
    slot: Arc<AssignedAcmeSlot>,
    ctx: AssignedAcmeContext,
    session_id: u64,
    attempt_generation: u64,
) {
    let mut backoff = ctx.initial_retry_delay;
    let logged_start = Arc::new(AtomicBool::new(slot.has_installed()));
    loop {
        if !services.is_acme_attempt_authorized(slot.grant_id, session_id, attempt_generation) {
            slot.clear_challenge(attempt_generation);
            return;
        }
        let cache = GatedEndpointAcmeCache {
            inner: EndpointAcmeCache::new(ctx.acme.state_directory.clone()),
            services: services.clone(),
            slot: Arc::clone(&slot),
            roots: Arc::clone(&ctx.issued_roots),
            session_id,
            attempt_generation,
            logged_start: Arc::clone(&logged_start),
            expected_local_spki: None,
        };
        let mut state = AcmeConfig::new_with_client_config(
            [slot.hostname.as_str()],
            Arc::clone(&ctx.directory_client_config),
        )
        .contact(
            ctx.acme
                .email
                .as_deref()
                .map(|email| format!("mailto:{email}")),
        )
        .directory(&ctx.acme.directory)
        .cache(cache)
        .state();

        if !slot.install_challenge_resolver(session_id, attempt_generation, state.resolver()) {
            return;
        }

        loop {
            let Some(event) = state.next().await else {
                slot.clear_challenge(attempt_generation);
                slot.record_error(
                    attempt_generation,
                    "ACME certificate manager stopped unexpectedly",
                    true,
                );
                break;
            };
            if !services.is_acme_attempt_authorized(slot.grant_id, session_id, attempt_generation) {
                slot.clear_challenge(attempt_generation);
                return;
            }
            match event {
                Ok(EventOk::DeployedCachedCert | EventOk::CertCacheStore) => {
                    backoff = ctx.initial_retry_delay;
                }
                Ok(EventOk::DeployedNewCert | EventOk::AccountCacheStore) => {}
                Err(error) => {
                    slot.clear_challenge(attempt_generation);
                    // `store_cert` already recorded & logged validation/persistence failures.
                    if !matches!(error, EventError::CertCacheStore(_)) {
                        let message = runtime_log::error_chain(&error);
                        slot.record_error(attempt_generation, &message, true);
                    }
                    // Restart with a fresh AcmeState so rejected certs cannot arm a 60-day sleep
                    // and failed authorizations cannot leave stale challenge data on the resolver.
                    break;
                }
            }
        }

        slot.clear_challenge(attempt_generation);
        if !services.is_acme_attempt_authorized(slot.grant_id, session_id, attempt_generation) {
            return;
        }
        tokio::time::sleep(backoff).await;
        backoff = backoff.saturating_mul(2).min(MAX_RETRY_DELAY);
    }
}

impl fmt::Debug for AssignedAcmeSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssignedAcmeSlot")
            .field("hostname", &self.hostname)
            .field("service_name", &self.service_name)
            .field("grant_id", &self.grant_id)
            .finish_non_exhaustive()
    }
}

/// Maximum accepted PEM bundle size for an assigned ACME certificate (matches Relay ACME).
const MAX_ACME_PEM_BYTES: usize = 128 * 1024;

/// Independently validated Endpoint ACME certificate material ready for atomic installation.
#[derive(Clone)]
pub(crate) struct ValidatedAcmeCertificate {
    pub(crate) canonical_pem: Arc<[u8]>,
    pub(crate) certified_key: Arc<CertifiedKey>,
    pub(crate) valid_from: SystemTime,
    pub(crate) expires_at: SystemTime,
    pub(crate) fingerprint: String,
    #[cfg(test)]
    pub(crate) public_key_spki: Arc<[u8]>,
}

impl fmt::Debug for ValidatedAcmeCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedAcmeCertificate")
            .field("fingerprint", &self.fingerprint)
            .field("valid_from", &self.valid_from)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

impl ValidatedAcmeCertificate {
    pub(crate) fn is_valid_at(&self, now: SystemTime) -> bool {
        now >= self.valid_from && now < self.expires_at
    }

    pub(crate) fn renewal_due_at(&self, now: SystemTime) -> bool {
        let Ok(window) = self.expires_at.duration_since(self.valid_from) else {
            return true;
        };
        let threshold = self
            .expires_at
            .checked_sub(window / 3)
            .unwrap_or(self.valid_from);
        now >= threshold
    }

    pub(crate) fn remaining_at(&self, now: SystemTime) -> Option<Duration> {
        self.expires_at
            .duration_since(now)
            .ok()
            .filter(|remaining| !remaining.is_zero())
    }
}

/// Specific reason an assigned ACME certificate failed independent validation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum AcmeCertificateValidationError {
    Oversized,
    InvalidPem(String),
    UnexpectedPrivateKeyCount(usize),
    PrivateKeyMustComeFirst,
    MissingCertificateChain,
    MismatchedPrivateKey,
    UnexpectedLocalPrivateKey,
    InvalidX509(String),
    InvalidSan(String),
    InvalidValidity(String),
    CaLeafNotAllowed,
    NonServerLeaf,
    UntrustedChain(String),
}

impl fmt::Display for AcmeCertificateValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Oversized => f.write_str("ACME certificate PEM exceeds size limit"),
            Self::InvalidPem(reason) => write!(f, "ACME certificate PEM is invalid: {reason}"),
            Self::UnexpectedPrivateKeyCount(count) => write!(
                f,
                "ACME certificate PEM must contain exactly one private key (found {count})"
            ),
            Self::PrivateKeyMustComeFirst => f.write_str(
                "ACME certificate PEM must place the local private key before certificates",
            ),
            Self::MissingCertificateChain => {
                f.write_str("ACME certificate PEM contains no certificates")
            }
            Self::MismatchedPrivateKey => {
                f.write_str("ACME certificate public key does not match the local private key")
            }
            Self::UnexpectedLocalPrivateKey => {
                f.write_str("ACME certificate does not match the expected local private key")
            }
            Self::InvalidX509(reason) => write!(f, "ACME leaf X.509 parsing failed: {reason}"),
            Self::InvalidSan(reason) => write!(f, "ACME leaf SAN check failed: {reason}"),
            Self::InvalidValidity(reason) => write!(f, "ACME leaf validity check failed: {reason}"),
            Self::CaLeafNotAllowed => f.write_str("ACME leaf certificate must not be a CA"),
            Self::NonServerLeaf => {
                f.write_str("ACME leaf certificate must be valid for TLS server authentication")
            }
            Self::UntrustedChain(reason) => {
                write!(
                    f,
                    "ACME certificate chain failed trust verification: {reason}"
                )
            }
        }
    }
}

impl std::error::Error for AcmeCertificateValidationError {}

/// Validate an assigned Endpoint ACME certificate PEM bundle before persisting or installing it:
/// 1. Expected local private key (single private key first, matches leaf SPKI and optional expected SPKI)
/// 2. Sole DNS SAN matching the exact assigned hostname
/// 3. Current validity window (`not_before <= now < not_after`)
/// 4. Non-CA server leaf (no `cA=true`, no `keyCertSign`/`cRLSign`, serverAuth EKU if EKU present)
/// 5. Trusted chain verified against `roots` at `now`
pub(crate) fn validate_assigned_acme_certificate(
    pem: &[u8],
    expected_hostname: &PublicHostname,
    roots: &Arc<RootCertStore>,
    expected_local_spki: Option<&[u8]>,
    now: SystemTime,
) -> Result<ValidatedAcmeCertificate, AcmeCertificateValidationError> {
    if pem.len() > MAX_ACME_PEM_BYTES {
        return Err(AcmeCertificateValidationError::Oversized);
    }
    let text = std::str::from_utf8(pem)
        .map_err(|error| AcmeCertificateValidationError::InvalidPem(error.to_string()))?;

    let mut private_key_blocks = Vec::new();
    let mut cert_blocks = Vec::new();
    let mut first_block_is_key = None;
    let mut rest = text;
    while let Some(begin_pos) = rest.find("-----BEGIN ") {
        let after_begin = &rest[begin_pos + "-----BEGIN ".len()..];
        let Some(label_end) = after_begin.find("-----") else {
            return Err(AcmeCertificateValidationError::InvalidPem(
                "unterminated PEM BEGIN header".to_owned(),
            ));
        };
        let label = &after_begin[..label_end];
        let end_marker = format!("-----END {label}-----");
        let body_start = &after_begin[label_end + "-----".len()..];
        let Some(end_pos) = body_start.find(&end_marker) else {
            return Err(AcmeCertificateValidationError::InvalidPem(format!(
                "missing END marker for PEM block `{label}`"
            )));
        };
        let block_total_end = begin_pos
            + "-----BEGIN ".len()
            + label_end
            + "-----".len()
            + end_pos
            + end_marker.len();
        let block = &rest[begin_pos..block_total_end];
        match label {
            "PRIVATE KEY" | "EC PRIVATE KEY" | "RSA PRIVATE KEY" => {
                first_block_is_key.get_or_insert(true);
                private_key_blocks.push(block);
            }
            "CERTIFICATE" => {
                first_block_is_key.get_or_insert(false);
                cert_blocks.push(block);
            }
            other => {
                return Err(AcmeCertificateValidationError::InvalidPem(format!(
                    "unexpected PEM block `{other}`"
                )));
            }
        }
        rest = &rest[block_total_end..];
    }

    if private_key_blocks.len() != 1 {
        return Err(AcmeCertificateValidationError::UnexpectedPrivateKeyCount(
            private_key_blocks.len(),
        ));
    }
    if first_block_is_key != Some(true) {
        return Err(AcmeCertificateValidationError::PrivateKeyMustComeFirst);
    }
    if cert_blocks.is_empty() {
        return Err(AcmeCertificateValidationError::MissingCertificateChain);
    }

    let private_key = PrivateKeyDer::from_pem_slice(private_key_blocks[0].as_bytes())
        .map_err(|error| AcmeCertificateValidationError::InvalidPem(error.to_string()))?;
    let mut chain = Vec::with_capacity(cert_blocks.len());
    for block in &cert_blocks {
        let cert = CertificateDer::from_pem_slice(block.as_bytes())
            .map_err(|error| AcmeCertificateValidationError::InvalidPem(error.to_string()))?;
        chain.push(cert);
    }

    let certified_key =
        CertifiedKey::from_der(chain.clone(), private_key, &crate::crypto::provider())
            .map_err(|_| AcmeCertificateValidationError::MismatchedPrivateKey)?;
    certified_key
        .keys_match()
        .map_err(|_| AcmeCertificateValidationError::MismatchedPrivateKey)?;

    let leaf = &chain[0];
    let (remainder, parsed) = parse_x509_certificate(leaf.as_ref())
        .map_err(|error| AcmeCertificateValidationError::InvalidX509(error.to_string()))?;
    if !remainder.is_empty() {
        return Err(AcmeCertificateValidationError::InvalidX509(
            "trailing bytes after leaf X.509 DER".to_owned(),
        ));
    }

    let leaf_spki = parsed.public_key().raw;
    if let Some(expected_spki) = expected_local_spki
        && leaf_spki != expected_spki
    {
        return Err(AcmeCertificateValidationError::UnexpectedLocalPrivateKey);
    }

    // Check sole DNS SAN matching exact assigned hostname.
    let san = parsed
        .subject_alternative_name()
        .map_err(|error| AcmeCertificateValidationError::InvalidSan(error.to_string()))?
        .ok_or_else(|| {
            AcmeCertificateValidationError::InvalidSan("missing SubjectAlternativeName".to_owned())
        })?;
    if san.value.general_names.len() != 1 {
        return Err(AcmeCertificateValidationError::InvalidSan(format!(
            "expected sole DNS SAN, found {} entries",
            san.value.general_names.len()
        )));
    }
    match &san.value.general_names[0] {
        GeneralName::DNSName(dns) => {
            if dns.contains('*') || !dns.eq_ignore_ascii_case(expected_hostname.as_str()) {
                return Err(AcmeCertificateValidationError::InvalidSan(format!(
                    "leaf DNS SAN does not match assigned exact hostname `{expected_hostname}`"
                )));
            }
        }
        _ => {
            return Err(AcmeCertificateValidationError::InvalidSan(
                "leaf SAN entry is not a DNS name".to_owned(),
            ));
        }
    }

    // Check current validity window.
    let valid_from_secs =
        u64::try_from(parsed.validity().not_before.timestamp()).map_err(|_| {
            AcmeCertificateValidationError::InvalidValidity(
                "invalid not_before timestamp".to_owned(),
            )
        })?;
    let expires_at_secs = u64::try_from(parsed.validity().not_after.timestamp()).map_err(|_| {
        AcmeCertificateValidationError::InvalidValidity("invalid not_after timestamp".to_owned())
    })?;
    let valid_from = SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(valid_from_secs))
        .ok_or_else(|| {
            AcmeCertificateValidationError::InvalidValidity("not_before overflow".to_owned())
        })?;
    let expires_at = SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(expires_at_secs))
        .ok_or_else(|| {
            AcmeCertificateValidationError::InvalidValidity("not_after overflow".to_owned())
        })?;
    if valid_from >= expires_at {
        return Err(AcmeCertificateValidationError::InvalidValidity(
            "not_before is not before not_after".to_owned(),
        ));
    }
    if now < valid_from {
        return Err(AcmeCertificateValidationError::InvalidValidity(
            "certificate is not yet valid".to_owned(),
        ));
    }
    if now >= expires_at {
        return Err(AcmeCertificateValidationError::InvalidValidity(
            "certificate is expired".to_owned(),
        ));
    }

    // Check non-CA server leaf.
    let basic_constraints = parsed
        .basic_constraints()
        .map_err(|error| AcmeCertificateValidationError::InvalidX509(error.to_string()))?;
    if basic_constraints.is_some_and(|bc| bc.value.ca) {
        return Err(AcmeCertificateValidationError::CaLeafNotAllowed);
    }
    let key_usage = parsed
        .key_usage()
        .map_err(|error| AcmeCertificateValidationError::InvalidX509(error.to_string()))?;
    if key_usage.is_some_and(|ku| ku.value.key_cert_sign() || ku.value.crl_sign()) {
        return Err(AcmeCertificateValidationError::CaLeafNotAllowed);
    }
    let eku = parsed
        .extended_key_usage()
        .map_err(|error| AcmeCertificateValidationError::InvalidX509(error.to_string()))?;
    if let Some(eku) = eku
        && !eku.value.server_auth
    {
        return Err(AcmeCertificateValidationError::NonServerLeaf);
    }

    // Check trusted chain against isolated root store at `now`.
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::clone(roots), crate::crypto::provider())
            .build()
            .map_err(|error| AcmeCertificateValidationError::UntrustedChain(error.to_string()))?;
    let server_name = ServerName::try_from(expected_hostname.as_str().to_owned())
        .map_err(|error| AcmeCertificateValidationError::InvalidSan(error.to_string()))?;
    let unix_now = now.duration_since(SystemTime::UNIX_EPOCH).map_err(|_| {
        AcmeCertificateValidationError::InvalidValidity(
            "current clock precedes UNIX epoch".to_owned(),
        )
    })?;
    verifier
        .verify_server_cert(
            leaf,
            &chain[1..],
            &server_name,
            &[],
            UnixTime::since_unix_epoch(unix_now),
        )
        .map_err(|error| AcmeCertificateValidationError::UntrustedChain(error.to_string()))?;

    // Canonicalize validated PEM: sole local private key followed by validated certificate chain.
    let mut canonical = String::new();
    canonical.push_str(private_key_blocks[0].trim());
    canonical.push('\n');
    for block in &cert_blocks {
        canonical.push_str(block.trim());
        canonical.push('\n');
    }

    let fingerprint = Sha256::digest(leaf.as_ref())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();

    Ok(ValidatedAcmeCertificate {
        canonical_pem: canonical.into_bytes().into(),
        certified_key: Arc::new(certified_key),
        valid_from,
        expires_at,
        fingerprint,
        #[cfg(test)]
        public_key_spki: leaf_spki.to_vec().into(),
    })
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
        KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PublicKeyData, SanType,
    };
    use rustls::RootCertStore;
    use time::OffsetDateTime;

    use super::{AcmeCertificateValidationError, validate_assigned_acme_certificate};
    use crate::PublicHostname;

    struct TestCa {
        issuer: Issuer<'static, KeyPair>,
        cert_pem: String,
        roots: Arc<RootCertStore>,
    }

    impl TestCa {
        fn new() -> Self {
            let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
            let mut params = CertificateParams::new(Vec::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let cert = params.self_signed(&key).unwrap();
            let mut roots = RootCertStore::empty();
            roots.add(cert.der().clone()).unwrap();
            Self {
                issuer: Issuer::new(params, key),
                cert_pem: cert.pem(),
                roots: Arc::new(roots),
            }
        }

        fn sign_leaf(&self, key: &KeyPair, params: CertificateParams) -> String {
            let cert = params.signed_by(key, &self.issuer).unwrap();
            format!("{}{}", cert.pem(), self.cert_pem)
        }
    }

    fn hostname(name: &str) -> PublicHostname {
        PublicHostname::try_from(name).unwrap()
    }

    fn valid_params(sans: &[&str]) -> CertificateParams {
        let mut params =
            CertificateParams::new(sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
                .unwrap();
        let now = OffsetDateTime::now_utc();
        params.is_ca = IsCa::NoCa;
        params.not_before = now - time::Duration::hours(1);
        params.not_after = now + time::Duration::days(30);
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        params
    }

    fn pem_bundle(key: &KeyPair, chain_pem: &str) -> Vec<u8> {
        format!("{}\n{}", key.serialize_pem(), chain_pem).into_bytes()
    }

    #[test]
    fn accepts_valid_trusted_exact_leaf_matching_expected_local_key() {
        let ca = TestCa::new();
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let chain = ca.sign_leaf(&key, valid_params(&["app.example.test"]));
        let pem = pem_bundle(&key, &chain);
        let expected_spki = key.subject_public_key_info();

        let validated = validate_assigned_acme_certificate(
            &pem,
            &hostname("app.example.test"),
            &ca.roots,
            Some(&expected_spki),
            SystemTime::now(),
        )
        .expect("valid certificate should pass");

        assert!(validated.is_valid_at(SystemTime::now()));
        assert!(!validated.fingerprint.is_empty());
        assert_eq!(validated.public_key_spki.as_ref(), expected_spki.as_slice());
    }

    #[test]
    fn rejects_mismatched_key_unexpected_local_key_and_extra_private_key() {
        let ca = TestCa::new();
        let csr_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let other_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let chain_for_other = ca.sign_leaf(&other_key, valid_params(&["app.example.test"]));

        // Local private key does not match the CA-issued leaf's public key.
        let mismatched = pem_bundle(&csr_key, &chain_for_other);
        let err = validate_assigned_acme_certificate(
            &mismatched,
            &hostname("app.example.test"),
            &ca.roots,
            None,
            SystemTime::now(),
        )
        .unwrap_err();
        assert_eq!(err, AcmeCertificateValidationError::MismatchedPrivateKey);

        // Valid pair, but does not match the expected local private key SPKI.
        let valid_other = pem_bundle(&other_key, &chain_for_other);
        let err = validate_assigned_acme_certificate(
            &valid_other,
            &hostname("app.example.test"),
            &ca.roots,
            Some(&csr_key.subject_public_key_info()),
            SystemTime::now(),
        )
        .unwrap_err();
        assert_eq!(
            err,
            AcmeCertificateValidationError::UnexpectedLocalPrivateKey
        );

        // Injected second private key inside downloaded CA response.
        let injected = format!(
            "{}\n{}\n{}",
            csr_key.serialize_pem(),
            other_key.serialize_pem(),
            chain_for_other
        )
        .into_bytes();
        let err = validate_assigned_acme_certificate(
            &injected,
            &hostname("app.example.test"),
            &ca.roots,
            None,
            SystemTime::now(),
        )
        .unwrap_err();
        assert_eq!(
            err,
            AcmeCertificateValidationError::UnexpectedPrivateKeyCount(2)
        );
    }

    #[test]
    fn rejects_non_sole_wildcard_wrong_or_non_dns_san() {
        let ca = TestCa::new();
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();

        // Multiple DNS SANs even though assigned hostname is included.
        let multi = pem_bundle(
            &key,
            &ca.sign_leaf(
                &key,
                valid_params(&["app.example.test", "extra.example.test"]),
            ),
        );
        assert!(matches!(
            validate_assigned_acme_certificate(
                &multi,
                &hostname("app.example.test"),
                &ca.roots,
                None,
                SystemTime::now(),
            ),
            Err(AcmeCertificateValidationError::InvalidSan(_))
        ));

        // Wildcard SAN covering the hostname is not a sole exact DNS SAN.
        let wildcard = pem_bundle(&key, &ca.sign_leaf(&key, valid_params(&["*.example.test"])));
        assert!(matches!(
            validate_assigned_acme_certificate(
                &wildcard,
                &hostname("app.example.test"),
                &ca.roots,
                None,
                SystemTime::now(),
            ),
            Err(AcmeCertificateValidationError::InvalidSan(_))
        ));

        // Wrong exact DNS SAN.
        let wrong = pem_bundle(
            &key,
            &ca.sign_leaf(&key, valid_params(&["other.example.test"])),
        );
        assert!(matches!(
            validate_assigned_acme_certificate(
                &wrong,
                &hostname("app.example.test"),
                &ca.roots,
                None,
                SystemTime::now(),
            ),
            Err(AcmeCertificateValidationError::InvalidSan(_))
        ));

        // Extra non-DNS SAN (IP address) alongside the exact DNS SAN.
        let mut with_ip = valid_params(&["app.example.test"]);
        with_ip
            .subject_alt_names
            .push(SanType::IpAddress("127.0.0.1".parse::<IpAddr>().unwrap()));
        let ip_bundle = pem_bundle(&key, &ca.sign_leaf(&key, with_ip));
        assert!(matches!(
            validate_assigned_acme_certificate(
                &ip_bundle,
                &hostname("app.example.test"),
                &ca.roots,
                None,
                SystemTime::now(),
            ),
            Err(AcmeCertificateValidationError::InvalidSan(_))
        ));
    }

    #[test]
    fn rejects_expired_and_not_yet_valid_certificates() {
        let ca = TestCa::new();
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();

        let mut expired = valid_params(&["app.example.test"]);
        expired.not_before = OffsetDateTime::now_utc() - time::Duration::days(10);
        expired.not_after = OffsetDateTime::now_utc() - time::Duration::minutes(1);
        let expired_pem = pem_bundle(&key, &ca.sign_leaf(&key, expired));
        assert!(matches!(
            validate_assigned_acme_certificate(
                &expired_pem,
                &hostname("app.example.test"),
                &ca.roots,
                None,
                SystemTime::now(),
            ),
            Err(AcmeCertificateValidationError::InvalidValidity(_))
        ));

        let mut future = valid_params(&["app.example.test"]);
        future.not_before = OffsetDateTime::now_utc() + time::Duration::hours(2);
        future.not_after = OffsetDateTime::now_utc() + time::Duration::days(30);
        let future_pem = pem_bundle(&key, &ca.sign_leaf(&key, future));
        assert!(matches!(
            validate_assigned_acme_certificate(
                &future_pem,
                &hostname("app.example.test"),
                &ca.roots,
                None,
                SystemTime::now(),
            ),
            Err(AcmeCertificateValidationError::InvalidValidity(_))
        ));

        // Valid now, but checking at a future clock past expiry fails.
        let good = pem_bundle(
            &key,
            &ca.sign_leaf(&key, valid_params(&["app.example.test"])),
        );
        let far_future = SystemTime::now() + Duration::from_secs(60 * 86400);
        assert!(matches!(
            validate_assigned_acme_certificate(
                &good,
                &hostname("app.example.test"),
                &ca.roots,
                None,
                far_future,
            ),
            Err(AcmeCertificateValidationError::InvalidValidity(_))
        ));
    }

    #[test]
    fn rejects_ca_leaf_key_cert_sign_and_non_server_eku() {
        let ca = TestCa::new();
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();

        // Leaf with BasicConstraints cA = true.
        let mut ca_leaf = valid_params(&["app.example.test"]);
        ca_leaf.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_leaf_pem = pem_bundle(&key, &ca.sign_leaf(&key, ca_leaf));
        assert_eq!(
            validate_assigned_acme_certificate(
                &ca_leaf_pem,
                &hostname("app.example.test"),
                &ca.roots,
                None,
                SystemTime::now(),
            )
            .unwrap_err(),
            AcmeCertificateValidationError::CaLeafNotAllowed
        );

        // Leaf with keyCertSign KeyUsage.
        let mut key_cert_sign = valid_params(&["app.example.test"]);
        key_cert_sign.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let key_cert_sign_pem = pem_bundle(&key, &ca.sign_leaf(&key, key_cert_sign));
        assert_eq!(
            validate_assigned_acme_certificate(
                &key_cert_sign_pem,
                &hostname("app.example.test"),
                &ca.roots,
                None,
                SystemTime::now(),
            )
            .unwrap_err(),
            AcmeCertificateValidationError::CaLeafNotAllowed
        );

        // Leaf with ClientAuth-only EKU (not ServerAuth).
        let mut client_only = valid_params(&["app.example.test"]);
        client_only.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let client_only_pem = pem_bundle(&key, &ca.sign_leaf(&key, client_only));
        assert_eq!(
            validate_assigned_acme_certificate(
                &client_only_pem,
                &hostname("app.example.test"),
                &ca.roots,
                None,
                SystemTime::now(),
            )
            .unwrap_err(),
            AcmeCertificateValidationError::NonServerLeaf
        );
    }

    #[test]
    fn rejects_untrusted_chain_keeping_test_trust_isolated() {
        let trusted_ca = TestCa::new();
        let untrusted_ca = TestCa::new();
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let untrusted_pem = pem_bundle(
            &key,
            &untrusted_ca.sign_leaf(&key, valid_params(&["app.example.test"])),
        );

        assert!(matches!(
            validate_assigned_acme_certificate(
                &untrusted_pem,
                &hostname("app.example.test"),
                &trusted_ca.roots,
                None,
                SystemTime::now(),
            ),
            Err(AcmeCertificateValidationError::UntrustedChain(_))
        ));

        // Default production roots (no directory-ca-file) never trust a private test CA.
        let prod_roots = Arc::new(crate::acme::acme_issued_certificate_roots(None).unwrap());
        assert!(matches!(
            validate_assigned_acme_certificate(
                &untrusted_pem,
                &hostname("app.example.test"),
                &prod_roots,
                None,
                SystemTime::now(),
            ),
            Err(AcmeCertificateValidationError::UntrustedChain(_))
        ));
    }
}
