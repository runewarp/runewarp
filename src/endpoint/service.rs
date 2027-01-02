use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, PoisonError, RwLock};
use tokio::sync::watch;

use super::TerminationTlsConfigs;
use super::assigned_acme::{
    AssignedAcmeContext, AssignedAcmeSlot, InstallOutcome, LocalCertificateSource,
    LocalCertificateStatus, ValidatedAcmeCertificate,
};
use crate::hostname::PublicHostnameMap;
use crate::runtime_log;
use crate::tls_material::{LeafTlsMaterial, TlsMaterialError};
use crate::{
    EndpointTlsMode, ManagedServiceConfig, PublicHostname, PublicHostnamePattern, ServiceConfig,
};

macro_rules! wildcard_acme_reason {
    () => {
        "a wildcard in visitor-hostnames needs its own cert-file and key-file; Endpoint ACME issues exact hostnames only"
    };
}

macro_rules! missing_service_certificate_reason {
    () => {
        "needs a certificate: set its cert-file and key-file, or enable ACME with [acme] or --acme to issue one"
    };
}

/// Why a Terminate-mode Service that lists a wildcard but has no certificate files is
/// rejected. TLS-ALPN-01 cannot issue wildcard certificates, so ACME can never serve it.
pub(crate) const WILDCARD_ACME_REASON: &str = wildcard_acme_reason!();

/// [`WILDCARD_ACME_REASON`] for a `[[service]]` table.
pub(crate) const WILDCARD_ACME_MESSAGE: &str = concat!(
    "service[] with visitor-tls = \"terminate\" and ",
    wildcard_acme_reason!()
);

/// Why a Terminate-mode Service with neither its own certificate files nor `[acme]` is
/// rejected.
pub(crate) const MISSING_SERVICE_CERTIFICATE_REASON: &str = missing_service_certificate_reason!();

/// [`MISSING_SERVICE_CERTIFICATE_REASON`] for a `[[service]]` table.
pub(crate) const MISSING_SERVICE_CERTIFICATE_MESSAGE: &str = concat!(
    "service[] with visitor-tls = \"terminate\" ",
    missing_service_certificate_reason!()
);

#[derive(Clone)]
pub(crate) struct ServiceSelector {
    services: Arc<[ServiceConfig]>,
    by_hostname: Arc<PublicHostnameMap<usize>>,
    catch_all: Option<usize>,
}

impl ServiceSelector {
    /// Expects services that passed [`validate_services`]; a repeated pattern or Catch-all keeps
    /// its first Service.
    pub(crate) fn new(services: Vec<ServiceConfig>) -> Self {
        let mut by_hostname = PublicHostnameMap::default();
        let mut catch_all = None;
        for (index, service) in services.iter().enumerate() {
            match &service.public_hostnames {
                Some(patterns) => {
                    for pattern in patterns {
                        let _ = by_hostname.insert(pattern.clone(), index);
                    }
                }
                None => {
                    catch_all.get_or_insert(index);
                }
            }
        }
        Self {
            services: services.into(),
            by_hostname: Arc::new(by_hostname),
            catch_all,
        }
    }

    /// An exact entry, then a wildcard covering the hostname, then the Catch-all Service.
    pub(crate) fn select(&self, public_hostname: &PublicHostname) -> Option<&ServiceConfig> {
        self.by_hostname
            .get(public_hostname.as_str())
            .copied()
            .or(self.catch_all)
            .and_then(|index| self.services.get(index))
    }
}

/// Services and the Terminate-mode TLS configs that serve them. A Visitor stream routes against
/// one snapshot from accept to close.
pub(crate) struct ServicesSnapshot {
    selector: ServiceSelector,
    tls: TerminationTlsConfigs,
}

impl ServicesSnapshot {
    pub(crate) fn new(services: Vec<ServiceConfig>, tls: TerminationTlsConfigs) -> Self {
        Self {
            selector: ServiceSelector::new(services),
            tls,
        }
    }

    pub(crate) fn select(&self, public_hostname: &PublicHostname) -> Option<&ServiceConfig> {
        self.selector.select(public_hostname)
    }

    pub(crate) fn tls(&self) -> &TerminationTlsConfigs {
        &self.tls
    }
}

/// Capture the routing permission before intake. Only local routes can use local TLS configs.
#[derive(Clone)]
pub(super) enum VisitorServices {
    Local(Arc<ServicesSnapshot>),
    Assigned(Arc<PublicHostnameMap<AssignedService>>),
    Waiting,
}

enum AssignedTlsMode {
    Passthrough,
    Supplied(Arc<rustls::ServerConfig>),
    Acme {
        slot: Arc<AssignedAcmeSlot>,
        serving: Arc<rustls::ServerConfig>,
        challenge: Arc<rustls::ServerConfig>,
    },
}

pub(super) struct AssignedService {
    backend: String,
    mode: AssignedTlsMode,
    withdrawn: watch::Receiver<()>,
}

pub(super) enum VisitorRoute<'a> {
    Terminate {
        backend: std::borrow::Cow<'a, str>,
        proxy: bool,
        tls_config: Option<Arc<rustls::ServerConfig>>,
        acme_challenge: Option<Arc<rustls::ServerConfig>>,
        withdrawn: Option<watch::Receiver<()>>,
        challenge_cancelled: Option<watch::Receiver<()>>,
    },
    Passthrough {
        backend: std::borrow::Cow<'a, str>,
        proxy: bool,
        withdrawn: Option<watch::Receiver<()>>,
    },
}

/// Runtime state of a `managed-hostnames = true` Service: its local TCP target, TLS mode, and
/// loaded supplied certificate (when in Terminate mode).
#[derive(Clone)]
pub(crate) struct ManagedServiceRuntime {
    pub(crate) backend_address: String,
    pub(crate) tls_mode: EndpointTlsMode,
    pub(crate) certificate: Option<LeafTlsMaterial>,
}

pub(crate) fn managed_service_runtimes(
    managed: &BTreeMap<String, ManagedServiceConfig>,
    certificates: &BTreeMap<String, LeafTlsMaterial>,
) -> BTreeMap<String, ManagedServiceRuntime> {
    managed
        .iter()
        .map(|(name, config)| {
            (
                name.clone(),
                ManagedServiceRuntime {
                    backend_address: config.backend_address.clone(),
                    tls_mode: config.tls_mode.clone(),
                    certificate: certificates.get(name).cloned(),
                },
            )
        })
        .collect()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum AssignedCertKind {
    Supplied,
    Acme,
}

struct AcmeSlotGuard(Arc<AssignedAcmeSlot>);

impl Drop for AcmeSlotGuard {
    fn drop(&mut self) {
        self.0.revoke();
    }
}

enum ActiveGrantMode {
    Passthrough,
    Supplied {
        cert: LeafTlsMaterial,
        tls_config: Arc<rustls::ServerConfig>,
    },
    Acme {
        slot: AcmeSlotGuard,
        serving: Arc<rustls::ServerConfig>,
        challenge: Arc<rustls::ServerConfig>,
    },
}

struct ActiveGrant {
    grant_id: u64,
    backend_address: String,
    withdrawn: watch::Sender<()>,
    mode: ActiveGrantMode,
}

/// RAII guard representing one live authenticated Managed hosting session.
/// Dropping it immediately revokes hosting authority for automatic Endpoint ACME work.
pub(crate) struct HostingSessionGuard {
    services: LiveServices,
    session_id: u64,
}

impl HostingSessionGuard {
    pub(crate) fn session_id(&self) -> u64 {
        self.session_id
    }
}

impl Drop for HostingSessionGuard {
    fn drop(&mut self) {
        self.services.release_hosting_session(self.session_id);
    }
}

struct State {
    // Only this map owns senders and ACME slots. Dropping a grant permanently closes its
    // receivers and revokes/aborts its ACME slot, even if the same name is immediately reassigned.
    grants: HashMap<(PublicHostnamePattern, String, AssignedCertKind), ActiveGrant>,
    rejected_diagnostics: Vec<LocalCertificateStatus>,

    local: Arc<ServicesSnapshot>,
    managed: BTreeMap<String, ManagedServiceRuntime>,
    visitors: VisitorServices,
    assigned_acme: Option<AssignedAcmeContext>,
    live_hosting_session: Option<u64>,
    next_session_id: u64,
    next_grant_id: u64,
}

impl State {
    fn next_grant_id(&mut self) -> u64 {
        self.next_grant_id = self.next_grant_id.saturating_add(1);
        self.next_grant_id
    }

    fn resolve_grants(&mut self) {
        let mut routes = PublicHostnameMap::default();
        for ((pattern, name, _), grant) in &self.grants {
            let service = &self.managed[name];
            let mode = match &grant.mode {
                ActiveGrantMode::Passthrough => AssignedTlsMode::Passthrough,
                ActiveGrantMode::Supplied { tls_config, .. } => {
                    AssignedTlsMode::Supplied(Arc::clone(tls_config))
                }
                ActiveGrantMode::Acme {
                    slot,
                    serving,
                    challenge,
                } => AssignedTlsMode::Acme {
                    slot: Arc::clone(&slot.0),
                    serving: Arc::clone(serving),
                    challenge: Arc::clone(challenge),
                },
            };
            let _ = routes.insert(
                pattern.clone(),
                AssignedService {
                    backend: service.backend_address.clone(),
                    mode,
                    withdrawn: grant.withdrawn.subscribe(),
                },
            );
        }
        self.visitors = VisitorServices::Assigned(Arc::new(routes));
    }
}

fn terminated_cert_entry(
    existing: Option<(LeafTlsMaterial, Arc<rustls::ServerConfig>)>,
    cert: &LeafTlsMaterial,
) -> ((LeafTlsMaterial, Arc<rustls::ServerConfig>), bool) {
    match existing {
        Some((before, tls_config)) if before.same_chain(cert) => ((before, tls_config), false),
        _ => ((cert.clone(), cert.server_config()), true),
    }
}

/// Serialize Control publication with local consent changes across every Tunnel connection.
#[derive(Clone)]
pub(crate) struct LiveServices(Arc<RwLock<State>>);

impl fmt::Debug for LiveServices {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveServices").finish_non_exhaustive()
    }
}

impl LiveServices {
    pub(crate) fn new(snapshot: ServicesSnapshot) -> Self {
        Self::with_routing(snapshot, &BTreeMap::new(), true)
    }

    pub(crate) fn with_routing(
        snapshot: ServicesSnapshot,
        managed: &BTreeMap<String, ManagedServiceRuntime>,
        local_allowed: bool,
    ) -> Self {
        Self::with_routing_and_acme(snapshot, managed, local_allowed, None)
    }

    pub(crate) fn with_routing_and_acme(
        snapshot: ServicesSnapshot,
        managed: &BTreeMap<String, ManagedServiceRuntime>,
        local_allowed: bool,
        assigned_acme: Option<AssignedAcmeContext>,
    ) -> Self {
        let local = Arc::new(snapshot);
        let visitors = if local_allowed {
            VisitorServices::Local(local.clone())
        } else {
            VisitorServices::Waiting
        };
        Self(Arc::new(RwLock::new(State {
            local,
            managed: managed.clone(),
            grants: HashMap::new(),
            rejected_diagnostics: Vec::new(),
            visitors,
            assigned_acme,
            live_hosting_session: None,
            next_session_id: 0,
            next_grant_id: 0,
        })))
    }

    /// Record a newly admitted authenticated Managed hosting session. Dropping the returned guard
    /// immediately revokes hosting authority, stopping automatic ACME work and challenge handling.
    pub(crate) fn admit_hosting_session(&self) -> HostingSessionGuard {
        let session_id = {
            let mut state = self.0.write().unwrap_or_else(PoisonError::into_inner);
            state.next_session_id = state.next_session_id.saturating_add(1);
            let session_id = state.next_session_id;
            state.live_hosting_session = Some(session_id);
            session_id
        };
        HostingSessionGuard {
            services: self.clone(),
            session_id,
        }
    }

    fn release_hosting_session(&self, session_id: u64) {
        let mut state = self.0.write().unwrap_or_else(PoisonError::into_inner);
        if state.live_hosting_session != Some(session_id) {
            return;
        }
        state.live_hosting_session = None;
        for grant in state.grants.values() {
            if let ActiveGrantMode::Acme { slot, .. } = &grant.mode {
                slot.0.pause_for_authority_loss();
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn publish(&self, policy: crate::EndpointRouting) {
        self.publish_for_session(policy, None);
    }

    pub(crate) fn publish_for_session(
        &self,
        policy: crate::EndpointRouting,
        session_id: Option<u64>,
    ) {
        let mut state = self.0.write().unwrap_or_else(PoisonError::into_inner);
        match policy {
            crate::EndpointRouting::Local => {
                state.grants.clear();
                state.rejected_diagnostics.clear();
                state.visitors = VisitorServices::Local(state.local.clone());
            }
            crate::EndpointRouting::AssignmentOnly(rows) => {
                let session_live = session_id.is_some() && state.live_hosting_session == session_id;
                let assigned_acme = state.assigned_acme.clone();
                let mut prior_grants = std::mem::take(&mut state.grants);
                let mut grants = HashMap::new();
                let mut rejected_diagnostics = Vec::new();
                let mut acme_starts: Vec<(Arc<AssignedAcmeSlot>, AssignedAcmeContext, u64)> =
                    Vec::new();

                for row in rows {
                    let Some(service) = state.managed.get(&row.service).cloned() else {
                        continue;
                    };
                    match row.certificate_source {
                        crate::CertificateSource::Supplied => {
                            let key = (
                                row.hostname.clone(),
                                row.service.clone(),
                                AssignedCertKind::Supplied,
                            );
                            let prior = prior_grants.remove(&key);
                            let mode = match service.tls_mode {
                                EndpointTlsMode::Passthrough => ActiveGrantMode::Passthrough,
                                EndpointTlsMode::Terminate => {
                                    let Some(cert) = service
                                        .certificate
                                        .as_ref()
                                        .filter(|cert| cert.covers_pattern(&key.0))
                                    else {
                                        let reason = if service.certificate.is_none() {
                                            "supplied certificate files are not configured on this Service"
                                        } else {
                                            "supplied certificate does not cover assigned hostname"
                                        };
                                        let expires_at = service
                                            .certificate
                                            .as_ref()
                                            .and_then(LeafTlsMaterial::expires_at);
                                        runtime_log::endpoint_certificate_error(
                                            &key.0.to_string(),
                                            LocalCertificateSource::Supplied.as_str(),
                                            expires_at,
                                            reason,
                                        );
                                        rejected_diagnostics.push(LocalCertificateStatus {
                                            public_hostname: key.0,
                                            service: key.1,
                                            source: LocalCertificateSource::Supplied,
                                            ready: false,
                                            expires_at,
                                            expired: false,
                                            last_error: Some(reason.to_owned()),
                                        });
                                        continue;
                                    };
                                    let prior_cert = prior.as_ref().and_then(|g| match &g.mode {
                                        ActiveGrantMode::Supplied { cert, tls_config } => {
                                            Some((cert.clone(), Arc::clone(tls_config)))
                                        }
                                        _ => None,
                                    });
                                    let ((cert, tls_config), changed) =
                                        terminated_cert_entry(prior_cert, cert);
                                    if changed {
                                        runtime_log::endpoint_certificate_ready(
                                            &key.0.to_string(),
                                            LocalCertificateSource::Supplied.as_str(),
                                            cert.expires_at(),
                                        );
                                    }
                                    ActiveGrantMode::Supplied { cert, tls_config }
                                }
                            };
                            let (grant_id, withdrawn) = match prior {
                                Some(grant) => (grant.grant_id, grant.withdrawn),
                                None => (state.next_grant_id(), watch::Sender::new(())),
                            };
                            grants.insert(
                                key,
                                ActiveGrant {
                                    grant_id,
                                    backend_address: service.backend_address,
                                    withdrawn,
                                    mode,
                                },
                            );
                        }
                        crate::CertificateSource::Acme => {
                            let PublicHostnamePattern::Exact(exact_hostname) = row.hostname else {
                                // Exact hostnames only; wildcards never drive Endpoint ACME.
                                continue;
                            };
                            if service.tls_mode != EndpointTlsMode::Terminate {
                                // Local Terminate demand is required; never substitute passthrough.
                                continue;
                            }
                            let Some(acme_ctx) = assigned_acme.as_ref() else {
                                let reason = "Endpoint [acme] is not configured";
                                runtime_log::endpoint_certificate_error(
                                    exact_hostname.as_str(),
                                    LocalCertificateSource::Acme.as_str(),
                                    None,
                                    reason,
                                );
                                rejected_diagnostics.push(LocalCertificateStatus {
                                    public_hostname: PublicHostnamePattern::Exact(exact_hostname),
                                    service: row.service,
                                    source: LocalCertificateSource::Acme,
                                    ready: false,
                                    expires_at: None,
                                    expired: false,
                                    last_error: Some(reason.to_owned()),
                                });
                                continue;
                            };
                            let key = (
                                PublicHostnamePattern::Exact(exact_hostname.clone()),
                                row.service.clone(),
                                AssignedCertKind::Acme,
                            );
                            let prior = prior_grants.remove(&key);
                            let reusable = prior.filter(|grant| {
                                grant.backend_address == service.backend_address
                                    && matches!(grant.mode, ActiveGrantMode::Acme { .. })
                            });
                            let grant = match reusable {
                                Some(grant) => {
                                    if let ActiveGrantMode::Acme { slot, .. } = &grant.mode {
                                        if let Some(sid) = session_id.filter(|_| session_live) {
                                            if !slot.0.is_running_for_session(sid) {
                                                acme_starts.push((
                                                    Arc::clone(&slot.0),
                                                    acme_ctx.clone(),
                                                    sid,
                                                ));
                                            }
                                        } else {
                                            slot.0.pause_for_authority_loss();
                                        }
                                    }
                                    grant
                                }
                                None => {
                                    let grant_id = state.next_grant_id();
                                    let handles = AssignedAcmeSlot::create(
                                        exact_hostname,
                                        row.service,
                                        grant_id,
                                        Arc::clone(&acme_ctx.clock),
                                    );
                                    if let Some(sid) = session_id.filter(|_| session_live) {
                                        acme_starts.push((
                                            Arc::clone(&handles.slot),
                                            acme_ctx.clone(),
                                            sid,
                                        ));
                                    }
                                    ActiveGrant {
                                        grant_id,
                                        backend_address: service.backend_address,
                                        withdrawn: watch::Sender::new(()),
                                        mode: ActiveGrantMode::Acme {
                                            slot: AcmeSlotGuard(handles.slot),
                                            serving: handles.serving_config,
                                            challenge: handles.challenge_config,
                                        },
                                    }
                                }
                            };
                            grants.insert(key, grant);
                        }
                        crate::CertificateSource::Provider { .. } => {
                            // Out of scope until #632/#613; never trigger ACME or substitute supplied.
                            continue;
                        }
                    }
                }
                // Explicitly drop withdrawn/replaced grants under the write lock so their slots
                // revoke and drop temporary challenge handling synchronously before publishing.
                drop(prior_grants);
                state.grants = grants;
                state.rejected_diagnostics = rejected_diagnostics;
                state.resolve_grants();
                for (slot, ctx, sid) in acme_starts {
                    slot.start_for_session(self.clone(), ctx, sid);
                }
            }
        }
    }

    /// Check whether an in-flight assigned ACME attempt is still authorized by the current live
    /// hosting session, active grant fence ID, and local Terminate-mode Service opt-in.
    pub(crate) fn is_acme_attempt_authorized(
        &self,
        grant_id: u64,
        session_id: u64,
        attempt_generation: u64,
    ) -> bool {
        let state = self.0.read().unwrap_or_else(PoisonError::into_inner);
        if state.live_hosting_session != Some(session_id)
            || !matches!(state.visitors, VisitorServices::Assigned(_))
        {
            return false;
        }
        state.grants.iter().any(|((_, service_name, kind), grant)| {
            *kind == AssignedCertKind::Acme
                && grant.grant_id == grant_id
                && state
                    .managed
                    .get(service_name)
                    .is_some_and(|service| service.tls_mode == EndpointTlsMode::Terminate)
                && matches!(
                    &grant.mode,
                    ActiveGrantMode::Acme { slot, .. }
                        if slot.0.matches_attempt(session_id, attempt_generation)
                )
        })
    }

    /// Atomically recheck live hosting authority, active Terminate demand, and fence generation
    /// under `LiveServices`'s lock, then install `cert` into the matching `AssignedAcmeSlot`.
    pub(crate) fn install_validated_acme_cert(
        &self,
        grant_id: u64,
        session_id: u64,
        attempt_generation: u64,
        cert: ValidatedAcmeCertificate,
        clear_error: bool,
    ) -> InstallOutcome {
        let state = self.0.read().unwrap_or_else(PoisonError::into_inner);
        if state.live_hosting_session != Some(session_id)
            || !matches!(state.visitors, VisitorServices::Assigned(_))
        {
            return InstallOutcome::Fenced;
        }
        for ((_, service_name, kind), grant) in &state.grants {
            if *kind != AssignedCertKind::Acme || grant.grant_id != grant_id {
                continue;
            }
            let still_terminate = state
                .managed
                .get(service_name)
                .is_some_and(|service| service.tls_mode == EndpointTlsMode::Terminate);
            if !still_terminate {
                return InstallOutcome::Fenced;
            }
            if let ActiveGrantMode::Acme { slot, .. } = &grant.mode {
                return slot.0.install_validated_locked(
                    session_id,
                    attempt_generation,
                    cert,
                    clear_error,
                );
            }
        }
        InstallOutcome::Fenced
    }

    /// Local certificate diagnostics for assigned Terminate-mode hostnames (source, expiry,
    /// readiness, and local errors), separate from routing and external reachability.
    pub(crate) fn certificate_statuses(&self) -> Vec<LocalCertificateStatus> {
        let state = self.0.read().unwrap_or_else(PoisonError::into_inner);
        let mut statuses = Vec::new();
        for ((pattern, service, _), grant) in &state.grants {
            match &grant.mode {
                ActiveGrantMode::Passthrough => {}
                ActiveGrantMode::Supplied { cert, .. } => {
                    let expires_at = cert.expires_at();
                    statuses.push(LocalCertificateStatus {
                        public_hostname: pattern.clone(),
                        service: service.clone(),
                        source: LocalCertificateSource::Supplied,
                        ready: true,
                        expires_at,
                        expired: expires_at.is_some_and(|exp| std::time::SystemTime::now() >= exp),
                        last_error: None,
                    });
                }
                ActiveGrantMode::Acme { slot, .. } => {
                    statuses.push(slot.0.status());
                }
            }
        }
        statuses.extend(state.rejected_diagnostics.iter().cloned());
        statuses.sort_by(|a, b| {
            a.public_hostname
                .to_string()
                .cmp(&b.public_hostname.to_string())
                .then_with(|| a.service.cmp(&b.service))
        });
        statuses
    }

    /// Stop and await every background assigned-ACME task (called on Endpoint shutdown).
    pub(crate) async fn stop_assigned_acme(&self) {
        let handles: Vec<_> = {
            let mut state = self.0.write().unwrap_or_else(PoisonError::into_inner);
            state.live_hosting_session = None;
            state
                .grants
                .values()
                .filter_map(|grant| match &grant.mode {
                    ActiveGrantMode::Acme { slot, .. } => slot.0.take_task_for_stop(),
                    _ => None,
                })
                .collect()
        };
        for handle in handles {
            handle.abort();
            let _ = handle.await;
        }
    }

    /// Abort every background assigned-ACME task without awaiting (called on Drop).
    pub(crate) fn abort_assigned_acme(&self) {
        let mut state = self.0.write().unwrap_or_else(PoisonError::into_inner);
        state.live_hosting_session = None;
        for grant in state.grants.values() {
            if let ActiveGrantMode::Acme { slot, .. } = &grant.mode
                && let Some(handle) = slot.0.take_task_for_stop()
            {
                handle.abort();
            }
        }
    }

    pub(super) fn load_for_visitor(&self) -> VisitorServices {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .visitors
            .clone()
    }

    pub(super) fn resolve<'a>(
        &self,
        accepted: &'a mut VisitorServices,
        name: &PublicHostname,
    ) -> Option<VisitorRoute<'a>> {
        match accepted {
            VisitorServices::Assigned(routes) => {
                let assigned = routes.get(name.as_str())?;
                assigned.withdrawn.has_changed().ok()?;
                let route = match &assigned.mode {
                    AssignedTlsMode::Passthrough => VisitorRoute::Passthrough {
                        backend: assigned.backend.clone().into(),
                        proxy: false,
                        withdrawn: Some(assigned.withdrawn.clone()),
                    },
                    AssignedTlsMode::Supplied(tls_config) => VisitorRoute::Terminate {
                        backend: assigned.backend.clone().into(),
                        proxy: false,
                        tls_config: Some(Arc::clone(tls_config)),
                        acme_challenge: None,
                        withdrawn: Some(assigned.withdrawn.clone()),
                        challenge_cancelled: None,
                    },
                    AssignedTlsMode::Acme {
                        slot,
                        serving,
                        challenge,
                    } => {
                        let (acme_challenge, challenge_cancelled) =
                            match slot.active_challenge_cancellation() {
                                Some(rx) => (Some(Arc::clone(challenge)), Some(rx)),
                                None => (None, None),
                            };
                        VisitorRoute::Terminate {
                            backend: assigned.backend.clone().into(),
                            proxy: false,
                            tls_config: Some(Arc::clone(serving)),
                            acme_challenge,
                            withdrawn: Some(assigned.withdrawn.clone()),
                            challenge_cancelled,
                        }
                    }
                };
                // A long-lived proxy only needs its own target, TLS config and cancellation signal.
                *accepted = VisitorServices::Waiting;
                Some(route)
            }
            VisitorServices::Local(snapshot)
                if matches!(self.load_for_visitor(), VisitorServices::Local(_)) =>
            {
                let service = snapshot.select(name)?;
                Some(match service.tls_mode {
                    EndpointTlsMode::Terminate => VisitorRoute::Terminate {
                        backend: service.backend_address.as_str().into(),
                        proxy: service.proxy_protocol.is_some(),
                        tls_config: snapshot.tls().default_server_config(name.as_str()).cloned(),
                        acme_challenge: snapshot
                            .tls()
                            .acme_challenge_server_config(name.as_str())
                            .cloned(),
                        withdrawn: None,
                        challenge_cancelled: None,
                    },
                    EndpointTlsMode::Passthrough => VisitorRoute::Passthrough {
                        backend: service.backend_address.as_str().into(),
                        proxy: service.proxy_protocol.is_some(),
                        withdrawn: None,
                    },
                })
            }
            _ => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn load(&self) -> Arc<ServicesSnapshot> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .local
            .clone()
    }

    /// Reject a reload when a kept Terminate-mode managed Service's replacement certificate
    /// would no longer cover an active assigned `supplied` hostname, so the last valid certificate
    /// survives.
    pub(crate) fn check_managed_replacement(
        &self,
        managed: &BTreeMap<String, ManagedServiceRuntime>,
    ) -> Result<(), String> {
        let state = self.0.read().unwrap_or_else(PoisonError::into_inner);
        if !matches!(state.visitors, VisitorServices::Assigned(_)) {
            return Ok(());
        }
        for ((pattern, name, kind), grant) in &state.grants {
            if *kind != AssignedCertKind::Supplied {
                continue;
            }
            if !matches!(grant.mode, ActiveGrantMode::Supplied { .. }) {
                continue;
            }
            let Some(service) = managed.get(name) else {
                continue;
            };
            if service.tls_mode != EndpointTlsMode::Terminate {
                continue;
            }
            let covered = service
                .certificate
                .as_ref()
                .is_some_and(|cert| cert.covers_pattern(pattern));
            if !covered {
                return Err(format!(
                    "supplied certificate does not cover assigned hostname `{pattern}`"
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn replace(
        &self,
        snapshot: ServicesSnapshot,
        managed: &BTreeMap<String, ManagedServiceRuntime>,
    ) {
        let mut state = self.0.write().unwrap_or_else(PoisonError::into_inner);
        state.local = Arc::new(snapshot);
        state.managed = managed.clone();
        let live_session = state.live_hosting_session;
        let assigned_acme = state.assigned_acme.clone();
        let mut acme_restarts: Vec<(Arc<AssignedAcmeSlot>, AssignedAcmeContext, u64)> = Vec::new();
        match state.visitors {
            VisitorServices::Local(_) => {
                state.visitors = VisitorServices::Local(state.local.clone())
            }
            VisitorServices::Assigned(_) => {
                // A reload may narrow a publication, never restore a removed grant.
                state.grants.retain(|(pattern, name, kind), grant| {
                    let Some(service) = managed.get(name) else {
                        return false;
                    };
                    match kind {
                        AssignedCertKind::Supplied => match service.tls_mode {
                            EndpointTlsMode::Passthrough => {
                                grant.backend_address = service.backend_address.clone();
                                grant.mode = ActiveGrantMode::Passthrough;
                                true
                            }
                            EndpointTlsMode::Terminate => {
                                if let Some(cert) = service
                                    .certificate
                                    .as_ref()
                                    .filter(|cert| cert.covers_pattern(pattern))
                                {
                                    let existing = match &grant.mode {
                                        ActiveGrantMode::Supplied { cert, tls_config } => {
                                            Some((cert.clone(), Arc::clone(tls_config)))
                                        }
                                        _ => None,
                                    };
                                    let ((cert, tls_config), changed) =
                                        terminated_cert_entry(existing, cert);
                                    if changed {
                                        runtime_log::endpoint_certificate_ready(
                                            &pattern.to_string(),
                                            LocalCertificateSource::Supplied.as_str(),
                                            cert.expires_at(),
                                        );
                                    }
                                    grant.backend_address = service.backend_address.clone();
                                    grant.mode = ActiveGrantMode::Supplied { cert, tls_config };
                                    true
                                } else {
                                    // Preserve the last valid certificate if a concurrent publish
                                    // raced the pre-check; drop a Passthrough->Terminate switch
                                    // whose certificate does not cover the pattern.
                                    matches!(grant.mode, ActiveGrantMode::Supplied { .. })
                                }
                            }
                        },
                        AssignedCertKind::Acme => {
                            if service.tls_mode != EndpointTlsMode::Terminate {
                                // Opt-out of Terminate demand immediately revokes ACME grant and
                                // removes temporary challenge handling via `Drop`.
                                return false;
                            }
                            if grant.backend_address != service.backend_address {
                                // Fence in-flight ACME work across local backend target changes.
                                // Only restart ACME if this slot is already confirmed on `sid`;
                                // a grant paused on disconnect must wait for `publish_for_session`
                                // on the new hosting session before resuming ACME work.
                                grant.backend_address = service.backend_address.clone();
                                if let ActiveGrantMode::Acme { slot, .. } = &grant.mode {
                                    if let (Some(sid), Some(ctx)) =
                                        (live_session, assigned_acme.as_ref())
                                        && slot.0.is_running_for_session(sid)
                                    {
                                        acme_restarts.push((Arc::clone(&slot.0), ctx.clone(), sid));
                                    } else {
                                        slot.0.pause_for_authority_loss();
                                    }
                                }
                            }
                            true
                        }
                    }
                });
                state
                    .rejected_diagnostics
                    .retain(|diag| managed.contains_key(&diag.service));
                state.resolve_grants();
                for (slot, ctx, sid) in acme_restarts {
                    slot.start_for_session(self.clone(), ctx, sid);
                }
            }
            VisitorServices::Waiting => {}
        }
    }
}

/// Read a Terminate-mode Service's own `cert-file`/`key-file`, checked against its hostnames.
/// `None` for a Service without them. Blocking: it reads both files.
pub(crate) fn load_service_certificate(
    service: &ServiceConfig,
) -> Result<Option<LeafTlsMaterial>, TlsMaterialError> {
    let (EndpointTlsMode::Terminate, Some(hostnames), Some(files)) = (
        &service.tls_mode,
        &service.public_hostnames,
        &service.certificate,
    ) else {
        return Ok(None);
    };
    LeafTlsMaterial::load(&files.cert_file, &files.key_file, hostnames).map(Some)
}

/// Read a managed Terminate-mode Service's own `cert-file`/`key-file` without hostname SAN
/// checks (SANs are matched against Control's assigned patterns). Blocking: it reads both files.
pub(crate) fn load_managed_service_certificate(
    service: &ManagedServiceConfig,
) -> Result<Option<LeafTlsMaterial>, TlsMaterialError> {
    let (EndpointTlsMode::Terminate, Some(files)) = (&service.tls_mode, &service.certificate)
    else {
        return Ok(None);
    };
    LeafTlsMaterial::load(&files.cert_file, &files.key_file, &[] as &[&str]).map(Some)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EndpointServiceValidationError {
    TooManyServices(usize),
    InvalidServiceName,
    DuplicateServiceName(String),
    MultipleCatchAllServices,
    TerminatingCatchAll,
    EmptyPublicHostnameList,
    DuplicatePublicHostname(PublicHostnamePattern),
    TerminatingWildcardWithoutCertificate,
}

impl fmt::Display for EndpointServiceValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyServices(count) => write!(
                formatter,
                "at most {} Services may be configured (found {count})",
                crate::config::MAX_ENDPOINT_SERVICES
            ),
            Self::InvalidServiceName => {
                formatter.write_str(crate::endpoint::peer::INVALID_SERVICE_NAME)
            }
            Self::DuplicateServiceName(name) => write!(
                formatter,
                "service[].name `{name}` is used by another Service"
            ),
            Self::MultipleCatchAllServices => formatter.write_str(
                "service[].visitor-hostnames = [\"*\"] may appear on at most one service, the Catch-all Service",
            ),
            Self::TerminatingCatchAll => formatter.write_str(
                "service[].visitor-tls = \"terminate\" needs named visitor-hostnames: the Catch-all Service `*` passes TLS through",
            ),
            Self::EmptyPublicHostnameList => {
                formatter.write_str("service[].visitor-hostnames must not be empty")
            }
            Self::DuplicatePublicHostname(hostname) => write!(
                formatter,
                "service[].visitor-hostnames must be unique after normalization: {hostname}"
            ),
            Self::TerminatingWildcardWithoutCertificate => {
                formatter.write_str(WILDCARD_ACME_MESSAGE)
            }
        }
    }
}

impl std::error::Error for EndpointServiceValidationError {}

/// Whether `service` terminates a wildcard without its own certificate files, which Endpoint
/// ACME could never issue.
fn needs_wildcard_acme_certificate(service: &ServiceConfig) -> bool {
    service.tls_mode == EndpointTlsMode::Terminate
        && service.certificate.is_none()
        && service
            .public_hostnames
            .iter()
            .flatten()
            .any(PublicHostnamePattern::is_wildcard)
}

/// Startup validation for Service settings, including programmatically built ones.
pub(crate) fn validate_services(
    services: &[ServiceConfig],
) -> Result<Vec<ServiceConfig>, EndpointServiceValidationError> {
    if services.len() > crate::config::MAX_ENDPOINT_SERVICES {
        return Err(EndpointServiceValidationError::TooManyServices(
            services.len(),
        ));
    }
    let mut has_catch_all = false;
    let mut seen_names = std::collections::HashSet::with_capacity(services.len());
    let mut seen_hostnames = PublicHostnameMap::default();
    let mut validated_services = Vec::with_capacity(services.len());

    for service in services {
        if !crate::endpoint::peer::valid_name(&service.name) {
            return Err(EndpointServiceValidationError::InvalidServiceName);
        }
        if !seen_names.insert(service.name.as_str()) {
            return Err(EndpointServiceValidationError::DuplicateServiceName(
                service.name.clone(),
            ));
        }
        if needs_wildcard_acme_certificate(service) {
            return Err(EndpointServiceValidationError::TerminatingWildcardWithoutCertificate);
        }
        let public_hostnames = match &service.public_hostnames {
            Some(public_hostnames) => {
                if public_hostnames.is_empty() {
                    return Err(EndpointServiceValidationError::EmptyPublicHostnameList);
                }
                for hostname in public_hostnames {
                    seen_hostnames
                        .insert(hostname.clone(), ())
                        .map_err(EndpointServiceValidationError::DuplicatePublicHostname)?;
                }
                Some(public_hostnames.clone())
            }
            None => {
                if service.tls_mode == EndpointTlsMode::Terminate {
                    return Err(EndpointServiceValidationError::TerminatingCatchAll);
                }
                if std::mem::replace(&mut has_catch_all, true) {
                    return Err(EndpointServiceValidationError::MultipleCatchAllServices);
                }
                None
            }
        };

        validated_services.push(ServiceConfig {
            name: service.name.clone(),
            public_hostnames,
            backend_address: service.backend_address.clone(),
            tls_mode: service.tls_mode.clone(),
            proxy_protocol: service.proxy_protocol,
            certificate: service.certificate.clone(),
        });
    }

    Ok(validated_services)
}

#[cfg(test)]
mod tests {
    use crate::{EndpointTlsMode, PublicHostname, PublicHostnamePattern, ServiceConfig};

    use super::{
        EndpointServiceValidationError, ServiceSelector, WILDCARD_ACME_MESSAGE, validate_services,
    };

    fn public_hostname(hostname: &str) -> PublicHostname {
        PublicHostname::try_from(hostname).unwrap()
    }

    fn pattern(hostname: &str) -> PublicHostnamePattern {
        PublicHostnamePattern::try_from(hostname).unwrap()
    }

    fn service(hostnames: &[&str], backend: &str, tls_mode: EndpointTlsMode) -> ServiceConfig {
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        ServiceConfig {
            name: format!("svc-{id}"),
            public_hostnames: Some(hostnames.iter().map(|hostname| pattern(hostname)).collect()),
            backend_address: backend.to_owned(),
            tls_mode,
            proxy_protocol: None,
            certificate: None,
        }
    }

    fn catch_all(backend: &str) -> ServiceConfig {
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        ServiceConfig {
            name: format!("catch-all-{id}"),
            public_hostnames: None,
            backend_address: backend.to_owned(),
            tls_mode: EndpointTlsMode::Passthrough,
            proxy_protocol: None,
            certificate: None,
        }
    }

    fn selected_backend<'a>(selector: &'a ServiceSelector, hostname: &str) -> Option<&'a str> {
        selector
            .select(&public_hostname(hostname))
            .map(|service| service.backend_address.as_str())
    }

    #[test]
    fn wildcard_services_match_one_label_and_exact_services_win() {
        let selector = ServiceSelector::new(vec![
            service(
                &["*.preview.example.test"],
                "127.0.0.1:1",
                EndpointTlsMode::Passthrough,
            ),
            service(
                &["carve.preview.example.test"],
                "127.0.0.1:2",
                EndpointTlsMode::Passthrough,
            ),
        ]);

        assert_eq!(
            selected_backend(&selector, "pr-1.preview.example.test"),
            Some("127.0.0.1:1")
        );
        assert_eq!(
            selected_backend(&selector, "carve.preview.example.test"),
            Some("127.0.0.1:2")
        );
        assert_eq!(selected_backend(&selector, "preview.example.test"), None);
        assert_eq!(
            selected_backend(&selector, "a.b.preview.example.test"),
            None
        );
    }

    #[test]
    fn rejects_the_same_wildcard_on_two_services() {
        let services = vec![
            service(
                &["*.example.test"],
                "127.0.0.1:1",
                EndpointTlsMode::Passthrough,
            ),
            service(
                &["*.Example.Test."],
                "127.0.0.1:2",
                EndpointTlsMode::Passthrough,
            ),
        ];

        assert_eq!(
            validate_services(&services).unwrap_err().to_string(),
            "service[].visitor-hostnames must be unique after normalization: *.example.test"
        );
    }

    #[test]
    fn accepts_exact_entries_under_wildcards_in_any_service() {
        let services = vec![
            service(
                &["*.example.test", "a.example.test"],
                "127.0.0.1:1",
                EndpointTlsMode::Passthrough,
            ),
            service(
                &["b.example.test"],
                "127.0.0.1:2",
                EndpointTlsMode::Passthrough,
            ),
        ];

        assert!(validate_services(&services).is_ok());
    }

    #[test]
    fn terminating_wildcard_services_need_their_own_certificate_files() {
        let mut services = vec![service(
            &["app.example.test", "*.example.test"],
            "127.0.0.1:1",
            EndpointTlsMode::Terminate,
        )];

        assert_eq!(
            validate_services(&services).unwrap_err().to_string(),
            WILDCARD_ACME_MESSAGE
        );
        services[0].certificate = Some(crate::ServiceCertificateFiles {
            cert_file: "service.crt".into(),
            key_file: "service.key".into(),
        });
        assert!(validate_services(&services).is_ok());

        let passthrough = vec![service(
            &["*.example.test"],
            "127.0.0.1:1",
            EndpointTlsMode::Passthrough,
        )];
        assert!(validate_services(&passthrough).is_ok());
    }

    #[test]
    fn accepts_one_catch_all_alongside_named_services() {
        let services = vec![
            catch_all("127.0.0.1:443"),
            service(
                &["app.example.test"],
                "127.0.0.1:8443",
                EndpointTlsMode::Passthrough,
            ),
        ];

        assert_eq!(validate_services(&services).unwrap(), services);
    }

    #[test]
    fn rejects_a_second_catch_all_service() {
        let services = vec![
            catch_all("127.0.0.1:443"),
            service(
                &["app.example.test"],
                "127.0.0.1:8443",
                EndpointTlsMode::Passthrough,
            ),
            catch_all("127.0.0.1:444"),
        ];

        assert_eq!(
            validate_services(&services).unwrap_err(),
            EndpointServiceValidationError::MultipleCatchAllServices
        );
    }

    #[test]
    fn rejects_a_terminating_catch_all_service() {
        let services = vec![ServiceConfig {
            tls_mode: EndpointTlsMode::Terminate,
            ..catch_all("127.0.0.1:8080")
        }];

        assert_eq!(
            validate_services(&services).unwrap_err(),
            EndpointServiceValidationError::TerminatingCatchAll
        );
    }

    #[test]
    fn rejects_duplicate_hostnames_after_normalization() {
        let services = vec![
            ServiceConfig {
                name: "svc-a".to_owned(),
                public_hostnames: Some(vec![pattern("App.Example.Test.")]),
                backend_address: "127.0.0.1:443".to_owned(),
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
                certificate: None,
            },
            ServiceConfig {
                name: "svc-b".to_owned(),
                public_hostnames: Some(vec![pattern("app.example.test")]),
                backend_address: "127.0.0.1:8443".to_owned(),
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
                certificate: None,
            },
        ];

        assert_eq!(
            validate_services(&services).unwrap_err(),
            EndpointServiceValidationError::DuplicatePublicHostname(pattern("app.example.test",))
        );
    }

    #[test]
    fn named_services_win_and_other_hostnames_fall_through_to_the_catch_all() {
        let selector = ServiceSelector::new(vec![
            catch_all("127.0.0.1:443"),
            service(
                &["media.example.test"],
                "127.0.0.1:8096",
                EndpointTlsMode::Terminate,
            ),
            service(
                &["*.preview.example.test"],
                "127.0.0.1:8443",
                EndpointTlsMode::Passthrough,
            ),
        ]);

        assert_eq!(
            selected_backend(&selector, "media.example.test"),
            Some("127.0.0.1:8096")
        );
        assert_eq!(
            selected_backend(&selector, "pr-1.preview.example.test"),
            Some("127.0.0.1:8443")
        );
        assert_eq!(
            selected_backend(&selector, "app.example.test"),
            Some("127.0.0.1:443")
        );
        assert_eq!(
            selected_backend(&selector, "a.b.preview.example.test"),
            Some("127.0.0.1:443")
        );
    }

    #[test]
    fn validation_preserves_proxy_protocol_emission() {
        let service = ServiceConfig {
            name: "svc-proxy".to_owned(),
            public_hostnames: None,
            backend_address: "127.0.0.1:443".to_owned(),
            tls_mode: EndpointTlsMode::Passthrough,
            proxy_protocol: Some(crate::ProxyProtocolVersion::V2),
            certificate: None,
        };

        assert_eq!(
            validate_services(&[service]).unwrap()[0].proxy_protocol,
            Some(crate::ProxyProtocolVersion::V2)
        );
    }

    #[test]
    fn validation_enforces_unique_valid_names_and_256_limit() {
        let mut bad = service(
            &["a.example.test"],
            "127.0.0.1:1",
            EndpointTlsMode::Passthrough,
        );
        bad.name = "Bad_Name".to_owned();
        assert_eq!(
            validate_services(&[bad]).unwrap_err(),
            EndpointServiceValidationError::InvalidServiceName
        );

        let a = service(
            &["a.example.test"],
            "127.0.0.1:1",
            EndpointTlsMode::Passthrough,
        );
        let mut b = service(
            &["b.example.test"],
            "127.0.0.1:2",
            EndpointTlsMode::Passthrough,
        );
        b.name = a.name.clone();
        assert_eq!(
            validate_services(&[a.clone(), b]).unwrap_err(),
            EndpointServiceValidationError::DuplicateServiceName(a.name)
        );

        let many: Vec<_> = (0..257)
            .map(|i| {
                service(
                    &[&format!("s{i}.example.test")],
                    "127.0.0.1:1",
                    EndpointTlsMode::Passthrough,
                )
            })
            .collect();
        assert_eq!(
            validate_services(&many).unwrap_err(),
            EndpointServiceValidationError::TooManyServices(257)
        );
    }

    #[tokio::test]
    async fn assigned_acme_gates_on_live_session_and_fences_regrant_target_change_and_opt_out() {
        use std::collections::BTreeMap;
        use std::sync::Arc;
        use std::time::SystemTime;

        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, ExtendedKeyUsagePurpose, IsCa,
            Issuer, KeyPair, PKCS_ECDSA_P256_SHA256, SanType,
        };
        use rustls::RootCertStore;

        use super::super::assigned_acme::{
            AssignedAcmeContext, InstallOutcome, validate_assigned_acme_certificate,
        };
        use super::{
            ActiveGrantMode, LiveServices, ManagedServiceRuntime, ServicesSnapshot,
            TerminationTlsConfigs,
        };
        use crate::{
            CertificateSource, EndpointAcmeConfig, EndpointRouting, HostnameAssignment,
            PublicHostnamePattern,
        };

        let dir = tempfile::tempdir().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.distinguished_name = DistinguishedName::new();
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_path = dir.path().join("ca.pem");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();
        let issuer = Issuer::from_params(&ca_params, &ca_key);

        let mut roots = RootCertStore::empty();
        roots.add(ca_cert.der().clone()).unwrap();
        let roots = Arc::new(roots);

        let make_cert = |host: &str| {
            let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
            let mut params = CertificateParams::default();
            params.distinguished_name = DistinguishedName::new();
            params.subject_alt_names = vec![SanType::DnsName(host.try_into().unwrap())];
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            params.not_before = time::OffsetDateTime::now_utc() - time::Duration::minutes(5);
            params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(10);
            let leaf = params.signed_by(&key, &issuer).unwrap();
            let pem = format!("{}\n{}", key.serialize_pem(), leaf.pem());
            validate_assigned_acme_certificate(
                pem.as_bytes(),
                &PublicHostname::from_visitor(host).unwrap(),
                &roots,
                SystemTime::now(),
            )
            .unwrap()
        };

        let acme_ctx = AssignedAcmeContext::from_config(&EndpointAcmeConfig {
            directory: "https://127.0.0.1:1/dir".to_owned(),
            email: None,
            state_directory: dir.path().join("acme-state"),
            state_directory_was_defaulted: false,
            directory_ca_file: Some(ca_path),
        })
        .unwrap();

        let mut managed = BTreeMap::new();
        managed.insert(
            "web".to_owned(),
            ManagedServiceRuntime {
                backend_address: "127.0.0.1:8080".to_owned(),
                tls_mode: EndpointTlsMode::Terminate,
                certificate: None,
            },
        );
        let live = LiveServices::with_routing_and_acme(
            ServicesSnapshot::new(Vec::new(), TerminationTlsConfigs::default()),
            &managed,
            false,
            Some(acme_ctx),
        );

        let policy = EndpointRouting::AssignmentOnly(vec![HostnameAssignment {
            hostname: PublicHostnamePattern::Exact(
                PublicHostname::from_visitor("app.example.test").unwrap(),
            ),
            service: "web".to_owned(),
            certificate_source: CertificateSource::Acme,
        }]);

        // 1. Without a live hosting session, publishing does not authorize ACME installation.
        live.publish_for_session(policy.clone(), None);
        assert_eq!(
            live.install_validated_acme_cert(1, 1, 1, make_cert("app.example.test"), true),
            InstallOutcome::Fenced
        );

        // 2. With a live hosting session, the active grant authorizes installation.
        let session = live.admit_hosting_session();
        let sid = session.session_id();
        live.publish_for_session(policy.clone(), Some(sid));
        let (grant_1, gen_1) = {
            let state = live.0.read().unwrap();
            let grant = state.grants.values().next().unwrap();
            let ActiveGrantMode::Acme { slot, .. } = &grant.mode else {
                panic!("expected Acme grant");
            };
            (grant.grant_id, slot.0.current_attempt_generation())
        };
        assert!(live.is_acme_attempt_authorized(grant_1, sid, gen_1));

        // 3. Withdraw + identical regrant issues a new grant_id; stale grant_1 is fenced.
        live.publish_for_session(EndpointRouting::AssignmentOnly(Vec::new()), Some(sid));
        assert!(!live.is_acme_attempt_authorized(grant_1, sid, gen_1));
        live.publish_for_session(policy.clone(), Some(sid));
        let (grant_2, gen_2) = {
            let state = live.0.read().unwrap();
            let grant = state.grants.values().next().unwrap();
            let ActiveGrantMode::Acme { slot, .. } = &grant.mode else {
                panic!("expected Acme grant");
            };
            (grant.grant_id, slot.0.current_attempt_generation())
        };
        assert_ne!(grant_1, grant_2);
        assert_eq!(
            live.install_validated_acme_cert(
                grant_1,
                sid,
                gen_1,
                make_cert("app.example.test"),
                true,
            ),
            InstallOutcome::Fenced
        );
        assert!(matches!(
            live.install_validated_acme_cert(
                grant_2,
                sid,
                gen_2,
                make_cert("app.example.test"),
                true,
            ),
            InstallOutcome::Installed { .. }
        ));

        // 4. Local backend target change via SIGHUP fences grant_2's attempt generation.
        let mut updated = BTreeMap::new();
        updated.insert(
            "web".to_owned(),
            ManagedServiceRuntime {
                backend_address: "127.0.0.1:9090".to_owned(),
                tls_mode: EndpointTlsMode::Terminate,
                certificate: None,
            },
        );
        live.replace(
            ServicesSnapshot::new(Vec::new(), TerminationTlsConfigs::default()),
            &updated,
        );
        assert!(!live.is_acme_attempt_authorized(grant_2, sid, gen_2));
        assert_eq!(
            live.install_validated_acme_cert(
                grant_2,
                sid,
                gen_2,
                make_cert("app.example.test"),
                true,
            ),
            InstallOutcome::Fenced
        );
        let (grant_3, gen_3) = {
            let state = live.0.read().unwrap();
            let grant = state.grants.values().next().unwrap();
            let ActiveGrantMode::Acme { slot, .. } = &grant.mode else {
                panic!("expected Acme grant");
            };
            (grant.grant_id, slot.0.current_attempt_generation())
        };
        assert_ne!(gen_2, gen_3);
        assert!(live.is_acme_attempt_authorized(grant_3, sid, gen_3));

        // 5. Disconnect -> admit new session without snapshot -> SIGHUP backend change must NOT
        // un-pause ACME until the new session confirms the assignment via `publish_for_session`.
        drop(session);
        assert!(!live.is_acme_attempt_authorized(grant_3, sid, gen_3));
        let session_2 = live.admit_hosting_session();
        let sid_2 = session_2.session_id();
        let mut updated_2 = BTreeMap::new();
        updated_2.insert(
            "web".to_owned(),
            ManagedServiceRuntime {
                backend_address: "127.0.0.1:9091".to_owned(),
                tls_mode: EndpointTlsMode::Terminate,
                certificate: None,
            },
        );
        live.replace(
            ServicesSnapshot::new(Vec::new(), TerminationTlsConfigs::default()),
            &updated_2,
        );
        {
            let state = live.0.read().unwrap();
            let grant = state.grants.values().next().unwrap();
            let ActiveGrantMode::Acme { slot, .. } = &grant.mode else {
                panic!("expected Acme grant");
            };
            assert!(
                !slot.0.is_running_for_session(sid_2),
                "SIGHUP backend change must not start ACME before the new session publishes"
            );
            assert!(!live.is_acme_attempt_authorized(
                grant.grant_id,
                sid_2,
                slot.0.current_attempt_generation()
            ));
        }

        // Confirming on session 2 resumes ACME cleanly.
        live.publish_for_session(policy.clone(), Some(sid_2));
        let (grant_4, gen_4) = {
            let state = live.0.read().unwrap();
            let grant = state.grants.values().next().unwrap();
            let ActiveGrantMode::Acme { slot, .. } = &grant.mode else {
                panic!("expected Acme grant");
            };
            assert!(slot.0.is_running_for_session(sid_2));
            (grant.grant_id, slot.0.current_attempt_generation())
        };
        assert!(live.is_acme_attempt_authorized(grant_4, sid_2, gen_4));

        // 6. Switching Service from Terminate to Passthrough via SIGHUP immediately fences grant_4.
        let mut passthrough = BTreeMap::new();
        passthrough.insert(
            "web".to_owned(),
            ManagedServiceRuntime {
                backend_address: "127.0.0.1:9091".to_owned(),
                tls_mode: EndpointTlsMode::Passthrough,
                certificate: None,
            },
        );
        live.replace(
            ServicesSnapshot::new(Vec::new(), TerminationTlsConfigs::default()),
            &passthrough,
        );
        assert!(!live.is_acme_attempt_authorized(grant_4, sid_2, gen_4));
        assert_eq!(
            live.install_validated_acme_cert(
                grant_4,
                sid_2,
                gen_4,
                make_cert("app.example.test"),
                true,
            ),
            InstallOutcome::Fenced
        );

        drop(session_2);
        live.stop_assigned_acme().await;
    }
}
