use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, PoisonError, RwLock};
use tokio::sync::watch;

use super::TerminationTlsConfigs;
use crate::hostname::PublicHostnameMap;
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
    Terminate(Arc<rustls::ServerConfig>),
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

struct ActiveGrant {
    withdrawn: watch::Sender<()>,
    /// Last valid supplied certificate and its built TLS config when serving in Terminate mode.
    /// `None` when the Service is in Passthrough mode.
    terminated_cert: Option<(LeafTlsMaterial, Arc<rustls::ServerConfig>)>,
}

struct State {
    // Only this map owns senders. Dropping a grant permanently closes its receivers,
    // even if the same name is immediately reassigned.
    grants: HashMap<(PublicHostnamePattern, String), ActiveGrant>,

    local: Arc<ServicesSnapshot>,
    managed: BTreeMap<String, ManagedServiceRuntime>,
    visitors: VisitorServices,
}

impl State {
    fn resolve_grants(&mut self) {
        let mut routes = PublicHostnameMap::default();
        for ((pattern, name), grant) in &self.grants {
            let service = &self.managed[name];
            let mode = match &grant.terminated_cert {
                Some((_, tls_config)) => AssignedTlsMode::Terminate(Arc::clone(tls_config)),
                None => AssignedTlsMode::Passthrough,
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
) -> (LeafTlsMaterial, Arc<rustls::ServerConfig>) {
    match existing {
        Some((before, tls_config)) if before.same_chain(cert) => (before, tls_config),
        _ => (cert.clone(), cert.server_config()),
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
            visitors,
        })))
    }

    pub(crate) fn publish(&self, policy: crate::EndpointRouting) {
        let mut state = self.0.write().unwrap_or_else(PoisonError::into_inner);
        match policy {
            crate::EndpointRouting::Local => {
                state.grants.clear();
                state.visitors = VisitorServices::Local(state.local.clone());
            }
            crate::EndpointRouting::AssignmentOnly(rows) => {
                let State {
                    grants: prior_grants,
                    managed,
                    ..
                } = &mut *state;
                let mut grants = HashMap::new();
                for row in rows {
                    if row.certificate_source != crate::CertificateSource::Supplied {
                        continue;
                    }
                    let Some(service) = managed.get(&row.service) else {
                        continue;
                    };
                    let key = (row.hostname, row.service);
                    let prior = prior_grants.remove(&key);
                    let terminated_cert = match service.tls_mode {
                        EndpointTlsMode::Passthrough => None,
                        EndpointTlsMode::Terminate => {
                            let Some(cert) = service
                                .certificate
                                .as_ref()
                                .filter(|cert| cert.covers_pattern(&key.0))
                            else {
                                continue;
                            };
                            Some(terminated_cert_entry(
                                prior.as_ref().and_then(|g| g.terminated_cert.clone()),
                                cert,
                            ))
                        }
                    };
                    let withdrawn = prior
                        .map(|grant| grant.withdrawn)
                        .unwrap_or_else(|| watch::Sender::new(()));
                    grants.insert(
                        key,
                        ActiveGrant {
                            withdrawn,
                            terminated_cert,
                        },
                    );
                }
                state.grants = grants;
                state.resolve_grants();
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
                    AssignedTlsMode::Terminate(tls_config) => VisitorRoute::Terminate {
                        backend: assigned.backend.clone().into(),
                        proxy: false,
                        tls_config: Some(Arc::clone(tls_config)),
                        acme_challenge: None,
                        withdrawn: Some(assigned.withdrawn.clone()),
                    },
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
    /// would no longer cover an active assigned hostname, so the last valid certificate survives.
    pub(crate) fn check_managed_replacement(
        &self,
        managed: &BTreeMap<String, ManagedServiceRuntime>,
    ) -> Result<(), String> {
        let state = self.0.read().unwrap_or_else(PoisonError::into_inner);
        if !matches!(state.visitors, VisitorServices::Assigned(_)) {
            return Ok(());
        }
        for ((pattern, name), grant) in &state.grants {
            if grant.terminated_cert.is_none() {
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
        match state.visitors {
            VisitorServices::Local(_) => {
                state.visitors = VisitorServices::Local(state.local.clone())
            }
            VisitorServices::Assigned(_) => {
                // A reload may narrow a publication, never restore a removed grant.
                state.grants.retain(|(pattern, name), grant| {
                    let Some(service) = managed.get(name) else {
                        return false;
                    };
                    match service.tls_mode {
                        EndpointTlsMode::Passthrough => {
                            grant.terminated_cert = None;
                            true
                        }
                        EndpointTlsMode::Terminate => {
                            if let Some(cert) = service
                                .certificate
                                .as_ref()
                                .filter(|cert| cert.covers_pattern(pattern))
                            {
                                let existing = grant.terminated_cert.take();
                                grant.terminated_cert = Some(terminated_cert_entry(existing, cert));
                                true
                            } else {
                                // Preserve the last valid certificate if a concurrent publish
                                // raced the pre-check; drop a Passthrough->Terminate switch
                                // whose certificate does not cover the pattern.
                                grant.terminated_cert.is_some()
                            }
                        }
                    }
                });
                state.resolve_grants();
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
}
