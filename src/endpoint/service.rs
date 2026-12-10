use std::fmt;
use std::sync::{Arc, PoisonError, RwLock};

use super::TerminationTlsConfigs;
use crate::hostname::PublicHostnameMap;
use crate::tls_material::{LeafTlsMaterial, TlsMaterialError};
use crate::{EndpointTlsMode, PublicHostname, PublicHostnamePattern, ServiceConfig};

macro_rules! wildcard_acme_reason {
    () => {
        "a wildcard in hostnames needs its own cert-file and key-file; Endpoint ACME issues exact hostnames only"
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
    "service[] with a tcp:// backend and ",
    wildcard_acme_reason!()
);

/// Why a Terminate-mode Service with neither its own certificate files nor `[acme]` is
/// rejected.
pub(crate) const MISSING_SERVICE_CERTIFICATE_REASON: &str = missing_service_certificate_reason!();

/// [`MISSING_SERVICE_CERTIFICATE_REASON`] for a `[[service]]` table.
pub(crate) const MISSING_SERVICE_CERTIFICATE_MESSAGE: &str = concat!(
    "service[] with a tcp:// backend ",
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

/// The Endpoint's current [`ServicesSnapshot`], shared by every Tunnel connection. A config
/// reload replaces it whole; streams that already loaded the old one keep it.
#[derive(Clone)]
pub(crate) struct LiveServices(Arc<RwLock<Arc<ServicesSnapshot>>>);

impl LiveServices {
    pub(crate) fn new(snapshot: ServicesSnapshot) -> Self {
        Self(Arc::new(RwLock::new(Arc::new(snapshot))))
    }

    pub(crate) fn load(&self) -> Arc<ServicesSnapshot> {
        Arc::clone(&self.0.read().unwrap_or_else(PoisonError::into_inner))
    }

    pub(crate) fn replace(&self, snapshot: ServicesSnapshot) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(snapshot);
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EndpointServiceValidationError {
    MultipleCatchAllServices,
    TerminatingCatchAll,
    EmptyPublicHostnameList,
    DuplicatePublicHostname(PublicHostnamePattern),
    TerminatingWildcardWithoutCertificate,
}

impl fmt::Display for EndpointServiceValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MultipleCatchAllServices => formatter.write_str(
                "service[].hostnames may be omitted on at most one service, the Catch-all Service",
            ),
            Self::TerminatingCatchAll => formatter.write_str(
                "service[] tcp:// requires hostnames: a Service without hostnames passes TLS through to every admitted hostname (use tls://); terminating needs at least one hostname",
            ),
            Self::EmptyPublicHostnameList => {
                formatter.write_str("service[].hostnames must not be empty")
            }
            Self::DuplicatePublicHostname(hostname) => write!(
                formatter,
                "service[].hostnames must be unique after normalization: {hostname}"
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
    let mut has_catch_all = false;
    let mut seen_hostnames = PublicHostnameMap::default();
    let mut validated_services = Vec::with_capacity(services.len());

    for service in services {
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
        ServiceConfig {
            public_hostnames: Some(hostnames.iter().map(|hostname| pattern(hostname)).collect()),
            backend_address: backend.to_owned(),
            tls_mode,
            proxy_protocol: None,
            certificate: None,
        }
    }

    fn catch_all(backend: &str) -> ServiceConfig {
        ServiceConfig {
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
            "service[].hostnames must be unique after normalization: *.example.test"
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
                public_hostnames: Some(vec![pattern("App.Example.Test.")]),
                backend_address: "127.0.0.1:443".to_owned(),
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
                certificate: None,
            },
            ServiceConfig {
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
    fn selects_the_catch_all_service_when_it_is_the_only_service() {
        let selector = ServiceSelector::new(vec![ServiceConfig {
            public_hostnames: None,
            backend_address: "127.0.0.1:443".to_owned(),
            tls_mode: EndpointTlsMode::Passthrough,
            proxy_protocol: None,
            certificate: None,
        }]);

        let selected = selector.select(&public_hostname("app.example.test"));

        assert_eq!(
            selected.map(|service| service.backend_address.as_str()),
            Some("127.0.0.1:443")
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
    fn selects_the_service_with_the_matching_public_hostname() {
        let selector = ServiceSelector::new(vec![
            ServiceConfig {
                public_hostnames: Some(vec![pattern("app.example.test")]),
                backend_address: "127.0.0.1:443".to_owned(),
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
                certificate: None,
            },
            ServiceConfig {
                public_hostnames: Some(vec![pattern("api.example.test")]),
                backend_address: "127.0.0.1:8443".to_owned(),
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
                certificate: None,
            },
        ]);

        let selected = selector.select(&public_hostname("api.example.test"));

        assert_eq!(
            selected.map(|service| service.backend_address.as_str()),
            Some("127.0.0.1:8443")
        );
    }

    #[test]
    fn returns_none_when_no_service_matches_the_public_hostname() {
        let selector = ServiceSelector::new(vec![ServiceConfig {
            public_hostnames: Some(vec![pattern("app.example.test")]),
            backend_address: "127.0.0.1:443".to_owned(),
            tls_mode: EndpointTlsMode::Passthrough,
            proxy_protocol: None,
            certificate: None,
        }]);

        let selected = selector.select(&public_hostname("api.example.test"));

        assert!(selected.is_none());
    }
}
