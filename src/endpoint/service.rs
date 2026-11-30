use std::fmt;
use std::sync::Arc;

use crate::hostname::PublicHostnameMap;
use crate::{EndpointTlsMode, PublicHostname, PublicHostnamePattern, ServiceConfig};

/// Rejection for a Terminate-mode Service that lists a wildcard while Endpoint ACME is on.
/// TLS-ALPN-01 cannot issue wildcard certificates, so such a Service could never serve.
pub(crate) const WILDCARD_ACME_MESSAGE: &str = "[acme] cannot be combined with a wildcard in service[].hostnames when tls-mode = \"terminate\"; Endpoint ACME issues exact hostnames only, so give that Service its own cert-file and key-file without [acme]";

#[derive(Clone)]
pub(crate) struct ServiceSelector {
    services: Arc<[ServiceConfig]>,
    by_hostname: Arc<PublicHostnameMap<usize>>,
}

impl ServiceSelector {
    /// Expects services that passed [`validate_services`]; a repeated pattern keeps its first
    /// Service.
    pub(crate) fn new(services: Vec<ServiceConfig>) -> Self {
        let mut by_hostname = PublicHostnameMap::default();
        for (index, service) in services.iter().enumerate() {
            for pattern in service.public_hostnames.iter().flatten() {
                let _ = by_hostname.insert(pattern.clone(), index);
            }
        }
        Self {
            services: services.into(),
            by_hostname: Arc::new(by_hostname),
        }
    }

    /// Catch-all Service first, then an exact entry, then a wildcard covering the hostname.
    pub(crate) fn select(&self, public_hostname: &PublicHostname) -> Option<&ServiceConfig> {
        if let [service] = &*self.services
            && service.public_hostnames.is_none()
        {
            return Some(service);
        }

        self.by_hostname
            .get(public_hostname.as_str())
            .and_then(|&index| self.services.get(index))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EndpointServiceValidationError {
    CatchAllRequiresSingleService,
    EmptyPublicHostnameList,
    DuplicatePublicHostname(PublicHostnamePattern),
    TerminatingWildcardWithAcme,
}

impl fmt::Display for EndpointServiceValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CatchAllRequiresSingleService => formatter.write_str(
                "service[].hostnames may be omitted only when there is exactly one service",
            ),
            Self::EmptyPublicHostnameList => {
                formatter.write_str("service[].hostnames must not be empty")
            }
            Self::DuplicatePublicHostname(hostname) => write!(
                formatter,
                "service[].hostnames must be unique after normalization: {hostname}"
            ),
            Self::TerminatingWildcardWithAcme => formatter.write_str(WILDCARD_ACME_MESSAGE),
        }
    }
}

impl std::error::Error for EndpointServiceValidationError {}

/// Whether Endpoint ACME would have to issue a wildcard certificate for `service`.
pub(crate) fn needs_wildcard_acme_certificate(service: &ServiceConfig) -> bool {
    service.tls_mode == EndpointTlsMode::Terminate
        && service
            .public_hostnames
            .iter()
            .flatten()
            .any(PublicHostnamePattern::is_wildcard)
}

/// Startup validation for Service settings, including programmatically built ones.
pub(crate) fn validate_services(
    services: &[ServiceConfig],
    acme_enabled: bool,
) -> Result<Vec<ServiceConfig>, EndpointServiceValidationError> {
    let multiple_services = services.len() > 1;
    let mut seen_hostnames = PublicHostnameMap::default();
    let mut validated_services = Vec::with_capacity(services.len());

    for service in services {
        if acme_enabled && needs_wildcard_acme_certificate(service) {
            return Err(EndpointServiceValidationError::TerminatingWildcardWithAcme);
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
                if multiple_services {
                    return Err(EndpointServiceValidationError::CatchAllRequiresSingleService);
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
            validate_services(&services, false).unwrap_err().to_string(),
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

        assert!(validate_services(&services, false).is_ok());
    }

    #[test]
    fn rejects_terminating_wildcard_services_with_endpoint_acme() {
        let services = vec![service(
            &["app.example.test", "*.example.test"],
            "127.0.0.1:1",
            EndpointTlsMode::Terminate,
        )];

        assert_eq!(
            validate_services(&services, true).unwrap_err().to_string(),
            WILDCARD_ACME_MESSAGE
        );
        assert!(validate_services(&services, false).is_ok());

        let passthrough = vec![service(
            &["*.example.test"],
            "127.0.0.1:1",
            EndpointTlsMode::Passthrough,
        )];
        assert!(validate_services(&passthrough, true).is_ok());
    }

    #[test]
    fn rejects_multi_service_catch_all_shapes() {
        let services = vec![
            ServiceConfig {
                public_hostnames: None,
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
            validate_services(&services, false).unwrap_err(),
            EndpointServiceValidationError::CatchAllRequiresSingleService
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
            validate_services(&services, false).unwrap_err(),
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
    fn validation_preserves_proxy_protocol_emission() {
        let service = ServiceConfig {
            public_hostnames: None,
            backend_address: "127.0.0.1:443".to_owned(),
            tls_mode: EndpointTlsMode::Passthrough,
            proxy_protocol: Some(crate::ProxyProtocolVersion::V2),
            certificate: None,
        };

        assert_eq!(
            validate_services(&[service], false).unwrap()[0].proxy_protocol,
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
