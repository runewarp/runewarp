use std::convert::Infallible;
use std::io;
use std::path::Path;
use std::sync::Arc;

use futures_util::StreamExt;
use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use rustls_acme::acme::LETS_ENCRYPT_PRODUCTION_DIRECTORY;
use rustls_acme::{AcmeConfig, AcmeState, CertCache, EventError, EventOk};
use time::{Duration as TimeDuration, OffsetDateTime};
use x509_parser::parse_x509_certificate;

use crate::acme_cache::EndpointAcmeCache;
use crate::runtime_log::{self, AcmeEvent, AcmeRole};
use crate::tls_material::validate_ca_bundle;

pub(crate) const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// The ACME directory both roles use unless `acme.directory` names another.
pub(crate) const DEFAULT_ACME_DIRECTORY: &str = LETS_ENCRYPT_PRODUCTION_DIRECTORY;

pub(crate) type ManagedAcmeState = AcmeState<io::Error>;

/// Checks that an ACME directory URL is an `https` URL with a host. RFC 8555 requires HTTPS.
pub(crate) fn validate_directory_url(url: &str) -> Result<(), &'static str> {
    let uri: http::Uri = url.parse().map_err(|_| "must be a valid https URL")?;
    let Some(authority) = uri.authority() else {
        return Err("must be a valid https URL");
    };
    if uri.scheme_str() != Some("https") || authority.host().is_empty() {
        return Err("must be a valid https URL");
    }
    // `http::Uri` accepts any text after the host's colon, so check an explicit port here.
    let has_port = authority
        .as_str()
        .rsplit_once(']')
        .map_or(authority.as_str(), |(_, rest)| rest)
        .contains(':');
    if has_port && authority.port_u16().is_none_or(|port| port == 0) {
        return Err("must be a valid https URL");
    }
    Ok(())
}

/// The client config that dials an ACME directory: it trusts every certificate in
/// `directory_ca_file`, which replaces system roots, or the system roots when it is unset.
pub(crate) fn acme_directory_client_config(
    directory_ca_file: Option<&Path>,
) -> io::Result<Arc<rustls::ClientConfig>> {
    let roots = match directory_ca_file {
        Some(path) => validate_ca_bundle(path).map_err(io::Error::other)?,
        None => system_roots()?,
    };
    Ok(Arc::new(
        crate::crypto::client_config_builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

/// The roots the Relay checks its issued certificate against: system roots plus every
/// certificate in `directory_ca_file`, so a private CA's issuing root is trusted without
/// dropping the public roots that the directory bundle replaces for directory TLS.
pub(crate) fn acme_issued_certificate_roots(
    directory_ca_file: Option<&Path>,
) -> io::Result<RootCertStore> {
    let mut roots = native_roots()?;
    if let Some(path) = directory_ca_file {
        roots
            .roots
            .extend(validate_ca_bundle(path).map_err(io::Error::other)?.roots);
    }
    if roots.is_empty() {
        return Err(io::Error::other("no trust roots available for ACME"));
    }
    Ok(roots)
}

fn system_roots() -> io::Result<RootCertStore> {
    let roots = native_roots()?;
    if roots.is_empty() {
        return Err(io::Error::other("no system trust roots available for ACME"));
    }
    Ok(roots)
}

fn native_roots() -> io::Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for certificate in rustls_native_certs::load_native_certs().certs {
        roots.add(certificate).map_err(io::Error::other)?;
    }
    Ok(roots)
}

/// Builds an ACME state for the given hostname set.
/// Runewarp reuses the same state directory so the ACME account cache can still be shared
/// across independently managed hostnames.
///
/// Without an `email` the account is registered with an empty contact list. The account
/// cache is keyed by contact list and directory, so changing either registers a new account.
pub(crate) fn build_endpoint_acme_state(
    hostnames: &[String],
    email: Option<&str>,
    state_directory: &Path,
    directory_url: &str,
    client_config: Arc<rustls::ClientConfig>,
) -> ManagedAcmeState {
    AcmeConfig::new_with_client_config(hostnames, client_config)
        .contact(email.map(|email| format!("mailto:{email}")))
        .directory(directory_url)
        .cache(EndpointAcmeCache::new(state_directory.to_path_buf()))
        .state()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum NextDeployment {
    FirstIssuance,
    Renewal,
}

#[derive(Debug)]
pub(crate) struct ManagedAcmeRuntime {
    pub(crate) state: ManagedAcmeState,
    pub(crate) lifecycle: AcmeLifecycle,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum AcmeLifecycle {
    Endpoint {
        public_hostname: String,
        next_deployment: NextDeployment,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum CachedCertificateInspection {
    Ready {
        remaining_validity: String,
        renewal_due: bool,
    },
    Missing,
    Expired,
    Unavailable(String),
}

impl AcmeLifecycle {
    pub(crate) async fn endpoint(
        public_hostname: &str,
        state_directory: &Path,
        directory_url: &str,
    ) -> Self {
        let inspection = inspect_cached_certificate(
            &[public_hostname.to_owned()],
            state_directory,
            directory_url,
            OffsetDateTime::now_utc(),
        )
        .await;
        emit_startup_inspection(
            std::iter::once(AcmeRole::Endpoint { public_hostname }),
            &inspection,
        );
        Self::Endpoint {
            public_hostname: public_hostname.to_owned(),
            next_deployment: next_deployment_for_inspection(&inspection),
        }
    }

    fn handle_ok(&mut self, event: EventOk) {
        match event {
            EventOk::DeployedCachedCert | EventOk::CertCacheStore | EventOk::AccountCacheStore => {}
            EventOk::DeployedNewCert => {
                let acme_event = if matches!(self.next_deployment(), NextDeployment::FirstIssuance)
                {
                    AcmeEvent::CertificateIssued
                } else {
                    AcmeEvent::CertificateRenewed
                };
                self.emit(acme_event);
                self.set_next_deployment(NextDeployment::Renewal);
            }
        }
    }

    fn handle_error(&self, error: &EventError<io::Error, io::Error>) {
        let error = runtime_log::error_chain(error);
        self.emit(AcmeEvent::RecoverableFailure { error: &error });
    }

    fn handle_manager_stopped(&self) {
        self.emit(AcmeEvent::ManagerStopped);
    }

    fn emit(&self, event: AcmeEvent<'_>) {
        match self {
            Self::Endpoint {
                public_hostname, ..
            } => runtime_log::acme(
                AcmeRole::Endpoint {
                    public_hostname: public_hostname.as_str(),
                },
                event,
            ),
        }
    }

    fn next_deployment(&self) -> NextDeployment {
        match self {
            Self::Endpoint {
                next_deployment, ..
            } => next_deployment.clone(),
        }
    }

    fn set_next_deployment(&mut self, next: NextDeployment) {
        match self {
            Self::Endpoint {
                next_deployment, ..
            } => *next_deployment = next,
        }
    }
}

fn next_deployment_for_inspection(inspection: &CachedCertificateInspection) -> NextDeployment {
    match inspection {
        CachedCertificateInspection::Missing => NextDeployment::FirstIssuance,
        CachedCertificateInspection::Ready { .. }
        | CachedCertificateInspection::Expired
        | CachedCertificateInspection::Unavailable(_) => NextDeployment::Renewal,
    }
}

pub(crate) async fn run_acme_state(
    mut state: ManagedAcmeState,
    mut lifecycle: AcmeLifecycle,
) -> io::Result<Infallible> {
    loop {
        match state.next().await {
            Some(Ok(event)) => lifecycle.handle_ok(event),
            Some(Err(error)) => lifecycle.handle_error(&error),
            None => {
                lifecycle.handle_manager_stopped();
                return Err(io::Error::other(
                    "ACME certificate manager stopped unexpectedly",
                ));
            }
        }
    }
}

async fn inspect_cached_certificate(
    domains: &[String],
    state_directory: &Path,
    directory_url: &str,
    now: OffsetDateTime,
) -> CachedCertificateInspection {
    let cache = EndpointAcmeCache::new(state_directory.to_path_buf());
    match cache.load_cert(domains, directory_url).await {
        Ok(Some(pem)) => inspect_cached_certificate_pem(&pem, now),
        Ok(None) => CachedCertificateInspection::Missing,
        Err(error) => CachedCertificateInspection::Unavailable(format!("cert cache load: {error}")),
    }
}

fn inspect_cached_certificate_pem(pem: &[u8], now: OffsetDateTime) -> CachedCertificateInspection {
    match parse_cached_certificate_freshness(pem, now) {
        Ok(Some((remaining_validity, renewal_due))) => CachedCertificateInspection::Ready {
            remaining_validity,
            renewal_due,
        },
        Ok(None) => CachedCertificateInspection::Expired,
        Err(error) => CachedCertificateInspection::Unavailable(error),
    }
}

fn parse_cached_certificate_freshness(
    pem: &[u8],
    now: OffsetDateTime,
) -> Result<Option<(String, bool)>, String> {
    let Some(certificate) = CertificateDer::pem_slice_iter(pem).next() else {
        return Err("cached cert parse: no certificate PEM found".to_owned());
    };
    let certificate = certificate.map_err(|error| format!("cached cert parse: {error}"))?;
    let (_, certificate) = parse_x509_certificate(certificate.as_ref())
        .map_err(|error| format!("cached cert parse: X509 parsing error: {error}"))?;
    let validity = certificate.validity();
    let not_before = OffsetDateTime::from_unix_timestamp(validity.not_before.timestamp())
        .map_err(|error| format!("cached cert parse: {error}"))?;
    let not_after = OffsetDateTime::from_unix_timestamp(validity.not_after.timestamp())
        .map_err(|error| format!("cached cert parse: {error}"))?;
    let remaining = not_after - now;
    if remaining.is_negative() || remaining.is_zero() {
        return Ok(None);
    }
    let validity_window = not_after - not_before;
    let renewal_due = now >= not_after - validity_window / 3;
    Ok(Some((format_remaining_validity(remaining), renewal_due)))
}

pub(crate) fn format_remaining_validity(remaining: TimeDuration) -> String {
    let days = remaining.whole_days();
    if days >= 1 {
        return format!("{days}d");
    }
    let hours = remaining.whole_hours();
    if hours >= 1 {
        return format!("{hours}h");
    }
    let minutes = remaining.whole_minutes();
    if minutes >= 1 {
        return format!("{minutes}m");
    }
    format!("{}s", remaining.whole_seconds().max(0))
}

fn emit_startup_inspection<'a>(
    roles: impl IntoIterator<Item = AcmeRole<'a>>,
    inspection: &CachedCertificateInspection,
) {
    match inspection {
        CachedCertificateInspection::Ready {
            remaining_validity,
            renewal_due,
        } => {
            for role in roles {
                runtime_log::acme(
                    role,
                    AcmeEvent::CachedCertificateReady {
                        remaining_validity,
                        renewal_due: *renewal_due,
                    },
                );
            }
        }
        CachedCertificateInspection::Missing => {
            for role in roles {
                runtime_log::acme(
                    role,
                    AcmeEvent::FirstIssuanceStarting {
                        reason: "no-ready-cached-certificate",
                    },
                );
            }
        }
        CachedCertificateInspection::Expired => {
            for role in roles {
                runtime_log::acme(
                    role,
                    AcmeEvent::RenewalStarting {
                        reason: "expired-cached-certificate",
                    },
                );
            }
        }
        CachedCertificateInspection::Unavailable(error) => {
            for role in roles {
                runtime_log::acme(role, AcmeEvent::RecoverableFailure { error });
                runtime_log::acme(
                    role,
                    AcmeEvent::RenewalStarting {
                        reason: "unreadable-cached-certificate",
                    },
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use rcgen::{
        CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ECDSA_P256_SHA256,
        date_time_ymd,
    };

    use super::{
        AcmeLifecycle, CachedCertificateInspection, NextDeployment, build_endpoint_acme_state,
        inspect_cached_certificate_pem, parse_cached_certificate_freshness,
    };

    /// Manual check against Let's Encrypt staging. It registers a real contactless staging
    /// account, then orders a `.invalid` hostname that staging must refuse. A refused order
    /// proves the `newAccount` request succeeded, because rustls-acme orders only after it.
    #[tokio::test]
    #[ignore = "contacts Let's Encrypt staging; run by hand with --ignored"]
    async fn lets_encrypt_staging_accepts_a_contactless_account()
    -> Result<(), Box<dyn std::error::Error>> {
        use futures_util::StreamExt;
        use rustls_acme::EventError;
        use rustls_acme::acme::LETS_ENCRYPT_STAGING_DIRECTORY;

        let state_directory = tempfile::tempdir()?;
        let client_config = super::acme_directory_client_config(None)?;
        let mut state = build_endpoint_acme_state(
            &["contactless-check.runewarp.invalid".to_owned()],
            None,
            state_directory.path(),
            LETS_ENCRYPT_STAGING_DIRECTORY,
            client_config,
        );
        let error = tokio::time::timeout(std::time::Duration::from_secs(60), async {
            loop {
                match state.next().await {
                    Some(Err(EventError::Order(error))) => return Ok(error.to_string()),
                    Some(Err(error)) => return Err(error.to_string()),
                    Some(Ok(_)) => {}
                    None => return Err("ACME state stopped".to_owned()),
                }
            }
        })
        .await??;

        println!("staging order error: {error}");
        assert!(error.contains("rejectedIdentifier"), "{error}");
        Ok(())
    }

    fn build_cached_certificate_pem(
        not_before: time::OffsetDateTime,
        not_after: time::OffsetDateTime,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut params = CertificateParams::new(vec!["app.example.test".to_owned()])?;
        let mut distinguished_name = DistinguishedName::new();
        distinguished_name.push(DnType::CommonName, "app.example.test");
        params.distinguished_name = distinguished_name;
        params.not_before = not_before;
        params.not_after = not_after;
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let cert = params.self_signed(&key_pair)?;
        Ok(format!("{}\n{}\n", key_pair.serialize_pem(), cert.pem()).into_bytes())
    }

    #[test]
    fn cached_certificate_freshness_reports_ready_and_not_due_state()
    -> Result<(), Box<dyn std::error::Error>> {
        let pem =
            build_cached_certificate_pem(date_time_ymd(2026, 1, 1), date_time_ymd(2026, 4, 1))?;
        let now = date_time_ymd(2026, 1, 10);

        let inspection = inspect_cached_certificate_pem(&pem, now);

        assert!(matches!(
            inspection,
            CachedCertificateInspection::Ready {
                remaining_validity,
                renewal_due: false,
            } if remaining_validity == "81d"
        ));
        Ok(())
    }

    #[test]
    fn cached_certificate_freshness_reports_renewal_due_state()
    -> Result<(), Box<dyn std::error::Error>> {
        let pem =
            build_cached_certificate_pem(date_time_ymd(2026, 1, 1), date_time_ymd(2026, 4, 1))?;
        let now = date_time_ymd(2026, 3, 10);

        let inspection = inspect_cached_certificate_pem(&pem, now);

        assert!(matches!(
            inspection,
            CachedCertificateInspection::Ready {
                remaining_validity,
                renewal_due: true,
            } if remaining_validity == "22d"
        ));
        Ok(())
    }

    #[test]
    fn cached_certificate_freshness_treats_expired_cache_as_expired()
    -> Result<(), Box<dyn std::error::Error>> {
        let pem =
            build_cached_certificate_pem(date_time_ymd(2026, 1, 1), date_time_ymd(2026, 2, 1))?;
        let now = date_time_ymd(2026, 2, 2);

        let inspection = inspect_cached_certificate_pem(&pem, now);

        assert_eq!(inspection, CachedCertificateInspection::Expired);
        Ok(())
    }

    #[test]
    fn deployed_new_certificate_switches_from_first_issuance_to_renewal() {
        let mut lifecycle = AcmeLifecycle::Endpoint {
            public_hostname: "tunnel.example.test".to_owned(),
            next_deployment: NextDeployment::FirstIssuance,
        };

        lifecycle.handle_ok(rustls_acme::EventOk::DeployedNewCert);

        assert_eq!(
            lifecycle,
            AcmeLifecycle::Endpoint {
                public_hostname: "tunnel.example.test".to_owned(),
                next_deployment: NextDeployment::Renewal,
            }
        );
    }

    #[test]
    fn cached_certificate_parser_rejects_missing_certificates()
    -> Result<(), Box<dyn std::error::Error>> {
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let error = parse_cached_certificate_freshness(
            key_pair.serialize_pem().as_bytes(),
            date_time_ymd(2026, 1, 1),
        )
        .unwrap_err();

        assert_eq!(error, "cached cert parse: no certificate PEM found");
        Ok(())
    }
}
