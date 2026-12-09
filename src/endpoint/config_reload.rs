//! Endpoint config reload: build a candidate from the pinned config source off the async worker,
//! then replace the live Services snapshot with its Services and certificates in one swap.

use std::collections::HashMap;

use tokio::sync::oneshot;

use super::{LiveServices, ServicesSnapshot, validate_services};
use crate::metrics::EndpointMetrics;
use crate::startup::ServiceTlsSources;
use crate::tls_material::LeafTlsMaterial;
use crate::{
    ConfigReloadOutcome, ConfigReloadRequests, EndpointConfig, EndpointConfigSource,
    OrderlyShutdown, ServiceConfig, runtime_log,
};

/// Applies reload requests to one Endpoint instance's Services snapshot.
pub(crate) struct EndpointConfigReloader {
    services: LiveServices,
    tls: ServiceTlsSources,
    metrics: EndpointMetrics,
    source: EndpointConfigSource,
    running: EndpointConfig,
}

impl EndpointConfigReloader {
    pub(crate) fn new(
        services: LiveServices,
        tls: ServiceTlsSources,
        metrics: EndpointMetrics,
        source: EndpointConfigSource,
        running: EndpointConfig,
    ) -> Self {
        Self {
            services,
            tls,
            metrics,
            source,
            running,
        }
    }

    /// Serve requests until shutdown starts or `stop` fires. A reload that already started
    /// runs to completion; requests still waiting are discarded.
    pub(crate) async fn serve(
        mut self,
        mut requests: ConfigReloadRequests,
        shutdown: OrderlyShutdown,
        mut stop: oneshot::Receiver<()>,
    ) {
        loop {
            tokio::select! {
                biased;
                _ = &mut stop => return,
                _ = shutdown.wait_started() => return,
                request = requests.next() => {
                    if request.is_none() {
                        return;
                    }
                    self.reload(&shutdown).await;
                }
            }
        }
    }

    /// Run one reload. `None` when shutdown started first and the request was discarded.
    pub(crate) async fn reload(
        &mut self,
        shutdown: &OrderlyShutdown,
    ) -> Option<ConfigReloadOutcome> {
        if shutdown.mode().is_some() {
            return None;
        }
        let source = self.source.clone();
        let running = self.running.clone();
        let candidate =
            tokio::task::spawn_blocking(move || source.reload_candidate(&running)).await;
        // Shutdown may have started while the files were read: apply nothing new.
        if shutdown.mode().is_some() {
            return None;
        }
        let candidate = match candidate {
            Ok(Ok(candidate)) => candidate,
            Ok(Err(rejection)) => return Some(self.reject(&rejection.to_string())),
            Err(error) => {
                return Some(self.reject(&format!("config reload task failed: {error}")));
            }
        };
        let changes = ServiceChanges::between(
            &self.running.services,
            &self.tls.certificates,
            &candidate.config.services,
            &candidate.certificates,
        );
        if changes.is_empty() {
            // Keep `running` as is: its Services line up by index with `tls.certificates`,
            // and an equivalent candidate may list them in another order.
            runtime_log::endpoint_config_reload_unchanged();
            return Some(self.count(ConfigReloadOutcome::Unchanged));
        }
        let services = match validate_services(&candidate.config.services) {
            Ok(services) => services,
            Err(error) => return Some(self.reject(&error.to_string())),
        };
        let tls = self.tls.with_certificates(candidate.certificates);
        let configs = match tls.configs(&services) {
            Ok(configs) => configs,
            Err(error) => return Some(self.reject(&error)),
        };
        self.services
            .replace(ServicesSnapshot::new(services, configs));
        self.tls = tls;
        self.running = candidate.config;
        runtime_log::endpoint_config_reload_applied(&runtime_log::EndpointConfigReloadChanges {
            services_added: changes.added,
            services_removed: changes.removed,
            services_changed: changes.changed,
            certificates_replaced: changes.certificates_replaced,
        });
        Some(self.count(ConfigReloadOutcome::Applied))
    }

    fn reject(&self, reason: &str) -> ConfigReloadOutcome {
        runtime_log::endpoint_config_reload_rejected(reason);
        self.count(ConfigReloadOutcome::Rejected)
    }

    fn count(&self, outcome: ConfigReloadOutcome) -> ConfigReloadOutcome {
        self.metrics.config_reload(outcome);
        outcome
    }
}

/// How a reload changes the Service list. A Service is matched by its hostname list, so
/// renaming one counts as one removed and one added.
#[derive(Debug, Default, PartialEq, Eq)]
struct ServiceChanges {
    added: usize,
    removed: usize,
    /// Kept hostnames with a new backend, tls-mode, proxy-protocol or certificate.
    changed: usize,
    /// Kept Services now serving a different certificate chain.
    certificates_replaced: usize,
}

impl ServiceChanges {
    fn between(
        running: &[ServiceConfig],
        running_certificates: &[Option<LeafTlsMaterial>],
        candidate: &[ServiceConfig],
        candidate_certificates: &[Option<LeafTlsMaterial>],
    ) -> Self {
        let mut previous: HashMap<_, _> = running
            .iter()
            .zip(running_certificates)
            .map(|(service, certificate)| (service_key(service), (service, certificate)))
            .collect();
        let mut changes = Self::default();
        for (service, certificate) in candidate.iter().zip(candidate_certificates) {
            let Some((before, before_certificate)) = previous.remove(&service_key(service)) else {
                changes.added += 1;
                continue;
            };
            let replaced = match (before_certificate, certificate) {
                (Some(before), Some(after)) => !before.same_chain(after),
                _ => false,
            };
            if replaced {
                changes.certificates_replaced += 1;
            }
            if replaced || before != service {
                changes.changed += 1;
            }
        }
        changes.removed = previous.len();
        changes
    }

    fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// A Service's hostnames in a stable order; `None` for the Catch-all Service.
fn service_key(service: &ServiceConfig) -> Option<Vec<String>> {
    service.public_hostnames.as_ref().map(|hostnames| {
        let mut hostnames: Vec<_> = hostnames.iter().map(ToString::to_string).collect();
        hostnames.sort();
        hostnames
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;
    use std::time::Duration;

    use super::EndpointConfigReloader;
    use crate::metrics::EndpointMetrics;
    use crate::metrics::test_support::sample;
    use crate::{
        ConfigReloadOutcome, EndpointConfigSource, EndpointInstancePrep, EndpointRuntimeArgs,
        OrderlyShutdown, PublicHostname, RelayHostname, generate_self_signed_relay_certificate,
    };

    fn config_toml(services: &str) -> String {
        format!(
            r#"
relays = ["tunnel.example.test"]
identity-key = "identity.key"
{services}
"#
        )
    }

    fn passthrough(hostname: &str, port: u16) -> String {
        format!(
            r#"
[[service]]
hostnames = ["{hostname}"]
backend = "tls://127.0.0.1:{port}"
"#
        )
    }

    const TERMINATE: &str = r#"
[[service]]
hostnames = ["secure.example.test"]
backend = "tcp://127.0.0.1:8080"
cert-file = "secure.crt"
key-file = "secure.key"
"#;

    struct Fixture {
        directory: tempfile::TempDir,
        instance: Arc<EndpointInstancePrep>,
        metrics: EndpointMetrics,
        reloader: EndpointConfigReloader,
        shutdown: OrderlyShutdown,
    }

    impl Fixture {
        async fn new(services: &str) -> Self {
            let directory = tempfile::tempdir().unwrap();
            crate::init_identity_key(&directory.path().join("identity.key")).unwrap();
            let fixture_directory = directory.path().to_path_buf();
            rotate_certificate(&fixture_directory, "secure.example.test");
            let path = directory.path().join("config.toml");
            fs::write(&path, config_toml(services)).unwrap();
            let source =
                EndpointConfigSource::from_cli(Some(path), EndpointRuntimeArgs::default()).unwrap();
            let running = source.resolve().unwrap();
            let instance = EndpointInstancePrep::prepare(&running).await.unwrap();
            let metrics = instance.stream_budget().metrics().clone();
            let reloader = instance.config_reloader(source, running);
            Self {
                directory,
                instance,
                metrics,
                reloader,
                shutdown: OrderlyShutdown::new(Duration::ZERO, Duration::ZERO),
            }
        }

        fn edit(&self, services: &str) {
            fs::write(
                self.directory.path().join("config.toml"),
                config_toml(services),
            )
            .unwrap();
        }

        async fn reload(&mut self) -> Option<ConfigReloadOutcome> {
            self.reloader.reload(&self.shutdown).await
        }

        fn backend(&self, hostname: &str) -> Option<String> {
            self.instance
                .live_services()
                .load()
                .select(&PublicHostname::try_from(hostname).unwrap())
                .map(|service| service.backend_address.clone())
        }

        fn secure_tls(&self) -> Arc<rustls::ServerConfig> {
            self.instance
                .live_services()
                .load()
                .tls()
                .default_server_config("secure.example.test")
                .unwrap()
                .clone()
        }

        fn reloads(&self, outcome: &str) -> f64 {
            sample(
                &self.metrics.render(),
                &format!(r#"runewarp_endpoint_config_reloads_total{{outcome="{outcome}"}}"#),
            )
            .unwrap_or_else(|| panic!("{outcome} series is always exported"))
        }
    }

    /// Replace `secure.crt`/`secure.key` with a fresh self-signed pair for `hostname`.
    fn rotate_certificate(directory: &std::path::Path, hostname: &str) {
        let staged = tempfile::tempdir().unwrap();
        let (cert, key) = (staged.path().join("c"), staged.path().join("k"));
        generate_self_signed_relay_certificate(
            &cert,
            &key,
            &RelayHostname::try_from(hostname).unwrap(),
        )
        .unwrap();
        fs::copy(cert, directory.join("secure.crt")).unwrap();
        fs::copy(key, directory.join("secure.key")).unwrap();
    }

    #[tokio::test]
    async fn a_service_edit_replaces_the_snapshot_and_held_snapshots_keep_the_old_one() {
        let mut fixture = Fixture::new(&passthrough("app.example.test", 8443)).await;
        let held = fixture.instance.live_services().load();
        fixture.edit(&format!(
            "{}{}",
            passthrough("app.example.test", 9443),
            passthrough("new.example.test", 7443)
        ));

        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Applied));
        assert_eq!(
            fixture.backend("app.example.test").as_deref(),
            Some("127.0.0.1:9443")
        );
        assert_eq!(
            fixture.backend("new.example.test").as_deref(),
            Some("127.0.0.1:7443")
        );
        let app = PublicHostname::try_from("app.example.test").unwrap();
        assert_eq!(
            held.select(&app)
                .map(|service| service.backend_address.as_str()),
            Some("127.0.0.1:8443")
        );
        assert_eq!(fixture.reloads("applied"), 1.0);

        // The applied candidate is the new running config.
        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Unchanged));
        assert_eq!(fixture.reloads("unchanged"), 1.0);
    }

    #[tokio::test]
    async fn a_removed_hostname_no_longer_selects_a_service() {
        let mut fixture = Fixture::new(&format!(
            "{}{}",
            passthrough("app.example.test", 8443),
            passthrough("old.example.test", 7443)
        ))
        .await;
        fixture.edit(&passthrough("app.example.test", 8443));

        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Applied));
        assert_eq!(fixture.backend("old.example.test"), None);
        assert!(fixture.backend("app.example.test").is_some());
    }

    #[tokio::test]
    async fn a_rotated_certificate_is_swapped_in_and_counted() {
        let mut fixture = Fixture::new(TERMINATE).await;
        let before = fixture.secure_tls();
        rotate_certificate(fixture.directory.path(), "secure.example.test");

        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Applied));
        assert!(!Arc::ptr_eq(&before, &fixture.secure_tls()));

        // Nothing changed since, including the certificate contents.
        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Unchanged));
    }

    #[tokio::test]
    async fn reordered_services_still_pick_up_a_later_certificate_rotation() {
        let passthrough = passthrough("app.example.test", 8443);
        let mut fixture = Fixture::new(&format!("{TERMINATE}{passthrough}")).await;
        fixture.edit(&format!("{passthrough}{TERMINATE}"));
        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Unchanged));

        let before = fixture.secure_tls();
        rotate_certificate(fixture.directory.path(), "secure.example.test");
        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Applied));
        assert!(!Arc::ptr_eq(&before, &fixture.secure_tls()));
    }

    #[tokio::test]
    async fn a_bad_certificate_rejects_the_service_edit_beside_it() {
        let mut fixture = Fixture::new(TERMINATE).await;
        let before = fixture.secure_tls();
        rotate_certificate(fixture.directory.path(), "other.example.test");
        fixture.edit(&format!(
            "{TERMINATE}{}",
            passthrough("new.example.test", 7443)
        ));

        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Rejected));
        assert!(Arc::ptr_eq(&before, &fixture.secure_tls()));
        assert_eq!(fixture.backend("new.example.test"), None);
        assert_eq!(fixture.reloads("rejected"), 1.0);

        // Once the certificate is fixed, both apply together.
        rotate_certificate(fixture.directory.path(), "secure.example.test");
        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Applied));
        assert!(!Arc::ptr_eq(&before, &fixture.secure_tls()));
        assert!(fixture.backend("new.example.test").is_some());
    }

    #[tokio::test]
    async fn a_reload_after_shutdown_starts_is_discarded() {
        let mut fixture = Fixture::new(&passthrough("app.example.test", 8443)).await;
        fixture.edit(&passthrough("new.example.test", 7443));
        let _ = fixture.shutdown.begin_graceful();

        assert_eq!(fixture.reload().await, None);
        assert_eq!(fixture.backend("new.example.test"), None);
        for outcome in ConfigReloadOutcome::ALL {
            assert_eq!(fixture.reloads(outcome.as_str()), 0.0);
        }
    }
}
