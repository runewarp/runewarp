//! Endpoint config reload: build a candidate from the pinned config source off the async worker,
//! then apply its Services, certificates, Endpoint ACME hostnames and Static Relay addresses
//! together, or nothing.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use tokio::sync::oneshot;

use super::acme_hostnames::PreparedAcmeHostname;
use super::forwarding::{Forwarding, LocalConfig};
use super::{
    EndpointAcmeRuntimes, LiveServices, ServicesSnapshot, StaticRelays, prepare_acme_hostnames,
    validate_services,
};
use crate::metrics::EndpointMetrics;
use crate::startup::ServiceTlsSources;
use crate::tls_material::LeafTlsMaterial;
use crate::{
    ConfigReloadOutcome, ConfigReloadRequests, EndpointAdmission, EndpointConfig,
    EndpointConfigSource, EndpointIdentity, IdentityKey, IdentityRole, OrderlyShutdown,
    RelayAddress, ServiceConfig, runtime_log,
};

/// Applies reload requests to one Endpoint instance's Services snapshot and, in Static mode,
/// its address controller.
pub(crate) struct EndpointConfigReloader {
    process_identity: EndpointIdentity,
    services: LiveServices,
    /// Pins and peer Services, and in Static mode the Relays peers are reached through.
    forwarding: Arc<Forwarding>,
    /// The Static address controller's input. `None` in Managed mode, where Control owns the
    /// Relay addresses.
    relays: Option<StaticRelays>,
    tls: ServiceTlsSources,
    /// One runtime per hostname in `tls`'s ACME configs.
    acme: EndpointAcmeRuntimes,
    metrics: EndpointMetrics,
    source: EndpointConfigSource,
    running: EndpointConfig,
}

impl EndpointConfigReloader {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        process_identity: EndpointIdentity,
        services: LiveServices,
        forwarding: Arc<Forwarding>,
        tls: ServiceTlsSources,
        acme: EndpointAcmeRuntimes,
        metrics: EndpointMetrics,
        source: EndpointConfigSource,
        running: EndpointConfig,
    ) -> Self {
        Self {
            process_identity,
            services,
            forwarding,
            relays: None,
            tls,
            acme,
            metrics,
            source,
            running,
        }
    }

    /// Apply `relays` edits through the Static address controller.
    pub(crate) fn with_static_relays(mut self, relays: StaticRelays) -> Self {
        self.relays = Some(relays);
        self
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
        let process_identity = self.process_identity.clone();
        let candidate = tokio::task::spawn_blocking(move || {
            let candidate = source
                .reload_candidate(&running)
                .map_err(|rejection| rejection.to_string())?;
            if running.admission == EndpointAdmission::Managed {
                let key = IdentityKey::read(&candidate.config.identity_key)
                    .map_err(|error| error.to_string())?;
                let found = key.endpoint_identity();
                if found != process_identity {
                    return Err(crate::identity::format_identity_change_error(
                        IdentityRole::Endpoint,
                        &process_identity,
                        &found,
                    ));
                }
            }
            Ok::<_, String>(candidate)
        })
        .await;
        // Shutdown may have started while the files were read: apply nothing new.
        if shutdown.mode().is_some() {
            return None;
        }
        let candidate = match candidate {
            Ok(Ok(candidate)) => candidate,
            Ok(Err(rejection)) => return Some(self.reject(&rejection)),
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
        let relay_changes = match &self.relays {
            Some(_) => RelayChanges::between(
                &self.running.relay_addresses,
                &candidate.config.relay_addresses,
            ),
            None => RelayChanges::default(),
        };
        // ACME hostnames follow the Terminate-mode Services without their own files.
        let acme_running = self.tls.acme_hostnames();
        let acme_candidate = crate::startup::acme_terminating_hostnames(&candidate.config.services);
        let acme_kept: BTreeSet<_> = acme_candidate.iter().map(ToString::to_string).collect();
        let acme_removed: BTreeSet<_> = acme_running.difference(&acme_kept).cloned().collect();
        let acme_added: Vec<_> = acme_candidate
            .into_iter()
            .filter(|hostname| !acme_running.contains(hostname.as_str()))
            .collect();
        let managed_certificates_replaced = self
            .tls
            .managed_certificates
            .iter()
            .filter(|(name, before)| {
                candidate
                    .managed_certificates
                    .get(*name)
                    .is_some_and(|after| !before.same_chain(after))
            })
            .count();
        let managed_changed = self.running.managed_services != candidate.config.managed_services
            || managed_certificates_replaced > 0;
        let peers_changed = self.running.peers.pins != candidate.config.peers.pins
            || self.running.peers.services != candidate.config.peers.services;
        if changes.is_empty()
            && !managed_changed
            && !peers_changed
            && relay_changes.is_empty()
            && acme_added.is_empty()
            && acme_removed.is_empty()
        {
            // Keep `running` as is: its Services line up by index with `tls.certificates`,
            // and an equivalent candidate may list them in another order.
            runtime_log::endpoint_config_reload_unchanged();
            return Some(self.count(ConfigReloadOutcome::Unchanged));
        }
        let services = match validate_services(&candidate.config.services) {
            Ok(services) => services,
            Err(error) => return Some(self.reject(&error.to_string())),
        };
        if let Err(error) = crate::managed_session::validate_hosted_service_inventory(
            candidate.config.managed_services.keys().map(String::as_str),
        ) {
            return Some(self.reject(&error.to_string()));
        }
        let acme_hostnames_added = acme_added.len();
        let prepare_managed_acme_dir = candidate.config.acme.is_some()
            && crate::startup::has_managed_terminating_service(&candidate.config)
            && !crate::startup::has_managed_terminating_service(&self.running);
        if prepare_managed_acme_dir && acme_added.is_empty() {
            let blocking_config = candidate.config.clone();
            let dir_result = tokio::task::spawn_blocking(move || {
                crate::startup::prepare_endpoint_acme_state_dir(&blocking_config)
                    .map_err(|error| error.to_string())
            })
            .await
            .map_err(|error| format!("ACME preparation task failed: {error}"));
            match dir_result {
                Ok(Ok(())) => {}
                Ok(Err(error)) | Err(error) => return Some(self.reject(&error)),
            }
        }
        let prepared = match self.prepare_acme(&candidate.config, acme_added).await {
            Ok(prepared) => prepared,
            Err(error) => return Some(self.reject(&error)),
        };
        let (acme_configs, acme_runtimes): (Vec<_>, Vec<_>) = prepared
            .into_iter()
            .map(|prepared| {
                let hostname = prepared.configs.hostname.to_string();
                (prepared.configs, (hostname, prepared.runtime))
            })
            .unzip();
        let tls = self.tls.replaced(
            candidate.certificates,
            candidate.managed_certificates,
            &acme_removed,
            acme_configs,
        );
        let configs = match tls.configs(&services) {
            Ok(configs) => configs,
            Err(error) => return Some(self.reject(&error)),
        };
        let managed_runtimes = crate::endpoint::managed_service_runtimes(
            &candidate.config.managed_services,
            &tls.managed_certificates,
        );
        if let Err(error) = self.services.check_managed_replacement(&managed_runtimes) {
            return Some(self.reject(&error));
        }
        // Pins, peer Services and Relay addresses apply whole or not at all, and before anything
        // else, so a refusal leaves the running config. Nothing fails past this point.
        let local = LocalConfig::of(&candidate.config);
        let reloaded = match &self.relays {
            Some(controller) if !relay_changes.is_empty() => {
                if controller.is_stopped() {
                    return Some(self.reject("the Static address controller has stopped"));
                }
                let relays = candidate.config.relay_addresses.clone();
                self.forwarding.reload_static(local, relays, controller)
            }
            _ => self.forwarding.reload(local),
        };
        if let Err(error) = reloaded {
            return Some(self.reject(&error.to_string()));
        }
        self.services
            .replace(ServicesSnapshot::new(services, configs), &managed_runtimes);
        // Control may publish immediately when the inventory notification wakes reporting.
        self.forwarding
            .relays
            .set_managed_services(candidate.config.managed_services.keys().cloned().collect());
        self.tls = tls;
        self.running = candidate.config;
        self.acme.add(acme_runtimes);
        self.acme.remove(&acme_removed).await;
        runtime_log::endpoint_config_reload_applied(&runtime_log::EndpointConfigReloadChanges {
            services_added: changes.added,
            services_removed: changes.removed,
            services_changed: changes.changed,
            certificates_replaced: changes.certificates_replaced + managed_certificates_replaced,
            relays_added: relay_changes.added,
            relays_removed: relay_changes.removed,
            acme_hostnames_added,
            acme_hostnames_removed: acme_removed.len(),
        });
        if self.running.services.is_empty()
            && self.running.managed_services.is_empty()
            && self.running.peers.services.is_empty()
            && self.running.peers.forwards.is_empty()
        {
            runtime_log::warning(
                "endpoint config",
                crate::config::peers::IDLE_ENDPOINT_WARNING,
            );
        }
        Some(self.count(ConfigReloadOutcome::Applied))
    }

    /// Build the ACME runtimes of `hostnames` without starting them.
    async fn prepare_acme(
        &self,
        config: &EndpointConfig,
        hostnames: Vec<crate::PublicHostname>,
    ) -> Result<Vec<PreparedAcmeHostname>, String> {
        if hostnames.is_empty() {
            return Ok(Vec::new());
        }
        // Validation requires `[acme]` for a Terminate-mode Service without its own files.
        let Some(acme) = &config.acme else {
            return Err(crate::endpoint::MISSING_SERVICE_CERTIFICATE_MESSAGE.to_owned());
        };
        // Both read the filesystem or the system trust store, so keep them off the async worker.
        let blocking_config = config.clone();
        let client_config = tokio::task::spawn_blocking(move || {
            crate::startup::prepare_endpoint_acme_state_dir(&blocking_config)
                .map_err(|error| error.to_string())?;
            let acme = blocking_config
                .acme
                .as_ref()
                .ok_or_else(|| crate::endpoint::MISSING_SERVICE_CERTIFICATE_MESSAGE.to_owned())?;
            super::acme_directory_client_config(acme)
        })
        .await
        .map_err(|error| format!("ACME preparation task failed: {error}"))??;
        prepare_acme_hostnames(acme, client_config, hostnames).await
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
    /// Kept hostnames with a new backend, TLS mode, `visitor-tcp-proxy-protocol` or certificate.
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

/// How a reload changes the Static Relay addresses. New links try them in order.
#[derive(Debug, Default, PartialEq, Eq)]
struct RelayChanges {
    added: usize,
    removed: usize,
    reordered: bool,
}

impl RelayChanges {
    fn between(running: &[RelayAddress], candidate: &[RelayAddress]) -> Self {
        let reordered = running != candidate;
        let running: HashSet<_> = running.iter().collect();
        let candidate: HashSet<_> = candidate.iter().collect();
        Self {
            added: candidate.difference(&running).count(),
            removed: running.difference(&candidate).count(),
            reordered,
        }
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

    use tokio::sync::mpsc;

    use super::EndpointConfigReloader;
    use crate::endpoint::StaticRelays;
    use crate::metrics::EndpointMetrics;
    use crate::metrics::test_support::sample;
    use crate::{
        ConfigReloadOutcome, EndpointConfigSource, EndpointInstancePrep, EndpointRuntimeArgs,
        OrderlyShutdown, PublicHostname, RelayAddress, RelayHostname,
        generate_self_signed_relay_certificate,
    };

    fn config_toml(services: &str) -> String {
        relays_toml(r#"["tunnel.example.test"]"#, services)
    }

    fn relays_toml(relays: &str, services: &str) -> String {
        format!(
            r#"
relays = {relays}
identity-key = "identity.key"
{services}
"#
        )
    }

    fn passthrough(hostname: &str, port: u16) -> String {
        let name = hostname.split('.').next().unwrap_or("app");
        format!(
            r#"
[[service]]
name = "{name}"
visitor-hostnames = ["{hostname}"]
backend = "tcp://127.0.0.1:{port}"
"#
        )
    }

    const TERMINATE: &str = r#"
[[service]]
name = "secure"
visitor-hostnames = ["secure.example.test"]
backend = "tcp://127.0.0.1:8080"
visitor-tls = "terminate"
cert-file = "secure.crt"
key-file = "secure.key"
"#;

    /// `[acme]` with a directory nothing dials until ACME starts.
    const ACME: &str = r#"
[acme]
directory = "https://acme.example.test/directory"
state-dir = "acme"
"#;

    /// A Terminate-mode Service without its own files, so Endpoint ACME issues for it.
    fn acme_issued(hostname: &str) -> String {
        let name = hostname.split('.').next().unwrap_or("acme");
        format!(
            r#"
[[service]]
name = "{name}"
visitor-hostnames = ["{hostname}"]
backend = "tcp://127.0.0.1:8080"
visitor-tls = "terminate"
"#
        )
    }

    struct Fixture {
        directory: tempfile::TempDir,
        instance: Arc<EndpointInstancePrep>,
        metrics: EndpointMetrics,
        reloader: EndpointConfigReloader,
        shutdown: OrderlyShutdown,
        /// Relay address sets the reloader handed the Static address controller.
        relays: mpsc::UnboundedReceiver<Vec<RelayAddress>>,
    }

    impl Fixture {
        async fn new(services: &str) -> Self {
            let directory = tempfile::tempdir().unwrap();
            crate::init_identity_key(&directory.path().join("identity.key")).unwrap();
            let fixture_directory = directory.path().to_path_buf();
            rotate_certificate(&fixture_directory, "secure.example.test");
            fs::create_dir(directory.path().join("acme")).unwrap();
            let path = directory.path().join("config.toml");
            fs::write(&path, config_toml(services)).unwrap();
            let source =
                EndpointConfigSource::from_cli(Some(path), EndpointRuntimeArgs::default()).unwrap();
            let running = source.resolve().unwrap();
            let instance = EndpointInstancePrep::prepare(&running).await.unwrap();
            let metrics = instance.stream_budget().metrics().clone();
            let (static_relays, relays) = StaticRelays::channel();
            let reloader = instance
                .config_reloader(source, running)
                .with_static_relays(static_relays);
            Self {
                directory,
                instance,
                metrics,
                reloader,
                shutdown: OrderlyShutdown::new(Duration::ZERO, Duration::ZERO),
                relays,
            }
        }

        fn edit(&self, services: &str) {
            self.write(&config_toml(services));
        }

        fn write(&self, config: &str) {
            fs::write(self.directory.path().join("config.toml"), config).unwrap();
        }

        fn applied_relays(&mut self) -> Option<Vec<String>> {
            self.relays.try_recv().ok().map(|relays| {
                relays
                    .iter()
                    .map(|relay| format!("{}:{}", relay.hostname().as_str(), relay.port()))
                    .collect()
            })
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

        /// Whether the snapshot serves Endpoint ACME's default and challenge configs for
        /// `hostname`.
        fn serves_acme(&self, hostname: &str) -> bool {
            let snapshot = self.instance.live_services().load();
            snapshot.tls().default_server_config(hostname).is_some()
                && snapshot
                    .tls()
                    .acme_challenge_server_config(hostname)
                    .is_some()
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

    const CATCH_ALL: &str = r#"
[[service]]
name = "default"
visitor-hostnames = ["*"]
backend = "tcp://127.0.0.1:6443"
"#;

    #[tokio::test]
    async fn a_catch_all_added_beside_named_services_receives_removed_and_unknown_hostnames() {
        let mut fixture = Fixture::new(&format!(
            "{}{}",
            passthrough("app.example.test", 8443),
            passthrough("old.example.test", 7443)
        ))
        .await;
        fixture.edit(&format!(
            "{CATCH_ALL}{}",
            passthrough("app.example.test", 8443)
        ));

        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Applied));
        assert_eq!(
            fixture.backend("app.example.test").as_deref(),
            Some("127.0.0.1:8443")
        );
        assert_eq!(
            fixture.backend("old.example.test").as_deref(),
            Some("127.0.0.1:6443")
        );
        assert_eq!(
            fixture.backend("unknown.example.test").as_deref(),
            Some("127.0.0.1:6443")
        );

        // Removing the Catch-all again leaves only the named Service.
        fixture.edit(&passthrough("app.example.test", 8443));
        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Applied));
        assert_eq!(fixture.backend("unknown.example.test"), None);
    }

    #[tokio::test]
    async fn a_second_catch_all_rejects_the_reload() {
        let mut fixture = Fixture::new(&format!(
            "{CATCH_ALL}{}",
            passthrough("app.example.test", 8443)
        ))
        .await;
        fixture.edit(&format!(
            "{CATCH_ALL}{}{}",
            passthrough("app.example.test", 8443),
            CATCH_ALL
                .replace("default", "default-2")
                .replace("6443", "5443")
        ));

        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Rejected));
        assert_eq!(
            fixture.backend("unknown.example.test").as_deref(),
            Some("127.0.0.1:6443")
        );
    }

    #[tokio::test]
    async fn a_visitor_tls_edit_switches_the_tls_mode_live() {
        // New Visitor streams select their Service and TLS config from this snapshot.
        let terminates = |fixture: &Fixture| {
            let snapshot = fixture.instance.live_services().load();
            let hostname = PublicHostname::try_from("secure.example.test").unwrap();
            let mode = snapshot
                .select(&hostname)
                .map(|service| service.tls_mode.clone());
            let has_tls = snapshot
                .tls()
                .default_server_config("secure.example.test")
                .is_some();
            assert_eq!(mode == Some(crate::EndpointTlsMode::Terminate), has_tls);
            has_tls
        };
        let passthrough_secure = TERMINATE
            .replace("visitor-tls = \"terminate\"\n", "")
            .replace(
                "cert-file = \"secure.crt\"\nkey-file = \"secure.key\"\n",
                "",
            );
        let mut fixture = Fixture::new(&passthrough_secure).await;
        assert!(!terminates(&fixture));

        fixture.edit(TERMINATE);
        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Applied));
        assert!(terminates(&fixture));

        fixture.edit(&passthrough_secure);
        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Applied));
        assert!(!terminates(&fixture));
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
    async fn a_relays_edit_applies_with_the_services_beside_it() {
        let app = passthrough("app.example.test", 8443);
        let mut fixture = Fixture::new(&app).await;
        let relays = r#"["other.example.test:8443", "tunnel.example.test"]"#;
        fixture.write(&relays_toml(
            relays,
            &format!("{app}{}", passthrough("new.example.test", 7443)),
        ));

        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Applied));
        assert_eq!(
            fixture.applied_relays(),
            Some(vec![
                "other.example.test:8443".to_owned(),
                "tunnel.example.test:443".to_owned()
            ])
        );
        assert!(fixture.backend("new.example.test").is_some());

        // New links try the Relays in this order, so reordering them is a change too.
        fixture.write(&relays_toml(
            r#"["tunnel.example.test", "other.example.test:8443"]"#,
            &format!("{app}{}", passthrough("new.example.test", 7443)),
        ));
        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Applied));
        assert_eq!(
            fixture.applied_relays(),
            Some(vec![
                "tunnel.example.test:443".to_owned(),
                "other.example.test:8443".to_owned()
            ])
        );
        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Unchanged));
        assert_eq!(fixture.applied_relays(), None);

        // A relays-only edit applies on its own.
        fixture.write(&relays_toml(
            r#"["other.example.test:8443"]"#,
            &format!("{app}{}", passthrough("new.example.test", 7443)),
        ));
        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Applied));
        assert_eq!(
            fixture.applied_relays(),
            Some(vec!["other.example.test:8443".to_owned()])
        );
    }

    #[tokio::test]
    async fn a_bad_certificate_rejects_the_relays_edit_beside_it() {
        let mut fixture = Fixture::new(TERMINATE).await;
        rotate_certificate(fixture.directory.path(), "other.example.test");
        fixture.write(&relays_toml(r#"["other.example.test"]"#, TERMINATE));

        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Rejected));
        assert_eq!(fixture.applied_relays(), None);
    }

    #[tokio::test]
    async fn a_stopped_address_controller_rejects_the_whole_reload() {
        let mut fixture = Fixture::new(&passthrough("app.example.test", 8443)).await;
        fixture.relays.close();
        fixture.write(&relays_toml(
            r#"["other.example.test"]"#,
            &passthrough("new.example.test", 7443),
        ));

        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Rejected));
        assert_eq!(fixture.backend("new.example.test"), None);
    }

    #[tokio::test]
    async fn a_reload_adds_and_removes_acme_hostnames() {
        let old = acme_issued("old.example.test");
        let mut fixture = Fixture::new(&format!("{old}{ACME}")).await;
        assert_eq!(fixture.instance.acme_manager_count(), 1);

        let new = acme_issued("new.example.test");
        fixture.edit(&format!("{old}{new}{ACME}"));
        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Applied));
        assert_eq!(fixture.instance.acme_manager_count(), 2);
        assert!(fixture.serves_acme("new.example.test"));
        assert!(fixture.serves_acme("old.example.test"));

        fixture.edit(&format!("{new}{ACME}"));
        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Applied));
        assert_eq!(fixture.instance.acme_manager_count(), 1);
        assert!(!fixture.serves_acme("old.example.test"));
        assert!(fixture.serves_acme("new.example.test"));

        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Unchanged));
    }

    #[tokio::test]
    async fn an_acme_hostname_can_switch_to_its_own_certificate_and_back() {
        let issued = acme_issued("secure.example.test");
        let mut fixture = Fixture::new(&format!("{issued}{ACME}")).await;

        fixture.edit(&format!("{TERMINATE}{ACME}"));
        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Applied));
        assert_eq!(fixture.instance.acme_manager_count(), 0);
        assert!(!fixture.serves_acme("secure.example.test"));
        let own = fixture.secure_tls();

        fixture.edit(&format!("{issued}{ACME}"));
        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Applied));
        assert_eq!(fixture.instance.acme_manager_count(), 1);
        assert!(fixture.serves_acme("secure.example.test"));
        assert!(!Arc::ptr_eq(&own, &fixture.secure_tls()));
    }

    #[tokio::test]
    async fn a_reload_starts_added_acme_runtimes_and_ends_removed_ones() {
        use tokio::io::AsyncReadExt;
        use tokio::time::timeout;

        // A directory that accepts connections and never answers, so a runtime's dial stays
        // open for exactly as long as its task runs.
        let directory = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let acme = format!(
            "\n[acme]\ndirectory = \"https://127.0.0.1:{}/directory\"\nstate-dir = \"acme\"\n",
            directory.local_addr().unwrap().port()
        );
        let app = passthrough("app.example.test", 8443);
        let mut fixture = Fixture::new(&format!("{app}{acme}")).await;
        fixture.instance.start_acme_once();

        fixture.edit(&format!("{app}{}{acme}", acme_issued("new.example.test")));
        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Applied));
        let (mut dialed, _) = timeout(Duration::from_secs(5), directory.accept())
            .await
            .expect("the added runtime dials the ACME directory")
            .unwrap();
        let mut buffer = [0_u8; 4096];
        assert!(dialed.read(&mut buffer).await.unwrap() > 0, "a ClientHello");
        assert!(
            timeout(Duration::from_millis(200), dialed.read(&mut buffer))
                .await
                .is_err(),
            "the runtime waits on the directory"
        );

        fixture.edit(&format!("{app}{acme}"));
        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Applied));
        assert_eq!(fixture.instance.acme_manager_count(), 0);
        let closed = timeout(Duration::from_secs(2), async {
            loop {
                match dialed.read(&mut buffer).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
            }
        })
        .await;
        assert!(closed.is_ok(), "the removed runtime's task has ended");
        fixture.instance.stop_acme().await;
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

    #[tokio::test]
    async fn managed_reload_refuses_changed_identity_fingerprint_and_keeps_running_services() {
        let directory = tempfile::tempdir().unwrap();
        let key_path = directory.path().join("identity.key");
        let original_key = crate::IdentityKey::generate().unwrap();
        fs::write(&key_path, original_key.to_pem()).unwrap();
        let config_path = directory.path().join("config.toml");
        let managed_toml = |services: &str| {
            format!(
                r#"
control = "control.example.test"
identity-key = "identity.key"
{services}
"#
            )
        };
        fs::write(
            &config_path,
            managed_toml(&passthrough("app.example.test", 8443)),
        )
        .unwrap();
        let source = EndpointConfigSource::from_cli(
            Some(config_path.clone()),
            EndpointRuntimeArgs::default(),
        )
        .unwrap();
        let running = source.resolve().unwrap();
        let instance = EndpointInstancePrep::prepare(&running).await.unwrap();
        let mut reloader = instance.config_reloader(source, running);
        let shutdown = OrderlyShutdown::new(Duration::ZERO, Duration::ZERO);

        // Replace identity key on disk with a different key and add a new Service.
        let replacement_key = crate::IdentityKey::generate().unwrap();
        fs::write(&key_path, replacement_key.to_pem()).unwrap();
        fs::write(
            &config_path,
            managed_toml(&format!(
                "{}{}",
                passthrough("app.example.test", 8443),
                passthrough("new.example.test", 7443),
            )),
        )
        .unwrap();

        assert_eq!(
            reloader.reload(&shutdown).await,
            Some(ConfigReloadOutcome::Rejected)
        );
        let services = instance.live_services();
        assert!(
            services
                .load()
                .select(&crate::PublicHostname::try_from("new.example.test").unwrap())
                .is_none(),
            "rejected Managed reload must keep the running Services snapshot"
        );

        // Restoring the original key (same SPKI) lets reload succeed without restart.
        fs::write(&key_path, original_key.to_pem()).unwrap();
        assert_eq!(
            reloader.reload(&shutdown).await,
            Some(ConfigReloadOutcome::Applied)
        );
        assert!(
            services
                .load()
                .select(&crate::PublicHostname::try_from("new.example.test").unwrap())
                .is_some(),
            "restored same-SPKI key must allow Managed reload"
        );
    }

    #[tokio::test]
    async fn static_reload_permits_changed_identity_on_disk() {
        let mut fixture = Fixture::new(&passthrough("app.example.test", 8443)).await;
        let replacement_key = crate::IdentityKey::generate().unwrap();
        fs::write(
            fixture.directory.path().join("identity.key"),
            replacement_key.to_pem(),
        )
        .unwrap();
        fixture.edit(&format!(
            "{}{}",
            passthrough("app.example.test", 8443),
            passthrough("new.example.test", 7443),
        ));

        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Applied));
        assert_eq!(
            fixture.backend("new.example.test").as_deref(),
            Some("127.0.0.1:7443")
        );
    }

    #[tokio::test]
    async fn rejected_reload_logs_omit_peer_names_keys_service_names_and_addresses() {
        use std::io;
        use std::sync::{Arc, Mutex};

        use tracing::instrument::WithSubscriber as _;

        #[derive(Clone, Default)]
        struct Buffer(Arc<Mutex<Vec<u8>>>);

        struct Writer(Arc<Mutex<Vec<u8>>>);

        impl io::Write for Writer {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buffer {
            type Writer = Writer;

            fn make_writer(&'a self) -> Self::Writer {
                Writer(self.0.clone())
            }
        }

        const PEER_KEY: &str = "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md";
        const BAD_KEY: &str = "rw1notavalidkey";
        const PEER_NAME: &str = "secretbox";
        const BAD_NAME: &str = "SecretPeer";
        const SERVICE_NAME: &str = "vaultdb";
        const FORWARD_ADDR: &str = "10.77.88.99:2222";
        const BACKEND_ADDR: &str = "10.66.55.44:5432";

        let mut fixture = Fixture::new(&passthrough("app.example.test", 8443)).await;
        let cases = [
            // Malformed TOML near [peers]
            config_toml(&format!("[peers]\n{PEER_NAME} = \"{PEER_KEY}")),
            // Invalid peer name and key
            config_toml(&format!(
                "[peers]\n{BAD_NAME} = \"{PEER_KEY}\"\n{PEER_NAME} = \"{BAD_KEY}\"\n"
            )),
            // Unknown peer alias, duplicate peer Service name, bad backend, duplicate Forward listen
            config_toml(&format!(
                "[[service]]\nname = \"{SERVICE_NAME}\"\nallow-peers = [\"{PEER_NAME}\"]\nbackend = \"http://{BACKEND_ADDR}\"\n\
                 [[service]]\nname = \"{SERVICE_NAME}\"\nallow-peers = [\"{PEER_NAME}\"]\nbackend = \"tcp://{BACKEND_ADDR}\"\n\
                 [[forward]]\nlisten = \"tcp://{FORWARD_ADDR}\"\ntarget = \"{PEER_NAME}/{SERVICE_NAME}\"\n\
                 [[forward]]\nlisten = \"tcp://{FORWARD_ADDR}\"\ntarget = \"{PEER_NAME}/{SERVICE_NAME}\"\n"
            )),
        ];
        let forbidden = [
            PEER_KEY,
            BAD_KEY,
            PEER_NAME,
            BAD_NAME,
            SERVICE_NAME,
            FORWARD_ADDR,
            BACKEND_ADDR,
        ];

        for bad_config in cases {
            fixture.write(&bad_config);
            let buffer = Buffer::default();
            let subscriber = tracing_subscriber::fmt()
                .with_writer(buffer.clone())
                .with_ansi(false)
                .without_time()
                .with_target(false)
                .with_max_level(tracing::Level::WARN)
                .finish();
            let outcome = fixture.reload().with_subscriber(subscriber).await;
            assert_eq!(outcome, Some(ConfigReloadOutcome::Rejected));
            let logged = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
            assert!(
                logged.contains("endpoint config reload") && logged.contains("outcome=rejected"),
                "expected rejection log, got: {logged}"
            );
            for secret in forbidden {
                assert!(!logged.contains(secret), "leaked {secret:?} in: {logged}");
            }
        }
    }

    /// Offline Static and Managed fixtures exercising named Visitor-only Services, named
    /// Catch-all, duplicate and missing name rejections, idle startup, and removing the last
    /// Service at the public `EndpointConfigSource` / `EndpointInstancePrep` / reload seams.
    /// Does not dial live Relays or Control.
    #[tokio::test]
    async fn offline_static_and_managed_fixtures_enforce_named_services_and_idle_last_removal() {
        use std::io;
        use std::sync::{Arc, Mutex};
        use tracing::instrument::WithSubscriber as _;

        #[derive(Clone, Default)]
        struct Buffer(Arc<Mutex<Vec<u8>>>);
        struct Writer(Arc<Mutex<Vec<u8>>>);
        impl io::Write for Writer {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buffer {
            type Writer = Writer;
            fn make_writer(&'a self) -> Self::Writer {
                Writer(self.0.clone())
            }
        }

        let initial_services = format!("{}{CATCH_ALL}", passthrough("app.example.test", 8443));
        for is_managed in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            crate::init_identity_key(&directory.path().join("identity.key")).unwrap();
            let config_path = directory.path().join("config.toml");
            let render = |services: &str| {
                let root = if is_managed {
                    r#"control = "control.example.test""#
                } else {
                    r#"relays = ["tunnel.example.test"]"#
                };
                format!("{root}\nidentity-key = \"identity.key\"\n{services}\n")
            };

            // Idle startup is valid with a warning in both Static and Managed modes.
            fs::write(&config_path, render("")).unwrap();
            let idle_source = EndpointConfigSource::from_cli(
                Some(config_path.clone()),
                EndpointRuntimeArgs::default(),
            )
            .unwrap();
            let idle_config = idle_source.resolve().unwrap();
            assert_eq!(
                idle_config.peers.warnings,
                [crate::config::peers::IDLE_ENDPOINT_WARNING]
            );
            let _idle_instance = EndpointInstancePrep::prepare(&idle_config).await.unwrap();

            // Start with a Visitor-only named Service and a named Catch-all.
            fs::write(&config_path, render(&initial_services)).unwrap();
            let source = EndpointConfigSource::from_cli(
                Some(config_path.clone()),
                EndpointRuntimeArgs::default(),
            )
            .unwrap();
            let running = source.resolve().unwrap();
            assert_eq!(running.services.len(), 2);
            assert_eq!(running.services[0].name, "app");
            assert_eq!(running.services[1].name, "default");
            assert!(running.peers.services.is_empty());

            let instance = EndpointInstancePrep::prepare(&running).await.unwrap();
            let mut reloader = instance.config_reloader(source, running);
            let shutdown = OrderlyShutdown::new(Duration::ZERO, Duration::ZERO);
            let services = instance.live_services();
            let app = PublicHostname::try_from("app.example.test").unwrap();
            let other = PublicHostname::try_from("other.example.test").unwrap();
            assert_eq!(
                services
                    .load()
                    .select(&app)
                    .map(|s| s.backend_address.as_str()),
                Some("127.0.0.1:8443")
            );
            assert_eq!(
                services
                    .load()
                    .select(&other)
                    .map(|s| s.backend_address.as_str()),
                Some("127.0.0.1:6443")
            );

            // Duplicate name reload is rejected whole and leaves the active snapshot intact.
            fs::write(
                &config_path,
                render(&format!(
                    "{}{}",
                    passthrough("app.example.test", 9443),
                    CATCH_ALL.replace("default", "app")
                )),
            )
            .unwrap();
            assert_eq!(
                reloader.reload(&shutdown).await,
                Some(ConfigReloadOutcome::Rejected)
            );
            assert_eq!(
                services
                    .load()
                    .select(&app)
                    .map(|s| s.backend_address.as_str()),
                Some("127.0.0.1:8443")
            );

            // Missing name reload is rejected whole and leaves the active snapshot intact.
            fs::write(
                &config_path,
                render("[[service]]\nvisitor-hostnames = [\"app.example.test\"]\nbackend = \"tcp://127.0.0.1:9443\"\n"),
            )
            .unwrap();
            assert_eq!(
                reloader.reload(&shutdown).await,
                Some(ConfigReloadOutcome::Rejected)
            );
            assert_eq!(
                services
                    .load()
                    .select(&app)
                    .map(|s| s.backend_address.as_str()),
                Some("127.0.0.1:8443")
            );

            // Removing the last Service leaves LiveServices empty and emits the idle warning.
            fs::write(&config_path, render("")).unwrap();
            let buffer = Buffer::default();
            let subscriber = tracing_subscriber::fmt()
                .with_writer(buffer.clone())
                .with_ansi(false)
                .without_time()
                .with_target(false)
                .with_max_level(tracing::Level::WARN)
                .finish();
            assert_eq!(
                reloader.reload(&shutdown).with_subscriber(subscriber).await,
                Some(ConfigReloadOutcome::Applied)
            );
            assert!(services.load().select(&app).is_none());
            assert!(services.load().select(&other).is_none());
            let logged = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
            assert!(
                logged.contains(crate::config::peers::IDLE_ENDPOINT_WARNING),
                "expected idle warning on last removal, got: {logged}"
            );
        }
    }

    fn managed_inventory_names_of_exact_bytes(target_bytes: usize) -> Vec<String> {
        let mut names = Vec::new();
        let mut index = 0usize;
        loop {
            let current = crate::managed_session::hosted_service_inventory_max_encoded_bytes(
                names.iter().map(String::as_str),
            );
            let remaining = target_bytes - current;
            let overhead = if names.is_empty() { 2 } else { 3 };
            if remaining <= 63 + overhead {
                let len = remaining - overhead;
                let prefix = format!("z{index:04}-");
                names.push(format!("{prefix}{}", "a".repeat(len - prefix.len())));
                break;
            }
            let prefix = format!("s{index:04}-");
            names.push(format!("{prefix}{}", "a".repeat(63 - prefix.len())));
            index += 1;
        }
        assert_eq!(
            crate::managed_session::hosted_service_inventory_max_encoded_bytes(
                names.iter().map(String::as_str)
            ),
            target_bytes
        );
        names
    }

    #[tokio::test]
    async fn managed_service_inventory_enforces_64_kib_limit_and_notifies_only_on_name_changes() {
        use crate::managed_session::{MAX_HOSTED_SERVICE_INVENTORY_BYTES, RoleState as _};
        use std::fmt::Write as _;

        let dir = tempfile::tempdir().unwrap();
        let identity_key = dir.path().join("identity.key");
        crate::init_identity_key(&identity_key).unwrap();
        let config_path = dir.path().join("config.toml");

        let render = |services: &str| {
            format!(
                "control = \"control.example.test\"\nidentity-key = \"{}\"\n{services}",
                identity_key.display()
            )
        };
        let render_managed_names = |names: &[String]| {
            let mut body = String::new();
            for name in names {
                let _ = writeln!(
                    body,
                    "[[service]]\nname = \"{name}\"\nbackend = \"tcp://127.0.0.1:8443\"\nmanaged-hostnames = true\n"
                );
            }
            render(&body)
        };

        // 1. Exact 64 KiB managed inventory is accepted by EndpointInstancePrep, and
        //    64 KiB + 1 is rejected without truncation.
        let initial = render(
            "[[service]]\nname = \"alpha\"\nbackend = \"tcp://127.0.0.1:8443\"\nmanaged-hostnames = true\n",
        );
        fs::write(&config_path, &initial).unwrap();
        let base_config = EndpointConfigSource::from_cli(
            Some(config_path.clone()),
            EndpointRuntimeArgs::default(),
        )
        .unwrap()
        .resolve()
        .expect("initial managed config must pass startup config validation");

        let exact_names =
            managed_inventory_names_of_exact_bytes(MAX_HOSTED_SERVICE_INVENTORY_BYTES);
        let mut direct_exact = base_config.clone();
        direct_exact.managed_services = exact_names
            .iter()
            .map(|name| {
                (
                    name.clone(),
                    crate::ManagedServiceConfig {
                        backend_address: "127.0.0.1:8443".to_owned(),
                        tls_mode: crate::EndpointTlsMode::Passthrough,
                        certificate: None,
                    },
                )
            })
            .collect();
        let exact_instance = EndpointInstancePrep::prepare(&direct_exact)
            .await
            .expect("exact 64 KiB inventory must pass EndpointInstancePrep");
        assert_eq!(
            exact_instance.forwarding().relays.managed_services().len(),
            exact_names.len()
        );

        let oversized_names =
            managed_inventory_names_of_exact_bytes(MAX_HOSTED_SERVICE_INVENTORY_BYTES + 1);
        let mut direct_oversized = base_config.clone();
        direct_oversized.managed_services = oversized_names
            .iter()
            .map(|name| {
                (
                    name.clone(),
                    crate::ManagedServiceConfig {
                        backend_address: "127.0.0.1:8443".to_owned(),
                        tls_mode: crate::EndpointTlsMode::Passthrough,
                        certificate: None,
                    },
                )
            })
            .collect();
        let prep_err = EndpointInstancePrep::prepare(&direct_oversized)
            .await
            .err()
            .expect("64 KiB + 1 inventory must fail EndpointInstancePrep directly");
        assert!(
            prep_err
                .to_string()
                .contains("exceeds limit of 65536 bytes"),
            "unexpected error: {prep_err}"
        );

        // Startup config validation also enforces the 64 KiB cap alongside the Service count
        // limit when oversized inventory is written to config.toml.
        fs::write(&config_path, render_managed_names(&oversized_names)).unwrap();
        let err = EndpointConfigSource::from_cli(
            Some(config_path.clone()),
            EndpointRuntimeArgs::default(),
        )
        .unwrap()
        .resolve()
        .expect_err("64 KiB + 1 inventory must fail startup config validation");
        assert!(
            err.to_string().contains("exceeds limit of 65536 bytes"),
            "unexpected error: {err}"
        );

        // 2. Reloading a running Managed Endpoint: name changes notify RoleState::changed,
        //    backend-only or private-only changes do not, and an oversized reload is rejected
        //    without truncating or mutating prior accepted inventory.
        fs::write(&config_path, &initial).unwrap();
        let source = EndpointConfigSource::from_cli(
            Some(config_path.clone()),
            EndpointRuntimeArgs::default(),
        )
        .unwrap();
        let running = source.resolve().unwrap();
        let instance = EndpointInstancePrep::prepare(&running).await.unwrap();
        let relays = instance.forwarding().relays.clone();
        assert_eq!(relays.managed_services(), vec!["alpha".to_owned()]);
        // Consume the initial startup notification.
        relays.changed().await;

        let mut reloader = instance.config_reloader(source, running);
        let shutdown = OrderlyShutdown::new(Duration::ZERO, Duration::ZERO);

        // Backend-only change on opted-in Service + adding private-only Visitor Service:
        // applied, but opted-in name list is unchanged so RoleState::changed does NOT fire.
        let same_names = render(
            "[[service]]\nname = \"alpha\"\nbackend = \"tcp://127.0.0.1:9443\"\nmanaged-hostnames = true\n\
                 [[service]]\nname = \"priv\"\nvisitor-hostnames = [\"priv.example.test\"]\nbackend = \"tcp://127.0.0.1:9444\"\n",
        );
        fs::write(&config_path, &same_names).unwrap();
        assert_eq!(
            reloader.reload(&shutdown).await,
            Some(ConfigReloadOutcome::Applied)
        );
        assert_eq!(relays.managed_services(), vec!["alpha".to_owned()]);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), relays.changed())
                .await
                .is_err(),
            "changing only backend or private-only Service must not notify RoleState::changed"
        );

        // Adding a second opted-in Service notifies RoleState::changed with sorted names.
        let two_names = render(
            "[[service]]\nname = \"zebra\"\nbackend = \"tcp://127.0.0.1:9445\"\nmanaged-hostnames = true\n\
                 [[service]]\nname = \"alpha\"\nbackend = \"tcp://127.0.0.1:9443\"\nmanaged-hostnames = true\n",
        );
        fs::write(&config_path, &two_names).unwrap();

        // Publish synchronously on the inventory notification, before reload can run
        // another instruction. This models the earliest response from Control.
        struct Publish(crate::endpoint::LiveServices);
        impl std::task::Wake for Publish {
            fn wake(self: std::sync::Arc<Self>) {
                self.0.publish(crate::EndpointRouting::AssignmentOnly(vec![
                    crate::HostnameAssignment {
                        hostname: "app.example.test".parse().unwrap(),
                        service: "zebra".into(),
                        certificate_source: crate::CertificateSource::Supplied,
                    },
                ]));
            }
        }
        let live = instance.live_services();
        let waker = std::task::Waker::from(std::sync::Arc::new(Publish(live.clone())));
        let mut changed = relays.changed();
        assert!(
            changed
                .as_mut()
                .poll(&mut std::task::Context::from_waker(&waker))
                .is_pending()
        );
        assert_eq!(
            reloader.reload(&shutdown).await,
            Some(ConfigReloadOutcome::Applied)
        );
        tokio::time::timeout(Duration::from_millis(200), changed)
            .await
            .expect("opted-in name list change must notify RoleState::changed");
        assert!(
            live.resolve(
                &mut live.load_for_visitor(),
                &"app.example.test".parse().unwrap()
            )
            .is_some(),
            "the first publication after an opt-in report must route"
        );
        assert_eq!(
            relays.managed_services(),
            vec!["alpha".to_owned(), "zebra".to_owned()]
        );

        // Oversized reload is rejected whole and preserves prior accepted inventory.
        fs::write(&config_path, render_managed_names(&oversized_names)).unwrap();
        assert_eq!(
            reloader.reload(&shutdown).await,
            Some(ConfigReloadOutcome::Rejected)
        );
        assert_eq!(
            relays.managed_services(),
            vec!["alpha".to_owned(), "zebra".to_owned()]
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), relays.changed())
                .await
                .is_err(),
            "rejected reload must not notify RoleState::changed"
        );
    }

    #[tokio::test]
    async fn assigned_supplied_termination_validates_sans_rotates_and_preserves_last_valid_on_rejection()
     {
        let dir = tempfile::tempdir().unwrap();
        crate::init_identity_key(&dir.path().join("identity.key")).unwrap();
        let write_san_cert = |stem: &str, sans: &[&str]| {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let mut params = rcgen::CertificateParams::new(
                sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
            )
            .unwrap();
            params.is_ca = rcgen::IsCa::NoCa;
            let cert = params.self_signed(&key).unwrap();
            fs::write(dir.path().join(format!("{stem}.crt")), cert.pem()).unwrap();
            fs::write(dir.path().join(format!("{stem}.key")), key.serialize_pem()).unwrap();
        };
        write_san_cert("web", &["app.example.test"]);
        write_san_cert("wild", &["*.preview.example.test"]);
        write_san_cert("badwild", &["one.bad.example.test"]);

        let config = r#"
control = "control.example.test"
identity-key = "identity.key"
[[service]]
name = "web"
managed-hostnames = true
backend = "tcp://127.0.0.1:8080"
visitor-tls = "terminate"
cert-file = "web.crt"
key-file = "web.key"
[[service]]
name = "wild"
managed-hostnames = true
backend = "tcp://127.0.0.1:8081"
visitor-tls = "terminate"
cert-file = "wild.crt"
key-file = "wild.key"
[[service]]
name = "badwild"
managed-hostnames = true
backend = "tcp://127.0.0.1:8082"
visitor-tls = "terminate"
cert-file = "badwild.crt"
key-file = "badwild.key"
[[service]]
name = "pass"
managed-hostnames = true
backend = "tcp://127.0.0.1:8443"
"#;
        let config_path = dir.path().join("config.toml");
        fs::write(&config_path, config).unwrap();
        let source =
            EndpointConfigSource::from_cli(Some(config_path), EndpointRuntimeArgs::default())
                .unwrap();
        let running = source.resolve().unwrap();
        let instance = EndpointInstancePrep::prepare(&running).await.unwrap();
        let mut reloader = instance.config_reloader(source, running);
        let shutdown = OrderlyShutdown::new(Duration::ZERO, Duration::ZERO);
        let live = instance.live_services();

        live.publish(crate::EndpointRouting::AssignmentOnly(vec![
            crate::HostnameAssignment {
                hostname: "app.example.test".parse().unwrap(),
                service: "web".into(),
                certificate_source: crate::CertificateSource::Supplied,
            },
            crate::HostnameAssignment {
                hostname: "missing.example.test".parse().unwrap(),
                service: "web".into(),
                certificate_source: crate::CertificateSource::Supplied,
            },
            crate::HostnameAssignment {
                hostname: "*.preview.example.test".parse().unwrap(),
                service: "wild".into(),
                certificate_source: crate::CertificateSource::Supplied,
            },
            crate::HostnameAssignment {
                hostname: "*.bad.example.test".parse().unwrap(),
                service: "badwild".into(),
                certificate_source: crate::CertificateSource::Supplied,
            },
            crate::HostnameAssignment {
                hostname: "pass.example.test".parse().unwrap(),
                service: "pass".into(),
                certificate_source: crate::CertificateSource::Supplied,
            },
            crate::HostnameAssignment {
                hostname: "acme.example.test".parse().unwrap(),
                service: "web".into(),
                certificate_source: crate::CertificateSource::Acme,
            },
            crate::HostnameAssignment {
                hostname: "prov.example.test".parse().unwrap(),
                service: "web".into(),
                certificate_source: crate::CertificateSource::Provider {
                    wildcard: "*.example.test".parse().unwrap(),
                },
            },
        ]));

        let resolve_tls = |host: &str| {
            let mut accepted = live.load_for_visitor();
            match live.resolve(&mut accepted, &PublicHostname::try_from(host).unwrap()) {
                Some(super::super::service::VisitorRoute::Terminate { tls_config, .. }) => {
                    tls_config
                }
                _ => None,
            }
        };

        let app_v1 = resolve_tls("app.example.test").expect("exact supplied must terminate");
        let wild_v1 =
            resolve_tls("one.preview.example.test").expect("wildcard supplied must terminate");
        assert!(
            matches!(
                live.resolve(
                    &mut live.load_for_visitor(),
                    &PublicHostname::try_from("pass.example.test").unwrap()
                ),
                Some(super::super::service::VisitorRoute::Passthrough { .. })
            ),
            "passthrough managed service must stay passthrough"
        );
        for rejected in [
            "missing.example.test",
            "one.bad.example.test",
            "acme.example.test",
            "prov.example.test",
        ] {
            assert!(
                live.resolve(
                    &mut live.load_for_visitor(),
                    &PublicHostname::try_from(rejected).unwrap()
                )
                .is_none(),
                "{rejected} must not resolve"
            );
        }

        // Valid in-place rotation replaces the TLS config for app.example.test.
        write_san_cert("web", &["app.example.test"]);
        assert_eq!(
            reloader.reload(&shutdown).await,
            Some(ConfigReloadOutcome::Applied)
        );
        let app_v2 = resolve_tls("app.example.test").expect("rotated exact must terminate");
        assert!(!Arc::ptr_eq(&app_v1, &app_v2));
        assert_eq!(
            reloader.reload(&shutdown).await,
            Some(ConfigReloadOutcome::Unchanged)
        );

        // SAN-mismatched replacement is rejected and preserves the last valid certificate (app_v2).
        write_san_cert("web", &["wrong.example.test"]);
        assert_eq!(
            reloader.reload(&shutdown).await,
            Some(ConfigReloadOutcome::Rejected)
        );
        let app_after_reject =
            resolve_tls("app.example.test").expect("last valid cert must survive rejection");
        assert!(Arc::ptr_eq(&app_v2, &app_after_reject));
        let wild_after_reject =
            resolve_tls("one.preview.example.test").expect("unaffected wildcard must survive");
        assert!(Arc::ptr_eq(&wild_v1, &wild_after_reject));
    }
}
