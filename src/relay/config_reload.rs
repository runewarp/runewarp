//! Static Relay config reload: build a candidate from the pinned config source off the async
//! worker, then apply its `[[tunnel]]` list through the shared Authorization commit and swap in
//! its manual certificate.

use std::sync::Arc;

use tokio::sync::oneshot;

use super::tunnel_router::{StaticAuthorizationChange, TunnelRouter};
use crate::metrics::RelayMetrics;
use crate::tls_material::SwappableCertificate;
use crate::{
    ConfigReloadOutcome, ConfigReloadRequests, OrderlyShutdown, RelayConfig, RelayConfigSource,
    runtime_log,
};

/// Applies reload requests to one Relay runtime.
pub(crate) struct RelayConfigReloader {
    router: TunnelRouter,
    metrics: RelayMetrics,
    /// A Managed Relay takes authorization from Control and ignores reloads.
    managed: bool,
    source: RelayConfigSource,
    running: RelayConfig,
    /// The manual certificate new Tunnel handshakes get; `None` under `[acme]`.
    certificate: Option<Arc<SwappableCertificate>>,
}

impl RelayConfigReloader {
    pub(crate) fn new(
        router: TunnelRouter,
        metrics: RelayMetrics,
        managed: bool,
        source: RelayConfigSource,
        running: RelayConfig,
        certificate: Option<Arc<SwappableCertificate>>,
    ) -> Self {
        Self {
            router,
            metrics,
            managed,
            source,
            running,
            certificate,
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
        if self.managed {
            runtime_log::relay_config_reload_ignored();
            return Some(self.count(ConfigReloadOutcome::Ignored));
        }
        let source = self.source.clone();
        let running = self.running.clone();
        let candidate =
            match tokio::task::spawn_blocking(move || source.reload_candidate(&running)).await {
                Ok(candidate) => candidate,
                Err(error) => {
                    runtime_log::relay_config_reload_rejected(&format!(
                        "config reload task failed: {error}"
                    ));
                    return Some(self.count(ConfigReloadOutcome::Rejected));
                }
            };
        // Shutdown may have started while the file was read: commit nothing new.
        if shutdown.mode().is_some() {
            return None;
        }
        let candidate = match candidate {
            Ok(candidate) => candidate,
            Err(rejection) => {
                runtime_log::relay_config_reload_rejected(&rejection.to_string());
                return Some(self.count(ConfigReloadOutcome::Rejected));
            }
        };
        let certificate = match (&self.certificate, candidate.certificate) {
            (Some(serving), Some(next)) => {
                let current = serving.current();
                (!current.same_chain(&next)).then_some((serving, current, next))
            }
            _ => None,
        };
        let candidate = candidate.config;
        let change = match self
            .router
            .replace_static_authorization(&candidate.hostname, &candidate.tunnels)
            .await
        {
            Ok(change) => change,
            Err(error) => {
                runtime_log::relay_config_reload_rejected(&error.to_string());
                return Some(self.count(ConfigReloadOutcome::Rejected));
            }
        };
        // Authorization committed, so the certificate swap completes the reload: it cannot fail.
        let certificate = certificate.map(|(serving, current, next)| {
            if let Some(expires_at) = next.expires_at() {
                self.metrics.set_certificate_expiry(expires_at);
            }
            let fingerprints = runtime_log::CertificateFingerprintChange {
                previous: current.fingerprint().to_owned(),
                next: next.fingerprint().to_owned(),
            };
            serving.replace(next);
            fingerprints
        });
        self.running = candidate;
        let summary = match change {
            StaticAuthorizationChange::Unchanged => Default::default(),
            StaticAuthorizationChange::Applied(summary) => summary,
        };
        let outcome =
            if matches!(change, StaticAuthorizationChange::Unchanged) && certificate.is_none() {
                runtime_log::relay_config_reload_unchanged();
                ConfigReloadOutcome::Unchanged
            } else {
                runtime_log::relay_config_reload_applied(&runtime_log::RelayConfigReloadChanges {
                    identities_added: summary.identities_added,
                    identities_removed: summary.identities_removed,
                    hostname_patterns_added: summary.hostname_patterns_added,
                    hostname_patterns_removed: summary.hostname_patterns_removed,
                    connections_closed: summary.connections_closed,
                    streams_reset: summary.streams_reset,
                    certificate,
                });
                ConfigReloadOutcome::Applied
            };
        Some(self.count(outcome))
    }

    fn count(&self, outcome: ConfigReloadOutcome) -> ConfigReloadOutcome {
        self.metrics.config_reload(outcome);
        outcome
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::time::Duration;

    use super::RelayConfigReloader;
    use crate::metrics::RelayMetrics;
    use crate::metrics::test_support::sample;
    use crate::relay::http_redirect::HostnameRedirect;
    use crate::relay::tunnel_router::TunnelRouter;
    use crate::tls_material::{LeafTlsMaterial, SwappableCertificate};
    use crate::{
        ConfigReloadOutcome, OrderlyShutdown, PublicHostname, RelayConfigSource, RelayHostname,
        RelayRuntimeArgs, generate_self_signed_relay_certificate,
    };

    const IDENTITY: &str = "rwid_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn relay_toml(hostnames: &str) -> String {
        format!(
            r#"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"
visitor-listeners = ["127.0.0.1:0"]
tunnel-listeners = ["127.0.0.1:0"]
http-redirect-listeners = ["127.0.0.1:0"]

[[tunnel]]
hostnames = [{hostnames}]
authorized-identities = ["{IDENTITY}"]
"#
        )
    }

    struct Fixture {
        directory: tempfile::TempDir,
        router: TunnelRouter,
        metrics: RelayMetrics,
        reloader: RelayConfigReloader,
        shutdown: OrderlyShutdown,
        certificate: Arc<SwappableCertificate>,
    }

    impl Fixture {
        fn new(managed: bool) -> Self {
            let directory = tempfile::tempdir().unwrap();
            generate_self_signed_relay_certificate(
                &directory.path().join("relay.crt"),
                &directory.path().join("relay.key"),
                &RelayHostname::try_from("tunnel.example.test").unwrap(),
            )
            .unwrap();
            let path = directory.path().join("relay.toml");
            fs::write(&path, relay_toml(r#""app.example.test""#)).unwrap();
            let source =
                RelayConfigSource::from_cli(Some(path), RelayRuntimeArgs::default()).unwrap();
            let running = source.resolve().unwrap();
            let router = TunnelRouter::configured(&running.hostname, &running.tunnels).unwrap();
            let metrics = RelayMetrics::for_test();
            let certificate = SwappableCertificate::new(
                LeafTlsMaterial::load(
                    &directory.path().join("relay.crt"),
                    &directory.path().join("relay.key"),
                    &["tunnel.example.test"],
                )
                .unwrap(),
            );
            let reloader = RelayConfigReloader::new(
                router.clone(),
                metrics.clone(),
                managed,
                source,
                running,
                Some(certificate.clone()),
            );
            Self {
                directory,
                router,
                metrics,
                reloader,
                shutdown: OrderlyShutdown::new(Duration::ZERO, Duration::ZERO),
                certificate,
            }
        }

        /// Replace `relay.crt`/`relay.key` with a fresh pair for `hostname`.
        fn rotate_certificate(&self, hostname: &str) {
            let staged = tempfile::tempdir().unwrap();
            let (cert, key) = (staged.path().join("c"), staged.path().join("k"));
            generate_self_signed_relay_certificate(
                &cert,
                &key,
                &RelayHostname::try_from(hostname).unwrap(),
            )
            .unwrap();
            fs::copy(cert, self.directory.path().join("relay.crt")).unwrap();
            fs::copy(key, self.directory.path().join("relay.key")).unwrap();
        }

        fn serving_fingerprint(&self) -> String {
            self.certificate.current().fingerprint().to_owned()
        }

        fn edit(&self, relay_toml: &str) {
            fs::write(self.directory.path().join("relay.toml"), relay_toml).unwrap();
        }

        async fn reload(&mut self) -> Option<ConfigReloadOutcome> {
            self.reloader.reload(&self.shutdown).await
        }

        fn routes(&self, name: &str) -> bool {
            self.router.http_redirect_for_public_hostname(
                &PublicHostname::try_from(name).unwrap(),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            ) != HostnameRedirect::Unknown
        }

        fn reloads(&self, outcome: &str) -> f64 {
            sample(
                &self.metrics.render(),
                &format!(r#"runewarp_relay_config_reloads_total{{outcome="{outcome}"}}"#),
            )
            .unwrap_or_else(|| panic!("{outcome} series is always exported"))
        }
    }

    #[tokio::test]
    async fn a_tunnel_edit_is_applied_and_counted() {
        let mut fixture = Fixture::new(false);
        fixture.edit(&relay_toml(r#""app.example.test", "new.example.test""#));

        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Applied));
        assert!(fixture.routes("new.example.test"));
        assert_eq!(fixture.reloads("applied"), 1.0);

        // The applied candidate is the new running config.
        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Unchanged));
        assert_eq!(fixture.reloads("unchanged"), 1.0);
    }

    #[tokio::test]
    async fn an_invalid_edit_is_rejected_and_the_old_config_keeps_serving() {
        let mut fixture = Fixture::new(false);
        fixture.edit(&relay_toml(r#""new.example.test"#));

        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Rejected));
        assert!(fixture.routes("app.example.test"));
        assert_eq!(fixture.reloads("rejected"), 1.0);

        // A restart-only change is rejected whole, with the Tunnel edit beside it.
        fixture.edit(&relay_toml(r#""new.example.test""#).replace(
            r#"hostname = "tunnel.example.test""#,
            r#"hostname = "relay.example.test""#,
        ));
        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Rejected));
        assert!(!fixture.routes("new.example.test"));
        assert_eq!(fixture.reloads("rejected"), 2.0);
    }

    #[tokio::test]
    async fn a_rotated_certificate_is_swapped_in_and_counted() {
        let mut fixture = Fixture::new(false);
        let before = fixture.serving_fingerprint();
        fixture.rotate_certificate("tunnel.example.test");

        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Applied));
        assert_ne!(fixture.serving_fingerprint(), before);
        assert_eq!(fixture.reloads("applied"), 1.0);

        // Nothing changed since, including the certificate contents.
        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Unchanged));
    }

    #[tokio::test]
    async fn a_bad_certificate_rejects_the_tunnel_edit_beside_it() {
        let mut fixture = Fixture::new(false);
        let before = fixture.serving_fingerprint();
        fixture.rotate_certificate("other.example.test");
        fixture.edit(&relay_toml(r#""app.example.test", "new.example.test""#));

        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Rejected));
        assert_eq!(fixture.serving_fingerprint(), before);
        assert!(!fixture.routes("new.example.test"));

        // Once the certificate is fixed, both apply together.
        fixture.rotate_certificate("tunnel.example.test");
        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Applied));
        assert_ne!(fixture.serving_fingerprint(), before);
        assert!(fixture.routes("new.example.test"));
    }

    #[tokio::test]
    async fn a_managed_relay_ignores_reloads() {
        let mut fixture = Fixture::new(true);
        fixture.edit(&relay_toml(r#""new.example.test""#));

        assert_eq!(fixture.reload().await, Some(ConfigReloadOutcome::Ignored));
        assert!(!fixture.routes("new.example.test"));
        assert_eq!(fixture.reloads("ignored"), 1.0);
    }

    #[tokio::test]
    async fn a_reload_after_shutdown_starts_is_discarded() {
        let mut fixture = Fixture::new(false);
        fixture.edit(&relay_toml(r#""new.example.test""#));
        let _ = fixture.shutdown.begin_graceful();

        assert_eq!(fixture.reload().await, None);
        assert!(!fixture.routes("new.example.test"));
        for outcome in ConfigReloadOutcome::ALL {
            assert_eq!(fixture.reloads(outcome.as_str()), 0.0);
        }
    }
}
