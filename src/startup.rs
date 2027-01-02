use crate::RelayRuntimeGeneration;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use tokio::net::lookup_host;

use crate::acme::ManagedAcmeRuntime;
use crate::hostname::PublicHostnameMap;
use crate::relay_certificate::{RelayAcmeOptions, RelayCertificateController};
use crate::runtime_log::{self, AcmeEvent, AcmeRole};
use crate::tls_material::{
    LeafTlsMaterial, SwappableCertificate, TlsMaterialError, load_certificate_chain,
};
use crate::{
    Endpoint, EndpointAcmeConfig, EndpointConfig, EndpointConnectError, EndpointIdentity,
    EndpointIdentityAdmission, EndpointTlsMode, PublicHostname, PublicHostnamePattern,
    QuicConfigError, Relay, RelayAddress, RelayAuthorization, RelayBindConfig,
    RelayCertificateConfig, RelayConfig, ServiceConfig,
    endpoint::{
        AcmeTlsConfigs, AssignedAcmeContext, EndpointAcmeRuntimes, LiveServices,
        LocalCertificateStatus, ServicesSnapshot, TerminationTlsConfigs,
        acme_directory_client_config, load_service_certificate, prepare_acme_hostnames,
        validate_services,
    },
    make_endpoint_tunnel_h3_config, make_relay_tunnel_h3_config_with_resolver,
    shutdown::{OrderlyShutdown, ShutdownMode},
};

pub struct PreparedRelay {
    relay: Relay,
    graceful_shutdown_duration: std::time::Duration,
    trusted_endpoint_identities: Vec<EndpointIdentity>,
    acme_runtime: Option<RelayCertificateController>,
    /// The reloadable manual certificate; `None` under `[acme]`.
    manual_certificate: Option<Arc<SwappableCertificate>>,
    managed: bool,
}

impl PreparedRelay {
    pub async fn bind(
        config: &RelayConfig,
        visitor_bind_addr: SocketAddr,
        tunnel_connection_bind_addr: SocketAddr,
    ) -> Result<Self, RelayStartupError> {
        Self::bind_listeners(
            config,
            vec![visitor_bind_addr],
            vec![tunnel_connection_bind_addr],
        )
        .await
    }

    /// Prepare all listeners as one Relay runtime with shared admission and shutdown.
    pub async fn bind_listeners(
        config: &RelayConfig,
        visitor_bind_addrs: Vec<SocketAddr>,
        tunnel_bind_addrs: Vec<SocketAddr>,
    ) -> Result<Self, RelayStartupError> {
        Self::bind_with_acme_options(
            config,
            visitor_bind_addrs,
            tunnel_bind_addrs,
            None,
            RelayRuntimeGeneration::generate(),
        )
        .await
    }

    /// Bind the actual Relay listeners with caller-owned certificate and route policy, as
    /// Relay runtime `generation`. Mint a fresh generation for every start, and pass the same
    /// value to trace export so `service.instance.id` matches.
    pub async fn bind_listeners_with_acme(
        config: &RelayConfig,
        visitor_bind_addrs: Vec<SocketAddr>,
        tunnel_bind_addrs: Vec<SocketAddr>,
        options: RelayAcmeOptions,
        generation: RelayRuntimeGeneration,
    ) -> Result<Self, RelayStartupError> {
        Self::bind_with_acme_options(
            config,
            visitor_bind_addrs,
            tunnel_bind_addrs,
            Some(options),
            generation,
        )
        .await
    }

    /// Bind using the listeners prepared on `config`, preserving implicit-default provenance
    /// so an implicit default IPv6 entry can be skipped on an IPv4-only host.
    pub(crate) async fn bind_configured_with_acme_options(
        config: &RelayConfig,
        acme_options: Option<RelayAcmeOptions>,
        generation: RelayRuntimeGeneration,
    ) -> Result<Self, RelayStartupError> {
        let visitor_targets = configured_listener_targets(
            &config.visitor_bind_addresses,
            &config.visitor_listener_targets,
        );
        let tunnel_targets = configured_listener_targets(
            &config.tunnel_connection_bind_addresses,
            &config.tunnel_listener_targets,
        );
        Self::bind_targets_with_acme_options(
            config,
            visitor_targets,
            tunnel_targets,
            acme_options,
            generation,
        )
        .await
    }

    /// Bind as Relay runtime `generation`. Caller-supplied addresses are always treated as explicit.
    pub(crate) async fn bind_with_acme_options(
        config: &RelayConfig,
        visitor_bind_addrs: Vec<SocketAddr>,
        tunnel_bind_addrs: Vec<SocketAddr>,
        acme_options: Option<RelayAcmeOptions>,
        generation: RelayRuntimeGeneration,
    ) -> Result<Self, RelayStartupError> {
        let visitor_targets = visitor_bind_addrs
            .into_iter()
            .map(crate::listener_socket::ListenerBindTarget::explicit)
            .collect();
        let tunnel_targets = tunnel_bind_addrs
            .into_iter()
            .map(crate::listener_socket::ListenerBindTarget::explicit)
            .collect();
        Self::bind_targets_with_acme_options(
            config,
            visitor_targets,
            tunnel_targets,
            acme_options,
            generation,
        )
        .await
    }

    async fn bind_targets_with_acme_options(
        config: &RelayConfig,
        visitor_targets: Vec<crate::listener_socket::ListenerBindTarget>,
        tunnel_targets: Vec<crate::listener_socket::ListenerBindTarget>,
        acme_options: Option<RelayAcmeOptions>,
        generation: RelayRuntimeGeneration,
    ) -> Result<Self, RelayStartupError> {
        let visitor_bind_addrs: Vec<SocketAddr> =
            visitor_targets.iter().map(|t| t.address).collect();
        let tunnel_bind_addrs: Vec<SocketAddr> = tunnel_targets.iter().map(|t| t.address).collect();
        if acme_options.is_some()
            && !matches!(config.certificate, RelayCertificateConfig::Acme { .. })
        {
            return Err(RelayStartupError::Bind(io::Error::other(
                "ACME controller requires Relay ACME configuration",
            )));
        }
        crate::config::validate_bind_addresses("visitor-listeners", &visitor_bind_addrs)
            .and_then(|()| {
                crate::config::validate_bind_addresses("tunnel-listeners", &tunnel_bind_addrs)
            })
            .map_err(|message| {
                RelayStartupError::Bind(io::Error::new(io::ErrorKind::InvalidInput, message))
            })?;
        if acme_options
            .as_ref()
            .is_none_or(|options| options.request_ownership_on_start)
        {
            prepare_default_relay_acme_state_dir(config)?;
        }
        let authorization = match config.admission {
            crate::RelayAdmission::Static => RelayAuthorization::from_static_policies(
                &config.hostname,
                &config.tunnel_policies(),
            )
            .map_err(RelayStartupError::Bind)?,
            crate::RelayAdmission::Managed => RelayAuthorization::empty_managed(),
        };
        let endpoint_admission: Arc<dyn EndpointIdentityAdmission> =
            Arc::new(authorization.clone());
        let trusted_endpoint_identities = authorization.trusted_endpoint_identities();
        let transport_keys = crate::RelayTransportKeys::load_or_create(&config.transport_key_file)
            .map_err(RelayStartupError::TransportKeys)?;
        crate::private_permissions::warn_if_loose(
            "relay",
            crate::private_permissions::PrivatePath::RelayTransportKey,
            &config.transport_key_file,
        );
        let mut manual_certificate = None;
        let (quic_server_config, acme_runtime) = match &config.certificate {
            RelayCertificateConfig::Manual {
                cert_file,
                key_file,
            } => {
                // Config validation already matched the leaf to the Relay hostname.
                let material = LeafTlsMaterial::load(cert_file, key_file, &[] as &[&str])?;
                crate::private_permissions::warn_if_loose(
                    "relay",
                    crate::private_permissions::PrivatePath::TlsPrivateKey,
                    key_file,
                );
                let certificate = SwappableCertificate::new(material);
                let quic_server_config = make_relay_tunnel_h3_config_with_resolver(
                    certificate.clone(),
                    endpoint_admission,
                )
                .map_err(RelayStartupError::QuicConfig)?;
                manual_certificate = Some(certificate);
                (quic_server_config, None)
            }
            RelayCertificateConfig::Acme {
                email,
                state_directory,
                ..
            } => {
                for visitor_bind_addr in visitor_bind_addrs.iter().copied().filter(|address| {
                    should_warn_relay_acme_non_standard_visitor_port(config, *address)
                }) {
                    runtime_log::acme(
                        AcmeRole::Relay {
                            relay_hostname: config.hostname.as_str(),
                        },
                        AcmeEvent::NonStandardVisitorBind {
                            bind_address: visitor_bind_addr,
                        },
                    );
                }
                let options = match acme_options {
                    Some(options) => options,
                    None => {
                        RelayAcmeOptions::from_config(config).map_err(RelayStartupError::Bind)?
                    }
                };
                if options.validation.hostname() != &config.hostname {
                    return Err(RelayStartupError::Bind(io::Error::other(
                        "certificate policy hostname does not match Relay hostname",
                    )));
                }
                let controller = RelayCertificateController::new(
                    state_directory.clone(),
                    email.clone(),
                    options,
                )
                .map_err(RelayStartupError::Bind)?;
                let quic_server_config = make_relay_tunnel_h3_config_with_resolver(
                    controller.serving_resolver(),
                    endpoint_admission,
                )
                .map_err(RelayStartupError::QuicConfig)?;
                (quic_server_config, Some(controller))
            }
        };
        let relay = Relay::bind_with_listener_targets(
            RelayBindConfig {
                visitor_bind_addrs,
                tunnel_connection_bind_addrs: tunnel_bind_addrs,
                readiness_bind_addrs: config.readiness_bind_addresses.clone(),
                metrics_bind_addrs: config.metrics_bind_addresses.clone(),
                relay_hostname: config.hostname.clone(),
                authorization,
                visitor_tls_config: acme_runtime
                    .as_ref()
                    .map(RelayCertificateController::challenge_config),
                quic_server_config,
                transport_keys,
                admission: config.admission,
            },
            visitor_targets,
            tunnel_targets,
            config.visitor_proxy_protocol,
            config.visitor_proxy_trusted_networks.clone(),
            acme_runtime.clone(),
            generation,
            (!config.http_redirect_bind_addresses.is_empty()).then(|| {
                crate::relay::HttpRedirectSettings {
                    bind_addrs: config.http_redirect_bind_addresses.clone(),
                    https_port: config.http_redirect_https_port,
                }
            }),
        )
        .await
        .map_err(RelayStartupError::Bind)?;
        if let Some(expires_at) = manual_certificate
            .as_ref()
            .and_then(|certificate| certificate.current().expires_at())
        {
            relay.metrics().set_certificate_expiry(expires_at);
        }

        Ok(Self {
            relay,
            graceful_shutdown_duration: config.graceful_shutdown_duration,
            trusted_endpoint_identities,
            acme_runtime,
            manual_certificate,
            managed: config.admission == crate::RelayAdmission::Managed,
        })
    }

    pub fn visitor_addr(&self) -> io::Result<SocketAddr> {
        self.relay.visitor_addr()
    }

    pub fn tunnel_addr(&self) -> io::Result<SocketAddr> {
        self.relay.tunnel_addr()
    }

    pub fn visitor_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.relay.visitor_addrs()
    }

    pub fn tunnel_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.relay.tunnel_addrs()
    }

    pub fn readiness_addr(&self) -> Option<SocketAddr> {
        self.relay.readiness_addr()
    }

    pub fn readiness_addrs(&self) -> Vec<SocketAddr> {
        self.relay.readiness_addrs()
    }

    /// Bound `http-redirect-listeners` addresses; empty when redirects are off.
    pub fn http_redirect_addrs(&self) -> Vec<SocketAddr> {
        self.relay.http_redirect_addrs()
    }

    /// First bound metrics scrape address, if any `metrics-listeners` entry bound.
    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.relay.metrics_addr()
    }

    /// All bound metrics scrape addresses for `metrics-listeners`.
    pub fn metrics_addrs(&self) -> Vec<SocketAddr> {
        self.relay.metrics_addrs()
    }

    pub(crate) fn metrics(&self) -> crate::metrics::RelayMetrics {
        self.relay.metrics()
    }

    pub(crate) fn take_metrics_endpoints(&mut self) -> Vec<crate::metrics::MetricsListener> {
        self.relay.take_metrics_endpoints()
    }

    pub fn trusted_endpoint_identities(&self) -> &[EndpointIdentity] {
        &self.trusted_endpoint_identities
    }

    pub fn certificate_controller(&self) -> Option<RelayCertificateController> {
        self.acme_runtime.clone()
    }

    /// Managed-session Relay authorization adapter shared with the bound runtime.
    ///
    /// Returns `None` for static Relays.
    pub fn authorization_adapter(&self) -> Option<crate::RelayAuthorizationAdapter> {
        self.managed.then(|| self.relay.authorization_adapter())
    }

    pub(crate) fn config_reloader(
        &self,
        source: crate::RelayConfigSource,
        running: RelayConfig,
    ) -> crate::relay::RelayConfigReloader {
        self.relay.config_reloader(
            self.managed,
            source,
            running,
            self.manual_certificate.clone(),
        )
    }

    pub async fn run(self) -> io::Result<()> {
        let shutdown = OrderlyShutdown::new(
            self.graceful_shutdown_duration,
            crate::relay::QUIC_CLOSE_FLUSH_DURATION,
        );
        self.run_with_shutdown(&shutdown).await
    }

    pub async fn run_until_shutdown<Shutdown>(self, shutdown_signal: Shutdown) -> io::Result<()>
    where
        Shutdown: Future<Output = ShutdownMode> + Send + 'static,
    {
        let shutdown = OrderlyShutdown::new(
            self.graceful_shutdown_duration,
            crate::relay::QUIC_CLOSE_FLUSH_DURATION,
        );
        let runtime = self.run_with_shutdown(&shutdown);
        tokio::pin!(runtime);
        tokio::pin!(shutdown_signal);
        tokio::select! {
            result = &mut runtime => result,
            mode = &mut shutdown_signal => {
                match mode {
                    ShutdownMode::Graceful => { let _ = shutdown.begin_graceful(); }
                    ShutdownMode::Fast => { let _ = shutdown.begin_fast(); }
                }
                runtime.await
            }
        }
    }

    pub async fn run_with_shutdown(self, shutdown: &OrderlyShutdown) -> io::Result<()> {
        let Self {
            relay,
            acme_runtime,
            ..
        } = self;
        if let Some(acme_runtime) = acme_runtime {
            coordinate_relay_acme(
                relay.run_with_shutdown(shutdown),
                acme_runtime.run(),
                shutdown,
            )
            .await
        } else {
            relay.run_with_shutdown(shutdown).await
        }
    }
}

async fn coordinate_relay_acme<RelayFuture, AcmeFuture, AcmeOutput>(
    relay: RelayFuture,
    acme: AcmeFuture,
    shutdown: &OrderlyShutdown,
) -> io::Result<()>
where
    RelayFuture: Future<Output = io::Result<()>>,
    AcmeFuture: Future<Output = io::Result<AcmeOutput>>,
{
    tokio::pin!(relay);
    tokio::pin!(acme);
    tokio::select! {
        result = &mut relay => result,
        result = &mut acme => {
            let error = result.err().unwrap_or_else(|| {
                io::Error::other("ACME certificate manager stopped unexpectedly")
            });
            let _ = shutdown.begin_fast();
            let _ = relay.await;
            Err(error)
        }
    }
}

/// Endpoint-instance preparation shared across independent Tunnel-connection workers.
///
/// Owns the live Services snapshot (validated Services and their Terminate-mode TLS configs)
/// and Endpoint ACME managers for the process lifetime. Address workers reload trust and
/// identity material on each Tunnel connection attempt but share this state instead of
/// rebuilding it; a config reload replaces the Services snapshot for all of them at once.
pub struct EndpointInstancePrep {
    process_identity: EndpointIdentity,
    services: LiveServices,
    /// What a config reload rebuilds the Services snapshot from.
    service_tls: ServiceTlsSources,
    stream_budget: Arc<crate::endpoint::EndpointStreamBudget>,
    acme: EndpointAcmeRuntimes,
    /// Pins, Forwards, peer Services and the Relays this process calls and hosts peers through.
    peering: crate::endpoint::forwarding::Peering,
    /// Bound once at startup: a reload never changes where Forwards listen.
    _forwards: crate::endpoint::peer::Forwards,
}

impl EndpointInstancePrep {
    /// Validates Services and builds Terminate-mode TLS / Endpoint ACME state once.
    pub async fn prepare(config: &EndpointConfig) -> Result<Arc<Self>, EndpointStartupError> {
        let effective = crate::fd_capacity::endpoint(config);
        crate::runtime_log::endpoint_visitor_capacity(config.max_visitor_streams, effective);
        Self::prepare_with_stream_limits(
            config,
            crate::endpoint::EndpointStreamLimits {
                max_stream_handlers: effective,
                ..crate::endpoint::EndpointStreamLimits::default()
            },
        )
        .await
    }

    pub(crate) async fn prepare_with_stream_limits(
        config: &EndpointConfig,
        stream_limits: crate::endpoint::EndpointStreamLimits,
    ) -> Result<Arc<Self>, EndpointStartupError> {
        let services = validate_services(&config.services)
            .map_err(|error| EndpointStartupError::InvalidSettings(error.to_string()))?;
        crate::managed_session::validate_hosted_service_inventory(
            config.managed_services.keys().map(String::as_str),
        )
        .map_err(|error| EndpointStartupError::InvalidSettings(error.to_string()))?;
        prepare_endpoint_acme_state_dir(config)?;

        let LoadedTerminationTls {
            configs,
            sources,
            acme_runtimes,
            assigned_acme,
        } = load_termination_tls_configs(config)
            .await
            .map_err(EndpointStartupError::InvalidSettings)?;
        let expected_identity = config
            .control
            .as_ref()
            .and_then(|control| control.expected_identity.as_ref());
        let (chain, key, process_identity) =
            load_endpoint_identity_material_with_expected(&config.identity_key, expected_identity)?;
        let credentials = crate::endpoint::peer::Credentials { chain, key };
        let metrics = crate::metrics::EndpointMetrics::new(
            config.admission == crate::EndpointAdmission::Managed,
        );
        let peering = crate::endpoint::forwarding::Peering::start(
            config,
            credentials,
            stream_limits.max_stream_handlers,
            metrics.peer_counters(),
        )
        .map_err(|error| EndpointStartupError::InvalidSettings(error.to_string()))?;
        let forwards = peering
            .bind(&config.peers.forwards)
            .map_err(EndpointStartupError::ForwardBind)?;
        Ok(Arc::new(Self {
            process_identity,
            peering,
            _forwards: forwards,
            services: LiveServices::with_routing_and_acme(
                ServicesSnapshot::new(services, configs),
                &crate::endpoint::managed_service_runtimes(
                    &config.managed_services,
                    &sources.managed_certificates,
                ),
                config.admission == crate::EndpointAdmission::Static,
                assigned_acme,
            ),
            service_tls: sources,
            stream_budget: Arc::new(crate::endpoint::EndpointStreamBudget::with_metrics(
                stream_limits,
                metrics,
            )),
            acme: EndpointAcmeRuntimes::new(acme_runtimes),
        }))
    }

    /// Process identity SPKI fingerprint pinned at startup.
    pub(crate) fn process_identity(&self) -> &EndpointIdentity {
        &self.process_identity
    }

    /// How many hostnames Endpoint ACME manages now; a config reload adds and removes them.
    pub fn acme_manager_count(&self) -> usize {
        self.acme.count()
    }

    /// The Services snapshot every Tunnel connection of this instance routes against.
    pub(crate) fn live_services(&self) -> LiveServices {
        self.services.clone()
    }

    /// A reloader that replaces this instance's Services snapshot. `running` is the config the
    /// instance was prepared from.
    pub(crate) fn config_reloader(
        &self,
        source: crate::EndpointConfigSource,
        running: EndpointConfig,
    ) -> crate::endpoint::EndpointConfigReloader {
        crate::endpoint::EndpointConfigReloader::new(
            self.process_identity.clone(),
            self.services.clone(),
            self.peering.forwarding.clone(),
            self.service_tls.clone(),
            self.acme.clone(),
            self.stream_budget.metrics().clone(),
            source,
            running,
        )
    }

    pub(crate) fn stream_budget(&self) -> Arc<crate::endpoint::EndpointStreamBudget> {
        self.stream_budget.clone()
    }

    /// What every Tunnel connection of this instance calls and hosts peers through.
    pub(crate) fn forwarding(&self) -> Arc<crate::endpoint::forwarding::Forwarding> {
        self.peering.forwarding.clone()
    }

    /// Local certificate diagnostics for assigned Terminate-mode hostnames, separate from
    /// routing and without claiming external reachability.
    pub fn certificate_statuses(&self) -> Vec<LocalCertificateStatus> {
        self.services.certificate_statuses()
    }

    /// Starts Endpoint ACME tasks at most once for this Endpoint instance.
    pub fn start_acme_once(&self) {
        self.acme.start_once();
    }

    /// Stops supervised Endpoint ACME tasks and awaits their exit.
    pub async fn stop_acme(&self) {
        self.acme.stop().await;
        self.services.stop_assigned_acme().await;
    }
}

impl Drop for EndpointInstancePrep {
    fn drop(&mut self) {
        self.acme.abort();
        self.services.abort_assigned_acme();
    }
}

pub struct PreparedEndpoint {
    endpoint: Endpoint,
    native_root_error_count: usize,
    instance: Arc<EndpointInstancePrep>,
}

/// Terminate-mode TLS built at startup: the configs served now, what a reload rebuilds them
/// from, and the ACME runtimes to drive, by hostname.
struct LoadedTerminationTls {
    configs: TerminationTlsConfigs,
    sources: ServiceTlsSources,
    acme_runtimes: BTreeMap<String, ManagedAcmeRuntime>,
    assigned_acme: Option<AssignedAcmeContext>,
}

/// What the Terminate-mode TLS configs of a Service list are built from: each Service's own
/// certificate, read from disk, and the configs Endpoint ACME serves for its hostnames. A
/// reload replaces the certificates and adds or removes ACME hostnames.
#[derive(Clone)]
pub(crate) struct ServiceTlsSources {
    /// One entry per Service, `Some` for a Terminate-mode Service with its own files.
    pub(crate) certificates: Vec<Option<LeafTlsMaterial>>,
    /// Supplied certificates for `managed-hostnames = true` Terminate-mode Services.
    pub(crate) managed_certificates: BTreeMap<String, LeafTlsMaterial>,
    acme: BTreeMap<String, AcmeTlsConfigs>,
}

impl ServiceTlsSources {
    /// The hostnames Endpoint ACME serves configs for.
    pub(crate) fn acme_hostnames(&self) -> BTreeSet<String> {
        self.acme.keys().cloned().collect()
    }

    /// Sources for a new Service list: its `certificates` and `managed_certificates`, without the
    /// ACME configs of `removed` and with those of `added`.
    pub(crate) fn replaced(
        &self,
        certificates: Vec<Option<LeafTlsMaterial>>,
        managed_certificates: BTreeMap<String, LeafTlsMaterial>,
        removed: &BTreeSet<String>,
        added: impl IntoIterator<Item = AcmeTlsConfigs>,
    ) -> Self {
        let mut acme = self.acme.clone();
        acme.retain(|hostname, _| !removed.contains(hostname));
        acme.extend(
            added
                .into_iter()
                .map(|configs| (configs.hostname.to_string(), configs)),
        );
        Self {
            certificates,
            managed_certificates,
            acme,
        }
    }

    /// Terminate-mode TLS configs for `services`, the list `certificates` was loaded for.
    pub(crate) fn configs(
        &self,
        services: &[ServiceConfig],
    ) -> Result<TerminationTlsConfigs, String> {
        let duplicate = |hostname| {
            format!("service[].visitor-hostnames must be unique after normalization: {hostname}")
        };
        let mut configs = PublicHostnameMap::default();
        for (service, certificate) in services.iter().zip(&self.certificates) {
            let (Some(hostnames), Some(certificate)) = (&service.public_hostnames, certificate)
            else {
                continue;
            };
            let tls_config = certificate.server_config();
            for hostname in hostnames {
                configs
                    .insert(hostname.clone(), Arc::clone(&tls_config))
                    .map_err(duplicate)?;
            }
        }
        let mut challenges = HashMap::new();
        for (name, acme) in &self.acme {
            configs
                .insert(acme.hostname.clone().into(), Arc::clone(&acme.default))
                .map_err(duplicate)?;
            challenges.insert(name.clone(), Arc::clone(&acme.challenge));
        }
        Ok(TerminationTlsConfigs::new(configs, challenges))
    }
}

pub(crate) fn load_endpoint_quic_client_config_for_identity(
    config: &EndpointConfig,
    expected_identity: Option<&EndpointIdentity>,
) -> Result<(quinn::ClientConfig, usize), EndpointStartupError> {
    let loaded_roots = load_root_store(&config.relay_trust)?;
    let (cert_chain, private_key, _) =
        load_endpoint_identity_material_with_expected(&config.identity_key, expected_identity)?;
    let quic_client_config =
        make_endpoint_tunnel_h3_config(loaded_roots.roots, cert_chain, private_key)
            .map_err(EndpointStartupError::QuicConfig)?;
    Ok((quic_client_config, loaded_roots.native_root_error_count))
}

pub(crate) fn classify_endpoint_connect_error(
    error: &EndpointConnectError,
) -> crate::endpoint::dial::FailureClass {
    use crate::endpoint::dial::{DialFailurePrecedence, FailureClass};
    if error.is_unauthorized_endpoint_identity() {
        return FailureClass::Retryable(DialFailurePrecedence::Unauthorized);
    }
    if matches!(
        error,
        EndpointConnectError::Tunnel(tunnel_error) if tunnel_error.is_wrong_generation()
    ) {
        return FailureClass::Retryable(DialFailurePrecedence::WrongGeneration);
    }
    if matches!(
        error,
        EndpointConnectError::Connect(quinn::ConnectError::InvalidServerName(_))
    ) {
        return FailureClass::Fatal;
    }
    FailureClass::Retryable(DialFailurePrecedence::Transport)
}

impl PreparedEndpoint {
    /// Resolve every address for the first configured Relay address and dial using the same
    /// dual-stack candidate ordering, QUIC handshake racing, and family-specific sockets as the
    /// CLI worker path.
    pub async fn connect(config: &EndpointConfig) -> Result<Self, EndpointStartupError> {
        let Some(relay_address) = config.relay_addresses.first() else {
            return Err(EndpointStartupError::NoConfiguredRelayAddress);
        };
        let resolved: Vec<SocketAddr> =
            lookup_host((relay_address.hostname().as_str(), relay_address.port()))
                .await
                .map_err(EndpointStartupError::Resolve)?
                .collect();
        if resolved.is_empty() {
            return Err(EndpointStartupError::MissingRelayAddress {
                relay_hostname: relay_address.hostname().to_string(),
            });
        }
        let instance = EndpointInstancePrep::prepare(config).await?;
        let candidates = crate::endpoint::dial::order_candidates(resolved, 0);
        Self::connect_candidates(
            config,
            &instance,
            relay_address,
            candidates,
            None,
            crate::endpoint::dial::bind_endpoint_udp_socket,
        )
        .await
        .map(|(endpoint, _)| endpoint)
        .map_err(|(error, _)| error)
    }

    pub async fn connect_to(
        config: &EndpointConfig,
        local_bind_addr: SocketAddr,
        relay_addr: SocketAddr,
    ) -> Result<Self, EndpointStartupError> {
        let Some(relay_address) = config.relay_addresses.first() else {
            return Err(EndpointStartupError::NoConfiguredRelayAddress);
        };
        let instance = EndpointInstancePrep::prepare(config).await?;
        Self::connect_to_relay_address(
            config,
            &instance,
            local_bind_addr,
            relay_address,
            relay_addr,
        )
        .await
    }

    /// Opens one Tunnel connection using Endpoint-instance preparation shared across workers.
    ///
    /// Reloads Relay trust roots and Endpoint identity material for this attempt. Does not
    /// rebuild validated Services, Terminate-mode TLS state, or Endpoint ACME managers.
    pub async fn connect_to_relay_address(
        config: &EndpointConfig,
        instance: &Arc<EndpointInstancePrep>,
        local_bind_addr: SocketAddr,
        relay_address: &RelayAddress,
        relay_addr: SocketAddr,
    ) -> Result<Self, EndpointStartupError> {
        Self::connect_with_generation(
            config,
            instance,
            local_bind_addr,
            relay_address,
            relay_addr,
            None,
        )
        .await
    }

    /// Opens one Tunnel connection across ordered dual-stack `candidates`, loading trust and
    /// identity material once for the entire attempt.
    ///
    /// Primary attempts (`expected_generation == None`) race QUIC handshakes across candidates
    /// and run WebTransport session and control-stream setup on the winner only. Managed
    /// replacement candidates (`expected_generation == Some(_)`) walk `candidates` in order
    /// through the generation check without racing.
    pub(crate) async fn connect_candidates<BindSocket>(
        config: &EndpointConfig,
        instance: &Arc<EndpointInstancePrep>,
        relay_address: &RelayAddress,
        candidates: Vec<SocketAddr>,
        expected_generation: Option<crate::tunnel::RelayRuntimeGeneration>,
        bind_socket: BindSocket,
    ) -> Result<(Self, SocketAddr), (EndpointStartupError, Vec<SocketAddr>)>
    where
        BindSocket: Fn(SocketAddr) -> io::Result<std::net::UdpSocket> + Send + Sync + 'static,
    {
        let expected_identity = (config.admission == crate::EndpointAdmission::Managed)
            .then(|| instance.process_identity());
        let (quic_client_config, native_root_error_count) =
            load_endpoint_quic_client_config_for_identity(config, expected_identity)
                .map_err(|e| (e, Vec::new()))?;
        let hostname = relay_address.hostname().clone();
        let bind_socket = Arc::new(bind_socket);

        let (endpoint, winning_addr) = match expected_generation {
            None => {
                let server_name = hostname.as_str().to_owned();
                let race = crate::endpoint::dial::race_candidates(
                    candidates,
                    crate::HANDSHAKE_TIMEOUT,
                    crate::endpoint::dial::STAGGER_DELAY,
                    {
                        let bind_socket = Arc::clone(&bind_socket);
                        let quic_client_config = quic_client_config.clone();
                        let server_name = server_name.clone();
                        move |relay_addr| {
                            let bind_socket = Arc::clone(&bind_socket);
                            let quic_client_config = quic_client_config.clone();
                            let server_name = server_name.clone();
                            async move {
                                let socket =
                                    bind_socket(relay_addr).map_err(EndpointConnectError::Bind)?;
                                Endpoint::handshake_quic_with_socket(
                                    socket,
                                    relay_addr,
                                    &server_name,
                                    quic_client_config,
                                )
                                .await
                            }
                        }
                    },
                    classify_endpoint_connect_error,
                    || EndpointConnectError::Handshake(quinn::ConnectionError::TimedOut),
                )
                .await
                .map_err(|failure| (EndpointStartupError::Connect(failure.error), failure.tried))?;

                let (quinn_endpoint, connection) = race.value;
                let endpoint = Endpoint::establish_routed_tunnel(
                    quinn_endpoint,
                    connection,
                    &hostname,
                    instance.live_services(),
                    instance.stream_budget(),
                    None,
                    Some((instance.forwarding(), relay_address.clone())),
                )
                .await
                .map_err(|error| (EndpointStartupError::Connect(error), race.tried))?;
                (endpoint, race.addr)
            }
            Some(expected_gen) => {
                let walk = crate::endpoint::dial::walk_candidates(
                    candidates,
                    {
                        let bind_socket = Arc::clone(&bind_socket);
                        let quic_client_config = quic_client_config.clone();
                        let hostname = hostname.clone();
                        let instance = Arc::clone(instance);
                        let relay_address = relay_address.clone();
                        move |relay_addr| {
                            let bind_socket = Arc::clone(&bind_socket);
                            let quic_client_config = quic_client_config.clone();
                            let hostname = hostname.clone();
                            let instance = Arc::clone(&instance);
                            let relay_address = relay_address.clone();
                            async move {
                                let socket =
                                    bind_socket(relay_addr).map_err(EndpointConnectError::Bind)?;
                                let (quinn_endpoint, connection) =
                                    crate::quic::with_handshake_timeout(
                                        Endpoint::handshake_quic_with_socket(
                                            socket,
                                            relay_addr,
                                            hostname.as_str(),
                                            quic_client_config,
                                        ),
                                        crate::HANDSHAKE_TIMEOUT,
                                        || {
                                            EndpointConnectError::Handshake(
                                                quinn::ConnectionError::TimedOut,
                                            )
                                        },
                                    )
                                    .await?;
                                Endpoint::establish_routed_tunnel(
                                    quinn_endpoint,
                                    connection,
                                    &hostname,
                                    instance.live_services(),
                                    instance.stream_budget(),
                                    Some(expected_gen),
                                    Some((instance.forwarding(), relay_address)),
                                )
                                .await
                            }
                        }
                    },
                    classify_endpoint_connect_error,
                )
                .await
                .map_err(|failure| (EndpointStartupError::Connect(failure.error), failure.tried))?;
                (walk.value, walk.addr)
            }
        };

        Ok((
            Self {
                endpoint,
                native_root_error_count,
                instance: Arc::clone(instance),
            },
            winning_addr,
        ))
    }

    async fn connect_with_generation(
        config: &EndpointConfig,
        instance: &Arc<EndpointInstancePrep>,
        local_bind_addr: SocketAddr,
        relay_address: &RelayAddress,
        relay_addr: SocketAddr,
        expected_generation: Option<crate::tunnel::RelayRuntimeGeneration>,
    ) -> Result<Self, EndpointStartupError> {
        let expected_identity = (config.admission == crate::EndpointAdmission::Managed)
            .then(|| instance.process_identity());
        let (quic_client_config, native_root_error_count) =
            load_endpoint_quic_client_config_for_identity(config, expected_identity)?;
        let endpoint =
            Endpoint::connect_with_services(crate::endpoint::RoutedEndpointConnectConfig {
                local_bind_addr,
                relay_addr,
                server_name: relay_address.hostname().to_string(),
                services: instance.live_services(),
                quic_client_config,
                stream_budget: instance.stream_budget(),
                expected_generation,
            })
            .await
            .map_err(EndpointStartupError::Connect)?;

        Ok(Self {
            endpoint,
            native_root_error_count,
            instance: Arc::clone(instance),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    pub fn native_root_error_count(&self) -> usize {
        self.native_root_error_count
    }

    pub fn instance(&self) -> &Arc<EndpointInstancePrep> {
        &self.instance
    }

    pub async fn run(self) -> Result<(), quinn::ConnectionError> {
        self.run_tunnel_then_maybe_stop_acme(|endpoint| endpoint.run())
            .await
    }

    pub async fn run_until_shutdown<Shutdown>(
        self,
        shutdown_signal: Shutdown,
    ) -> Result<(), quinn::ConnectionError>
    where
        Shutdown: Future<Output = ShutdownMode> + Send + 'static,
    {
        let shutdown = OrderlyShutdown::new(
            std::time::Duration::from_secs(0),
            crate::relay::QUIC_CLOSE_FLUSH_DURATION,
        );
        let shutdown_trigger = shutdown.clone();
        tokio::spawn(async move {
            match shutdown_signal.await {
                ShutdownMode::Graceful => {
                    let _ = shutdown_trigger.begin_graceful();
                }
                ShutdownMode::Fast => {
                    let _ = shutdown_trigger.begin_fast();
                }
            }
        });
        // A zero graceful duration never withdraws, so there is no outcome to report.
        self.run_with_shutdown(&shutdown).await.map(|_| ())
    }

    /// Run until the connection closes or `shutdown` starts. Graceful shutdown with a nonzero
    /// duration withdraws the connection from placement and returns that outcome.
    pub async fn run_with_shutdown(
        self,
        shutdown: &OrderlyShutdown,
    ) -> Result<Option<crate::WithdrawalOutcome>, quinn::ConnectionError> {
        self.run_tunnel_then_maybe_stop_acme(|endpoint| endpoint.run_with_shutdown(shutdown))
            .await
    }

    /// Replacement hint the address worker may act on for this connection.
    pub(crate) fn replacement_hint(
        &self,
    ) -> tokio::sync::watch::Receiver<crate::tunnel::ReplacementHint> {
        self.endpoint.replacement_hint()
    }

    async fn run_tunnel_then_maybe_stop_acme<F, Fut, T>(
        self,
        run_tunnel: F,
    ) -> Result<T, quinn::ConnectionError>
    where
        F: FnOnce(Endpoint) -> Fut,
        Fut: Future<Output = Result<T, quinn::ConnectionError>>,
    {
        let Self {
            endpoint, instance, ..
        } = self;
        instance.start_acme_once();
        let result = run_tunnel(endpoint).await;
        // Exclusive owner (single-shot connect helpers) stops ACME here. The process
        // runtime keeps an Arc and stops ACME after all address workers exit.
        if Arc::strong_count(&instance) == 1 {
            instance.stop_acme().await;
        }
        result
    }
}

fn configured_listener_targets(
    addresses: &[SocketAddr],
    prepared_targets: &[crate::listener_socket::ListenerBindTarget],
) -> Vec<crate::listener_socket::ListenerBindTarget> {
    if prepared_targets.len() == addresses.len()
        && prepared_targets
            .iter()
            .zip(addresses)
            .all(|(target, addr)| target.address == *addr)
    {
        prepared_targets.to_vec()
    } else {
        addresses
            .iter()
            .copied()
            .map(crate::listener_socket::ListenerBindTarget::explicit)
            .collect()
    }
}

fn should_warn_relay_acme_non_standard_visitor_port(
    settings: &RelayConfig,
    visitor_bind_addr: SocketAddr,
) -> bool {
    matches!(settings.certificate, RelayCertificateConfig::Acme { .. })
        && visitor_bind_addr.port() != 443
}

#[derive(Debug)]
pub enum RelayStartupError {
    ReadFile {
        path: std::path::PathBuf,
        source: io::Error,
    },
    MissingCertificate {
        path: std::path::PathBuf,
    },
    MissingPrivateKey {
        path: std::path::PathBuf,
    },
    ParsePem {
        path: std::path::PathBuf,
        source: rustls::pki_types::pem::Error,
    },
    InvalidTlsMaterial(String),
    QuicConfig(QuicConfigError),
    Bind(io::Error),
    TransportKeys(crate::RelayTransportKeyError),
    CreateDirectory {
        field_name: &'static str,
        path: PathBuf,
        source: io::Error,
    },
}

impl fmt::Display for RelayStartupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadFile { path, .. } => {
                write!(formatter, "failed to read {}", path.display())
            }
            Self::MissingCertificate { path } => {
                write!(formatter, "no certificates found in {}", path.display())
            }
            Self::MissingPrivateKey { path } => {
                write!(formatter, "no private key found in {}", path.display())
            }
            Self::ParsePem { path, .. } => {
                write!(formatter, "failed to parse PEM in {}", path.display())
            }
            Self::InvalidTlsMaterial(message) => write!(formatter, "{message}"),
            Self::QuicConfig(source) => write!(formatter, "{source}"),
            Self::Bind(source) => write!(formatter, "{source}"),
            Self::TransportKeys(source) => write!(formatter, "{source}"),
            Self::CreateDirectory {
                field_name, path, ..
            } => write!(
                formatter,
                "failed to create {field_name} directory {}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for RelayStartupError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ReadFile { source, .. } => Some(source),
            Self::ParsePem { source, .. } => Some(source),
            Self::QuicConfig(source) => Some(source),
            Self::Bind(source) => Some(source),
            Self::TransportKeys(source) => Some(source),
            Self::CreateDirectory { source, .. } => Some(source),
            Self::MissingCertificate { .. }
            | Self::MissingPrivateKey { .. }
            | Self::InvalidTlsMaterial(_) => None,
        }
    }
}

impl From<TlsMaterialError> for RelayStartupError {
    fn from(error: TlsMaterialError) -> Self {
        match error {
            TlsMaterialError::ReadFile { path, source } => Self::ReadFile { path, source },
            TlsMaterialError::MissingCertificate { path } => Self::MissingCertificate { path },
            TlsMaterialError::MissingPrivateKey { path } => Self::MissingPrivateKey { path },
            TlsMaterialError::ParsePem { path, source } => Self::ParsePem { path, source },
            TlsMaterialError::ParseX509 { .. }
            | TlsMaterialError::AddRootCertificate { .. }
            | TlsMaterialError::InvalidCertificateHostname { .. }
            | TlsMaterialError::MismatchedPrivateKey { .. } => {
                Self::InvalidTlsMaterial(error.to_string())
            }
            TlsMaterialError::InvalidConfiguration(source) => Self::QuicConfig(source),
        }
    }
}

#[derive(Debug)]
pub enum EndpointStartupError {
    TlsMaterial(RelayStartupError),
    InvalidSettings(String),
    NativeRoots {
        errors: usize,
    },
    AddRootCertificate(rustls::Error),
    QuicConfig(QuicConfigError),
    Resolve(io::Error),
    NoConfiguredRelayAddress,
    MissingRelayAddress {
        relay_hostname: String,
    },
    Connect(EndpointConnectError),
    /// A Forward listener did not bind.
    ForwardBind(io::Error),
    CreateDirectory {
        field_name: &'static str,
        path: PathBuf,
        source: io::Error,
    },
}

impl fmt::Display for EndpointStartupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TlsMaterial(source) => write!(formatter, "{source}"),
            Self::InvalidSettings(message) => formatter.write_str(message),
            Self::NativeRoots { errors } => write!(
                formatter,
                "failed to load the system trust store: {errors} certificate(s) could not be loaded"
            ),
            Self::AddRootCertificate(_) => {
                formatter.write_str("failed to add a trusted CA certificate")
            }
            Self::QuicConfig(source) => write!(formatter, "{source}"),
            Self::Resolve(_) => formatter.write_str("failed to resolve the Relay hostname"),
            Self::NoConfiguredRelayAddress => {
                formatter.write_str("endpoint config does not include any Relay addresses")
            }
            Self::MissingRelayAddress { relay_hostname } => {
                write!(
                    formatter,
                    "the Relay hostname did not resolve to any addresses: {relay_hostname}"
                )
            }
            Self::Connect(source) => write!(formatter, "{source}"),
            Self::ForwardBind(source) => write!(formatter, "{source}"),
            Self::CreateDirectory {
                field_name, path, ..
            } => write!(
                formatter,
                "failed to create {field_name} directory {}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for EndpointStartupError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::TlsMaterial(source) => Some(source),
            Self::AddRootCertificate(source) => Some(source),
            Self::QuicConfig(source) => Some(source),
            Self::Resolve(source) => Some(source),
            Self::Connect(source) => Some(source),
            Self::ForwardBind(source) => Some(source),
            Self::CreateDirectory { source, .. } => Some(source),
            Self::InvalidSettings(_)
            | Self::NativeRoots { .. }
            | Self::NoConfiguredRelayAddress
            | Self::MissingRelayAddress { .. } => None,
        }
    }
}

fn prepare_default_relay_acme_state_dir(settings: &RelayConfig) -> Result<(), RelayStartupError> {
    let RelayCertificateConfig::Acme {
        state_directory,
        state_directory_was_defaulted: true,
        ..
    } = &settings.certificate
    else {
        return Ok(());
    };

    crate::relay_certificate::private_state_directory(state_directory).map_err(|source| {
        RelayStartupError::CreateDirectory {
            field_name: "acme.state-dir",
            path: state_directory.clone(),
            source,
        }
    })
}

/// Create a missing Endpoint ACME state directory owner-only, then warn when the directory
/// or a cache file inside it is loose. Only a creation failure stops startup. Config
/// validation already requires an explicit directory to exist.
pub(crate) fn prepare_endpoint_acme_state_dir(
    settings: &EndpointConfig,
) -> Result<(), EndpointStartupError> {
    let Some(EndpointAcmeConfig {
        state_directory, ..
    }) = &settings.acme
    else {
        return Ok(());
    };
    if acme_terminating_hostnames(&settings.services).is_empty()
        && !has_managed_terminating_service(settings)
    {
        return Ok(());
    }

    // Every missing component is created owner-only. An existing directory keeps its mode.
    crate::relay_certificate::owner_only_dir_builder()
        .recursive(true)
        .create(state_directory)
        .map_err(|source| EndpointStartupError::CreateDirectory {
            field_name: "acme.state-dir",
            path: state_directory.clone(),
            source,
        })?;
    crate::private_permissions::warn_about_loose_acme_state("endpoint", state_directory);
    Ok(())
}

#[derive(Debug)]
struct NativeRootsLoad {
    certs: Vec<CertificateDer<'static>>,
    error_count: usize,
}

#[derive(Debug)]
struct LoadedRootStore {
    roots: RootCertStore,
    native_root_error_count: usize,
    #[cfg(test)]
    loaded_root_count: usize,
}

fn load_root_store(
    trust: &crate::trust::RelayTrust,
) -> Result<LoadedRootStore, EndpointStartupError> {
    load_root_store_with(trust, || {
        let native_certs = rustls_native_certs::load_native_certs();
        NativeRootsLoad {
            certs: native_certs.certs,
            error_count: native_certs.errors.len(),
        }
    })
}

#[cfg(test)]
fn load_endpoint_identity_material(
    identity_key: &std::path::Path,
) -> Result<
    (
        Vec<CertificateDer<'static>>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ),
    EndpointStartupError,
> {
    let (cert_chain, private_key, _) =
        load_endpoint_identity_material_with_expected(identity_key, None)?;
    Ok((cert_chain, private_key))
}

pub(crate) fn load_endpoint_identity_material_with_expected(
    identity_key: &std::path::Path,
    expected_identity: Option<&EndpointIdentity>,
) -> Result<
    (
        Vec<CertificateDer<'static>>,
        rustls::pki_types::PrivateKeyDer<'static>,
        EndpointIdentity,
    ),
    EndpointStartupError,
> {
    let key = crate::IdentityKey::read(identity_key).map_err(|error| {
        EndpointStartupError::TlsMaterial(RelayStartupError::InvalidTlsMaterial(error.to_string()))
    })?;
    let identity = key.endpoint_identity();
    if let Some(expected) = expected_identity
        && expected != &identity
    {
        return Err(EndpointStartupError::TlsMaterial(
            RelayStartupError::InvalidTlsMaterial(crate::identity::format_identity_change_error(
                crate::IdentityRole::Endpoint,
                expected,
                &identity,
            )),
        ));
    }
    let credentials = key
        .tls_credentials(crate::IdentityRole::Endpoint)
        .map_err(|error| {
            EndpointStartupError::TlsMaterial(RelayStartupError::InvalidTlsMaterial(
                error.to_string(),
            ))
        })?;
    Ok((credentials.cert_chain, credentials.private_key, identity))
}

fn load_root_store_with(
    trust: &crate::trust::RelayTrust,
    load_native_roots: impl FnOnce() -> NativeRootsLoad,
) -> Result<LoadedRootStore, EndpointStartupError> {
    match trust {
        crate::trust::RelayTrust::System => build_root_store(load_native_roots(), None),
        crate::trust::RelayTrust::CaFile(relay_ca_file) => build_root_store(
            NativeRootsLoad {
                certs: Vec::new(),
                error_count: 0,
            },
            Some(relay_ca_file),
        ),
    }
}

fn build_root_store(
    native_roots: NativeRootsLoad,
    relay_ca_file: Option<&std::path::Path>,
) -> Result<LoadedRootStore, EndpointStartupError> {
    let mut roots = RootCertStore::empty();
    let mut loaded_root_count = 0;
    let native_root_error_count = if let Some(relay_ca_file) = relay_ca_file {
        for cert in load_certificate_chain(relay_ca_file)
            .map_err(|error| EndpointStartupError::TlsMaterial(error.into()))?
        {
            roots
                .add(cert)
                .map_err(EndpointStartupError::AddRootCertificate)?;
            loaded_root_count += 1;
        }
        0
    } else {
        for cert in native_roots.certs {
            roots
                .add(cert)
                .map_err(EndpointStartupError::AddRootCertificate)?;
            loaded_root_count += 1;
        }
        native_roots.error_count
    };
    if loaded_root_count == 0 {
        return Err(EndpointStartupError::NativeRoots {
            errors: native_root_error_count,
        });
    }
    if maybe_emit_endpoint_trust_store_warning(native_root_error_count) {
        crate::runtime_log::endpoint_trust_store_warning(native_root_error_count);
    }

    Ok(LoadedRootStore {
        roots,
        native_root_error_count,
        #[cfg(test)]
        loaded_root_count,
    })
}

fn maybe_emit_endpoint_trust_store_warning(errors: usize) -> bool {
    static ENDPOINT_TRUST_STORE_WARNING_EMITTED: AtomicBool = AtomicBool::new(false);
    should_emit_endpoint_trust_store_warning(errors, &ENDPOINT_TRUST_STORE_WARNING_EMITTED)
}

fn should_emit_endpoint_trust_store_warning(errors: usize, emitted: &AtomicBool) -> bool {
    errors > 0 && !emitted.swap(true, Ordering::AcqRel)
}

/// Returns the explicit Public hostnames of every Terminate-mode Service that uses Endpoint
/// ACME: those without their own `cert-file` and `key-file`.
pub(crate) fn acme_terminating_hostnames(services: &[ServiceConfig]) -> Vec<PublicHostname> {
    let mut seen = std::collections::HashSet::new();
    let mut hostnames = Vec::new();
    for service in services {
        if service.tls_mode != EndpointTlsMode::Terminate || service.certificate.is_some() {
            continue;
        }
        let Some(hs) = &service.public_hostnames else {
            continue;
        };
        // TLS-ALPN-01 issues exact names only; validation rejects wildcards that need ACME.
        for pattern in hs {
            if let PublicHostnamePattern::Exact(hostname) = pattern
                && seen.insert(hostname.clone())
            {
                hostnames.push(hostname.clone());
            }
        }
    }
    hostnames
}

pub(crate) fn has_managed_terminating_service(settings: &EndpointConfig) -> bool {
    settings
        .managed_services
        .values()
        .any(|service| service.tls_mode == EndpointTlsMode::Terminate)
}

/// Builds the TLS server config for every terminating hostname across all Services: a
/// Service's own `cert-file` and `key-file` when it has them, Endpoint ACME otherwise.
/// Returns the per-hostname configs plus the ACME states that must be driven to keep
/// certificates current.
async fn load_termination_tls_configs(
    settings: &EndpointConfig,
) -> Result<LoadedTerminationTls, String> {
    let mut sources = ServiceTlsSources {
        certificates: load_service_certificates(settings)?,
        managed_certificates: load_managed_service_certificates(settings)?,
        acme: BTreeMap::new(),
    };
    let mut acme_runtimes = BTreeMap::new();
    let acme_hostnames = acme_terminating_hostnames(&settings.services);
    let managed_terminating = has_managed_terminating_service(settings);
    let mut assigned_acme = None;
    match settings.acme.as_ref() {
        None if !acme_hostnames.is_empty() => {
            return Err(crate::endpoint::MISSING_SERVICE_CERTIFICATE_MESSAGE.to_owned());
        }
        Some(_) if acme_hostnames.is_empty() && !managed_terminating => {
            runtime_log::endpoint_unused_acme_warning();
            if settings.admission == crate::EndpointAdmission::Managed {
                assigned_acme = Some(AssignedAcmeContext::from_config(
                    settings.acme.as_ref().expect("matched Some above"),
                )?);
            }
        }
        None => {}
        Some(acme) => {
            if settings.admission == crate::EndpointAdmission::Managed {
                assigned_acme = Some(AssignedAcmeContext::from_config(acme)?);
            }
            if !acme_hostnames.is_empty() {
                let client_config = match &assigned_acme {
                    Some(ctx) => Arc::clone(&ctx.directory_client_config),
                    None => acme_directory_client_config(acme)?,
                };
                for prepared in prepare_acme_hostnames(acme, client_config, acme_hostnames).await? {
                    let hostname = prepared.configs.hostname.to_string();
                    sources.acme.insert(hostname.clone(), prepared.configs);
                    acme_runtimes.insert(hostname, prepared.runtime);
                }
            }
        }
    }
    Ok(LoadedTerminationTls {
        configs: sources.configs(&settings.services)?,
        sources,
        acme_runtimes,
        assigned_acme,
    })
}

/// Load the certificate files of every Terminate-mode Service that has them, one entry per
/// Service.
fn load_service_certificates(
    settings: &EndpointConfig,
) -> Result<Vec<Option<LeafTlsMaterial>>, String> {
    settings
        .services
        .iter()
        .map(|service| {
            let certificate =
                load_service_certificate(service).map_err(|error| error.to_string())?;
            if let Some(files) = certificate.as_ref().and(service.certificate.as_ref()) {
                crate::private_permissions::warn_if_loose(
                    "endpoint",
                    crate::private_permissions::PrivatePath::TlsPrivateKey,
                    &files.key_file,
                );
            }
            Ok(certificate)
        })
        .collect()
}

/// Load the certificate files of every managed Terminate-mode Service that has them.
fn load_managed_service_certificates(
    settings: &EndpointConfig,
) -> Result<BTreeMap<String, LeafTlsMaterial>, String> {
    let mut loaded = BTreeMap::new();
    for (name, service) in &settings.managed_services {
        let certificate = crate::endpoint::load_managed_service_certificate(service)
            .map_err(|error| error.to_string())?;
        if let Some(certificate) = certificate {
            if let Some(files) = service.certificate.as_ref() {
                crate::private_permissions::warn_if_loose(
                    "endpoint",
                    crate::private_permissions::PrivatePath::TlsPrivateKey,
                    &files.key_file,
                );
            }
            loaded.insert(name.clone(), certificate);
        }
    }
    Ok(loaded)
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, KeyPair, generate_simple_self_signed};
    use rustls::pki_types::CertificateDer;
    use std::fs;
    use std::io;
    use std::path::Path;
    use std::path::PathBuf;
    use std::str::FromStr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use super::{
        EndpointInstancePrep, EndpointStartupError, NativeRootsLoad, PreparedEndpoint,
        PreparedRelay, RelayStartupError, acme_terminating_hostnames, build_root_store,
        coordinate_relay_acme, load_endpoint_identity_material, load_root_store,
        load_root_store_with,
    };
    use crate::tls_material::{RELAY_CERT_FILENAME, RELAY_KEY_FILENAME};
    use crate::{
        ControlAddress, ControlConfig, ControlTrust, EndpointAcmeConfig, EndpointConfig,
        EndpointIdentity, EndpointTlsMode, LogLevel, OrderlyShutdown, PublicHostname, RelayAddress,
        RelayAdmission, RelayCertificateConfig, RelayConfig, RelayHostname, RelayTunnelConfig,
        ServiceCertificateFiles, ServiceConfig, ShutdownMode,
    };

    #[tokio::test]
    async fn relay_acme_failure_awaits_fast_relay_teardown_and_preserves_error() {
        let shutdown = OrderlyShutdown::new(Duration::ZERO, Duration::ZERO);
        let relay_shutdown = shutdown.clone();
        let relay_finished = Arc::new(AtomicBool::new(false));
        let observed_finished = Arc::clone(&relay_finished);

        let result = coordinate_relay_acme(
            async move {
                relay_shutdown.wait_started().await;
                observed_finished.store(true, Ordering::SeqCst);
                Ok(())
            },
            async { Err::<(), _>(io::Error::other("ACME stopped")) },
            &shutdown,
        )
        .await;

        assert_eq!(result.unwrap_err().to_string(), "ACME stopped");
        assert!(relay_finished.load(Ordering::SeqCst));
        assert_eq!(shutdown.mode(), Some(ShutdownMode::Fast));
    }

    fn public_hostname(hostname: &str) -> PublicHostname {
        PublicHostname::try_from(hostname).unwrap()
    }

    fn relay_hostname(hostname: &str) -> RelayHostname {
        RelayHostname::try_from(hostname).unwrap()
    }

    fn relay_address(value: &str) -> RelayAddress {
        RelayAddress::parse(value).unwrap()
    }

    #[test]
    fn exclusive_relay_ca_never_requests_native_roots() {
        let tempdir = tempfile::tempdir().unwrap();
        let extra_ca = generate_simple_self_signed(vec!["tunnel.example.test".to_owned()]).unwrap();
        let relay_ca_file = tempdir.path().join("relay-ca.pem");
        fs::write(&relay_ca_file, extra_ca.cert.pem()).unwrap();
        let native_roots_requested = AtomicBool::new(false);

        let loaded = load_root_store_with(&crate::trust::RelayTrust::CaFile(relay_ca_file), || {
            native_roots_requested.store(true, Ordering::SeqCst);
            NativeRootsLoad {
                certs: Vec::new(),
                error_count: 0,
            }
        })
        .unwrap();

        assert!(!native_roots_requested.load(Ordering::SeqCst));
        assert_eq!(loaded.loaded_root_count, 1);
    }

    #[test]
    fn exclusive_relay_ca_is_reloaded_for_each_attempt() {
        let tempdir = tempfile::tempdir().unwrap();
        let extra_ca = generate_simple_self_signed(vec!["tunnel.example.test".to_owned()]).unwrap();
        let relay_ca_file = tempdir.path().join("relay-ca.pem");
        let trust = crate::RelayTrust::CaFile(relay_ca_file.clone());
        fs::write(&relay_ca_file, extra_ca.cert.pem()).unwrap();

        load_root_store(&trust).unwrap();
        fs::write(&relay_ca_file, "not a certificate").unwrap();

        assert!(matches!(
            load_root_store(&trust),
            Err(EndpointStartupError::TlsMaterial(_))
        ));
    }

    #[test]
    fn endpoint_identity_key_is_reloaded_for_each_attempt() {
        let tempdir = tempfile::tempdir().unwrap();
        let key_path = tempdir.path().join("endpoint.key");
        fs::write(&key_path, crate::IdentityKey::generate().unwrap().to_pem()).unwrap();

        load_endpoint_identity_material(&key_path).unwrap();
        fs::write(&key_path, "not a key").unwrap();

        assert!(matches!(
            load_endpoint_identity_material(&key_path),
            Err(EndpointStartupError::TlsMaterial(_))
        ));
    }

    #[test]
    fn configured_relay_ca_file_replaces_native_roots() {
        let tempdir = tempfile::tempdir().unwrap();
        let native_ca =
            generate_simple_self_signed(vec!["native.example.test".to_owned()]).unwrap();
        let extra_ca = generate_simple_self_signed(vec!["tunnel.example.test".to_owned()]).unwrap();
        fs::write(tempdir.path().join("relay-ca.pem"), extra_ca.cert.pem()).unwrap();

        let loaded = build_root_store(
            NativeRootsLoad {
                certs: vec![CertificateDer::from(native_ca.cert)],
                error_count: 1,
            },
            Some(tempdir.path().join("relay-ca.pem").as_path()),
        )
        .unwrap();

        assert_eq!(loaded.native_root_error_count, 0);
        assert_eq!(loaded.loaded_root_count, 1);
    }

    #[test]
    fn missing_all_trust_anchors_still_fails() {
        let error = build_root_store(
            NativeRootsLoad {
                certs: Vec::new(),
                error_count: 2,
            },
            None,
        )
        .unwrap_err();

        assert!(matches!(
            error,
            EndpointStartupError::NativeRoots { errors: 2 }
        ));
    }

    #[test]
    fn endpoint_trust_store_warning_only_emits_once_per_process_session() {
        let warning_emitted = AtomicBool::new(false);

        assert!(super::should_emit_endpoint_trust_store_warning(
            2,
            &warning_emitted
        ));
        assert!(!super::should_emit_endpoint_trust_store_warning(
            2,
            &warning_emitted
        ));
        assert!(!super::should_emit_endpoint_trust_store_warning(
            0,
            &warning_emitted
        ));
    }

    #[test]
    fn acme_terminating_hostnames_only_includes_terminate_mode_services() {
        let services = vec![
            ServiceConfig {
                name: "svc-0".to_owned(),
                public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
                backend_address: "localhost:80".to_owned(),
                tls_mode: EndpointTlsMode::Terminate,
                proxy_protocol: None,
                certificate: None,
            },
            ServiceConfig {
                name: "svc-1".to_owned(),
                public_hostnames: Some(vec![public_hostname("api.example.test").into()]),
                backend_address: "localhost:8080".to_owned(),
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
                certificate: None,
            },
        ];

        let hostnames: Vec<String> = acme_terminating_hostnames(&services)
            .iter()
            .map(ToString::to_string)
            .collect();

        assert_eq!(hostnames, vec!["app.example.test"]);
    }

    #[test]
    fn acme_terminating_hostnames_skips_catch_all_service() {
        let services = vec![ServiceConfig {
            name: "svc-2".to_owned(),
            public_hostnames: None, // catch-all has no explicit hostnames
            backend_address: "localhost:80".to_owned(),
            tls_mode: EndpointTlsMode::Terminate,
            proxy_protocol: None,
            certificate: None,
        }];

        let hostnames: Vec<String> = acme_terminating_hostnames(&services)
            .iter()
            .map(ToString::to_string)
            .collect();

        assert!(
            hostnames.is_empty(),
            "Catch-all Services must not contribute Endpoint ACME hostnames"
        );
    }

    #[test]
    fn acme_terminating_hostnames_deduplicates_across_services() {
        let services = vec![
            ServiceConfig {
                name: "svc-3".to_owned(),
                public_hostnames: Some(vec![
                    public_hostname("app.example.test").into(),
                    public_hostname("api.example.test").into(),
                ]),
                backend_address: "localhost:80".to_owned(),
                tls_mode: EndpointTlsMode::Terminate,
                proxy_protocol: None,
                certificate: None,
            },
            ServiceConfig {
                name: "svc-4".to_owned(),
                public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
                backend_address: "localhost:8080".to_owned(),
                tls_mode: EndpointTlsMode::Terminate,
                proxy_protocol: None,
                certificate: None,
            },
        ];

        let hostnames: Vec<String> = acme_terminating_hostnames(&services)
            .iter()
            .map(ToString::to_string)
            .collect();

        let mut sorted = hostnames.clone();
        sorted.sort();
        assert_eq!(sorted, vec!["api.example.test", "app.example.test"]);
        assert_eq!(hostnames.len(), 2, "each hostname must appear only once");
    }

    #[test]
    fn acme_terminating_hostnames_empty_when_no_terminate_services() {
        let services = vec![
            ServiceConfig {
                name: "svc-5".to_owned(),
                public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
                backend_address: "localhost:80".to_owned(),
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
                certificate: None,
            },
            ServiceConfig {
                name: "svc-6".to_owned(),
                public_hostnames: Some(vec![public_hostname("api.example.test").into()]),
                backend_address: "localhost:8080".to_owned(),
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
                certificate: None,
            },
        ];

        let hostnames: Vec<String> = acme_terminating_hostnames(&services)
            .iter()
            .map(ToString::to_string)
            .collect();

        assert!(hostnames.is_empty());
    }

    #[test]
    fn defaulted_relay_acme_state_dir_is_created_during_startup()
    -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempfile::tempdir()?;
        let state_directory = tempdir.path().join("acme");
        let settings = RelayConfig {
            callers: Vec::new(),
            hostname: relay_hostname("tunnel.example.test"),
            log_level: LogLevel::Info,
            log_format: crate::LogFormat::Text,
            trace_export: None,
            certificate: RelayCertificateConfig::Acme {
                email: Some("admin@example.test".to_owned()),
                directory: "https://acme-v02.api.letsencrypt.org/directory".to_owned(),
                directory_ca_file: None,
                state_directory: state_directory.clone(),
                state_directory_was_defaulted: true,
            },
            visitor_bind_addresses: vec!["127.0.0.1:443".parse()?],
            tunnel_connection_bind_addresses: vec!["127.0.0.1:443".parse()?],
            visitor_listener_targets: vec![crate::listener_socket::ListenerBindTarget::explicit(
                "127.0.0.1:443".parse()?,
            )],
            tunnel_listener_targets: vec![crate::listener_socket::ListenerBindTarget::explicit(
                "127.0.0.1:443".parse()?,
            )],
            readiness_bind_addresses: Vec::new(),
            metrics_bind_addresses: Vec::new(),
            http_redirect_bind_addresses: Vec::new(),
            http_redirect_https_port: 443,
            graceful_shutdown_duration: std::time::Duration::from_secs(60),
            visitor_proxy_protocol: None,
            visitor_proxy_trusted_networks: Vec::new(),
            tunnels: Vec::new(),
            control: None,
            identity: None,
            transport_key_file: PathBuf::from("/nonexistent/relay-transport.key"),
            admission: RelayAdmission::Static,
            overrides: Default::default(),
        };

        super::prepare_default_relay_acme_state_dir(&settings)?;

        assert!(state_directory.is_dir());
        Ok(())
    }

    #[test]
    fn non_standard_relay_acme_visitor_port_warning_only_applies_to_relay_acme() {
        let acme_settings = RelayConfig {
            callers: Vec::new(),
            hostname: relay_hostname("tunnel.example.test"),
            log_level: LogLevel::Info,
            log_format: crate::LogFormat::Text,
            trace_export: None,
            certificate: RelayCertificateConfig::Acme {
                email: Some("admin@example.test".to_owned()),
                directory: "https://acme-v02.api.letsencrypt.org/directory".to_owned(),
                directory_ca_file: None,
                state_directory: PathBuf::from("/tmp/relay-acme"),
                state_directory_was_defaulted: false,
            },
            visitor_bind_addresses: vec!["127.0.0.1:443".parse().unwrap()],
            tunnel_connection_bind_addresses: vec!["127.0.0.1:443".parse().unwrap()],
            visitor_listener_targets: vec![crate::listener_socket::ListenerBindTarget::explicit(
                "127.0.0.1:443".parse().unwrap(),
            )],
            tunnel_listener_targets: vec![crate::listener_socket::ListenerBindTarget::explicit(
                "127.0.0.1:443".parse().unwrap(),
            )],
            readiness_bind_addresses: Vec::new(),
            metrics_bind_addresses: Vec::new(),
            http_redirect_bind_addresses: Vec::new(),
            http_redirect_https_port: 443,
            graceful_shutdown_duration: std::time::Duration::from_secs(60),
            visitor_proxy_protocol: None,
            visitor_proxy_trusted_networks: Vec::new(),
            tunnels: Vec::new(),
            control: None,
            identity: None,
            transport_key_file: PathBuf::from("/nonexistent/relay-transport.key"),
            admission: RelayAdmission::Static,
            overrides: Default::default(),
        };
        let manual_settings = RelayConfig {
            callers: Vec::new(),
            certificate: RelayCertificateConfig::Manual {
                cert_file: PathBuf::from("/tmp/relay.crt"),
                key_file: PathBuf::from("/tmp/relay.key"),
            },
            ..acme_settings.clone()
        };

        assert!(super::should_warn_relay_acme_non_standard_visitor_port(
            &acme_settings,
            "127.0.0.1:8443".parse().unwrap()
        ));
        assert!(!super::should_warn_relay_acme_non_standard_visitor_port(
            &acme_settings,
            "127.0.0.1:443".parse().unwrap()
        ));
        assert!(!super::should_warn_relay_acme_non_standard_visitor_port(
            &manual_settings,
            "127.0.0.1:8443".parse().unwrap()
        ));
    }

    #[tokio::test]
    async fn endpoint_acme_builds_one_runtime_per_terminating_hostname() {
        let tempdir = tempfile::tempdir().unwrap();
        let settings = EndpointConfig {
            managed_services: Default::default(),
            peers: Default::default(),
            max_visitor_streams: crate::visitor_capacity::DEFAULT_VISITOR_CAPACITY,
            graceful_shutdown_duration: std::time::Duration::from_secs(60),
            metrics_bind_addresses: Vec::new(),
            relay_addresses: vec![relay_address("tunnel.example.test")],
            relay_hostname: relay_hostname("tunnel.example.test"),
            relay_port: 443,
            log_level: LogLevel::Info,
            log_format: crate::LogFormat::Text,
            trace_export: None,
            relay_trust: crate::RelayTrust::System,
            identity_key: tempdir.path().join("endpoint-identity"),
            services: vec![ServiceConfig {
                name: "svc-7".to_owned(),
                public_hostnames: Some(vec![
                    public_hostname("app.example.test").into(),
                    public_hostname("api.example.test").into(),
                ]),
                backend_address: "127.0.0.1:8080".to_owned(),
                tls_mode: EndpointTlsMode::Terminate,
                proxy_protocol: None,
                certificate: None,
            }],
            acme: Some(EndpointAcmeConfig {
                email: Some("admin@example.test".to_owned()),
                directory: "https://acme-v02.api.letsencrypt.org/directory".to_owned(),
                directory_ca_file: None,
                state_directory: tempdir.path().join("acme-state"),
                state_directory_was_defaulted: false,
            }),
            control: None,
            admission: crate::EndpointAdmission::Static,
            overrides: Default::default(),
        };

        let super::LoadedTerminationTls {
            configs,
            acme_runtimes,
            ..
        } = super::load_termination_tls_configs(&settings)
            .await
            .expect("ACME termination configs should build");

        assert!(configs.default_server_config("app.example.test").is_some());
        assert!(configs.default_server_config("api.example.test").is_some());
        assert!(
            configs
                .acme_challenge_server_config("app.example.test")
                .is_some()
        );
        assert!(
            configs
                .acme_challenge_server_config("api.example.test")
                .is_some()
        );
        assert_eq!(acme_runtimes.len(), 2);
    }

    #[tokio::test]
    async fn endpoint_manual_terminate_loads_per_service_cert_and_key() {
        let tempdir = tempfile::tempdir().unwrap();
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec![
            "app.example.test".to_owned(),
            "api.example.test".to_owned(),
        ])
        .unwrap()
        .self_signed(&key)
        .unwrap();
        let cert_file = tempdir.path().join("service.crt");
        let key_file = tempdir.path().join("service.key");
        fs::write(&cert_file, cert.pem()).unwrap();
        fs::write(&key_file, key.serialize_pem()).unwrap();

        let settings = EndpointConfig {
            managed_services: Default::default(),
            peers: Default::default(),
            max_visitor_streams: crate::visitor_capacity::DEFAULT_VISITOR_CAPACITY,
            graceful_shutdown_duration: std::time::Duration::from_secs(60),
            metrics_bind_addresses: Vec::new(),
            relay_addresses: vec![relay_address("tunnel.example.test")],
            relay_hostname: relay_hostname("tunnel.example.test"),
            relay_port: 443,
            log_level: LogLevel::Info,
            log_format: crate::LogFormat::Text,
            trace_export: None,
            relay_trust: crate::RelayTrust::System,
            identity_key: tempdir.path().join("endpoint-identity"),
            services: vec![ServiceConfig {
                name: "svc-8".to_owned(),
                public_hostnames: Some(vec![
                    public_hostname("app.example.test").into(),
                    public_hostname("api.example.test").into(),
                ]),
                backend_address: "127.0.0.1:8080".to_owned(),
                tls_mode: EndpointTlsMode::Terminate,
                proxy_protocol: None,
                certificate: Some(ServiceCertificateFiles {
                    cert_file,
                    key_file,
                }),
            }],
            acme: None,
            control: None,
            admission: crate::EndpointAdmission::Static,
            overrides: Default::default(),
        };

        let super::LoadedTerminationTls {
            configs,
            acme_runtimes,
            ..
        } = super::load_termination_tls_configs(&settings)
            .await
            .expect("manual termination configs should build");

        assert!(acme_runtimes.is_empty());
        assert!(configs.default_server_config("app.example.test").is_some());
        assert!(configs.default_server_config("api.example.test").is_some());
    }

    /// A loose TLS private key warns in both roles with one wording, and still loads.
    #[cfg(unix)]
    #[tokio::test]
    async fn both_roles_warn_alike_about_a_loose_tls_private_key_and_still_load_it()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;

        use crate::private_permissions::test_support::captured_warnings_async;

        let tempdir = tempfile::tempdir()?;
        write_manual_relay_certificate(tempdir.path())?;
        let key_file = tempdir.path().join(RELAY_KEY_FILENAME);
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o640))?;
        let occupied_listener = std::net::TcpListener::bind("127.0.0.1:0")?;

        // The key loads before listeners bind, so the occupied listener ends startup after it.
        let (relay, relay_warnings) = captured_warnings_async(PreparedRelay::bind(
            &relay_settings(tempdir.path()),
            occupied_listener.local_addr()?,
            "127.0.0.1:0".parse()?,
        ))
        .await;
        assert!(matches!(relay, Err(RelayStartupError::Bind(_))));

        let mut settings = endpoint_settings_with_defaulted_acme_state_dir(
            tempdir.path().join("endpoint-identity"),
            tempdir.path().join("acme"),
        );
        settings.acme = None;
        settings.services[0].public_hostnames =
            Some(vec![public_hostname("tunnel.example.test").into()]);
        settings.services[0].tls_mode = EndpointTlsMode::Terminate;
        settings.services[0].certificate = Some(ServiceCertificateFiles {
            cert_file: tempdir.path().join(RELAY_CERT_FILENAME),
            key_file: key_file.clone(),
        });
        let (endpoint, endpoint_warnings) =
            captured_warnings_async(super::load_termination_tls_configs(&settings)).await;
        assert!(endpoint.is_ok());

        let expected = format!(
            "TLS private key {} is accessible by group or others (mode 0640); restrict it with `chmod 600`",
            key_file.display()
        );
        // Other startup warnings, such as the fd limit, depend on the host.
        let relay_warnings: Vec<_> = relay_warnings
            .into_iter()
            .filter(|line| line.contains("TLS private key"))
            .collect();
        assert_eq!(relay_warnings, [format!("relay warning: {expected}")]);
        assert_eq!(endpoint_warnings, [format!("endpoint warning: {expected}")]);
        assert_eq!(
            fs::metadata(&key_file)?.permissions().mode() & 0o7777,
            0o640
        );
        Ok(())
    }

    /// The saved QUIC keys load before any listener binds. A loose file warns and still loads.
    #[cfg(unix)]
    #[tokio::test]
    async fn relay_startup_warns_once_about_a_loose_transport_key_file_and_rejects_a_malformed_one()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;

        use crate::private_permissions::test_support::captured_warnings_async;

        let tempdir = tempfile::tempdir()?;
        write_manual_relay_certificate(tempdir.path())?;
        let settings = relay_settings(tempdir.path());
        let path = settings.transport_key_file.clone();
        let start = || {
            captured_warnings_async(PreparedRelay::bind(
                &settings,
                "127.0.0.1:0".parse().unwrap(),
                "127.0.0.1:0".parse().unwrap(),
            ))
        };
        // Other startup warnings, such as the fd limit, depend on the host.
        let about_the_file = |warnings: Vec<String>| -> Vec<_> {
            warnings
                .into_iter()
                .filter(|line| line.contains(&path.display().to_string()))
                .collect()
        };

        let (created, warnings) = start().await;
        created?;
        assert!(about_the_file(warnings).is_empty());

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        let (loose, warnings) = start().await;
        loose?;
        assert_eq!(
            about_the_file(warnings),
            [format!(
                "relay warning: Relay transport key {} is accessible by group or others (mode 0644); restrict it with `chmod 600`",
                path.display()
            )]
        );

        fs::write(&path, "not a key")?;
        let (malformed, _) = start().await;
        assert!(matches!(
            malformed.err(),
            Some(RelayStartupError::TransportKeys(
                crate::RelayTransportKeyError::Malformed { .. }
            ))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn endpoint_manual_terminate_rejects_missing_san_hostname() {
        let tempdir = tempfile::tempdir().unwrap();
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["app.example.test".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let cert_file = tempdir.path().join("service.crt");
        let key_file = tempdir.path().join("service.key");
        fs::write(&cert_file, cert.pem()).unwrap();
        fs::write(&key_file, key.serialize_pem()).unwrap();

        let settings = EndpointConfig {
            managed_services: Default::default(),
            peers: Default::default(),
            max_visitor_streams: crate::visitor_capacity::DEFAULT_VISITOR_CAPACITY,
            graceful_shutdown_duration: std::time::Duration::from_secs(60),
            metrics_bind_addresses: Vec::new(),
            relay_addresses: vec![relay_address("tunnel.example.test")],
            relay_hostname: relay_hostname("tunnel.example.test"),
            relay_port: 443,
            log_level: LogLevel::Info,
            log_format: crate::LogFormat::Text,
            trace_export: None,
            relay_trust: crate::RelayTrust::System,
            identity_key: tempdir.path().join("endpoint-identity"),
            services: vec![ServiceConfig {
                name: "svc-9".to_owned(),
                public_hostnames: Some(vec![
                    public_hostname("app.example.test").into(),
                    public_hostname("api.example.test").into(),
                ]),
                backend_address: "127.0.0.1:8080".to_owned(),
                tls_mode: EndpointTlsMode::Terminate,
                proxy_protocol: None,
                certificate: Some(ServiceCertificateFiles {
                    cert_file,
                    key_file,
                }),
            }],
            acme: None,
            control: None,
            admission: crate::EndpointAdmission::Static,
            overrides: Default::default(),
        };

        let error = match super::load_termination_tls_configs(&settings).await {
            Ok(_) => panic!("expected SAN mismatch to fail"),
            Err(error) => error,
        };
        assert!(error.contains("api.example.test"), "{error}");
    }

    fn acme_endpoint_settings(tempdir: &tempfile::TempDir, hostname: &str) -> EndpointConfig {
        let identity = crate::generate_endpoint_identity().expect("identity");
        std::fs::write(
            tempdir.path().join("endpoint-identity"),
            &identity.private_key_pem,
        )
        .expect("identity key");
        EndpointConfig {
            managed_services: Default::default(),
            peers: Default::default(),
            max_visitor_streams: crate::visitor_capacity::DEFAULT_VISITOR_CAPACITY,
            graceful_shutdown_duration: std::time::Duration::from_secs(60),
            metrics_bind_addresses: Vec::new(),
            relay_addresses: vec![
                relay_address("tunnel-a.example.test"),
                relay_address("tunnel-b.example.test"),
            ],
            relay_hostname: relay_hostname("tunnel-a.example.test"),
            relay_port: 443,
            log_level: LogLevel::Off,
            log_format: crate::LogFormat::Text,
            trace_export: None,
            relay_trust: crate::RelayTrust::System,
            identity_key: tempdir.path().join("endpoint-identity"),
            services: vec![ServiceConfig {
                name: "svc-10".to_owned(),
                public_hostnames: Some(vec![public_hostname(hostname).into()]),
                backend_address: "127.0.0.1:8080".to_owned(),
                tls_mode: EndpointTlsMode::Terminate,
                proxy_protocol: None,
                certificate: None,
            }],
            acme: Some(EndpointAcmeConfig {
                email: Some("admin@example.test".to_owned()),
                directory: "https://acme-v02.api.letsencrypt.org/directory".to_owned(),
                directory_ca_file: None,
                state_directory: tempdir.path().join("acme-state"),
                state_directory_was_defaulted: false,
            }),
            control: None,
            admission: crate::EndpointAdmission::Static,
            overrides: Default::default(),
        }
    }

    /// Regression for #193: multi-address workers and reconnects must not rebuild Endpoint ACME.
    #[tokio::test]
    async fn endpoint_instance_prep_owns_acme_once_across_shared_tunnel_connects() {
        let tempdir = tempfile::tempdir().unwrap();
        let settings = acme_endpoint_settings(&tempdir, "app.example.test");

        let instance = EndpointInstancePrep::prepare(&settings)
            .await
            .expect("Endpoint-instance preparation should succeed without contacting ACME");
        assert_eq!(instance.acme_manager_count(), 1);

        // Shared workers must reuse the same Terminate-mode TLS resolver state.
        let tls_a = instance.live_services().load().tls().clone();
        let tls_b = instance.live_services().load().tls().clone();
        assert!(tls_a.default_server_config("app.example.test").is_some());
        assert!(
            tls_b
                .acme_challenge_server_config("app.example.test")
                .is_some()
        );
        assert!(std::ptr::eq(
            tls_a
                .default_server_config("app.example.test")
                .expect("default config")
                .as_ref(),
            tls_b
                .default_server_config("app.example.test")
                .expect("default config")
                .as_ref()
        ));

        // Rebuilding termination TLS (the old per-worker / per-reconnect path) yields a
        // separate manager set; Endpoint-instance ownership keeps the live count at one.
        let super::LoadedTerminationTls {
            acme_runtimes: duplicated,
            ..
        } = super::load_termination_tls_configs(&settings)
            .await
            .expect("second load still builds without network");
        assert_eq!(duplicated.len(), 1);
        assert_eq!(instance.acme_manager_count(), 1);

        instance.start_acme_once();
        instance.start_acme_once();
        instance.stop_acme().await;
        instance.stop_acme().await;
    }

    /// Completes an in-memory TLS handshake for `server_name` and returns the leaf the
    /// server presented, trusting only `trusted`.
    fn presented_leaf(
        server: &Arc<rustls::ServerConfig>,
        server_name: &str,
        trusted: &CertificateDer<'static>,
    ) -> Result<CertificateDer<'static>, rustls::Error> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(trusted.clone()).unwrap();
        let client_config = crate::crypto::client_config_builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut client = rustls::ClientConnection::new(
            Arc::new(client_config),
            server_name.to_owned().try_into().unwrap(),
        )?;
        let mut server = rustls::ServerConnection::new(Arc::clone(server))?;
        while client.is_handshaking() || server.is_handshaking() {
            let mut bytes = Vec::new();
            client.write_tls(&mut bytes).unwrap();
            server.read_tls(&mut bytes.as_slice()).unwrap();
            let server_result = server.process_new_packets();
            let mut bytes = Vec::new();
            server.write_tls(&mut bytes).unwrap();
            client.read_tls(&mut bytes.as_slice()).unwrap();
            client.process_new_packets()?;
            server_result?;
        }
        Ok(client.peer_certificates().unwrap()[0].clone().into_owned())
    }

    /// A Service with its own files serves them; another Service in the same config gets
    /// Endpoint ACME, which has nothing to serve before issuance.
    #[tokio::test]
    async fn endpoint_serves_own_files_and_uses_acme_for_the_other_terminate_services() {
        let tempdir = tempfile::tempdir().unwrap();
        let own = generate_simple_self_signed(vec!["own.example.test".to_owned()]).unwrap();
        let cert_file = tempdir.path().join("own.crt");
        let key_file = tempdir.path().join("own.key");
        fs::write(&cert_file, own.cert.pem()).unwrap();
        fs::write(&key_file, own.signing_key.serialize_pem()).unwrap();
        let mut settings = acme_endpoint_settings(&tempdir, "issued.example.test");
        settings.services.push(ServiceConfig {
            name: "svc-11".to_owned(),
            public_hostnames: Some(vec![public_hostname("own.example.test").into()]),
            backend_address: "127.0.0.1:8081".to_owned(),
            tls_mode: EndpointTlsMode::Terminate,
            proxy_protocol: None,
            certificate: Some(ServiceCertificateFiles {
                cert_file,
                key_file,
            }),
        });

        let super::LoadedTerminationTls {
            configs,
            acme_runtimes,
            ..
        } = super::load_termination_tls_configs(&settings)
            .await
            .unwrap();

        assert_eq!(acme_runtimes.len(), 1);
        let own_leaf = own.cert.der().clone();
        let own_config = configs.default_server_config("own.example.test").unwrap();
        assert_eq!(
            presented_leaf(own_config, "own.example.test", &own_leaf).unwrap(),
            own_leaf
        );
        assert!(
            configs
                .acme_challenge_server_config("own.example.test")
                .is_none()
        );
        let issued_config = configs
            .default_server_config("issued.example.test")
            .unwrap();
        assert!(presented_leaf(issued_config, "issued.example.test", &own_leaf).is_err());
        assert!(
            configs
                .acme_challenge_server_config("issued.example.test")
                .is_some()
        );
    }

    fn endpoint_settings_with_defaulted_acme_state_dir(
        identity_key: std::path::PathBuf,
        state_directory: std::path::PathBuf,
    ) -> EndpointConfig {
        EndpointConfig {
            managed_services: Default::default(),
            peers: Default::default(),
            max_visitor_streams: crate::visitor_capacity::DEFAULT_VISITOR_CAPACITY,
            graceful_shutdown_duration: std::time::Duration::from_secs(60),
            metrics_bind_addresses: Vec::new(),
            relay_addresses: vec![relay_address("tunnel.example.test")],
            relay_hostname: relay_hostname("tunnel.example.test"),
            relay_port: 443,
            log_level: LogLevel::Info,
            log_format: crate::LogFormat::Text,
            trace_export: None,
            relay_trust: crate::RelayTrust::System,
            identity_key,
            services: vec![ServiceConfig {
                name: "svc-12".to_owned(),
                public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
                backend_address: "127.0.0.1:443".to_owned(),
                tls_mode: EndpointTlsMode::Terminate,
                proxy_protocol: None,
                certificate: None,
            }],
            acme: Some(EndpointAcmeConfig {
                email: Some("admin@example.test".to_owned()),
                directory: "https://acme-v02.api.letsencrypt.org/directory".to_owned(),
                directory_ca_file: None,
                state_directory,
                state_directory_was_defaulted: true,
            }),
            control: None,
            admission: crate::EndpointAdmission::Static,
            overrides: Default::default(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn defaulted_endpoint_acme_state_dir_passes_the_relay_permission_check()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;

        let tempdir = tempfile::tempdir()?;
        let runewarp_state = tempdir.path().join("state/runewarp");
        let state_directory = runewarp_state.join("acme");
        let settings = endpoint_settings_with_defaulted_acme_state_dir(
            tempdir.path().join("endpoint-identity"),
            state_directory.clone(),
        );

        super::prepare_endpoint_acme_state_dir(&settings)?;

        for directory in [&runewarp_state, &state_directory] {
            let mode = std::fs::metadata(directory)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{}", directory.display());
        }
        crate::relay_certificate::private_state_directory(&state_directory)?;
        assert!(
            crate::relay_certificate::CertificateOwner::try_acquire(&state_directory)?.is_some()
        );
        Ok(())
    }

    /// Both roles start with a loose ACME state directory and cache file, log the same
    /// warnings apart from the role prefix, and leave the modes alone.
    #[cfg(unix)]
    #[test]
    fn both_roles_warn_alike_about_loose_acme_state_and_keep_running()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;

        use crate::private_permissions::test_support::captured_warnings;

        for defaulted in [true, false] {
            let tempdir = tempfile::tempdir()?;
            let state_directory = tempdir.path().join("acme");
            std::fs::create_dir(&state_directory)?;
            std::fs::set_permissions(&state_directory, std::fs::Permissions::from_mode(0o755))?;
            let cached = state_directory.join("cached_cert_example");
            std::fs::write(&cached, b"certificate")?;
            std::fs::set_permissions(&cached, std::fs::Permissions::from_mode(0o644))?;
            let mut settings = endpoint_settings_with_defaulted_acme_state_dir(
                tempdir.path().join("endpoint-identity"),
                state_directory.clone(),
            );
            if let Some(acme) = settings.acme.as_mut() {
                acme.state_directory_was_defaulted = defaulted;
            }

            let (endpoint, endpoint_warnings) =
                captured_warnings(|| super::prepare_endpoint_acme_state_dir(&settings));
            endpoint?;
            let (relay, relay_warnings) = captured_warnings(|| {
                crate::relay_certificate::CertificateOwner::try_acquire(&state_directory)
            });
            assert!(relay?.is_some());

            let endpoint_warnings: Vec<_> = endpoint_warnings
                .iter()
                .map(|line| line.strip_prefix("endpoint warning: ").unwrap_or(line))
                .collect();
            let relay_warnings: Vec<_> = relay_warnings
                .iter()
                .map(|line| line.strip_prefix("relay warning: ").unwrap_or(line))
                .collect();
            assert_eq!(endpoint_warnings.len(), 2, "{endpoint_warnings:?}");
            assert_eq!(endpoint_warnings, relay_warnings);
            assert_eq!(
                std::fs::metadata(&state_directory)?.permissions().mode() & 0o7777,
                0o755
            );
            assert_eq!(
                std::fs::metadata(&cached)?.permissions().mode() & 0o7777,
                0o644
            );
        }
        Ok(())
    }

    #[test]
    fn startup_surfaces_defaulted_relay_acme_state_dir_creation_failures()
    -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempfile::tempdir()?;
        let blocked_parent = tempdir.path().join("blocked");
        fs::write(&blocked_parent, "not a directory")?;
        let state_directory = blocked_parent.join("acme");
        let settings = RelayConfig {
            callers: Vec::new(),
            hostname: relay_hostname("tunnel.example.test"),
            log_level: LogLevel::Info,
            log_format: crate::LogFormat::Text,
            trace_export: None,
            certificate: RelayCertificateConfig::Acme {
                email: Some("admin@example.test".to_owned()),
                directory: "https://acme-v02.api.letsencrypt.org/directory".to_owned(),
                directory_ca_file: None,
                state_directory: state_directory.clone(),
                state_directory_was_defaulted: true,
            },
            visitor_bind_addresses: vec!["127.0.0.1:443".parse()?],
            tunnel_connection_bind_addresses: vec!["127.0.0.1:443".parse()?],
            visitor_listener_targets: vec![crate::listener_socket::ListenerBindTarget::explicit(
                "127.0.0.1:443".parse()?,
            )],
            tunnel_listener_targets: vec![crate::listener_socket::ListenerBindTarget::explicit(
                "127.0.0.1:443".parse()?,
            )],
            readiness_bind_addresses: Vec::new(),
            metrics_bind_addresses: Vec::new(),
            http_redirect_bind_addresses: Vec::new(),
            http_redirect_https_port: 443,
            graceful_shutdown_duration: std::time::Duration::from_secs(60),
            visitor_proxy_protocol: None,
            visitor_proxy_trusted_networks: Vec::new(),
            tunnels: Vec::new(),
            control: None,
            identity: None,
            transport_key_file: PathBuf::from("/nonexistent/relay-transport.key"),
            admission: RelayAdmission::Static,
            overrides: Default::default(),
        };

        let error = match super::prepare_default_relay_acme_state_dir(&settings) {
            Ok(()) => panic!("expected startup preparation to fail"),
            Err(error) => error,
        };

        assert!(matches!(
            error,
            RelayStartupError::CreateDirectory {
                field_name: "acme.state-dir",
                path,
                ..
            } if path == state_directory
        ));
        Ok(())
    }

    #[test]
    fn startup_surfaces_defaulted_endpoint_acme_state_dir_creation_failures()
    -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempfile::tempdir()?;
        let blocked_parent = tempdir.path().join("blocked");
        fs::write(&blocked_parent, "not a directory")?;
        let state_directory = blocked_parent.join("acme");
        let settings = EndpointConfig {
            managed_services: Default::default(),
            peers: Default::default(),
            max_visitor_streams: crate::visitor_capacity::DEFAULT_VISITOR_CAPACITY,
            graceful_shutdown_duration: std::time::Duration::from_secs(60),
            metrics_bind_addresses: Vec::new(),
            relay_addresses: vec![relay_address("tunnel.example.test")],
            relay_hostname: relay_hostname("tunnel.example.test"),
            relay_port: 443,
            log_level: LogLevel::Info,
            log_format: crate::LogFormat::Text,
            trace_export: None,
            relay_trust: crate::RelayTrust::System,
            identity_key: tempdir.path().join("endpoint-identity"),
            services: vec![ServiceConfig {
                name: "svc-13".to_owned(),
                public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
                backend_address: "127.0.0.1:443".to_owned(),
                tls_mode: EndpointTlsMode::Terminate,
                proxy_protocol: None,
                certificate: None,
            }],
            acme: Some(EndpointAcmeConfig {
                email: Some("admin@example.test".to_owned()),
                directory: "https://acme-v02.api.letsencrypt.org/directory".to_owned(),
                directory_ca_file: None,
                state_directory: state_directory.clone(),
                state_directory_was_defaulted: true,
            }),
            control: None,
            admission: crate::EndpointAdmission::Static,
            overrides: Default::default(),
        };

        let error = match super::prepare_endpoint_acme_state_dir(&settings) {
            Ok(()) => panic!("expected startup preparation to fail"),
            Err(error) => error,
        };

        assert!(matches!(
            error,
            EndpointStartupError::CreateDirectory {
                field_name: "acme.state-dir",
                path,
                ..
            } if path == state_directory
        ));
        Ok(())
    }

    #[tokio::test]
    async fn relay_startup_reports_visitor_listeners_failures()
    -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempfile::tempdir()?;
        write_manual_relay_certificate(tempdir.path())?;
        let occupied_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let visitor_bind_address = occupied_listener.local_addr()?;

        let error = match PreparedRelay::bind(
            &relay_settings(tempdir.path()),
            visitor_bind_address,
            "127.0.0.1:0".parse()?,
        )
        .await
        {
            Ok(_) => panic!("expected visitor listener bind failure"),
            Err(error) => error,
        };

        assert!(matches!(
            &error,
            RelayStartupError::Bind(source)
                if source.to_string().starts_with(&format!(
                    "failed to bind visitor-listeners {visitor_bind_address}:"
                ))
        ));
        let message = error.to_string();
        assert!(
            message.starts_with(&format!(
                "failed to bind visitor-listeners {visitor_bind_address}:"
            )),
            "{message}"
        );
        assert!(
            message.contains("Address already in use")
                || message.contains("address already in use"),
            "{message}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn relay_startup_reports_tunnel_listeners_failures()
    -> Result<(), Box<dyn std::error::Error>> {
        let tempdir = tempfile::tempdir()?;
        write_manual_relay_certificate(tempdir.path())?;
        let occupied_socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let tunnel_bind_address = occupied_socket.local_addr()?;

        let error = match PreparedRelay::bind(
            &relay_settings(tempdir.path()),
            "127.0.0.1:0".parse()?,
            tunnel_bind_address,
        )
        .await
        {
            Ok(_) => panic!("expected tunnel listener bind failure"),
            Err(error) => error,
        };

        assert!(matches!(
            &error,
            RelayStartupError::Bind(source)
                if source.to_string().starts_with(&format!(
                    "failed to bind tunnel-listeners {tunnel_bind_address}:"
                ))
        ));
        let message = error.to_string();
        assert!(
            message.starts_with(&format!(
                "failed to bind tunnel-listeners {tunnel_bind_address}:"
            )),
            "{message}"
        );
        assert!(
            message.contains("Address already in use")
                || message.contains("address already in use"),
            "{message}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn prepared_endpoint_connect_rejects_empty_relay_addresses_without_panicking() {
        let settings = EndpointConfig {
            managed_services: Default::default(),
            peers: Default::default(),
            max_visitor_streams: crate::visitor_capacity::DEFAULT_VISITOR_CAPACITY,
            graceful_shutdown_duration: std::time::Duration::from_secs(60),
            metrics_bind_addresses: Vec::new(),
            relay_addresses: Vec::new(),
            relay_hostname: relay_hostname("unassigned.invalid"),
            relay_port: 443,
            log_level: LogLevel::Info,
            log_format: crate::LogFormat::Text,
            trace_export: None,
            relay_trust: crate::RelayTrust::System,
            identity_key: PathBuf::from("/tmp/unused-endpoint-identity"),
            services: vec![ServiceConfig {
                name: "svc-14".to_owned(),
                public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
                backend_address: "127.0.0.1:8080".to_owned(),
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
                certificate: None,
            }],
            acme: None,
            control: Some(ControlConfig {
                address: ControlAddress::parse("control.example.test").unwrap(),
                trust: ControlTrust::System,
                expected_identity: None,
                installation_binding: None,
            }),
            admission: crate::EndpointAdmission::Managed,
            overrides: Default::default(),
        };

        let connect_error = match PreparedEndpoint::connect(&settings).await {
            Ok(_) => panic!("empty relay_addresses must not succeed"),
            Err(error) => error,
        };
        assert!(matches!(
            connect_error,
            EndpointStartupError::NoConfiguredRelayAddress
        ));
        assert_eq!(
            connect_error.to_string(),
            "endpoint config does not include any Relay addresses"
        );

        let connect_to_error = match PreparedEndpoint::connect_to(
            &settings,
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:443".parse().unwrap(),
        )
        .await
        {
            Ok(_) => panic!("empty relay_addresses must not succeed"),
            Err(error) => error,
        };
        assert!(matches!(
            connect_to_error,
            EndpointStartupError::NoConfiguredRelayAddress
        ));
    }

    fn relay_settings(certificate_directory: &Path) -> RelayConfig {
        RelayConfig {
            callers: Vec::new(),
            hostname: relay_hostname("tunnel.example.test"),
            log_level: LogLevel::Info,
            log_format: crate::LogFormat::Text,
            trace_export: None,
            certificate: RelayCertificateConfig::Manual {
                cert_file: certificate_directory.join(RELAY_CERT_FILENAME),
                key_file: certificate_directory.join(RELAY_KEY_FILENAME),
            },
            visitor_bind_addresses: vec!["127.0.0.1:0".parse().unwrap()],
            tunnel_connection_bind_addresses: vec!["127.0.0.1:0".parse().unwrap()],
            visitor_listener_targets: vec![crate::listener_socket::ListenerBindTarget::explicit(
                "127.0.0.1:0".parse().unwrap(),
            )],
            tunnel_listener_targets: vec![crate::listener_socket::ListenerBindTarget::explicit(
                "127.0.0.1:0".parse().unwrap(),
            )],
            readiness_bind_addresses: Vec::new(),
            metrics_bind_addresses: Vec::new(),
            http_redirect_bind_addresses: Vec::new(),
            http_redirect_https_port: 443,
            graceful_shutdown_duration: std::time::Duration::from_secs(60),
            visitor_proxy_protocol: None,
            visitor_proxy_trusted_networks: Vec::new(),
            tunnels: vec![RelayTunnelConfig {
                id: None,
                public_hostnames: vec![public_hostname("app.example.test").into()],
                authorized_endpoint_identities: vec![
                    EndpointIdentity::from_str(
                        "rw1qy352euf40x77qfrg4ncn27dauqjx3t83x4ummcpydzk0zdtehhs2rl57e",
                    )
                    .unwrap(),
                ],
                http_redirect: true,
                visitor_networks: None,
            }],
            control: None,
            identity: None,
            transport_key_file: certificate_directory.join("relay-transport.key"),
            admission: RelayAdmission::Static,
            overrides: Default::default(),
        }
    }

    fn write_manual_relay_certificate(directory: &Path) -> Result<(), Box<dyn std::error::Error>> {
        let signing_key = KeyPair::generate()?;
        let certificate = CertificateParams::new(vec!["tunnel.example.test".to_owned()])?
            .self_signed(&signing_key)?;
        fs::write(directory.join(RELAY_CERT_FILENAME), certificate.pem())?;
        fs::write(
            directory.join(RELAY_KEY_FILENAME),
            signing_key.serialize_pem(),
        )?;
        Ok(())
    }

    #[tokio::test]
    async fn relay_startup_skips_implicit_ipv6_default_with_warning_and_fails_explicit_ipv6_with_rollback()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::net::SocketAddr;
        use std::sync::Mutex;

        use crate::RelayRuntimeGeneration;
        use crate::private_permissions::test_support::captured_warnings_async;

        let tempdir = tempfile::tempdir()?;
        write_manual_relay_certificate(tempdir.path())?;
        let default_path = tempdir.path().join("default-relay.toml");
        fs::write(
            &default_path,
            format!(
                r#"
hostname = "tunnel.example.test"
cert-file = "{RELAY_CERT_FILENAME}"
key-file = "{RELAY_KEY_FILENAME}"

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qy352euf40x77qfrg4ncn27dauqjx3t83x4ummcpydzk0zdtehhs2rl57e"]
"#
            ),
        )?;
        let mut default_config = crate::load_relay_config(&default_path)?;
        default_config.transport_key_file = tempdir.path().join("relay-transport.key");

        let ipv4_only_tcp = |addr: SocketAddr| {
            if addr.is_ipv6() {
                Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "ipv6 disabled in test host",
                ))
            } else {
                crate::listener_socket::bind_tcp_listener(
                    SocketAddr::from(([127, 0, 0, 1], 0)),
                    crate::listener_socket::DEFAULT_TCP_BACKLOG,
                )
            }
        };
        let ipv4_only_udp = |addr: SocketAddr| {
            if addr.is_ipv6() {
                Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "ipv6 disabled in test host",
                ))
            } else {
                crate::listener_socket::bind_udp_socket(SocketAddr::from(([127, 0, 0, 1], 0)))
            }
        };

        // Omitted listener keys: config-driven startup skips implicit [::]:443 with warnings and
        // leaves the IPv4 visitor and tunnel listeners bound.
        let (result, warnings) =
            captured_warnings_async(crate::relay::with_listener_bind_overrides(
                ipv4_only_tcp,
                ipv4_only_udp,
                crate::RelayRuntime::prepare_configured(
                    &default_config,
                    RelayRuntimeGeneration::generate(),
                ),
            ))
            .await;
        let runtime = result.map_err(|err| err.to_string())?;
        assert_eq!(runtime.visitor_addrs()?.len(), 1);
        assert!(runtime.visitor_addr()?.is_ipv4());
        assert_eq!(runtime.tunnel_addrs()?.len(), 1);
        assert!(runtime.tunnel_addr()?.is_ipv4());
        assert!(
            warnings
                .iter()
                .any(|line| line.contains("config-key=visitor-listeners")
                    && line.contains("bind-address=[::]:443")),
            "expected visitor-listeners IPv6 skip warning: {warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|line| line.contains("config-key=tunnel-listeners")
                    && line.contains("bind-address=[::]:443")),
            "expected tunnel-listeners IPv6 skip warning: {warnings:?}"
        );
        drop(runtime);

        // Caller-supplied addresses passed to prepare_listeners are always explicit even when
        // they equal the defaults, so they must fail rather than skip.
        let (explicit_call_result, explicit_call_warnings) =
            captured_warnings_async(crate::relay::with_listener_bind_overrides(
                ipv4_only_tcp,
                ipv4_only_udp,
                crate::RelayRuntime::prepare_listeners(
                    &default_config,
                    default_config.visitor_bind_addresses.clone(),
                    default_config.tunnel_connection_bind_addresses.clone(),
                    RelayRuntimeGeneration::generate(),
                ),
            ))
            .await;
        assert!(
            explicit_call_result.is_err(),
            "explicitly passed listener addresses must never inherit implicit skip"
        );
        assert!(
            !explicit_call_warnings
                .iter()
                .any(|line| line.contains("relay default IPv6 listener skipped")),
            "explicitly passed addresses must not emit skip warning: {explicit_call_warnings:?}"
        );

        // Explicit ["0.0.0.0:443", "[::]:443"] in relay.toml must fail startup on IPv6 error
        // and roll back the earlier IPv4 reservation (verified by rebinding the same IPv4 addr).
        let explicit_path = tempdir.path().join("explicit-relay.toml");
        fs::write(
            &explicit_path,
            format!(
                r#"
hostname = "tunnel.example.test"
cert-file = "{RELAY_CERT_FILENAME}"
key-file = "{RELAY_KEY_FILENAME}"
visitor-listeners = ["0.0.0.0:443", "[::]:443"]
tunnel-listeners = ["0.0.0.0:443", "[::]:443"]

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qy352euf40x77qfrg4ncn27dauqjx3t83x4ummcpydzk0zdtehhs2rl57e"]
"#
            ),
        )?;
        let mut explicit_config = crate::load_relay_config(&explicit_path)?;
        explicit_config.transport_key_file = tempdir.path().join("relay-transport.key");
        let bound_ipv4 = Arc::new(Mutex::new(None::<SocketAddr>));
        let bound_ipv4_for_bind = bound_ipv4.clone();
        let (explicit_result, explicit_warnings) =
            captured_warnings_async(crate::relay::with_listener_bind_overrides(
                move |addr| {
                    if addr.is_ipv6() {
                        Err(io::Error::new(
                            io::ErrorKind::AddrNotAvailable,
                            "ipv6 disabled in test host",
                        ))
                    } else {
                        let listener = crate::listener_socket::bind_tcp_listener(
                            SocketAddr::from(([127, 0, 0, 1], 0)),
                            crate::listener_socket::DEFAULT_TCP_BACKLOG,
                        )?;
                        *bound_ipv4_for_bind.lock().unwrap() = Some(listener.local_addr()?);
                        Ok(listener)
                    }
                },
                ipv4_only_udp,
                crate::RelayRuntime::prepare_configured(
                    &explicit_config,
                    RelayRuntimeGeneration::generate(),
                ),
            ))
            .await;
        let error = match explicit_result {
            Ok(_) => panic!("explicit IPv6 bind failure must stop startup"),
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("failed to bind visitor-listeners [::]:443:"),
            "unexpected explicit IPv6 failure: {error}"
        );
        assert!(
            !explicit_warnings
                .iter()
                .any(|line| line.contains("relay default IPv6 listener skipped")),
            "explicit IPv6 failure must not emit skip warning: {explicit_warnings:?}"
        );
        let released_ipv4 = bound_ipv4
            .lock()
            .unwrap()
            .expect("IPv4 listener bound before IPv6 failed");
        let rebound = std::net::TcpListener::bind(released_ipv4);
        assert!(
            rebound.is_ok(),
            "earlier IPv4 listener {released_ipv4} must be released on rollback: {:?}",
            rebound.err()
        );
        Ok(())
    }
}
