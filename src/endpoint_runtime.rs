use std::error::Error;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use crate::endpoint::{AddressController, AddressWorkerFactory, AddressWorkerHooks};
use crate::{EndpointAdmission, EndpointInstancePrep, ShutdownMode};
use tokio::sync::oneshot;

pub struct EndpointRuntime {
    settings: Arc<crate::EndpointConfig>,
    instance: Arc<EndpointInstancePrep>,
    local_bind_addr: SocketAddr,
    metrics_listeners: Vec<crate::metrics::MetricsListener>,
    reloads: Option<(crate::ConfigReloadRequests, crate::EndpointConfigSource)>,
}

impl EndpointRuntime {
    /// Prepare an Endpoint runtime.
    ///
    /// Dual-stack Relay dialing binds a fresh family-specific ephemeral UDP socket (`IPV6_V6ONLY`
    /// on IPv6) per address attempt, so `local_bind_addr` is retained only for API compatibility.
    pub async fn prepare(
        settings: &crate::EndpointConfig,
        local_bind_addr: SocketAddr,
    ) -> Result<Self, crate::EndpointStartupError> {
        let settings = Arc::new(settings.clone());
        crate::private_permissions::warn_if_loose(
            "endpoint",
            crate::private_permissions::PrivatePath::IdentityKey,
            &settings.identity_key,
        );
        let instance = EndpointInstancePrep::prepare(settings.as_ref()).await?;
        // Never fatal: each metrics listener binds independently and a failure disables only that listener.
        let mut metrics_listeners = Vec::new();
        for &bind_addr in &settings.metrics_bind_addresses {
            if let Some(listener) = crate::metrics::MetricsListener::bind(
                "endpoint",
                "metrics-listeners",
                bind_addr,
                instance.stream_budget().metrics().collector(),
            )
            .await
            {
                metrics_listeners.push(listener);
            }
        }
        Ok(Self {
            settings,
            instance,
            local_bind_addr,
            metrics_listeners,
            reloads: None,
        })
    }

    /// Apply config reloads from `requests` while running. `source` holds the inputs the
    /// runtime's config was resolved from; each reload re-reads them and replaces the Services
    /// snapshot and, in Static mode, the Relay addresses. Once shutdown starts, waiting requests are discarded and a reload already
    /// applying finishes.
    pub fn with_config_reloads(
        mut self,
        requests: crate::ConfigReloadRequests,
        source: crate::EndpointConfigSource,
    ) -> Self {
        self.reloads = Some((requests, source));
        self
    }

    /// First bound metrics scrape address, if `metrics-listeners` bound at least one listener.
    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_listeners
            .first()
            .map(crate::metrics::MetricsListener::local_addr)
    }

    /// Bound metrics scrape addresses in configuration order, omitting any listener that failed to bind.
    pub fn metrics_addrs(&self) -> Vec<SocketAddr> {
        self.metrics_listeners
            .iter()
            .map(crate::metrics::MetricsListener::local_addr)
            .collect()
    }

    /// Local certificate diagnostics for assigned Terminate-mode hostnames, separate from
    /// routing and without claiming external reachability.
    pub fn certificate_statuses(&self) -> Vec<crate::LocalCertificateStatus> {
        self.instance.certificate_statuses()
    }

    /// Run until `shutdown_signal` resolves with the shutdown mode.
    pub async fn run<F>(self, shutdown_signal: F) -> Result<(), Box<dyn Error>>
    where
        F: Future<Output = io::Result<ShutdownMode>>,
    {
        self.run_with_escalation(shutdown_signal, std::future::pending())
            .await
    }

    /// Run until `shutdown_signal`. After a graceful start, `escalation` resolving switches the
    /// shutdown to Fast, closing every remaining Tunnel connection at once.
    pub async fn run_with_escalation<F, E>(
        self,
        shutdown_signal: F,
        escalation: E,
    ) -> Result<(), Box<dyn Error>>
    where
        F: Future<Output = io::Result<ShutdownMode>>,
        E: Future<Output = ()>,
    {
        let Self {
            settings,
            instance,
            local_bind_addr,
            metrics_listeners,
            reloads,
        } = self;
        instance.start_acme_once();
        let reloads = reloads.map(|(requests, source)| {
            (
                requests,
                instance.config_reloader(source, settings.as_ref().clone()),
            )
        });

        let result = run_endpoint(
            Arc::clone(&settings),
            Arc::clone(&instance),
            local_bind_addr,
            shutdown_signal,
            escalation,
            reloads,
        )
        .await;
        instance.stop_acme().await;
        drop(metrics_listeners);
        result
    }
}

type EndpointReloads = (
    crate::ConfigReloadRequests,
    crate::endpoint::EndpointConfigReloader,
);

/// Serve `reloads` beside the Endpoint until its shutdown starts or the returned sender drops,
/// which the caller holds for as long as the Endpoint runs. A reload already applying finishes
/// on its own.
fn spawn_reloads(
    reloads: Option<EndpointReloads>,
    shutdown: &crate::endpoint::AddressControllerShutdown,
) -> Option<oneshot::Sender<()>> {
    reloads.map(|(requests, reloader)| {
        let (stop_tx, stop_rx) = oneshot::channel();
        tokio::spawn(reloader.serve(requests, shutdown.orderly().clone(), stop_rx));
        stop_tx
    })
}

async fn run_endpoint<F, E>(
    settings: Arc<crate::EndpointConfig>,
    instance: Arc<EndpointInstancePrep>,
    local_bind_addr: SocketAddr,
    shutdown_signal: F,
    escalation: E,
    reloads: Option<EndpointReloads>,
) -> Result<(), Box<dyn Error>>
where
    F: Future<Output = io::Result<ShutdownMode>>,
    E: Future<Output = ()>,
{
    match settings.admission {
        EndpointAdmission::Managed => {
            let control = settings.control.as_ref().ok_or_else(|| {
                io::Error::other("managed Endpoint admission requires Control config")
            })?;
            run_managed_endpoint(
                Arc::clone(&settings),
                Arc::clone(&instance),
                control,
                local_bind_addr,
                shutdown_signal,
                escalation,
                reloads,
            )
            .await
        }
        EndpointAdmission::Static => {
            let factory = production_endpoint_address_worker_factory(
                Arc::clone(&settings),
                Arc::clone(&instance),
                local_bind_addr,
            );
            let mut controller = AddressController::for_static(factory)
                .with_graceful_shutdown_duration(settings.graceful_shutdown_duration);
            controller.seed_configured(settings.relay_addresses.clone());
            let shutdown = controller.shutdown_handle();
            let reloads = reloads.map(|(requests, reloader)| match controller.static_relays() {
                Some(relays) => (requests, reloader.with_static_relays(relays)),
                None => (requests, reloader),
            });
            let _reloads = spawn_reloads(reloads, &shutdown);

            let runtime = controller.run();
            tokio::pin!(runtime);
            tokio::pin!(shutdown_signal);
            let endpoint_result = tokio::select! {
                result = &mut runtime => result,
                signal_result = &mut shutdown_signal => {
                    begin_shutdown(&shutdown, signal_result.as_ref().ok().copied());
                    let runtime_result =
                        finish_with_escalation(runtime, escalation, &shutdown).await;
                    signal_result?;
                    runtime_result
                }
            };
            endpoint_result.map_err(|error| Box::new(io::Error::other(error)) as Box<dyn Error>)
        }
    }
}

/// Start Endpoint shutdown in the signalled mode; a failed signal listener forces Fast.
fn begin_shutdown(
    shutdown: &crate::endpoint::AddressControllerShutdown,
    mode: Option<ShutdownMode>,
) {
    let mode = mode.unwrap_or(ShutdownMode::Fast);
    if mode == ShutdownMode::Graceful {
        crate::runtime_log::endpoint_graceful_shutdown_started();
    }
    shutdown.begin(mode);
}

/// Drive `runtime` to completion, escalating to Fast if `escalation` resolves first.
async fn finish_with_escalation<R, E>(
    runtime: R,
    escalation: E,
    shutdown: &crate::endpoint::AddressControllerShutdown,
) -> R::Output
where
    R: Future,
    E: Future<Output = ()>,
{
    tokio::pin!(runtime);
    tokio::select! {
        result = &mut runtime => result,
        () = escalation => {
            if shutdown.begin(ShutdownMode::Fast) == crate::ShutdownTransition::EscalatedToFast {
                crate::runtime_log::endpoint_orderly_shutdown_escalated();
            }
            runtime.await
        }
    }
}

fn production_endpoint_address_worker_factory(
    settings: Arc<crate::EndpointConfig>,
    instance: Arc<EndpointInstancePrep>,
    local_bind_addr: SocketAddr,
) -> AddressWorkerFactory {
    Arc::new(move |relay_address, control| {
        let dial = Arc::new(crate::EndpointTunnelAttempt::new(
            Arc::clone(&settings),
            Arc::clone(&instance),
            local_bind_addr,
        ));
        Box::pin(async move {
            crate::endpoint::run_address_worker_with_reconnect_policy(
                relay_address,
                control,
                dial,
                Arc::new(RuntimeEndpointReadyHooks),
            )
            .await
        })
    })
}

struct RuntimeEndpointReadyHooks;

impl AddressWorkerHooks for RuntimeEndpointReadyHooks {
    fn on_endpoint_ready(&self, configured_relay_addr: &str) {
        crate::runtime_log::endpoint_ready(configured_relay_addr);
    }
}

async fn run_managed_endpoint<F, E>(
    settings: Arc<crate::EndpointConfig>,
    instance: Arc<EndpointInstancePrep>,
    control: &crate::ControlConfig,
    local_bind_addr: SocketAddr,
    shutdown_signal: F,
    escalation: E,
    reloads: Option<EndpointReloads>,
) -> Result<(), Box<dyn Error>>
where
    F: Future<Output = io::Result<ShutdownMode>>,
    E: Future<Output = ()>,
{
    let factory = production_endpoint_address_worker_factory(
        Arc::clone(&settings),
        Arc::clone(&instance),
        local_bind_addr,
    );
    let (controller, adapter) = AddressController::for_managed(factory);
    let mut adapter = adapter.with_instance(&instance);
    let mut controller =
        controller.with_graceful_shutdown_duration(settings.graceful_shutdown_duration);
    let shutdown = controller.shutdown_handle();
    let _reloads = spawn_reloads(reloads, &shutdown);

    let material = crate::SessionMaterial {
        control_hostname: control.address.hostname().as_str().to_owned(),
        trust: control.trust.clone(),
        identity: crate::ControlRoleIdentityMaterial::endpoint(settings.identity_key.clone()),
    };
    let mut session = crate::ManagedSession::new(
        control.address.clone(),
        crate::ManagedSessionRole::Endpoint(crate::EndpointSessionRole::Hosting),
        material,
    )?;
    if session.process_identity() != instance.process_identity() {
        return Err(Box::new(io::Error::other(
            crate::identity::format_identity_change_error(
                crate::IdentityRole::Endpoint,
                instance.process_identity(),
                session.process_identity(),
            ),
        )));
    }

    crate::runtime_log::managed_session_waiting(crate::ManagedSessionRole::Endpoint(
        crate::EndpointSessionRole::Hosting,
    ));

    let (session_stop_tx, session_stop_rx) = oneshot::channel();
    let session_runtime = session.run(
        &mut adapter,
        |event| async move {
            crate::runtime_log::managed_session_event(
                crate::ManagedSessionRole::Endpoint(crate::EndpointSessionRole::Hosting),
                &event,
            );
        },
        async move {
            tokio::select! {
                signal_result = shutdown_signal => {
                    EndpointSessionCompletion::ShutdownSignal(signal_result)
                }
                _ = session_stop_rx => EndpointSessionCompletion::ControllerStopped,
            }
        },
    );
    let runtime = controller.run();
    coordinate_managed_endpoint(
        runtime,
        session_runtime,
        shutdown,
        session_stop_tx,
        escalation,
    )
    .await
}

enum EndpointSessionCompletion {
    ShutdownSignal(io::Result<ShutdownMode>),
    ControllerStopped,
}

async fn coordinate_managed_endpoint<Controller, Session, Escalation>(
    controller: Controller,
    session: Session,
    shutdown: crate::endpoint::AddressControllerShutdown,
    session_stop: oneshot::Sender<()>,
    escalation: Escalation,
) -> Result<(), Box<dyn Error>>
where
    Controller: Future<Output = Result<(), String>>,
    Session: Future<Output = Result<EndpointSessionCompletion, crate::ManagedSessionRunError>>,
    Escalation: Future<Output = ()>,
{
    tokio::pin!(controller);
    tokio::pin!(session);
    tokio::select! {
        result = &mut controller => {
            let _ = session_stop.send(());
            let _ = session.await;
            result.map_err(|error| Box::new(io::Error::other(error)) as Box<dyn Error>)
        }
        completion = &mut session => {
            match completion {
                Ok(EndpointSessionCompletion::ShutdownSignal(signal_result)) => {
                    begin_shutdown(&shutdown, signal_result.as_ref().ok().copied());
                    let runtime_result = finish_with_escalation(controller, escalation, &shutdown)
                        .await
                        .map_err(|error| Box::new(io::Error::other(error)) as Box<dyn Error>);
                    signal_result?;
                    runtime_result?;
                    Ok(())
                }
                Ok(EndpointSessionCompletion::ControllerStopped) => {
                    shutdown.request();
                    let _ = controller.await;
                    Err(Box::new(io::Error::other(
                        "managed Endpoint session stopped unexpectedly",
                    )))
                }
                Err(session_error) => {
                    shutdown.clone().request();
                    let _ = finish_with_escalation(controller, escalation, &shutdown).await;
                    Err(Box::new(session_error))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use rustls::RootCertStore;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::oneshot;
    use tokio::time::{sleep, timeout};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use crate::endpoint::{
        AddressController, AddressWorkerControl, wait_for_retry_delay, wait_for_shutdown,
    };
    use crate::{
        EndpointAdmission, EndpointConfig, EndpointTlsMode, LogLevel, PublicHostname, Relay,
        RelayAddress, RelayAdmission, RelayAuthorization, RelayBindConfig, RelayHostname,
        RelayTunnelConfig, ServiceConfig, ShutdownMode, generate_endpoint_identity,
        make_relay_tunnel_h3_config,
    };

    use super::{EndpointRuntime, EndpointSessionCompletion, coordinate_managed_endpoint};

    #[tokio::test]
    async fn managed_controller_failure_stops_and_awaits_session_before_returning() {
        let controller = AddressController::new();
        let shutdown = controller.shutdown_handle();
        let (stop_tx, stop_rx) = oneshot::channel();
        let session_finished = Arc::new(AtomicBool::new(false));
        let observed_finished = Arc::clone(&session_finished);

        let result = coordinate_managed_endpoint(
            async { Err("controller failed".to_owned()) },
            async move {
                let _ = stop_rx.await;
                observed_finished.store(true, Ordering::SeqCst);
                Ok(EndpointSessionCompletion::ControllerStopped)
            },
            shutdown,
            stop_tx,
            std::future::pending(),
        )
        .await;

        assert_eq!(result.unwrap_err().to_string(), "controller failed");
        assert!(session_finished.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn hosting_conflict_exit_shuts_down_controller_and_returns_actionable_error() {
        let (mut controller, _adapter) =
            AddressController::for_managed(Arc::new(|_, _| Box::pin(async { Ok(()) })));
        let shutdown = controller.shutdown_handle();
        let (stop_tx, _stop_rx) = oneshot::channel();
        let controller_stopped = Arc::new(AtomicBool::new(false));
        let observed_stopped = Arc::clone(&controller_stopped);

        let result = coordinate_managed_endpoint(
            async move {
                controller.run().await?;
                observed_stopped.store(true, Ordering::SeqCst);
                Ok(())
            },
            async { Err(crate::ManagedSessionRunError::HostingSlotOccupied { attempts: 5 }) },
            shutdown,
            stop_tx,
            std::future::pending(),
        )
        .await;

        let message = result.unwrap_err().to_string();
        assert!(message.contains("409 Conflict"), "{message}");
        assert!(message.contains("5"), "{message}");
        assert!(controller_stopped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn wait_for_retry_delay_completes_when_the_delay_elapses() {
        let (control, mut controller) = spawn_idle_worker_control().await;
        assert!(wait_for_retry_delay(Duration::ZERO, &control).await);
        controller.request_shutdown();
        controller.run_until_idle().await.unwrap();
    }

    #[tokio::test]
    async fn wait_for_retry_delay_stops_when_shutdown_arrives_first() {
        let (control, mut controller) = spawn_idle_worker_control().await;
        let wait = tokio::spawn({
            let control = control.clone();
            async move { wait_for_retry_delay(Duration::from_secs(60), &control).await }
        });
        tokio::task::yield_now().await;
        controller.request_shutdown();
        assert!(!wait.await.unwrap());
        controller.run_until_idle().await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires local socket binding"]
    async fn endpoint_runtime_keeps_serving_through_a_healthy_relay_address_when_another_fails()
    -> io::Result<()> {
        let (backend_cert, backend_key) = make_self_signed_cert("app.example.test")?;
        let backend_listener = TcpListener::bind(localhost(0)).await?;
        let backend_address = backend_listener.local_addr()?;
        let backend_acceptor = TlsAcceptor::from(Arc::new(
            crate::crypto::server_config_builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![backend_cert.clone()],
                    private_key_from_der(&backend_key),
                )
                .map_err(io::Error::other)?,
        ));
        let backend_task = tokio::spawn(async move {
            loop {
                let (tcp_stream, _) = backend_listener.accept().await?;
                let mut tls_stream = backend_acceptor.accept(tcp_stream).await?;
                let mut request = [0_u8; 4];
                tls_stream.read_exact(&mut request).await?;
                if &request != b"ping" {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected backend request",
                    ));
                }
                tls_stream.write_all(b"pong").await?;
                tls_stream.shutdown().await?;
            }
            #[allow(unreachable_code)]
            Ok::<(), io::Error>(())
        });

        let certified_relay = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .map_err(io::Error::other)?;
        let relay_cert_pem = certified_relay.cert.pem();
        let relay_cert = CertificateDer::from(certified_relay.cert);
        let relay_key = certified_relay.signing_key.serialize_der();
        let endpoint_identity = generate_endpoint_identity().map_err(io::Error::other)?;
        let authorization = RelayAuthorization::from_static_tunnels(
            &relay_hostname("localhost"),
            &[RelayTunnelConfig {
                id: None,
                public_hostnames: vec![public_hostname("app.example.test").into()],
                authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            }],
        )
        .unwrap();
        let relay = Relay::bind(RelayBindConfig {
            visitor_bind_addrs: vec![localhost(0)],
            tunnel_connection_bind_addrs: vec![localhost(0)],
            readiness_bind_addrs: Vec::new(),
            metrics_bind_addrs: Vec::new(),
            relay_hostname: relay_hostname("localhost"),
            authorization: authorization.clone(),
            visitor_tls_config: None,
            quic_server_config: make_relay_tunnel_h3_config(
                vec![relay_cert.clone()],
                private_key_from_der(&relay_key),
                Arc::new(authorization.clone()),
            )
            .map_err(io::Error::other)?,
            admission: RelayAdmission::Static,
            transport_keys: crate::RelayTransportKeys::generate(),
        })
        .await
        .map_err(io::Error::other)?;
        let visitor_addr = relay.visitor_addr()?;
        let tunnel_addr = relay.tunnel_addr()?;
        let relay_task = tokio::spawn(relay.run());

        let tempdir = tempdir()?;
        fs::write(tempdir.path().join("relay-ca.pem"), relay_cert_pem)?;
        fs::write(
            tempdir.path().join("endpoint.key"),
            &endpoint_identity.private_key_pem,
        )?;

        let unused_udp = std::net::UdpSocket::bind(localhost(0))?;
        let failing_port = unused_udp.local_addr()?.port();
        drop(unused_udp);
        let valid_relay_address = RelayAddress::parse(&format!("localhost:{}", tunnel_addr.port()))
            .map_err(io::Error::other)?;
        let failing_relay_address =
            RelayAddress::parse(&format!("localhost:{failing_port}")).map_err(io::Error::other)?;
        let settings = EndpointConfig {
            managed_services: Default::default(),
            peers: Default::default(),
            max_visitor_streams: crate::visitor_capacity::DEFAULT_VISITOR_CAPACITY,
            graceful_shutdown_duration: std::time::Duration::from_secs(60),
            metrics_bind_addresses: Vec::new(),
            relay_addresses: vec![failing_relay_address.clone(), valid_relay_address.clone()],
            relay_hostname: failing_relay_address.hostname().clone(),
            relay_port: failing_relay_address.port(),
            log_level: LogLevel::Off,
            log_format: crate::LogFormat::Text,
            trace_export: None,
            relay_trust: crate::RelayTrust::CaFile(tempdir.path().join("relay-ca.pem")),
            identity_key: tempdir.path().join("endpoint.key"),
            services: vec![ServiceConfig {
                name: "svc-0".to_owned(),
                public_hostnames: None,
                backend_address: backend_address.to_string(),
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
                certificate: None,
            }],
            acme: None,
            control: None,
            admission: EndpointAdmission::Static,
            overrides: Default::default(),
        };

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let runtime = EndpointRuntime::prepare(&settings, localhost(0))
            .await
            .unwrap();
        let endpoint_future = runtime.run(async move {
            let _ = shutdown_rx.await;
            Ok(ShutdownMode::Graceful)
        });
        tokio::pin!(endpoint_future);

        for _ in 0..20 {
            tokio::select! {
                endpoint_result = &mut endpoint_future => {
                    return Err(io::Error::other(format!(
                        "endpoint runtime exited before healthy address served traffic: {}",
                        endpoint_result.err().map(|error| error.to_string()).unwrap_or_else(|| "unexpected clean exit".to_owned())
                    )));
                }
                _ = sleep(Duration::from_millis(100)) => {
                    if let Ok(response) =
                        wait_for_tls_response(visitor_addr, &backend_cert, "app.example.test").await
                    {
                        assert_eq!(response, *b"pong");
                        shutdown_tx
                            .send(())
                            .map_err(|_| io::Error::other("failed to stop endpoint runtime"))?;
                        timeout(Duration::from_secs(5), &mut endpoint_future)
                            .await
                            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "endpoint shutdown timed out"))?
                            .map_err(|error| io::Error::other(error.to_string()))?;
                        backend_task.abort();
                        relay_task.abort();
                        let _ = backend_task.await;
                        let _ = relay_task.await;
                        return Ok(());
                    }
                }
            }
        }

        backend_task.abort();
        relay_task.abort();
        let _ = backend_task.await;
        let _ = relay_task.await;
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "healthy relay address never became ready",
        ))
    }

    async fn spawn_idle_worker_control() -> (AddressWorkerControl, AddressController) {
        let mut controller = AddressController::new();
        let (control_tx, control_rx) = oneshot::channel();
        assert!(controller.add(
            RelayAddress::parse("tunnel.example.test").unwrap(),
            move |_address, control| {
                async move {
                    let _ = control_tx.send(control.clone());
                    wait_for_shutdown(&control).await;
                    Ok(())
                }
            }
        ));
        let control = control_rx.await.unwrap();
        (control, controller)
    }

    fn localhost(port: u16) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, port))
    }

    fn public_hostname(hostname: &str) -> PublicHostname {
        PublicHostname::try_from(hostname).expect("test public hostname should parse")
    }

    fn relay_hostname(hostname: &str) -> RelayHostname {
        RelayHostname::try_from(hostname).expect("test relay hostname should parse")
    }

    fn private_key_from_der(der: &[u8]) -> PrivateKeyDer<'static> {
        PrivatePkcs8KeyDer::from(der.to_vec()).into()
    }

    fn make_self_signed_cert(hostname: &str) -> io::Result<(CertificateDer<'static>, Vec<u8>)> {
        let certified = rcgen::generate_simple_self_signed(vec![hostname.to_owned()])
            .map_err(io::Error::other)?;
        Ok((
            CertificateDer::from(certified.cert),
            certified.signing_key.serialize_der(),
        ))
    }

    fn root_store_with(certificate: &CertificateDer<'static>) -> io::Result<RootCertStore> {
        let mut roots = RootCertStore::empty();
        roots.add(certificate.clone()).map_err(io::Error::other)?;
        Ok(roots)
    }

    async fn wait_for_tls_response(
        visitor_addr: SocketAddr,
        backend_cert: &CertificateDer<'static>,
        server_name: &str,
    ) -> io::Result<[u8; 4]> {
        let connector = TlsConnector::from(Arc::new(
            crate::crypto::client_config_builder()
                .with_root_certificates(root_store_with(backend_cert)?)
                .with_no_client_auth(),
        ));
        let tcp_stream = TcpStream::connect(visitor_addr).await?;
        let mut tls_stream = connector
            .connect(
                ServerName::try_from(server_name.to_owned()).map_err(io::Error::other)?,
                tcp_stream,
            )
            .await?;
        tls_stream.write_all(b"ping").await?;
        let mut response = [0_u8; 4];
        tls_stream.read_exact(&mut response).await?;
        Ok(response)
    }
}

#[cfg(test)]
mod capacity_tests {
    use super::EndpointRuntime;

    #[tokio::test]
    async fn static_and_managed_runtimes_share_the_configured_instance_budget() {
        for managed in [false, true] {
            let directory = tempfile::tempdir().expect("directory");
            std::fs::write(
                directory.path().join("endpoint.key"),
                crate::IdentityKey::generate().expect("key").to_pem(),
            )
            .expect("identity key");
            let path = directory.path().join("config.toml");
            let admission = if managed {
                "control = \"control.example.test\"\n"
            } else {
                "relays = [\"relay.example.test\"]\n"
            };
            std::fs::write(&path, format!("{admission}max-visitor-streams = 512\nidentity-key = \"endpoint.key\"\n[[service]]\nname = \"default\"\nvisitor-hostnames = [\"*\"]\nbackend = \"tcp://localhost:8443\"\n")).expect("config");
            let settings = crate::load_endpoint_config(&path).expect("valid settings");
            let runtime =
                EndpointRuntime::prepare(&settings, "127.0.0.1:0".parse().expect("address"))
                    .await
                    .expect("runtime");
            let budget = runtime.instance.stream_budget();
            assert_eq!(
                budget.limits().max_stream_handlers,
                512,
                "managed={managed}"
            );
            let semaphore = budget.semaphore();
            let permits = semaphore
                .try_acquire_many(512)
                .expect("configured capacity");
            assert!(semaphore.try_acquire().is_err());
            drop(permits);
        }
    }
}

#[cfg(test)]
mod metrics_listener_tests {
    use std::io;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::time::timeout;

    use super::EndpointRuntime;

    fn endpoint_settings(
        dir: &std::path::Path,
        metrics_bind_addresses: Vec<SocketAddr>,
    ) -> crate::EndpointConfig {
        std::fs::write(
            dir.join("endpoint.key"),
            crate::IdentityKey::generate().expect("key").to_pem(),
        )
        .expect("identity key");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            "relays = [\"relay.example.test\"]\nidentity-key = \"endpoint.key\"\n[[service]]\nname = \"default\"\nvisitor-hostnames = [\"*\"]\nbackend = \"tcp://localhost:8443\"\n",
        )
        .expect("config");
        let mut settings = crate::load_endpoint_config(&path).expect("valid settings");
        settings.metrics_bind_addresses = metrics_bind_addresses;
        settings
    }

    async fn scrape_status(address: SocketAddr) -> io::Result<String> {
        let mut stream = timeout(Duration::from_secs(2), TcpStream::connect(address))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))??;
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: metrics\r\n\r\n")
            .await?;
        let mut response = String::new();
        timeout(Duration::from_secs(2), stream.read_to_string(&mut response))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "read timed out"))??;
        Ok(response)
    }

    #[tokio::test]
    async fn ipv4_and_ipv6_wildcard_metrics_listeners_bind_on_same_port()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let mut last_bound = Vec::new();
        for _ in 0..5 {
            let probe = std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))?;
            let port = probe.local_addr()?.port();
            drop(probe);
            let expected = vec![
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)),
                SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)),
            ];
            let settings = endpoint_settings(directory.path(), expected.clone());
            let runtime =
                EndpointRuntime::prepare(&settings, SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                    .await?;
            let bound = runtime.metrics_addrs();
            if bound == expected {
                return Ok(());
            }
            last_bound = bound;
        }
        Err(format!("expected both wildcard metrics listeners to bind, got {last_bound:?}").into())
    }

    #[tokio::test]
    async fn lone_ipv6_metrics_listener_leaves_ipv4_free_and_serves_ipv6()
    -> Result<(), Box<dyn std::error::Error>> {
        // Hold the IPv4 side before Endpoint binds, then release and rebind it so parallel tests
        // cannot claim the port and both Linux (early bind failure) and macOS (rebind failure)
        // catch a dual-stack socket.
        let ipv4_held = std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        let v4_addr = ipv4_held.local_addr()?;
        let v6_bind = SocketAddr::from((Ipv6Addr::UNSPECIFIED, v4_addr.port()));

        let directory = tempfile::tempdir()?;
        let settings = endpoint_settings(directory.path(), vec![v6_bind]);
        let runtime =
            EndpointRuntime::prepare(&settings, SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
        assert_eq!(runtime.metrics_addrs(), vec![v6_bind]);

        drop(ipv4_held);
        let _ipv4_listener = std::net::TcpListener::bind(v4_addr).map_err(|err| {
            format!("lone IPv6 endpoint metrics listener must not claim {v4_addr}: {err}")
        })?;

        let v6_loopback = SocketAddr::from((Ipv6Addr::LOCALHOST, v4_addr.port()));
        let response = scrape_status(v6_loopback).await?;
        assert!(
            response.starts_with("HTTP/1.1 200 OK\r\n"),
            "unexpected metrics response: {response}"
        );
        assert!(
            response.contains("runewarp_endpoint_tunnel_connections"),
            "missing endpoint metric in response: {response}"
        );
        Ok(())
    }
}
