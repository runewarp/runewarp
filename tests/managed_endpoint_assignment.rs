//! Black-box integration tests for managed Endpoint assignment reconciliation (#157).

mod common;
#[path = "common/log_capture.rs"]
mod log_capture;
mod udp_forwarder;

use std::convert::Infallible;
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::FutureExt;
use futures_util::stream::Stream;
use http::header::CONTENT_TYPE;
use http::{Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::{BodyExt, Empty, StreamBody, combinators::BoxBody as HttpBoxBody};
use hyper::body::Incoming;
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rcgen::generate_simple_self_signed;
use runewarp::{
    AddressController, ControlAddress, ControlRoleIdentityMaterial, ControlTrust,
    EndpointAssignmentConvergence, EndpointConfig, EndpointIdentity, EndpointInstancePrep,
    EndpointTlsMode, EndpointTunnelAttempt, LogLevel, ManagedSession, ManagedSessionEvent,
    ManagedSessionRole, OrderlyShutdown, PublicHostname, QUIC_CLOSE_FLUSH_DURATION, Relay,
    RelayAdmission, RelayAuthorization, RelayBindConfig, RelayHostname, RelayTunnelConfig,
    ServiceConfig, SessionMaterial, make_relay_tunnel_h3_config,
};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ServerConfig, ServerConfig as RustlsServerConfig};
use serde_json::{Value, json};
use std::sync::Mutex;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use common::{
    CONTROL_ALPN_H2, ControlMtlsMaterial, ENDPOINT_EVENTS_PATH, ENDPOINT_STATE_PATH,
    PinnedSpkiAdmission, generate_control_mtls_material, write_control_ca_and_certs,
};

const APP_HOSTNAME: &str = "app.example.test";

#[derive(Debug)]
struct FixtureMetrics {
    tls_accepts: AtomicUsize,
    state_bodies: Mutex<Vec<Value>>,
    response_contract_markers: Mutex<Vec<String>>,
    request_contract_headers: Mutex<Vec<Vec<String>>>,
}

impl FixtureMetrics {
    fn with_contract_markers(markers: Vec<String>) -> Self {
        Self {
            tls_accepts: AtomicUsize::new(0),
            state_bodies: Mutex::new(Vec::new()),
            response_contract_markers: Mutex::new(markers),
            request_contract_headers: Mutex::new(Vec::new()),
        }
    }
}

struct ControlFixture {
    port: u16,
    admission: PinnedSpkiAdmission,
    metrics: Arc<FixtureMetrics>,
    snapshot_tx: mpsc::UnboundedSender<String>,
    shutdown: Arc<tokio::sync::Notify>,
    task: JoinHandle<()>,
}

impl ControlFixture {
    async fn start(material: &ControlMtlsMaterial) -> Self {
        Self::start_with_contract_markers(material, vec!["2".to_owned()]).await
    }

    async fn start_with_contract_markers(
        material: &ControlMtlsMaterial,
        contract_markers: Vec<String>,
    ) -> Self {
        let listener = TcpListener::bind(localhost(0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let admission = PinnedSpkiAdmission::for_keys(&[material.endpoint_key_pem.as_str()]);
        let acceptor = build_control_acceptor(material, &admission);
        let metrics = Arc::new(FixtureMetrics::with_contract_markers(contract_markers));
        let (snapshot_tx, snapshot_rx) = mpsc::unbounded_channel();
        let snapshot_rx = Arc::new(AsyncMutex::new(snapshot_rx));
        let shutdown = Arc::new(tokio::sync::Notify::new());
        let shutdown_wait = shutdown.clone();
        let metrics_task = metrics.clone();
        let snapshots_task = snapshot_rx.clone();

        let task = tokio::spawn(async move {
            loop {
                let accept = tokio::select! {
                    _ = shutdown_wait.notified() => break,
                    accept = listener.accept() => accept,
                };
                let Ok((tcp, _)) = accept else {
                    break;
                };
                let acceptor = acceptor.clone();
                let metrics = metrics_task.clone();
                let snapshots = snapshots_task.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    metrics.tls_accepts.fetch_add(1, Ordering::SeqCst);
                    let service = service_fn({
                        let metrics = metrics.clone();
                        let snapshots = snapshots.clone();
                        move |request: Request<Incoming>| {
                            let metrics = metrics.clone();
                            let snapshots = snapshots.clone();
                            async move { handle_request(request, metrics, snapshots).await }
                        }
                    });
                    let io = TokioIo::new(tls);
                    let _ = http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, service)
                        .await;
                });
            }
        });

        Self {
            port,
            admission,
            metrics,
            snapshot_tx,
            shutdown,
            task,
        }
    }

    fn push_snapshot(&self, sse: String) {
        self.snapshot_tx.send(sse).unwrap();
    }

    async fn shutdown(self) {
        self.shutdown.notify_waiters();
        let _ = self.task.await;
    }
}

struct QuicRelayInstance {
    visitor_addr: SocketAddr,
    tunnel_addr: SocketAddr,
    shutdown: OrderlyShutdown,
    task: JoinHandle<io::Result<()>>,
    adapter: runewarp::RelayAuthorizationAdapter,
    tunnels: Vec<RelayTunnelConfig>,
}

impl QuicRelayInstance {
    /// Advertise `replacement` on every Tunnel control stream, as a Control input would.
    async fn publish_hint(&self, replacement: Option<runewarp::RelayRuntimeGeneration>) {
        use runewarp::RoleAdapter;
        let mut adapter = self.adapter.clone();
        adapter
            .apply(runewarp::RelayManagedInput {
                tunnels: self
                    .tunnels
                    .iter()
                    .cloned()
                    .map(|tunnel| (tunnel, None))
                    .collect(),
                replacement_generation: replacement,
                drain: false,
                change_seq: None,
            })
            .await
            .expect("hint applies");
    }

    /// Close Tunnel connections from the Relay side (remote closure for Retiring Endpoints).
    async fn close_remotely(self) {
        let _ = self.shutdown.begin_fast();
        let _ = timeout(Duration::from_secs(2), self.task).await;
    }
}

struct ManagedEndpointHarness {
    _tempdir: TempDir,
    control: ControlFixture,
    endpoint_identity: EndpointIdentity,
    relay_cert: CertificateDer<'static>,
    relay_key: Vec<u8>,
    backend_cert: CertificateDer<'static>,
    event_rx: mpsc::UnboundedReceiver<ManagedSessionEvent>,
    stop_tx: Option<oneshot::Sender<()>>,
    runtime_task: JoinHandle<Result<(), String>>,
    controller_view: runewarp::AddressControllerView,
    dial_attempts: Arc<AtomicUsize>,
}

struct CountingDial {
    inner: EndpointTunnelAttempt,
    attempts: Arc<AtomicUsize>,
}

impl runewarp::AddressWorkerDial for CountingDial {
    fn establish(
        &self,
        address: runewarp::RelayAddress,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = runewarp::TunnelAttemptOutcome> + Send>>
    {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        self.inner.establish(address)
    }

    fn establish_candidate(
        &self,
        address: runewarp::RelayAddress,
        expected_generation: runewarp::RelayRuntimeGeneration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = runewarp::TunnelAttemptOutcome> + Send>>
    {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        self.inner.establish_candidate(address, expected_generation)
    }
}

impl ManagedEndpointHarness {
    async fn start(backend_addr: SocketAddr, backend_cert: CertificateDer<'static>) -> Self {
        Self::start_with_contract_markers(backend_addr, backend_cert, vec!["2".to_owned()]).await
    }

    async fn start_with_contract_markers(
        backend_addr: SocketAddr,
        backend_cert: CertificateDer<'static>,
        contract_markers: Vec<String>,
    ) -> Self {
        let tempdir = tempfile::tempdir().unwrap();
        let material = generate_control_mtls_material("runewarp-endpoint-a");
        let control =
            ControlFixture::start_with_contract_markers(&material, contract_markers).await;
        let control_paths =
            write_control_ca_and_certs(tempdir.path().join("control").as_path(), &material);

        let endpoint_identity = identity_from_key_pem(&material.endpoint_key_pem);
        let identity_dir = tempdir.path().join("endpoint-identity");
        fs::create_dir_all(&identity_dir).unwrap();
        fs::write(
            identity_dir.join("endpoint.key"),
            &material.endpoint_key_pem,
        )
        .unwrap();

        let certified = generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let relay_cert_pem = certified.cert.pem();
        let relay_cert = CertificateDer::from(certified.cert);
        let relay_key = certified.signing_key.serialize_der();
        fs::write(tempdir.path().join("relay-ca.pem"), &relay_cert_pem).unwrap();

        let settings = EndpointConfig {
            managed_services: Default::default(),
            peers: Default::default(),
            max_visitor_streams: 16_384,
            graceful_shutdown_duration: std::time::Duration::from_secs(60),
            metrics_bind_addresses: Vec::new(),
            relay_addresses: vec![],
            relay_hostname: RelayHostname::try_from("localhost").unwrap(),
            relay_port: 443,
            log_level: LogLevel::Off,
            log_format: runewarp::LogFormat::Text,
            trace_export: None,
            relay_trust: runewarp::RelayTrust::CaFile(tempdir.path().join("relay-ca.pem")),
            identity_key: identity_dir.join("endpoint.key"),
            services: vec![ServiceConfig {
                name: "svc-0".to_owned(),
                public_hostnames: None,
                backend_address: backend_addr.to_string(),
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
                certificate: None,
            }],
            acme: None,
            control: Some(runewarp::ControlConfig {
                address: ControlAddress::parse(&format!("localhost:{}", control.port)).unwrap(),
                trust: ControlTrust::CaFile(control_paths.ca_cert.clone()),
                expected_identity: None,
                installation_binding: None,
            }),
            admission: runewarp::EndpointAdmission::Managed,
            overrides: Default::default(),
        };
        let settings = Arc::new(settings);
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();

        let instance = EndpointInstancePrep::prepare(settings.as_ref())
            .await
            .expect("Endpoint instance should prepare");
        instance.start_acme_once();
        let endpoint_bind_addr = first_localhost_address(0).await;

        let session_material = SessionMaterial {
            control_hostname: "localhost".to_owned(),
            trust: ControlTrust::CaFile(control_paths.ca_cert),
            identity: ControlRoleIdentityMaterial::endpoint(identity_dir.join("endpoint.key")),
        };
        let mut session = ManagedSession::new(
            ControlAddress::parse(&format!("localhost:{}", control.port)).unwrap(),
            ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
            session_material,
        )
        .unwrap();

        let dial_attempts = Arc::new(AtomicUsize::new(0));
        let factory: runewarp::AddressWorkerFactory = {
            let settings = Arc::clone(&settings);
            let instance = Arc::clone(&instance);
            let dial_attempts = Arc::clone(&dial_attempts);
            Arc::new(move |relay_address, control| {
                let dial = Arc::new(CountingDial {
                    inner: EndpointTunnelAttempt::new(
                        Arc::clone(&settings),
                        Arc::clone(&instance),
                        endpoint_bind_addr,
                    ),
                    attempts: Arc::clone(&dial_attempts),
                });
                Box::pin(async move {
                    runewarp::run_address_worker(
                        relay_address,
                        control,
                        dial,
                        Arc::new(runewarp::SilentAddressWorkerHooks),
                        runewarp::FixedBackoff(Duration::from_millis(20)),
                    )
                    .await
                })
            })
        };

        let (mut controller, adapter) = AddressController::for_managed(factory);
        let mut adapter = adapter.with_instance(&instance);
        let controller_view = controller.view();
        let shutdown = controller.shutdown_handle();

        let runtime_task = tokio::spawn(async move {
            let session_runtime = session.run(
                &mut adapter,
                move |event| {
                    let event_tx = event_tx.clone();
                    async move {
                        let _ = event_tx.send(event);
                    }
                },
                async {
                    let _ = stop_rx.await;
                },
            );
            tokio::pin!(session_runtime);
            let runtime = controller.run();
            tokio::pin!(runtime);

            let result = tokio::select! {
                result = &mut runtime => result,
                _session_done = &mut session_runtime => {
                    shutdown.request();
                    runtime.await
                }
            };
            instance.stop_acme().await;
            result
        });

        sleep(Duration::from_millis(50)).await;

        Self {
            _tempdir: tempdir,
            control,
            endpoint_identity,
            relay_cert,
            relay_key,
            backend_cert,
            event_rx,
            stop_tx: Some(stop_tx),
            runtime_task,
            controller_view,
            dial_attempts,
        }
    }

    async fn spawn_relay_instance(&self) -> QuicRelayInstance {
        self.spawn_relay_instance_with(RelayAdmission::Static).await
    }

    /// A Managed Relay whose authorization a test applies directly, hints included.
    async fn spawn_managed_relay_instance(&self) -> QuicRelayInstance {
        let node = self
            .spawn_relay_instance_with(RelayAdmission::Managed)
            .await;
        node.publish_hint(None).await;
        node
    }

    async fn spawn_relay_instance_with(&self, admission: RelayAdmission) -> QuicRelayInstance {
        let managed = admission == RelayAdmission::Managed;
        let tunnels = vec![RelayTunnelConfig {
            id: managed.then(|| runewarp::TunnelId::parse("app").unwrap()),
            public_hostnames: vec![PublicHostname::try_from(APP_HOSTNAME).unwrap().into()],
            authorized_endpoint_identities: vec![self.endpoint_identity.clone()],
            http_redirect: true,
            visitor_networks: None,
        }];
        let authorization = if managed {
            RelayAuthorization::empty_managed()
        } else {
            RelayAuthorization::from_static_tunnels(
                &RelayHostname::try_from("localhost").unwrap(),
                &tunnels,
            )
            .unwrap()
        };
        let relay = Relay::bind(RelayBindConfig {
            visitor_bind_addrs: vec![localhost(0)],
            tunnel_connection_bind_addrs: vec![first_localhost_address(0).await],
            readiness_bind_addrs: Vec::new(),
            metrics_bind_addrs: Vec::new(),
            relay_hostname: RelayHostname::try_from("localhost").unwrap(),
            authorization: authorization.clone(),
            visitor_tls_config: None,
            quic_server_config: make_relay_tunnel_h3_config(
                vec![self.relay_cert.clone()],
                private_key_from_der(&self.relay_key),
                Arc::new(authorization),
            )
            .unwrap(),
            admission,
            transport_keys: runewarp::RelayTransportKeys::generate(),
        })
        .await
        .unwrap();
        let visitor_addr = relay.visitor_addr().unwrap();
        let tunnel_addr = relay.tunnel_addr().unwrap();
        let adapter = relay.authorization_adapter();
        let shutdown = OrderlyShutdown::new(Duration::from_millis(50), QUIC_CLOSE_FLUSH_DURATION);
        let relay_shutdown = shutdown.clone();
        let task = tokio::spawn(async move { relay.run_with_shutdown(&relay_shutdown).await });
        QuicRelayInstance {
            visitor_addr,
            tunnel_addr,
            shutdown,
            task,
            adapter,
            tunnels,
        }
    }

    fn push_assignment(&self, revision: &str, addresses: &[&str]) {
        let input = json!({ "routing":{"policy":"local"},"relays": addresses });
        self.control
            .push_snapshot(snapshot_sse(revision, &input.to_string()));
    }

    fn worker_count(&self) -> usize {
        self.controller_view.worker_count()
    }

    fn dial_attempts(&self) -> usize {
        self.dial_attempts.load(Ordering::SeqCst)
    }

    fn convergence(&self) -> EndpointAssignmentConvergence {
        self.controller_view.assignment_convergence()
    }

    async fn shutdown(mut self) {
        if let Some(stop_tx) = self.stop_tx.take() {
            let _ = stop_tx.send(());
        }
        let _ = timeout(Duration::from_secs(5), self.runtime_task).await;
        self.control.shutdown().await;
    }
}

#[tokio::test]
async fn managed_endpoint_reconciles_assignments_across_real_relays() {
    let (backend_cert, backend_key) = make_self_signed_cert(APP_HOSTNAME);
    let backend = spawn_tls_backend(&backend_cert, &backend_key, *b"pong").await;
    let mut harness = ManagedEndpointHarness::start(backend.0, backend_cert.clone()).await;
    let relay_a = harness.spawn_relay_instance().await;
    let relay_b = harness.spawn_relay_instance().await;
    let failing_port = {
        let sock = std::net::UdpSocket::bind(localhost(0)).unwrap();
        let port = sock.local_addr().unwrap().port();
        drop(sock);
        port
    };

    // 1. Fresh managed Endpoint maintains no workers until the first apply.
    sleep(Duration::from_millis(100)).await;
    assert_eq!(harness.worker_count(), 0);

    // 2. First apply acknowledges revision without waiting for full convergence.
    let addr_a = format!("localhost:{}", relay_a.tunnel_addr.port());
    let addr_fail = format!("localhost:{failing_port}");
    harness.push_assignment("rev-1", &[&addr_a, &addr_fail]);
    wait_for_applied(&mut harness.event_rx, "rev-1").await;
    wait_for_state_revision(&harness.control.metrics, "rev-1").await;
    wait_until(|| harness.worker_count() == 2).await;
    wait_until_visitor_ok(relay_a.visitor_addr, &harness.backend_cert).await;
    wait_until(|| {
        matches!(
            harness.convergence(),
            EndpointAssignmentConvergence::PartiallyConverged
        )
    })
    .await;

    // 3. Cancel the never-connected failing address; healthy traffic continues.
    harness.push_assignment("rev-1b", &[&addr_a]);
    wait_for_applied(&mut harness.event_rx, "rev-1b").await;
    wait_for_state_revision(&harness.control.metrics, "rev-1b").await;
    wait_until_visitor_ok(relay_a.visitor_addr, &harness.backend_cert).await;
    wait_until(|| harness.worker_count() <= 1).await;
    wait_until(|| harness.convergence() == EndpointAssignmentConvergence::Converged).await;

    // 4. Add a second healthy Relay; both serve during convergence.
    let addr_b = format!("localhost:{}", relay_b.tunnel_addr.port());
    harness.push_assignment("rev-2", &[&addr_a, &addr_b]);
    wait_for_applied(&mut harness.event_rx, "rev-2").await;
    wait_for_state_revision(&harness.control.metrics, "rev-2").await;
    wait_until_visitor_ok(relay_b.visitor_addr, &harness.backend_cert).await;
    wait_until_visitor_ok(relay_a.visitor_addr, &harness.backend_cert).await;
    wait_until(|| harness.convergence() == EndpointAssignmentConvergence::Converged).await;

    // 5. Empty assignment applies immediately, is Converged, and reports.
    harness.push_assignment("rev-empty", &[]);
    wait_for_applied(&mut harness.event_rx, "rev-empty").await;
    wait_for_state_revision(&harness.control.metrics, "rev-empty").await;
    assert_eq!(
        harness.convergence(),
        EndpointAssignmentConvergence::Converged
    );

    // 6. Fresh assignment after empty starts a new independent worker.
    let relay_c = harness.spawn_relay_instance().await;
    let addr_c = format!("localhost:{}", relay_c.tunnel_addr.port());
    harness.push_assignment("rev-3", &[&addr_c]);
    wait_for_applied(&mut harness.event_rx, "rev-3").await;
    wait_until_visitor_ok(relay_c.visitor_addr, &harness.backend_cert).await;

    relay_a.close_remotely().await;
    relay_b.close_remotely().await;
    relay_c.close_remotely().await;
    backend.1.abort();
    harness.shutdown().await;
}

#[tokio::test]
async fn managed_endpoint_state_document_reports_generations_per_assigned_address() {
    let (backend_cert, backend_key) = make_self_signed_cert(APP_HOSTNAME);
    let backend = spawn_tls_backend(&backend_cert, &backend_key, *b"pong").await;
    let mut harness = ManagedEndpointHarness::start(backend.0, backend_cert.clone()).await;
    let relay_a = harness.spawn_relay_instance().await;
    let failing_port = {
        let sock = std::net::UdpSocket::bind(localhost(0)).unwrap();
        let port = sock.local_addr().unwrap().port();
        drop(sock);
        port
    };
    let addr_a = format!("localhost:{}", relay_a.tunnel_addr.port());
    let addr_fail = format!("localhost:{failing_port}");
    let generation_a = relay_a.adapter.relay_generation().to_string();

    harness.push_assignment("cli-7", &[&addr_a, &addr_fail]);
    wait_for_applied(&mut harness.event_rx, "cli-7").await;
    let expected_relays = json!({
        addr_a.clone(): {"joined": [generation_a], "visitor": [generation_a], "peer": []},
        addr_fail.clone(): {"joined": [], "visitor": [], "peer": []},
    });
    wait_until(|| {
        harness
            .control
            .metrics
            .state_bodies
            .lock()
            .unwrap()
            .iter()
            .any(|body| {
                body["revision"] == json!("cli-7")
                    && body["relays"] == expected_relays
                    && body["services"]["names"] == json!([])
                    && body["services"]["seq"].as_u64().is_some_and(|seq| seq >= 1)
            })
    })
    .await;

    // Losing the connection is a fact change: a later document drops its generation.
    let before_close = harness.control.metrics.state_bodies.lock().unwrap().len();
    relay_a.close_remotely().await;
    let disconnected_relays = json!({
        addr_a.clone(): {"joined": [], "visitor": [], "peer": []},
        addr_fail.clone(): {"joined": [], "visitor": [], "peer": []},
    });
    wait_until(|| {
        harness
            .control
            .metrics
            .state_bodies
            .lock()
            .unwrap()
            .iter()
            .skip(before_close)
            .any(|body| {
                body["revision"] == json!("cli-7")
                    && body["relays"] == disconnected_relays
                    && body["services"]["names"] == json!([])
                    && body["services"]["seq"].as_u64().is_some_and(|seq| seq >= 2)
            })
    })
    .await;

    backend.1.abort();
    harness.shutdown().await;
}

#[tokio::test]
async fn managed_endpoint_retires_re_adopts_and_preserves_assignment_through_control_loss() {
    let (backend_cert, backend_key) = make_self_signed_cert(APP_HOSTNAME);
    let backend = spawn_tls_backend(&backend_cert, &backend_key, *b"pong").await;
    let mut harness = ManagedEndpointHarness::start(backend.0, backend_cert.clone()).await;
    let relay_a = harness.spawn_relay_instance().await;
    let addr_a = format!("localhost:{}", relay_a.tunnel_addr.port());

    harness.push_assignment("rev-1", &[&addr_a]);
    wait_for_applied(&mut harness.event_rx, "rev-1").await;
    wait_for_state_revision(&harness.control.metrics, "rev-1").await;
    wait_until_visitor_ok(relay_a.visitor_addr, &harness.backend_cert).await;
    wait_until(|| harness.convergence() == EndpointAssignmentConvergence::Converged).await;
    assert_eq!(harness.worker_count(), 1);

    // Remove the connected address: Retiring leaves remote Relay closure in charge.
    harness.push_assignment("rev-retire", &[]);
    wait_for_applied(&mut harness.event_rx, "rev-retire").await;
    wait_for_state_revision(&harness.control.metrics, "rev-retire").await;
    assert_eq!(
        harness.convergence(),
        EndpointAssignmentConvergence::Converged
    );
    assert_eq!(harness.worker_count(), 1);
    wait_until_visitor_ok(relay_a.visitor_addr, &harness.backend_cert).await;

    // Re-add before remote closure: re-adopt without a duplicate dial.
    harness.push_assignment("rev-readopt", &[&addr_a]);
    wait_for_applied(&mut harness.event_rx, "rev-readopt").await;
    wait_for_state_revision(&harness.control.metrics, "rev-readopt").await;
    wait_until(|| harness.convergence() == EndpointAssignmentConvergence::Converged).await;
    assert_eq!(harness.worker_count(), 1);
    assert_eq!(
        harness.worker_count(),
        1,
        "re-adoption must reuse one worker"
    );
    wait_until_visitor_ok(relay_a.visitor_addr, &harness.backend_cert).await;

    // Control loss retains the last assignment and reconnect loops.
    let tls_before = harness.control.metrics.tls_accepts.load(Ordering::SeqCst);
    let reports_before = harness.control.metrics.state_bodies.lock().unwrap().len();
    harness
        .control
        .push_snapshot("event: patch\ndata: {}\n\n".to_owned());
    wait_for_reconnecting(&mut harness.event_rx).await;
    wait_until_visitor_ok(relay_a.visitor_addr, &harness.backend_cert).await;
    assert_eq!(harness.worker_count(), 1);

    // Repeated applied revision after reconnect resumes reporting without churn.
    harness.push_assignment("rev-readopt", &[&addr_a]);
    timeout(Duration::from_secs(5), async {
        loop {
            let resumed = {
                let bodies = harness.control.metrics.state_bodies.lock().unwrap();
                if bodies.len() > reports_before {
                    let last = bodies.last().expect("a state document");
                    assert_eq!(
                        last["revision"],
                        json!("rev-readopt"),
                        "equal revision after reconnect must be acknowledged"
                    );
                    // The first document on the new session carries the full current facts.
                    assert_eq!(
                        last["relays"][addr_a.as_str()]["visitor"]
                            .as_array()
                            .map(Vec::len),
                        Some(1),
                        "{last}"
                    );
                    true
                } else {
                    false
                }
            };
            if resumed {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("equal revision after reconnect must be acknowledged");
    assert!(
        harness.control.metrics.tls_accepts.load(Ordering::SeqCst) > tls_before,
        "Control reconnect must open a new TLS connection"
    );
    assert_eq!(
        harness.worker_count(),
        1,
        "repeated revision must not churn workers"
    );
    wait_until_visitor_ok(relay_a.visitor_addr, &harness.backend_cert).await;

    // Retire again, then remote Relay closure ends the worker without reconnect.
    harness.push_assignment("rev-retire-2", &[]);
    wait_for_applied(&mut harness.event_rx, "rev-retire-2").await;
    wait_until_visitor_ok(relay_a.visitor_addr, &harness.backend_cert).await;
    relay_a.close_remotely().await;
    wait_until(|| harness.worker_count() == 0).await;
    sleep(Duration::from_millis(100)).await;
    assert_eq!(
        harness.worker_count(),
        0,
        "Retiring worker must not reconnect"
    );

    backend.1.abort();
    harness.shutdown().await;
}

#[tokio::test]
async fn managed_endpoint_restart_fail_closed_requires_fresh_snapshot() {
    let (backend_cert, backend_key) = make_self_signed_cert(APP_HOSTNAME);
    let backend = spawn_tls_backend(&backend_cert, &backend_key, *b"pong").await;
    let mut first = ManagedEndpointHarness::start(backend.0, backend_cert.clone()).await;
    let relay = first.spawn_relay_instance().await;
    let addr = format!("localhost:{}", relay.tunnel_addr.port());

    first.push_assignment("rev-live", &[&addr]);
    wait_for_applied(&mut first.event_rx, "rev-live").await;
    wait_until_visitor_ok(relay.visitor_addr, &first.backend_cert).await;
    first.shutdown().await;
    relay.close_remotely().await;

    // Process restart restores no managed input: a fresh runtime dials nothing
    // until Control publishes a new full snapshot (no static fallback).
    let mut second = ManagedEndpointHarness::start(backend.0, backend_cert.clone()).await;
    sleep(Duration::from_millis(150)).await;
    assert_eq!(second.worker_count(), 0);
    assert_eq!(
        second.convergence(),
        EndpointAssignmentConvergence::Converged
    );

    let relay_fresh = second.spawn_relay_instance().await;
    let addr_fresh = format!("localhost:{}", relay_fresh.tunnel_addr.port());
    second.push_assignment("rev-fresh", &[&addr_fresh]);
    wait_for_applied(&mut second.event_rx, "rev-fresh").await;
    wait_until_visitor_ok(relay_fresh.visitor_addr, &second.backend_cert).await;

    relay_fresh.close_remotely().await;
    backend.1.abort();
    second.shutdown().await;
}

#[tokio::test]
async fn managed_endpoint_isolates_per_address_failures() {
    let (backend_cert, backend_key) = make_self_signed_cert(APP_HOSTNAME);
    let backend = spawn_tls_backend(&backend_cert, &backend_key, *b"pong").await;
    let mut harness = ManagedEndpointHarness::start(backend.0, backend_cert.clone()).await;
    let relay_ok = harness.spawn_relay_instance().await;
    let failing_port = {
        let sock = std::net::UdpSocket::bind(localhost(0)).unwrap();
        let port = sock.local_addr().unwrap().port();
        drop(sock);
        port
    };
    let addr_ok = format!("localhost:{}", relay_ok.tunnel_addr.port());
    let addr_fail = format!("localhost:{failing_port}");

    harness.push_assignment("rev-partial", &[&addr_ok, &addr_fail]);
    wait_for_applied(&mut harness.event_rx, "rev-partial").await;
    wait_until_visitor_ok(relay_ok.visitor_addr, &harness.backend_cert).await;
    wait_until(|| {
        matches!(
            harness.convergence(),
            EndpointAssignmentConvergence::PartiallyConverged
        )
    })
    .await;
    assert_eq!(harness.worker_count(), 2);
    // Healthy traffic continues while the unavailable address keeps its own worker.
    sleep(Duration::from_millis(100)).await;
    wait_until_visitor_ok(relay_ok.visitor_addr, &harness.backend_cert).await;
    assert_eq!(harness.worker_count(), 2);
    assert!(
        matches!(
            harness.convergence(),
            EndpointAssignmentConvergence::PartiallyConverged
        ),
        "partial failure must not withdraw the whole Endpoint assignment"
    );

    relay_ok.close_remotely().await;
    backend.1.abort();
    harness.shutdown().await;
}

#[tokio::test]
async fn managed_endpoint_fatal_worker_exits_the_runtime() {
    let tempdir = tempfile::tempdir().unwrap();
    let material = generate_control_mtls_material("runewarp-endpoint-fatal");
    let control = ControlFixture::start(&material).await;
    let control_paths =
        write_control_ca_and_certs(tempdir.path().join("control").as_path(), &material);
    let identity_dir = tempdir.path().join("endpoint-identity");
    fs::create_dir_all(&identity_dir).unwrap();
    fs::write(
        identity_dir.join("endpoint.key"),
        &material.endpoint_key_pem,
    )
    .unwrap();

    let factory: runewarp::AddressWorkerFactory =
        Arc::new(|_address, _control| async { Err("worker exploded".to_owned()) }.boxed());
    let (mut controller, mut adapter) = AddressController::for_managed(factory);
    let (event_tx, mut event_rx) = mpsc::unbounded_channel();
    let (_stop_tx, stop_rx) = oneshot::channel::<()>();
    let mut session = ManagedSession::new(
        ControlAddress::parse(&format!("localhost:{}", control.port)).unwrap(),
        ManagedSessionRole::Endpoint(runewarp::EndpointSessionRole::Hosting),
        SessionMaterial {
            control_hostname: "localhost".to_owned(),
            trust: ControlTrust::CaFile(control_paths.ca_cert),
            identity: ControlRoleIdentityMaterial::endpoint(identity_dir.join("endpoint.key")),
        },
    )
    .unwrap();

    let shutdown = controller.shutdown_handle();
    let controller_task = tokio::spawn(async move { controller.run().await });
    let session_task = tokio::spawn(async move {
        session
            .run(
                &mut adapter,
                move |event| {
                    let event_tx = event_tx.clone();
                    async move {
                        let _ = event_tx.send(event);
                    }
                },
                async {
                    let _ = stop_rx.await;
                },
            )
            .await
    });

    control.push_snapshot(snapshot_sse(
        "rev-fatal",
        &json!({ "routing":{"policy":"local"},"relays": ["localhost:9"] }).to_string(),
    ));
    wait_for_applied(&mut event_rx, "rev-fatal").await;
    let result = timeout(Duration::from_secs(5), controller_task)
        .await
        .expect("fatal worker should end the runtime")
        .expect("runtime join");
    assert_eq!(result, Err("worker exploded".to_owned()));
    shutdown.request();
    let _ = timeout(Duration::from_secs(2), session_task).await;
    control.shutdown().await;
}

#[tokio::test]
async fn managed_endpoint_candidates_pause_while_retiring_and_never_count_toward_convergence() {
    let (backend_cert, backend_key) = make_self_signed_cert(APP_HOSTNAME);
    let backend = spawn_tls_backend(&backend_cert, &backend_key, *b"pong").await;
    let mut harness = ManagedEndpointHarness::start(backend.0, backend_cert.clone()).await;
    let relay = harness.spawn_managed_relay_instance().await;
    // Bind a dual-stack wildcard socket so every address `localhost` resolves to reaches the
    // forwarder immediately instead of waiting out the handshake timeout on an unbound family.
    let forwarder = udp_forwarder::UdpForwarder::start(
        SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)),
        relay.tunnel_addr,
    )
    .await;
    let address = format!("localhost:{}", forwarder.local_addr().port());

    harness.push_assignment("rev-1", &[&address]);
    wait_for_applied(&mut harness.event_rx, "rev-1").await;
    wait_until(|| harness.convergence() == EndpointAssignmentConvergence::Converged).await;
    wait_until_visitor_ok(relay.visitor_addr, &harness.backend_cert).await;
    assert_eq!(forwarder.flows(), 1);

    // A hint naming a runtime that never answers keeps candidates retrying against the same
    // runtime: each lands on the wrong generation, on its own socket, and never counts.
    relay
        .publish_hint(Some(runewarp::RelayRuntimeGeneration::generate()))
        .await;
    wait_until(|| forwarder.flows() >= 3).await;
    assert_eq!(
        harness.convergence(),
        EndpointAssignmentConvergence::Converged
    );
    assert_eq!(harness.worker_count(), 1);
    wait_until_visitor_ok(relay.visitor_addr, &harness.backend_cert).await;

    // Removal makes the address Retiring: candidates stop and the primary keeps serving.
    harness.push_assignment("rev-2", &[]);
    wait_for_applied(&mut harness.event_rx, "rev-2").await;
    sleep(Duration::from_millis(200)).await;
    let retiring_flows = forwarder.flows();
    sleep(Duration::from_millis(300)).await;
    assert_eq!(
        forwarder.flows(),
        retiring_flows,
        "Retiring starts no candidates"
    );
    wait_until_visitor_ok(relay.visitor_addr, &harness.backend_cert).await;

    // Re-adding re-adopts the primary, and the standing hint restarts candidates.
    harness.push_assignment("rev-3", &[&address]);
    wait_for_applied(&mut harness.event_rx, "rev-3").await;
    wait_until(|| forwarder.flows() > retiring_flows + 1).await;
    assert_eq!(
        harness.convergence(),
        EndpointAssignmentConvergence::Converged
    );
    assert_eq!(harness.worker_count(), 1);

    // Shutdown while a candidate warms ends the runtime promptly.
    harness.shutdown().await;
    let after_shutdown = forwarder.flows();
    sleep(Duration::from_millis(200)).await;
    assert_eq!(forwarder.flows(), after_shutdown);
    relay.close_remotely().await;
    backend.1.abort();
}

async fn wait_for_reconnecting(events: &mut mpsc::UnboundedReceiver<ManagedSessionEvent>) {
    timeout(Duration::from_secs(5), async {
        while let Some(event) = events.recv().await {
            if matches!(event, ManagedSessionEvent::Reconnecting { .. }) {
                return;
            }
        }
        panic!("event stream closed before reconnecting");
    })
    .await
    .expect("timed out waiting for managed session reconnect");
}

async fn wait_for_applied(
    events: &mut mpsc::UnboundedReceiver<ManagedSessionEvent>,
    revision: &str,
) {
    timeout(Duration::from_secs(5), async {
        while let Some(event) = events.recv().await {
            if matches!(
                event,
                ManagedSessionEvent::Applied { revision: ref applied }
                    if applied == revision
            ) {
                return;
            }
        }
        panic!("event stream closed before applied {revision}");
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for applied {revision}"));
}

async fn wait_for_state_revision(metrics: &FixtureMetrics, revision: &str) {
    timeout(Duration::from_secs(5), async {
        loop {
            {
                let bodies = metrics.state_bodies.lock().unwrap();
                if bodies
                    .iter()
                    .any(|body| body.get("revision").and_then(Value::as_str) == Some(revision))
                {
                    return;
                }
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for state revision {revision}"));
}

async fn wait_until(mut predicate: impl FnMut() -> bool) {
    timeout(Duration::from_secs(5), async {
        loop {
            if predicate() {
                return;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("condition should become true");
}

async fn wait_until_visitor_ok(visitor_addr: SocketAddr, backend_cert: &CertificateDer<'static>) {
    timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(response) = visitor_ping(visitor_addr, backend_cert).await {
                assert_eq!(response, *b"pong");
                return;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("visitor traffic should succeed");
}

async fn visitor_ping(
    visitor_addr: SocketAddr,
    backend_cert: &CertificateDer<'static>,
) -> io::Result<[u8; 4]> {
    let connector = TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(root_store_with(backend_cert))
            .with_no_client_auth(),
    ));
    let tcp = TcpStream::connect(visitor_addr).await?;
    let mut tls = connector
        .connect(ServerName::try_from(APP_HOSTNAME.to_owned()).unwrap(), tcp)
        .await?;
    tls.write_all(b"ping").await?;
    let mut response = [0_u8; 4];
    tls.read_exact(&mut response).await?;
    Ok(response)
}

async fn spawn_tls_backend(
    certificate: &CertificateDer<'static>,
    private_key: &[u8],
    response: [u8; 4],
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind(localhost(0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(
        RustlsServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], private_key_from_der(private_key))
            .unwrap(),
    ));
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp_stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls_stream) = acceptor.accept(tcp_stream).await else {
                    return;
                };
                let mut request = [0_u8; 4];
                if tls_stream.read_exact(&mut request).await.is_err() {
                    return;
                }
                let _ = tls_stream.write_all(&response).await;
                let _ = tls_stream.shutdown().await;
            });
        }
    });
    (addr, task)
}

fn identity_from_key_pem(key_pem: &str) -> EndpointIdentity {
    runewarp::IdentityKey::from_pem(key_pem)
        .unwrap()
        .endpoint_identity()
}

fn snapshot_sse(revision: &str, input: &str) -> String {
    format!("event: snapshot\ndata: {{\"revision\":\"{revision}\",\"input\":{input}}}\n\n")
}

fn localhost(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

async fn first_localhost_address(port: u16) -> SocketAddr {
    tokio::net::lookup_host(("localhost", port))
        .await
        .unwrap()
        .next()
        .expect("localhost must resolve")
}

fn make_self_signed_cert(server_name: &str) -> (CertificateDer<'static>, Vec<u8>) {
    let certified_key = generate_simple_self_signed(vec![server_name.to_owned()]).unwrap();
    (
        CertificateDer::from(certified_key.cert),
        certified_key.signing_key.serialize_der(),
    )
}

fn private_key_from_der(der: &[u8]) -> PrivateKeyDer<'static> {
    PrivatePkcs8KeyDer::from(der.to_vec()).into()
}

fn root_store_with(certificate: &CertificateDer<'static>) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    roots
}

fn build_control_acceptor(
    material: &ControlMtlsMaterial,
    admission: &PinnedSpkiAdmission,
) -> TlsAcceptor {
    let endpoint_verifier = admission.verifier();

    let control_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(material.control_cert_pem.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
    let control_key = PrivateKeyDer::from_pem_slice(material.control_key_pem.as_bytes()).unwrap();

    let mut config = ServerConfig::builder()
        .with_client_cert_verifier(endpoint_verifier)
        .with_single_cert(control_certs, control_key)
        .unwrap();
    config.alpn_protocols = vec![CONTROL_ALPN_H2.to_vec()];
    TlsAcceptor::from(Arc::new(config))
}

async fn handle_request(
    request: Request<Incoming>,
    metrics: Arc<FixtureMetrics>,
    snapshots: Arc<AsyncMutex<mpsc::UnboundedReceiver<String>>>,
) -> Result<Response<HttpBoxBody<Bytes, Infallible>>, hyper::Error> {
    let path = request.uri().path().to_owned();
    if path == ENDPOINT_EVENTS_PATH {
        let request_markers: Vec<String> = request
            .headers()
            .get_all("runewarp-contract")
            .iter()
            .map(|value| value.to_str().unwrap().to_owned())
            .collect();
        metrics
            .request_contract_headers
            .lock()
            .unwrap()
            .push(request_markers);
        // Poll the shared snapshot channel without holding the mutex across
        // awaits so a replaced Control connection can receive later snapshots.
        let body = HttpBoxBody::new(StreamBody::new(SnapshotFeedStream { snapshots }));
        let mut response = Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/event-stream")
            .header(
                "runewarp-session-id",
                "01928f3e-7b6a-7c3d-8e4f-0123456789ab",
            );
        for marker in metrics.response_contract_markers.lock().unwrap().iter() {
            response = response.header("runewarp-contract", marker);
        }
        return Ok(response.body(body).unwrap());
    }
    if path == ENDPOINT_STATE_PATH {
        let ids: Vec<_> = request
            .headers()
            .get_all("runewarp-session-id")
            .iter()
            .map(|id| id.to_str().unwrap())
            .collect();
        assert_eq!(ids, ["01928f3e-7b6a-7c3d-8e4f-0123456789ab"]);
        let body = request.collect().await?.to_bytes();
        let value: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        metrics.state_bodies.lock().unwrap().push(value);
        return Ok(Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(HttpBoxBody::new(Empty::new()))
            .unwrap());
    }
    Ok(Response::builder()
        .status(StatusCode::NOT_FOUND)
        .body(HttpBoxBody::new(Empty::new()))
        .unwrap())
}

struct SnapshotFeedStream {
    snapshots: Arc<AsyncMutex<mpsc::UnboundedReceiver<String>>>,
}

impl Stream for SnapshotFeedStream {
    type Item = Result<Frame<Bytes>, Infallible>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        let mut guard = match this.snapshots.try_lock() {
            Ok(guard) => guard,
            Err(_) => {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        };
        match guard.poll_recv(cx) {
            Poll::Ready(Some(payload)) => Poll::Ready(Some(Ok(Frame::data(Bytes::from(payload))))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[tokio::test]
async fn managed_endpoint_requires_contract_marker_2_before_apply_or_dialing() {
    let (backend_cert, backend_key) = make_self_signed_cert(APP_HOSTNAME);
    let backend = spawn_tls_backend(&backend_cert, &backend_key, *b"pong").await;

    for (label, markers) in [
        ("marker-1", vec!["1".to_owned()]),
        ("missing", vec![]),
        ("duplicate", vec!["2".to_owned(), "2".to_owned()]),
        ("wrong", vec!["3".to_owned()]),
    ] {
        let mut harness = ManagedEndpointHarness::start_with_contract_markers(
            backend.0,
            backend_cert.clone(),
            markers,
        )
        .await;
        let relay = harness.spawn_relay_instance().await;
        let addr = format!("localhost:{}", relay.tunnel_addr.port());
        harness.push_assignment("rev-refused", &[&addr]);

        let first_event = timeout(Duration::from_secs(5), harness.event_rx.recv())
            .await
            .expect("endpoint session event")
            .expect("event channel open");
        assert!(
            matches!(first_event, ManagedSessionEvent::Reconnecting { .. }),
            "{label}: expected Reconnecting before any apply, got {first_event:?}"
        );
        // Wait for at least one retry to prove no fallback to marker 1.
        wait_until(|| {
            harness
                .control
                .metrics
                .request_contract_headers
                .lock()
                .unwrap()
                .len()
                >= 2
        })
        .await;
        let sent = harness
            .control
            .metrics
            .request_contract_headers
            .lock()
            .unwrap()
            .clone();
        assert!(
            sent.iter().all(|headers| headers == &["2"]),
            "{label}: every events request must send only marker 2, got {sent:?}"
        );
        assert_eq!(
            harness.worker_count(),
            0,
            "{label}: rejected session must never dial assigned Relays"
        );
        assert!(
            harness
                .control
                .metrics
                .state_bodies
                .lock()
                .unwrap()
                .is_empty(),
            "{label}: rejected session must never PUT state"
        );
        relay.close_remotely().await;
        harness.shutdown().await;
    }

    // Matching marker 2 applies assignment, dials the Relay, serves traffic, and reports state.
    let mut harness = ManagedEndpointHarness::start_with_contract_markers(
        backend.0,
        backend_cert.clone(),
        vec!["2".to_owned()],
    )
    .await;
    let relay = harness.spawn_relay_instance().await;
    let addr = format!("localhost:{}", relay.tunnel_addr.port());
    harness.push_assignment("rev-marker-2", &[&addr]);
    wait_for_applied(&mut harness.event_rx, "rev-marker-2").await;
    wait_until_visitor_ok(relay.visitor_addr, &harness.backend_cert).await;
    wait_for_state_revision(&harness.control.metrics, "rev-marker-2").await;
    let sent = harness
        .control
        .metrics
        .request_contract_headers
        .lock()
        .unwrap()
        .clone();
    assert_eq!(sent, vec![vec!["2".to_owned()]]);

    relay.close_remotely().await;
    backend.1.abort();
    harness.shutdown().await;
}

#[tokio::test]
async fn managed_endpoint_refuses_identity_change_on_reconnect_and_fresh_process_requires_fresh_input()
 {
    let logs = log_capture::Logs::default();
    let _ = tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .finish(),
    );

    let (backend_cert, backend_key) = make_self_signed_cert(APP_HOSTNAME);
    let backend = spawn_tls_backend(&backend_cert, &backend_key, *b"pong").await;

    let material = generate_control_mtls_material("runewarp-endpoint-id-a");
    let replacement_key_pem = runewarp::IdentityKey::generate().unwrap().to_pem();
    let identity_a = identity_from_key_pem(&material.endpoint_key_pem);
    let identity_b = identity_from_key_pem(&replacement_key_pem);

    let control = ControlFixture::start(&material).await;
    control.admission.pin_key(&replacement_key_pem);

    let tempdir = tempfile::tempdir().unwrap();
    let _control_paths = write_control_ca_and_certs(tempdir.path(), &material);
    let identity_path = tempdir.path().join("endpoint.key");
    fs::write(&identity_path, &material.endpoint_key_pem).unwrap();

    // Start a Relay authorizing both identity A and identity B, trusting both CAs in one bundle.
    let relay_certified = generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let relay_cert_pem = relay_certified.cert.pem();
    let relay_key = relay_certified.signing_key.serialize_der();
    let relay_cert = CertificateDer::from(relay_certified.cert);
    let combined_ca_path = tempdir.path().join("combined-ca.crt");
    fs::write(
        &combined_ca_path,
        format!("{}\n{relay_cert_pem}", material.ca_cert_pem),
    )
    .unwrap();
    let relay_hostname = RelayHostname::try_from("localhost").unwrap();
    let authorization = RelayAuthorization::from_static_tunnels(
        &relay_hostname,
        &[RelayTunnelConfig {
            id: None,
            public_hostnames: vec![PublicHostname::try_from(APP_HOSTNAME).unwrap().into()],
            authorized_endpoint_identities: vec![identity_a, identity_b],
            http_redirect: false,
            visitor_networks: None,
        }],
    )
    .unwrap();
    let relay = Relay::bind(RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![first_localhost_address(0).await],
        readiness_bind_addrs: Vec::new(),
        metrics_bind_addrs: Vec::new(),
        relay_hostname,
        authorization: authorization.clone(),
        visitor_tls_config: None,
        quic_server_config: make_relay_tunnel_h3_config(
            vec![relay_cert],
            private_key_from_der(&relay_key),
            Arc::new(authorization),
        )
        .unwrap(),
        admission: RelayAdmission::Static,
        transport_keys: runewarp::RelayTransportKeys::generate(),
    })
    .await
    .unwrap();
    let relay_visitor_addr = relay.visitor_addr().unwrap();
    let relay_tunnel_addr = format!("localhost:{}", relay.tunnel_addr().unwrap().port());
    let relay_task = tokio::spawn(relay.run());

    let config_path = tempdir.path().join("config.toml");
    fs::write(
        &config_path,
        format!(
            r#"
control = "localhost:{}"
ca-file = "combined-ca.crt"
identity-key = "endpoint.key"

[[service]]
name = "svc-1"
visitor-hostnames = ["{APP_HOSTNAME}"]
backend = "tcp://{}"
"#,
            control.port, backend.0
        ),
    )
    .unwrap();
    let endpoint_config = || runewarp::load_endpoint_config(&config_path).unwrap();

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            // 1. Running Managed Endpoint receives assignment and serves Visitor traffic.
            let runtime1 = runewarp::EndpointRuntime::prepare(&endpoint_config(), localhost(0))
                .await
                .expect("endpoint runtime 1 prepares");
            let (shutdown1_tx, shutdown1_rx) = tokio::sync::oneshot::channel();
            let task1 = tokio::task::spawn_local(async move {
                let _ = runtime1
                    .run(async move {
                        let _ = shutdown1_rx.await;
                        Ok(runewarp::ShutdownMode::Fast)
                    })
                    .await;
            });

            control.push_snapshot(snapshot_sse(
                "ep-1",
                &format!(r#"{{"routing":{{"policy":"local"}},"relays":["{relay_tunnel_addr}"]}}"#),
            ));
            wait_until_visitor_ok(relay_visitor_addr, &backend_cert).await;
            assert_eq!(control.metrics.tls_accepts.load(Ordering::SeqCst), 1);

            // 2. Replace Endpoint identity key on disk under the running process and force reconnect.
            let logged_before = logs.read().len();
            fs::write(&identity_path, &replacement_key_pem).unwrap();
            control.push_snapshot("event: patch\ndata: {}\n\n".to_owned());

            // Wait until the reconnect attempt actually runs and logs the actionable refusal diagnostic.
            timeout(Duration::from_secs(5), async {
                loop {
                    let captured = logs.read();
                    let after = &captured[logged_before..];
                    if after.contains("identity fingerprint changed")
                        && after.contains("restart the process")
                    {
                        break;
                    }
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "running Managed Endpoint must log an actionable restart-required refusal; got logs:\n{}",
                    logs.read()
                )
            });
            assert_eq!(
                control.metrics.tls_accepts.load(Ordering::SeqCst),
                1,
                "running Managed Endpoint must refuse changed identity and never open a new Control stream"
            );

            let _ = shutdown1_tx.send(());
            let _ = timeout(Duration::from_secs(5), task1).await;

            // 3. Fresh Managed Endpoint process with the replacement key must require fresh Control input
            //    before dialing any Relay or serving Visitor traffic.
            let runtime2 = runewarp::EndpointRuntime::prepare(&endpoint_config(), localhost(0))
                .await
                .expect("endpoint runtime 2 prepares with replacement key");
            let (shutdown2_tx, shutdown2_rx) = tokio::sync::oneshot::channel();
            let task2 = tokio::task::spawn_local(async move {
                let _ = runtime2
                    .run(async move {
                        let _ = shutdown2_rx.await;
                        Ok(runewarp::ShutdownMode::Fast)
                    })
                    .await;
            });

            timeout(Duration::from_secs(5), async {
                loop {
                    if control.metrics.tls_accepts.load(Ordering::SeqCst) >= 2 {
                        break;
                    }
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("fresh Endpoint process with replacement key must connect to Control");

            assert!(
                visitor_ping(relay_visitor_addr, &backend_cert)
                    .await
                    .is_err(),
                "fresh Endpoint process must not dial Relays until fresh Control input applies"
            );

            control.push_snapshot(snapshot_sse(
                "ep-2",
                &format!(r#"{{"routing":{{"policy":"local"}},"relays":["{relay_tunnel_addr}"]}}"#),
            ));
            wait_until_visitor_ok(relay_visitor_addr, &backend_cert).await;

            let _ = shutdown2_tx.send(());
            let _ = timeout(Duration::from_secs(5), task2).await;
        })
        .await;

    relay_task.abort();
    control.shutdown().await;
    backend.1.abort();
}

async fn spawn_tls_echo_backend(
    certificate: &CertificateDer<'static>,
    private_key: &[u8],
    response: [u8; 4],
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind(localhost(0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(
        RustlsServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], private_key_from_der(private_key))
            .unwrap(),
    ));
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp_stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls_stream) = acceptor.accept(tcp_stream).await else {
                    return;
                };
                let mut request = [0_u8; 4];
                while tls_stream.read_exact(&mut request).await.is_ok() {
                    if tls_stream.write_all(&response).await.is_err() {
                        break;
                    }
                    if tls_stream.flush().await.is_err() {
                        break;
                    }
                }
                let _ = tls_stream.shutdown().await;
            });
        }
    });
    (addr, task)
}

#[tokio::test]
async fn managed_endpoint_empty_to_active_to_empty_converges_and_preserves_retiring_on_one_session()
{
    let (backend_cert, backend_key) = make_self_signed_cert(APP_HOSTNAME);
    let backend = spawn_tls_echo_backend(&backend_cert, &backend_key, *b"pong").await;
    let mut harness = ManagedEndpointHarness::start(backend.0, backend_cert.clone()).await;
    let relay_a = harness.spawn_relay_instance().await;
    let addr_a = format!("localhost:{}", relay_a.tunnel_addr.port());

    // 1. Initial empty assignment: converged with zero Relay dials and complete empty state.
    harness.push_assignment("rev-empty-1", &[]);
    wait_for_applied(&mut harness.event_rx, "rev-empty-1").await;
    wait_for_state_revision(&harness.control.metrics, "rev-empty-1").await;
    assert_eq!(
        harness.convergence(),
        EndpointAssignmentConvergence::Converged
    );
    assert_eq!(
        harness.worker_count(),
        0,
        "initial empty assignment must spawn zero workers"
    );
    assert_eq!(
        harness.dial_attempts(),
        0,
        "initial empty assignment must make zero Relay dials"
    );
    assert_eq!(
        harness
            .control
            .metrics
            .state_bodies
            .lock()
            .unwrap()
            .last()
            .cloned(),
        Some(json!({
            "revision": "rev-empty-1",
            "relays": {},
            "services": {"seq": 1, "names": []},
        }))
    );
    assert_eq!(
        harness.control.metrics.tls_accepts.load(Ordering::SeqCst),
        1
    );

    // 2. Transition to active assignment on the same hosting session: open a live TLS stream.
    harness.push_assignment("rev-active", &[&addr_a]);
    wait_for_applied(&mut harness.event_rx, "rev-active").await;
    wait_for_state_revision(&harness.control.metrics, "rev-active").await;
    wait_until(|| harness.convergence() == EndpointAssignmentConvergence::Converged).await;
    assert_eq!(harness.worker_count(), 1);
    let dials_after_active = harness.dial_attempts();
    assert_eq!(dials_after_active, 1, "active assignment dials Relay once");

    let connector = TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(root_store_with(&harness.backend_cert))
            .with_no_client_auth(),
    ));
    let tcp = TcpStream::connect(relay_a.visitor_addr).await.unwrap();
    let mut live_visitor = connector
        .connect(ServerName::try_from(APP_HOSTNAME.to_owned()).unwrap(), tcp)
        .await
        .unwrap();
    live_visitor.write_all(b"ping").await.unwrap();
    let mut response = [0_u8; 4];
    live_visitor.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"pong");
    assert_eq!(
        harness.control.metrics.tls_accepts.load(Ordering::SeqCst),
        1
    );

    // 3. Return to empty assignment on the same session: converged with zero new Relay dials,
    //    complete empty relays map reported, and the existing live Visitor stream stays open
    //    uninterrupted over the Retiring Tunnel connection.
    harness.push_assignment("rev-empty-2", &[]);
    wait_for_applied(&mut harness.event_rx, "rev-empty-2").await;
    wait_for_state_revision(&harness.control.metrics, "rev-empty-2").await;
    assert_eq!(
        harness.convergence(),
        EndpointAssignmentConvergence::Converged
    );
    assert_eq!(
        harness.worker_count(),
        1,
        "returning to empty must preserve the Retiring connection"
    );
    assert_eq!(
        harness.dial_attempts(),
        dials_after_active,
        "returning to empty must make zero new Relay dials"
    );
    let last_empty_state = harness
        .control
        .metrics
        .state_bodies
        .lock()
        .unwrap()
        .last()
        .cloned()
        .expect("empty state body");
    assert_eq!(last_empty_state["revision"], json!("rev-empty-2"));
    assert_eq!(last_empty_state["relays"], json!({}));
    assert_eq!(last_empty_state["services"]["names"], json!([]));
    assert!(
        last_empty_state["services"]["seq"]
            .as_u64()
            .is_some_and(|seq| seq >= 2),
        "expected monotonic seq >= 2, got {last_empty_state}"
    );
    live_visitor.write_all(b"ping").await.unwrap();
    live_visitor.read_exact(&mut response).await.unwrap();
    assert_eq!(
        &response, b"pong",
        "established stream must remain uninterrupted across active -> empty"
    );
    drop(live_visitor);
    assert_eq!(
        harness.control.metrics.tls_accepts.load(Ordering::SeqCst),
        1
    );

    // 4. Remote Relay closure ends the Retiring connection cleanly with zero new dials.
    relay_a.close_remotely().await;
    wait_until(|| harness.worker_count() == 0).await;
    assert_eq!(
        harness.dial_attempts(),
        dials_after_active,
        "Retiring closure must not trigger any new Relay dial"
    );
    assert_eq!(
        harness.convergence(),
        EndpointAssignmentConvergence::Converged
    );

    harness.shutdown().await;
    backend.1.abort();
}

#[tokio::test]
async fn assignment_only_never_falls_through_to_the_local_catch_all() {
    let (cert, key) = make_self_signed_cert(APP_HOSTNAME);
    let backend = spawn_tls_backend(&cert, &key, *b"pong").await;
    let mut harness = ManagedEndpointHarness::start(backend.0, cert.clone()).await;
    let relay = harness.spawn_relay_instance().await;
    let address = format!("localhost:{}", relay.tunnel_addr.port());
    harness.push_assignment("local", &[&address]);
    wait_until_visitor_ok(relay.visitor_addr, &cert).await;

    let initial_dials = harness.dial_attempts();
    let rejected = || async {
        let error = timeout(
            Duration::from_secs(3),
            visitor_ping(relay.visitor_addr, &cert),
        )
        .await
        .expect("Visitor received a response")
        .expect_err("local backend answered");
        assert_eq!(
            error
                .get_ref()
                .and_then(|e| e.downcast_ref::<rustls::Error>()),
            Some(&rustls::Error::AlertReceived(
                rustls::AlertDescription::UnrecognisedName
            ))
        );
    };
    let row = json!({"hostname":APP_HOSTNAME,"service":"svc-0","certificate_source":"supplied"});
    for (revision, rows) in [("assigned", json!([row])), ("withdrawn", json!([]))] {
        let input =
            json!({"relays":[address],"routing":{"policy":"assignment_only","assignments":rows}});
        harness
            .control
            .push_snapshot(snapshot_sse(revision, &input.to_string()));
        wait_for_state_revision(&harness.control.metrics, revision).await;
        rejected().await;
    }
    // A malformed replacement must neither enable local routing nor retire the assigned Relay.
    let invalid = json!({
        "relays":["other.example.com"],
        "peers":{"home":"rw1lmwt4xrk2sepplkuh2v8v4pjzrldew5cwe2ryy87mjafsaj5xggqgau9hw"},
        "routing":{"policy":"local","assignments":[row]}
    });
    harness
        .control
        .push_snapshot(snapshot_sse("invalid", &invalid.to_string()));
    timeout(Duration::from_secs(5), async {
        while let Some(event) = harness.event_rx.recv().await {
            if matches!(event,ManagedSessionEvent::Rejected {revision} if revision=="invalid") {
                return;
            }
        }
        panic!("session ended");
    })
    .await
    .unwrap();
    rejected().await;
    assert_eq!(harness.dial_attempts(), initial_dials);
    harness.push_assignment("independent", &[&address]);
    wait_for_state_revision(&harness.control.metrics, "independent").await;
    wait_until_visitor_ok(relay.visitor_addr, &cert).await;
    assert!(
        harness
            .control
            .metrics
            .state_bodies
            .lock()
            .unwrap()
            .iter()
            .all(|body| body["revision"] != "invalid")
    );
    relay.close_remotely().await;
    backend.1.abort();
    harness.shutdown().await;
}

#[tokio::test]
async fn cancelled_session_cannot_start_workers_from_a_queued_snapshot() {
    use futures_util::FutureExt;
    use runewarp::{EndpointAssignmentAdapter, ManagedSessionLimits, RoleAdapter};
    let (mut controller, mut adapter) = AddressController::for_managed(Arc::new(|_, _| {
        panic!("cancelled session started an address worker")
    }));
    let input = |relays: &[&str]| {
        EndpointAssignmentAdapter::parse_input(
            &json!({"relays":relays, "routing":{"policy":"local"}}).to_string(),
            &ManagedSessionLimits::default(),
        )
        .unwrap()
    };
    // Lose the old session after enqueue but before the controller runs.
    assert!(
        adapter
            .apply(input(&["old.example.com"]))
            .now_or_never()
            .is_none()
    );
    let runner = tokio::spawn(async move { controller.run().await });
    adapter.apply(input(&[])).await.unwrap();
    drop(adapter);
    runner.await.unwrap().unwrap();
}
