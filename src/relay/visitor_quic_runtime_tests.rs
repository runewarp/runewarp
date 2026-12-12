//! QUIC Visitors end to end: a real Quinn client, the Relay and Endpoint runtimes, and a real
//! Quinn server as the Service's backend. Both runtimes load their operator config from files;
//! programmatic limits stand in for the fixed ones.
//!
//! Two races cannot be forced from out here, so `tunnel::tests::associations` covers them on real
//! Tunnel connections: a reject that arrives late, and datagrams that overtake their open.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::admission::RelayAdmissionLimits;
use super::visitor_quic::{AssociationTableLimits, VisitorAssociations};
use super::{Relay, RelayBindConfig};
use crate::endpoint::{EndpointStreamBudget, VisitorQuicLimits};
use crate::tunnel::AssociationLimits;
use crate::{RelayAdmission, RelayAuthorization, ShutdownMode};

const APP: &str = "app.example.test";
const STEP: Duration = Duration::from_secs(20);
const IDLE: Duration = Duration::from_millis(600);

/// The default is every production value.
#[derive(Clone, Copy, Default)]
struct Limits {
    relay: AssociationTableLimits,
    endpoint: VisitorQuicLimits,
}

struct Runtimes {
    limits: Limits,
    relay_address: SocketAddr,
    associations: Arc<VisitorAssociations>,
    relay: JoinHandle<()>,
    router: super::TunnelRouter,
    endpoint: Option<RunningEndpoint>,
    directory: tempfile::TempDir,
}

struct RunningEndpoint {
    budget: Arc<EndpointStreamBudget>,
    stop: tokio::sync::oneshot::Sender<()>,
    run: JoinHandle<()>,
}

impl Drop for Runtimes {
    fn drop(&mut self) {
        self.relay.abort();
    }
}

impl Runtimes {
    async fn start(limits: Limits, quic_backend: Option<SocketAddr>) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let identity = crate::IdentityKey::generate().unwrap();
        std::fs::write(directory.path().join("identity.key"), identity.to_pem()).unwrap();
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        std::fs::write(directory.path().join("relay.crt"), certificate.cert.pem()).unwrap();
        std::fs::write(
            directory.path().join("relay.key"),
            certificate.signing_key.serialize_pem(),
        )
        .unwrap();
        let relay_toml = directory.path().join("relay.toml");
        std::fs::write(
            &relay_toml,
            format!(
                "hostname = \"localhost\"\ncert-file = \"relay.crt\"\nkey-file = \"relay.key\"\n\n[[tunnel]]\nvisitor-hostnames = [\"{APP}\"]\nallow-hosts = [\"{}\"]\nvisitor-protocols = [\"tls\", \"quic\"]\n",
                identity.endpoint_identity()
            ),
        )
        .unwrap();
        let relay_config = crate::load_relay_config(&relay_toml).unwrap();
        let hostname = relay_config.hostname.clone();
        let authorization =
            RelayAuthorization::from_static_tunnels(&hostname, &relay_config.tunnels).unwrap();
        let bind = tokio::net::lookup_host(("localhost", 0))
            .await
            .unwrap()
            .next()
            .unwrap();
        let relay = Relay::bind_with_admission_limits_and_proxy(
            RelayBindConfig {
                visitor_bind_addrs: vec![bind],
                tunnel_connection_bind_addrs: vec![bind],
                readiness_bind_addrs: Vec::new(),
                metrics_bind_addrs: Vec::new(),
                relay_hostname: hostname,
                authorization: authorization.clone(),
                visitor_tls_config: None,
                quic_server_config: crate::make_relay_tunnel_h3_config(
                    vec![certificate.cert.der().clone()],
                    PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der()).into(),
                    Arc::new(authorization),
                )
                .unwrap(),
                admission: RelayAdmission::Static,
            },
            vec![crate::listener_socket::ListenerBindTarget::explicit(bind)],
            vec![crate::listener_socket::ListenerBindTarget::explicit(bind)],
            RelayAdmissionLimits {
                visitor_associations: limits.relay,
                association_contexts: limits.endpoint.contexts,
                ..RelayAdmissionLimits::default()
            },
            None,
            Vec::new(),
            None,
            crate::RelayRuntimeGeneration::generate(),
            None,
        )
        .await
        .unwrap();
        let relay_address = relay.tunnel_addr().unwrap();
        let associations = relay.visitor_associations.clone();
        let router = relay.tunnel_router.clone();
        let relay = tokio::spawn(async move {
            let _ = relay.run().await;
        });

        let mut runtimes = Self {
            limits,
            relay_address,
            associations,
            relay,
            router,
            endpoint: None,
            directory,
        };
        runtimes.start_endpoint(quic_backend).await;
        runtimes
    }

    /// Starts the Endpoint from its `config.toml`. Without a QUIC backend its Service has only a
    /// `tcp://` target, so the Endpoint refuses every association with `no_service`.
    async fn start_endpoint(&mut self, quic_backend: Option<SocketAddr>) {
        let backend = match quic_backend {
            Some(backend) => format!(
                "backend = [\"tcp://127.0.0.1:9\", \"udp://{backend}\"]\nvisitor-quic = \"passthrough\""
            ),
            None => "backend = \"tcp://127.0.0.1:9\"".to_owned(),
        };
        let config_path = self.directory.path().join("config.toml");
        std::fs::write(
            &config_path,
            format!(
                "relays = [\"localhost:{}\"]\nca-file = \"relay.crt\"\nidentity-key = \"identity.key\"\n\n[[service]]\nvisitor-hostnames = [\"{APP}\"]\n{backend}\n",
                self.relay_address.port()
            ),
        )
        .unwrap();
        let settings = crate::load_endpoint_config(&config_path).unwrap();
        let runtime = crate::EndpointRuntime::prepare_with_visitor_quic(
            &settings,
            self.relay_address,
            self.limits.endpoint,
        )
        .await
        .unwrap();
        let budget = runtime.stream_budget_for_test();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let run = tokio::task::spawn_blocking({
            let handle = tokio::runtime::Handle::current();
            move || {
                handle.block_on(async {
                    let _ = runtime
                        .run(async {
                            let _ = stopped.await;
                            Ok(ShutdownMode::Fast)
                        })
                        .await;
                });
            }
        });
        self.endpoint = Some(RunningEndpoint { budget, stop, run });
    }

    async fn stop_endpoint(&mut self) {
        let endpoint = self.endpoint.take().unwrap();
        let _ = endpoint.stop.send(());
        timeout(STEP, endpoint.run).await.unwrap().unwrap();
    }

    /// Associations with a backend socket at the Endpoint.
    fn endpoint_associations(&self) -> usize {
        let budget = &self.endpoint.as_ref().unwrap().budget;
        budget.limits().visitor_quic.max_associations - budget.associations().available_permits()
    }

    async fn reaches(&self, unconfirmed_and_confirmed: (usize, usize), at_endpoint: usize) {
        eventually(|| {
            self.associations.counts() == unconfirmed_and_confirmed
                && self.endpoint_associations() == at_endpoint
        })
        .await;
    }
}

async fn eventually(mut reached: impl FnMut() -> bool) {
    timeout(STEP, async {
        while !reached() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the condition is reached");
}

/// A QUIC server for [`APP`] that echoes every stream.
struct Backend {
    endpoint: quinn::Endpoint,
    certificate: rustls::pki_types::CertificateDer<'static>,
}

impl Drop for Backend {
    fn drop(&mut self) {
        self.endpoint.close(quinn::VarInt::from_u32(0), b"");
    }
}

impl Backend {
    /// With `retry`, every Visitor must first validate its address, as behind a DoS defense.
    fn start(retry: bool) -> Self {
        let certificate = rcgen::generate_simple_self_signed(vec![APP.to_owned()]).unwrap();
        let config = quinn::ServerConfig::with_single_cert(
            vec![certificate.cert.der().clone()],
            PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der()).into(),
        )
        .unwrap();
        let endpoint =
            quinn::Endpoint::server(config, SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let accepting = endpoint.clone();
        tokio::spawn(async move {
            while let Some(incoming) = accepting.accept().await {
                if retry && !incoming.remote_address_validated() {
                    incoming.retry().unwrap();
                    continue;
                }
                tokio::spawn(async move {
                    let Ok(connection) = incoming.await else {
                        return;
                    };
                    while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                        tokio::io::copy(&mut recv, &mut send).await.unwrap();
                        send.finish().unwrap();
                    }
                });
            }
        });
        Self {
            endpoint,
            certificate: certificate.cert.der().clone(),
        }
    }

    fn address(&self) -> SocketAddr {
        self.endpoint.local_addr().unwrap()
    }

    /// Starts a Visitor that trusts this backend, on its own UDP port.
    fn visitor(&self, relay: SocketAddr, idle: Duration) -> quinn::Connecting {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.certificate.clone()).unwrap();
        let mut config = quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(idle.try_into().unwrap()));
        config.transport_config(Arc::new(transport));
        let mut endpoint = quinn::Endpoint::client(SocketAddr::new(relay.ip(), 0)).unwrap();
        endpoint.set_default_client_config(config);
        endpoint.connect(relay, APP).unwrap()
    }

    async fn connect(&self, relay: SocketAddr) -> quinn::Connection {
        timeout(STEP, self.visitor(relay, STEP))
            .await
            .expect("the handshake finishes")
            .expect("the Visitor reaches the backend")
    }
}

async fn echo(connection: &quinn::Connection, payload: &[u8]) {
    timeout(STEP, async {
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        let (_, echoed) = tokio::join!(
            async {
                send.write_all(payload).await.unwrap();
                send.finish().unwrap();
            },
            recv.read_to_end(payload.len() + 1)
        );
        assert!(echoed.unwrap() == payload, "the backend echoes the payload");
    })
    .await
    .expect("the echo finishes");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_quic_visitor_reaches_its_backend_and_is_confirmed() {
    let backend = Backend::start(false);
    let runtimes = Runtimes::start(Limits::default(), Some(backend.address())).await;

    let first = backend.connect(runtimes.relay_address).await;
    let second = backend.connect(runtimes.relay_address).await;
    assert_eq!(
        first.peer_identity().unwrap().downcast_ref(),
        Some(&vec![backend.certificate.clone()]),
        "TLS ends at the backend"
    );
    let payload = (0..512 * 1024)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    tokio::join!(echo(&first, &payload), echo(&second, b"small"));
    runtimes.reaches((0, 2), 2).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backend_retry_keeps_the_association() {
    let backend = Backend::start(true);
    let runtimes = Runtimes::start(Limits::default(), Some(backend.address())).await;

    let visitor = backend.connect(runtimes.relay_address).await;
    echo(&visitor, b"validated").await;
    runtimes.reaches((0, 1), 1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_idle_visitor_is_retired_by_either_peer() {
    let backend = Backend::start(false);
    let relay_idles = Limits {
        relay: AssociationTableLimits {
            idle_timeout: IDLE,
            ..AssociationTableLimits::default()
        },
        ..Limits::default()
    };
    let endpoint_idles = Limits {
        endpoint: VisitorQuicLimits {
            idle_timeout: IDLE,
            ..VisitorQuicLimits::default()
        },
        ..Limits::default()
    };
    for limits in [relay_idles, endpoint_idles] {
        // The Relay looks again at a confirmed association once its unconfirmed deadline passes.
        let limits = Limits {
            relay: AssociationTableLimits {
                unconfirmed_timeout: Duration::from_secs(1),
                ..limits.relay
            },
            ..limits
        };
        let runtimes = Runtimes::start(limits, Some(backend.address())).await;
        let visitor = backend.connect(runtimes.relay_address).await;
        echo(&visitor, b"hello").await;
        runtimes.reaches((0, 1), 1).await;

        runtimes.reaches((0, 0), 0).await;
        assert!(visitor.close_reason().is_none(), "nobody told the Visitor");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_visitor_whose_backend_never_answers_expires_unconfirmed() {
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let limits = Limits {
        relay: AssociationTableLimits {
            unconfirmed_timeout: Duration::from_millis(500),
            ..AssociationTableLimits::default()
        },
        ..Limits::default()
    };
    let runtimes = Runtimes::start(limits, Some(silent.local_addr().unwrap())).await;
    let backend = Backend::start(false);
    let visitor = backend.visitor(runtimes.relay_address, STEP);

    let mut initial = [0; 2_000];
    let (length, _) = timeout(STEP, silent.recv_from(&mut initial))
        .await
        .expect("the backend gets the Visitor's Initial")
        .unwrap();
    assert!(length >= 1_200);
    runtimes.reaches((1, 0), 1).await;
    drop(visitor);
    runtimes.reaches((0, 0), 0).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_visitor_the_endpoint_refuses_hears_an_initial_close() {
    let backend = Backend::start(false);
    // The Service has no QUIC backend, so the Endpoint answers every open with `no_service`.
    let runtimes = Runtimes::start(Limits::default(), None).await;

    let refused = timeout(
        STEP,
        backend.visitor(runtimes.relay_address, Duration::from_secs(30)),
    )
    .await
    .expect("the Visitor stops before its idle timeout");
    let Err(quinn::ConnectionError::ConnectionClosed(close)) = refused else {
        panic!("expected an Initial close, got {refused:?}");
    };
    // TLS alert 112, unrecognized_name.
    assert_eq!(close.error_code, quinn::TransportErrorCode::crypto(112));
    runtimes.reaches((0, 0), 0).await;
    assert!(
        runtimes.associations.admitted() >= 1,
        "the Relay did place the Visitor"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn losing_the_tunnel_retires_the_association_and_a_new_visitor_gets_a_new_one() {
    let backend = Backend::start(false);
    let mut runtimes = Runtimes::start(Limits::default(), Some(backend.address())).await;
    let visitor = backend.connect(runtimes.relay_address).await;
    echo(&visitor, b"before").await;
    runtimes.reaches((0, 1), 1).await;

    let budget = runtimes.endpoint.as_ref().unwrap().budget.clone();
    runtimes.stop_endpoint().await;
    eventually(|| {
        runtimes.associations.counts() == (0, 0)
            && budget.associations().available_permits()
                == budget.limits().visitor_quic.max_associations
    })
    .await;

    runtimes.start_endpoint(Some(backend.address())).await;
    let next = backend.connect(runtimes.relay_address).await;
    echo(&next, b"after").await;
    runtimes.reaches((0, 1), 1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exhausted_connection_gives_way_to_a_fresh_one_and_keeps_its_visitors() {
    let backend = Backend::start(false);
    let contexts = AssociationLimits { max_context: 2 };
    let idle_timeout = Duration::from_secs(3);
    let limits = Limits {
        relay: AssociationTableLimits {
            idle_timeout,
            ..AssociationTableLimits::default()
        },
        endpoint: VisitorQuicLimits {
            idle_timeout,
            contexts,
            ..VisitorQuicLimits::default()
        },
    };
    let runtimes = Runtimes::start(limits, Some(backend.address())).await;

    let first = backend.connect(runtimes.relay_address).await;
    let second = backend.connect(runtimes.relay_address).await;
    // The second context ID was the connection's last, so this Visitor needs a new connection.
    let third = backend.connect(runtimes.relay_address).await;
    for visitor in [&first, &second, &third] {
        echo(visitor, b"still here").await;
    }
    runtimes.reaches((0, 3), 3).await;
    assert_eq!(runtimes.router.active_connection_count().await, 2);

    // The withdrawn connection closes once its own Visitors are gone.
    timeout(STEP, async {
        while runtimes.router.active_connection_count().await > 1 {
            echo(&third, b"unaffected").await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the exhausted connection closes");
    echo(&third, b"unaffected").await;
    runtimes.reaches((0, 1), 1).await;
}
