//! The Endpoint's side of one QUIC Visitor: a connected UDP socket to the Service's backend.
//!
//! The Endpoint forwards payloads both ways and reads none of them: the backend terminates QUIC.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::{Instant, sleep_until, timeout};

use super::{EndpointStreamBudget, LiveServices};
use crate::metrics::{
    EndpointAssociationRetireReason as RetireReason, EndpointDatagramDropReason as DropReason,
};
use crate::tunnel::{
    AssociationCloseReason, AssociationRejectReason, AssociationSendError, EndpointAssociation,
};

/// The smallest payload every association must carry toward the Relay: a full-sized QUIC Initial.
/// With the context ID it is a 1,204-byte datagram at the WebTransport session.
const MIN_PAYLOAD: usize = 1_200;

/// Holds any datagram that fits a Tunnel datagram, plus one byte so a larger one is noticed.
const BACKEND_DATAGRAM_BUFFER: usize = 1_501;

#[derive(Clone)]
pub(super) struct VisitorAssociationHandler {
    services: LiveServices,
    budget: Arc<EndpointStreamBudget>,
}

impl VisitorAssociationHandler {
    pub(super) fn new(services: LiveServices, budget: Arc<EndpointStreamBudget>) -> Self {
        Self { services, budget }
    }

    /// Carry one association until either side ends it, or refuse it. The winning Service answers
    /// alone: one without a QUIC backend refuses even if the Catch-all Service has one.
    pub(super) async fn handle(self, association: EndpointAssociation) {
        let metrics = self.budget.metrics().clone();
        let reject = |association: EndpointAssociation, reason| {
            association.reject(reason);
            metrics.visitor_association_retired(match reason {
                AssociationRejectReason::NoService => RetireReason::NoService,
                AssociationRejectReason::Unavailable => RetireReason::Unavailable,
            });
        };
        let services = self.services.load();
        let Some(backend) = services.quic_backend(association.hostname()) else {
            return reject(association, AssociationRejectReason::NoService);
        };
        if association.max_payload() < MIN_PAYLOAD {
            return reject(association, AssociationRejectReason::Unavailable);
        }
        let Ok(_permit) = self.budget.associations().try_acquire_owned() else {
            return reject(association, AssociationRejectReason::Unavailable);
        };
        let limits = self.budget.limits();
        let connected = timeout(limits.backend_connect_timeout, connect_backend(backend)).await;
        let Ok(Ok(backend)) = connected else {
            return reject(association, AssociationRejectReason::Unavailable);
        };
        let _live = metrics.visitor_association_opened();
        let ended = self
            .carry(association, backend, limits.visitor_quic.idle_timeout)
            .await;
        metrics.visitor_association_retired(ended);
    }

    async fn carry(
        &self,
        mut association: EndpointAssociation,
        backend: UdpSocket,
        idle_timeout: Duration,
    ) -> RetireReason {
        let metrics = self.budget.metrics();
        let mut buffer = [0_u8; BACKEND_DATAGRAM_BUFFER];
        let mut last_active = Instant::now();
        let idle = sleep_until(last_active + idle_timeout);
        tokio::pin!(idle);
        loop {
            tokio::select! {
                payload = association.recv() => {
                    let Some(payload) = payload else {
                        return RetireReason::RelayClosed;
                    };
                    last_active = Instant::now();
                    // Lost like any UDP datagram. A refusal by the backend's host shows up here
                    // or below; the Visitor's QUIC retries until either idle timeout.
                    if backend.send(&payload).await.is_err() {
                        metrics.visitor_datagram_dropped(DropReason::BackendSendFailed);
                    }
                }
                received = backend.recv(&mut buffer) => match received {
                    Ok(length) => {
                        last_active = Instant::now();
                        match association.send(&buffer[..length]) {
                            Ok(()) => {}
                            Err(AssociationSendError::TooLarge) => {
                                metrics.visitor_datagram_dropped(DropReason::Oversized);
                            }
                            Err(AssociationSendError::Closed) => return RetireReason::RelayClosed,
                        }
                    }
                    Err(error) if is_refusal(&error) => {}
                    Err(_) => {
                        association.close(AssociationCloseReason::Backend);
                        return RetireReason::BackendError;
                    }
                },
                () = &mut idle => {
                    let expires = last_active + idle_timeout;
                    if expires <= Instant::now() {
                        association.close(AssociationCloseReason::Idle);
                        return RetireReason::Idle;
                    }
                    idle.as_mut().reset(expires);
                }
            }
        }
    }
}

/// An ICMP unreachable that a connected UDP socket reports. The backend may be restarting.
fn is_refusal(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
    )
}

/// A UDP socket connected to the first usable address of `backend`, a `host:port`.
async fn connect_backend(backend: &str) -> io::Result<UdpSocket> {
    let mut last_error = None;
    for address in tokio::net::lookup_host(backend).await? {
        let any: std::net::IpAddr = if address.is_ipv4() {
            std::net::Ipv4Addr::UNSPECIFIED.into()
        } else {
            std::net::Ipv6Addr::UNSPECIFIED.into()
        };
        let connected = async {
            let socket = UdpSocket::bind((any, 0)).await?;
            socket.connect(address).await?;
            Ok(socket)
        };
        match connected.await {
            Ok(socket) => return Ok(socket),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| io::Error::other("the backend name has no address")))
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use tokio::sync::mpsc;

    use super::*;
    use crate::endpoint::{
        EndpointStreamLimits, ServicesSnapshot, TerminationTlsConfigs, VisitorQuicLimits,
    };
    use crate::tunnel::{AssociationEnd, RelayAssociation, RelayAssociationEvents, RelayTunnel};
    use crate::{EndpointTlsMode, PublicHostname, ServiceConfig};

    const STEP: Duration = Duration::from_secs(5);

    /// The Relay's end of the association under test.
    struct Visitor {
        association: RelayAssociation,
        datagrams: mpsc::UnboundedReceiver<Bytes>,
        ended: mpsc::UnboundedReceiver<AssociationEnd>,
    }

    struct Events {
        datagrams: mpsc::UnboundedSender<Bytes>,
        ended: mpsc::UnboundedSender<AssociationEnd>,
    }

    impl RelayAssociationEvents for Events {
        fn datagram(&self, payload: Bytes) {
            let _ = self.datagrams.send(payload);
        }

        fn ended(&self, end: AssociationEnd) {
            let _ = self.ended.send(end);
        }
    }

    impl Visitor {
        fn open(relay: &RelayTunnel, hostname: &str) -> Self {
            let (datagrams, heard) = mpsc::unbounded_channel();
            let (ended, heard_end) = mpsc::unbounded_channel();
            let association = relay
                .open_association(
                    PublicHostname::try_from(hostname).unwrap(),
                    Arc::new(Events { datagrams, ended }),
                )
                .unwrap();
            Self {
                association,
                datagrams: heard,
                ended: heard_end,
            }
        }

        async fn datagram(&mut self) -> Bytes {
            timeout(STEP, self.datagrams.recv()).await.unwrap().unwrap()
        }

        async fn end(&mut self) -> AssociationEnd {
            timeout(STEP, self.ended.recv()).await.unwrap().unwrap()
        }
    }

    fn service(hostname: Option<&str>) -> ServiceConfig {
        ServiceConfig {
            public_hostnames: hostname
                .map(|hostname| vec![PublicHostname::try_from(hostname).unwrap().into()]),
            tcp_backend: Some("127.0.0.1:9".to_owned()),
            tls_mode: EndpointTlsMode::Passthrough,
            quic_backend: None,
            proxy_protocol: None,
            certificate: None,
        }
    }

    /// Runs the handler for every association over a real Tunnel pair.
    async fn start(
        services: Vec<(ServiceConfig, Option<String>)>,
        limits: VisitorQuicLimits,
    ) -> (Arc<RelayTunnel>, Arc<EndpointStreamBudget>) {
        start_against(services, limits, quinn::EndpointConfig::default()).await
    }

    async fn start_against(
        services: Vec<(ServiceConfig, Option<String>)>,
        limits: VisitorQuicLimits,
        relay_config: quinn::EndpointConfig,
    ) -> (Arc<RelayTunnel>, Arc<EndpointStreamBudget>) {
        let identity = crate::generate_endpoint_identity().unwrap();
        let fixture = crate::relay::tunnel_router::tests::TunnelConnectionFixture::connect_with(
            &identity,
            relay_config,
        )
        .await
        .unwrap();
        let relay = fixture.relay_connection.clone();
        timeout(STEP, async {
            while relay.max_association_payload() < 1_400 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("path MTU discovery finishes");
        let budget = Arc::new(EndpointStreamBudget::new(EndpointStreamLimits {
            visitor_quic: limits,
            ..EndpointStreamLimits::default()
        }));
        let services = services
            .into_iter()
            .map(|(service, quic_backend)| ServiceConfig {
                quic_backend,
                ..service
            })
            .collect();
        let handler = VisitorAssociationHandler::new(
            LiveServices::new(ServicesSnapshot::new(
                services,
                TerminationTlsConfigs::empty(),
            )),
            budget.clone(),
        );
        tokio::spawn(async move {
            while let Ok(association) = fixture.endpoint_connection.accept_association().await {
                tokio::spawn(handler.clone().handle(association));
            }
        });
        (relay, budget)
    }

    async fn backend() -> (UdpSocket, String) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap().to_string();
        (socket, address)
    }

    async fn receive(backend: &UdpSocket) -> (Vec<u8>, std::net::SocketAddr) {
        let mut buffer = vec![0; 2_000];
        let (length, from) = timeout(STEP, backend.recv_from(&mut buffer))
            .await
            .expect("the backend hears the Visitor")
            .unwrap();
        buffer.truncate(length);
        (buffer, from)
    }

    #[tokio::test]
    async fn each_association_has_its_own_backend_socket() {
        let (backend, address) = backend().await;
        let (relay, budget) = start(
            vec![(service(None), Some(address))],
            VisitorQuicLimits::default(),
        )
        .await;
        let mut first = Visitor::open(&relay, "app.example.test");
        let mut second = Visitor::open(&relay, "app.example.test");

        first.association.send(b"one").unwrap();
        let (payload, first_source) = receive(&backend).await;
        assert_eq!(payload, b"one");
        second.association.send(b"two").unwrap();
        let (payload, second_source) = receive(&backend).await;
        assert_eq!(payload, b"two");
        assert_ne!(first_source, second_source);

        backend.send_to(b"to two", second_source).await.unwrap();
        backend.send_to(b"to one", first_source).await.unwrap();
        assert_eq!(first.datagram().await, "to one");
        assert_eq!(second.datagram().await, "to two");

        // Closing from the Relay frees the socket.
        first.association.close(AssociationCloseReason::Idle);
        let limits = VisitorQuicLimits::default();
        timeout(STEP, async {
            while budget.associations().available_permits() < limits.max_associations - 1 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("the closed association returns its budget");
    }

    #[tokio::test]
    async fn the_winning_service_answers_alone() {
        let (backend, address) = backend().await;
        let (relay, _) = start(
            vec![
                (service(Some("tcp.example.test")), None),
                (service(None), Some(address)),
            ],
            VisitorQuicLimits::default(),
        )
        .await;

        assert_eq!(
            Visitor::open(&relay, "tcp.example.test").end().await,
            AssociationEnd::Rejected(AssociationRejectReason::NoService)
        );
        let visitor = Visitor::open(&relay, "other.example.test");
        visitor.association.send(b"caught").unwrap();
        assert_eq!(receive(&backend).await.0, b"caught");
    }

    #[tokio::test]
    async fn an_endpoint_out_of_budget_or_without_a_usable_backend_is_unavailable() {
        let unavailable = AssociationEnd::Rejected(AssociationRejectReason::Unavailable);
        let (_backend, address) = backend().await;
        let (relay, _) = start(
            vec![
                (service(Some("app.example.test")), Some(address)),
                (
                    service(Some("broken.example.test")),
                    Some("not-a-socket-address".to_owned()),
                ),
            ],
            VisitorQuicLimits {
                max_associations: 1,
                ..VisitorQuicLimits::default()
            },
        )
        .await;

        assert_eq!(
            Visitor::open(&relay, "broken.example.test").end().await,
            unavailable
        );
        let held = Visitor::open(&relay, "app.example.test");
        let mut refused = Visitor::open(&relay, "app.example.test");
        assert_eq!(refused.end().await, unavailable);
        held.association.close(AssociationCloseReason::Idle);
    }

    #[tokio::test]
    async fn a_connection_that_cannot_return_a_full_initial_is_unavailable() {
        let (backend, address) = backend().await;
        // The Relay takes 1,200-byte packets, so a datagram toward it carries less than that.
        let mut relay_config = quinn::EndpointConfig::default();
        relay_config.max_udp_payload_size(1_200).unwrap();
        let (relay, _) = start_against(
            vec![(service(None), Some(address))],
            VisitorQuicLimits::default(),
            relay_config,
        )
        .await;

        let mut visitor = Visitor::open(&relay, "app.example.test");
        visitor.association.send(b"hello").unwrap();
        assert_eq!(
            visitor.end().await,
            AssociationEnd::Rejected(AssociationRejectReason::Unavailable)
        );
        assert!(
            backend.try_recv(&mut [0; 16]).is_err(),
            "the backend hears nothing"
        );
    }

    #[tokio::test]
    async fn an_idle_association_closes_and_traffic_either_way_keeps_it() {
        let (backend, address) = backend().await;
        let idle_timeout = Duration::from_millis(300);
        let (relay, _) = start(
            vec![(service(None), Some(address))],
            VisitorQuicLimits {
                idle_timeout,
                ..VisitorQuicLimits::default()
            },
        )
        .await;
        let started = Instant::now();
        let mut visitor = Visitor::open(&relay, "app.example.test");
        visitor.association.send(b"hello").unwrap();
        let (_, source) = receive(&backend).await;
        for _ in 0..4 {
            tokio::time::sleep(idle_timeout / 2).await;
            backend.send_to(b"event", source).await.unwrap();
            assert_eq!(visitor.datagram().await, "event");
        }
        assert!(started.elapsed() >= idle_timeout * 2);
        assert_eq!(visitor.end().await, AssociationEnd::Closed);
    }

    #[tokio::test]
    async fn an_oversized_backend_datagram_drops_alone_and_is_counted() {
        let (backend, address) = backend().await;
        let (relay, budget) = start(
            vec![(service(None), Some(address))],
            VisitorQuicLimits::default(),
        )
        .await;
        let mut visitor = Visitor::open(&relay, "app.example.test");
        visitor.association.send(b"hello").unwrap();
        let (_, source) = receive(&backend).await;

        backend.send_to(&[0; 1_900], source).await.unwrap();
        backend.send_to(b"fits", source).await.unwrap();
        assert_eq!(visitor.datagram().await, "fits");
        let metrics = budget.metrics().render();
        assert!(
            metrics.contains(
                "runewarp_endpoint_visitor_datagrams_dropped_total{reason=\"oversized\"} 1"
            ),
            "{metrics}"
        );
    }

    #[tokio::test]
    async fn association_metrics_count_opens_retirements_and_live_associations() {
        let (backend, address) = backend().await;
        let (relay, budget) = start(
            vec![
                (service(Some("tcp.example.test")), None),
                (service(None), Some(address)),
            ],
            VisitorQuicLimits::default(),
        )
        .await;
        let metric = |line: &str| {
            let metrics = budget.metrics().render();
            assert!(
                metrics.lines().any(|found| found == line),
                "{line}\n{metrics}"
            );
        };

        Visitor::open(&relay, "tcp.example.test").end().await;
        metric("runewarp_endpoint_visitor_associations_retired_total{reason=\"no_service\"} 1");
        let visitor = Visitor::open(&relay, "app.example.test");
        visitor.association.send(b"hello").unwrap();
        receive(&backend).await;
        metric("runewarp_endpoint_visitor_associations_opened_total 1");
        metric("runewarp_endpoint_visitor_associations 1");

        visitor.association.close(AssociationCloseReason::Idle);
        timeout(STEP, async {
            while !budget
                .metrics()
                .render()
                .contains("runewarp_endpoint_visitor_associations 0")
            {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("the closed association leaves the gauge");
        metric("runewarp_endpoint_visitor_associations_retired_total{reason=\"relay_closed\"} 1");
    }

    #[tokio::test]
    async fn a_refusing_backend_host_leaves_the_association_for_a_retry() {
        let (first_backend, address) = backend().await;
        let (relay, _) = start(
            vec![(service(None), Some(address.clone()))],
            VisitorQuicLimits::default(),
        )
        .await;
        drop(first_backend);
        let mut visitor = Visitor::open(&relay, "app.example.test");
        for _ in 0..3 {
            visitor.association.send(b"refused").unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(visitor.ended.try_recv().is_err());

        let restarted = UdpSocket::bind(&address).await.unwrap();
        visitor.association.send(b"again").unwrap();
        assert_eq!(receive(&restarted).await.0, b"again");
    }
}
