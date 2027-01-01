use std::io;
use std::io::Cursor;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use tracing::Instrument as _;

use super::admission::{AdmissionLimit, RelayAdmissionPolicy, VisitorAdmissionPermit};
use super::tunnel_router::{
    ActiveVisitorWork, TunnelRouteOutcome, TunnelRouter, VisitorRoute, VisitorWorkRejection,
};
use crate::acme::ACME_TLS_ALPN;
use crate::client_hello::read_client_hello;
use crate::metrics::{
    AcmeMetricEvent, CountedIo, VisitorCloseOutcome, VisitorDirection, VisitorRejectReason,
    VisitorTracker,
};
use crate::proxy::{TcpByteCounters, proxy_tcp_over_tunnel};
use crate::proxy_protocol::read_proxy_v2;
use crate::runtime_log;
use crate::runtime_log::{AcmeEvent, AcmeRole, RelayRouteOutcome};
use crate::tls_alert::{UNRECOGNIZED_NAME_ALERT_LIMIT, send_unrecognized_name_alert};
use crate::trace_export::{TARGET, TracedStage};
use crate::tunnel::{RelayTunnel, RelayTunnelStream};
use crate::tunnel_framing::encode_tunnel_stream;
use crate::{
    ProxyProtocolVersion, PublicHostname, RelayHostname, TrustedNetwork, VisitorTcpAddresses,
};

#[derive(Clone)]
pub(crate) struct VisitorIntake(Arc<VisitorIntakeInner>);

pub(crate) struct VisitorIntakeInner {
    relay_hostname: RelayHostname,
    tunnel_router: TunnelRouter,
    visitor_tls_config: Option<Arc<rustls::ServerConfig>>,
    admission_policy: RelayAdmissionPolicy,
    visitor_proxy_protocol: Option<ProxyProtocolVersion>,
    visitor_proxy_trusted_networks: Vec<TrustedNetwork>,
    certificate: Option<crate::relay_certificate::RelayCertificateController>,
}

impl std::ops::Deref for VisitorIntake {
    type Target = VisitorIntakeInner;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl VisitorIntake {
    #[cfg(test)]
    pub(crate) fn new(
        relay_hostname: RelayHostname,
        tunnel_router: TunnelRouter,
        visitor_tls_config: Option<Arc<rustls::ServerConfig>>,
        admission_policy: RelayAdmissionPolicy,
    ) -> io::Result<Self> {
        Self::new_with_proxy(
            relay_hostname,
            tunnel_router,
            visitor_tls_config,
            admission_policy,
            None,
            Vec::new(),
        )
    }

    pub(crate) fn new_with_proxy(
        relay_hostname: RelayHostname,
        tunnel_router: TunnelRouter,
        visitor_tls_config: Option<Arc<rustls::ServerConfig>>,
        admission_policy: RelayAdmissionPolicy,
        visitor_proxy_protocol: Option<ProxyProtocolVersion>,
        visitor_proxy_trusted_networks: Vec<TrustedNetwork>,
    ) -> io::Result<Self> {
        Ok(Self(Arc::new(VisitorIntakeInner {
            relay_hostname,
            tunnel_router,
            visitor_tls_config,
            admission_policy,
            visitor_proxy_protocol,
            visitor_proxy_trusted_networks,
            certificate: None,
        })))
    }

    pub(crate) fn with_certificate(
        self,
        certificate: Option<crate::relay_certificate::RelayCertificateController>,
    ) -> Self {
        let mut inner = match Arc::try_unwrap(self.0) {
            Ok(inner) => inner,
            Err(shared) => VisitorIntakeInner {
                relay_hostname: shared.relay_hostname.clone(),
                tunnel_router: shared.tunnel_router.clone(),
                visitor_tls_config: shared.visitor_tls_config.clone(),
                admission_policy: shared.admission_policy.clone(),
                visitor_proxy_protocol: shared.visitor_proxy_protocol,
                visitor_proxy_trusted_networks: shared.visitor_proxy_trusted_networks.clone(),
                certificate: shared.certificate.clone(),
            },
        };
        inner.certificate = certificate;
        Self(Arc::new(inner))
    }

    #[cfg(test)]
    pub(crate) fn accept(
        &self,
        visitor_stream: TcpStream,
        shutdown: Option<crate::shutdown::OrderlyShutdown>,
    ) {
        if let Some(task) = self.accepted_task(visitor_stream, shutdown) {
            tokio::spawn(crate::relay_connection_log::inherit(task));
        }
    }

    pub(crate) fn accept_scoped(
        &self,
        visitor_stream: TcpStream,
        shutdown: crate::shutdown::OrderlyShutdown,
        tasks: &mut super::reaped_tasks::ReapedTasks,
    ) {
        if let Some(task) = self.accepted_task(visitor_stream, Some(shutdown)) {
            tasks.spawn(task);
        }
    }

    fn accepted_task(
        &self,
        visitor_stream: TcpStream,
        shutdown: Option<crate::shutdown::OrderlyShutdown>,
    ) -> Option<impl std::future::Future<Output = ()> + Send + 'static> {
        #[cfg(test)]
        // From `accept`: `peer_addr` fails on a socket the kernel already reset.
        let diagnostic_port = crate::burst_diagnostic::take_accepted_port();
        let Some(admitted) = self.admit() else {
            #[cfg(test)]
            if let Some(port) = diagnostic_port {
                crate::burst_diagnostic::record_rejection(
                    port,
                    VisitorRejectReason::AdmissionVisitorGlobal,
                );
            }
            drop(visitor_stream);
            return None;
        };
        #[cfg(test)]
        let mut admitted = admitted;
        #[cfg(test)]
        if let Some(port) = diagnostic_port {
            admitted.visitor.set_diagnostic_port(port);
        }
        let intake = self.clone();
        Some(async move {
            // Lines logged until the span ends carry its trace IDs. The work after placement
            // or rejection runs outside it, so the span still ends there.
            let span = admitted.trace.span().clone();
            let after = intake
                .intake_until(
                    visitor_stream,
                    admitted,
                    wait_for_shutdown(shutdown.clone()),
                )
                .instrument(span)
                .await;
            if let Some(after) = after {
                after.run(wait_for_shutdown(shutdown)).await;
            }
        })
    }

    /// Admit one accepted Visitor against the global pre-routing limit, starting its metrics
    /// tracker and `visitor` span. A rejection is counted and ends the span.
    fn admit(&self) -> Option<AdmittedVisitor> {
        // The task owns the tracker, so an abort during shutdown still records an outcome.
        let visitor = self.tunnel_router.metrics().visitor_accepted();
        let trace = visitor_span();
        let permit = match self.admission_policy.try_admit_visitor_global() {
            Ok(permit) => permit,
            Err(rejection) => {
                trace
                    .span()
                    .in_scope(|| self.admission_policy.report_saturation(rejection));
                visitor.reject(VisitorRejectReason::AdmissionVisitorGlobal);
                trace.finish("rejected");
                return None;
            }
        };
        trace.span().in_scope(|| {
            self.admission_policy.report_recovery(&[
                AdmissionLimit::VisitorsGlobal,
                AdmissionLimit::VisitorSource,
            ]);
        });
        Some(AdmittedVisitor {
            permit,
            visitor,
            trace,
        })
    }

    async fn intake_until<Shutdown>(
        &self,
        mut visitor_stream: TcpStream,
        admitted: AdmittedVisitor,
        shutdown: Shutdown,
    ) -> Option<AfterVisitorSpan>
    where
        Shutdown: std::future::Future<Output = ()>,
    {
        let direct_addresses = match VisitorTcpAddresses::from_socket(&visitor_stream) {
            Ok(addresses) => addresses,
            Err(error) => {
                #[cfg(test)]
                if let Some(port) = admitted.visitor.diagnostic_port() {
                    crate::burst_diagnostic::record(
                        port,
                        crate::burst_diagnostic::Step::RelayIntake,
                        crate::burst_diagnostic::Outcome::Failed(
                            crate::burst_diagnostic::Failure::of(&error),
                        ),
                    );
                }
                runtime_log::warning("relay", &format!("rejected Visitor stream: {error}"));
                admitted.visitor.reject(VisitorRejectReason::ParseFailed);
                admitted.trace.finish("rejected");
                return None;
            }
        };
        match self
            .route_visitor(&mut visitor_stream, direct_addresses, admitted, shutdown)
            .await?
        {
            RoutedVisitor::Tunnel(visitor) => self.forward_to_tunnel(visitor_stream, visitor).await,
            RoutedVisitor::AcmeChallenge(route) => {
                Some(AfterVisitorSpan::AcmeChallenge(AcmeChallenge {
                    route,
                    visitor_stream,
                }))
            }
            RoutedVisitor::Unauthorized(rejection) => Some(AfterVisitorSpan::Unauthorized {
                rejection,
                visitor_stream,
            }),
        }
    }

    /// Pre-placement intake and routing over any Visitor stream: PROXY v2 and ClientHello
    /// intake under one deadline, then Relay-hostname, certificate and Authorization checks.
    /// The admission permit is held until this returns, or across the unauthorized alert.
    async fn route_visitor<S, Shutdown>(
        &self,
        visitor_stream: &mut S,
        direct_addresses: VisitorTcpAddresses,
        admitted: AdmittedVisitor,
        shutdown: Shutdown,
    ) -> Option<RoutedVisitor>
    where
        S: AsyncRead + Unpin,
        Shutdown: std::future::Future<Output = ()>,
    {
        let AdmittedVisitor {
            permit: mut admission_permit,
            visitor,
            trace,
        } = admitted;
        let intake_deadline =
            tokio::time::Instant::now() + self.admission_policy.limits().client_hello_timeout;
        let peer_ip = direct_addresses.source.ip();
        #[cfg(test)]
        let diagnostic_port = direct_addresses.source.port();
        let intake_span = tracing::info_span!(target: TARGET, parent: trace.span(), "intake");
        // `select!` drops the intake future, and its span handle, before either arm runs.
        let parsed_client_hello = tokio::select! {
            parsed = tokio::time::timeout_at(intake_deadline, async {
                let addresses = if self.visitor_proxy_protocol.is_some() {
                    if !self.visitor_proxy_trusted_networks.iter()
                        .any(|network| network.contains(peer_ip))
                    {
                        return Err(IntakeRejection::logged(
                            VisitorRejectReason::ParseFailed,
                            io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "visitor PROXY protocol peer is not trusted",
                            ),
                        ));
                    }
                    read_proxy_v2(&mut *visitor_stream).await.map_err(|error| {
                        IntakeRejection::logged(
                            VisitorRejectReason::ParseFailed,
                            io::Error::other(error),
                        )
                    })?
                } else {
                    direct_addresses
                };
                if let Err(rejection) = admission_permit.use_canonical_source(
                    addresses.source.ip(),
                    self.admission_policy
                        .limits()
                        .max_pending_visitors_per_source,
                ) {
                    self.admission_policy.report_saturation(rejection);
                    return Err(IntakeRejection {
                        reason: VisitorRejectReason::AdmissionVisitorSource,
                        error: None,
                    });
                }
                let hello = read_client_hello(&mut *visitor_stream).await.map_err(|error| {
                    IntakeRejection::logged(
                        VisitorRejectReason::ParseFailed,
                        io::Error::other(error),
                    )
                })?;
                Ok((hello, addresses))
            }.instrument(intake_span)) => match parsed {
                Ok(result) => result,
                Err(_) => Err(IntakeRejection::logged(
                    VisitorRejectReason::IntakeTimeout,
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Visitor pre-routing intake timed out",
                    ),
                )),
            },
            _ = shutdown => {
                visitor.reject(VisitorRejectReason::Shutdown);
                trace.finish("shutdown");
                return None;
            }
        };
        let (parsed_client_hello, addresses) = match parsed_client_hello {
            Ok(parsed) => parsed,
            Err(rejection) => {
                #[cfg(test)]
                if let Some(error) = &rejection.error {
                    crate::burst_diagnostic::record(
                        diagnostic_port,
                        crate::burst_diagnostic::Step::RelayIntake,
                        crate::burst_diagnostic::Outcome::Failed(
                            crate::burst_diagnostic::Failure::of(error),
                        ),
                    );
                }
                if let Some(error) = rejection.error {
                    runtime_log::warning("relay", &format!("rejected Visitor stream: {error}"));
                }
                visitor.reject(rejection.reason);
                trace.finish("rejected");
                return None;
            }
        };
        #[cfg(feature = "latency-probes")]
        crate::latency_probes::record(
            addresses.source.port(),
            crate::latency_probes::Stage::IntakeDone,
        );

        let serves_acme_tls_alpn_01 = parsed_client_hello.offers_alpn_protocol(ACME_TLS_ALPN);
        let (public_hostname, buffered_bytes) = parsed_client_hello.into_parts();

        if public_hostname.as_str() == self.relay_hostname.as_str() {
            if serves_acme_tls_alpn_01 {
                // Pre-routing capacity ends where ACME challenge handling begins.
                drop(admission_permit);
                return self.route_acme_tls_alpn_01(
                    public_hostname,
                    buffered_bytes,
                    visitor,
                    trace,
                );
            }
            runtime_log::relay_route(
                public_hostname.as_str(),
                RelayRouteOutcome::RejectedRelayHostname,
            );
            visitor.reject(VisitorRejectReason::UnknownRelayHostname);
            trace.finish("rejected");
            return None;
        }

        if self
            .certificate
            .as_ref()
            .is_some_and(|certificate| !certificate.is_serving())
        {
            visitor.reject(VisitorRejectReason::CertificateNotServing);
            trace.finish("rejected");
            return None;
        }

        let route = self
            .tunnel_router
            .route_tunnel_connection(&public_hostname, addresses.source.ip())
            .instrument(tracing::info_span!(target: TARGET, parent: trace.span(), "route"))
            .await;
        let selected_tunnel_connection = match route {
            outcome @ (TunnelRouteOutcome::Unauthorized | TunnelRouteOutcome::SourceNotAllowed) => {
                // Count the rejection and end the span before the best-effort alert, so a
                // slow, failed or cancelled write cannot reclassify it.
                let (log_outcome, reject_reason) = match outcome {
                    TunnelRouteOutcome::Unauthorized => (
                        RelayRouteOutcome::RejectedUnauthorized,
                        VisitorRejectReason::UnauthorizedHostname,
                    ),
                    TunnelRouteOutcome::SourceNotAllowed => (
                        RelayRouteOutcome::RejectedSourceNotAllowed,
                        VisitorRejectReason::SourceNotAllowed,
                    ),
                    _ => unreachable!(),
                };
                runtime_log::relay_route(public_hostname.as_str(), log_outcome);
                visitor.reject(reject_reason);
                trace.finish("rejected");
                return Some(RoutedVisitor::Unauthorized(UnauthorizedVisitor {
                    _admission_permit: admission_permit,
                    alert_deadline: intake_deadline
                        .min(tokio::time::Instant::now() + UNRECOGNIZED_NAME_ALERT_LIMIT),
                }));
            }
            TunnelRouteOutcome::PendingLimit { active_work, limit } => {
                self.admission_policy
                    .report_tunnel_pending_limit(active_work, limit);
                visitor.reject(VisitorRejectReason::AdmissionPendingStreamOpenPerTunnel);
                trace.finish("rejected");
                return None;
            }
            TunnelRouteOutcome::Superseded => {
                runtime_log::relay_route(
                    public_hostname.as_str(),
                    RelayRouteOutcome::RejectedUnauthorized,
                );
                visitor.reject(VisitorRejectReason::UnauthorizedHostname);
                trace.finish("rejected");
                return None;
            }
            outcome @ (TunnelRouteOutcome::NoActiveTunnelConnection
            | TunnelRouteOutcome::ShuttingDown) => {
                #[cfg(test)]
                crate::capacity_benchmark::NO_ACTIVE_ROUTE
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                runtime_log::relay_route(
                    public_hostname.as_str(),
                    RelayRouteOutcome::NoActiveTunnelConnection,
                );
                visitor.reject(match outcome {
                    TunnelRouteOutcome::ShuttingDown => VisitorRejectReason::Shutdown,
                    _ => VisitorRejectReason::NoTunnelConnection,
                });
                trace.finish("rejected");
                return None;
            }
            TunnelRouteOutcome::Connected(tunnel_connection) => tunnel_connection,
        };

        // Pre-routing capacity ends where Tunnel forwarding begins. Routed Visitor traffic
        // must remain independent from admission saturation.
        drop(admission_permit);
        #[cfg(feature = "latency-probes")]
        crate::latency_probes::record(
            addresses.source.port(),
            crate::latency_probes::Stage::Routed,
        );
        Some(RoutedVisitor::Tunnel(Box::new(TunnelBoundVisitor {
            public_hostname,
            buffered_bytes,
            route: selected_tunnel_connection,
            addresses,
            record: VisitorRecord {
                metrics: visitor,
                trace,
            },
        })))
    }

    fn route_acme_tls_alpn_01(
        &self,
        relay_hostname: PublicHostname,
        buffered_bytes: Vec<u8>,
        visitor: VisitorTracker,
        trace: TracedStage,
    ) -> Option<RoutedVisitor> {
        if let Some(visitor_tls_config) = self.visitor_tls_config.clone() {
            // Challenges hold their own budget, so a stalled one never holds Visitor intake
            // capacity, and a flood of them cannot grow without bound.
            let permit = match self.admission_policy.try_admit_acme_challenge() {
                Ok(permit) => permit,
                Err(rejection) => {
                    self.admission_policy.report_saturation(rejection);
                    visitor.reject(VisitorRejectReason::AdmissionAcmeChallenge);
                    trace.finish("rejected");
                    return None;
                }
            };
            self.admission_policy
                .report_recovery(&[AdmissionLimit::AcmeChallenges]);
            visitor.acme_challenge();
            trace.finish("acme_challenge");
            self.tunnel_router
                .metrics()
                .acme_event(AcmeMetricEvent::ChallengeHandled);
            Some(RoutedVisitor::AcmeChallenge(AcmeChallengeRoute {
                visitor_tls_config,
                relay_hostname,
                buffered_bytes,
                timeout: self.admission_policy.limits().acme_challenge_timeout,
                _permit: permit,
            }))
        } else {
            runtime_log::relay_route(
                relay_hostname.as_str(),
                RelayRouteOutcome::MissingAcmeTlsConfig,
            );
            visitor.reject(VisitorRejectReason::UnknownRelayHostname);
            trace.finish("rejected");
            None
        }
    }

    async fn forward_to_tunnel(
        &self,
        visitor_stream: TcpStream,
        visitor: Box<TunnelBoundVisitor>,
    ) -> Option<AfterVisitorSpan> {
        let TunnelBoundVisitor {
            public_hostname,
            buffered_bytes,
            route: mut tunnel_connection,
            addresses,
            record:
                VisitorRecord {
                    metrics: mut visitor,
                    trace,
                },
        } = *visitor;
        // Shadow `visitor_stream` after `tunnel_connection` so even a task abort during
        // `run_pending().await` drops the Visitor TCP socket before the pending reservation.
        let visitor_stream = visitor_stream;
        let pending_open_permit = match self.admission_policy.try_admit_pending_stream_open() {
            Ok(permit) => permit,
            Err(rejection) => {
                drop(visitor_stream);
                drop(tunnel_connection);
                self.admission_policy.report_saturation(rejection);
                visitor.reject(VisitorRejectReason::AdmissionPendingStreamOpen);
                trace.finish("rejected");
                return None;
            }
        };
        self.admission_policy
            .report_recovery(&[AdmissionLimit::PendingStreamOpens]);

        // Create and close the span outside the timed section, so the latency excludes it.
        let stream_open_span =
            tracing::info_span!(target: TARGET, parent: trace.span(), "stream_open");
        let open_started = std::time::Instant::now();
        let connection = tunnel_connection.connection();
        let open_result = tunnel_connection
            .run_pending(
                connection
                    .open_tunnel_stream(self.admission_policy.limits().stream_open_timeout)
                    .instrument(stream_open_span.clone()),
            )
            .await;
        let stream_open = open_started.elapsed();
        let open_result = match open_result {
            Ok(result) => result,
            Err(_) => {
                drop(stream_open_span);
                drop(pending_open_permit);
                drop(visitor_stream);
                drop(tunnel_connection);
                runtime_log::relay_route(
                    public_hostname.as_str(),
                    RelayRouteOutcome::RejectedUnauthorized,
                );
                visitor.reject(VisitorRejectReason::UnauthorizedHostname);
                trace.finish("rejected");
                return None;
            }
        };
        if open_result.is_err() {
            crate::trace_export::set_error_status(&stream_open_span);
        }
        drop(stream_open_span);
        #[cfg(test)]
        if let Some(port) = visitor.diagnostic_port() {
            use crate::burst_diagnostic::{Failure, FailureKind, Outcome};
            let outcome = match &open_result {
                Ok(_) => Outcome::Ok,
                Err(crate::tunnel::OpenTunnelStreamError::TimedOut) => {
                    Outcome::Failed(Failure::kind(FailureKind::TimedOut))
                }
                Err(crate::tunnel::OpenTunnelStreamError::Closed) => {
                    Outcome::Failed(Failure::kind(FailureKind::TunnelClosed))
                }
            };
            crate::burst_diagnostic::record(
                port,
                crate::burst_diagnostic::Step::RelayStreamOpen,
                outcome,
            );
        }
        let stream = match open_result {
            Ok(stream) => stream,
            Err(_) => {
                drop(pending_open_permit);
                drop(visitor_stream);
                drop(tunnel_connection);
                runtime_log::relay_route(
                    public_hostname.as_str(),
                    RelayRouteOutcome::NoActiveTunnelConnection,
                );
                visitor.reject(VisitorRejectReason::StreamOpenFailed);
                trace.fail("rejected");
                return None;
            }
        };
        #[cfg(feature = "latency-probes")]
        crate::latency_probes::record(
            addresses.source.port(),
            crate::latency_probes::Stage::StreamOpened,
        );

        let active_stream_permit = match self.admission_policy.try_admit_active_routed_stream() {
            Ok(permit) => permit,
            Err(rejection) => {
                drop(pending_open_permit);
                drop(stream);
                drop(visitor_stream);
                drop(tunnel_connection);
                self.admission_policy.report_saturation(rejection);
                visitor.reject(VisitorRejectReason::AdmissionActiveRoutedStream);
                trace.finish("rejected");
                return None;
            }
        };
        drop(pending_open_permit);
        self.admission_policy
            .report_recovery(&[AdmissionLimit::ActiveRoutedStreams]);

        let tunnel = tunnel_connection.connection();
        let router = self.tunnel_router.clone();
        // Registration is synchronous and precedes proxy progress, so a concurrent
        // Authorization replacement cannot miss already-admitted Visitor work.
        let work = match router.register_active_visitor_work(
            &public_hostname,
            addresses.source.ip(),
            tunnel_connection,
            active_stream_permit,
        ) {
            Ok(work) => work,
            Err((rejection, route)) => {
                // Release the Tunnel stream and Visitor socket before dropping `route` so any
                // waiting withdrawal sees forwarding resources closed before completion.
                drop(stream);
                drop(visitor_stream);
                drop(route);
                visitor.reject(match rejection {
                    VisitorWorkRejection::ShuttingDown => VisitorRejectReason::Shutdown,
                    VisitorWorkRejection::Unauthorized => VisitorRejectReason::UnauthorizedHostname,
                });
                trace.finish("rejected");
                return None;
            }
        };
        runtime_log::relay_route(public_hostname.as_str(), RelayRouteOutcome::Forwarded);
        // The Visitor span ends at placement, not when the proxied stream closes.
        trace.finish("placed");
        visitor.placed(stream_open);
        Some(AfterVisitorSpan::Placed(Box::new(PlacedVisitor {
            router,
            stream,
            tunnel,
            addresses,
            buffered_bytes,
            visitor_stream,
            visitor,
            work,
        })))
    }
}

/// A Visitor's work after its `visitor` span ends, run outside the span so the span still
/// ends at placement, at the ACME challenge, or at an unauthorized rejection.
enum AfterVisitorSpan {
    /// Boxed: the open Tunnel stream makes it several times the size of the other variants.
    Placed(Box<PlacedVisitor>),
    AcmeChallenge(AcmeChallenge),
    Unauthorized {
        rejection: UnauthorizedVisitor,
        visitor_stream: TcpStream,
    },
}

impl AfterVisitorSpan {
    async fn run<Shutdown>(self, shutdown: Shutdown)
    where
        Shutdown: std::future::Future<Output = ()>,
    {
        match self {
            Self::Placed(placed) => placed.proxy().await,
            Self::AcmeChallenge(challenge) => challenge.serve(shutdown).await,
            Self::Unauthorized {
                rejection,
                mut visitor_stream,
            } => rejection.send_alert(&mut visitor_stream, shutdown).await,
        }
    }
}

/// One admitted Visitor before routing: its global pre-routing permit, metrics tracker and
/// `visitor` span.
struct AdmittedVisitor {
    permit: VisitorAdmissionPermit,
    visitor: VisitorTracker,
    trace: TracedStage,
}

/// A Visitor's pre-placement routing decision.
enum RoutedVisitor {
    /// Boxed: the route makes it several times the size of the other variants.
    Tunnel(Box<TunnelBoundVisitor>),
    AcmeChallenge(AcmeChallengeRoute),
    Unauthorized(UnauthorizedVisitor),
}

/// A Visitor routed to a Tunnel connection, not yet placed on a Tunnel stream.
/// `route` stays last so unpolled drop releases everything else before pending cleanup notifies.
struct TunnelBoundVisitor {
    public_hostname: PublicHostname,
    buffered_bytes: Vec<u8>,
    addresses: VisitorTcpAddresses,
    record: VisitorRecord,
    route: VisitorRoute,
}

/// A Visitor whose Public hostname the current Authorization snapshot does not own. It is
/// already counted and its span ended; it is owed only the best-effort alert. Holding the
/// admission permit keeps the alert write inside the pre-routing admission limits.
struct UnauthorizedVisitor {
    _admission_permit: VisitorAdmissionPermit,
    alert_deadline: tokio::time::Instant,
}

impl UnauthorizedVisitor {
    /// Send the alert, then release the admission permit. Unread Visitor bytes are never
    /// drained: closing with them still buffered may reset the connection instead.
    async fn send_alert<W, Shutdown>(self, writer: &mut W, shutdown: Shutdown)
    where
        W: AsyncWrite + Unpin,
        Shutdown: std::future::Future<Output = ()>,
    {
        send_unrecognized_name_alert(writer, self.alert_deadline, shutdown).await;
    }
}

/// Resolve when orderly shutdown starts, or never without one.
async fn wait_for_shutdown(shutdown: Option<crate::shutdown::OrderlyShutdown>) {
    match shutdown {
        Some(shutdown) => {
            let _ = shutdown.wait_started().await;
        }
        None => std::future::pending().await,
    }
}

/// A placed Visitor, proxied over its Tunnel stream until either side closes.
/// `work` stays last so even an unpolled drop closes `stream` and `visitor_stream` before
/// releasing the active-work tracking record.
struct PlacedVisitor {
    router: TunnelRouter,
    stream: RelayTunnelStream,
    /// The Tunnel connection carrying `stream`.
    tunnel: Arc<RelayTunnel>,
    addresses: VisitorTcpAddresses,
    buffered_bytes: Vec<u8>,
    visitor_stream: TcpStream,
    visitor: VisitorTracker,
    work: ActiveVisitorWork,
}

impl PlacedVisitor {
    async fn proxy(self) {
        let Self {
            router,
            work,
            stream,
            tunnel,
            addresses,
            buffered_bytes,
            visitor_stream,
            visitor,
        } = self;
        let metrics = router.metrics();
        #[cfg(test)]
        let diagnostic_port = addresses.source.port();
        let outcome = work
            .run(async move {
                let initial_bytes = encode_tunnel_stream(addresses, &buffered_bytes);
                // Count Visitor stream bytes only: the framing prefix ahead of the
                // ClientHello is Runewarp's, not the Visitor's.
                let framing_len = initial_bytes.len() - buffered_bytes.len();
                let (recv, send) = stream.into_split();
                let send =
                    CountedIo::writer(send, metrics.visitor_bytes(VisitorDirection::FromVisitor))
                        .skipping_written_prefix(framing_len);
                // `from_visitor` is counted at the Tunnel writer, not the Visitor socket.
                let tcp_bytes = TcpByteCounters {
                    read: None,
                    written: Some(metrics.visitor_bytes(VisitorDirection::ToVisitor)),
                };
                proxy_tcp_over_tunnel(
                    visitor_stream,
                    initial_bytes,
                    send,
                    recv,
                    tcp_bytes,
                    async move {
                        tunnel.closed().await;
                    },
                )
                .await
            })
            .await;
        #[cfg(test)]
        crate::burst_diagnostic::record(
            diagnostic_port,
            crate::burst_diagnostic::Step::RelayProxy,
            match &outcome {
                Ok(Ok(())) => crate::burst_diagnostic::Outcome::Ok,
                Ok(Err(error)) => crate::burst_diagnostic::Outcome::Failed(
                    crate::burst_diagnostic::Failure::of(error),
                ),
                Err(_) => crate::burst_diagnostic::Outcome::Failed(
                    crate::burst_diagnostic::Failure::kind(
                        crate::burst_diagnostic::FailureKind::Cancelled,
                    ),
                ),
            },
        );
        visitor.closed(match outcome {
            Ok(Ok(())) => VisitorCloseOutcome::Ok,
            // Shutdown closing the Tunnel connection under the Visitor is a cancellation.
            Ok(Err(_)) if router.is_closing_all() => VisitorCloseOutcome::Cancelled,
            Ok(Err(_)) => VisitorCloseOutcome::Error,
            Err(_) => VisitorCloseOutcome::Cancelled,
        });
    }
}

/// A TLS-ALPN-01 challenge for the Relay hostname, routed before the Visitor stream joins.
struct AcmeChallengeRoute {
    visitor_tls_config: Arc<rustls::ServerConfig>,
    relay_hostname: PublicHostname,
    buffered_bytes: Vec<u8>,
    /// Deadline for TLS accept and TLS shutdown together.
    timeout: std::time::Duration,
    /// Challenge capacity, released when the challenge ends, however it ends.
    _permit: tokio::sync::OwnedSemaphorePermit,
}

/// A TLS-ALPN-01 challenge for the Relay hostname, answered with the ACME certificate.
struct AcmeChallenge {
    route: AcmeChallengeRoute,
    visitor_stream: TcpStream,
}

impl AcmeChallenge {
    /// Answer the challenge until it completes, fails, reaches its deadline or `shutdown`
    /// starts. Dropping the route on return releases its challenge capacity.
    async fn serve<Shutdown>(self, shutdown: Shutdown)
    where
        Shutdown: std::future::Future<Output = ()>,
    {
        let Self {
            route:
                AcmeChallengeRoute {
                    visitor_tls_config,
                    relay_hostname,
                    buffered_bytes,
                    timeout,
                    _permit,
                },
            visitor_stream,
        } = self;
        runtime_log::acme(
            AcmeRole::Relay {
                relay_hostname: relay_hostname.as_str(),
            },
            AcmeEvent::ChallengeHandled,
        );
        let acceptor = TlsAcceptor::from(visitor_tls_config);
        let challenge = async {
            if let Ok(mut tls_stream) = acceptor
                .accept(PrefixedStream::new(buffered_bytes, visitor_stream))
                .await
            {
                let _ = tls_stream.shutdown().await;
            }
        };
        tokio::select! {
            _ = tokio::time::timeout(timeout, challenge) => {}
            () = shutdown => {}
        }
    }
}

/// One Visitor's metrics tracker and trace span. The span ends at placement; the tracker
/// lasts until the Visitor closes.
struct VisitorRecord {
    metrics: VisitorTracker,
    trace: TracedStage,
}

/// A Visitor dropped during intake, with the error to log when the drop is not already
/// reported by admission saturation logging.
struct IntakeRejection {
    reason: VisitorRejectReason,
    error: Option<io::Error>,
}

impl IntakeRejection {
    fn logged(reason: VisitorRejectReason, error: io::Error) -> Self {
        Self {
            reason,
            error: Some(error),
        }
    }
}

/// Root span for one Relay Visitor, from accept to placement or rejection.
fn visitor_span() -> TracedStage {
    let span = tracing::info_span!(
        target: TARGET,
        parent: None,
        "visitor",
        runewarp.outcome = tracing::field::Empty,
        "runewarp.relay_generation" = tracing::field::Empty,
    );
    if !span.is_disabled()
        && let Some(context) = crate::relay_connection_log::current()
    {
        span.record(
            "runewarp.relay_generation",
            tracing::field::display(context.generation),
        );
    }
    TracedStage::new(span)
}

struct PrefixedStream<S> {
    prefix: Cursor<Vec<u8>>,
    inner: S,
}

impl<S> PrefixedStream<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix: Cursor::new(prefix),
            inner,
        }
    }
}

impl<S> AsyncRead for PrefixedStream<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let prefix_len = self.prefix.get_ref().len() as u64;
        if self.prefix.position() < prefix_len {
            let offset = self.prefix.position() as usize;
            let remaining = &self.prefix.get_ref()[offset..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            let position = self.prefix.position();
            self.prefix.set_position(position + to_copy as u64);
            return Poll::Ready(Ok(()));
        }

        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S> AsyncWrite for PrefixedStream<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    use super::*;
    use crate::relay::reaped_tasks::{ReapedTasks, RelayTaskKind};
    use crate::tls_alert::UNRECOGNIZED_NAME_ALERT;
    use crate::tunnel::{
        RelayTunnel,
        test_support::{
            EndpointPeer, EndpointRead, EndpointWrite, RelayStreams, establish_peers, read_to_end,
            test_relay_tunnel_config,
        },
    };
    use quinn::Endpoint;
    use rcgen::generate_simple_self_signed;
    use rustls::pki_types::pem::Error as PemError;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{ClientConnection, RootCertStore};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use tokio::task::JoinHandle;
    use tokio::time::{Duration, timeout};
    use tokio_rustls::TlsConnector;

    use crate::acme::ACME_TLS_ALPN;
    use crate::metrics::test_support::sample;
    use crate::metrics::{LabelValue, RelayMetrics, VisitorRejectReason};
    use crate::relay::admission::{AdmissionLimit, RelayAdmissionLimits, RelayAdmissionPolicy};
    use crate::tls_material::{certificate_chain_from_pem, private_key_from_pem};
    use crate::{
        CLIENT_HELLO_BUFFER_LIMIT, GeneratedEndpointIdentity, PublicHostname, RelayHostname,
        RelayTunnelConfig, generate_endpoint_identity, make_endpoint_tunnel_h3_config,
    };

    fn public_hostname(hostname: &str) -> PublicHostname {
        PublicHostname::try_from(hostname).unwrap()
    }

    fn relay_hostname(hostname: &str) -> RelayHostname {
        RelayHostname::try_from(hostname).unwrap()
    }

    fn test_admission_policy() -> RelayAdmissionPolicy {
        RelayAdmissionPolicy::new(RelayAdmissionLimits::for_test())
    }

    #[tokio::test]
    async fn forwards_authorized_public_hostname_through_active_tunnel_connection() -> io::Result<()>
    {
        let endpoint_identity = generate_test_endpoint_identity()?;
        let router = TunnelRouter::configured(
            &relay_hostname("Tunnel.Example.Test."),
            &[RelayTunnelConfig {
                id: None,
                public_hostnames: vec![public_hostname("App.Example.Test.").into()],
                authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?;
        let fixture = TunnelConnectionFixture::connect(&endpoint_identity).await?;
        router.register(fixture.relay_connection.clone()).await;
        let intake = VisitorIntake::new(
            relay_hostname("Tunnel.Example.Test."),
            router,
            None,
            test_admission_policy(),
        )?;

        let listener = TcpListener::bind(localhost(0)).await?;
        let visitor_addr = listener.local_addr()?;
        let intake_task = spawn_intake_task(listener, intake);

        let mut visitor = TcpStream::connect(visitor_addr).await?;
        let visitor_source = visitor.local_addr()?;
        let client_hello = build_client_hello("app.example.test")?;
        visitor.write_all(&client_hello).await?;
        visitor.shutdown().await?;

        let (mut tunnel_send, mut tunnel_recv) = timeout(
            Duration::from_secs(1),
            fixture.endpoint_connection.accept_stream(),
        )
        .await
        .map_err(|_| timeout_error("intake should open a tunnel stream"))?
        .map_err(io::Error::other)?;
        let addresses = crate::proxy_protocol::read_proxy_v2(&mut tunnel_recv)
            .await
            .map_err(io::Error::other)?;
        assert_eq!(addresses.source, visitor_source);
        assert_eq!(addresses.destination, visitor_addr);
        tunnel_send.shutdown().await?;
        let forwarded = timeout(
            Duration::from_secs(1),
            read_to_end(&mut tunnel_recv, client_hello.len() + 1),
        )
        .await
        .map_err(|_| timeout_error("tunnel should receive forwarded bytes"))?
        .map_err(io::Error::other)?;

        assert_eq!(forwarded, client_hello);

        intake_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;
        Ok(())
    }

    async fn wait_for_span(
        captured: &crate::trace_export::test_support::CapturedSpans,
        name: &str,
    ) -> io::Result<opentelemetry_sdk::trace::SpanData> {
        timeout(Duration::from_secs(1), async {
            loop {
                if let Some(span) = captured.span(name) {
                    return span;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .map_err(|_| timeout_error("span should be exported"))
    }

    #[tokio::test]
    async fn visitor_span_ends_at_placement_with_stage_children() -> io::Result<()> {
        if !crate::trace_export::test_support::isolated(
            module_path!(),
            "visitor_span_ends_at_placement_with_stage_children",
        ) {
            return Ok(());
        }
        use crate::trace_export::test_support::{CapturedSpans, assert_safe_attributes, attribute};
        let captured = CapturedSpans::new(1.0);
        let logs = crate::runtime_log::test_support::JsonLogs::install(captured.provider());
        let (intake, tunnel_connection) = configured_intake_with_active_tunnel_connection().await?;
        let listener = TcpListener::bind(localhost(0)).await?;
        let visitor_addr = listener.local_addr()?;
        let intake_task = spawn_intake_task(listener, intake);
        let mut visitor = TcpStream::connect(visitor_addr).await?;
        visitor
            .write_all(&build_client_hello("app.example.test")?)
            .await?;
        let (_tunnel_send, _tunnel_recv) =
            timeout(Duration::from_secs(1), tunnel_connection.accept_stream())
                .await
                .map_err(|_| timeout_error("intake should open a tunnel stream"))?
                .map_err(io::Error::other)?;

        // The Visitor stream is still open: the span ends at placement, not at close.
        let root = wait_for_span(&captured, "visitor").await?;
        assert_eq!(
            attribute(&root, crate::trace_export::OUTCOME).as_deref(),
            Some("placed")
        );
        for stage in ["intake", "route", "stream_open"] {
            let child = captured.span(stage).expect("stage span");
            assert_eq!(child.parent_span_id, root.span_context.span_id(), "{stage}");
            assert_eq!(child.span_context.trace_id(), root.span_context.trace_id());
        }
        // The placement line runs inside the span, so it carries the Visitor's IDs.
        let forwarded = logs.containing("relay route forwarded");
        assert_eq!(forwarded.len(), 1, "{:?}", logs.lines());
        assert_eq!(
            crate::runtime_log::test_support::ids(&forwarded[0]),
            Some(crate::trace_export::test_support::ids(&root))
        );
        assert_safe_attributes(
            &captured.finished(),
            &[
                "app.example.test",
                "127.0.0.1",
                &visitor_addr.port().to_string(),
            ],
        );
        intake_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;
        drop(visitor);
        Ok(())
    }

    #[tokio::test]
    async fn visitor_span_records_rejection() -> io::Result<()> {
        if !crate::trace_export::test_support::isolated(
            module_path!(),
            "visitor_span_records_rejection",
        ) {
            return Ok(());
        }
        let captured = crate::trace_export::test_support::CapturedSpans::new(1.0);
        let _trace = captured.set_default();
        let (intake, tunnel_connection) = configured_intake_with_active_tunnel_connection().await?;
        assert_alert_without_opening_a_tunnel_stream(
            intake,
            build_client_hello("other.example.test")?,
            tunnel_connection,
        )
        .await?;

        let root = wait_for_span(&captured, "visitor").await?;
        assert_eq!(
            crate::trace_export::test_support::attribute(&root, crate::trace_export::OUTCOME)
                .as_deref(),
            Some("rejected")
        );
        assert!(captured.span("stream_open").is_none());
        // An unrouted Public hostname is an expected rejection, not a Relay failure.
        assert_eq!(root.status, opentelemetry::trace::Status::Unset);
        Ok(())
    }

    #[tokio::test]
    async fn rejected_visitor_stream_lines_carry_the_visitor_span_ids() -> io::Result<()> {
        if !crate::trace_export::test_support::isolated(
            module_path!(),
            "rejected_visitor_stream_lines_carry_the_visitor_span_ids",
        ) {
            return Ok(());
        }
        use crate::runtime_log::test_support::{JsonLogs, ids};
        let captured = crate::trace_export::test_support::CapturedSpans::new(1.0);
        let logs = JsonLogs::install(captured.provider());
        let (intake, tunnel_connection) = configured_intake_with_active_tunnel_connection().await?;
        assert_drop_without_opening_a_tunnel_stream(
            intake,
            build_client_hello_for_server_name(ServerName::IpAddress(Ipv4Addr::LOCALHOST.into()))?,
            Some(tunnel_connection),
            VisitorRejectReason::ParseFailed,
        )
        .await?;

        let root = wait_for_span(&captured, "visitor").await?;
        let lines = logs.containing("rejected Visitor stream");
        assert_eq!(lines.len(), 1, "{:?}", logs.lines());
        assert_eq!(
            ids(&lines[0]),
            Some(crate::trace_export::test_support::ids(&root))
        );
        Ok(())
    }

    #[tokio::test]
    async fn stream_open_failure_lines_carry_the_stage_then_visitor_span_ids() -> io::Result<()> {
        if !crate::trace_export::test_support::isolated(
            module_path!(),
            "stream_open_failure_lines_carry_the_stage_then_visitor_span_ids",
        ) {
            return Ok(());
        }
        use crate::runtime_log::test_support::{JsonLogs, ids};
        use crate::trace_export::test_support::ids as span_ids;
        let captured = crate::trace_export::test_support::CapturedSpans::new(1.0);
        let logs = JsonLogs::install(captured.provider());
        let endpoint_identity = generate_test_endpoint_identity()?;
        let router = TunnelRouter::configured(
            &relay_hostname("Tunnel.Example.Test."),
            &[RelayTunnelConfig {
                id: None,
                public_hostnames: vec![public_hostname("App.Example.Test.").into()],
                authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?;
        let fixture =
            TunnelConnectionFixture::connect_with_stream_budget(&endpoint_identity, 1).await?;
        router.register(fixture.relay_connection.clone()).await;
        let intake = VisitorIntake::new(
            relay_hostname("Tunnel.Example.Test."),
            router,
            None,
            RelayAdmissionPolicy::new(RelayAdmissionLimits {
                stream_open_timeout: Duration::from_millis(50),
                ..RelayAdmissionLimits::for_test()
            }),
        )?;
        // Hold the only Visitor credit, so the Visitor's stream open times out.
        let _held = timeout(
            Duration::from_secs(1),
            fixture.relay_connection.open_stream(),
        )
        .await
        .map_err(|_| timeout_error("first stream open should succeed"))?
        .map_err(io::Error::other)?;
        let listener = TcpListener::bind(localhost(0)).await?;
        let visitor_addr = listener.local_addr()?;
        let intake_task = spawn_intake_task(listener, intake);
        let mut visitor = TcpStream::connect(visitor_addr).await?;
        visitor
            .write_all(&build_client_hello("app.example.test")?)
            .await?;
        intake_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;

        let root = wait_for_span(&captured, "visitor").await?;
        let stream_open = captured.span("stream_open").expect("stage span");
        let failed = logs.containing("Visitor stream open failed");
        let route = logs.containing("relay route unavailable");
        assert_eq!(failed.len(), 1, "{:?}", logs.lines());
        assert_eq!(route.len(), 1, "{:?}", logs.lines());
        // The stage line carries the nearest span, the stage; the route line its Visitor.
        assert_eq!(ids(&failed[0]), Some(span_ids(&stream_open)));
        assert_eq!(ids(&route[0]), Some(span_ids(&root)));
        // A failed stream open is a Relay failure: both spans carry ERROR status, no text.
        assert_eq!(
            crate::trace_export::test_support::attribute(&root, crate::trace_export::OUTCOME)
                .as_deref(),
            Some("rejected")
        );
        assert_eq!(root.status, opentelemetry::trace::Status::error(""));
        assert_eq!(stream_open.status, opentelemetry::trace::Status::error(""));
        drop(visitor);
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_visitors_log_their_own_span_ids() -> io::Result<()> {
        if !crate::trace_export::test_support::isolated(
            module_path!(),
            "concurrent_visitors_log_their_own_span_ids",
        ) {
            return Ok(());
        }
        use crate::runtime_log::test_support::{JsonLogs, ids};
        use crate::trace_export::test_support::ids as span_ids;
        let captured = crate::trace_export::test_support::CapturedSpans::new(1.0);
        let logs = JsonLogs::install(captured.provider());
        let (intake, _tunnel_connection) =
            configured_intake_with_active_tunnel_connection().await?;
        let listener = TcpListener::bind(localhost(0)).await?;
        let visitor_addr = listener.local_addr()?;

        // The first Visitor stalls mid-intake while the second is routed and rejected, then
        // completes a ClientHello without SNI. Each task awaits between its span's lines.
        let first_hello =
            build_client_hello_for_server_name(ServerName::IpAddress(Ipv4Addr::LOCALHOST.into()))?;
        let (head, tail) = first_hello.split_at(first_hello.len() / 2);
        let mut first = TcpStream::connect(visitor_addr).await?;
        let (visitor_stream, _) = listener.accept().await?;
        intake.accept(visitor_stream, None);
        first.write_all(head).await?;
        // On this current-thread runtime, yielding polls the first task, which reads the head
        // and waits mid-intake before the second Visitor arrives.
        tokio::task::yield_now().await;
        let mut second = TcpStream::connect(visitor_addr).await?;
        let (visitor_stream, _) = listener.accept().await?;
        intake.accept(visitor_stream, None);
        second
            .write_all(&build_client_hello("other.example.test")?)
            .await?;
        let mut byte = [0_u8; 1];
        timeout(Duration::from_secs(1), second.read(&mut byte))
            .await
            .map_err(|_| timeout_error("second Visitor should be dropped"))??;
        first.write_all(tail).await?;
        timeout(Duration::from_secs(1), first.read(&mut byte))
            .await
            .map_err(|_| timeout_error("first Visitor should be dropped"))??;

        let mut visitors = timeout(Duration::from_secs(1), async {
            loop {
                let visitors = captured
                    .finished()
                    .into_iter()
                    .filter(|span| span.name == "visitor")
                    .collect::<Vec<_>>();
                if visitors.len() == 2 {
                    return visitors;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .map_err(|_| timeout_error("both visitor spans should be exported"))?;
        visitors.sort_by_key(|span| span.start_time);
        let first_line = logs.containing("rejected Visitor stream");
        let second_line = logs.containing("relay route rejected");
        assert_eq!(first_line.len(), 1, "{:?}", logs.lines());
        assert_eq!(second_line.len(), 1, "{:?}", logs.lines());
        assert_eq!(ids(&first_line[0]), Some(span_ids(&visitors[0])));
        assert_eq!(ids(&second_line[0]), Some(span_ids(&visitors[1])));
        Ok(())
    }

    #[tokio::test]
    async fn visitor_span_records_rejection_when_no_acme_config_serves_the_challenge()
    -> io::Result<()> {
        if !crate::trace_export::test_support::isolated(
            module_path!(),
            "visitor_span_records_rejection_when_no_acme_config_serves_the_challenge",
        ) {
            return Ok(());
        }
        let captured = crate::trace_export::test_support::CapturedSpans::new(1.0);
        let _trace = captured.set_default();
        // The fixture has no public TLS config, as with a manual Relay certificate.
        let (intake, tunnel_connection) = configured_intake_with_active_tunnel_connection().await?;
        let client_hello = build_client_hello_with_alpn(
            ServerName::try_from("tunnel.example.test").map_err(io::Error::other)?,
            vec![ACME_TLS_ALPN.to_vec()],
        )?;
        assert_drop_without_opening_a_tunnel_stream(
            intake,
            client_hello,
            Some(tunnel_connection),
            VisitorRejectReason::UnknownRelayHostname,
        )
        .await?;

        let root = wait_for_span(&captured, "visitor").await?;
        assert_eq!(
            crate::trace_export::test_support::attribute(&root, crate::trace_export::OUTCOME)
                .as_deref(),
            Some("rejected")
        );
        Ok(())
    }

    #[tokio::test]
    async fn strict_proxy_intake_forwards_only_the_canonical_tuple_and_tls() -> io::Result<()> {
        let (intake, tunnel_connection) =
            configured_proxy_intake_with_active_tunnel_connection("127.0.0.0/8").await?;
        let addresses = VisitorTcpAddresses {
            source: "203.0.113.9:54321".parse().unwrap(),
            destination: "198.51.100.10:443".parse().unwrap(),
        };
        let client_hello = build_client_hello("app.example.test")?;
        let mut ingress = addresses.encode_proxy_v2();
        let address_length = u16::from_be_bytes([ingress[14], ingress[15]]);
        let ingress_only_tlv = [0xe0, 0x00, 0x03, b'r', b'a', b'w'];
        ingress[14..16]
            .copy_from_slice(&(address_length + ingress_only_tlv.len() as u16).to_be_bytes());
        ingress.extend_from_slice(&ingress_only_tlv);
        ingress.extend_from_slice(&client_hello);

        let listener = TcpListener::bind(localhost(0)).await?;
        let visitor_addr = listener.local_addr()?;
        let intake_task = spawn_intake_task(listener, intake);
        let mut visitor = TcpStream::connect(visitor_addr).await?;
        visitor.write_all(&ingress).await?;
        visitor.shutdown().await?;

        let (_send, mut recv) = timeout(Duration::from_secs(1), tunnel_connection.accept_stream())
            .await
            .map_err(|_| timeout_error("strict PROXY Visitor should reach the Tunnel"))?
            .map_err(io::Error::other)?;
        let forwarded_addresses = crate::proxy_protocol::read_proxy_v2(&mut recv)
            .await
            .map_err(io::Error::other)?;
        assert_eq!(forwarded_addresses, addresses);
        let forwarded_tls = timeout(
            Duration::from_secs(1),
            read_to_end(&mut recv, client_hello.len() + 1),
        )
        .await
        .map_err(|_| timeout_error("Tunnel should receive the Visitor ClientHello"))?
        .map_err(io::Error::other)?;
        assert_eq!(forwarded_tls, client_hello);
        intake_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;
        Ok(())
    }

    #[tokio::test]
    async fn releases_pre_routing_capacity_before_forwarded_visitor_finishes() -> io::Result<()> {
        let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits {
            max_pending_visitors: 1,
            max_pending_visitors_per_source: 1,
            ..RelayAdmissionLimits::for_test()
        });
        let (intake, tunnel_connection) =
            configured_intake_with_active_tunnel_connection_and_policy(policy.clone()).await?;
        let listener = TcpListener::bind(localhost(0)).await?;
        let visitor_addr = listener.local_addr()?;
        let intake_task = spawn_intake_task(listener, intake);

        let mut visitor = TcpStream::connect(visitor_addr).await?;
        let source = visitor.local_addr()?.ip();
        visitor
            .write_all(&build_client_hello("app.example.test")?)
            .await?;
        let (send, recv) = timeout(Duration::from_secs(1), tunnel_connection.accept_stream())
            .await
            .map_err(|_| timeout_error("visitor should reach the Tunnel connection"))?
            .map_err(io::Error::other)?;

        assert!(policy.try_admit_visitor(source).is_ok());
        visitor.shutdown().await?;
        drop(send);
        drop(recv);
        intake_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;
        Ok(())
    }

    #[tokio::test]
    async fn proxy_source_admission_starts_before_client_hello_intake() -> io::Result<()> {
        let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits {
            max_pending_visitors: 2,
            max_pending_visitors_per_source: 1,
            ..RelayAdmissionLimits::for_test()
        });
        let intake = VisitorIntake::new_with_proxy(
            relay_hostname("tunnel.example.test"),
            TunnelRouter::single(vec![public_hostname("app.example.test")])?,
            None,
            policy.clone(),
            Some(ProxyProtocolVersion::V2),
            vec!["127.0.0.0/8".parse().unwrap()],
        )?;
        let metrics = intake.tunnel_router.metrics();
        let canonical_source = "203.0.113.9:54321".parse().unwrap();
        let addresses = VisitorTcpAddresses {
            source: canonical_source,
            destination: "198.51.100.10:443".parse().unwrap(),
        };
        let first_listener = TcpListener::bind(localhost(0)).await?;
        let first_addr = first_listener.local_addr()?;
        let first_task = spawn_intake_task(first_listener, intake.clone());

        let mut first_visitor = TcpStream::connect(first_addr).await?;
        let mut partial_intake = addresses.encode_proxy_v2();
        partial_intake.push(0x16);
        first_visitor.write_all(&partial_intake).await?;
        tokio::time::sleep(Duration::from_millis(20)).await;

        let second_listener = TcpListener::bind(localhost(0)).await?;
        let second_addr = second_listener.local_addr()?;
        let second_task = spawn_intake_task(second_listener, intake);
        let mut second_visitor = TcpStream::connect(second_addr).await?;
        second_visitor.write_all(&partial_intake).await?;
        let mut byte = [0_u8; 1];
        let read = timeout(Duration::from_secs(1), second_visitor.read(&mut byte))
            .await
            .map_err(|_| timeout_error("duplicate canonical source should be rejected"))?;
        match read {
            Ok(0) => {}
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
            other => panic!("expected rejected connection, got {other:?}"),
        }

        eventually_metric(
            &metrics,
            r#"runewarp_relay_visitors_rejected_total{reason="admission_visitor_source"}"#,
            1.0,
        )
        .await?;
        drop(first_visitor);
        first_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;
        second_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;
        Ok(())
    }

    #[tokio::test]
    async fn established_forwarded_stream_survives_active_saturation_and_recovers() -> io::Result<()>
    {
        let endpoint_identity = generate_test_endpoint_identity()?;
        let router = TunnelRouter::configured(
            &relay_hostname("Tunnel.Example.Test."),
            &[RelayTunnelConfig {
                id: None,
                public_hostnames: vec![public_hostname("App.Example.Test.").into()],
                authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?;
        let fixture = TunnelConnectionFixture::connect(&endpoint_identity).await?;
        router.register(fixture.relay_connection.clone()).await;
        let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits {
            max_active_routed_streams: 1,
            ..RelayAdmissionLimits::for_test()
        });
        let intake = VisitorIntake::new(
            relay_hostname("Tunnel.Example.Test."),
            router.clone(),
            None,
            policy.clone(),
        )?;

        let first_listener = TcpListener::bind(localhost(0)).await?;
        let first_addr = first_listener.local_addr()?;
        let first_task = spawn_intake_task(first_listener, intake.clone());

        let mut established = TcpStream::connect(first_addr).await?;
        let client_hello = build_client_hello("app.example.test")?;
        established.write_all(&client_hello).await?;

        let (mut tunnel_send, mut tunnel_recv) = timeout(
            Duration::from_secs(1),
            fixture.endpoint_connection.accept_stream(),
        )
        .await
        .map_err(|_| timeout_error("established visitor should open a tunnel stream"))?
        .map_err(io::Error::other)?;
        crate::proxy_protocol::read_proxy_v2(&mut tunnel_recv)
            .await
            .map_err(io::Error::other)?;
        let mut forwarded = vec![0_u8; client_hello.len()];
        timeout(
            Duration::from_secs(1),
            tunnel_recv.read_exact(&mut forwarded),
        )
        .await
        .map_err(|_| timeout_error("established stream should receive ClientHello"))?
        .map_err(io::Error::other)?;
        assert_eq!(forwarded, client_hello);
        assert_eq!(router.tracked_visitor_stream_count(), 1);
        assert_eq!(
            policy.try_admit_active_routed_stream().unwrap_err().limit,
            AdmissionLimit::ActiveRoutedStreams
        );

        // Established traffic still works under saturation.
        tunnel_send
            .write_all(b"alive")
            .await
            .map_err(io::Error::other)?;
        let mut alive = [0_u8; 5];
        timeout(Duration::from_secs(1), established.read_exact(&mut alive))
            .await
            .map_err(|_| timeout_error("established visitor should still receive bytes"))??;
        assert_eq!(&alive, b"alive");

        drop(tunnel_send);
        drop(tunnel_recv);
        established.shutdown().await?;
        first_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;
        timeout(Duration::from_secs(1), async {
            while router.tracked_visitor_stream_count() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .map_err(|_| timeout_error("finished Visitor should be untracked"))?;
        assert_eq!(router.tracked_visitor_stream_count(), 0);
        assert!(policy.try_admit_active_routed_stream().is_ok());

        // Recovery: a new Visitor can be admitted after the established stream exits.
        let recovery_listener = TcpListener::bind(localhost(0)).await?;
        let recovery_addr = recovery_listener.local_addr()?;
        let recovery_task = spawn_intake_task(recovery_listener, intake);
        let mut recovered = TcpStream::connect(recovery_addr).await?;
        recovered.write_all(&client_hello).await?;
        recovered.shutdown().await?;
        let (_send, mut recv) = timeout(
            Duration::from_secs(1),
            fixture.endpoint_connection.accept_stream(),
        )
        .await
        .map_err(|_| timeout_error("recovery visitor should open a tunnel stream"))?
        .map_err(io::Error::other)?;
        crate::proxy_protocol::read_proxy_v2(&mut recv)
            .await
            .map_err(io::Error::other)?;
        let recovered_bytes = timeout(
            Duration::from_secs(1),
            read_to_end(&mut recv, client_hello.len() + 1),
        )
        .await
        .map_err(|_| timeout_error("recovery stream should receive ClientHello"))?
        .map_err(io::Error::other)?;
        assert_eq!(recovered_bytes, client_hello);
        let _ = timeout(Duration::from_secs(1), recovery_task).await;
        Ok(())
    }

    #[tokio::test]
    async fn pending_stream_open_saturation_rejects_new_visitors_then_recovers() -> io::Result<()> {
        let endpoint_identity = generate_test_endpoint_identity()?;
        let router = TunnelRouter::configured(
            &relay_hostname("Tunnel.Example.Test."),
            &[RelayTunnelConfig {
                id: None,
                public_hostnames: vec![public_hostname("App.Example.Test.").into()],
                authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?;
        let fixture = TunnelConnectionFixture::connect(&endpoint_identity).await?;
        router.register(fixture.relay_connection.clone()).await;
        let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits {
            max_pending_stream_opens: 1,
            ..RelayAdmissionLimits::for_test()
        });
        let held_pending = policy
            .try_admit_pending_stream_open()
            .expect("pending open should fit");
        let metrics = router.metrics();
        let intake = VisitorIntake::new(
            relay_hostname("Tunnel.Example.Test."),
            router,
            None,
            policy.clone(),
        )?;

        let listener = TcpListener::bind(localhost(0)).await?;
        let visitor_addr = listener.local_addr()?;
        let intake_task = spawn_intake_task(listener, intake);

        let mut visitor = TcpStream::connect(visitor_addr).await?;
        visitor
            .write_all(&build_client_hello("app.example.test")?)
            .await?;
        visitor.shutdown().await?;

        match timeout(
            Duration::from_millis(200),
            fixture.endpoint_connection.accept_stream(),
        )
        .await
        {
            Err(_) | Ok(Err(_)) => {}
            Ok(Ok(_)) => panic!("saturated pending opens must not open a tunnel stream"),
        }

        let mut read_buffer = [0_u8; 1];
        let read = timeout(Duration::from_secs(1), visitor.read(&mut read_buffer))
            .await
            .map_err(|_| timeout_error("visitor should observe a dropped connection"))??;
        assert_eq!(read, 0);
        intake_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;

        assert_only_rejection(&metrics, VisitorRejectReason::AdmissionPendingStreamOpen).await?;
        drop(held_pending);
        assert!(policy.try_admit_pending_stream_open().is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn active_routed_stream_saturation_resets_opened_stream_then_recovers() -> io::Result<()>
    {
        let endpoint_identity = generate_test_endpoint_identity()?;
        let router = TunnelRouter::configured(
            &relay_hostname("Tunnel.Example.Test."),
            &[RelayTunnelConfig {
                id: None,
                public_hostnames: vec![public_hostname("App.Example.Test.").into()],
                authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?;
        let fixture = TunnelConnectionFixture::connect(&endpoint_identity).await?;
        router.register(fixture.relay_connection.clone()).await;
        let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits {
            max_active_routed_streams: 1,
            ..RelayAdmissionLimits::for_test()
        });
        let held_active = policy
            .try_admit_active_routed_stream()
            .expect("active stream should fit");
        let intake = VisitorIntake::new(
            relay_hostname("Tunnel.Example.Test."),
            router.clone(),
            None,
            policy.clone(),
        )?;

        let listener = TcpListener::bind(localhost(0)).await?;
        let visitor_addr = listener.local_addr()?;
        let intake_task = spawn_intake_task(listener, intake);

        let mut visitor = TcpStream::connect(visitor_addr).await?;
        visitor
            .write_all(&build_client_hello("app.example.test")?)
            .await?;
        visitor.shutdown().await?;

        let _ = timeout(
            Duration::from_millis(200),
            fixture.endpoint_connection.accept_stream(),
        )
        .await;

        intake_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;
        assert_eq!(router.tracked_visitor_stream_count(), 0);
        assert_only_rejection(
            &router.metrics(),
            VisitorRejectReason::AdmissionActiveRoutedStream,
        )
        .await?;

        drop(held_active);
        assert!(policy.try_admit_active_routed_stream().is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn stream_open_deadline_drops_visitor_and_releases_pending_capacity() -> io::Result<()> {
        let endpoint_identity = generate_test_endpoint_identity()?;
        let offline = generate_test_endpoint_identity()?;
        let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits {
            stream_open_timeout: Duration::from_millis(50),
            max_pending_stream_opens: 4,
            ..RelayAdmissionLimits::for_test()
        });
        let tunnel = |name, identity| RelayTunnelConfig {
            id: None,
            public_hostnames: vec![public_hostname(name).into()],
            authorized_endpoint_identities: vec![identity],
            http_redirect: true,
            visitor_networks: None,
        };
        let relay = relay_hostname("Tunnel.Example.Test.");
        let router = TunnelRouter::from_authorization_with_admission(
            crate::RelayAuthorization::from_static_tunnels(
                &relay,
                &[
                    tunnel(
                        "app.example.test",
                        endpoint_identity.endpoint_identity.clone(),
                    ),
                    tunnel("offline.example.test", offline.endpoint_identity),
                ],
            )?,
            &policy,
            RelayMetrics::for_test(),
        )?;
        let fixture =
            TunnelConnectionFixture::connect_with_stream_budget(&endpoint_identity, 1).await?;
        router.register(fixture.relay_connection.clone()).await;
        let metrics = router.metrics();
        let intake = VisitorIntake::new(relay, router.clone(), None, policy.clone())?;

        // Open the only Visitor credit and leave its permit held.
        let (_held_send, _held_recv) = timeout(
            Duration::from_secs(1),
            fixture.relay_connection.open_stream(),
        )
        .await
        .map_err(|_| timeout_error("first stream open should succeed"))?
        .map_err(io::Error::other)?;

        let listener = TcpListener::bind(localhost(0)).await?;
        let visitor_addr = listener.local_addr()?;
        let intake_task = spawn_intake_task(listener, intake);

        let mut visitor = TcpStream::connect(visitor_addr).await?;
        visitor
            .write_all(&build_client_hello("app.example.test")?)
            .await?;
        visitor.shutdown().await?;

        intake_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;

        let mut byte = [0_u8; 1];
        let dropped = timeout(Duration::from_secs(1), visitor.read(&mut byte))
            .await
            .map_err(|_| timeout_error("stream-open deadline must drop the Visitor"))?;
        assert!(
            matches!(dropped, Ok(0))
                || matches!(
                    dropped,
                    Err(ref error) if error.kind() == io::ErrorKind::ConnectionReset
                )
        );

        assert_only_rejection(&metrics, VisitorRejectReason::StreamOpenFailed).await?;
        // Both the shared permits and the one local reservation are reusable.
        let permits: Vec<_> =
            std::iter::from_fn(|| policy.try_admit_pending_stream_open().ok()).collect();
        assert_eq!(permits.len(), 4);
        assert!(matches!(
            router
                .route_tunnel_connection(&public_hostname("app.example.test"), localhost(0).ip())
                .await,
            TunnelRouteOutcome::Connected(_)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn client_hello_deadline_releases_intake_capacity() -> io::Result<()> {
        let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits {
            client_hello_timeout: Duration::from_millis(50),
            max_pending_visitors: 1,
            max_pending_visitors_per_source: 1,
            ..RelayAdmissionLimits::for_test()
        });
        let intake = VisitorIntake::new(
            relay_hostname("tunnel.example.test"),
            TunnelRouter::single(vec![public_hostname("app.example.test")])?,
            None,
            policy.clone(),
        )?;
        let metrics = intake.tunnel_router.metrics();
        let listener = TcpListener::bind(localhost(0)).await?;
        let visitor_addr = listener.local_addr()?;
        let intake_task = spawn_intake_task(listener, intake);
        let mut visitor = TcpStream::connect(visitor_addr).await?;
        let source = visitor.local_addr()?.ip();
        intake_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;

        assert!(matches!(
            policy.try_admit_visitor(source),
            Err(crate::relay::admission::AdmissionRejection {
                limit: AdmissionLimit::VisitorsGlobal,
                active_work: 1,
            })
        ));
        let mut byte = [0_u8; 1];
        let read = timeout(Duration::from_secs(1), visitor.read(&mut byte))
            .await
            .map_err(|_| timeout_error("deadline should reject zero-byte Visitor intake"))?;
        match read {
            Ok(0) => {}
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
            other => panic!("expected deadline rejection, got {other:?}"),
        }
        assert!(policy.try_admit_visitor(source).is_ok());
        assert_only_rejection(&metrics, VisitorRejectReason::IntakeTimeout).await
    }

    #[tokio::test]
    async fn shutdown_releases_zero_byte_pre_routing_capacity() -> io::Result<()> {
        let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits {
            max_pending_visitors: 1,
            max_pending_visitors_per_source: 1,
            ..RelayAdmissionLimits::for_test()
        });
        let intake = VisitorIntake::new(
            relay_hostname("tunnel.example.test"),
            TunnelRouter::single(vec![public_hostname("app.example.test")])?,
            None,
            policy.clone(),
        )?;
        let metrics = intake.tunnel_router.metrics();
        let source = std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let shutdown =
            crate::shutdown::OrderlyShutdown::new(Duration::from_secs(5), Duration::from_millis(1));
        let listener = TcpListener::bind(localhost(0)).await?;
        let visitor_addr = listener.local_addr()?;
        let shutdown_for_task = shutdown.clone();
        let intake_task = tokio::spawn(async move {
            let (visitor_stream, _) = listener.accept().await?;
            intake.accept(visitor_stream, Some(shutdown_for_task));
            Ok::<_, io::Error>(())
        });
        let _visitor = TcpStream::connect(visitor_addr).await?;
        intake_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;

        assert!(matches!(
            policy.try_admit_visitor(source),
            Err(crate::relay::admission::AdmissionRejection {
                limit: AdmissionLimit::VisitorsGlobal,
                active_work: 1,
            })
        ));
        shutdown.begin_fast();
        timeout(Duration::from_secs(1), async {
            loop {
                if policy.try_admit_visitor(source).is_ok() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .map_err(|_| timeout_error("shutdown should release Visitor intake capacity"))?;
        assert_only_rejection(&metrics, VisitorRejectReason::Shutdown).await
    }

    #[tokio::test]
    async fn sequential_failed_visitors_leave_bounded_intake_task_storage() -> io::Result<()> {
        let intake = VisitorIntake::new(
            relay_hostname("tunnel.example.test"),
            TunnelRouter::single(vec![public_hostname("app.example.test")])?,
            None,
            test_admission_policy(),
        )?;
        let metrics = intake.tunnel_router.metrics();
        let shutdown =
            crate::shutdown::OrderlyShutdown::new(Duration::from_secs(5), Duration::from_millis(1));
        let listener = TcpListener::bind(localhost(0)).await?;
        let visitor_addr = listener.local_addr()?;
        let mut tasks = ReapedTasks::new(RelayTaskKind::VisitorIntake);
        timeout(Duration::from_secs(20), async {
            for attempt in 1..=200_u32 {
                let mut visitor = TcpStream::connect(visitor_addr).await?;
                let (visitor_stream, _) = listener.accept().await?;
                intake.accept_scoped(visitor_stream, shutdown.clone(), &mut tasks);
                visitor.write_all(b"GET / HTTP/1.1\r\n\r\n").await?;
                eventually_metric(
                    &metrics,
                    r#"runewarp_relay_visitors_rejected_total{reason="parse_failed"}"#,
                    f64::from(attempt),
                )
                .await?;
                assert!(tasks.len() <= 2, "stored intake tasks: {}", tasks.len());
            }
            Ok::<_, io::Error>(())
        })
        .await
        .map_err(|_| timeout_error("failed Visitors should finish"))?
    }

    #[tokio::test]
    async fn serves_acme_tls_for_the_relay_hostname() -> io::Result<()> {
        let router = TunnelRouter::single(vec![public_hostname("app.example.test")])?;
        let (certificate, visitor_tls_config) = make_visitor_tls_config("tunnel.example.test")?;
        let intake = VisitorIntake::new(
            relay_hostname("Tunnel.Example.Test."),
            router,
            Some(visitor_tls_config),
            test_admission_policy(),
        )?;
        let metrics = intake.tunnel_router.metrics();

        let listener = TcpListener::bind(localhost(0)).await?;
        let visitor_addr = listener.local_addr()?;
        let intake_task = spawn_intake_task(listener, intake);

        let connector = TlsConnector::from(make_client_tls_config(
            &certificate,
            vec![ACME_TLS_ALPN.to_vec()],
        )?);
        let visitor_stream = TcpStream::connect(visitor_addr).await?;
        let tls_stream = timeout(
            Duration::from_secs(1),
            connector.connect(
                ServerName::try_from("tunnel.example.test".to_owned()).map_err(io::Error::other)?,
                visitor_stream,
            ),
        )
        .await
        .map_err(|_| timeout_error("ACME TLS handshake should complete"))?
        .map_err(io::Error::other)?;

        drop(tls_stream);
        intake_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;
        // A challenge is neither placed nor rejected.
        let text = metrics.render();
        assert_eq!(
            sample(&text, "runewarp_relay_visitors_accepted_total"),
            Some(1.0)
        );
        assert_eq!(
            sample(&text, "runewarp_relay_visitors_placed_total"),
            Some(0.0)
        );
        assert_eq!(
            sample(
                &text,
                r#"runewarp_acme_events_total{event="challenge_handled"}"#
            ),
            Some(1.0)
        );
        for reason in VisitorRejectReason::ALL {
            let series = format!(
                r#"runewarp_relay_visitors_rejected_total{{reason="{}"}}"#,
                reason.as_str()
            );
            assert_eq!(sample(&text, &series), Some(0.0), "{series}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn serves_acme_tls_for_a_single_label_relay_hostname() -> io::Result<()> {
        let router = TunnelRouter::single(vec![public_hostname("app.example.test")])?;
        let (certificate, visitor_tls_config) = make_visitor_tls_config("localhost")?;
        let intake = VisitorIntake::new(
            relay_hostname("localhost"),
            router,
            Some(visitor_tls_config),
            test_admission_policy(),
        )?;
        let metrics = intake.tunnel_router.metrics();

        let listener = TcpListener::bind(localhost(0)).await?;
        let visitor_addr = listener.local_addr()?;
        let intake_task = spawn_intake_task(listener, intake);

        let connector = TlsConnector::from(make_client_tls_config(
            &certificate,
            vec![ACME_TLS_ALPN.to_vec()],
        )?);
        let visitor_stream = TcpStream::connect(visitor_addr).await?;
        let tls_stream = timeout(
            Duration::from_secs(1),
            connector.connect(
                ServerName::try_from("localhost".to_owned()).map_err(io::Error::other)?,
                visitor_stream,
            ),
        )
        .await
        .map_err(|_| timeout_error("ACME TLS handshake should complete"))?
        .map_err(io::Error::other)?;

        drop(tls_stream);
        intake_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;
        assert_eq!(
            sample(
                &metrics.render(),
                r#"runewarp_acme_events_total{event="challenge_handled"}"#
            ),
            Some(1.0)
        );
        Ok(())
    }

    #[tokio::test]
    async fn stalled_acme_challenges_with_a_certificate_are_capped_then_time_out() -> io::Result<()>
    {
        let challenge_timeout = Duration::from_millis(300);
        let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits {
            max_active_acme_challenges: 2,
            acme_challenge_timeout: challenge_timeout,
            ..RelayAdmissionLimits::for_test()
        });
        let (_certificate, visitor_tls_config) = make_visitor_tls_config("tunnel.example.test")?;
        let intake = VisitorIntake::new(
            relay_hostname("tunnel.example.test"),
            TunnelRouter::single(vec![public_hostname("app.example.test")])?,
            Some(visitor_tls_config),
            policy.clone(),
        )?;
        let metrics = intake.tunnel_router.metrics();
        let listener = TcpListener::bind(localhost(0)).await?;
        timeout(Duration::from_secs(10), async {
            let started = tokio::time::Instant::now();
            let mut stalled = Vec::new();
            for _ in 0..2 {
                stalled.push(stalled_acme_challenge(&listener, &intake, None).await?);
            }
            eventually_metric(
                &metrics,
                r#"runewarp_acme_events_total{event="challenge_handled"}"#,
                2.0,
            )
            .await?;

            // Over budget: closed at once, before any TLS work.
            let mut rejected = stalled_acme_challenge(&listener, &intake, None).await?;
            let mut response = Vec::new();
            let _ = timeout(Duration::from_secs(1), rejected.read_to_end(&mut response))
                .await
                .map_err(|_| timeout_error("an over-budget challenge should close at once"))?;
            assert!(response.is_empty(), "{response:?}");
            eventually_metric(
                &metrics,
                r#"runewarp_relay_visitors_rejected_total{reason="admission_acme_challenge"}"#,
                1.0,
            )
            .await?;

            // Stalled challenges close at the deadline and release their capacity.
            for mut challenge in stalled {
                let _ = challenge.read_to_end(&mut Vec::new()).await;
            }
            assert!(started.elapsed() >= challenge_timeout);
            wait_for_acme_capacity(&policy, 2).await
        })
        .await
        .map_err(|_| timeout_error("stalled challenges should time out"))?
    }

    #[tokio::test]
    async fn acme_challenges_without_a_certificate_are_capped_and_release_capacity()
    -> io::Result<()> {
        #[derive(Debug)]
        struct NoChallengeCertificate;

        impl rustls::server::ResolvesServerCert for NoChallengeCertificate {
            fn resolve(
                &self,
                _client_hello: rustls::server::ClientHello<'_>,
            ) -> Option<Arc<rustls::sign::CertifiedKey>> {
                None
            }
        }

        let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits {
            max_active_acme_challenges: 1,
            ..RelayAdmissionLimits::for_test()
        });
        let mut config = crate::crypto::server_config_builder()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(NoChallengeCertificate));
        config.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];
        let intake = VisitorIntake::new(
            relay_hostname("tunnel.example.test"),
            TunnelRouter::single(vec![public_hostname("app.example.test")])?,
            Some(Arc::new(config)),
            policy.clone(),
        )?;
        let metrics = intake.tunnel_router.metrics();
        let listener = TcpListener::bind(localhost(0)).await?;
        timeout(Duration::from_secs(10), async {
            let held = policy
                .try_admit_acme_challenge()
                .map_err(|_| io::Error::other("the budget should start empty"))?;
            let mut rejected = stalled_acme_challenge(&listener, &intake, None).await?;
            let mut response = Vec::new();
            let _ = rejected.read_to_end(&mut response).await;
            assert!(response.is_empty(), "{response:?}");
            eventually_metric(
                &metrics,
                r#"runewarp_relay_visitors_rejected_total{reason="admission_acme_challenge"}"#,
                1.0,
            )
            .await?;
            drop(held);

            // An admitted challenge with no certificate fails and frees its slot each time.
            for handled in 1..=3_u32 {
                let mut challenge = stalled_acme_challenge(&listener, &intake, None).await?;
                let _ = challenge.read_to_end(&mut Vec::new()).await;
                eventually_metric(
                    &metrics,
                    r#"runewarp_acme_events_total{event="challenge_handled"}"#,
                    f64::from(handled),
                )
                .await?;
                wait_for_acme_capacity(&policy, 1).await?;
            }
            Ok(())
        })
        .await
        .map_err(|_| timeout_error("challenges without a certificate should end"))?
    }

    #[tokio::test]
    async fn shutdown_cancels_stalled_acme_challenges() -> io::Result<()> {
        let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits {
            max_active_acme_challenges: 1,
            acme_challenge_timeout: Duration::from_secs(60),
            ..RelayAdmissionLimits::for_test()
        });
        let (_certificate, visitor_tls_config) = make_visitor_tls_config("tunnel.example.test")?;
        let intake = VisitorIntake::new(
            relay_hostname("tunnel.example.test"),
            TunnelRouter::single(vec![public_hostname("app.example.test")])?,
            Some(visitor_tls_config),
            policy.clone(),
        )?;
        let metrics = intake.tunnel_router.metrics();
        let shutdown = crate::shutdown::OrderlyShutdown::new(
            Duration::from_secs(60),
            Duration::from_millis(1),
        );
        let listener = TcpListener::bind(localhost(0)).await?;
        timeout(Duration::from_secs(5), async {
            let mut challenge =
                stalled_acme_challenge(&listener, &intake, Some(shutdown.clone())).await?;
            eventually_metric(
                &metrics,
                r#"runewarp_acme_events_total{event="challenge_handled"}"#,
                1.0,
            )
            .await?;
            assert!(policy.try_admit_acme_challenge().is_err());

            shutdown.begin_graceful();
            let _ = challenge.read_to_end(&mut Vec::new()).await;
            wait_for_acme_capacity(&policy, 1).await
        })
        .await
        .map_err(|_| timeout_error("shutdown should cancel a stalled challenge"))?
    }

    #[tokio::test]
    async fn drops_application_traffic_for_the_relay_hostname_without_opening_a_tunnel_stream()
    -> io::Result<()> {
        let (intake, tunnel_connection) = configured_intake_with_active_tunnel_connection().await?;

        assert_drop_without_opening_a_tunnel_stream(
            intake,
            build_client_hello("tunnel.example.test")?,
            Some(tunnel_connection),
            VisitorRejectReason::UnknownRelayHostname,
        )
        .await
    }

    #[tokio::test]
    async fn drops_invalid_tls_without_opening_a_tunnel_stream() -> io::Result<()> {
        let (intake, tunnel_connection) = configured_intake_with_active_tunnel_connection().await?;

        assert_drop_without_opening_a_tunnel_stream(
            intake,
            b"not tls".to_vec(),
            Some(tunnel_connection),
            VisitorRejectReason::ParseFailed,
        )
        .await
    }

    #[tokio::test]
    async fn drops_client_hello_without_sni_without_opening_a_tunnel_stream() -> io::Result<()> {
        let (intake, tunnel_connection) = configured_intake_with_active_tunnel_connection().await?;

        assert_drop_without_opening_a_tunnel_stream(
            intake,
            build_client_hello_for_server_name(ServerName::IpAddress(Ipv4Addr::LOCALHOST.into()))?,
            Some(tunnel_connection),
            VisitorRejectReason::ParseFailed,
        )
        .await
    }

    #[tokio::test]
    async fn drops_client_hello_with_invalid_sni_without_opening_a_tunnel_stream() -> io::Result<()>
    {
        let (intake, tunnel_connection) = configured_intake_with_active_tunnel_connection().await?;

        assert_drop_without_opening_a_tunnel_stream(
            intake,
            invalid_sni_client_hello()?,
            Some(tunnel_connection),
            VisitorRejectReason::ParseFailed,
        )
        .await
    }

    #[tokio::test]
    async fn drops_incomplete_client_hello_without_opening_a_tunnel_stream() -> io::Result<()> {
        let (intake, tunnel_connection) = configured_intake_with_active_tunnel_connection().await?;
        let mut client_hello = build_client_hello("app.example.test")?;
        client_hello.truncate(10);

        assert_drop_without_opening_a_tunnel_stream(
            intake,
            client_hello,
            Some(tunnel_connection),
            VisitorRejectReason::ParseFailed,
        )
        .await
    }

    #[tokio::test]
    async fn drops_oversized_client_hello_without_opening_a_tunnel_stream() -> io::Result<()> {
        let (intake, tunnel_connection) = configured_intake_with_active_tunnel_connection().await?;

        assert_drop_without_opening_a_tunnel_stream(
            intake,
            oversized_client_hello(),
            Some(tunnel_connection),
            VisitorRejectReason::ParseFailed,
        )
        .await
    }

    #[tokio::test]
    async fn strict_proxy_listener_rejects_invalid_or_untrusted_intake_before_tunneling()
    -> io::Result<()> {
        let addresses = VisitorTcpAddresses {
            source: "203.0.113.9:54321".parse().unwrap(),
            destination: "198.51.100.10:443".parse().unwrap(),
        };
        let direct_tls = build_client_hello("app.example.test")?;
        let mut malformed = addresses.encode_proxy_v2();
        malformed[0] ^= 0xff;
        let mut oversized = addresses.encode_proxy_v2();
        oversized[14..16].copy_from_slice(&u16::MAX.to_be_bytes());
        let mut udp = addresses.encode_proxy_v2();
        udp[13] = 0x12;
        let mut unspecified_family = addresses.encode_proxy_v2();
        unspecified_family[13] = 0x00;
        let mut unix_family = addresses.encode_proxy_v2();
        unix_family[13] = 0x31;
        let mut local = addresses.encode_proxy_v2();
        local[12] = 0x20;

        for visitor_bytes in [
            direct_tls,
            malformed,
            oversized,
            udp,
            unspecified_family,
            unix_family,
            local,
        ] {
            let (intake, tunnel_connection) =
                configured_proxy_intake_with_active_tunnel_connection("127.0.0.0/8").await?;
            assert_admitted_drop_without_opening_a_tunnel_stream(
                intake,
                visitor_bytes,
                tunnel_connection,
                VisitorRejectReason::ParseFailed,
            )
            .await?;
        }

        let (intake, tunnel_connection) =
            configured_proxy_intake_with_active_tunnel_connection("10.0.0.0/8").await?;
        let mut valid_but_untrusted = addresses.encode_proxy_v2();
        valid_but_untrusted.extend_from_slice(&build_client_hello("app.example.test")?);
        assert_admitted_drop_without_opening_a_tunnel_stream(
            intake,
            valid_but_untrusted,
            tunnel_connection,
            VisitorRejectReason::ParseFailed,
        )
        .await
    }

    #[tokio::test]
    async fn unauthorized_public_hostname_receives_unrecognized_name_alert_then_eof()
    -> io::Result<()> {
        let (intake, tunnel_connection) = configured_intake_with_active_tunnel_connection().await?;

        assert_alert_without_opening_a_tunnel_stream(
            intake,
            build_client_hello("api.example.test")?,
            tunnel_connection,
        )
        .await
    }

    #[tokio::test]
    async fn drops_public_hostname_when_the_tunnel_has_no_active_connection() -> io::Result<()> {
        let router = TunnelRouter::single(vec![public_hostname("app.example.test")])?;
        let intake = VisitorIntake::new(
            relay_hostname("tunnel.example.test"),
            router,
            None,
            test_admission_policy(),
        )?;

        assert_drop_without_opening_a_tunnel_stream(
            intake,
            build_client_hello("app.example.test")?,
            None,
            VisitorRejectReason::NoTunnelConnection,
        )
        .await
    }

    #[tokio::test]
    async fn drops_public_hostname_cleanly_after_the_active_tunnel_connection_closes()
    -> io::Result<()> {
        let endpoint_identity = generate_test_endpoint_identity()?;
        let router = TunnelRouter::configured(
            &relay_hostname("Tunnel.Example.Test."),
            &[RelayTunnelConfig {
                id: None,
                public_hostnames: vec![public_hostname("App.Example.Test.").into()],
                authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?;
        let fixture = TunnelConnectionFixture::connect(&endpoint_identity).await?;
        router.register(fixture.relay_connection.clone()).await;
        fixture
            .relay_connection
            .close(b"closed before visitor handling");
        let intake = VisitorIntake::new(
            relay_hostname("Tunnel.Example.Test."),
            router,
            None,
            test_admission_policy(),
        )?;

        assert_drop_without_opening_a_tunnel_stream(
            intake,
            build_client_hello("app.example.test")?,
            Some(fixture.endpoint_connection),
            VisitorRejectReason::NoTunnelConnection,
        )
        .await
    }

    #[tokio::test]
    async fn visitor_global_admission_rejection_is_counted() -> io::Result<()> {
        let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits {
            max_pending_visitors: 1,
            ..RelayAdmissionLimits::for_test()
        });
        let _held = policy
            .try_admit_visitor_global()
            .expect("the only intake slot should fit");
        let intake = VisitorIntake::new(
            relay_hostname("tunnel.example.test"),
            TunnelRouter::single(vec![public_hostname("app.example.test")])?,
            None,
            policy,
        )?;
        let metrics = intake.tunnel_router.metrics();
        let listener = TcpListener::bind(localhost(0)).await?;
        let visitor_addr = listener.local_addr()?;
        let intake_task = spawn_intake_task(listener, intake);
        let mut visitor = TcpStream::connect(visitor_addr).await?;
        intake_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;
        let mut byte = [0_u8; 1];
        match timeout(Duration::from_secs(1), visitor.read(&mut byte)).await {
            Ok(Ok(0)) => {}
            Ok(Err(error)) if error.kind() == io::ErrorKind::ConnectionReset => {}
            other => panic!("expected rejected connection, got {other:?}"),
        }
        assert_only_rejection(&metrics, VisitorRejectReason::AdmissionVisitorGlobal).await
    }

    #[tokio::test]
    async fn drops_visitors_while_the_relay_certificate_is_not_serving() -> io::Result<()> {
        let (certificate, _store) = certificate_controller(RootCertStore::empty())?;
        assert!(!certificate.is_serving());
        let (intake, tunnel_connection) = configured_intake_with_active_tunnel_connection().await?;
        assert_drop_without_opening_a_tunnel_stream(
            intake.with_certificate(Some(certificate)),
            build_client_hello("app.example.test")?,
            Some(tunnel_connection),
            VisitorRejectReason::CertificateNotServing,
        )
        .await
    }

    #[tokio::test]
    async fn unknown_public_hostname_drops_silently_until_the_relay_certificate_serves()
    -> io::Result<()> {
        let (pem, roots) = ca_signed_certificate("tunnel.example.test")?;
        let (certificate, _store) = certificate_controller(roots.clone())?;

        // Certificate readiness gates precede hostname authorization.
        let (intake, tunnel_connection) = configured_intake_with_active_tunnel_connection().await?;
        assert_drop_without_opening_a_tunnel_stream(
            intake.with_certificate(Some(certificate.clone())),
            build_client_hello("other.example.test")?,
            Some(tunnel_connection),
            VisitorRejectReason::CertificateNotServing,
        )
        .await?;

        let validation = crate::relay_certificate::CertificateValidation::new(
            relay_hostname("tunnel.example.test"),
            Arc::new(roots),
            Duration::from_secs(3_600),
            Duration::from_secs(60),
        )?;
        certificate.install_snapshot(
            crate::relay_certificate::RelayCertificateSnapshot::validate(
                &pem,
                &validation,
                std::time::SystemTime::now(),
            )?,
        )?;
        assert!(certificate.is_serving());
        let (intake, tunnel_connection) = configured_intake_with_active_tunnel_connection().await?;
        assert_alert_without_opening_a_tunnel_stream(
            intake.with_certificate(Some(certificate)),
            build_client_hello("other.example.test")?,
            tunnel_connection,
        )
        .await
    }

    #[tokio::test]
    async fn rustls_clients_decode_the_unrecognized_name_alert() -> io::Result<()> {
        for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
            let intake = VisitorIntake::new(
                relay_hostname("tunnel.example.test"),
                TunnelRouter::single(vec![public_hostname("app.example.test")])?,
                None,
                test_admission_policy(),
            )?;
            let metrics = intake.tunnel_router.metrics();
            let listener = TcpListener::bind(localhost(0)).await?;
            let visitor_addr = listener.local_addr()?;
            let intake_task = spawn_intake_task(listener, intake);
            let connector = TlsConnector::from(Arc::new(
                rustls::ClientConfig::builder_with_provider(crate::crypto::provider())
                    .with_protocol_versions(&[version])
                    .map_err(io::Error::other)?
                    .with_root_certificates(RootCertStore::empty())
                    .with_no_client_auth(),
            ));
            let visitor = TcpStream::connect(visitor_addr).await?;
            let error = match timeout(
                Duration::from_secs(1),
                connector.connect(ServerName::try_from("other.example.test").unwrap(), visitor),
            )
            .await
            .map_err(|_| timeout_error("TLS client should observe the alert"))?
            {
                Ok(_) => panic!("{version:?} handshake unexpectedly succeeded"),
                Err(error) => error,
            };
            assert_eq!(
                error
                    .get_ref()
                    .and_then(|error| error.downcast_ref::<rustls::Error>()),
                Some(&rustls::Error::AlertReceived(
                    rustls::AlertDescription::UnrecognisedName
                )),
                "{version:?}: {error:?}"
            );
            intake_task
                .await
                .map_err(|error| join_error("intake task failed", error))??;
            assert_only_rejection(&metrics, VisitorRejectReason::UnauthorizedHostname).await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn unauthorized_trailing_bytes_are_never_drained() -> io::Result<()> {
        let intake = VisitorIntake::new(
            relay_hostname("tunnel.example.test"),
            TunnelRouter::single(vec![public_hostname("app.example.test")])?,
            None,
            test_admission_policy(),
        )?;
        let metrics = intake.tunnel_router.metrics();
        let listener = TcpListener::bind(localhost(0)).await?;
        let visitor_addr = listener.local_addr()?;
        let intake_task = spawn_intake_task(listener, intake);
        let visitor = TcpStream::connect(visitor_addr).await?;
        let (mut reader, mut writer) = visitor.into_split();
        // Far more than kernel socket buffers hold: the write completes only if the Relay
        // drains it.
        let mut visitor_bytes = build_client_hello("other.example.test")?;
        visitor_bytes.resize(visitor_bytes.len() + 16 * 1024 * 1024, 0x17);
        let writer_task = tokio::spawn(async move { writer.write_all(&visitor_bytes).await });

        let mut received = Vec::new();
        match timeout(Duration::from_secs(2), reader.read_to_end(&mut received))
            .await
            .map_err(|_| timeout_error("trailing bytes must not extend the close deadline"))?
        {
            Ok(_) => assert_eq!(received, UNRECOGNIZED_NAME_ALERT),
            // Closing with unread bytes may reset the connection before the alert arrives.
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
            Err(error) => return Err(error),
        }
        let written = timeout(Duration::from_secs(2), writer_task)
            .await
            .map_err(|_| timeout_error("rejected Visitor write should fail"))?
            .map_err(|error| join_error("writer task failed", error))?;
        assert!(written.is_err(), "the Relay must not drain trailing bytes");
        intake_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;
        assert_only_rejection(&metrics, VisitorRejectReason::UnauthorizedHostname).await?;
        assert_no_visitor_bytes(&metrics);
        Ok(())
    }

    #[tokio::test]
    async fn superseded_snapshot_after_stream_open_drops_silently() -> io::Result<()> {
        let endpoint_identity = generate_test_endpoint_identity()?;
        let tunnels = [RelayTunnelConfig {
            id: Some(crate::TunnelId::parse("tunnel-1").unwrap()),
            public_hostnames: vec![public_hostname("app.example.test").into()],
            authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
            http_redirect: true,
            visitor_networks: None,
        }];
        let router =
            TunnelRouter::configured_managed(&relay_hostname("tunnel.example.test"), &tunnels)?;
        let fixture = TunnelConnectionFixture::connect(&endpoint_identity).await?;
        router.register(fixture.relay_connection.clone()).await;
        let metrics = router.metrics();
        let intake = VisitorIntake::new(
            relay_hostname("tunnel.example.test"),
            router.clone(),
            None,
            test_admission_policy(),
        )?;
        let listener = TcpListener::bind(localhost(0)).await?;
        let mut visitor = TcpStream::connect(listener.local_addr()?).await?;
        let (mut visitor_stream, _) = listener.accept().await?;
        visitor
            .write_all(&build_client_hello("app.example.test")?)
            .await?;
        let addresses = VisitorTcpAddresses::from_socket(&visitor_stream)?;
        let admitted = intake.admit().expect("Visitor should be admitted");
        let Some(RoutedVisitor::Tunnel(routed)) = intake
            .route_visitor(
                &mut visitor_stream,
                addresses,
                admitted,
                std::future::pending(),
            )
            .await
        else {
            panic!("authorized Visitor should route to its Tunnel connection");
        };

        // An unrelated update supersedes the snapshot; the hostname stays authorized.
        router
            .replace_authorization(
                &relay_hostname("tunnel.example.test"),
                &crate::relay::authorization::without_peers(&tunnels),
            )
            .await?;
        assert!(
            intake
                .forward_to_tunnel(visitor_stream, routed)
                .await
                .is_none()
        );

        let mut received = Vec::new();
        timeout(Duration::from_secs(1), visitor.read_to_end(&mut received))
            .await
            .map_err(|_| timeout_error("superseded Visitor should be dropped"))??;
        assert!(
            received.is_empty(),
            "no alert may follow a stream-open race"
        );
        assert_only_rejection(&metrics, VisitorRejectReason::UnauthorizedHostname).await
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_alert_write_keeps_admission_until_the_deadline() -> io::Result<()> {
        let started = tokio::time::Instant::now();
        let stalled = StalledAlert::start(std::future::pending()).await?;
        stalled.assert_admission_held();
        tokio::time::advance(Duration::from_millis(999)).await;
        stalled.assert_admission_held();
        tokio::time::advance(Duration::from_millis(1)).await;
        stalled.finish().await?;
        assert_eq!(started.elapsed(), Duration::from_secs(1));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_alert_write_keeps_admission_until_shutdown() -> io::Result<()> {
        if !crate::trace_export::test_support::isolated(
            module_path!(),
            "stalled_alert_write_keeps_admission_until_shutdown",
        ) {
            return Ok(());
        }
        let captured = crate::trace_export::test_support::CapturedSpans::new(1.0);
        let _trace = captured.set_default();
        let started = tokio::time::Instant::now();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let stalled = StalledAlert::start(async move {
            let _ = shutdown_rx.await;
        })
        .await?;
        stalled.assert_admission_held();
        // The span ended before the alert write, which is still stalled.
        let root = captured
            .span("visitor")
            .expect("visitor span ends before the alert write");
        tokio::time::advance(Duration::from_millis(100)).await;
        stalled.assert_admission_held();
        let _ = shutdown_tx.send(());
        stalled.finish().await?;
        assert_eq!(started.elapsed(), Duration::from_millis(100));

        assert_eq!(
            crate::trace_export::test_support::attribute(&root, crate::trace_export::OUTCOME)
                .as_deref(),
            Some("rejected")
        );
        Ok(())
    }

    /// One unauthorized Visitor fed through Visitor intake over a 4-byte duplex stream, so its
    /// alert write stalls with the pre-routing admission permit held.
    struct StalledAlert {
        policy: RelayAdmissionPolicy,
        metrics: RelayMetrics,
        source: std::net::IpAddr,
        _visitor: tokio::io::DuplexStream,
        task: JoinHandle<()>,
    }

    impl StalledAlert {
        async fn start<Shutdown>(shutdown: Shutdown) -> io::Result<Self>
        where
            Shutdown: std::future::Future<Output = ()> + Send + 'static,
        {
            let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits {
                client_hello_timeout: Duration::from_secs(5),
                max_pending_visitors: 2,
                max_pending_visitors_per_source: 1,
                ..RelayAdmissionLimits::for_test()
            });
            let intake = VisitorIntake::new(
                relay_hostname("tunnel.example.test"),
                TunnelRouter::single(vec![public_hostname("app.example.test")])?,
                None,
                policy.clone(),
            )?;
            let metrics = intake.tunnel_router.metrics();
            let addresses = VisitorTcpAddresses {
                source: SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 40_000)),
                destination: SocketAddr::from((Ipv4Addr::new(192, 0, 2, 10), 443)),
            };
            let (mut visitor, mut visitor_stream) = tokio::io::duplex(4);
            let admitted = intake.admit().expect("Visitor should be admitted");
            let span = admitted.trace.span().clone();
            let task = tokio::spawn(async move {
                let routed = intake
                    .route_visitor(
                        &mut visitor_stream,
                        addresses,
                        admitted,
                        std::future::pending(),
                    )
                    .instrument(span)
                    .await;
                let Some(RoutedVisitor::Unauthorized(rejection)) = routed else {
                    panic!("unknown Public hostname should be unauthorized");
                };
                rejection.send_alert(&mut visitor_stream, shutdown).await;
            });
            visitor
                .write_all(&build_client_hello("other.example.test")?)
                .await?;
            // Yield, not sleep: paused time must not advance while the write stalls.
            for _ in 0..100_000 {
                if sample(
                    &metrics.render(),
                    r#"runewarp_relay_visitors_rejected_total{reason="unauthorized_hostname"}"#,
                ) == Some(1.0)
                {
                    break;
                }
                assert!(!task.is_finished(), "intake ended before the alert write");
                tokio::task::yield_now().await;
            }
            assert!(!task.is_finished(), "intake ended before the alert write");
            Ok(Self {
                policy,
                metrics,
                source: addresses.source.ip(),
                _visitor: visitor,
                task,
            })
        }

        fn assert_admission_held(&self) {
            assert!(!self.task.is_finished());
            assert!(matches!(
                self.policy.try_admit_visitor(self.source),
                Err(crate::relay::admission::AdmissionRejection {
                    limit: AdmissionLimit::VisitorSource,
                    ..
                })
            ));
            let other = self
                .policy
                .try_admit_visitor(std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)))
                .expect("another source should take the last global slot");
            assert!(matches!(
                self.policy
                    .try_admit_visitor(std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3))),
                Err(crate::relay::admission::AdmissionRejection {
                    limit: AdmissionLimit::VisitorsGlobal,
                    ..
                })
            ));
            drop(other);
        }

        async fn finish(self) -> io::Result<()> {
            self.task
                .await
                .map_err(|error| join_error("intake task failed", error))?;
            let first = self.policy.try_admit_visitor(self.source);
            assert!(first.is_ok(), "same-source admission should recover");
            assert!(
                self.policy
                    .try_admit_visitor(std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)))
                    .is_ok(),
                "global admission should recover"
            );
            assert_only_rejection(&self.metrics, VisitorRejectReason::UnauthorizedHostname).await?;
            assert_no_visitor_bytes(&self.metrics);
            Ok(())
        }
    }

    fn assert_no_visitor_bytes(metrics: &RelayMetrics) {
        let text = metrics.render();
        for direction in ["from_visitor", "to_visitor"] {
            let series =
                format!(r#"runewarp_relay_visitor_bytes_total{{direction="{direction}"}}"#);
            assert_eq!(sample(&text, &series), Some(0.0), "{series}\n{text}");
        }
    }

    /// A managed Relay certificate controller over an empty store, so it is not serving.
    fn certificate_controller(
        roots: RootCertStore,
    ) -> io::Result<(
        crate::relay_certificate::RelayCertificateController,
        tempfile::TempDir,
    )> {
        struct UnusedRoute;
        impl crate::relay_certificate::ChallengeRouteObserver for UnusedRoute {
            fn observe(
                &self,
                _request: crate::relay_certificate::ChallengeRouteRequest,
            ) -> futures_util::future::BoxFuture<
                '_,
                io::Result<crate::relay_certificate::ConsumedChallengeRoute>,
            > {
                Box::pin(async { Err(io::Error::other("no ACME work runs in this test")) })
            }
        }
        let validation = crate::relay_certificate::CertificateValidation::new(
            relay_hostname("tunnel.example.test"),
            Arc::new(roots),
            Duration::from_secs(3_600),
            Duration::from_secs(60),
        )?;
        let client_config = crate::crypto::client_config_builder()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        let options = crate::relay_certificate::RelayAcmeOptions::new(
            validation,
            "https://acme.invalid/directory",
            Arc::new(client_config),
            Arc::new(UnusedRoute),
        )?;
        let store = tempfile::tempdir()?;
        let certificate = crate::relay_certificate::RelayCertificateController::new(
            store.path().to_path_buf(),
            Some("ops@example.test".to_owned()),
            options,
        )?;
        Ok((certificate, store))
    }

    /// A PEM key, leaf and CA chain for `hostname`, with roots trusting the CA.
    fn ca_signed_certificate(hostname: &str) -> io::Result<(Vec<u8>, RootCertStore)> {
        let ca_key = rcgen::KeyPair::generate().map_err(io::Error::other)?;
        let mut ca = rcgen::CertificateParams::new(Vec::new()).map_err(io::Error::other)?;
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_certificate = ca.self_signed(&ca_key).map_err(io::Error::other)?;
        let issuer = rcgen::Issuer::new(ca, ca_key);
        let leaf_key = rcgen::KeyPair::generate().map_err(io::Error::other)?;
        let leaf = rcgen::CertificateParams::new(vec![hostname.to_owned()])
            .map_err(io::Error::other)?
            .signed_by(&leaf_key, &issuer)
            .map_err(io::Error::other)?;
        let mut roots = RootCertStore::empty();
        roots
            .add(ca_certificate.der().clone())
            .map_err(io::Error::other)?;
        Ok((
            format!(
                "{}{}{}",
                leaf_key.serialize_pem(),
                leaf.pem(),
                ca_certificate.pem()
            )
            .into_bytes(),
            roots,
        ))
    }

    #[tokio::test]
    async fn drops_visitors_after_the_router_stops_accepting_work() -> io::Result<()> {
        let (intake, tunnel_connection) = configured_intake_with_active_tunnel_connection().await?;
        intake.tunnel_router.stop_accepting_new_work();
        assert_drop_without_opening_a_tunnel_stream(
            intake,
            build_client_hello("app.example.test")?,
            Some(tunnel_connection),
            VisitorRejectReason::Shutdown,
        )
        .await
    }

    #[tokio::test]
    async fn placed_visitor_counts_tls_bytes_in_both_directions_across_half_close() -> io::Result<()>
    {
        let (intake, tunnel_connection) = configured_intake_with_active_tunnel_connection().await?;
        let metrics = intake.tunnel_router.metrics();
        let listener = TcpListener::bind(localhost(0)).await?;
        let visitor_addr = listener.local_addr()?;
        let intake_task = spawn_intake_task(listener, intake);

        let client_hello = build_client_hello("app.example.test")?;
        let mut visitor = TcpStream::connect(visitor_addr).await?;
        visitor.write_all(&client_hello).await?;
        visitor.write_all(b"request").await?;
        // Half-close: the Visitor finishes sending but still reads the response.
        visitor.shutdown().await?;

        let (mut tunnel_send, mut tunnel_recv) =
            timeout(Duration::from_secs(1), tunnel_connection.accept_stream())
                .await
                .map_err(|_| timeout_error("intake should open a tunnel stream"))?
                .map_err(io::Error::other)?;
        crate::proxy_protocol::read_proxy_v2(&mut tunnel_recv)
            .await
            .map_err(io::Error::other)?;
        let forwarded = timeout(
            Duration::from_secs(1),
            read_to_end(&mut tunnel_recv, client_hello.len() + 8),
        )
        .await
        .map_err(|_| timeout_error("tunnel should receive the Visitor's bytes"))?
        .map_err(io::Error::other)?;
        assert_eq!(forwarded.len(), client_hello.len() + b"request".len());
        let text = metrics.render();
        assert_eq!(
            sample(&text, "runewarp_relay_visitors_placed_total"),
            Some(1.0)
        );
        assert_eq!(sample(&text, "runewarp_relay_visitors_active"), Some(1.0));

        tunnel_send
            .write_all(b"response-bytes")
            .await
            .map_err(io::Error::other)?;
        tunnel_send.shutdown().await.map_err(io::Error::other)?;
        let mut response = Vec::new();
        timeout(Duration::from_secs(1), visitor.read_to_end(&mut response))
            .await
            .map_err(|_| timeout_error("Visitor should read the response to FIN"))??;
        assert_eq!(response, b"response-bytes");
        intake_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;

        let text = eventually_metric(
            &metrics,
            r#"runewarp_relay_visitors_closed_total{outcome="ok"}"#,
            1.0,
        )
        .await?;
        // ClientHello plus forwarded TLS, without the Runewarp framing prefix.
        assert_eq!(
            sample(
                &text,
                r#"runewarp_relay_visitor_bytes_total{direction="from_visitor"}"#
            ),
            Some((client_hello.len() + b"request".len()) as f64)
        );
        assert_eq!(
            sample(
                &text,
                r#"runewarp_relay_visitor_bytes_total{direction="to_visitor"}"#
            ),
            Some(b"response-bytes".len() as f64)
        );
        assert_eq!(sample(&text, "runewarp_relay_visitors_active"), Some(0.0));
        assert_eq!(
            sample(&text, "runewarp_relay_visitor_duration_seconds_count"),
            Some(1.0)
        );
        assert_eq!(
            sample(
                &text,
                "runewarp_relay_visitor_stream_open_duration_seconds_count"
            ),
            Some(1.0)
        );
        Ok(())
    }

    #[tokio::test]
    async fn reset_tunnel_stream_closes_the_placed_visitor_with_an_error() -> io::Result<()> {
        let (intake, tunnel_connection) = configured_intake_with_active_tunnel_connection().await?;
        let metrics = intake.tunnel_router.metrics();
        let listener = TcpListener::bind(localhost(0)).await?;
        let visitor_addr = listener.local_addr()?;
        let intake_task = spawn_intake_task(listener, intake);
        let client_hello = build_client_hello("app.example.test")?;
        let mut visitor = TcpStream::connect(visitor_addr).await?;
        visitor.write_all(&client_hello).await?;

        let (tunnel_send, mut tunnel_recv) =
            timeout(Duration::from_secs(1), tunnel_connection.accept_stream())
                .await
                .map_err(|_| timeout_error("intake should open a tunnel stream"))?
                .map_err(io::Error::other)?;
        crate::proxy_protocol::read_proxy_v2(&mut tunnel_recv)
            .await
            .map_err(io::Error::other)?;
        eventually_metric(&metrics, "runewarp_relay_visitors_active", 1.0).await?;
        // Dropping both halves without FIN resets the stream in both directions.
        drop(tunnel_send);
        drop(tunnel_recv);
        visitor.shutdown().await?;
        let _ = timeout(Duration::from_secs(1), visitor.read(&mut [0_u8; 1])).await;
        intake_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;

        let text = eventually_metric(
            &metrics,
            r#"runewarp_relay_visitors_closed_total{outcome="error"}"#,
            1.0,
        )
        .await?;
        assert_eq!(sample(&text, "runewarp_relay_visitors_active"), Some(0.0));
        assert_eq!(
            sample(
                &text,
                r#"runewarp_relay_visitors_closed_total{outcome="ok"}"#
            ),
            Some(0.0)
        );
        Ok(())
    }

    #[tokio::test]
    async fn tunnel_reset_toward_the_visitor_releases_the_stream_while_the_visitor_stays_open()
    -> io::Result<()> {
        let placed = PlacedVisitorFixture::place().await?;
        // Dropping the Endpoint send half without FIN resets the direction toward the Visitor.
        drop(placed.tunnel_send);
        assert_placed_visitor_released(&placed.router, &placed.policy).await
    }

    #[tokio::test]
    async fn visitor_tcp_reset_releases_the_stream_while_the_tunnel_stays_open() -> io::Result<()> {
        let placed = PlacedVisitorFixture::place().await?;
        placed.visitor.set_zero_linger()?;
        drop(placed.visitor);
        assert_placed_visitor_released(&placed.router, &placed.policy).await
    }

    #[tokio::test]
    async fn tunnel_connection_loss_releases_the_stream_while_the_visitor_stays_open()
    -> io::Result<()> {
        let placed = PlacedVisitorFixture::place().await?;
        placed.endpoint.close().await;
        assert_placed_visitor_released(&placed.router, &placed.policy).await
    }

    #[tokio::test]
    async fn tunnel_connection_loss_after_tunnel_fin_releases_the_stream_while_the_visitor_stays_open()
    -> io::Result<()> {
        let mut placed = PlacedVisitorFixture::place().await?;
        placed.tunnel_send.shutdown().await?;
        let eof = timeout(Duration::from_secs(1), placed.visitor.read(&mut [0_u8; 1]))
            .await
            .map_err(|_| timeout_error("the Tunnel FIN should reach the Visitor"))??;
        assert_eq!(eof, 0);
        // Only the idle Visitor-to-Tunnel direction is left when the connection goes.
        placed.endpoint.close().await;
        assert_placed_visitor_released(&placed.router, &placed.policy).await
    }

    /// One Visitor placed on a Tunnel stream under a one-stream routed-stream limit. Each
    /// peer stays open and idle until a test acts on it.
    struct PlacedVisitorFixture {
        router: TunnelRouter,
        policy: RelayAdmissionPolicy,
        visitor: TcpStream,
        tunnel_send: EndpointWrite,
        _tunnel_recv: EndpointRead,
        endpoint: EndpointPeer,
    }

    impl PlacedVisitorFixture {
        async fn place() -> io::Result<Self> {
            let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits {
                max_active_routed_streams: 1,
                ..RelayAdmissionLimits::for_test()
            });
            let (intake, endpoint) =
                configured_intake_with_active_tunnel_connection_and_policy(policy.clone()).await?;
            let router = intake.tunnel_router.clone();
            let listener = TcpListener::bind(localhost(0)).await?;
            let visitor_addr = listener.local_addr()?;
            let intake_task = spawn_intake_task(listener, intake);
            let mut visitor = TcpStream::connect(visitor_addr).await?;
            let client_hello = build_client_hello("app.example.test")?;
            visitor.write_all(&client_hello).await?;
            let (tunnel_send, mut tunnel_recv) =
                timeout(Duration::from_secs(1), endpoint.accept_stream())
                    .await
                    .map_err(|_| timeout_error("intake should open a tunnel stream"))??;
            crate::proxy_protocol::read_proxy_v2(&mut tunnel_recv)
                .await
                .map_err(io::Error::other)?;
            let mut forwarded = vec![0_u8; client_hello.len()];
            timeout(
                Duration::from_secs(1),
                tunnel_recv.read_exact(&mut forwarded),
            )
            .await
            .map_err(|_| timeout_error("the Tunnel stream should receive the ClientHello"))??;
            intake_task
                .await
                .map_err(|error| join_error("intake task failed", error))??;
            assert_eq!(router.tracked_visitor_stream_count(), 1);
            assert!(policy.try_admit_active_routed_stream().is_err());
            Ok(Self {
                router,
                policy,
                visitor,
                tunnel_send,
                _tunnel_recv: tunnel_recv,
                endpoint,
            })
        }
    }

    /// The placed Visitor's lease and routed-stream permit come back promptly. Callers keep
    /// every peer they did not act on open until this returns.
    async fn assert_placed_visitor_released(
        router: &TunnelRouter,
        policy: &RelayAdmissionPolicy,
    ) -> io::Result<()> {
        timeout(Duration::from_secs(2), async {
            while router.tracked_visitor_stream_count() != 0
                || policy.try_admit_active_routed_stream().is_err()
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .map_err(|_| timeout_error("the placed Visitor should release its stream"))
    }

    #[tokio::test]
    async fn shutdown_closing_the_tunnel_cancels_the_placed_visitor() -> io::Result<()> {
        let (intake, tunnel_connection) = configured_intake_with_active_tunnel_connection().await?;
        let router = intake.tunnel_router.clone();
        let metrics = router.metrics();
        let listener = TcpListener::bind(localhost(0)).await?;
        let visitor_addr = listener.local_addr()?;
        let intake_task = spawn_intake_task(listener, intake);
        let mut visitor = TcpStream::connect(visitor_addr).await?;
        visitor
            .write_all(&build_client_hello("app.example.test")?)
            .await?;
        let (_send, mut recv) = timeout(Duration::from_secs(1), tunnel_connection.accept_stream())
            .await
            .map_err(|_| timeout_error("intake should open a tunnel stream"))?
            .map_err(io::Error::other)?;
        crate::proxy_protocol::read_proxy_v2(&mut recv)
            .await
            .map_err(io::Error::other)?;
        eventually_metric(&metrics, "runewarp_relay_visitors_active", 1.0).await?;
        router.close_all(b"graceful shutdown").await;
        // The closed Tunnel fails the response direction; finishing the request lets the
        // proxy return that error instead of waiting on the Visitor.
        let _ = timeout(Duration::from_secs(1), visitor.read(&mut [0_u8; 1])).await;
        let _ = visitor.shutdown().await;
        intake_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;
        let text = eventually_metric(
            &metrics,
            r#"runewarp_relay_visitors_closed_total{outcome="cancelled"}"#,
            1.0,
        )
        .await?;
        assert_eq!(
            sample(
                &text,
                r#"runewarp_relay_visitors_closed_total{outcome="error"}"#
            ),
            Some(0.0)
        );
        Ok(())
    }

    #[tokio::test]
    async fn strict_proxy_prefix_is_not_counted_as_visitor_bytes() -> io::Result<()> {
        let (intake, tunnel_connection) =
            configured_proxy_intake_with_active_tunnel_connection("127.0.0.0/8").await?;
        let metrics = intake.tunnel_router.metrics();
        let addresses = VisitorTcpAddresses {
            source: "203.0.113.9:54321".parse().unwrap(),
            destination: "198.51.100.10:443".parse().unwrap(),
        };
        let client_hello = build_client_hello("app.example.test")?;
        let mut ingress = addresses.encode_proxy_v2();
        ingress.extend_from_slice(&client_hello);
        let listener = TcpListener::bind(localhost(0)).await?;
        let visitor_addr = listener.local_addr()?;
        let intake_task = spawn_intake_task(listener, intake);
        let mut visitor = TcpStream::connect(visitor_addr).await?;
        visitor.write_all(&ingress).await?;
        visitor.shutdown().await?;
        let (mut send, mut recv) =
            timeout(Duration::from_secs(1), tunnel_connection.accept_stream())
                .await
                .map_err(|_| timeout_error("PROXY Visitor should reach the Tunnel"))?
                .map_err(io::Error::other)?;
        crate::proxy_protocol::read_proxy_v2(&mut recv)
            .await
            .map_err(io::Error::other)?;
        read_to_end(&mut recv, client_hello.len() + 1)
            .await
            .map_err(io::Error::other)?;
        send.shutdown().await.map_err(io::Error::other)?;
        intake_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;
        let text = eventually_metric(
            &metrics,
            r#"runewarp_relay_visitors_closed_total{outcome="ok"}"#,
            1.0,
        )
        .await?;
        assert_eq!(
            sample(
                &text,
                r#"runewarp_relay_visitor_bytes_total{direction="from_visitor"}"#
            ),
            Some(client_hello.len() as f64)
        );
        Ok(())
    }

    #[tokio::test]
    async fn revoked_visitor_closes_cancelled_and_keeps_bytes_already_forwarded() -> io::Result<()>
    {
        let endpoint_identity = generate_test_endpoint_identity()?;
        let router = TunnelRouter::configured_managed(
            &relay_hostname("tunnel.example.test"),
            &[RelayTunnelConfig {
                id: Some(crate::TunnelId::parse("tunnel-1").unwrap()),
                public_hostnames: vec![public_hostname("app.example.test").into()],
                authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?;
        let fixture = TunnelConnectionFixture::connect(&endpoint_identity).await?;
        router.register(fixture.relay_connection.clone()).await;
        let metrics = router.metrics();
        let intake = VisitorIntake::new(
            relay_hostname("tunnel.example.test"),
            router.clone(),
            None,
            test_admission_policy(),
        )?;
        let listener = TcpListener::bind(localhost(0)).await?;
        let visitor_addr = listener.local_addr()?;
        let intake_task = spawn_intake_task(listener, intake);
        let client_hello = build_client_hello("app.example.test")?;
        let mut visitor = TcpStream::connect(visitor_addr).await?;
        visitor.write_all(&client_hello).await?;

        let (mut tunnel_send, mut tunnel_recv) = timeout(
            Duration::from_secs(1),
            fixture.endpoint_connection.accept_stream(),
        )
        .await
        .map_err(|_| timeout_error("intake should open a tunnel stream"))?
        .map_err(io::Error::other)?;
        crate::proxy_protocol::read_proxy_v2(&mut tunnel_recv)
            .await
            .map_err(io::Error::other)?;
        let mut forwarded = vec![0_u8; client_hello.len()];
        tunnel_recv
            .read_exact(&mut forwarded)
            .await
            .map_err(io::Error::other)?;
        tunnel_send
            .write_all(b"partial")
            .await
            .map_err(io::Error::other)?;
        let mut partial = [0_u8; 7];
        timeout(Duration::from_secs(1), visitor.read_exact(&mut partial))
            .await
            .map_err(|_| timeout_error("Visitor should receive the partial response"))??;

        let dispatch = router
            .replace_authorization(
                &relay_hostname("tunnel.example.test"),
                &[(
                    RelayTunnelConfig {
                        id: Some(crate::TunnelId::parse("tunnel-1").unwrap()),
                        public_hostnames: vec![public_hostname("other.example.test").into()],
                        authorized_endpoint_identities: vec![
                            endpoint_identity.endpoint_identity.clone(),
                        ],
                        http_redirect: true,
                        visitor_networks: None,
                    },
                    None,
                )],
            )
            .await?;
        assert_eq!(dispatch.streams_reset, 1);
        intake_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;

        let text = eventually_metric(
            &metrics,
            r#"runewarp_relay_visitors_closed_total{outcome="cancelled"}"#,
            1.0,
        )
        .await?;
        assert_eq!(
            sample(
                &text,
                r#"runewarp_relay_visitor_bytes_total{direction="from_visitor"}"#
            ),
            Some(client_hello.len() as f64)
        );
        assert_eq!(
            sample(
                &text,
                r#"runewarp_relay_visitor_bytes_total{direction="to_visitor"}"#
            ),
            Some(7.0)
        );
        assert_eq!(sample(&text, "runewarp_relay_visitors_active"), Some(0.0));
        Ok(())
    }

    async fn configured_intake_with_active_tunnel_connection()
    -> io::Result<(VisitorIntake, EndpointPeer)> {
        configured_intake_with_active_tunnel_connection_and_policy(test_admission_policy()).await
    }

    async fn configured_intake_with_active_tunnel_connection_and_policy(
        policy: RelayAdmissionPolicy,
    ) -> io::Result<(VisitorIntake, EndpointPeer)> {
        let endpoint_identity = generate_test_endpoint_identity()?;
        let router = TunnelRouter::configured(
            &relay_hostname("Tunnel.Example.Test."),
            &[RelayTunnelConfig {
                id: None,
                public_hostnames: vec![public_hostname("App.Example.Test.").into()],
                authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?;
        let fixture = TunnelConnectionFixture::connect(&endpoint_identity).await?;
        router.register(fixture.relay_connection.clone()).await;
        let intake =
            VisitorIntake::new(relay_hostname("Tunnel.Example.Test."), router, None, policy)?;

        Ok((intake, fixture.endpoint_connection))
    }

    async fn configured_proxy_intake_with_active_tunnel_connection(
        trusted_network: &str,
    ) -> io::Result<(VisitorIntake, EndpointPeer)> {
        let endpoint_identity = generate_test_endpoint_identity()?;
        let router = TunnelRouter::configured(
            &relay_hostname("Tunnel.Example.Test."),
            &[RelayTunnelConfig {
                id: None,
                public_hostnames: vec![public_hostname("App.Example.Test.").into()],
                authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?;
        let fixture = TunnelConnectionFixture::connect(&endpoint_identity).await?;
        router.register(fixture.relay_connection.clone()).await;
        let intake = VisitorIntake::new_with_proxy(
            relay_hostname("Tunnel.Example.Test."),
            router,
            None,
            test_admission_policy(),
            Some(ProxyProtocolVersion::V2),
            vec![trusted_network.parse().unwrap()],
        )?;

        Ok((intake, fixture.endpoint_connection))
    }

    async fn assert_admitted_drop_without_opening_a_tunnel_stream(
        intake: VisitorIntake,
        visitor_bytes: Vec<u8>,
        tunnel_connection: EndpointPeer,
        expected: VisitorRejectReason,
    ) -> io::Result<()> {
        let metrics = intake.tunnel_router.metrics();
        let listener = TcpListener::bind(localhost(0)).await?;
        let visitor_addr = listener.local_addr()?;
        let intake_task = spawn_intake_task(listener, intake);

        let mut visitor = TcpStream::connect(visitor_addr).await?;
        visitor.write_all(&visitor_bytes).await?;
        visitor.shutdown().await?;

        match timeout(
            Duration::from_millis(100),
            tunnel_connection.accept_stream(),
        )
        .await
        {
            Err(_) | Ok(Err(_)) => {}
            Ok(Ok(_)) => panic!("intake unexpectedly opened a tunnel stream"),
        }
        let mut byte = [0_u8; 1];
        match visitor.read(&mut byte).await {
            Ok(0) => {}
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
            other => panic!("expected rejected connection, got {other:?}"),
        }
        intake_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;
        assert_only_rejection(&metrics, expected).await
    }

    /// The Visitor receives exactly the alert then EOF, and nothing reaches the Tunnel.
    async fn assert_alert_without_opening_a_tunnel_stream(
        intake: VisitorIntake,
        visitor_bytes: Vec<u8>,
        tunnel_connection: EndpointPeer,
    ) -> io::Result<()> {
        let metrics = intake.tunnel_router.metrics();
        let listener = TcpListener::bind(localhost(0)).await?;
        let visitor_addr = listener.local_addr()?;
        let intake_task = spawn_intake_task(listener, intake);

        let mut visitor = TcpStream::connect(visitor_addr).await?;
        visitor.write_all(&visitor_bytes).await?;
        visitor.shutdown().await?;

        let mut received = Vec::new();
        timeout(Duration::from_secs(1), visitor.read_to_end(&mut received))
            .await
            .map_err(|_| timeout_error("visitor should receive the alert then EOF"))??;
        assert_eq!(received, UNRECOGNIZED_NAME_ALERT);
        match timeout(
            Duration::from_millis(100),
            tunnel_connection.accept_stream(),
        )
        .await
        {
            Err(_) | Ok(Err(_)) => {}
            Ok(Ok(_)) => panic!("intake unexpectedly opened a tunnel stream"),
        }
        intake_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;
        assert_only_rejection(&metrics, VisitorRejectReason::UnauthorizedHostname).await?;
        assert_no_visitor_bytes(&metrics);
        Ok(())
    }

    async fn assert_drop_without_opening_a_tunnel_stream(
        intake: VisitorIntake,
        visitor_bytes: Vec<u8>,
        tunnel_connection: Option<EndpointPeer>,
        expected: VisitorRejectReason,
    ) -> io::Result<()> {
        let metrics = intake.tunnel_router.metrics();
        let listener = TcpListener::bind(localhost(0)).await?;
        let visitor_addr = listener.local_addr()?;
        let intake_task = spawn_intake_task(listener, intake);

        let mut visitor = TcpStream::connect(visitor_addr).await?;
        visitor.write_all(&visitor_bytes).await?;
        visitor.shutdown().await?;

        if let Some(tunnel_connection) = tunnel_connection {
            match timeout(
                Duration::from_millis(200),
                tunnel_connection.accept_stream(),
            )
            .await
            {
                Err(_) | Ok(Err(_)) => {}
                Ok(Ok(_)) => panic!("intake unexpectedly opened a tunnel stream"),
            }
        }

        let mut read_buffer = [0_u8; 1];
        let read = timeout(Duration::from_secs(1), visitor.read(&mut read_buffer))
            .await
            .map_err(|_| timeout_error("visitor should observe a dropped connection"))??;
        assert_eq!(read, 0);

        intake_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;
        assert_only_rejection(&metrics, expected).await
    }

    /// Wait until `series` reads `value`, or fail with the last scrape.
    async fn eventually_metric(
        metrics: &RelayMetrics,
        series: &str,
        value: f64,
    ) -> io::Result<String> {
        let mut text = metrics.render();
        for _ in 0..200 {
            if sample(&text, series) == Some(value) {
                return Ok(text);
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
            text = metrics.render();
        }
        panic!("{series} never reached {value}:\n{text}");
    }

    /// The single accepted Visitor was rejected for `expected` and nothing else.
    async fn assert_only_rejection(
        metrics: &RelayMetrics,
        expected: VisitorRejectReason,
    ) -> io::Result<()> {
        let series = format!(
            r#"runewarp_relay_visitors_rejected_total{{reason="{}"}}"#,
            expected.as_str()
        );
        let text = eventually_metric(metrics, &series, 1.0).await?;
        for reason in VisitorRejectReason::ALL {
            if *reason != expected {
                let other = format!(
                    r#"runewarp_relay_visitors_rejected_total{{reason="{}"}}"#,
                    reason.as_str()
                );
                assert_eq!(sample(&text, &other), Some(0.0), "{other}\n{text}");
            }
        }
        assert_eq!(
            sample(&text, "runewarp_relay_visitors_accepted_total"),
            Some(1.0)
        );
        assert_eq!(
            sample(&text, "runewarp_relay_visitors_placed_total"),
            Some(0.0)
        );
        Ok(())
    }

    /// Accept one Visitor that offers `acme-tls/1` for the Relay hostname, then stalls.
    async fn stalled_acme_challenge(
        listener: &TcpListener,
        intake: &VisitorIntake,
        shutdown: Option<crate::shutdown::OrderlyShutdown>,
    ) -> io::Result<TcpStream> {
        let mut config = crate::crypto::client_config_builder()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        config.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];
        let mut tls = ClientConnection::new(
            Arc::new(config),
            ServerName::try_from("tunnel.example.test").map_err(io::Error::other)?,
        )
        .map_err(io::Error::other)?;
        let mut hello = Vec::new();
        tls.write_tls(&mut hello)?;
        let mut visitor = TcpStream::connect(listener.local_addr()?).await?;
        let (visitor_stream, _) = listener.accept().await?;
        intake.accept(visitor_stream, shutdown);
        visitor.write_all(&hello).await?;
        Ok(visitor)
    }

    /// Wait until `count` challenge permits are free at once.
    async fn wait_for_acme_capacity(policy: &RelayAdmissionPolicy, count: usize) -> io::Result<()> {
        loop {
            let permits = (0..count)
                .map_while(|_| policy.try_admit_acme_challenge().ok())
                .collect::<Vec<_>>();
            if permits.len() == count {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn spawn_intake_task(
        listener: TcpListener,
        intake: VisitorIntake,
    ) -> JoinHandle<io::Result<()>> {
        tokio::spawn(async move {
            let (visitor_stream, _) =
                timeout(Duration::from_secs(1), listener.accept())
                    .await
                    .map_err(|_| timeout_error("intake should accept a visitor connection"))??;
            intake.accept(visitor_stream, None);
            Ok(())
        })
    }

    struct TunnelConnectionFixture {
        _relay_endpoint: Endpoint,
        _endpoint_quic: Endpoint,
        endpoint_connection: EndpointPeer,
        relay_connection: Arc<RelayTunnel>,
    }

    impl TunnelConnectionFixture {
        async fn connect(endpoint_identity: &GeneratedEndpointIdentity) -> io::Result<Self> {
            Self::connect_with_stream_budget(endpoint_identity, 1024).await
        }

        async fn connect_with_stream_budget(
            endpoint_identity: &GeneratedEndpointIdentity,
            stream_budget: u32,
        ) -> io::Result<Self> {
            let (certificate, private_key) = make_self_signed_cert("tunnel.example.test")?;
            let relay_endpoint = Endpoint::server(
                test_relay_tunnel_config(
                    vec![certificate.clone()],
                    private_key_from_der(&private_key),
                    std::slice::from_ref(&endpoint_identity.endpoint_identity),
                )
                .map_err(io::Error::other)?,
                localhost(0),
            )
            .map_err(io::Error::other)?;
            let relay_addr = relay_endpoint.local_addr()?;

            let mut endpoint_quic = Endpoint::client(localhost(0)).map_err(io::Error::other)?;
            let client_config = make_endpoint_tunnel_h3_config(
                root_store_with(&certificate)?,
                endpoint_certificate_chain(endpoint_identity)?,
                endpoint_private_key(endpoint_identity)?,
            )
            .map_err(io::Error::other)?;
            endpoint_quic.set_default_client_config(client_config);

            let accept_connection = async {
                let incoming = timeout(Duration::from_secs(1), relay_endpoint.accept())
                    .await
                    .map_err(|_| timeout_error("relay should accept a QUIC connection"))?
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::UnexpectedEof, "relay QUIC socket closed")
                    })?;
                timeout(Duration::from_secs(1), incoming)
                    .await
                    .map_err(|_| timeout_error("relay should finish the QUIC handshake"))?
                    .map_err(io::Error::other)
            };
            let connect_endpoint = async {
                let connect = endpoint_quic
                    .connect(relay_addr, "tunnel.example.test")
                    .map_err(io::Error::other)?;
                timeout(Duration::from_secs(1), connect)
                    .await
                    .map_err(|_| timeout_error("endpoint should finish the QUIC handshake"))?
                    .map_err(io::Error::other)
            };
            let (relay_connection, endpoint_connection) =
                tokio::try_join!(accept_connection, connect_endpoint)?;
            let (relay_connection, endpoint_connection) = establish_peers(
                relay_connection,
                endpoint_connection,
                stream_budget as usize,
            )
            .await?;

            Ok(Self {
                _relay_endpoint: relay_endpoint,
                _endpoint_quic: endpoint_quic,
                endpoint_connection,
                relay_connection,
            })
        }
    }

    fn generate_test_endpoint_identity() -> io::Result<GeneratedEndpointIdentity> {
        generate_endpoint_identity().map_err(io::Error::other)
    }

    fn build_client_hello(server_name: &str) -> io::Result<Vec<u8>> {
        build_client_hello_for_server_name(
            ServerName::try_from(server_name.to_owned()).map_err(io::Error::other)?,
        )
    }

    fn build_client_hello_for_server_name(server_name: ServerName<'static>) -> io::Result<Vec<u8>> {
        build_client_hello_with_alpn(server_name, Vec::new())
    }

    fn build_client_hello_with_alpn(
        server_name: ServerName<'static>,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> io::Result<Vec<u8>> {
        let trusted_cert =
            generate_simple_self_signed(vec!["localhost".to_owned()]).map_err(io::Error::other)?;
        let cert_der = CertificateDer::from(trusted_cert.cert);
        let mut roots = RootCertStore::empty();
        roots.add(cert_der).map_err(io::Error::other)?;

        let mut config = crate::crypto::client_config_builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = alpn_protocols;
        let mut connection =
            ClientConnection::new(Arc::new(config), server_name).map_err(io::Error::other)?;
        let mut bytes = Vec::new();
        connection.write_tls(&mut bytes)?;
        Ok(bytes)
    }

    fn invalid_sni_client_hello() -> io::Result<Vec<u8>> {
        let valid_hostname = b"app.example.test";
        let invalid_hostname = b"bad_example.test";
        let mut client_hello = build_client_hello("app.example.test")?;
        let offset = client_hello
            .windows(valid_hostname.len())
            .position(|window| window == valid_hostname)
            .ok_or_else(|| {
                io::Error::other("test client hello did not contain the expected SNI")
            })?;
        client_hello[offset..offset + valid_hostname.len()].copy_from_slice(invalid_hostname);
        Ok(client_hello)
    }

    fn oversized_client_hello() -> Vec<u8> {
        let mut oversized = vec![0x16, 0x03, 0x03, 0x40, 0x01];
        oversized.extend(std::iter::repeat_n(0_u8, CLIENT_HELLO_BUFFER_LIMIT));
        oversized
    }

    fn localhost(port: u16) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, port))
    }

    fn make_self_signed_cert(server_name: &str) -> io::Result<(CertificateDer<'static>, Vec<u8>)> {
        let certified_key =
            generate_simple_self_signed(vec![server_name.to_owned()]).map_err(io::Error::other)?;
        Ok((
            CertificateDer::from(certified_key.cert),
            certified_key.signing_key.serialize_der(),
        ))
    }

    fn private_key_from_der(der: &[u8]) -> PrivateKeyDer<'static> {
        PrivatePkcs8KeyDer::from(der.to_vec()).into()
    }

    fn endpoint_certificate_chain(
        endpoint_identity: &GeneratedEndpointIdentity,
    ) -> io::Result<Vec<CertificateDer<'static>>> {
        certificate_chain_from_pem(endpoint_identity.certificate_pem.as_bytes())
            .map_err(io::Error::other)
    }

    fn endpoint_private_key(
        endpoint_identity: &GeneratedEndpointIdentity,
    ) -> io::Result<PrivateKeyDer<'static>> {
        private_key_from_pem(endpoint_identity.private_key_pem.as_bytes()).map_err(|source| {
            match source {
                PemError::NoItemsFound => {
                    io::Error::new(io::ErrorKind::InvalidData, "missing endpoint private key")
                }
                other => io::Error::other(other),
            }
        })
    }

    fn root_store_with(certificate: &CertificateDer<'static>) -> io::Result<RootCertStore> {
        let mut roots = RootCertStore::empty();
        roots.add(certificate.clone()).map_err(io::Error::other)?;
        Ok(roots)
    }

    fn make_visitor_tls_config(
        server_name: &str,
    ) -> io::Result<(CertificateDer<'static>, Arc<rustls::ServerConfig>)> {
        let (certificate, private_key) = make_self_signed_cert(server_name)?;
        let mut config = crate::crypto::server_config_builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.clone()],
                private_key_from_der(&private_key),
            )
            .map_err(io::Error::other)?;
        config.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];
        Ok((certificate, Arc::new(config)))
    }

    fn make_client_tls_config(
        certificate: &CertificateDer<'static>,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> io::Result<Arc<rustls::ClientConfig>> {
        let mut config = crate::crypto::client_config_builder()
            .with_root_certificates(root_store_with(certificate)?)
            .with_no_client_auth();
        config.alpn_protocols = alpn_protocols;
        Ok(Arc::new(config))
    }

    fn timeout_error(message: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::TimedOut, message)
    }

    fn join_error(context: &'static str, error: tokio::task::JoinError) -> io::Error {
        io::Error::other(format!("{context}: {error}"))
    }

    async fn send_visitor_and_read_all(
        visitor_addr: SocketAddr,
        payload: &[u8],
    ) -> io::Result<Vec<u8>> {
        let mut visitor = TcpStream::connect(visitor_addr).await?;
        visitor.write_all(payload).await?;
        visitor.shutdown().await?;
        let mut received = Vec::new();
        timeout(Duration::from_secs(1), visitor.read_to_end(&mut received))
            .await
            .map_err(|_| timeout_error("visitor should finish receiving response"))??;
        Ok(received)
    }

    #[tokio::test]
    async fn visitor_networks_allows_matching_source_and_refuses_others_with_alert_and_untouched_credit()
    -> io::Result<()> {
        let endpoint_identity = generate_test_endpoint_identity()?;
        let router = TunnelRouter::configured(
            &relay_hostname("tunnel.example.test"),
            &[RelayTunnelConfig {
                id: None,
                public_hostnames: vec![public_hostname("app.example.test").into()],
                authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: Some(vec!["203.0.113.0/24".parse().unwrap()]),
            }],
        )?;
        // One 1-credit Tunnel shared by both Visitors proves refusal spends zero credit.
        let fixture =
            TunnelConnectionFixture::connect_with_stream_budget(&endpoint_identity, 1).await?;
        router.register(fixture.relay_connection.clone()).await;

        let metrics = router.metrics();
        let intake = VisitorIntake::new_with_proxy(
            relay_hostname("tunnel.example.test"),
            router,
            None,
            test_admission_policy(),
            Some(ProxyProtocolVersion::V2),
            vec!["127.0.0.1/32".parse().unwrap()],
        )?;
        let listener = TcpListener::bind(localhost(0)).await?;
        let visitor_addr = listener.local_addr()?;
        let intake_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = listener.accept().await?;
                intake.accept(stream, None);
            }
            Ok::<_, io::Error>(())
        });

        let with_proxy = |source: &str, hello: &[u8]| {
            let mut payload = VisitorTcpAddresses {
                source: format!("{source}:54321").parse().unwrap(),
                destination: "198.51.100.10:443".parse().unwrap(),
            }
            .encode_proxy_v2();
            payload.extend_from_slice(hello);
            payload
        };
        let hello = build_client_hello("app.example.test")?;

        // 1. Refused source gets alert + EOF and opens no Tunnel stream.
        let refused_bytes =
            send_visitor_and_read_all(visitor_addr, &with_proxy("198.51.100.7", &hello)).await?;
        assert_eq!(refused_bytes, UNRECOGNIZED_NAME_ALERT);
        assert_only_rejection(&metrics, VisitorRejectReason::SourceNotAllowed).await?;
        assert_no_visitor_bytes(&metrics);

        // 2. Allowed source immediately afterwards takes the same Tunnel's sole credit.
        let mut allowed_visitor = TcpStream::connect(visitor_addr).await?;
        allowed_visitor
            .write_all(&with_proxy("203.0.113.9", &hello))
            .await?;
        let (mut send, mut recv) = timeout(
            Duration::from_secs(1),
            fixture.endpoint_connection.accept_stream(),
        )
        .await
        .map_err(|_| timeout_error("allowed Visitor should receive the sole credit"))??;
        let framing = crate::tunnel_framing::read_tunnel_stream(&mut recv).await?;
        assert_eq!(
            framing.addresses.source.ip(),
            "203.0.113.9".parse::<std::net::IpAddr>().unwrap()
        );
        send.shutdown().await?;
        drop(allowed_visitor);
        intake_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;
        Ok(())
    }

    #[tokio::test]
    async fn visitor_networks_refusal_bytes_match_offline_tunnel_and_unknown_hostname()
    -> io::Result<()> {
        // Offline Tunnel (no Endpoint connected) with visitor_networks refusing 127.0.0.1.
        let endpoint_identity = generate_test_endpoint_identity()?;
        let offline_router = TunnelRouter::configured(
            &relay_hostname("tunnel.example.test"),
            &[RelayTunnelConfig {
                id: None,
                public_hostnames: vec![public_hostname("app.example.test").into()],
                authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: Some(vec![]),
            }],
        )?;
        let offline_metrics = offline_router.metrics();
        let offline_intake = VisitorIntake::new(
            relay_hostname("tunnel.example.test"),
            offline_router,
            None,
            test_admission_policy(),
        )?;
        let listener = TcpListener::bind(localhost(0)).await?;
        let addr = listener.local_addr()?;
        let task = spawn_intake_task(listener, offline_intake);
        let offline_refused =
            send_visitor_and_read_all(addr, &build_client_hello("app.example.test")?).await?;
        task.await
            .map_err(|error| join_error("intake task failed", error))??;
        assert_only_rejection(&offline_metrics, VisitorRejectReason::SourceNotAllowed).await?;

        // Unknown hostname on an online Tunnel.
        let (online_intake, _peer) = configured_intake_with_active_tunnel_connection().await?;
        let listener = TcpListener::bind(localhost(0)).await?;
        let addr = listener.local_addr()?;
        let task = spawn_intake_task(listener, online_intake);
        let unknown_bytes =
            send_visitor_and_read_all(addr, &build_client_hello("unknown.example.test")?).await?;
        task.await
            .map_err(|error| join_error("intake task failed", error))??;

        assert_eq!(offline_refused, UNRECOGNIZED_NAME_ALERT);
        assert_eq!(offline_refused, unknown_bytes);
        Ok(())
    }

    #[tokio::test]
    async fn visitor_networks_uses_strict_proxy_v2_source_over_socket_peer_both_ways()
    -> io::Result<()> {
        let proxy_header = |source: &str| {
            VisitorTcpAddresses {
                source: format!("{source}:54321").parse().unwrap(),
                destination: "198.51.100.10:443".parse().unwrap(),
            }
            .encode_proxy_v2()
        };

        // Case 1: Socket peer is 127.0.0.1 (NOT in visitor_networks), PROXY source is 203.0.113.9 (IN visitor_networks) -> ALLOWED.
        let id_allow = generate_test_endpoint_identity()?;
        let router_allow = TunnelRouter::configured(
            &relay_hostname("tunnel.example.test"),
            &[RelayTunnelConfig {
                id: None,
                public_hostnames: vec![public_hostname("app.example.test").into()],
                authorized_endpoint_identities: vec![id_allow.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: Some(vec!["203.0.113.0/24".parse().unwrap()]),
            }],
        )?;
        let fixture_allow = TunnelConnectionFixture::connect(&id_allow).await?;
        router_allow
            .register(fixture_allow.relay_connection.clone())
            .await;
        let intake_allow = VisitorIntake::new_with_proxy(
            relay_hostname("tunnel.example.test"),
            router_allow,
            None,
            test_admission_policy(),
            Some(ProxyProtocolVersion::V2),
            vec!["127.0.0.1/32".parse().unwrap()],
        )?;
        let listener = TcpListener::bind(localhost(0)).await?;
        let addr = listener.local_addr()?;
        let task = spawn_intake_task(listener, intake_allow);
        let mut payload = proxy_header("203.0.113.9");
        payload.extend_from_slice(&build_client_hello("app.example.test")?);
        let mut visitor = TcpStream::connect(addr).await?;
        visitor.write_all(&payload).await?;
        let (mut send, mut recv) = timeout(
            Duration::from_secs(1),
            fixture_allow.endpoint_connection.accept_stream(),
        )
        .await
        .map_err(|_| timeout_error("PROXY source in allowlist should be placed"))??;
        let _ = crate::tunnel_framing::read_tunnel_stream(&mut recv).await?;
        send.shutdown().await?;
        drop(visitor);
        task.await
            .map_err(|error| join_error("intake task failed", error))??;

        // Case 2: Socket peer is 127.0.0.1 (IN visitor_networks), PROXY source is 198.51.100.7 (NOT in visitor_networks) -> REFUSED.
        let id_deny = generate_test_endpoint_identity()?;
        let router_deny = TunnelRouter::configured(
            &relay_hostname("tunnel.example.test"),
            &[RelayTunnelConfig {
                id: None,
                public_hostnames: vec![public_hostname("app.example.test").into()],
                authorized_endpoint_identities: vec![id_deny.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: Some(vec!["127.0.0.0/8".parse().unwrap()]),
            }],
        )?;
        let metrics_deny = router_deny.metrics();
        let fixture_deny = TunnelConnectionFixture::connect(&id_deny).await?;
        router_deny
            .register(fixture_deny.relay_connection.clone())
            .await;
        let intake_deny = VisitorIntake::new_with_proxy(
            relay_hostname("tunnel.example.test"),
            router_deny,
            None,
            test_admission_policy(),
            Some(ProxyProtocolVersion::V2),
            vec!["127.0.0.1/32".parse().unwrap()],
        )?;
        let listener = TcpListener::bind(localhost(0)).await?;
        let addr = listener.local_addr()?;
        let task = spawn_intake_task(listener, intake_deny);
        let mut payload = proxy_header("198.51.100.7");
        payload.extend_from_slice(&build_client_hello("app.example.test")?);
        let received = send_visitor_and_read_all(addr, &payload).await?;
        assert_eq!(received, UNRECOGNIZED_NAME_ALERT);
        assert!(
            timeout(
                Duration::from_millis(100),
                fixture_deny.endpoint_connection.accept_stream()
            )
            .await
            .is_err()
        );
        task.await
            .map_err(|error| join_error("intake task failed", error))??;
        assert_only_rejection(&metrics_deny, VisitorRejectReason::SourceNotAllowed).await
    }

    #[tokio::test]
    async fn visitor_networks_uses_winning_exact_or_wildcard_route_both_ways() -> io::Result<()> {
        let id_wild = generate_test_endpoint_identity()?;
        let id_exact = generate_test_endpoint_identity()?;

        // Case 1: Refused exact hostname under an allowed wildcard -> REFUSED.
        let router = TunnelRouter::configured(
            &relay_hostname("tunnel.example.test"),
            &[
                RelayTunnelConfig {
                    id: None,
                    public_hostnames: vec![
                        crate::PublicHostnamePattern::try_from("*.preview.example.test").unwrap(),
                    ],
                    authorized_endpoint_identities: vec![id_wild.endpoint_identity.clone()],
                    http_redirect: true,
                    visitor_networks: Some(vec!["127.0.0.0/8".parse().unwrap()]),
                },
                RelayTunnelConfig {
                    id: None,
                    public_hostnames: vec![public_hostname("admin.preview.example.test").into()],
                    authorized_endpoint_identities: vec![id_exact.endpoint_identity.clone()],
                    http_redirect: true,
                    visitor_networks: Some(vec!["203.0.113.0/24".parse().unwrap()]),
                },
            ],
        )?;
        let metrics = router.metrics();
        let wild_fixture = TunnelConnectionFixture::connect(&id_wild).await?;
        let exact_fixture = TunnelConnectionFixture::connect(&id_exact).await?;
        router.register(wild_fixture.relay_connection.clone()).await;
        router
            .register(exact_fixture.relay_connection.clone())
            .await;

        let intake = VisitorIntake::new(
            relay_hostname("tunnel.example.test"),
            router,
            None,
            test_admission_policy(),
        )?;
        let listener = TcpListener::bind(localhost(0)).await?;
        let addr = listener.local_addr()?;
        let task = spawn_intake_task(listener, intake);
        let received =
            send_visitor_and_read_all(addr, &build_client_hello("admin.preview.example.test")?)
                .await?;
        assert_eq!(received, UNRECOGNIZED_NAME_ALERT);
        assert!(
            timeout(
                Duration::from_millis(100),
                wild_fixture.endpoint_connection.accept_stream()
            )
            .await
            .is_err()
        );
        task.await
            .map_err(|error| join_error("intake task failed", error))??;
        assert_only_rejection(&metrics, VisitorRejectReason::SourceNotAllowed).await?;

        // Case 2: Allowed exact hostname under a refused wildcard -> ALLOWED.
        let id_wild2 = generate_test_endpoint_identity()?;
        let id_exact2 = generate_test_endpoint_identity()?;
        let router2 = TunnelRouter::configured(
            &relay_hostname("tunnel.example.test"),
            &[
                RelayTunnelConfig {
                    id: None,
                    public_hostnames: vec![
                        crate::PublicHostnamePattern::try_from("*.preview.example.test").unwrap(),
                    ],
                    authorized_endpoint_identities: vec![id_wild2.endpoint_identity.clone()],
                    http_redirect: true,
                    visitor_networks: Some(vec!["203.0.113.0/24".parse().unwrap()]),
                },
                RelayTunnelConfig {
                    id: None,
                    public_hostnames: vec![public_hostname("open.preview.example.test").into()],
                    authorized_endpoint_identities: vec![id_exact2.endpoint_identity.clone()],
                    http_redirect: true,
                    visitor_networks: Some(vec!["127.0.0.0/8".parse().unwrap()]),
                },
            ],
        )?;
        let exact_fixture2 = TunnelConnectionFixture::connect(&id_exact2).await?;
        router2
            .register(exact_fixture2.relay_connection.clone())
            .await;
        let intake2 = VisitorIntake::new(
            relay_hostname("tunnel.example.test"),
            router2,
            None,
            test_admission_policy(),
        )?;
        let listener = TcpListener::bind(localhost(0)).await?;
        let addr = listener.local_addr()?;
        let task = spawn_intake_task(listener, intake2);
        let mut visitor = TcpStream::connect(addr).await?;
        visitor
            .write_all(&build_client_hello("open.preview.example.test")?)
            .await?;
        let (mut send, mut recv) = timeout(
            Duration::from_secs(1),
            exact_fixture2.endpoint_connection.accept_stream(),
        )
        .await
        .map_err(|_| {
            timeout_error("allowed exact hostname under refused wildcard should pass")
        })??;
        let _ = crate::tunnel_framing::read_tunnel_stream(&mut recv).await?;
        send.shutdown().await?;
        drop(visitor);
        task.await
            .map_err(|error| join_error("intake task failed", error))??;
        Ok(())
    }

    #[tokio::test]
    async fn visitor_networks_does_not_exempt_acme_tls_alpn_on_public_hostnames() -> io::Result<()>
    {
        let id = generate_test_endpoint_identity()?;
        let router = TunnelRouter::configured(
            &relay_hostname("tunnel.example.test"),
            &[RelayTunnelConfig {
                id: None,
                public_hostnames: vec![public_hostname("app.example.test").into()],
                authorized_endpoint_identities: vec![id.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: Some(vec!["203.0.113.0/24".parse().unwrap()]),
            }],
        )?;
        let metrics = router.metrics();
        let fixture = TunnelConnectionFixture::connect(&id).await?;
        router.register(fixture.relay_connection.clone()).await;
        let intake = VisitorIntake::new(
            relay_hostname("tunnel.example.test"),
            router,
            None,
            test_admission_policy(),
        )?;
        let listener = TcpListener::bind(localhost(0)).await?;
        let addr = listener.local_addr()?;
        let task = spawn_intake_task(listener, intake);

        let hello = build_client_hello_with_alpn(
            ServerName::try_from("app.example.test").unwrap(),
            vec![ACME_TLS_ALPN.to_vec()],
        )?;
        let received = send_visitor_and_read_all(addr, &hello).await?;
        assert_eq!(received, UNRECOGNIZED_NAME_ALERT);
        assert!(
            timeout(
                Duration::from_millis(100),
                fixture.endpoint_connection.accept_stream()
            )
            .await
            .is_err()
        );
        task.await
            .map_err(|error| join_error("intake task failed", error))??;
        assert_only_rejection(&metrics, VisitorRejectReason::SourceNotAllowed).await
    }

    #[tokio::test]
    async fn visitor_networks_refusal_records_trace_outcome_unset_status_and_safe_debug_log()
    -> io::Result<()> {
        if !crate::trace_export::test_support::isolated(
            module_path!(),
            "visitor_networks_refusal_records_trace_outcome_unset_status_and_safe_debug_log",
        ) {
            return Ok(());
        }
        let captured = crate::trace_export::test_support::CapturedSpans::new(1.0);
        let logs = crate::runtime_log::test_support::JsonLogs::install(captured.provider());

        let id = generate_test_endpoint_identity()?;
        let router = TunnelRouter::configured_managed(
            &relay_hostname("tunnel.example.test"),
            &[RelayTunnelConfig {
                id: Some(crate::TunnelId::parse("tun-secret-id").unwrap()),
                public_hostnames: vec![public_hostname("app.example.test").into()],
                authorized_endpoint_identities: vec![id.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: Some(vec!["203.0.113.0/24".parse().unwrap()]),
            }],
        )?;
        let intake = VisitorIntake::new(
            relay_hostname("tunnel.example.test"),
            router,
            None,
            test_admission_policy(),
        )?;
        let listener = TcpListener::bind(localhost(0)).await?;
        let addr = listener.local_addr()?;
        let task = spawn_intake_task(listener, intake);

        let received =
            send_visitor_and_read_all(addr, &build_client_hello("app.example.test")?).await?;
        assert_eq!(received, UNRECOGNIZED_NAME_ALERT);
        task.await
            .map_err(|error| join_error("intake task failed", error))??;

        let root = captured.span("visitor").expect("visitor span");
        assert_eq!(
            crate::trace_export::test_support::attribute(&root, crate::trace_export::OUTCOME)
                .as_deref(),
            Some("rejected")
        );
        assert_eq!(root.status, opentelemetry::trace::Status::Unset);

        let lines = logs.containing("relay route rejected");
        assert_eq!(
            lines.len(),
            1,
            "expected one debug route line: {:?}",
            logs.lines()
        );
        let line = lines[0].to_string();
        assert_eq!(lines[0]["level"].as_str(), Some("DEBUG"), "{line}");
        assert!(line.contains("app.example.test"), "{line}");
        assert!(line.contains("source-not-allowed"), "{line}");
        assert!(
            !line.contains("127.0.0.1"),
            "must not log Visitor IP: {line}"
        );
        assert!(
            !line.contains("tun-secret-id"),
            "must not log Tunnel ID: {line}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn visitor_networks_live_narrowing_resets_only_removed_streams_on_the_wire()
    -> io::Result<()> {
        let id_a = generate_test_endpoint_identity()?;
        let id_b = generate_test_endpoint_identity()?;
        let router = TunnelRouter::configured_managed(
            &relay_hostname("tunnel.example.test"),
            &[
                RelayTunnelConfig {
                    id: Some(crate::TunnelId::parse("tunnel-a").unwrap()),
                    public_hostnames: vec![public_hostname("a.example.test").into()],
                    authorized_endpoint_identities: vec![id_a.endpoint_identity.clone()],
                    http_redirect: true,
                    visitor_networks: None,
                },
                RelayTunnelConfig {
                    id: Some(crate::TunnelId::parse("tunnel-b").unwrap()),
                    public_hostnames: vec![public_hostname("b.example.test").into()],
                    authorized_endpoint_identities: vec![id_b.endpoint_identity.clone()],
                    http_redirect: true,
                    visitor_networks: Some(vec!["192.0.2.0/24".parse().unwrap()]),
                },
            ],
        )?;
        let fixture_a = TunnelConnectionFixture::connect(&id_a).await?;
        let fixture_b = TunnelConnectionFixture::connect(&id_b).await?;
        router.register(fixture_a.relay_connection.clone()).await;
        router.register(fixture_b.relay_connection.clone()).await;

        let intake = VisitorIntake::new_with_proxy(
            relay_hostname("tunnel.example.test"),
            router.clone(),
            None,
            test_admission_policy(),
            Some(ProxyProtocolVersion::V2),
            vec!["127.0.0.1/32".parse().unwrap()],
        )?;
        let listener = TcpListener::bind(localhost(0)).await?;
        let addr = listener.local_addr()?;
        let accept_task = tokio::spawn(async move {
            for _ in 0..3 {
                let (stream, _) = listener.accept().await?;
                intake.accept(stream, None);
            }
            Ok::<_, io::Error>(())
        });

        let connect_placed = |hostname: &'static str, source: &'static str| async move {
            let mut payload = VisitorTcpAddresses {
                source: format!("{source}:54321").parse().unwrap(),
                destination: "198.51.100.10:443".parse().unwrap(),
            }
            .encode_proxy_v2();
            payload.extend_from_slice(&build_client_hello(hostname)?);
            let mut visitor = TcpStream::connect(addr).await?;
            visitor.write_all(&payload).await?;
            Ok::<_, io::Error>(visitor)
        };

        // Open 3 live placed Visitor streams across two Tunnels.
        let mut a_kept_visitor = connect_placed("a.example.test", "203.0.113.10").await?;
        let (mut a_kept_send, mut a_kept_recv) = timeout(
            Duration::from_secs(1),
            fixture_a.endpoint_connection.accept_stream(),
        )
        .await
        .map_err(|_| timeout_error("a_kept stream"))??;
        let _ = crate::tunnel_framing::read_tunnel_stream(&mut a_kept_recv).await?;

        let mut a_removed_visitor = connect_placed("a.example.test", "198.51.100.10").await?;
        let (_a_removed_send, mut a_removed_recv) = timeout(
            Duration::from_secs(1),
            fixture_a.endpoint_connection.accept_stream(),
        )
        .await
        .map_err(|_| timeout_error("a_removed stream"))??;
        let _ = crate::tunnel_framing::read_tunnel_stream(&mut a_removed_recv).await?;

        let mut b_kept_visitor = connect_placed("b.example.test", "192.0.2.20").await?;
        let (mut b_kept_send, mut b_kept_recv) = timeout(
            Duration::from_secs(1),
            fixture_b.endpoint_connection.accept_stream(),
        )
        .await
        .map_err(|_| timeout_error("b_kept stream"))??;
        let _ = crate::tunnel_framing::read_tunnel_stream(&mut b_kept_recv).await?;

        accept_task
            .await
            .map_err(|error| join_error("accept task failed", error))??;

        // Publish a reordered narrowing snapshot with distinct CIDRs per Tunnel.
        let dispatch = router
            .replace_authorization(
                &relay_hostname("tunnel.example.test"),
                &[
                    (
                        RelayTunnelConfig {
                            id: Some(crate::TunnelId::parse("tunnel-b").unwrap()),
                            public_hostnames: vec![public_hostname("b.example.test").into()],
                            authorized_endpoint_identities: vec![id_b.endpoint_identity.clone()],
                            http_redirect: true,
                            visitor_networks: Some(vec!["192.0.2.0/24".parse().unwrap()]),
                        },
                        None,
                    ),
                    (
                        RelayTunnelConfig {
                            id: Some(crate::TunnelId::parse("tunnel-a").unwrap()),
                            public_hostnames: vec![public_hostname("a.example.test").into()],
                            authorized_endpoint_identities: vec![id_a.endpoint_identity.clone()],
                            http_redirect: true,
                            visitor_networks: Some(vec!["203.0.113.0/24".parse().unwrap()]),
                        },
                        None,
                    ),
                ],
            )
            .await?;
        assert_eq!(dispatch.connections_closed, 0);
        assert_eq!(dispatch.streams_reset, 1);

        // The removed Visitor's TCP connection closes on the wire.
        let mut buf = [0_u8; 8];
        let closed = timeout(Duration::from_secs(1), a_removed_visitor.read(&mut buf))
            .await
            .map_err(|_| timeout_error("removed stream should close on wire"))?;
        assert!(
            matches!(closed, Ok(0)) || closed.is_err(),
            "expected removed stream to close, got {closed:?}"
        );

        // Both surviving streams still exchange bytes end-to-end.
        a_kept_send.write_all(b"still-a").await?;
        let mut reply_a = [0_u8; 7];
        timeout(
            Duration::from_secs(1),
            a_kept_visitor.read_exact(&mut reply_a),
        )
        .await
        .map_err(|_| timeout_error("a_kept should still receive bytes"))??;
        assert_eq!(&reply_a, b"still-a");

        b_kept_send.write_all(b"still-b").await?;
        let mut reply_b = [0_u8; 7];
        timeout(
            Duration::from_secs(1),
            b_kept_visitor.read_exact(&mut reply_b),
        )
        .await
        .map_err(|_| timeout_error("b_kept should still receive bytes"))??;
        assert_eq!(&reply_b, b"still-b");
        Ok(())
    }

    #[tokio::test]
    async fn hostname_withdrawal_cancels_queued_open_tunnel_stream_and_awaits_release()
    -> io::Result<()> {
        let endpoint_identity = generate_test_endpoint_identity()?;
        let router = TunnelRouter::configured_managed(
            &relay_hostname("Tunnel.Example.Test."),
            &[RelayTunnelConfig {
                id: Some(crate::TunnelId::parse("tunnel-1").unwrap()),
                public_hostnames: vec![public_hostname("app.example.test").into()],
                authorized_endpoint_identities: vec![endpoint_identity.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            }],
        )?;
        let fixture =
            TunnelConnectionFixture::connect_with_stream_budget(&endpoint_identity, 1).await?;
        router.register(fixture.relay_connection.clone()).await;
        let policy = RelayAdmissionPolicy::new(RelayAdmissionLimits {
            stream_open_timeout: Duration::from_secs(30),
            max_pending_stream_opens: 1,
            ..RelayAdmissionLimits::for_test()
        });
        let intake = VisitorIntake::new(
            relay_hostname("Tunnel.Example.Test."),
            router.clone(),
            None,
            policy.clone(),
        )?;

        // Hold the sole Visitor credit so the next Visitor queues inside open_tunnel_stream.
        let (_held_send, _held_recv) = timeout(
            Duration::from_secs(1),
            fixture.relay_connection.open_stream(),
        )
        .await
        .map_err(|_| timeout_error("first stream open should succeed"))?
        .map_err(io::Error::other)?;

        let listener = TcpListener::bind(localhost(0)).await?;
        let visitor_addr = listener.local_addr()?;
        let intake_task = spawn_intake_task(listener, intake);

        let mut visitor = TcpStream::connect(visitor_addr).await?;
        visitor
            .write_all(&build_client_hello("app.example.test")?)
            .await?;

        timeout(Duration::from_secs(2), async {
            while policy.try_admit_pending_stream_open().is_ok() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .map_err(|_| timeout_error("Visitor should enter queued open_tunnel_stream"))?;

        timeout(
            Duration::from_secs(2),
            router.replace_authorization(&relay_hostname("Tunnel.Example.Test."), &[]),
        )
        .await
        .map_err(|_| timeout_error("withdrawal must cancel queued open_tunnel_stream"))??;

        assert!(
            policy.try_admit_pending_stream_open().is_ok(),
            "pending-open permit must already be released when withdrawal returns"
        );

        let mut byte = [0_u8; 1];
        let dropped = timeout(Duration::from_secs(1), visitor.read(&mut byte))
            .await
            .map_err(|_| timeout_error("withdrawn queued Visitor socket must close"))?;
        assert!(
            matches!(dropped, Ok(0))
                || matches!(
                    dropped,
                    Err(ref error) if error.kind() == io::ErrorKind::ConnectionReset
                ),
            "expected silent close on queued Visitor withdrawal, got {dropped:?}"
        );

        intake_task
            .await
            .map_err(|error| join_error("intake task failed", error))??;
        Ok(())
    }
}
