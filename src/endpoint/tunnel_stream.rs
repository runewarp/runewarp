use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use crate::tunnel::EndpointTunnelStream;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, copy_bidirectional};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tracing::Instrument as _;

#[cfg(test)]
use super::ServicesSnapshot;
use super::service::VisitorRoute;
#[cfg(test)]
use crate::ServiceConfig;
use crate::acme::ACME_TLS_ALPN;
use crate::client_hello::ParsedClientHello;
#[cfg(test)]
use crate::endpoint::TerminationTlsConfigs;
use crate::endpoint::{EndpointStreamLimits, LiveServices};
use crate::metrics::{
    BackendDirection, CountedIo, EndpointMetrics, EndpointVisitor, EndpointVisitorRejectReason,
};
use crate::proxy::TcpByteCounters;
use crate::runtime_log;
use crate::runtime_log::{AcmeEvent, AcmeRole, EndpointRouteOutcome};
use crate::tls_alert::{UNRECOGNIZED_NAME_ALERT_LIMIT, send_unrecognized_name_alert};
use crate::trace_export::TracedStage;
use crate::tunnel_framing::read_tunnel_stream;
use crate::{PublicHostname, proxy::proxy_tcp_over_tunnel};

/// Start the `endpoint.visitor` span. It ends when the backend TCP connection is established or
/// the stream is rejected, not at stream close.
pub(crate) fn endpoint_visitor_span() -> TracedStage {
    TracedStage::new(tracing::info_span!(
        target: crate::trace_export::TARGET,
        parent: None,
        "endpoint.visitor",
        runewarp.outcome = tracing::field::Empty,
    ))
}

#[derive(Clone)]
pub(crate) struct TunnelConnectionStreamHandler {
    services: LiveServices,
    stream_limits: EndpointStreamLimits,
    metrics: EndpointMetrics,
}

impl TunnelConnectionStreamHandler {
    pub(crate) fn new(services: LiveServices, stream_limits: EndpointStreamLimits) -> Self {
        Self {
            services,
            stream_limits,
            // Detached until an Endpoint instance attaches its own series.
            metrics: EndpointMetrics::new(false),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_services(
        services: Vec<ServiceConfig>,
        termination_tls_configs: TerminationTlsConfigs,
        stream_limits: EndpointStreamLimits,
    ) -> Self {
        Self::new(
            LiveServices::new(ServicesSnapshot::new(services, termination_tls_configs)),
            stream_limits,
        )
    }

    pub(crate) fn with_metrics(mut self, metrics: EndpointMetrics) -> Self {
        self.metrics = metrics;
        self
    }

    #[cfg(test)]
    pub(crate) async fn handle(&self, stream: EndpointTunnelStream) -> io::Result<()> {
        self.clone()
            .handle_traced(stream, endpoint_visitor_span(), std::future::pending())
            .await
    }

    /// Handle a stream whose `endpoint.visitor` span started when the stream was accepted.
    /// `connection_closed` resolves when the stream's Tunnel connection ends.
    pub(crate) fn handle_traced(
        self,
        stream: EndpointTunnelStream,
        trace: TracedStage,
        connection_closed: impl Future<Output = ()> + Send,
    ) -> impl Future<Output = io::Result<()>> + Send {
        // Pin permission synchronously, before the spawned task can wait in the scheduler.
        let mut services = self.services.load_for_visitor();
        async move {
            // Lines logged until the span ends carry its trace IDs. The work after it runs outside
            // it, so the span still ends at backend connect or rejection.
            let span = trace.span().clone();
            match self
                .connect_visitor(stream, trace, &mut services)
                .instrument(span)
                .await?
            {
                Some(connected) => connected.run(&self, connection_closed).await,
                None => Ok(()),
            }
        }
    }

    /// Run a stream until its `endpoint.visitor` span ends. Returns the work left after it, or
    /// `None` for a rejection that is not an error.
    async fn connect_visitor<'a>(
        &'a self,
        mut stream: EndpointTunnelStream,
        trace: TracedStage,
        services: &'a mut super::service::VisitorServices,
    ) -> io::Result<Option<AfterEndpointVisitorSpan<'a>>> {
        let visitor = self.metrics.visitor_handled();
        let intake = tokio::time::timeout(self.stream_limits.client_hello_timeout, async {
            let decoded = read_tunnel_stream(&mut stream).await?;
            Ok::<_, io::Error>((decoded.addresses, decoded.client_hello))
        })
        .await;
        #[cfg(test)]
        match &intake {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => crate::burst_diagnostic::record_undecoded(
                crate::burst_diagnostic::Failure::of(error),
            ),
            Err(_) => {
                crate::burst_diagnostic::record_undecoded(crate::burst_diagnostic::Failure::kind(
                    crate::burst_diagnostic::FailureKind::TimedOut,
                ))
            }
        }
        let (addresses, parsed_client_hello) = match intake {
            Ok(Ok(intake)) => intake,
            Err(_) => {
                let error = format!(
                    "Tunnel stream intake did not complete within {:?}",
                    self.stream_limits.client_hello_timeout
                );
                runtime_log::warning("endpoint", &format!("rejected stream: {error}"));
                drop(stream);
                visitor.reject(EndpointVisitorRejectReason::IntakeTimeout);
                trace.finish("rejected");
                return Err(io::Error::new(io::ErrorKind::TimedOut, error));
            }
            Ok(Err(error)) => {
                runtime_log::warning("endpoint", &format!("rejected stream: {error}"));
                drop(stream);
                visitor.reject(EndpointVisitorRejectReason::ParseFailed);
                trace.finish("rejected");
                return Err(error);
            }
        };
        #[cfg(test)]
        crate::burst_diagnostic::record(
            addresses.source.port(),
            crate::burst_diagnostic::Step::EndpointHandoff,
            crate::burst_diagnostic::Outcome::Ok,
        );
        #[cfg(feature = "latency-probes")]
        crate::latency_probes::record(
            addresses.source.port(),
            crate::latency_probes::Stage::EndpointReadDone,
        );
        let public_hostname = parsed_client_hello.public_hostname().clone();
        let Some(route) = self.services.resolve(services, &public_hostname) else {
            runtime_log::endpoint_route(
                public_hostname.as_str(),
                EndpointRouteOutcome::RejectedNoMatchingService,
            );
            visitor.reject(EndpointVisitorRejectReason::NoService);
            trace.finish("rejected");
            // Counted and the span ended first, so a slow alert write cannot reclassify or
            // lengthen the rejection.
            return Ok(Some(AfterEndpointVisitorSpan::UnrecognizedName { stream }));
        };

        let (backend, proxy, mut withdrawn) = match route {
            VisitorRoute::Terminate {
                backend,
                proxy,
                tls_config,
                acme_challenge,
                withdrawn,
                challenge_cancelled,
            } => {
                return self
                    .handle_terminate(
                        stream,
                        parsed_client_hello,
                        backend,
                        proxy,
                        tls_config,
                        acme_challenge,
                        withdrawn,
                        challenge_cancelled,
                        addresses,
                        visitor,
                        trace,
                    )
                    .await;
            }
            VisitorRoute::Passthrough {
                backend,
                proxy,
                withdrawn,
            } => (backend, proxy, withdrawn),
        };
        let (_, buffered_bytes) = parsed_client_hello.into_parts();
        let connected = tokio::select! {
            biased;
            _ = withdrawal(&mut withdrawn) => return Ok(None),
            result = self.connect_backend(&backend) => result,
        };

        #[cfg(test)]
        crate::burst_diagnostic::record_result(
            addresses.source.port(),
            crate::burst_diagnostic::Step::EndpointBackendConnect,
            &connected,
        );
        let backend_stream = match connected {
            Ok(stream) => {
                #[cfg(feature = "latency-probes")]
                crate::latency_probes::record(
                    addresses.source.port(),
                    crate::latency_probes::Stage::BackendConnected,
                );
                stream
            }
            Err(error) => {
                runtime_log::endpoint_route(
                    public_hostname.as_str(),
                    EndpointRouteOutcome::BackendConnectFailed {
                        backend_address: &backend,
                    },
                );
                drop(stream);
                trace.fail("rejected");
                return Err(error);
            }
        };
        // The span measures accept to backend connect, so the initial write is outside it.
        trace.finish("connected");
        Ok(Some(AfterEndpointVisitorSpan::Passthrough(Passthrough {
            stream,
            backend_stream,
            public_hostname,
            backend,
            proxy,
            withdrawn,
            addresses,
            buffered_bytes,
            _visitor: visitor,
        })))
    }

    /// Connect to the Local backend, recording latency or the failure.
    async fn connect_backend(&self, backend_address: &str) -> io::Result<TcpStream> {
        let started = std::time::Instant::now();
        let result =
            connect_backend(backend_address, self.stream_limits.backend_connect_timeout).await;
        match &result {
            Ok(_) => self.metrics.backend_connected(started.elapsed()),
            Err(_) => self.metrics.backend_connect_failed(),
        }
        result
    }

    /// Counters at the backend socket: written bytes go to the backend, read bytes come from it.
    fn backend_bytes(&self) -> TcpByteCounters {
        TcpByteCounters {
            read: Some(self.metrics.backend_bytes(BackendDirection::FromBackend)),
            written: Some(self.metrics.backend_bytes(BackendDirection::ToBackend)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_terminate<'a>(
        &'a self,
        stream: EndpointTunnelStream,
        parsed_client_hello: ParsedClientHello,
        backend: std::borrow::Cow<'a, str>,
        proxy: bool,
        tls_config: Option<Arc<rustls::ServerConfig>>,
        acme_challenge: Option<Arc<rustls::ServerConfig>>,
        mut withdrawn: Option<tokio::sync::watch::Receiver<()>>,
        challenge_cancelled: Option<tokio::sync::watch::Receiver<()>>,
        addresses: crate::VisitorTcpAddresses,
        visitor: EndpointVisitor,
        trace: TracedStage,
    ) -> io::Result<Option<AfterEndpointVisitorSpan<'a>>> {
        let public_hostname = parsed_client_hello.public_hostname().clone();
        if parsed_client_hello.offers_alpn_protocol(ACME_TLS_ALPN)
            && let Some(challenge_tls_config) = acme_challenge
        {
            trace.finish("acme_challenge");
            return Ok(Some(AfterEndpointVisitorSpan::AcmeChallenge {
                stream,
                public_hostname,
                buffered_bytes: parsed_client_hello.into_buffered_bytes(),
                challenge_tls_config,
                withdrawn,
                challenge_cancelled,
                _visitor: visitor,
            }));
        }

        let Some(tls_config) = tls_config else {
            runtime_log::endpoint_route(
                public_hostname.as_str(),
                EndpointRouteOutcome::MissingTlsConfig,
            );
            drop(stream);
            visitor.reject(EndpointVisitorRejectReason::TlsTerminationFailed);
            trace.finish("rejected");
            return Err(io::Error::other(format!(
                "no TLS config for {public_hostname}"
            )));
        };

        let acceptor = TlsAcceptor::from(tls_config);
        // Replay the buffered ClientHello bytes back into the stream so TlsAcceptor can
        // complete the handshake from the beginning of the TLS record stream.
        let tunnel_stream =
            ReplayedTunnelStream::new(stream, parsed_client_hello.into_buffered_bytes());
        let handshake = tokio::select! {
            biased;
            _ = withdrawal(&mut withdrawn) => return Ok(None),
            result = tokio::time::timeout(
                self.stream_limits.terminate_handshake_timeout,
                acceptor.accept(tunnel_stream),
            ) => result,
        };
        let tls_stream = match handshake {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                visitor.reject(EndpointVisitorRejectReason::TlsTerminationFailed);
                trace.finish("rejected");
                return Err(io::Error::other(format!(
                    "TLS termination handshake failed for {public_hostname}: {error}"
                )));
            }
            Err(_) => {
                visitor.reject(EndpointVisitorRejectReason::TlsTerminationFailed);
                trace.finish("rejected");
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "TLS termination handshake timed out for {public_hostname} after {:?}",
                        self.stream_limits.terminate_handshake_timeout
                    ),
                ));
            }
        };

        let connected = tokio::select! {
            biased;
            _ = withdrawal(&mut withdrawn) => return Ok(None),
            result = self.connect_backend(&backend) => result,
        };
        let backend_stream = match connected {
            Ok(stream) => stream,
            Err(error) => {
                runtime_log::endpoint_route(
                    public_hostname.as_str(),
                    EndpointRouteOutcome::BackendConnectFailed {
                        backend_address: &backend,
                    },
                );
                trace.fail("rejected");
                return Err(error);
            }
        };
        trace.finish("connected");
        Ok(Some(AfterEndpointVisitorSpan::Terminated(Box::new(
            Terminated {
                tls_stream,
                backend_stream,
                public_hostname,
                backend,
                proxy,
                withdrawn,
                addresses,
                _visitor: visitor,
            },
        ))))
    }

    async fn handle_acme_tls_alpn_challenge(
        &self,
        stream: EndpointTunnelStream,
        public_hostname: &str,
        buffered_bytes: Vec<u8>,
        challenge_tls_config: &Arc<rustls::ServerConfig>,
        mut withdrawn: Option<tokio::sync::watch::Receiver<()>>,
        mut challenge_cancelled: Option<tokio::sync::watch::Receiver<()>>,
    ) -> io::Result<()> {
        let acceptor = TlsAcceptor::from(challenge_tls_config.clone());
        let tunnel_stream = ReplayedTunnelStream::new(stream, buffered_bytes);
        let accepted = tokio::select! {
            biased;
            _ = withdrawal(&mut withdrawn) => return Ok(()),
            _ = withdrawal(&mut challenge_cancelled) => return Ok(()),
            result = tokio::time::timeout(
                self.stream_limits.acme_challenge_handshake_timeout,
                acceptor.accept(tunnel_stream),
            ) => result,
        };
        match accepted {
            Ok(Ok(mut tls_stream)) => {
                runtime_log::acme(
                    AcmeRole::Endpoint { public_hostname },
                    AcmeEvent::ChallengeHandled,
                );
                // Complete FIN before drop resets the write half, but never turn a successful
                // challenge into a failure because the validator resets or lingers during close.
                tokio::select! {
                    biased;
                    _ = withdrawal(&mut withdrawn) => {}
                    _ = withdrawal(&mut challenge_cancelled) => {}
                    _ = tokio::time::timeout(
                        self.stream_limits.acme_challenge_handshake_timeout,
                        async {
                            tls_stream.shutdown().await?;
                            tokio::io::copy(&mut tls_stream, &mut tokio::io::sink()).await
                        },
                    ) => {}
                }
                Ok(())
            }
            Ok(Err(error)) => {
                let error = error.to_string();
                runtime_log::acme(
                    AcmeRole::Endpoint { public_hostname },
                    AcmeEvent::ChallengeFailed {
                        error: error.as_str(),
                    },
                );
                Err(io::Error::other(format!(
                    "ACME TLS-ALPN-01 handshake failed for {public_hostname}: {error}"
                )))
            }
            Err(_) => {
                runtime_log::acme(
                    AcmeRole::Endpoint { public_hostname },
                    AcmeEvent::ChallengeFailed {
                        error: "handshake timed out",
                    },
                );
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "ACME TLS-ALPN-01 handshake timed out for {public_hostname} after {:?}",
                        self.stream_limits.acme_challenge_handshake_timeout
                    ),
                ))
            }
        }
    }
}

/// A stream's work after its `endpoint.visitor` span ends, run outside the span. Each variant
/// holds the Visitor's metrics guard, so the Visitor stays active until the work ends.
enum AfterEndpointVisitorSpan<'a> {
    Passthrough(Passthrough<'a>),
    /// Boxed: the TLS session makes it several times the size of the other variants.
    Terminated(Box<Terminated<'a>>),
    AcmeChallenge {
        stream: EndpointTunnelStream,
        public_hostname: PublicHostname,
        buffered_bytes: Vec<u8>,
        challenge_tls_config: Arc<rustls::ServerConfig>,
        withdrawn: Option<tokio::sync::watch::Receiver<()>>,
        challenge_cancelled: Option<tokio::sync::watch::Receiver<()>>,
        _visitor: EndpointVisitor,
    },
    /// No Service matches. The stream is owed only the alert the Relay sends for a name no
    /// Tunnel owns, so a Visitor cannot tell the two rejections apart. The Relay forwards
    /// these bytes and the FIN to the Visitor unchanged.
    UnrecognizedName {
        stream: EndpointTunnelStream,
    },
}

impl AfterEndpointVisitorSpan<'_> {
    async fn run(
        self,
        handler: &TunnelConnectionStreamHandler,
        connection_closed: impl Future<Output = ()> + Send,
    ) -> io::Result<()> {
        match self {
            Self::UnrecognizedName { mut stream } => {
                send_unrecognized_name_alert(
                    &mut stream,
                    tokio::time::Instant::now() + UNRECOGNIZED_NAME_ALERT_LIMIT,
                    std::future::pending(),
                )
                .await;
                Ok(())
            }
            Self::Passthrough(mut passthrough) => {
                #[cfg(test)]
                let diagnostic_port = passthrough.addresses.source.port();
                let mut withdrawn = passthrough.withdrawn.take();
                let result = tokio::select! {
                    biased;
                    _ = withdrawal(&mut withdrawn) => Ok(()),
                    result = passthrough.proxy(handler, connection_closed) => result,
                };
                #[cfg(test)]
                crate::burst_diagnostic::record_result(
                    diagnostic_port,
                    crate::burst_diagnostic::Step::EndpointProxy,
                    &result,
                );
                result
            }
            Self::Terminated(mut terminated) => {
                let mut withdrawn = terminated.withdrawn.take();
                tokio::select! {
                    biased;
                    _ = withdrawal(&mut withdrawn) => Ok(()),
                    result = terminated.proxy(handler, connection_closed) => result,
                }
            }
            Self::AcmeChallenge {
                stream,
                public_hostname,
                buffered_bytes,
                challenge_tls_config,
                withdrawn,
                challenge_cancelled,
                _visitor,
            } => {
                handler
                    .handle_acme_tls_alpn_challenge(
                        stream,
                        public_hostname.as_str(),
                        buffered_bytes,
                        &challenge_tls_config,
                        withdrawn,
                        challenge_cancelled,
                    )
                    .await
            }
        }
    }
}

async fn withdrawal(receiver: &mut Option<tokio::sync::watch::Receiver<()>>) {
    match receiver {
        Some(receiver) => {
            let _ = receiver.changed().await;
        }
        None => std::future::pending().await,
    }
}

/// A passthrough stream with its backend connected.
struct Passthrough<'a> {
    stream: EndpointTunnelStream,
    backend_stream: TcpStream,
    public_hostname: PublicHostname,
    backend: std::borrow::Cow<'a, str>,
    proxy: bool,
    withdrawn: Option<tokio::sync::watch::Receiver<()>>,
    addresses: crate::VisitorTcpAddresses,
    buffered_bytes: Vec<u8>,
    _visitor: EndpointVisitor,
}

impl Passthrough<'_> {
    async fn proxy(
        self,
        handler: &TunnelConnectionStreamHandler,
        connection_closed: impl Future<Output = ()> + Send,
    ) -> io::Result<()> {
        let Self {
            stream,
            mut backend_stream,
            public_hostname,
            backend,
            proxy,
            withdrawn: _,
            addresses,
            buffered_bytes,
            _visitor,
        } = self;
        let backend_bytes = handler.backend_bytes();
        let mut initial_bytes = if proxy {
            addresses.encode_proxy_v2()
        } else {
            Vec::new()
        };
        initial_bytes.extend_from_slice(&buffered_bytes);
        if let Err(error) = write_backend_with_timeout(
            &mut CountedIo::new(&mut backend_stream, None, backend_bytes.written.clone()),
            &initial_bytes,
            handler.stream_limits.initial_backend_write_timeout,
        )
        .await
        {
            runtime_log::endpoint_route(
                public_hostname.as_str(),
                EndpointRouteOutcome::BackendWriteFailed {
                    backend_address: &backend,
                },
            );
            drop(stream);
            return Err(error);
        }
        runtime_log::endpoint_route(
            public_hostname.as_str(),
            EndpointRouteOutcome::Passthrough {
                backend_address: &backend,
            },
        );

        let (recv, send) = stream.into_split();
        proxy_tcp_over_tunnel(
            backend_stream,
            Vec::new(),
            send,
            recv,
            backend_bytes,
            connection_closed,
        )
        .await
    }
}

/// A terminated stream with its TLS handshake done and its backend connected.
struct Terminated<'a> {
    tls_stream: TlsStream<ReplayedTunnelStream>,
    backend_stream: TcpStream,
    public_hostname: PublicHostname,
    backend: std::borrow::Cow<'a, str>,
    proxy: bool,
    withdrawn: Option<tokio::sync::watch::Receiver<()>>,
    addresses: crate::VisitorTcpAddresses,
    _visitor: EndpointVisitor,
}

impl Terminated<'_> {
    async fn proxy(
        self,
        handler: &TunnelConnectionStreamHandler,
        connection_closed: impl Future<Output = ()> + Send,
    ) -> io::Result<()> {
        let Self {
            mut tls_stream,
            backend_stream,
            public_hostname,
            backend,
            proxy,
            withdrawn: _,
            addresses,
            _visitor,
        } = self;
        let backend_bytes = handler.backend_bytes();
        let mut backend_stream =
            CountedIo::new(backend_stream, backend_bytes.read, backend_bytes.written);

        runtime_log::endpoint_route(
            public_hostname.as_str(),
            EndpointRouteOutcome::Terminated {
                backend_address: &backend,
            },
        );

        if proxy {
            write_backend_with_timeout(
                &mut backend_stream,
                &addresses.encode_proxy_v2(),
                handler.stream_limits.initial_backend_write_timeout,
            )
            .await?;
        }

        tokio::select! {
            biased;
            result = copy_bidirectional(&mut tls_stream, &mut backend_stream) => result.map(|_| ()),
            () = connection_closed => Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "Tunnel connection closed",
            )),
        }
    }
}

async fn connect_backend(backend_address: &str, timeout: Duration) -> io::Result<TcpStream> {
    let result = match tokio::time::timeout(timeout, TcpStream::connect(backend_address)).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("backend connect timed out for {backend_address} after {timeout:?}"),
        )),
    };
    #[cfg(test)]
    if let Err(error) = &result {
        crate::capacity_benchmark::record_backend_error(error);
    }
    result
}

async fn write_backend_with_timeout<W: AsyncWrite + Unpin>(
    backend_stream: &mut W,
    buffered_bytes: &[u8],
    timeout: Duration,
) -> io::Result<()> {
    match tokio::time::timeout(timeout, backend_stream.write_all(buffered_bytes)).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("initial backend write timed out after {timeout:?}"),
        )),
    }
}

/// Replay buffered ClientHello bytes before reading further Tunnel data.
/// Used to feed back a partially-consumed TLS ClientHello to `TlsAcceptor`.
struct ReplayedTunnelStream {
    inner: EndpointTunnelStream,
    buffered_bytes: Vec<u8>,
    replay_offset: usize,
}

impl ReplayedTunnelStream {
    fn new(stream: EndpointTunnelStream, buffered_bytes: Vec<u8>) -> Self {
        Self {
            inner: stream,
            buffered_bytes,
            replay_offset: 0,
        }
    }
}

impl AsyncRead for ReplayedTunnelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.replay_offset < self.buffered_bytes.len() {
            let remaining = &self.buffered_bytes[self.replay_offset..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.replay_offset += to_copy;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ReplayedTunnelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner)
            .poll_write(cx, buf)
            .map(|result| result.map_err(io::Error::other))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner)
            .poll_flush(cx)
            .map(|result| result.map_err(io::Error::other))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner)
            .poll_shutdown(cx)
            .map(|result| result.map_err(io::Error::other))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::io;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};
    use std::time::Duration;

    use crate::tunnel::{
        RelayTunnel,
        test_support::{
            EndpointPeer, RelayRead as RecvStream, RelayStreams, RelayWrite as SendStream,
            endpoint_stream, establish_peers_with_budget, read_to_end, test_relay_tunnel_config,
        },
    };
    use quinn::Endpoint;
    use rcgen::generate_simple_self_signed;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{ClientConnection, RootCertStore};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
    use tokio::net::TcpListener;
    use tokio::sync::{Mutex as AsyncMutex, Semaphore};
    use tokio::task::JoinHandle;
    use tokio::time::timeout;
    use tokio_rustls::{TlsAcceptor, TlsConnector};
    use tracing_subscriber::Layer as _;
    use tracing_subscriber::filter::LevelFilter;
    use tracing_subscriber::fmt::writer::MakeWriter;
    use tracing_subscriber::layer::SubscriberExt;

    use super::{ACME_TLS_ALPN, TunnelConnectionStreamHandler};
    use crate::endpoint::EndpointStreamLimits;
    use crate::metrics::EndpointMetrics;
    use crate::metrics::test_support::sample;
    use crate::{
        EndpointTlsMode, LogLevel, PublicHostname, ServiceConfig, endpoint::TerminationTlsConfigs,
        generate_endpoint_identity, make_endpoint_tunnel_h3_config,
    };

    fn internal_stream_bytes(bytes: &[u8]) -> Vec<u8> {
        let addresses = crate::VisitorTcpAddresses {
            source: "192.0.2.10:12345".parse().unwrap(),
            destination: "198.51.100.20:443".parse().unwrap(),
        };
        crate::tunnel_framing::encode_tunnel_stream(addresses, bytes)
    }

    static LOG_CAPTURE_LOCK: AsyncMutex<()> = AsyncMutex::const_new(());

    fn public_hostname(hostname: &str) -> PublicHostname {
        PublicHostname::try_from(hostname).unwrap()
    }

    #[tokio::test]
    async fn forwards_streams_for_exact_match_services() -> io::Result<()> {
        assert_forwarded_stream(
            vec![
                ServiceConfig {
                    name: "svc-0".to_owned(),
                    public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
                    backend_address: "127.0.0.1:443".to_owned(),
                    tls_mode: EndpointTlsMode::Passthrough,
                    proxy_protocol: None,
                    certificate: None,
                },
                ServiceConfig {
                    name: "svc-1".to_owned(),
                    public_hostnames: Some(vec![public_hostname("api.example.test").into()]),
                    backend_address: backend_placeholder(),
                    tls_mode: EndpointTlsMode::Passthrough,
                    proxy_protocol: None,
                    certificate: None,
                },
            ],
            "api.example.test",
        )
        .await
    }

    #[tokio::test]
    async fn rejects_stream_when_backend_connect_times_out() -> io::Result<()> {
        // TEST-NET-1 is non-routable; connect remains pending until the deadline.
        let services = vec![ServiceConfig {
            name: "svc-2".to_owned(),
            public_hostnames: None,
            backend_address: "192.0.2.1:9".to_owned(),
            tls_mode: EndpointTlsMode::Passthrough,
            proxy_protocol: None,
            certificate: None,
        }];
        let stream_handler = TunnelConnectionStreamHandler::for_services(
            services,
            TerminationTlsConfigs::empty(),
            EndpointStreamLimits {
                backend_connect_timeout: Duration::from_millis(20),
                ..EndpointStreamLimits::for_test()
            },
        );
        let metrics = EndpointMetrics::new(false);
        let stream_handler = stream_handler.with_metrics(metrics.clone());
        let fixture = TunnelConnectionFixture::connect().await?;
        let endpoint_connection = fixture.endpoint_connection.clone();
        let (mut send, _recv) = timeout(
            Duration::from_secs(1),
            fixture.relay_connection.open_stream(),
        )
        .await
        .map_err(|_| timeout_error("relay should open a stream"))?
        .map_err(io::Error::other)?;
        let client_hello = build_client_hello("app.example.test")?;
        send.write_all(&internal_stream_bytes(&client_hello))
            .await?;
        send.flush().await?;
        send.shutdown().await?;

        let handle = tokio::spawn(async move {
            let (send, recv) = endpoint_connection
                .accept_stream()
                .await
                .map_err(io::Error::other)?;
            stream_handler.handle(endpoint_stream(send, recv)).await
        });
        let result = timeout(Duration::from_secs(1), handle)
            .await
            .map_err(|_| timeout_error("handler should finish after backend connect timeout"))?
            .map_err(io::Error::other)?;
        assert!(result.is_err());
        assert_series(
            &metrics,
            &[
                ("runewarp_endpoint_backend_connect_failures_total", 1.0),
                (
                    "runewarp_endpoint_backend_connect_duration_seconds_count",
                    0.0,
                ),
            ],
        );
        Ok(())
    }

    #[tokio::test]
    async fn rejects_stream_when_tunneled_client_hello_times_out() -> io::Result<()> {
        let services = vec![ServiceConfig {
            name: "svc-3".to_owned(),
            public_hostnames: None,
            backend_address: "127.0.0.1:9".to_owned(),
            tls_mode: EndpointTlsMode::Passthrough,
            proxy_protocol: None,
            certificate: None,
        }];
        let stream_handler = TunnelConnectionStreamHandler::for_services(
            services,
            TerminationTlsConfigs::empty(),
            EndpointStreamLimits {
                client_hello_timeout: Duration::from_millis(20),
                ..EndpointStreamLimits::for_test()
            },
        );
        let metrics = EndpointMetrics::new(false);
        let stream_handler = stream_handler.with_metrics(metrics.clone());
        let fixture = TunnelConnectionFixture::connect().await?;
        let endpoint_connection = fixture.endpoint_connection.clone();
        let (mut send, _recv) = timeout(
            Duration::from_secs(1),
            fixture.relay_connection.open_stream(),
        )
        .await
        .map_err(|_| timeout_error("relay should open a stream"))?
        .map_err(io::Error::other)?;

        send.write_all(&internal_stream_bytes(&[])).await?;
        send.flush().await?;
        let handle = tokio::spawn(async move {
            let (send, recv) = endpoint_connection
                .accept_stream()
                .await
                .map_err(io::Error::other)?;
            stream_handler.handle(endpoint_stream(send, recv)).await
        });
        let result = timeout(Duration::from_secs(1), handle)
            .await
            .map_err(|_| timeout_error("handler should finish after ClientHello timeout"))?
            .map_err(io::Error::other)?;
        assert!(result.is_err());
        assert_series(
            &metrics,
            &[
                (
                    r#"runewarp_endpoint_visitors_rejected_total{reason="intake_timeout"}"#,
                    1.0,
                ),
                ("runewarp_endpoint_visitors_handled_total", 1.0),
                ("runewarp_endpoint_visitors_active", 0.0),
            ],
        );
        Ok(())
    }

    #[tokio::test]
    async fn rejects_malformed_internal_proxy_header_before_client_hello() -> io::Result<()> {
        let stream_handler = TunnelConnectionStreamHandler::for_services(
            vec![ServiceConfig {
                name: "svc-4".to_owned(),
                public_hostnames: None,
                backend_address: "127.0.0.1:9".to_owned(),
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
                certificate: None,
            }],
            TerminationTlsConfigs::empty(),
            EndpointStreamLimits::for_test(),
        );
        let metrics = EndpointMetrics::new(false);
        let stream_handler = stream_handler.with_metrics(metrics.clone());
        let fixture = TunnelConnectionFixture::connect().await?;
        let endpoint_connection = fixture.endpoint_connection.clone();
        let (mut tunnel_send, _tunnel_recv) = fixture
            .relay_connection
            .open_stream()
            .await
            .map_err(io::Error::other)?;
        tunnel_send.write_all(&[0_u8; 16]).await?;
        let (send, recv) = endpoint_connection
            .accept_stream()
            .await
            .map_err(io::Error::other)?;

        assert!(
            stream_handler
                .handle(endpoint_stream(send, recv))
                .await
                .is_err()
        );
        assert_series(
            &metrics,
            &[(
                r#"runewarp_endpoint_visitors_rejected_total{reason="parse_failed"}"#,
                1.0,
            )],
        );
        Ok(())
    }

    #[tokio::test]
    async fn forwards_an_unmatched_hostname_to_the_catch_all_beside_named_services()
    -> io::Result<()> {
        assert_forwarded_stream(
            vec![
                ServiceConfig {
                    name: "svc-5".to_owned(),
                    public_hostnames: Some(vec![public_hostname("media.example.test").into()]),
                    backend_address: "127.0.0.1:9".to_owned(),
                    tls_mode: EndpointTlsMode::Passthrough,
                    proxy_protocol: None,
                    certificate: None,
                },
                ServiceConfig {
                    name: "svc-6".to_owned(),
                    public_hostnames: None,
                    backend_address: backend_placeholder(),
                    tls_mode: EndpointTlsMode::Passthrough,
                    proxy_protocol: None,
                    certificate: None,
                },
            ],
            "app.example.test",
        )
        .await
    }

    #[tokio::test]
    async fn delayed_client_hello_cannot_combine_new_permission_with_a_removed_service()
    -> io::Result<()> {
        for before_first_poll in [false, true] {
            let backend = TcpListener::bind("127.0.0.1:0").await?;
            let handler = TunnelConnectionStreamHandler::for_services(
                vec![ServiceConfig {
                    name: "web".to_owned(),
                    public_hostnames: None,
                    backend_address: backend.local_addr()?.to_string(),
                    tls_mode: EndpointTlsMode::Passthrough,
                    proxy_protocol: None,
                    certificate: None,
                }],
                TerminationTlsConfigs::empty(),
                EndpointStreamLimits::default(),
            );
            handler
                .services
                .publish(crate::EndpointRouting::AssignmentOnly(vec![]));
            let fixture = TunnelConnectionFixture::connect().await?;
            let (mut tx, mut rx) = fixture
                .relay_connection
                .open_stream()
                .await
                .map_err(io::Error::other)?;
            let bytes = internal_stream_bytes(&build_client_hello("app.example.test")?);
            tx.write_all(&bytes[..1]).await?;
            tx.flush().await?;
            let (send, recv) = fixture
                .endpoint_connection
                .accept_stream()
                .await
                .map_err(io::Error::other)?;
            let mut handling = std::pin::pin!(handler.clone().handle_traced(
                endpoint_stream(send, recv),
                super::endpoint_visitor_span(),
                std::future::pending()
            ));
            if before_first_poll {
                handler.services.publish(crate::EndpointRouting::Local);
            }
            assert!(futures_util::poll!(&mut handling).is_pending());

            handler.services.replace(
                super::ServicesSnapshot::new(vec![], TerminationTlsConfigs::empty()),
                &Default::default(),
            );
            handler.services.publish(crate::EndpointRouting::Local);
            tx.write_all(&bytes[1..]).await?;
            tokio::select! {
                result = &mut handling => result?,
                _ = backend.accept() => panic!("removed Catch-all received the Visitor"),
                _ = tokio::time::sleep(Duration::from_secs(2)) => panic!("handler stalled"),
            }
            assert_eq!(read_to_end(&mut rx, 16).await?, [0x15, 3, 3, 0, 2, 2, 0x70]);
        }
        Ok(())
    }

    #[tokio::test]
    async fn answers_an_unmatched_hostname_with_the_relay_unrecognized_name_alert() -> io::Result<()>
    {
        let stream_handler = TunnelConnectionStreamHandler::for_services(
            vec![ServiceConfig {
                name: "svc-7".to_owned(),
                public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
                backend_address: "127.0.0.1:443".to_owned(),
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
                certificate: None,
            }],
            TerminationTlsConfigs::empty(),
            EndpointStreamLimits::default(),
        );
        let fixture = TunnelConnectionFixture::connect().await?;
        let endpoint_connection = fixture.endpoint_connection.clone();
        let handler = tokio::spawn(async move {
            let (send, recv) = endpoint_connection
                .accept_stream()
                .await
                .map_err(io::Error::other)?;
            stream_handler.handle(endpoint_stream(send, recv)).await
        });
        let (mut tunnel_send, mut tunnel_recv) = fixture
            .relay_connection
            .open_stream()
            .await
            .map_err(io::Error::other)?;
        tunnel_send
            .write_all(&internal_stream_bytes(&build_client_hello(
                "api.example.test",
            )?))
            .await?;

        // Exactly the Relay's alert, then FIN, while the Relay side still has its write open.
        let response = timeout(Duration::from_secs(1), read_to_end(&mut tunnel_recv, 16))
            .await
            .map_err(|_| timeout_error("alert should arrive"))??;
        assert_eq!(response, [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x70]);
        handler
            .await
            .map_err(|error| join_error("stream handler task failed", error))?
    }

    #[tokio::test]
    async fn rejects_streams_without_a_matching_service() -> io::Result<()> {
        assert_rejected_stream(
            vec![ServiceConfig {
                name: "svc-8".to_owned(),
                public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
                backend_address: "127.0.0.1:443".to_owned(),
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
                certificate: None,
            }],
            "api.example.test",
            |result: io::Result<()>| assert!(result.is_ok()),
            &[
                (
                    r#"runewarp_endpoint_visitors_rejected_total{reason="no_service"}"#,
                    1.0,
                ),
                ("runewarp_endpoint_visitors_handled_total", 1.0),
                ("runewarp_endpoint_visitors_active", 0.0),
            ],
        )
        .await
    }

    #[tokio::test]
    async fn rejected_stream_lines_carry_the_endpoint_visitor_span_ids() -> io::Result<()> {
        if !crate::trace_export::test_support::isolated(
            module_path!(),
            "rejected_stream_lines_carry_the_endpoint_visitor_span_ids",
        ) {
            return Ok(());
        }
        use crate::runtime_log::test_support::{JsonLogs, ids};
        let captured = crate::trace_export::test_support::CapturedSpans::with_role(
            1.0,
            crate::TraceRole::Endpoint,
        );
        let logs = JsonLogs::install(captured.provider());
        assert_rejected_stream(
            vec![ServiceConfig {
                name: "svc-9".to_owned(),
                public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
                backend_address: "127.0.0.1:443".to_owned(),
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
                certificate: None,
            }],
            "api.example.test",
            |result: io::Result<()>| assert!(result.is_ok()),
            &[],
        )
        .await?;

        let span = captured.span("endpoint.visitor").expect("span exported");
        let lines = logs.containing("endpoint route unavailable");
        assert_eq!(lines.len(), 1, "{:?}", logs.lines());
        assert_eq!(
            ids(&lines[0]),
            Some(crate::trace_export::test_support::ids(&span))
        );
        Ok(())
    }

    #[tokio::test]
    async fn rejects_terminate_streams_without_a_tls_config() -> io::Result<()> {
        assert_rejected_stream(
            vec![ServiceConfig {
                name: "svc-10".to_owned(),
                public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
                backend_address: "127.0.0.1:443".to_owned(),
                tls_mode: EndpointTlsMode::Terminate,
                proxy_protocol: None,
                certificate: None,
            }],
            "app.example.test",
            |result: io::Result<()>| assert!(result.is_err()),
            &[
                (
                    r#"runewarp_endpoint_visitors_rejected_total{reason="tls_termination_failed"}"#,
                    1.0,
                ),
                ("runewarp_endpoint_visitors_active", 0.0),
            ],
        )
        .await
    }

    #[tokio::test]
    async fn rejects_streams_when_backend_connect_fails() -> io::Result<()> {
        let backend_address = unused_localhost_address().await?.to_string();

        assert_rejected_stream(
            vec![ServiceConfig {
                name: "svc-11".to_owned(),
                public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
                backend_address,
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
                certificate: None,
            }],
            "app.example.test",
            |result: io::Result<()>| assert!(result.is_err()),
            &[
                ("runewarp_endpoint_backend_connect_failures_total", 1.0),
                ("runewarp_endpoint_visitors_active", 0.0),
            ],
        )
        .await
    }

    #[tokio::test]
    async fn backend_connect_failure_sets_error_status_on_the_endpoint_visitor_span()
    -> io::Result<()> {
        if !crate::trace_export::test_support::isolated(
            module_path!(),
            "backend_connect_failure_sets_error_status_on_the_endpoint_visitor_span",
        ) {
            return Ok(());
        }
        let captured = crate::trace_export::test_support::CapturedSpans::with_role(
            1.0,
            crate::TraceRole::Endpoint,
        );
        let _trace = captured.set_default();
        let backend_address = unused_localhost_address().await?.to_string();
        assert_rejected_stream(
            vec![ServiceConfig {
                name: "svc-12".to_owned(),
                public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
                backend_address,
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
                certificate: None,
            }],
            "app.example.test",
            |result: io::Result<()>| assert!(result.is_err()),
            &[],
        )
        .await?;

        let span = captured.span("endpoint.visitor").expect("span exported");
        assert_eq!(
            crate::trace_export::test_support::attribute(&span, crate::trace_export::OUTCOME)
                .as_deref(),
            Some("rejected")
        );
        assert_eq!(span.status, opentelemetry::trace::Status::error(""));
        Ok(())
    }

    #[tokio::test]
    async fn terminated_backend_connect_failure_sets_error_status_on_the_endpoint_visitor_span()
    -> io::Result<()> {
        if !crate::trace_export::test_support::isolated(
            module_path!(),
            "terminated_backend_connect_failure_sets_error_status_on_the_endpoint_visitor_span",
        ) {
            return Ok(());
        }
        let captured = crate::trace_export::test_support::CapturedSpans::with_role(
            1.0,
            crate::TraceRole::Endpoint,
        );
        let _trace = captured.set_default();
        let hostname = "app.example.test";
        let (service_cert, public_key) = make_self_signed_cert(hostname)?;
        let tls_config = Arc::new(
            crate::crypto::server_config_builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![service_cert.clone()],
                    private_key_from_der(&public_key),
                )
                .map_err(io::Error::other)?,
        );
        let mut tls_configs = crate::hostname::PublicHostnameMap::default();
        tls_configs
            .insert(
                crate::PublicHostnamePattern::try_from(hostname).expect("valid pattern"),
                tls_config,
            )
            .expect("unique pattern");
        let stream_handler = TunnelConnectionStreamHandler::for_services(
            vec![ServiceConfig {
                name: "svc-13".to_owned(),
                public_hostnames: Some(vec![public_hostname(hostname).into()]),
                backend_address: unused_localhost_address().await?.to_string(),
                tls_mode: EndpointTlsMode::Terminate,
                proxy_protocol: None,
                certificate: None,
            }],
            TerminationTlsConfigs::new(tls_configs, HashMap::new()),
            EndpointStreamLimits::default(),
        );
        let fixture = TunnelConnectionFixture::connect().await?;
        let relay_connection = fixture.relay_connection.clone();
        let endpoint_connection = fixture.endpoint_connection.clone();

        let handle_stream = async {
            let (send, recv) = timeout(Duration::from_secs(1), endpoint_connection.accept_stream())
                .await
                .map_err(|_| timeout_error("handler should accept a tunnel stream"))?
                .map_err(io::Error::other)?;
            Ok::<_, io::Error>(stream_handler.handle(endpoint_stream(send, recv)).await)
        };
        // The TLS handshake completes before the backend connect fails, so the request fails.
        let request = request_plaintext_response_over_terminated_tunnel(
            relay_connection,
            &service_cert,
            hostname,
        );
        let (handled, requested) = tokio::join!(handle_stream, request);
        assert!(handled?.is_err());
        assert!(requested.is_err());

        let span = captured.span("endpoint.visitor").expect("span exported");
        assert_eq!(
            crate::trace_export::test_support::attribute(&span, crate::trace_export::OUTCOME)
                .as_deref(),
            Some("rejected")
        );
        assert_eq!(span.status, opentelemetry::trace::Status::error(""));
        Ok(())
    }

    #[tokio::test]
    async fn expected_rejection_leaves_the_endpoint_visitor_span_status_unset() -> io::Result<()> {
        if !crate::trace_export::test_support::isolated(
            module_path!(),
            "expected_rejection_leaves_the_endpoint_visitor_span_status_unset",
        ) {
            return Ok(());
        }
        let captured = crate::trace_export::test_support::CapturedSpans::with_role(
            1.0,
            crate::TraceRole::Endpoint,
        );
        let _trace = captured.set_default();
        assert_rejected_stream(
            vec![ServiceConfig {
                name: "svc-14".to_owned(),
                public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
                backend_address: "127.0.0.1:443".to_owned(),
                tls_mode: EndpointTlsMode::Terminate,
                proxy_protocol: None,
                certificate: None,
            }],
            "app.example.test",
            |result: io::Result<()>| assert!(result.is_err()),
            &[],
        )
        .await?;
        assert_rejected_stream(
            vec![ServiceConfig {
                name: "svc-15".to_owned(),
                public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
                backend_address: "127.0.0.1:443".to_owned(),
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
                certificate: None,
            }],
            "api.example.test",
            |result: io::Result<()>| assert!(result.is_ok()),
            &[],
        )
        .await?;

        let spans = captured.finished();
        assert_eq!(spans.len(), 2, "{spans:?}");
        for span in spans {
            assert_eq!(
                crate::trace_export::test_support::attribute(&span, crate::trace_export::OUTCOME)
                    .as_deref(),
                Some("rejected")
            );
            assert_eq!(span.status, opentelemetry::trace::Status::Unset);
        }
        Ok(())
    }

    #[tokio::test]
    #[allow(deprecated)]
    async fn rejects_streams_when_backend_write_fails() -> io::Result<()> {
        let backend_listener = TcpListener::bind(localhost(0)).await?;
        let backend_address = backend_listener.local_addr()?.to_string();
        let reset_backend_task = tokio::spawn(async move {
            let (backend_stream, _) = timeout(Duration::from_secs(1), backend_listener.accept())
                .await
                .map_err(|_| timeout_error("backend should accept a connection"))??;
            backend_stream.set_linger(Some(Duration::ZERO))?;
            drop(backend_stream);
            Ok::<(), io::Error>(())
        });

        assert_rejected_stream(
            vec![ServiceConfig {
                name: "svc-16".to_owned(),
                public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
                backend_address,
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
                certificate: None,
            }],
            "app.example.test",
            |result: io::Result<()>| assert!(result.is_err()),
            // A reset backend can fail the connect or the first write, depending on the OS.
            &[("runewarp_endpoint_visitors_active", 0.0)],
        )
        .await?;

        reset_backend_task
            .await
            .map_err(|error| join_error("backend reset task failed", error))??;
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn routing_logs_include_backend_selection_at_debug_and_warn_failures() -> io::Result<()> {
        let debug_output = capture_logs_with_wait(
            LogLevel::Debug,
            "DEBUG endpoint route passthrough: public-hostname=app.example.test backend-address=",
            async {
                assert_forwarded_stream_without_spawning_handler(
                    vec![ServiceConfig {
                        name: "svc-17".to_owned(),
                        public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
                        backend_address: backend_placeholder(),
                        tls_mode: EndpointTlsMode::Passthrough,
                        proxy_protocol: None,
                        certificate: None,
                    }],
                    "app.example.test",
                )
                .await
            },
        )
        .await?;

        assert!(!debug_output.contains("ping"));
        assert!(!debug_output.contains("pong"));
        assert!(debug_output.contains(
            "DEBUG endpoint route passthrough: public-hostname=app.example.test backend-address="
        ));
        assert!(!debug_output.contains(backend_placeholder().as_str()));

        let info_output = capture_logs_with_wait(
            LogLevel::Info,
            "WARN endpoint route unavailable: public-hostname=app.example.test reason=tls-config-missing",
            async {
                assert_forwarded_stream_without_spawning_handler(
                    vec![ServiceConfig {
                        name: "svc-18".to_owned(),
                        public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
                        backend_address: backend_placeholder(),
                        tls_mode: EndpointTlsMode::Passthrough,
                        proxy_protocol: None,
                        certificate: None,
                    }],
                    "app.example.test",
                )
                .await?;

                assert_rejected_stream_without_spawning_handler(
                    vec![ServiceConfig {
                        name: "svc-19".to_owned(),
                        public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
                        backend_address: "127.0.0.1:443".to_owned(),
                        tls_mode: EndpointTlsMode::Passthrough,
                        proxy_protocol: None,
                        certificate: None,
                    }],
                    "api.example.test",
                    |result: io::Result<()>| assert!(result.is_ok()),
                )
                .await?;

                let backend_address = unused_localhost_address().await?.to_string();
                assert_rejected_stream_without_spawning_handler(
                    vec![ServiceConfig {
                        name: "svc-20".to_owned(),
                        public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
                        backend_address,
                        tls_mode: EndpointTlsMode::Passthrough,
                        proxy_protocol: None,
                        certificate: None,
                    }],
                    "app.example.test",
                    |result: io::Result<()>| assert!(result.is_err()),
                )
                .await?;

                assert_rejected_stream_without_spawning_handler(
                    vec![ServiceConfig {
                        name: "svc-21".to_owned(),
                        public_hostnames: Some(vec![public_hostname("app.example.test").into()]),
                        backend_address: "127.0.0.1:8080".to_owned(),
                        tls_mode: EndpointTlsMode::Terminate,
                        proxy_protocol: None,
                        certificate: None,
                    }],
                    "app.example.test",
                    |result: io::Result<()>| assert!(result.is_err()),
                )
                .await?;

                Ok(())
            },
        )
        .await?;

        assert!(!info_output.contains("passthrough to 127.0.0.1:"));
        assert!(info_output.contains(
            "WARN endpoint route unavailable: public-hostname=api.example.test reason=no-matching-service"
        ));
        assert!(info_output.contains(
            "WARN endpoint route unavailable: public-hostname=app.example.test backend-address="
        ));
        assert!(info_output.contains(
            "WARN endpoint route unavailable: public-hostname=app.example.test reason=tls-config-missing"
        ));

        Ok(())
    }

    async fn assert_forwarded_stream_without_spawning_handler(
        mut services: Vec<ServiceConfig>,
        requested_hostname: &str,
    ) -> io::Result<()> {
        let (backend_cert, backend_key) = make_self_signed_cert(requested_hostname)?;
        let (backend_address, backend_task) = spawn_tls_backend(
            private_key_from_der(&backend_key),
            backend_cert.clone(),
            *b"pong",
        )
        .await?;
        for service in &mut services {
            if service.backend_address == backend_placeholder() {
                service.backend_address = backend_address.clone();
            }
        }

        let stream_handler = TunnelConnectionStreamHandler::for_services(
            services,
            TerminationTlsConfigs::empty(),
            EndpointStreamLimits::default(),
        );
        let fixture = TunnelConnectionFixture::connect().await?;
        let relay_connection = fixture.relay_connection.clone();
        let endpoint_connection = fixture.endpoint_connection.clone();

        let handle_stream = async {
            let (send, recv) = timeout(Duration::from_secs(1), endpoint_connection.accept_stream())
                .await
                .map_err(|_| timeout_error("handler should accept a tunnel stream"))?
                .map_err(io::Error::other)?;
            stream_handler.handle(endpoint_stream(send, recv)).await
        };
        let request_stream =
            request_tls_response_over_tunnel(relay_connection, &backend_cert, requested_hostname);
        let ((), response) = tokio::try_join!(handle_stream, request_stream)?;
        assert_eq!(response, *b"pong");

        backend_task
            .await
            .map_err(|error| join_error("backend task failed", error))??;
        Ok(())
    }

    async fn assert_rejected_stream_without_spawning_handler(
        services: Vec<ServiceConfig>,
        requested_hostname: &str,
        assert_handler_result: impl FnOnce(io::Result<()>),
    ) -> io::Result<()> {
        let stream_handler = TunnelConnectionStreamHandler::for_services(
            services,
            TerminationTlsConfigs::empty(),
            EndpointStreamLimits::default(),
        );
        let fixture = TunnelConnectionFixture::connect().await?;
        let relay_connection = fixture.relay_connection.clone();
        let endpoint_connection = fixture.endpoint_connection.clone();
        let client_hello = build_client_hello(requested_hostname)?;

        let handle_stream = async {
            let (send, recv) = timeout(Duration::from_secs(1), endpoint_connection.accept_stream())
                .await
                .map_err(|_| timeout_error("handler should accept a tunnel stream"))?
                .map_err(io::Error::other)?;
            stream_handler.handle(endpoint_stream(send, recv)).await
        };
        let drive_rejected_stream = async {
            let (mut tunnel_send, mut tunnel_recv) =
                timeout(Duration::from_secs(1), relay_connection.open_stream())
                    .await
                    .map_err(|_| timeout_error("test should open a tunnel stream"))?
                    .map_err(io::Error::other)?;
            tunnel_send
                .write_all(&internal_stream_bytes(&client_hello))
                .await?;
            tunnel_send.shutdown().await?;

            if let Ok(Ok(response)) =
                timeout(Duration::from_secs(1), read_to_end(&mut tunnel_recv, 1)).await
            {
                assert!(response.is_empty());
            }

            Ok::<(), io::Error>(())
        };
        let (handler_result, drive_result) = tokio::join!(handle_stream, drive_rejected_stream);
        drive_result?;
        assert_handler_result(handler_result);
        Ok(())
    }

    async fn assert_forwarded_stream(
        mut services: Vec<ServiceConfig>,
        requested_hostname: &str,
    ) -> io::Result<()> {
        let (backend_cert, backend_key) = make_self_signed_cert(requested_hostname)?;
        let (backend_address, backend_task) = spawn_tls_backend(
            private_key_from_der(&backend_key),
            backend_cert.clone(),
            *b"pong",
        )
        .await?;
        for service in &mut services {
            if service.backend_address == backend_placeholder() {
                service.backend_address = backend_address.clone();
            }
        }

        let stream_handler = TunnelConnectionStreamHandler::for_services(
            services,
            TerminationTlsConfigs::empty(),
            EndpointStreamLimits::default(),
        );
        let fixture = TunnelConnectionFixture::connect().await?;
        let relay_connection = fixture.relay_connection.clone();
        let endpoint_connection = fixture.endpoint_connection.clone();

        let stream_handler_task = tokio::spawn(async move {
            let (send, recv) = timeout(Duration::from_secs(1), endpoint_connection.accept_stream())
                .await
                .map_err(|_| timeout_error("handler should accept a tunnel stream"))?
                .map_err(io::Error::other)?;
            stream_handler.handle(endpoint_stream(send, recv)).await
        });

        let response =
            request_tls_response_over_tunnel(relay_connection, &backend_cert, requested_hostname)
                .await?;
        assert_eq!(response, *b"pong");

        backend_task
            .await
            .map_err(|error| join_error("backend task failed", error))??;
        stream_handler_task
            .await
            .map_err(|error| join_error("stream handler task failed", error))??;
        Ok(())
    }

    async fn assert_rejected_stream(
        services: Vec<ServiceConfig>,
        requested_hostname: &str,
        assert_handler_result: impl FnOnce(io::Result<()>) + Send + 'static,
        expected_series: &[(&str, f64)],
    ) -> io::Result<()> {
        let metrics = EndpointMetrics::new(false);
        let stream_handler = TunnelConnectionStreamHandler::for_services(
            services,
            TerminationTlsConfigs::empty(),
            EndpointStreamLimits::default(),
        )
        .with_metrics(metrics.clone());
        let fixture = TunnelConnectionFixture::connect().await?;
        let relay_connection = fixture.relay_connection.clone();
        let endpoint_connection = fixture.endpoint_connection.clone();
        let client_hello = build_client_hello(requested_hostname)?;

        let stream_handler_task = tokio::spawn(async move {
            let (send, recv) = timeout(Duration::from_secs(1), endpoint_connection.accept_stream())
                .await
                .map_err(|_| timeout_error("handler should accept a tunnel stream"))?
                .map_err(io::Error::other)?;
            assert_handler_result(stream_handler.handle(endpoint_stream(send, recv)).await);
            Ok::<(), io::Error>(())
        });

        let (mut tunnel_send, mut tunnel_recv) =
            timeout(Duration::from_secs(1), relay_connection.open_stream())
                .await
                .map_err(|_| timeout_error("test should open a tunnel stream"))?
                .map_err(io::Error::other)?;
        tunnel_send
            .write_all(&internal_stream_bytes(&client_hello))
            .await?;
        tunnel_send.shutdown().await?;

        if let Ok(Ok(response)) =
            timeout(Duration::from_secs(1), read_to_end(&mut tunnel_recv, 1)).await
        {
            assert!(response.is_empty());
        }

        stream_handler_task
            .await
            .map_err(|error| join_error("stream handler task failed", error))??;
        assert_series(&metrics, expected_series);
        Ok(())
    }

    fn assert_series(metrics: &EndpointMetrics, expected: &[(&str, f64)]) {
        let text = metrics.render();
        for (series, value) in expected {
            assert_eq!(sample(&text, series), Some(*value), "{series}\n{text}");
        }
    }

    async fn spawn_tls_backend(
        private_key: PrivateKeyDer<'static>,
        certificate: CertificateDer<'static>,
        response: [u8; 4],
    ) -> io::Result<(String, JoinHandle<io::Result<()>>)> {
        let listener = TcpListener::bind(localhost(0)).await?;
        let address = listener.local_addr()?.to_string();
        let acceptor = TlsAcceptor::from(Arc::new(
            crate::crypto::server_config_builder()
                .with_no_client_auth()
                .with_single_cert(vec![certificate], private_key)
                .map_err(io::Error::other)?,
        ));

        let task = tokio::spawn(async move {
            let (tcp_stream, _) = timeout(Duration::from_secs(1), listener.accept())
                .await
                .map_err(|_| timeout_error("backend should accept a forwarded connection"))??;
            let mut tls_stream = timeout(Duration::from_secs(1), acceptor.accept(tcp_stream))
                .await
                .map_err(|_| timeout_error("backend TLS handshake should complete"))?
                .map_err(io::Error::other)?;
            let mut request = [0_u8; 4];
            timeout(Duration::from_secs(1), tls_stream.read_exact(&mut request))
                .await
                .map_err(|_| timeout_error("backend should receive request bytes"))??;
            assert_eq!(&request, b"ping");
            timeout(Duration::from_secs(1), tls_stream.write_all(&response))
                .await
                .map_err(|_| timeout_error("backend should send response bytes"))??;
            timeout(Duration::from_secs(1), tls_stream.shutdown())
                .await
                .map_err(|_| timeout_error("backend should close cleanly"))??;
            Ok::<(), io::Error>(())
        });

        Ok((address, task))
    }

    async fn request_tls_response_over_tunnel(
        relay_connection: Arc<RelayTunnel>,
        backend_cert: &CertificateDer<'static>,
        requested_hostname: &str,
    ) -> io::Result<[u8; 4]> {
        let (mut send, recv) = timeout(Duration::from_secs(1), relay_connection.open_stream())
            .await
            .map_err(|_| timeout_error("test should open a tunnel stream"))?
            .map_err(io::Error::other)?;
        let framing = internal_stream_bytes(&[]);
        send.write_all(&framing).await?;
        send.flush().await?;
        let connector = TlsConnector::from(Arc::new(
            crate::crypto::client_config_builder()
                .with_root_certificates(root_store_with(backend_cert)?)
                .with_no_client_auth(),
        ));
        let server_name =
            ServerName::try_from(requested_hostname.to_owned()).map_err(io::Error::other)?;
        let mut tls_stream = timeout(
            Duration::from_secs(1),
            connector.connect(server_name, TestTunnelStream::new(send, recv)),
        )
        .await
        .map_err(|_| timeout_error("TLS handshake over the tunnel should complete"))?
        .map_err(io::Error::other)?;
        timeout(Duration::from_secs(1), tls_stream.write_all(b"ping"))
            .await
            .map_err(|_| timeout_error("TLS client should send request bytes"))??;

        let mut response = [0_u8; 4];
        timeout(Duration::from_secs(1), tls_stream.read_exact(&mut response))
            .await
            .map_err(|_| timeout_error("TLS client should receive response bytes"))??;
        timeout(Duration::from_secs(1), tls_stream.shutdown())
            .await
            .map_err(|_| timeout_error("TLS client should close cleanly"))??;

        Ok(response)
    }

    struct TunnelConnectionFixture {
        _relay_endpoint: Endpoint,
        _endpoint_quic: Endpoint,
        relay_connection: Arc<RelayTunnel>,
        endpoint_connection: EndpointPeer,
        budget: Arc<Semaphore>,
    }

    impl TunnelConnectionFixture {
        async fn connect() -> io::Result<Self> {
            Self::connect_with_permits(1024).await
        }

        /// Connect with `permits` Endpoint-instance permits backing Visitor credit.
        async fn connect_with_permits(permits: usize) -> io::Result<Self> {
            let budget = Arc::new(Semaphore::new(permits));
            let (certificate, private_key) = make_self_signed_cert("tunnel.example.test")?;
            let identity = generate_endpoint_identity().map_err(io::Error::other)?;
            let relay_endpoint = Endpoint::server(
                test_relay_tunnel_config(
                    vec![certificate.clone()],
                    private_key_from_der(&private_key),
                    std::slice::from_ref(&identity.endpoint_identity),
                )
                .map_err(io::Error::other)?,
                localhost(0),
            )
            .map_err(io::Error::other)?;
            let relay_addr = relay_endpoint.local_addr()?;

            let mut endpoint_quic = Endpoint::client(localhost(0)).map_err(io::Error::other)?;
            endpoint_quic.set_default_client_config(
                make_endpoint_tunnel_h3_config(
                    root_store_with(&certificate)?,
                    crate::tls_material::certificate_chain_from_pem(
                        identity.certificate_pem.as_bytes(),
                    )
                    .map_err(io::Error::other)?,
                    crate::tls_material::private_key_from_pem(identity.private_key_pem.as_bytes())
                        .map_err(io::Error::other)?,
                )
                .map_err(io::Error::other)?,
            );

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
            let (relay_connection, endpoint_connection) =
                establish_peers_with_budget(relay_connection, endpoint_connection, budget.clone())
                    .await?;

            Ok(Self {
                _relay_endpoint: relay_endpoint,
                _endpoint_quic: endpoint_quic,
                relay_connection,
                endpoint_connection,
                budget,
            })
        }
    }

    fn backend_placeholder() -> String {
        "__backend__".to_owned()
    }

    async fn unused_localhost_address() -> io::Result<SocketAddr> {
        let listener = TcpListener::bind(localhost(0)).await?;
        let address = listener.local_addr()?;
        drop(listener);
        Ok(address)
    }

    fn build_client_hello(server_name: &str) -> io::Result<Vec<u8>> {
        let trusted_cert =
            generate_simple_self_signed(vec!["localhost".to_owned()]).map_err(io::Error::other)?;
        let cert_der = CertificateDer::from(trusted_cert.cert);
        let mut roots = RootCertStore::empty();
        roots.add(cert_der).map_err(io::Error::other)?;

        let config = crate::crypto::client_config_builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut connection = ClientConnection::new(
            Arc::new(config),
            ServerName::try_from(server_name.to_owned()).map_err(io::Error::other)?,
        )
        .map_err(io::Error::other)?;
        let mut bytes = Vec::new();
        connection.write_tls(&mut bytes)?;
        Ok(bytes)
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

    fn root_store_with(certificate: &CertificateDer<'static>) -> io::Result<RootCertStore> {
        let mut roots = RootCertStore::empty();
        roots.add(certificate.clone()).map_err(io::Error::other)?;
        Ok(roots)
    }

    #[derive(Clone, Default)]
    struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

    struct BufferWriter(SharedBuffer);

    impl SharedBuffer {
        fn read(&self) -> String {
            String::from_utf8(self.0.lock().expect("buffer mutex poisoned").clone())
                .expect("runtime log output must be valid UTF-8")
        }
    }

    impl std::io::Write for BufferWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .0
                .lock()
                .expect("buffer mutex poisoned")
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'writer> MakeWriter<'writer> for SharedBuffer {
        type Writer = BufferWriter;

        fn make_writer(&'writer self) -> Self::Writer {
            BufferWriter(self.clone())
        }
    }

    async fn capture_logs_with_wait<Fut>(
        level: LogLevel,
        needle: &str,
        action: Fut,
    ) -> io::Result<String>
    where
        Fut: std::future::Future<Output = io::Result<()>>,
    {
        let _lock = LOG_CAPTURE_LOCK.lock().await;
        let _ = crate::runtime_log::install(level, crate::LogFormat::Text);
        let buffer = SharedBuffer::default();
        let subscriber = tracing_subscriber::registry()
            .with(level_filter(level))
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(buffer.clone())
                    .with_ansi(false)
                    .without_time()
                    .with_target(false)
                    // Hide Runewarp trace spans, as the shipped log layer does.
                    .with_filter(tracing_subscriber::filter::filter_fn(
                        crate::trace_export::visible_to_logs,
                    )),
            );
        let _guard = tracing::subscriber::set_default(subscriber);
        action.await?;
        timeout(Duration::from_secs(5), async {
            loop {
                if buffer.read().contains(needle) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .map_err(|_| timeout_error("expected log line to be emitted within timeout"))?;
        Ok(buffer.read())
    }

    fn level_filter(level: LogLevel) -> LevelFilter {
        match level {
            LogLevel::Off => LevelFilter::OFF,
            LogLevel::Error => LevelFilter::ERROR,
            LogLevel::Warn => LevelFilter::WARN,
            LogLevel::Info => LevelFilter::INFO,
            LogLevel::Debug => LevelFilter::DEBUG,
            LogLevel::Trace => LevelFilter::TRACE,
        }
    }

    fn timeout_error(message: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::TimedOut, message)
    }

    fn join_error(context: &'static str, error: tokio::task::JoinError) -> io::Error {
        io::Error::other(format!("{context}: {error}"))
    }

    struct TestTunnelStream {
        send: SendStream,
        recv: RecvStream,
    }

    impl TestTunnelStream {
        fn new(send: SendStream, recv: RecvStream) -> Self {
            Self { send, recv }
        }
    }

    impl AsyncRead for TestTunnelStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.recv).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for TestTunnelStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.send)
                .poll_write(cx, buf)
                .map(|result| result.map_err(io::Error::other))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.send)
                .poll_flush(cx)
                .map(|result| result.map_err(io::Error::other))
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.send)
                .poll_shutdown(cx)
                .map(|result| result.map_err(io::Error::other))
        }
    }

    // ---- TLS termination tests ----

    #[tokio::test]
    async fn terminates_tls_and_forwards_plaintext_to_backend() -> io::Result<()> {
        let hostname = "app.example.test";
        let (service_cert, public_key) = make_self_signed_cert(hostname)?;
        let tls_config = Arc::new(
            crate::crypto::server_config_builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![service_cert.clone()],
                    private_key_from_der(&public_key),
                )
                .map_err(io::Error::other)?,
        );

        // Plain-TCP backend (receives decrypted data)
        let backend_listener = TcpListener::bind(localhost(0)).await?;
        let backend_address = backend_listener.local_addr()?.to_string();
        let expected_proxy_header = crate::VisitorTcpAddresses {
            source: "192.0.2.10:12345".parse().unwrap(),
            destination: "198.51.100.20:443".parse().unwrap(),
        }
        .encode_proxy_v2();
        let backend_task = tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let (mut backend_stream, _) =
                timeout(Duration::from_secs(1), backend_listener.accept())
                    .await
                    .map_err(|_| timeout_error("backend should accept a forwarded connection"))??;
            let mut proxy_header = vec![0_u8; expected_proxy_header.len()];
            backend_stream.read_exact(&mut proxy_header).await?;
            assert_eq!(proxy_header, expected_proxy_header);
            let mut request = [0_u8; 4];
            timeout(
                Duration::from_secs(1),
                backend_stream.read_exact(&mut request),
            )
            .await
            .map_err(|_| timeout_error("backend should receive request bytes"))??;
            assert_eq!(&request, b"ping");
            timeout(Duration::from_secs(1), backend_stream.write_all(b"pong"))
                .await
                .map_err(|_| timeout_error("backend should send response bytes"))??;
            timeout(Duration::from_secs(1), backend_stream.shutdown())
                .await
                .map_err(|_| timeout_error("backend should close cleanly"))??;
            Ok::<(), io::Error>(())
        });

        let services = vec![ServiceConfig {
            name: "svc-22".to_owned(),
            public_hostnames: Some(vec![public_hostname(hostname).into()]),
            backend_address,
            tls_mode: EndpointTlsMode::Terminate,
            proxy_protocol: Some(crate::ProxyProtocolVersion::V2),
            certificate: None,
        }];
        let mut tls_configs = crate::hostname::PublicHostnameMap::default();
        tls_configs
            .insert(
                crate::PublicHostnamePattern::try_from(hostname).unwrap(),
                tls_config.clone(),
            )
            .unwrap();
        let metrics = EndpointMetrics::new(false);
        let stream_handler = TunnelConnectionStreamHandler::for_services(
            services,
            TerminationTlsConfigs::new(tls_configs, HashMap::new()),
            EndpointStreamLimits::default(),
        )
        .with_metrics(metrics.clone());

        let fixture = TunnelConnectionFixture::connect().await?;
        let relay_connection = fixture.relay_connection.clone();
        let endpoint_connection = fixture.endpoint_connection.clone();

        let stream_handler_task = tokio::spawn(async move {
            let (send, recv) = timeout(Duration::from_secs(1), endpoint_connection.accept_stream())
                .await
                .map_err(|_| timeout_error("handler should accept a tunnel stream"))?
                .map_err(io::Error::other)?;
            stream_handler.handle(endpoint_stream(send, recv)).await
        });

        // The tunnel sends a real TLS connection that trusts the test Service certificate
        let response = request_plaintext_response_over_terminated_tunnel(
            relay_connection,
            &service_cert,
            hostname,
        )
        .await?;
        assert_eq!(response, *b"pong");

        backend_task
            .await
            .map_err(|error| join_error("backend task failed", error))??;
        stream_handler_task
            .await
            .map_err(|error| join_error("stream handler task failed", error))??;
        // Terminate mode counts plaintext, including the regenerated PROXY v2 header.
        let proxy_header_len = crate::VisitorTcpAddresses {
            source: "192.0.2.10:12345".parse().unwrap(),
            destination: "198.51.100.20:443".parse().unwrap(),
        }
        .encode_proxy_v2()
        .len();
        assert_series(
            &metrics,
            &[
                (
                    r#"runewarp_endpoint_backend_bytes_total{direction="to_backend"}"#,
                    (proxy_header_len + 4) as f64,
                ),
                (
                    r#"runewarp_endpoint_backend_bytes_total{direction="from_backend"}"#,
                    4.0,
                ),
                ("runewarp_endpoint_visitors_active", 0.0),
            ],
        );
        Ok(())
    }

    #[tokio::test]
    async fn passthrough_counts_backend_socket_bytes_in_both_directions() -> io::Result<()> {
        for proxy_protocol in [None, Some(crate::ProxyProtocolVersion::V2)] {
            let client_hello = build_client_hello("app.example.test")?;
            let backend_listener = TcpListener::bind(localhost(0)).await?;
            let backend_address = backend_listener.local_addr()?.to_string();
            let backend_task = tokio::spawn(async move {
                let (mut backend_stream, _) =
                    timeout(Duration::from_secs(1), backend_listener.accept())
                        .await
                        .map_err(|_| timeout_error("backend should accept"))??;
                let mut received = Vec::new();
                // The Visitor half-closes first; the backend still answers afterwards.
                backend_stream.read_to_end(&mut received).await?;
                backend_stream.write_all(b"response-bytes").await?;
                backend_stream.shutdown().await?;
                Ok::<_, io::Error>(received.len())
            });
            let metrics = EndpointMetrics::new(false);
            let stream_handler = TunnelConnectionStreamHandler::for_services(
                vec![ServiceConfig {
                    name: "svc-23".to_owned(),
                    public_hostnames: None,
                    backend_address,
                    tls_mode: EndpointTlsMode::Passthrough,
                    proxy_protocol,
                    certificate: None,
                }],
                TerminationTlsConfigs::empty(),
                EndpointStreamLimits::default(),
            )
            .with_metrics(metrics.clone());
            let fixture = TunnelConnectionFixture::connect().await?;
            let endpoint_connection = fixture.endpoint_connection.clone();
            let handler_task = tokio::spawn(async move {
                let (send, recv) =
                    timeout(Duration::from_secs(1), endpoint_connection.accept_stream())
                        .await
                        .map_err(|_| timeout_error("handler should accept a tunnel stream"))?
                        .map_err(io::Error::other)?;
                stream_handler.handle(endpoint_stream(send, recv)).await
            });
            let (mut send, mut recv) = timeout(
                Duration::from_secs(1),
                fixture.relay_connection.open_stream(),
            )
            .await
            .map_err(|_| timeout_error("test should open a tunnel stream"))?
            .map_err(io::Error::other)?;
            send.write_all(&internal_stream_bytes(&client_hello))
                .await?;
            send.write_all(b"ping").await?;
            send.shutdown().await?;
            let response = timeout(Duration::from_secs(1), read_to_end(&mut recv, 64))
                .await
                .map_err(|_| timeout_error("response should reach the Relay"))?
                .map_err(io::Error::other)?;
            assert_eq!(response, b"response-bytes");
            let received = backend_task
                .await
                .map_err(|error| join_error("backend task failed", error))??;
            handler_task
                .await
                .map_err(|error| join_error("stream handler task failed", error))??;
            let proxy_header_len = if proxy_protocol.is_some() {
                internal_stream_bytes(&[]).len()
            } else {
                0
            };
            assert_eq!(received, proxy_header_len + client_hello.len() + 4);
            assert_series(
                &metrics,
                &[
                    (
                        r#"runewarp_endpoint_backend_bytes_total{direction="to_backend"}"#,
                        received as f64,
                    ),
                    (
                        r#"runewarp_endpoint_backend_bytes_total{direction="from_backend"}"#,
                        14.0,
                    ),
                    (
                        "runewarp_endpoint_backend_connect_duration_seconds_count",
                        1.0,
                    ),
                    ("runewarp_endpoint_visitors_handled_total", 1.0),
                    ("runewarp_endpoint_visitors_active", 0.0),
                ],
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn relay_reset_toward_the_backend_ends_the_stream_while_the_backend_stays_open()
    -> io::Result<()> {
        let proxied = ProxiedPassthrough::start().await?;
        // Dropping the Relay send half without FIN resets the direction toward the backend.
        drop(proxied.relay_send);
        assert_passthrough_ended(proxied.handler_task, &proxied.metrics).await?;
        assert_credit_reusable(&proxied.fixture).await
    }

    #[tokio::test]
    async fn backend_tcp_reset_ends_the_stream_while_the_relay_stays_open() -> io::Result<()> {
        let proxied = ProxiedPassthrough::start().await?;
        proxied.backend.set_zero_linger()?;
        drop(proxied.backend);
        assert_passthrough_ended(proxied.handler_task, &proxied.metrics).await?;
        // The reset reaches the Relay as a read failure, so a Relay proxy drops its halves too.
        // QUIC issues new stream credit only once both peers finish the old stream.
        drop(proxied.relay_send);
        drop(proxied.relay_recv);
        assert_credit_reusable(&proxied.fixture).await
    }

    #[tokio::test]
    async fn tunnel_connection_loss_ends_the_stream_while_the_backend_stays_open() -> io::Result<()>
    {
        let proxied = ProxiedPassthrough::start().await?;
        proxied.fixture.relay_connection.close(b"lost");
        assert_passthrough_ended(proxied.handler_task, &proxied.metrics).await
    }

    #[tokio::test]
    async fn tunnel_connection_loss_after_relay_fin_ends_the_stream_while_the_backend_stays_open()
    -> io::Result<()> {
        let mut proxied = ProxiedPassthrough::start().await?;
        proxied.relay_send.shutdown().await?;
        let eof = timeout(Duration::from_secs(1), proxied.backend.read(&mut [0_u8; 1]))
            .await
            .map_err(|_| timeout_error("the Relay FIN should reach the backend"))??;
        assert_eq!(eof, 0);
        // Only the idle backend-to-Tunnel direction is left when the connection goes.
        proxied.fixture.relay_connection.close(b"lost");
        assert_passthrough_ended(proxied.handler_task, &proxied.metrics).await
    }

    #[tokio::test]
    async fn terminated_tunnel_connection_loss_after_visitor_half_close_ends_the_stream_while_the_backend_stays_open()
    -> io::Result<()> {
        let mut proxied = ProxiedTerminated::start().await?;
        proxied.visitor_tls.shutdown().await?;
        let eof = timeout(Duration::from_secs(1), proxied.backend.read(&mut [0_u8; 1]))
            .await
            .map_err(|_| timeout_error("the Visitor TLS half-close should reach the backend"))??;
        assert_eq!(eof, 0);
        assert_series(
            &proxied.metrics,
            &[("runewarp_endpoint_visitors_active", 1.0)],
        );
        assert_eq!(proxied.fixture.budget.available_permits(), 0);

        // Only the idle backend-to-Visitor direction is left when the Tunnel connection goes.
        proxied.fixture.relay_connection.close(b"lost");
        let result = timeout(Duration::from_secs(2), proxied.handler_task)
            .await
            .map_err(|_| timeout_error("the terminated stream should end promptly"))?
            .map_err(|error| join_error("stream handler task failed", error))?;
        let error = result.expect_err("Tunnel connection loss should return an error");
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(error.to_string(), "Tunnel connection closed");

        assert_series(
            &proxied.metrics,
            &[("runewarp_endpoint_visitors_active", 0.0)],
        );
        assert_eq!(
            proxied.fixture.budget.available_permits(),
            1,
            "stream capacity permit should return to the Endpoint budget"
        );

        // Writing to the Local backend socket fails once the Endpoint drops its TCP half.
        timeout(Duration::from_secs(2), async {
            while proxied.backend.write_all(b"x").await.is_ok() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .map_err(|_| timeout_error("backend TCP socket should close promptly"))?;
        Ok(())
    }

    #[tokio::test]
    async fn terminated_visitor_half_close_still_receives_backend_response() -> io::Result<()> {
        let mut proxied = ProxiedTerminated::start().await?;
        proxied.visitor_tls.shutdown().await?;
        let eof = timeout(Duration::from_secs(1), proxied.backend.read(&mut [0_u8; 1]))
            .await
            .map_err(|_| timeout_error("the Visitor TLS half-close should reach the backend"))??;
        assert_eq!(eof, 0);

        timeout(Duration::from_secs(1), proxied.backend.write_all(b"pong"))
            .await
            .map_err(|_| timeout_error("backend should send response after half-close"))??;
        timeout(Duration::from_secs(1), proxied.backend.shutdown())
            .await
            .map_err(|_| timeout_error("backend should close cleanly"))??;

        let mut response = Vec::new();
        timeout(
            Duration::from_secs(1),
            proxied.visitor_tls.read_to_end(&mut response),
        )
        .await
        .map_err(|_| timeout_error("Visitor should receive response to EOF"))??;
        assert_eq!(response, b"pong");

        timeout(Duration::from_secs(2), proxied.handler_task)
            .await
            .map_err(|_| timeout_error("handler should finish cleanly after both halves close"))?
            .map_err(|error| join_error("stream handler task failed", error))??;
        assert_series(
            &proxied.metrics,
            &[("runewarp_endpoint_visitors_active", 0.0)],
        );
        drop(proxied.visitor_tls);
        assert_credit_reusable(&proxied.fixture).await
    }

    /// One Terminate-mode Visitor stream proxied to a connected plaintext backend. Each peer stays
    /// open and idle until a test acts on it.
    struct ProxiedTerminated {
        handler_task: JoinHandle<io::Result<()>>,
        metrics: EndpointMetrics,
        visitor_tls: tokio_rustls::client::TlsStream<TestTunnelStream>,
        backend: tokio::net::TcpStream,
        fixture: TunnelConnectionFixture,
    }

    impl ProxiedTerminated {
        async fn start() -> io::Result<Self> {
            let hostname = "app.example.test";
            let (service_cert, service_key) = make_self_signed_cert(hostname)?;
            let tls_config = Arc::new(
                crate::crypto::server_config_builder()
                    .with_no_client_auth()
                    .with_single_cert(
                        vec![service_cert.clone()],
                        private_key_from_der(&service_key),
                    )
                    .map_err(io::Error::other)?,
            );
            let mut tls_configs = crate::hostname::PublicHostnameMap::default();
            tls_configs
                .insert(
                    crate::PublicHostnamePattern::try_from(hostname).expect("valid pattern"),
                    tls_config,
                )
                .expect("unique pattern");
            let backend_listener = TcpListener::bind(localhost(0)).await?;
            let metrics = EndpointMetrics::new(false);
            let stream_handler = TunnelConnectionStreamHandler::for_services(
                vec![ServiceConfig {
                    name: "svc-24-term".to_owned(),
                    public_hostnames: Some(vec![public_hostname(hostname).into()]),
                    backend_address: backend_listener.local_addr()?.to_string(),
                    tls_mode: EndpointTlsMode::Terminate,
                    proxy_protocol: None,
                    certificate: None,
                }],
                TerminationTlsConfigs::new(tls_configs, HashMap::new()),
                EndpointStreamLimits::default(),
            )
            .with_metrics(metrics.clone());
            // One permit: the stream holds the Endpoint's only Visitor credit.
            let fixture = TunnelConnectionFixture::connect_with_permits(1).await?;
            let endpoint_connection = fixture.endpoint_connection.clone();
            let handler_task = tokio::spawn(async move {
                let (send, recv) =
                    timeout(Duration::from_secs(1), endpoint_connection.accept_stream())
                        .await
                        .map_err(|_| timeout_error("handler should accept a tunnel stream"))??;
                let connection_closed = endpoint_connection.closed().await;
                stream_handler
                    .handle_traced(
                        endpoint_stream(send, recv),
                        super::endpoint_visitor_span(),
                        connection_closed,
                    )
                    .await
            });
            let (mut relay_send, relay_recv) = timeout(
                Duration::from_secs(1),
                fixture.relay_connection.open_stream(),
            )
            .await
            .map_err(|_| timeout_error("test should open a tunnel stream"))??;
            relay_send.write_all(&internal_stream_bytes(&[])).await?;
            relay_send.flush().await?;
            let connector = TlsConnector::from(Arc::new(
                crate::crypto::client_config_builder()
                    .with_root_certificates(root_store_with(&service_cert)?)
                    .with_no_client_auth(),
            ));
            let server_name =
                ServerName::try_from(hostname.to_owned()).map_err(io::Error::other)?;
            let mut visitor_tls = timeout(
                Duration::from_secs(1),
                connector.connect(server_name, TestTunnelStream::new(relay_send, relay_recv)),
            )
            .await
            .map_err(|_| timeout_error("TLS handshake over the tunnel should complete"))?
            .map_err(io::Error::other)?;
            timeout(Duration::from_secs(1), visitor_tls.write_all(b"ping"))
                .await
                .map_err(|_| timeout_error("TLS client should send request bytes"))??;
            let (mut backend, _) = timeout(Duration::from_secs(1), backend_listener.accept())
                .await
                .map_err(|_| timeout_error("backend should accept"))??;
            let mut forwarded = [0_u8; 4];
            timeout(Duration::from_secs(1), backend.read_exact(&mut forwarded))
                .await
                .map_err(|_| timeout_error("backend should receive plaintext request"))??;
            assert_eq!(&forwarded, b"ping");
            assert_series(&metrics, &[("runewarp_endpoint_visitors_active", 1.0)]);
            assert_eq!(fixture.budget.available_permits(), 0);
            Ok(Self {
                handler_task,
                metrics,
                visitor_tls,
                backend,
                fixture,
            })
        }
    }

    /// One passthrough Visitor stream proxied to a connected backend. Each peer stays open and
    /// idle until a test acts on it.
    struct ProxiedPassthrough {
        handler_task: JoinHandle<io::Result<()>>,
        metrics: EndpointMetrics,
        relay_send: SendStream,
        relay_recv: RecvStream,
        backend: tokio::net::TcpStream,
        fixture: TunnelConnectionFixture,
    }

    impl ProxiedPassthrough {
        async fn start() -> io::Result<Self> {
            let client_hello = build_client_hello("app.example.test")?;
            let backend_listener = TcpListener::bind(localhost(0)).await?;
            let metrics = EndpointMetrics::new(false);
            let stream_handler = TunnelConnectionStreamHandler::for_services(
                vec![ServiceConfig {
                    name: "svc-24".to_owned(),
                    public_hostnames: None,
                    backend_address: backend_listener.local_addr()?.to_string(),
                    tls_mode: EndpointTlsMode::Passthrough,
                    proxy_protocol: None,
                    certificate: None,
                }],
                TerminationTlsConfigs::empty(),
                EndpointStreamLimits::default(),
            )
            .with_metrics(metrics.clone());
            // One permit: the stream holds the Endpoint's only Visitor credit.
            let fixture = TunnelConnectionFixture::connect_with_permits(1).await?;
            let endpoint_connection = fixture.endpoint_connection.clone();
            let handler_task = tokio::spawn(async move {
                let (send, recv) =
                    timeout(Duration::from_secs(1), endpoint_connection.accept_stream())
                        .await
                        .map_err(|_| timeout_error("handler should accept a tunnel stream"))??;
                let connection_closed = endpoint_connection.closed().await;
                stream_handler
                    .handle_traced(
                        endpoint_stream(send, recv),
                        super::endpoint_visitor_span(),
                        connection_closed,
                    )
                    .await
            });
            let (mut relay_send, relay_recv) = timeout(
                Duration::from_secs(1),
                fixture.relay_connection.open_stream(),
            )
            .await
            .map_err(|_| timeout_error("test should open a tunnel stream"))??;
            relay_send
                .write_all(&internal_stream_bytes(&client_hello))
                .await?;
            let (mut backend, _) = timeout(Duration::from_secs(1), backend_listener.accept())
                .await
                .map_err(|_| timeout_error("backend should accept"))??;
            let mut forwarded = vec![0_u8; client_hello.len()];
            timeout(Duration::from_secs(1), backend.read_exact(&mut forwarded))
                .await
                .map_err(|_| timeout_error("backend should receive the ClientHello"))??;
            assert_series(&metrics, &[("runewarp_endpoint_visitors_active", 1.0)]);
            Ok(Self {
                handler_task,
                metrics,
                relay_send,
                relay_recv,
                backend,
                fixture,
            })
        }
    }

    /// The Endpoint's only Visitor credit returned: the Relay can place another Visitor stream.
    async fn assert_credit_reusable(fixture: &TunnelConnectionFixture) -> io::Result<()> {
        let (_send, _recv) = timeout(
            Duration::from_secs(2),
            fixture.relay_connection.open_stream(),
        )
        .await
        .map_err(|_| timeout_error("released credit should admit another Visitor stream"))??;
        timeout(
            Duration::from_secs(2),
            fixture.endpoint_connection.accept_stream(),
        )
        .await
        .map_err(|_| timeout_error("the Endpoint should accept the next Visitor stream"))??;
        Ok(())
    }

    /// The proxied stream ends promptly with an error and releases its Visitor. Callers keep
    /// every peer they did not act on open until this returns.
    async fn assert_passthrough_ended(
        handler_task: JoinHandle<io::Result<()>>,
        metrics: &EndpointMetrics,
    ) -> io::Result<()> {
        let result = timeout(Duration::from_secs(2), handler_task)
            .await
            .map_err(|_| timeout_error("the proxied stream should end promptly"))?
            .map_err(|error| join_error("stream handler task failed", error))?;
        assert!(result.is_err(), "a failed direction is an error");
        assert_series(metrics, &[("runewarp_endpoint_visitors_active", 0.0)]);
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn acme_challenge_success_survives_a_lingering_validator() -> io::Result<()> {
        assert_acme_success_after_handshake(false).await
    }

    #[tokio::test(flavor = "current_thread")]
    async fn acme_challenge_success_survives_a_resetting_validator() -> io::Result<()> {
        assert_acme_success_after_handshake(true).await
    }

    async fn assert_acme_success_after_handshake(reset: bool) -> io::Result<()> {
        let hostname = "app.example.test";
        let (certificate, key) = make_self_signed_cert(hostname)?;
        let mut challenge_config = crate::crypto::server_config_builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], private_key_from_der(&key))
            .map_err(io::Error::other)?;
        challenge_config.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];
        let handler = TunnelConnectionStreamHandler::for_services(
            vec![ServiceConfig {
                name: "svc-25".to_owned(),
                public_hostnames: Some(vec![public_hostname(hostname).into()]),
                backend_address: "127.0.0.1:9".to_owned(),
                tls_mode: EndpointTlsMode::Terminate,
                proxy_protocol: None,
                certificate: None,
            }],
            TerminationTlsConfigs::new(
                crate::hostname::PublicHostnameMap::default(),
                HashMap::from([(hostname.to_owned(), Arc::new(challenge_config))]),
            ),
            EndpointStreamLimits {
                acme_challenge_handshake_timeout: Duration::from_millis(200),
                ..EndpointStreamLimits::default()
            },
        );
        let output =
            capture_logs_with_wait(LogLevel::Debug, "endpoint acme challenge handled", async {
                let fixture = TunnelConnectionFixture::connect().await?;
                let (mut send, recv) = fixture.relay_connection.open_stream().await?;
                send.write_all(&internal_stream_bytes(&[])).await?;
                send.flush().await?;
                let endpoint = fixture.endpoint_connection.clone();
                let task = tokio::spawn(async move {
                    let (send, recv) = endpoint.accept_stream().await?;
                    handler.handle(endpoint_stream(send, recv)).await
                });
                let mut config = crate::crypto::client_config_builder()
                    .with_root_certificates(root_store_with(&certificate)?)
                    .with_no_client_auth();
                config.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];
                let connector = TlsConnector::from(Arc::new(config));
                let name = ServerName::try_from(hostname.to_owned()).map_err(io::Error::other)?;
                let mut validator = timeout(
                    Duration::from_secs(1),
                    connector.connect(name, TestTunnelStream::new(send, recv)),
                )
                .await
                .map_err(|_| timeout_error("validator completes the handshake"))??;
                let mut byte = [0];
                assert_eq!(
                    timeout(Duration::from_secs(1), validator.read(&mut byte))
                        .await
                        .map_err(|_| timeout_error("validator receives close_notify"))??,
                    0
                );
                // Keep a lingering validator open, or reset it without a TLS close_notify.
                let _validator = if reset {
                    drop(validator);
                    None
                } else {
                    Some(validator)
                };
                let outcome = timeout(Duration::from_secs(1), task)
                    .await
                    .map_err(|_| timeout_error("challenge teardown stays bounded"))?
                    .map_err(io::Error::other)?;
                assert!(
                    outcome.is_ok(),
                    "successful handshake remains successful: {outcome:?}"
                );
                Ok(())
            })
            .await?;
        assert!(
            !output.contains("endpoint acme challenge failed"),
            "{output}"
        );
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn acme_challenge_traffic_logs_distinctly_from_terminate_routing() -> io::Result<()> {
        let hostname = "app.example.test";
        let (service_cert, public_key) = make_self_signed_cert(hostname)?;
        let default_tls_config = Arc::new(
            crate::crypto::server_config_builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![service_cert.clone()],
                    private_key_from_der(&public_key),
                )
                .map_err(io::Error::other)?,
        );
        let mut challenge_server_config = crate::crypto::server_config_builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![service_cert.clone()],
                private_key_from_der(&public_key),
            )
            .map_err(io::Error::other)?;
        challenge_server_config.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];
        let challenge_tls_config = Arc::new(challenge_server_config);

        let backend_listener = TcpListener::bind(localhost(0)).await?;
        let backend_address = backend_listener.local_addr()?.to_string();
        let backend_task = tokio::spawn(async move {
            let (mut backend_stream, _) =
                timeout(Duration::from_secs(1), backend_listener.accept())
                    .await
                    .map_err(|_| {
                        timeout_error("backend should accept ordinary terminate traffic")
                    })??;
            let mut request = [0_u8; 4];
            timeout(
                Duration::from_secs(1),
                backend_stream.read_exact(&mut request),
            )
            .await
            .map_err(|_| timeout_error("backend should receive terminate request bytes"))??;
            assert_eq!(&request, b"ping");
            timeout(Duration::from_secs(1), backend_stream.write_all(b"pong"))
                .await
                .map_err(|_| timeout_error("backend should send terminate response bytes"))??;
            timeout(Duration::from_secs(1), backend_stream.shutdown())
                .await
                .map_err(|_| timeout_error("backend should close cleanly"))??;
            Ok::<(), io::Error>(())
        });

        let services = vec![ServiceConfig {
            name: "svc-26".to_owned(),
            public_hostnames: Some(vec![public_hostname(hostname).into()]),
            backend_address,
            tls_mode: EndpointTlsMode::Terminate,
            proxy_protocol: None,
            certificate: None,
        }];
        let mut tls_configs = crate::hostname::PublicHostnameMap::default();
        tls_configs
            .insert(
                crate::PublicHostnamePattern::try_from(hostname).unwrap(),
                default_tls_config,
            )
            .unwrap();
        let mut challenge_tls_configs = HashMap::new();
        challenge_tls_configs.insert(hostname.to_owned(), challenge_tls_config);
        let stream_handler = TunnelConnectionStreamHandler::for_services(
            services,
            TerminationTlsConfigs::new(tls_configs, challenge_tls_configs),
            EndpointStreamLimits::default(),
        );

        let output = capture_logs_with_wait(
            LogLevel::Debug,
            "DEBUG endpoint acme challenge handled: public-hostname=app.example.test",
            async {
                let fixture = TunnelConnectionFixture::connect().await?;
                let relay_connection = fixture.relay_connection.clone();
                let endpoint_connection = fixture.endpoint_connection.clone();

                let stream_handler_task = tokio::spawn(async move {
                    for _ in 0..2 {
                        let (send, recv) =
                            timeout(Duration::from_secs(1), endpoint_connection.accept_stream())
                                .await
                                .map_err(|_| {
                                    timeout_error("handler should accept a tunnel stream")
                                })?
                                .map_err(io::Error::other)?;
                        stream_handler
                            .clone()
                            .handle(endpoint_stream(send, recv))
                            .await?;
                    }
                    Ok::<(), io::Error>(())
                });

                let response = request_plaintext_response_over_terminated_tunnel(
                    relay_connection.clone(),
                    &service_cert,
                    hostname,
                )
                .await?;
                assert_eq!(response, *b"pong");

                let (mut send, recv) =
                    timeout(Duration::from_secs(1), relay_connection.open_stream())
                        .await
                        .map_err(|_| timeout_error("test should open a tunnel stream"))?
                        .map_err(io::Error::other)?;
                send.write_all(&internal_stream_bytes(&[])).await?;
                send.flush().await?;
                let mut client_tls_config = crate::crypto::client_config_builder()
                    .with_root_certificates(root_store_with(&service_cert)?)
                    .with_no_client_auth();
                client_tls_config.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];
                let connector = TlsConnector::from(Arc::new(client_tls_config));
                let server_name =
                    ServerName::try_from(hostname.to_owned()).map_err(io::Error::other)?;
                let mut tls_stream = timeout(
                    Duration::from_secs(1),
                    connector.connect(server_name, TestTunnelStream::new(send, recv)),
                )
                .await
                .map_err(|_| timeout_error("ACME challenge handshake should complete"))?
                .map_err(io::Error::other)?;
                let mut byte = [0_u8; 1];
                assert_eq!(
                    timeout(Duration::from_secs(1), tls_stream.read(&mut byte))
                        .await
                        .map_err(|_| timeout_error(
                            "successful ACME challenge should end cleanly"
                        ))??,
                    0
                );
                timeout(Duration::from_secs(1), tls_stream.shutdown())
                    .await
                    .map_err(|_| timeout_error("ACME challenge client should close cleanly"))??;

                stream_handler_task
                    .await
                    .map_err(|error| join_error("stream handler task failed", error))??;
                Ok(())
            },
        )
        .await?;

        assert!(output.contains(
            "DEBUG endpoint route terminate: public-hostname=app.example.test backend-address="
        ));
        assert_eq!(
            output
                .lines()
                .filter(|line| {
                    line.contains("endpoint route terminate: public-hostname=app.example.test")
                })
                .count(),
            1
        );
        assert!(!output.contains("endpoint route unavailable"));
        backend_task.abort();
        let _ = backend_task.await;
        Ok(())
    }

    /// Makes a TLS connection over the QUIC tunnel stream, talks to a plain-TCP backend
    /// (because the Endpoint terminates TLS and forwards plaintext).
    async fn request_plaintext_response_over_terminated_tunnel(
        relay_connection: Arc<RelayTunnel>,
        service_cert: &CertificateDer<'static>,
        hostname: &str,
    ) -> io::Result<[u8; 4]> {
        let (mut send, recv) = timeout(Duration::from_secs(1), relay_connection.open_stream())
            .await
            .map_err(|_| timeout_error("test should open a tunnel stream"))?
            .map_err(io::Error::other)?;
        send.write_all(&internal_stream_bytes(&[])).await?;
        send.flush().await?;
        let connector = TlsConnector::from(Arc::new(
            crate::crypto::client_config_builder()
                .with_root_certificates(root_store_with(service_cert)?)
                .with_no_client_auth(),
        ));
        let server_name = ServerName::try_from(hostname.to_owned()).map_err(io::Error::other)?;
        let mut tls_stream = timeout(
            Duration::from_secs(1),
            connector.connect(server_name, TestTunnelStream::new(send, recv)),
        )
        .await
        .map_err(|_| timeout_error("TLS handshake over the tunnel should complete"))?
        .map_err(io::Error::other)?;
        timeout(Duration::from_secs(1), tls_stream.write_all(b"ping"))
            .await
            .map_err(|_| timeout_error("TLS client should send request bytes"))??;

        let mut response = [0_u8; 4];
        timeout(Duration::from_secs(1), tls_stream.read_exact(&mut response))
            .await
            .map_err(|_| timeout_error("TLS client should receive response bytes"))??;
        timeout(Duration::from_secs(1), tls_stream.shutdown())
            .await
            .map_err(|_| timeout_error("TLS client should close cleanly"))??;
        Ok(response)
    }

    // ---- Mixed terminate + passthrough tests ----

    /// A handler that owns both a terminating and a passthrough Service routes each stream
    /// independently: the terminating hostname gets TLS-terminated; the passthrough hostname
    /// is proxied with the original encrypted bytes intact.
    #[tokio::test]
    async fn routes_mixed_terminate_and_passthrough_services() -> io::Result<()> {
        let terminate_hostname = "app.example.test";
        let passthrough_hostname = "api.example.test";

        // TLS material for the terminating service (Endpoint terminates, backend gets plaintext)
        let (terminate_cert, terminate_key) = make_self_signed_cert(terminate_hostname)?;
        let tls_config = Arc::new(
            crate::crypto::server_config_builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![terminate_cert.clone()],
                    private_key_from_der(&terminate_key),
                )
                .map_err(io::Error::other)?,
        );

        // Plain-TCP backend for the terminating service
        let term_backend_listener = TcpListener::bind(localhost(0)).await?;
        let term_backend_address = term_backend_listener.local_addr()?.to_string();
        let term_backend_task = tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let (mut stream, _) = timeout(Duration::from_secs(1), term_backend_listener.accept())
                .await
                .map_err(|_| timeout_error("term backend should accept connection"))??;
            let mut buf = [0_u8; 4];
            timeout(Duration::from_secs(1), stream.read_exact(&mut buf))
                .await
                .map_err(|_| timeout_error("term backend should receive bytes"))??;
            assert_eq!(&buf, b"ping");
            timeout(Duration::from_secs(1), stream.write_all(b"pong"))
                .await
                .map_err(|_| timeout_error("term backend should send bytes"))??;
            timeout(Duration::from_secs(1), stream.shutdown())
                .await
                .map_err(|_| timeout_error("term backend should close cleanly"))??;
            Ok::<(), io::Error>(())
        });

        // TLS-terminating backend for the passthrough service (receives raw TLS)
        let (pass_cert, pass_key) = make_self_signed_cert(passthrough_hostname)?;
        let (pass_backend_address, pass_backend_task) =
            spawn_tls_backend(private_key_from_der(&pass_key), pass_cert.clone(), *b"pong").await?;

        let services = vec![
            ServiceConfig {
                name: "svc-27".to_owned(),
                public_hostnames: Some(vec![public_hostname(terminate_hostname).into()]),
                backend_address: term_backend_address,
                tls_mode: EndpointTlsMode::Terminate,
                proxy_protocol: None,
                certificate: None,
            },
            ServiceConfig {
                name: "svc-28".to_owned(),
                public_hostnames: Some(vec![public_hostname(passthrough_hostname).into()]),
                backend_address: pass_backend_address,
                tls_mode: EndpointTlsMode::Passthrough,
                proxy_protocol: None,
                certificate: None,
            },
        ];
        let mut tls_configs = crate::hostname::PublicHostnameMap::default();
        tls_configs
            .insert(
                crate::PublicHostnamePattern::try_from(terminate_hostname).unwrap(),
                tls_config,
            )
            .unwrap();
        let stream_handler = TunnelConnectionStreamHandler::for_services(
            services,
            TerminationTlsConfigs::new(tls_configs, HashMap::new()),
            EndpointStreamLimits::default(),
        );

        let fixture = TunnelConnectionFixture::connect().await?;
        let relay_conn_for_term = fixture.relay_connection.clone();
        let relay_conn_for_pass = fixture.relay_connection.clone();
        let endpoint_connection = fixture.endpoint_connection.clone();

        // Accept two streams concurrently on the handler side
        let handler_for_first_stream = stream_handler.clone();
        let handler_for_second_stream = stream_handler.clone();
        let first_stream_task = tokio::spawn(async move {
            let (send, recv) = timeout(Duration::from_secs(1), endpoint_connection.accept_stream())
                .await
                .map_err(|_| timeout_error("handler should accept first tunnel stream"))?
                .map_err(io::Error::other)?;
            handler_for_first_stream
                .handle(endpoint_stream(send, recv))
                .await
        });
        let fixture2 = TunnelConnectionFixture::connect().await?;
        let endpoint_connection2 = fixture2.endpoint_connection.clone();
        let relay_conn_for_pass2 = fixture2.relay_connection.clone();
        let second_stream_task = tokio::spawn(async move {
            let (send, recv) =
                timeout(Duration::from_secs(1), endpoint_connection2.accept_stream())
                    .await
                    .map_err(|_| timeout_error("handler should accept second tunnel stream"))?
                    .map_err(io::Error::other)?;
            handler_for_second_stream
                .handle(endpoint_stream(send, recv))
                .await
        });

        // Terminating stream: Visitor sends TLS → Endpoint decrypts → backend gets plaintext
        let term_response = request_plaintext_response_over_terminated_tunnel(
            relay_conn_for_term,
            &terminate_cert,
            terminate_hostname,
        )
        .await?;
        assert_eq!(term_response, *b"pong");

        // Passthrough stream: Visitor sends TLS → Endpoint forwards raw bytes → backend decrypts
        let pass_response = request_tls_response_over_tunnel(
            relay_conn_for_pass2,
            &pass_cert,
            passthrough_hostname,
        )
        .await?;
        assert_eq!(pass_response, *b"pong");

        term_backend_task
            .await
            .map_err(|e| join_error("term backend failed", e))??;
        pass_backend_task
            .await
            .map_err(|e| join_error("pass backend failed", e))??;
        first_stream_task
            .await
            .map_err(|e| join_error("first stream handler failed", e))??;
        second_stream_task
            .await
            .map_err(|e| join_error("second stream handler failed", e))??;

        // Suppress unused-variable warnings for connections not used directly
        drop(relay_conn_for_pass);
        Ok(())
    }
}
