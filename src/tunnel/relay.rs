//! Relay side of a WebTransport Tunnel connection.

use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncWriteExt, BufReader};
use tokio::sync::{oneshot, watch};
use tokio::time::{Instant, sleep_until, timeout, timeout_at};
use web_transport_quinn::{Request, Session, SessionError, WebTransportError};

use crate::quic::peer_endpoint_identity;
use crate::{EndpointIdentity, RelayHostname};

use super::control::{
    ControlMessage, ControlRead, KIND_CONTROL, KIND_VISITOR_TCP, kind_prefix, read_control,
    read_varint,
};
use super::events::RelayTunnelEvents;
use super::stream::{RelayTunnelStream, TunnelStream, VisitorRecv, VisitorSend};
use super::{
    CLOSE_ORDERLY, CLOSE_PROTOCOL, OwnedTask, TUNNEL_PATH, TunnelError, TunnelTiming,
    close_connection,
};

type ControlReader = BufReader<VisitorRecv>;

/// Relay-owned Tunnel connection: one WebTransport session whose Endpoint opened its Tunnel
/// control stream.
///
/// Writes the full current snapshot first and then each change, keeping only the latest unsent
/// one, and opens one Relay-opened Visitor stream per placed Visitor using permit-backed QUIC
/// credit. A `withdraw` permanently ends new placement; once no Visitor work remains the Relay
/// queues `drain`, and closes the connection a fixed time later if the Endpoint has not. Dropping
/// the handle closes the connection immediately with session code 0.
pub struct RelayTunnel {
    connection: quinn::Connection,
    endpoint_identity: EndpointIdentity,
    log_context: Option<crate::relay_connection_log::ConnectionLogContext>,
    session: Session,
    shared: Arc<Shared>,
    begin_shutdown: Mutex<Option<oneshot::Sender<()>>>,
    _task: OwnedTask,
}

/// Why no Tunnel stream could be opened on a connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenTunnelStreamError {
    /// No WebTransport stream credit arrived before the deadline.
    TimedOut,
    /// Orderly shutdown sealed placement, the Endpoint withdrew placement, or the connection
    /// ended; it accepts no new Visitors.
    Closed,
}

impl fmt::Display for OpenTunnelStreamError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::TimedOut => "no Visitor stream credit became available before the deadline",
            Self::Closed => "tunnel connection accepts no new visitors",
        })
    }
}

impl std::error::Error for OpenTunnelStreamError {}

/// Only fixed classifications and numeric protocol codes cross the diagnostic boundary.
/// Peer-provided reason strings and opaque transport errors can contain private data.
struct OpenFailure {
    outcome: OpenTunnelStreamError,
    reason: &'static str,
    code: Option<u64>,
}
impl OpenFailure {
    fn closed(reason: &'static str) -> Self {
        Self {
            outcome: OpenTunnelStreamError::Closed,
            reason,
            code: None,
        }
    }
    fn session(error: SessionError) -> Self {
        let (reason, code) = match error {
            SessionError::WebTransportError(WebTransportError::Closed(code, _)) => {
                ("session-closed", Some(u64::from(code)))
            }
            SessionError::ConnectionError(_) => ("session-connection-error", None),
            SessionError::WebTransportError(_) => ("session-transport-error", None),
            SessionError::SendDatagramError(_) => ("session-other-error", None),
        };
        Self {
            outcome: OpenTunnelStreamError::Closed,
            reason,
            code,
        }
    }
}

/// State shared by the connection task and Visitor opens.
struct Shared {
    /// Published once orderly shutdown seals placement.
    sealed: watch::Sender<bool>,
    /// Pending Visitor opens and active Tunnel streams; quiescence and drain wait for zero.
    visitor_work: Arc<watch::Sender<usize>>,
    /// Published once a `withdraw` commits. Placement commitment reads it under the same lock,
    /// so a Visitor either commits before withdrawal or is never placed.
    withdrawn: watch::Sender<bool>,
    #[cfg(test)]
    contexts: Arc<super::datagrams::Contexts>,
    /// Present on a connection accepted under the Tunnel contract, which carries no work until
    /// it has joined.
    #[cfg(test)]
    join: Option<super::join::RelayJoin>,
    /// Completed control-line writes, so tests can witness a blocked write.
    #[cfg(test)]
    control_writes: std::sync::atomic::AtomicUsize,
}

impl Shared {
    /// Refuse new placement for good.
    fn seal(&self) {
        // Contexts first: nothing lands after a caller sees the seal.
        #[cfg(test)]
        self.contexts.seal();
        self.sealed.send_replace(true);
    }

    /// The next line behind the snapshots: the join acknowledgement first, then context lines.
    #[cfg(test)]
    async fn work_line(&self) -> ControlMessage {
        let Some(join) = &self.join else {
            return ControlMessage::Context(self.contexts.next_line().await);
        };
        if let Some(effective) = join.acknowledgement().await {
            return ControlMessage::Joined(effective);
        }
        // Neither waiting loses a line.
        tokio::select! {
            biased;
            effective = join.update() => ControlMessage::Joined(effective),
            grants = join.changed_grants() => ControlMessage::Grants(grants),
            message = self.contexts.next_line() => ControlMessage::Context(message),
        }
    }
}

impl RelayTunnel {
    /// Accept the WebTransport session and Tunnel control stream on an authenticated Tunnel
    /// connection whose snapshots follow `events`. CONNECT must target `relay_hostname`.
    pub async fn establish(
        connection: quinn::Connection,
        relay_hostname: RelayHostname,
        events: impl Into<RelayTunnelEvents>,
    ) -> Result<Self, TunnelError> {
        Self::establish_with_timing(connection, relay_hostname, events, TunnelTiming::default())
            .await
    }

    pub(crate) async fn establish_with_timing(
        connection: quinn::Connection,
        relay_hostname: RelayHostname,
        events: impl Into<RelayTunnelEvents>,
        timing: TunnelTiming,
    ) -> Result<Self, TunnelError> {
        Self::establish_by(
            connection,
            relay_hostname,
            events.into(),
            timing,
            Instant::now() + timing.initial_state_deadline,
            #[cfg(test)]
            false,
        )
        .await
    }

    /// Accept a session under the exact Tunnel contract and wait for its valid `join`, all within
    /// one absolute window that its admission then finishes.
    #[cfg(test)]
    pub(crate) async fn accept_join_with_timing(
        connection: quinn::Connection,
        relay_hostname: RelayHostname,
        events: impl Into<RelayTunnelEvents>,
        timing: TunnelTiming,
    ) -> Result<super::join::JoiningTunnel, TunnelError> {
        let deadline = Instant::now() + timing.initial_state_deadline;
        Self::establish_by(
            connection,
            relay_hostname,
            events.into(),
            timing,
            deadline,
            true,
        )
        .await?
        .offered(deadline)
        .await
    }

    /// `deadline` is absolute and covers SETTINGS, CONNECT, the control stream and its kind. The
    /// crate's accept has no deadline of its own.
    async fn establish_by(
        connection: quinn::Connection,
        relay_hostname: RelayHostname,
        events: RelayTunnelEvents,
        timing: TunnelTiming,
        deadline: Instant,
        #[cfg(test)] contract: bool,
    ) -> Result<Self, TunnelError> {
        let endpoint_identity =
            peer_endpoint_identity(&connection).ok_or(TunnelError::MissingEndpointIdentity)?;
        let accepted = timeout_at(
            deadline,
            accept_control(
                &connection,
                &relay_hostname,
                #[cfg(test)]
                contract,
            ),
        )
        .await;
        let (session, control_send, control_recv) = match accepted {
            Ok(Ok(accepted)) => accepted,
            Ok(Err(error)) => {
                if let Some(error) = connection.close_reason() {
                    return Err(TunnelError::Transport(error));
                }
                let code = match error {
                    TunnelError::Incompatible(_) => CLOSE_PROTOCOL,
                    _ => CLOSE_ORDERLY,
                };
                close_connection(&connection, code, b"tunnel establishment failed");
                return Err(error);
            }
            Err(_) => {
                close_connection(
                    &connection,
                    CLOSE_ORDERLY,
                    b"tunnel establishment timed out",
                );
                return Err(TunnelError::InitialStateTimeout);
            }
        };

        let visitor_work = Arc::new(watch::Sender::new(0));
        let shared = Arc::new(Shared {
            sealed: watch::Sender::new(false),
            #[cfg(test)]
            contexts: super::datagrams::Contexts::relay(
                connection.clone(),
                session.clone(),
                visitor_work.clone(),
            ),
            visitor_work,
            withdrawn: watch::Sender::new(false),
            #[cfg(test)]
            join: contract.then(super::join::RelayJoin::new),
            #[cfg(test)]
            control_writes: std::sync::atomic::AtomicUsize::new(0),
        });
        let (begin_shutdown, shutdown_requested) = oneshot::channel();
        let task = OwnedTask::spawn(serve_connection(
            session.clone(),
            ControlStream {
                send: control_send,
                recv: control_recv,
            },
            events,
            shared.clone(),
            timing,
            shutdown_requested,
        ));

        Ok(Self {
            connection,
            endpoint_identity,
            log_context: crate::relay_connection_log::current(),
            session,
            shared,
            begin_shutdown: Mutex::new(Some(begin_shutdown)),
            _task: task,
        })
    }

    pub(crate) fn log_context(&self) -> Option<crate::relay_connection_log::ConnectionLogContext> {
        self.log_context
    }

    /// Pinned Endpoint identity authenticated by this connection.
    pub fn endpoint_identity(&self) -> &EndpointIdentity {
        &self.endpoint_identity
    }

    /// Whether this connection is still open. Establishment returns only once the Endpoint opened
    /// its control stream, the point at which it can offer Visitor credit after the first
    /// snapshot. Managed Relays report these connections.
    pub(crate) fn has_open_session(&self) -> bool {
        #[cfg(test)]
        if self.join_state().is_some() && !self.has_joined() {
            return false;
        }
        self.connection.close_reason().is_none()
    }

    /// Resolve when the connection closes, the only later change to [`Self::has_open_session`],
    /// and call `changed`. Holds no handle that keeps the connection open.
    pub(crate) fn watch_open_session(
        &self,
        changed: impl Fn() + Send + 'static,
    ) -> impl Future<Output = ()> + Send + 'static {
        let connection = self.connection.clone();
        async move {
            let _ = connection.closed().await;
            changed();
        }
    }

    /// Whether new Visitors may be placed here: no withdrawal, sealed placement or connection end.
    ///
    /// Withdrawal is permanent, so a withdrawn connection never regains eligibility, including
    /// across Authorization changes that move it to another Tunnel pool.
    pub fn accepts_visitors(&self) -> bool {
        #[cfg(test)]
        if let Some(join) = self.join_state()
            && !join.joined().is_some_and(|effective| effective.visitor)
        {
            return false;
        }
        self.accepts_placement()
    }

    /// Whether the connection itself still takes new work, whatever it was admitted for.
    pub(super) fn accepts_placement(&self) -> bool {
        !*self.shared.withdrawn.borrow()
            && !*self.shared.sealed.borrow()
            && self.connection.close_reason().is_none()
    }

    /// Open one Relay-assigned Visitor stream, waiting for permit-backed QUIC credit until
    /// `deadline`. The stream starts with its WebTransport header and kind `0x01`. Callers then
    /// write the PROXY v2 envelope and buffered ClientHello without a per-Visitor acceptance
    /// exchange.
    pub async fn open_tunnel_stream(
        &self,
        deadline: Duration,
    ) -> Result<RelayTunnelStream, OpenTunnelStreamError> {
        let result = self.open_visitor_stream(deadline).await;
        match result {
            Ok(stream) => Ok(stream),
            Err(failure) => {
                crate::relay_connection_log::sync_in_context(self.log_context, || {
                    crate::runtime_log::relay_tunnel_stream_open_failed(
                        failure.reason,
                        failure.code,
                    );
                });
                #[cfg(test)]
                crate::capacity_benchmark::record_open_error(format!(
                    "reason={} code={:?}",
                    failure.reason, failure.code
                ));
                Err(failure.outcome)
            }
        }
    }

    async fn open_visitor_stream(
        &self,
        deadline: Duration,
    ) -> Result<RelayTunnelStream, OpenFailure> {
        let mut sealed = self.shared.sealed.subscribe();
        let mut withdrawn = self.shared.withdrawn.subscribe();
        if !self.accepts_visitors() {
            return Err(OpenFailure::closed("connection-not-accepting"));
        }
        // Pending opens count toward quiescence and drain.
        let work = VisitorWork::start(&self.shared.visitor_work);
        let opening = async {
            let (mut send, recv) = self.session.open_bi().await.map_err(OpenFailure::session)?;
            if *self.shared.sealed.borrow() {
                let _ = send.reset(0);
                return Err(OpenFailure::closed("sealed-after-open"));
            }
            // Placement commitment. Holding this read lock excludes the withdrawal commit, so
            // credit the Relay already held is never used after withdrawal commits.
            let withdrawn = self.shared.withdrawn.borrow();
            if *withdrawn {
                let _ = send.reset(0);
                return Err(OpenFailure::closed("withdrawn-after-open"));
            }
            let stream = TunnelStream::new(recv, send, Arc::new(work));
            drop(withdrawn);
            Ok(stream)
        };
        let mut stream = tokio::select! {
            result = timeout(deadline, opening) => result.map_err(|_| {
                #[cfg(test)]
                crate::capacity_benchmark::OPEN_TIMEOUTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                OpenFailure { outcome: OpenTunnelStreamError::TimedOut, reason: "stream-open-timeout", code: None }
            })??,
            _ = self.connection.closed() => return Err(OpenFailure::closed("connection-closed")),
            _ = async { sealed.wait_for(|sealed| *sealed).await.ok(); } => return Err(OpenFailure::closed("sealed")),
            _ = async { withdrawn.wait_for(|withdrawn| *withdrawn).await.ok(); } => return Err(OpenFailure::closed("withdrawn")),
        };
        // Starting the kind write never waits: the next write, flush or shutdown completes it.
        stream
            .write_all(&kind_prefix(KIND_VISITOR_TCP))
            .await
            .map_err(|_| OpenFailure::closed("stream-write-failed"))?;
        Ok(stream)
    }

    /// Weak reference that upgrades only while connection state is still retained.
    #[cfg(test)]
    pub(crate) fn shared_state_for_test(&self) -> std::sync::Weak<impl Sized + use<>> {
        Arc::downgrade(&self.shared)
    }

    /// Datagram contexts on this connection.
    #[cfg(test)]
    pub(crate) fn contexts(&self) -> Arc<super::datagrams::Contexts> {
        self.shared.contexts.clone()
    }

    /// This connection's join, when it was accepted under the Tunnel contract.
    #[cfg(test)]
    pub(super) fn join_state(&self) -> Option<&super::join::RelayJoin> {
        self.shared.join.as_ref()
    }

    /// Completed control-line writes on this connection.
    #[cfg(test)]
    pub(crate) fn control_writes(&self) -> usize {
        self.shared
            .control_writes
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Orderly shutdown: seal placement and refuse new opens, then queue `drain` once local
    /// Visitor work finishes. The Endpoint releases its Visitors, including final bytes it has
    /// not read yet, and closes the session with code 0. Closes immediately when `deadline`
    /// expires.
    pub async fn shutdown(&self, deadline: Duration) {
        let signal = self
            .begin_shutdown
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(signal) = signal {
            let _ = signal.send(());
        }
        let _ = timeout(deadline, self.connection.closed()).await;
        self.close(b"relay shutdown");
    }

    /// Close immediately with session code 0, including revocation and fast shutdown.
    pub fn close(&self, reason: &[u8]) {
        close_connection(&self.connection, CLOSE_ORDERLY, reason);
    }

    /// Wait for the underlying connection to end.
    pub async fn closed(&self) -> quinn::ConnectionError {
        self.connection.closed().await
    }

    #[cfg(test)]
    pub(crate) fn remote_address(&self) -> std::net::SocketAddr {
        self.connection.remote_address()
    }
}

impl Drop for RelayTunnel {
    fn drop(&mut self) {
        close_connection(&self.connection, CLOSE_ORDERLY, b"");
    }
}

/// Accept CONNECT to [`TUNNEL_PATH`] on the Relay hostname, then the Endpoint's first stream,
/// which must be the Tunnel control stream.
async fn accept_control(
    connection: &quinn::Connection,
    relay_hostname: &RelayHostname,
    #[cfg(test)] contract: bool,
) -> Result<(Session, VisitorSend, ControlReader), TunnelError> {
    let request = Request::accept(connection.clone())
        .await
        .map_err(|error| TunnelError::Session(Box::new(error)))?;
    if !targets_tunnel(&request.url, relay_hostname) {
        // Delivery is bounded by the caller's establishment deadline.
        let _ = request.reject(http::StatusCode::NOT_FOUND).await;
        return Err(TunnelError::WrongResource);
    }
    let response = web_transport_quinn::proto::ConnectResponse::default();
    #[cfg(test)]
    let response = if contract {
        if request.protocols != [super::join::TUNNEL_CONTRACT] {
            let _ = request.reject(http::StatusCode::BAD_REQUEST).await;
            return Err(TunnelError::Incompatible("tunnel-contract"));
        }
        response.with_protocol(super::join::TUNNEL_CONTRACT)
    } else {
        response
    };
    let session = request
        .respond(response)
        .await
        .map_err(|error| TunnelError::Session(Box::new(error)))?;
    let (send, recv) = session
        .accept_bi()
        .await
        .map_err(|_| TunnelError::ControlStreamEnded)?;
    let mut recv = BufReader::new(recv);
    match read_varint(&mut recv).await {
        Ok(KIND_CONTROL) => Ok((session, send, recv)),
        Ok(_) => {
            // Closing here, before the session drops, keeps code 1 instead of the drop's 0.
            session.close(CLOSE_PROTOCOL, b"first stream is not control");
            Err(TunnelError::Incompatible("first-stream-not-control"))
        }
        Err(_) => Err(TunnelError::ControlStreamEnded),
    }
}

/// Only the normalized host binds to the Relay hostname; any port is ignored so NAT and port
/// mapping cannot cause false mismatches.
fn targets_tunnel(url: &url::Url, relay_hostname: &RelayHostname) -> bool {
    let host_matches = url
        .host_str()
        .and_then(|host| RelayHostname::try_from(host).ok())
        .is_some_and(|host| &host == relay_hostname);
    host_matches && url.path() == TUNNEL_PATH
}

struct ControlStream {
    send: VisitorSend,
    recv: ControlReader,
}

/// Run the connection after establishment: the control stream in both directions, placement
/// sealing and withdrawal, `drain`, and the withdrawal backstop close.
async fn serve_connection(
    session: Session,
    control: ControlStream,
    events: RelayTunnelEvents,
    shared: Arc<Shared>,
    timing: TunnelTiming,
    mut shutdown_requested: oneshot::Receiver<()>,
) {
    let ControlStream { send, mut recv } = control;
    #[cfg(test)]
    let generation = events.relay_generation();
    let (drain, drain_queued) = watch::channel(false);
    let writer = write_control(send, events, drain_queued, &shared);
    tokio::pin!(writer);
    let mut writing = true;
    let mut line = Vec::new();
    let mut shutting_down = false;
    let mut withdrawn = false;
    let mut backstop = None;
    let mut visitor_work = shared.visitor_work.subscribe();

    let protocol_error = loop {
        tokio::select! {
            _ = &mut shutdown_requested, if !shutting_down => {
                shutting_down = true;
                shared.seal();
            }
            _ = visitor_work.wait_for(|work| *work == 0),
                if (shutting_down || withdrawn) && !*drain.borrow() => {
                // Phase 2 of drain, and Withdrawal quiescence: no Visitor work remains.
                drain.send_replace(true);
                if withdrawn {
                    backstop = Some(Instant::now() + timing.post_quiescence_close);
                }
            }
            read = read_control(&mut recv, &mut line) => match read {
                #[cfg(test)]
                ControlRead::Message(ControlMessage::Join { generation: expected, offer }) => {
                    // A connection without the contract predates `join` and ignores it.
                    if let Some(join) = &shared.join {
                        if expected != generation {
                            break Some(&b"unexpected-generation"[..]);
                        }
                        if let Err(reason) = join.receive(offer) {
                            break Some(reason.as_bytes());
                        }
                    }
                }
                #[cfg(test)]
                ControlRead::Message(ControlMessage::Joined(_) | ControlMessage::Grants(_)) => {
                    break Some(&b"unexpected control message"[..]);
                }
                #[cfg(test)]
                ControlRead::Message(ControlMessage::Withdraw | ControlMessage::Context(_))
                    if shared.join.as_ref().is_some_and(|join| !join.is_admitted()) =>
                {
                    break Some(&b"unexpected control message"[..]);
                }
                ControlRead::Message(ControlMessage::Withdraw) if !withdrawn => {
                    withdrawn = true;
                    #[cfg(test)]
                    shared.contexts.seal();
                    // Commit on receipt, serialized against placement commitment.
                    shared.withdrawn.send_replace(true);
                }
                ControlRead::Message(ControlMessage::Withdraw) => break Some(&b"duplicate withdraw"[..]),
                ControlRead::Message(ControlMessage::Snapshot(_) | ControlMessage::Drain) => {
                    break Some(&b"unexpected control message"[..]);
                }
                #[cfg(test)]
                ControlRead::Message(ControlMessage::Context(message)) => {
                    if let Err(reason) = shared.contexts.receive(message) {
                        break Some(reason.as_bytes());
                    }
                }
                ControlRead::Message(ControlMessage::Unknown) => {}
                ControlRead::Ended | ControlRead::Failed => break Some(&b"control stream ended"[..]),
                ControlRead::Invalid(error) => break Some(error.as_str().as_bytes()),
            },
            written = &mut writer, if writing => {
                writing = false;
                if written.is_err() {
                    break Some(&b"control stream write failed"[..]);
                }
            }
            stream = session.accept_bi() => match stream {
                // The Endpoint opens no stream after its control stream.
                Ok((mut send, _recv)) => { let _ = send.reset(0); }
                Err(_) => break None,
            },
            _ = async { sleep_until(backstop.expect("armed")).await }, if backstop.is_some() && !shutting_down => {
                session.close(CLOSE_ORDERLY, b"withdrawn");
                break None;
            }
            _ = session.closed() => break None,
        }
    };
    // A closing session places nothing more, even while its close capsule is in flight.
    shared.seal();
    // Every exit closes the session, so the control stream's FIN when the writer drops is moot.
    if let Some(reason) = protocol_error {
        session.close(CLOSE_PROTOCOL, reason);
    }
}

/// Write the first snapshot, then the latest snapshot after each change, then `drain` once
/// queued. Changes published during a blocked write coalesce into one write. Returns only on a
/// write failure; after `drain` it holds the stream open.
async fn write_control(
    mut send: VisitorSend,
    events: RelayTunnelEvents,
    mut drain: watch::Receiver<bool>,
    #[cfg_attr(not(test), allow(unused_variables))] shared: &Shared,
) -> Result<(), web_transport_quinn::WriteError> {
    let mut snapshots = events.subscribe();
    let mut next = Some(ControlMessage::Snapshot(*snapshots.borrow_and_update()));
    loop {
        let message = match next.take() {
            Some(message) => message,
            None => {
                let next = async {
                    tokio::select! {
                        biased;
                        _ = drain.wait_for(|queued| *queued) => ControlMessage::Drain,
                        // `events` holds the source, so this never fails while the writer runs.
                        Ok(()) = snapshots.changed() => {
                            ControlMessage::Snapshot(*snapshots.borrow_and_update())
                        }
                    }
                };
                #[cfg(test)]
                let next = async {
                    tokio::select! {
                        message = next => message,
                        message = shared.work_line() => message,
                    }
                };
                next.await
            }
        };
        send.write_all(&message.encode()).await?;
        #[cfg(test)]
        shared
            .control_writes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        #[cfg(test)]
        if let (ControlMessage::Joined(_), Some(join)) = (&message, &shared.join) {
            join.acknowledged();
        }
        if message == ControlMessage::Drain {
            // Hold the send half: dropping it would FIN the control stream.
            std::future::pending::<()>().await;
        }
    }
}

/// Accounting for one pending or committed Visitor, retained through both active Tunnel stream
/// halves.
pub(super) struct VisitorWork {
    count: Arc<watch::Sender<usize>>,
}

impl VisitorWork {
    pub(super) fn start(count: &Arc<watch::Sender<usize>>) -> Self {
        count.send_modify(|count| *count += 1);
        Self {
            count: count.clone(),
        }
    }
}

impl super::stream::StreamResource for VisitorWork {}

impl Drop for VisitorWork {
    fn drop(&mut self) {
        self.count.send_modify(|count| *count -= 1);
    }
}

#[cfg(test)]
mod tests {
    use super::{OpenFailure, targets_tunnel};
    use crate::RelayHostname;

    fn relay_hostname() -> RelayHostname {
        RelayHostname::try_from("tunnel.example.test").expect("valid hostname")
    }

    #[test]
    fn connect_targets_the_tunnel_path_on_the_relay_host_with_any_port() {
        for (url, expected) in [
            ("https://tunnel.example.test/v1/tunnel", true),
            ("https://TUNNEL.example.test.:8443/v1/tunnel", true),
            ("https://tunnel.example.test:4433/v1/tunnel?x=1", true),
            ("https://other.example.test/v1/tunnel", false),
            ("https://tunnel.example.test/v1/tunnel/session", false),
            ("https://tunnel.example.test/v1/tunnel/", false),
            ("https://tunnel.example.test/", false),
            ("https://127.0.0.1/v1/tunnel", false),
        ] {
            let parsed = url::Url::parse(url).expect("valid URL");
            assert_eq!(
                targets_tunnel(&parsed, &relay_hostname()),
                expected,
                "{url}"
            );
        }
    }

    #[test]
    fn opaque_open_errors_do_not_expose_their_payload() {
        let error = web_transport_quinn::SessionError::WebTransportError(
            web_transport_quinn::WebTransportError::Closed(7, "private peer details".to_owned()),
        );
        let failure = OpenFailure::session(error);
        assert_eq!(failure.reason, "session-closed");
        assert_eq!(failure.code, Some(7));
        let failure = OpenFailure::session(web_transport_quinn::SessionError::ConnectionError(
            quinn::ConnectionError::TimedOut,
        ));
        assert_eq!(failure.reason, "session-connection-error");
        assert_eq!(failure.code, None);
    }
}
