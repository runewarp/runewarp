//! One authenticated link: its handshake, its size checks and the flows it carries.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use futures_util::FutureExt as _;
use tokio::net::UdpSocket;
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until};
use web_transport_quinn::{Session, SessionError, WebTransportError};

use super::carriage::{SharedEndpoint, VirtualPeer};
#[cfg(test)]
use super::checks::CheckTally;
use super::checks::{self, CheckDrop, CheckMessage, Checks, Health, Step};
use super::flows::{self, FlowError, FlowPlace, FlowTable, Services, TcpFlow, Transport, UdpFlow};
use super::tls::ExactKey;
use super::{
    Activity, FlowDrop, LINK_PATH, MAX_FLOWS, MESSAGE, PeerCounters, PeerTiming, decode_flow_id,
};
use crate::EndpointIdentity;
use crate::endpoint::links::{Authenticate, AuthenticateError};
use crate::tunnel::DatagramContext;

/// Closes a link that failed a size check for too long.
const CLOSE_UNDERSIZED: u32 = 1;

/// Closes a link without application traffic for too long.
const CLOSE_IDLE: u32 = 2;

/// Closes a link whose setup was given up, or that was set up for nothing.
const CLOSE_ABANDONED: u32 = 3;

/// Closes a hosted link whose caller no Service admits any more.
const CLOSE_REVOKED: u32 = 4;

/// Closes a link that carries nothing on a Tunnel connection this side withdrew.
const CLOSE_WITHDRAWN: u32 = 5;

/// How long a UDP flow's header gets to leave and be read before the first message follows it. It
/// is a fixed wait and not an answer from the host: the message can still get there first.
const HEADER_HEAD_START: Duration = Duration::from_millis(5);

/// Sets up links for one side of this process: the caller's, or the host's with its Services.
pub(crate) struct PeerAuthenticator {
    endpoint: Arc<SharedEndpoint>,
    timing: PeerTiming,
    counters: Arc<PeerCounters>,
    services: Option<Arc<Services>>,
}

impl PeerAuthenticator {
    pub(crate) fn caller(
        endpoint: Arc<SharedEndpoint>,
        timing: PeerTiming,
        counters: Arc<PeerCounters>,
    ) -> Self {
        Self {
            endpoint,
            timing,
            counters,
            services: None,
        }
    }

    pub(crate) fn host(
        endpoint: Arc<SharedEndpoint>,
        timing: PeerTiming,
        counters: Arc<PeerCounters>,
        services: Arc<Services>,
    ) -> Self {
        Self {
            endpoint,
            timing,
            counters,
            services: Some(services),
        }
    }

    async fn call(
        &self,
        destination: &EndpointIdentity,
        context: DatagramContext,
    ) -> Result<PeerLink, AuthenticateError> {
        let pin = ExactKey::new(destination.clone());
        let peer = self.endpoint.attach(context);
        let connecting = self
            .endpoint
            .connect(&peer, &pin)
            .map_err(|_| AuthenticateError::Closed)?;
        let connection = connecting.await.map_err(|_| mismatch_or_closed(&pin))?;
        let url = url::Url::parse(&format!("https://{}{LINK_PATH}", super::tls::SERVER_NAME))
            .map_err(|_| AuthenticateError::Closed)?;
        let request = web_transport_quinn::proto::ConnectRequest::new(url);
        let session = Session::connect(connection.clone(), request)
            .await
            .map_err(|_| AuthenticateError::Closed)?;
        self.start(destination, connection, session, peer).await
    }

    async fn host_link(
        &self,
        caller: &EndpointIdentity,
        context: DatagramContext,
    ) -> Result<PeerLink, AuthenticateError> {
        let pin = ExactKey::new(caller.clone());
        let (peer, incoming) = self.endpoint.attach_hosted(context);
        let incoming = incoming.await.map_err(|_| AuthenticateError::Closed)?;
        let accepting = self
            .endpoint
            .accept(incoming, &pin)
            .map_err(|_| AuthenticateError::Closed)?;
        let connection = accepting.await.map_err(|_| mismatch_or_closed(&pin))?;
        let request = web_transport_quinn::Request::accept(connection.clone())
            .await
            .map_err(|_| AuthenticateError::Closed)?;
        if request.url.path() != LINK_PATH {
            let _ = request.reject(http::StatusCode::NOT_FOUND).await;
            return Err(AuthenticateError::Closed);
        }
        let session = request.ok().await.map_err(|_| AuthenticateError::Closed)?;
        self.start(caller, connection, session, peer).await
    }

    /// Run the link and wait until both ends proved full-size packets cross.
    async fn start(
        &self,
        peer_key: &EndpointIdentity,
        connection: quinn::Connection,
        session: Session,
        peer: VirtualPeer,
    ) -> Result<PeerLink, AuthenticateError> {
        let hosts = self.services.is_some();
        let checks = match hosts {
            true => Checks::hosting(self.timing.checks),
            false => Checks::calling(self.timing.checks),
        }
        .counting(self.counters.events.clone());
        let shared = Arc::new(LinkShared {
            peer: peer_key.clone(),
            session,
            connection,
            counters: self.counters.clone(),
            timing: self.timing,
            checks: Mutex::new(checks),
            health: watch::Sender::new(Health::Proving),
            accepts: AtomicBool::new(false),
            proofs: watch::Sender::new(0),
            flows: Mutex::new(FlowTable::default()),
            activity: Activity::new(),
            sealed: peer.sealed.clone(),
            wake: Notify::new(),
        });
        // Not an owned task: it runs until the link ends, whoever still holds it.
        tokio::spawn(
            Driver {
                shared: shared.clone(),
                peer,
                services: self.services.clone(),
                flows: JoinSet::new(),
            }
            .run(),
        );
        let link = PeerLink(shared);
        // Closes the link unless it is handed over, including when this future is dropped.
        let mut abandoned = Abandon(Some(link.clone()));
        let mut health = link.0.health.subscribe();
        match health
            .wait_for(|health| matches!(health, Health::Ready | Health::Retired))
            .await
        {
            Ok(health) if *health == Health::Ready => {
                abandoned.0 = None;
                Ok(link)
            }
            _ => Err(AuthenticateError::Closed),
        }
    }
}

/// Closes a link nobody took.
struct Abandon(Option<PeerLink>);

impl Drop for Abandon {
    fn drop(&mut self) {
        if let Some(link) = &self.0 {
            PeerAuthenticator::abandon(link);
        }
    }
}

fn mismatch_or_closed(pin: &ExactKey) -> AuthenticateError {
    match pin.mismatched() {
        true => AuthenticateError::Mismatch,
        false => AuthenticateError::Closed,
    }
}

impl Authenticate for PeerAuthenticator {
    type Link = PeerLink;

    async fn authenticate(
        &self,
        peer: &EndpointIdentity,
        context: DatagramContext,
    ) -> Result<PeerLink, AuthenticateError> {
        match self.services {
            Some(_) => self.host_link(peer, context).await,
            None => self.call(peer, context).await,
        }
    }

    fn is_open(link: &PeerLink) -> bool {
        link.health() != Health::Retired
    }

    /// Its driver runs until the link ends, so it ends now.
    fn abandon(link: &PeerLink) {
        link.0.connection.close(CLOSE_ABANDONED.into(), b"");
    }
}

/// What a link's driver and its flows share.
pub(super) struct LinkShared {
    pub(super) peer: EndpointIdentity,
    pub(super) session: Session,
    connection: quinn::Connection,
    pub(super) counters: Arc<PeerCounters>,
    pub(super) timing: PeerTiming,
    checks: Mutex<Checks>,
    health: watch::Sender<Health>,
    accepts: AtomicBool,
    /// How many times this end's direction was proven.
    proofs: watch::Sender<u64>,
    flows: Mutex<FlowTable>,
    /// When the last flow ended, for an empty link's idle expiry.
    activity: Activity,
    /// True once the Tunnel connection below was withdrawn.
    sealed: watch::Receiver<bool>,
    wake: Notify,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl LinkShared {
    pub(super) fn flows(&self) -> MutexGuard<'_, FlowTable> {
        lock(&self.flows)
    }

    fn checks(&self) -> MutexGuard<'_, Checks> {
        lock(&self.checks)
    }

    pub(super) fn wake(&self) {
        self.wake.notify_one();
    }

    pub(super) fn touch(&self) {
        self.activity.touch();
    }

    pub(super) fn health(&self) -> Health {
        *self.health.borrow()
    }

    /// Whether this side withdrew the connection below. The link then takes no more flows and
    /// closes with its last one.
    pub(super) fn is_withdrawn(&self) -> bool {
        *self.sealed.borrow()
    }

    pub(super) fn accepts_flows(&self) -> bool {
        self.accepts.load(Ordering::Relaxed)
    }

    /// Resolves once the link is retired, whoever still holds it.
    pub(super) fn retired_future(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut health = self.health.subscribe();
        async move {
            let _ = health.wait_for(|health| *health == Health::Retired).await;
        }
    }

    /// Carry out what the checks decided, then publish where they stand.
    fn apply(&self, checks: &mut Checks, step: Step) -> bool {
        let retire = match step {
            Step::Nothing => false,
            Step::Retire => true,
            Step::Challenge(nonce) => {
                // A recovering end tells the other end first, in a datagram small enough to
                // cross where its challenge may not. Either may be lost: the next challenge
                // repeats both. A challenge this side cannot send whole is a signal in itself,
                // which its context raises.
                if let Some(recovery) = checks.own_recovery() {
                    self.send_check(checks::recovering(recovery));
                }
                let (sequence, recovery) = checks.numbers();
                self.send_check(checks::challenge(nonce, sequence, recovery));
                false
            }
        };
        self.publish(checks);
        retire
    }

    fn send_check(&self, message: Bytes) {
        if self.session.send_datagram(message).is_err() {
            self.counters.drop_check(CheckDrop::Unsent);
        }
    }

    fn publish(&self, checks: &Checks) {
        let health = checks.health();
        self.health.send_if_modified(|published| {
            let changed = *published != health;
            *published = health;
            changed
        });
        self.accepts
            .store(checks.accepts_flows(), Ordering::Relaxed);
    }

    fn receive(&self, datagram: Bytes) {
        let Some((id, length)) = decode_flow_id(&datagram) else {
            return self.counters.drop_for(FlowDrop::Malformed);
        };
        if id != 0 {
            let message = &datagram[length..];
            // A wider path can carry more, but a flow never takes more than a message.
            if message.len() > MESSAGE {
                return self.counters.drop_for(FlowDrop::Oversized);
            }
            if let Err(reason) = self.flows().deliver(id, message) {
                self.counters.drop_for(reason);
            }
            return;
        }
        let Some(message) = checks::decode(&datagram, length) else {
            return self.counters.drop_for(FlowDrop::Malformed);
        };
        let now = Instant::now();
        let mut checks = self.checks();
        let step = match message {
            CheckMessage::Challenge {
                nonce,
                sequence,
                recovery,
            } => match checks.challenged(now, sequence, recovery) {
                Ok((ready, step)) => {
                    self.send_check(checks::response(nonce, ready));
                    step
                }
                Err(reason) => {
                    self.counters.drop_check(reason);
                    Step::Nothing
                }
            },
            CheckMessage::Response { nonce, ready } => {
                match checks.answered(now, nonce, ready) {
                    Ok(()) => self.proofs.send_modify(|proofs| *proofs += 1),
                    Err(reason) => self.counters.drop_check(reason),
                }
                Step::Nothing
            }
            CheckMessage::Recovering { recovery } => {
                // Its check goes out when the driver next polls, at its pace.
                if let Some(reason) = checks.peer_recovering(now, recovery) {
                    self.counters.drop_check(reason);
                }
                Step::Nothing
            }
        };
        self.apply(&mut checks, step);
    }
}

/// One link, called or hosted. Clones share it.
#[derive(Clone)]
pub(crate) struct PeerLink(Arc<LinkShared>);

impl PeerLink {
    pub(crate) fn health(&self) -> Health {
        self.0.health()
    }

    /// Resolves once the link is retired.
    pub(crate) fn retired(&self) -> impl Future<Output = ()> + Send + 'static {
        self.0.retired_future()
    }

    /// The inner QUIC connection, to inspect its handshake.
    #[cfg(test)]
    pub(crate) fn connection(&self) -> &quinn::Connection {
        &self.0.connection
    }

    #[cfg(test)]
    pub(crate) fn check_tally(&self) -> CheckTally {
        self.0.checks().tally()
    }

    /// Counts each time this end's direction is proven.
    #[cfg(test)]
    pub(crate) fn proofs(&self) -> watch::Receiver<u64> {
        self.0.proofs.subscribe()
    }

    pub(crate) fn idle(&self) -> std::time::Duration {
        self.0.timing.idle
    }

    #[cfg(test)]
    pub(crate) fn open_flows(&self) -> usize {
        self.0.flows().open()
    }

    /// Wait until the link takes new flows: at once if it is proven, after a fresh check if it
    /// sat idle, after recovery if it is recovering.
    async fn usable(&self) -> Result<(), FlowError> {
        let mut health = self.0.health.subscribe();
        {
            let mut checks = self.0.checks();
            let step = checks.reuse(Instant::now());
            self.0.apply(&mut checks, step);
        }
        self.0.wake();
        match health
            .wait_for(|health| matches!(health, Health::Ready | Health::Retired))
            .await
        {
            Ok(health) if *health == Health::Ready => Ok(()),
            _ => Err(FlowError::Retired),
        }
    }

    async fn open(&self, transport: Transport, service: &str) -> Result<OpenedFlow, FlowError> {
        let header = flows::header(transport, service).ok_or(FlowError::Refused)?;
        self.usable().await?;
        let place = FlowPlace::take(&self.0, MAX_FLOWS)?;
        let (mut send, recv) = self
            .0
            .session
            .open_bi()
            .await
            .map_err(|_| FlowError::Refused)?;
        // Bytes may follow at once: the host answers only by refusing.
        send.write_all(&header)
            .await
            .map_err(|_| FlowError::Refused)?;
        Ok(OpenedFlow { send, recv, place })
    }

    pub(crate) async fn open_tcp(&self, service: &str) -> Result<TcpFlow, FlowError> {
        let OpenedFlow {
            send,
            recv,
            mut place,
        } = self.open(Transport::Tcp, service).await?;
        place.note(u64::from(send.quic_id()));
        Ok(TcpFlow {
            send,
            recv,
            _place: place,
        })
    }

    /// Open a UDP flow whose replies go to `to` through `socket`.
    pub(crate) async fn open_udp(
        &self,
        service: &str,
        socket: Arc<UdpSocket>,
        to: SocketAddr,
    ) -> Result<UdpFlow, FlowError> {
        let OpenedFlow { send, recv, place } = self.open(Transport::Udp, service).await?;
        // QUIC sends datagrams ahead of stream data, so a message written now would leave first and
        // reach a host that does not know its flow.
        tokio::time::sleep(HEADER_HEAD_START).await;
        Ok(UdpFlow::new(self.0.clone(), send, recv, place, socket, to))
    }

    /// Send a raw datagram as if it belonged to flow `id`.
    #[cfg(test)]
    pub(crate) fn send_as(&self, id: u64, message: &[u8]) {
        self.send_raw(&[&super::encode_flow_id(id)[..], message].concat());
    }

    /// Send `datagram` in the link's session exactly as it is.
    #[cfg(test)]
    pub(crate) fn send_raw(&self, datagram: &[u8]) {
        let _ = self
            .0
            .session
            .send_datagram(Bytes::copy_from_slice(datagram));
    }

    /// Try to open a stream from this end, which only the caller may do.
    #[cfg(test)]
    pub(crate) async fn open_stream(&self) -> bool {
        self.0.session.open_bi().await.is_ok()
    }
}

struct OpenedFlow {
    send: web_transport_quinn::SendStream,
    recv: web_transport_quinn::RecvStream,
    place: FlowPlace,
}

/// Runs one link until it ends: reads its datagrams, keeps its checks and, on a host, takes its
/// flows. Everything the link carries ends with it.
struct Driver {
    shared: Arc<LinkShared>,
    peer: VirtualPeer,
    services: Option<Arc<Services>>,
    flows: JoinSet<()>,
}

impl Driver {
    async fn run(mut self) {
        let shared = self.shared.clone();
        let (session, connection) = (shared.session.clone(), shared.connection.clone());
        let mut ended = self.peer.ended.clone();
        let undersized = self.peer.undersized.clone();
        let mut sealed = self.peer.sealed.clone();
        let mut code = 0;
        let shut_out = match &self.services {
            Some(services) => services.shut_out(&shared.peer).boxed(),
            None => std::future::pending().boxed(),
        };
        tokio::pin!(shut_out);
        loop {
            let now = Instant::now();
            let withdrawn = shared.is_withdrawn();
            let active = shared.flows().open() > 0;
            if withdrawn && !active {
                code = CLOSE_WITHDRAWN;
                break;
            }
            {
                let mut checks = shared.checks();
                let step = checks.poll(now, active);
                if shared.apply(&mut checks, step) {
                    code = CLOSE_UNDERSIZED;
                    break;
                }
            }
            let idle = (!active).then(|| shared.activity.last() + shared.timing.idle);
            if idle.is_some_and(|idle| now >= idle) {
                code = CLOSE_IDLE;
                break;
            }
            let wake = [shared.checks().next_wake(active), idle]
                .into_iter()
                .flatten()
                .min();
            let hosting = self.services.is_some();
            tokio::select! {
                _ = connection.closed() => break,
                _ = ended.wait_for(|ended| *ended) => break,
                _ = sealed.wait_for(|sealed| *sealed), if !withdrawn => {}
                () = &mut shut_out => {
                    code = CLOSE_REVOKED;
                    break;
                }
                () = undersized.notified() => {
                    let mut checks = shared.checks();
                    let step = checks.undersized(Instant::now());
                    shared.apply(&mut checks, step);
                }
                datagram = session.read_datagram() => match datagram {
                    Ok(datagram) => shared.receive(datagram),
                    Err(SessionError::WebTransportError(WebTransportError::UnknownSession)) => {
                        shared.counters.drop_for(FlowDrop::Malformed);
                    }
                    Err(_) => break,
                },
                stream = session.accept_bi(), if hosting => match (stream, &self.services) {
                    (Ok((send, recv)), Some(services)) => {
                        self.flows.spawn(flows::serve(shared.clone(), services.clone(), send, recv));
                    }
                    _ => break,
                },
                Some(_) = self.flows.join_next() => {}
                () = shared.wake.notified() => {}
                () = sleep_until(wake.unwrap_or_else(far_future)) => {}
            }
        }
        shared.checks().retire();
        shared.publish(&shared.checks());
        connection.close(code.into(), b"");
    }
}

fn far_future() -> Instant {
    Instant::now() + std::time::Duration::from_secs(86_400)
}
