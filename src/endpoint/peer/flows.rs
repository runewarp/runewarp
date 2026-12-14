//! Flows: one bidirectional stream each, named by a short header, carrying TCP bytes or marking
//! the life of a UDP conversation.
//!
//! The header is one transport byte, a length byte and the Service name. The caller may send
//! bytes right after it. The host reads the header, checks the Service and its peer policy, and
//! only then contacts a backend. An unknown Service, a denied caller and a missing transport all
//! get the same reset.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use tokio::net::UdpSocket;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, timeout};
use web_transport_quinn::{RecvStream, SendStream};

use super::link::LinkShared;
use super::name::valid_name;
use super::{Activity, FLOW_ID, FlowDrop, MAX_FLOWS, MESSAGE, Refusal, encode_flow_id};
use crate::EndpointIdentity;
use crate::proxy::{TcpByteCounters, proxy_tcp_over_tunnel};
use crate::tunnel::LINK_SETUP_BUDGET;

/// The one reset a refused flow gets, whatever the reason.
pub(crate) const REFUSED: u32 = 1;

/// How long a backend may take to answer a TCP connect.
const BACKEND_CONNECT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Transport {
    Tcp = 0,
    Udp = 1,
}

/// Why a caller got no flow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FlowError {
    /// The link was retired, or recovered too late.
    Retired,
    /// The link carries its maximum number of flows.
    Busy,
    /// The host reset the flow, or the link ended under it.
    Refused,
}

pub(super) fn header(transport: Transport, service: &str) -> Option<Bytes> {
    if !valid_name(service) {
        return None;
    }
    let mut header = BytesMut::with_capacity(2 + service.len());
    header.put_u8(transport as u8);
    header.put_u8(service.len() as u8);
    header.put_slice(service.as_bytes());
    Some(header.freeze())
}

async fn read_header(recv: &mut RecvStream) -> Option<(Transport, String)> {
    let mut fixed = [0; 2];
    recv.read_exact(&mut fixed).await.ok()?;
    let transport = match fixed[0] {
        0 => Transport::Tcp,
        1 => Transport::Udp,
        _ => return None,
    };
    let mut name = vec![0; usize::from(fixed[1])];
    recv.read_exact(&mut name).await.ok()?;
    let name = String::from_utf8(name).ok()?;
    valid_name(&name).then_some((transport, name))
}

/// Who may use a Service over a link.
#[derive(Clone, Debug)]
pub(crate) enum AllowPeers {
    /// Any caller admitted to this host.
    Any,
    Only(HashSet<EndpointIdentity>),
}

impl AllowPeers {
    fn allows(&self, caller: &EndpointIdentity) -> bool {
        match self {
            Self::Any => true,
            Self::Only(callers) => callers.contains(caller),
        }
    }
}

/// A local Service that peers may reach.
#[derive(Clone, Debug)]
pub(crate) struct PeerService {
    pub(crate) name: String,
    /// Backends as `HOST:PORT`, resolved for every flow.
    pub(crate) tcp: Option<String>,
    pub(crate) udp: Option<String>,
    pub(crate) allow: AllowPeers,
}

/// The Services this host offers peers, and the descriptors their backends may use.
pub(crate) struct Services {
    /// Replaced whole, so every check sees one policy or the next.
    services: std::sync::RwLock<Arc<HashMap<String, PeerService>>>,
    /// Bumped after each replacement, to wake the flows and links it may end.
    replaced: tokio::sync::watch::Sender<u64>,
    descriptors: Arc<Semaphore>,
    /// Holds new flows before their header is read, to let a datagram overtake it at will.
    #[cfg(test)]
    pub(crate) hold: tokio::sync::RwLock<()>,
}

impl Services {
    pub(crate) fn new(services: Vec<PeerService>, descriptors: Arc<Semaphore>) -> Arc<Self> {
        Arc::new(Self {
            services: std::sync::RwLock::new(Arc::new(by_name(services))),
            replaced: tokio::sync::watch::Sender::new(0),
            descriptors,
            #[cfg(test)]
            hold: tokio::sync::RwLock::new(()),
        })
    }

    /// Replace every Service at once. A flow whose Service, transport or caller permission is
    /// gone ends now, and so does a link whose caller no Service admits any more. A flow whose
    /// Service only moved to another backend keeps the one it has.
    pub(crate) fn replace(&self, services: Vec<PeerService>) {
        *self
            .services
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(by_name(services));
        self.replaced.send_modify(|replaced| *replaced += 1);
    }

    fn current(&self) -> Arc<HashMap<String, PeerService>> {
        self.services
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Whether any Service could admit `caller`.
    pub(crate) fn admits(&self, caller: &EndpointIdentity) -> bool {
        self.current()
            .values()
            .any(|service| service.allow.allows(caller))
    }

    fn authorize(
        &self,
        caller: &EndpointIdentity,
        name: &str,
        transport: Transport,
    ) -> Result<String, Refusal> {
        let services = self.current();
        let service = services.get(name).ok_or(Refusal::UnknownService)?;
        if !service.allow.allows(caller) {
            return Err(Refusal::Denied);
        }
        match transport {
            Transport::Tcp => service.tcp.clone(),
            Transport::Udp => service.udp.clone(),
        }
        .ok_or(Refusal::MissingTransport)
    }

    /// Resolves once a replacement leaves `caller` without `transport` on Service `name`.
    pub(super) fn revoked(
        self: &Arc<Self>,
        caller: &EndpointIdentity,
        name: &str,
        transport: Transport,
    ) -> impl Future<Output = ()> + Send + 'static {
        let (services, caller, name) = (self.clone(), caller.clone(), name.to_owned());
        let mut replaced = self.replaced.subscribe();
        async move {
            while services.authorize(&caller, &name, transport).is_ok() {
                if replaced.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        }
    }

    /// Resolves once a replacement leaves no Service that admits `caller`.
    pub(super) fn shut_out(
        self: &Arc<Self>,
        caller: &EndpointIdentity,
    ) -> impl Future<Output = ()> + Send + 'static {
        let (services, caller) = (self.clone(), caller.clone());
        let mut replaced = self.replaced.subscribe();
        async move {
            while services.admits(&caller) {
                if replaced.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        }
    }
}

fn by_name(services: Vec<PeerService>) -> HashMap<String, PeerService> {
    services
        .into_iter()
        .map(|service| (service.name.clone(), service))
        .collect()
}

/// Where the UDP messages of each flow on one link go, and which flow IDs were ever used.
#[derive(Default)]
pub(super) struct FlowTable {
    routes: HashMap<u64, Route>,
    /// The highest flow ID opened here or accepted from the caller.
    highest: u64,
    /// Flows open, of either transport.
    open: usize,
}

/// One UDP flow's local end.
#[derive(Clone)]
pub(super) struct Route {
    socket: Arc<UdpSocket>,
    /// The caller's local source. `None` on the host, whose backend socket is connected.
    to: Option<SocketAddr>,
    activity: Arc<Activity>,
}

impl FlowTable {
    pub(super) fn open(&self) -> usize {
        self.open
    }

    /// Deliver `message` to flow `id`, or say why not. Nothing waits and nothing is kept.
    pub(super) fn deliver(&self, id: u64, message: &[u8]) -> Result<(), FlowDrop> {
        let Some(route) = self.routes.get(&id) else {
            return Err(match id > self.highest {
                true => FlowDrop::Early,
                false => FlowDrop::Late,
            });
        };
        route.activity.touch();
        let sent = match route.to {
            Some(to) => route.socket.try_send_to(message, to),
            None => route.socket.try_send(message),
        };
        sent.map(|_| ()).map_err(|_| FlowDrop::Overrun)
    }
}

/// A flow's place on its link. Dropping it closes the place and wakes the link.
pub(super) struct FlowPlace {
    link: Arc<LinkShared>,
    id: Option<u64>,
}

impl FlowPlace {
    pub(super) fn take(link: &Arc<LinkShared>, limit: usize) -> Result<Self, FlowError> {
        let mut flows = link.flows();
        // Under the lock the link closes by, so it never closes on a flow it just took.
        if link.is_withdrawn() {
            return Err(FlowError::Retired);
        }
        if flows.open >= limit {
            return Err(FlowError::Busy);
        }
        flows.open += 1;
        drop(flows);
        link.wake();
        Ok(Self {
            link: link.clone(),
            id: None,
        })
    }

    pub(super) fn note(&mut self, id: u64) {
        let mut flows = self.link.flows();
        flows.highest = flows.highest.max(id);
        self.id = Some(id);
    }

    fn route(&mut self, id: u64, route: Route) {
        self.note(id);
        self.link.flows().routes.insert(id, route);
    }
}

impl Drop for FlowPlace {
    fn drop(&mut self) {
        let mut flows = self.link.flows();
        flows.open -= 1;
        if let Some(id) = self.id {
            flows.routes.remove(&id);
        }
        drop(flows);
        self.link.touch();
        self.link.wake();
    }
}

/// The caller's end of a TCP flow, once its header is written.
pub(crate) struct TcpFlow {
    pub(super) send: SendStream,
    pub(super) recv: RecvStream,
    pub(super) _place: FlowPlace,
}

impl TcpFlow {
    /// Relay `reader` and `writer` over the flow until both directions end, or the link does. It
    /// returns once the peer has every byte, so the caller may close the link at once.
    pub(crate) async fn proxy<R, W>(
        mut self,
        reader: R,
        writer: W,
        link: &super::PeerLink,
    ) -> std::io::Result<()>
    where
        R: tokio::io::AsyncRead + Send + Unpin,
        W: tokio::io::AsyncWrite + Send + Unpin,
    {
        crate::proxy::proxy_halves_over_tunnel(
            reader,
            writer,
            Vec::new(),
            &mut self.send,
            self.recv,
            link.retired(),
        )
        .await
        .map_err(named_refusal)?;
        tokio::select! {
            // A host that stopped reading has all it wants, unless it withdrew the Service. A lost
            // connection may show here first.
            stopped = self.send.stopped() => match stopped {
                Ok(Some(REFUSED)) => Err(refused()),
                Ok(_) => Ok(()),
                Err(error) => Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionAborted,
                    error,
                )),
            },
            () = link.retired() => Err(std::io::ErrorKind::ConnectionAborted.into()),
        }
    }
}

/// Name a host's refusal, which arrives as a reset with [`REFUSED`]. It says no more than that:
/// whether the Service is missing or closed to this key is the host's to know.
fn named_refusal(error: std::io::Error) -> std::io::Error {
    let code = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<quinn::ReadError>())
        .and_then(|read| match read {
            quinn::ReadError::Reset(code) => {
                web_transport_quinn::proto::error_from_http3(code.into_inner())
            }
            _ => None,
        });
    if code == Some(REFUSED) {
        refused()
    } else {
        error
    }
}

fn refused() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::ConnectionRefused,
        "the peer refused the Service",
    )
}

impl TcpFlow {
    /// Finish sending and read to the end. The reset code, if the host reset the flow.
    #[cfg(test)]
    pub(crate) async fn reset_code(mut self) -> Option<u32> {
        let _ = self.send.finish();
        match self.recv.read_to_end(1 << 20).await {
            Err(web_transport_quinn::ReadToEndError::ReadError(
                web_transport_quinn::ReadError::Reset(code),
            )) => Some(code),
            _ => None,
        }
    }
}

/// The caller's end of a UDP flow. Dropping it ends the flow on both ends.
pub(crate) struct UdpFlow {
    pub(super) id: u64,
    pub(super) link: Arc<LinkShared>,
    pub(super) send: SendStream,
    pub(super) recv: RecvStream,
    pub(super) activity: Arc<Activity>,
    pub(super) _place: FlowPlace,
}

impl UdpFlow {
    /// Register where replies go: to `to` through `socket`.
    pub(super) fn new(
        link: Arc<LinkShared>,
        send: SendStream,
        recv: RecvStream,
        mut place: FlowPlace,
        socket: Arc<UdpSocket>,
        to: SocketAddr,
    ) -> Self {
        let id = u64::from(send.quic_id());
        let activity = Arc::new(Activity::new());
        place.route(
            id,
            Route {
                socket,
                to: Some(to),
                activity: activity.clone(),
            },
        );
        Self {
            id,
            link,
            send,
            recv,
            activity,
            _place: place,
        }
    }

    pub(crate) fn sender(&self) -> FlowSender {
        FlowSender {
            id: self.id,
            link: self.link.clone(),
            activity: self.activity.clone(),
        }
    }

    pub(crate) fn last_activity(&self) -> Instant {
        self.activity.last()
    }

    /// Resolve once the host ends the flow, or the link ends.
    pub(crate) async fn ended(&mut self) {
        let mut byte = [0; 1];
        let _ = self.recv.read(&mut byte).await;
    }
}

impl Drop for UdpFlow {
    fn drop(&mut self) {
        let _ = self.send.finish();
    }
}

/// Sends the messages of one UDP flow.
#[derive(Clone)]
pub(crate) struct FlowSender {
    id: u64,
    link: Arc<LinkShared>,
    activity: Arc<Activity>,
}

impl FlowSender {
    /// Send one whole message now, or drop it and count why.
    pub(crate) fn send(&self, message: &[u8]) {
        self.activity.touch();
        if let Err(reason) = send_message(&self.link, self.id, message) {
            self.link.counters.drop_for(reason);
        }
    }
}

fn send_message(link: &LinkShared, id: u64, message: &[u8]) -> Result<(), FlowDrop> {
    if message.len() > MESSAGE || FLOW_ID + message.len() > link.session.max_datagram_size() {
        return Err(FlowDrop::Oversized);
    }
    let mut datagram = BytesMut::with_capacity(FLOW_ID + message.len());
    datagram.put_slice(&encode_flow_id(id));
    datagram.put_slice(message);
    link.session
        .send_datagram(datagram.freeze())
        .map_err(|_| FlowDrop::Oversized)
}

/// Host: serve one flow the caller opened, until it ends.
pub(super) async fn serve(
    link: Arc<LinkShared>,
    services: Arc<Services>,
    mut send: SendStream,
    mut recv: RecvStream,
) {
    let id = u64::from(recv.quic_id());
    let refuse = |send: &mut SendStream, recv: &mut RecvStream, reason: Refusal| {
        link.counters.refuse(reason);
        let _ = send.reset(REFUSED);
        let _ = recv.stop(REFUSED);
    };
    let mut place = match FlowPlace::take(&link, MAX_FLOWS) {
        Ok(place) => place,
        Err(FlowError::Busy) => return refuse(&mut send, &mut recv, Refusal::Busy),
        Err(_) => return refuse(&mut send, &mut recv, Refusal::Unready),
    };
    // Held only while a test lets a datagram overtake this header.
    #[cfg(test)]
    drop(services.hold.read().await);
    let Ok(Some((transport, name))) = timeout(LINK_SETUP_BUDGET, read_header(&mut recv)).await
    else {
        return refuse(&mut send, &mut recv, Refusal::Header);
    };
    if !link.accepts_flows() {
        return refuse(&mut send, &mut recv, Refusal::Unready);
    }
    // Watched from before the check, so a replacement in between still ends the flow.
    let revoked = services.revoked(&link.peer, &name, transport);
    let backend = match services.authorize(&link.peer, &name, transport) {
        Ok(backend) => backend,
        Err(reason) => return refuse(&mut send, &mut recv, reason),
    };
    let Ok(descriptor) = services.descriptors.clone().try_acquire_owned() else {
        return refuse(&mut send, &mut recv, Refusal::Busy);
    };
    match transport {
        Transport::Tcp => {
            place.note(id);
            let retired = link.retired_future();
            tokio::pin!(retired, revoked);
            // Nothing reaches a backend that answers after the flow lost its Service.
            let connected = tokio::select! {
                biased;
                () = &mut retired => return,
                () = &mut revoked => return refuse(&mut send, &mut recv, Refusal::Revoked),
                connected = timeout(BACKEND_CONNECT, tokio::net::TcpStream::connect(&backend)) => {
                    connected
                }
            };
            let Ok(Ok(tcp)) = connected else {
                return refuse(&mut send, &mut recv, Refusal::Backend);
            };
            let mut lost = false;
            let ended = async {
                tokio::select! {
                    () = retired => {}
                    () = revoked => lost = true,
                }
            };
            let _ = proxy_tcp_over_tunnel(
                tcp,
                Vec::new(),
                &mut send,
                &mut recv,
                TcpByteCounters::default(),
                ended,
            )
            .await;
            if lost {
                refuse(&mut send, &mut recv, Refusal::Revoked);
            }
            drop(descriptor);
        }
        Transport::Udp => {
            tokio::pin!(revoked);
            let connected = tokio::select! {
                biased;
                () = link.retired_future() => return,
                () = &mut revoked => return refuse(&mut send, &mut recv, Refusal::Revoked),
                connected = timeout(BACKEND_CONNECT, connected_udp(&backend)) => connected,
            };
            let Ok(Ok(socket)) = connected else {
                return refuse(&mut send, &mut recv, Refusal::Backend);
            };
            serve_udp(link, place, send, recv, socket, descriptor, revoked).await;
        }
    }
}

/// A socket of this flow's own, so replies from the backend belong to it alone.
///
/// Nothing tells which address of a name answers UDP, so IPv4 goes first: a backend bound to the
/// IPv6 wildcard usually takes it too.
async fn connected_udp(backend: &str) -> std::io::Result<UdpSocket> {
    let mut addresses: Vec<SocketAddr> = tokio::net::lookup_host(backend).await?.collect();
    addresses.sort_by_key(SocketAddr::is_ipv6);
    let mut failed = std::io::ErrorKind::NotFound.into();
    for address in addresses {
        let local: SocketAddr = match address {
            SocketAddr::V4(_) => (std::net::Ipv4Addr::UNSPECIFIED, 0).into(),
            SocketAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        let socket = UdpSocket::from_std(crate::listener_socket::bind_udp_socket(local)?)?;
        match socket.connect(address).await {
            Ok(()) => return Ok(socket),
            Err(error) => failed = error,
        }
    }
    Err(failed)
}

async fn serve_udp(
    link: Arc<LinkShared>,
    mut place: FlowPlace,
    mut send: SendStream,
    mut recv: RecvStream,
    socket: UdpSocket,
    _descriptor: OwnedSemaphorePermit,
    revoked: impl Future<Output = ()>,
) {
    let id = u64::from(recv.quic_id());
    let socket = Arc::new(socket);
    let activity = Arc::new(Activity::new());
    place.route(
        id,
        Route {
            socket: socket.clone(),
            to: None,
            activity: activity.clone(),
        },
    );
    let idle = link.timing.idle;
    let mut message = vec![0; MESSAGE + 1];
    let mut byte = [0; 1];
    tokio::pin!(revoked);
    loop {
        let expiry = activity.last() + idle;
        tokio::select! {
            () = &mut revoked => {
                link.counters.refuse(Refusal::Revoked);
                let _ = send.reset(REFUSED);
                let _ = recv.stop(REFUSED);
                return;
            }
            // The caller ended the flow, or the link ended.
            _ = recv.read(&mut byte) => break,
            received = socket.recv(&mut message) => {
                let Ok(length) = received else { break };
                activity.touch();
                if let Err(reason) = send_message(&link, id, &message[..length]) {
                    link.counters.drop_for(reason);
                }
            }
            () = tokio::time::sleep_until(expiry) => {
                if activity.last() + idle <= Instant::now() {
                    break;
                }
            }
        }
    }
    let _ = send.finish();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_name_a_transport_and_a_valid_service() {
        assert_eq!(
            header(Transport::Udp, "game").as_deref(),
            Some(&b"\x01\x04game"[..])
        );
        assert_eq!(
            header(Transport::Tcp, "ssh-1").as_deref(),
            Some(&b"\x00\x05ssh-1"[..])
        );
        for bad in ["", "-ssh", "ssh-", "SSH", "s.h", &"a".repeat(64)] {
            assert_eq!(header(Transport::Tcp, bad), None, "{bad}");
        }
        assert!(header(Transport::Tcp, &"a".repeat(63)).is_some());
    }
}
