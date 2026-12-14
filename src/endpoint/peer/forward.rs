//! Forwards: local listeners whose TCP connections and UDP conversations become flows to one
//! Service on one exact peer.
//!
//! A UDP conversation is one source address and port on one Forward. It gets a flow of its own,
//! and its first message goes out once, right after the flow's header, without waiting for an
//! answer. Until then any further message drops: the conversation holds just that one.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until};

use std::future::Future;

#[cfg(test)]
use tokio::sync::watch;

#[cfg(test)]
use super::bindings::Selected;
use super::bindings::{Binding, Bindings};
use super::flows::FlowSender;
use super::{
    FlowDrop, MAX_CONVERSATIONS, MESSAGE, Owned, PeerAuthenticator, PeerCounters, Refusal,
};
use crate::EndpointIdentity;
use crate::config::peers::ForwardConfig;
use crate::endpoint::links::Links;
use crate::listener_socket::{
    DEFAULT_TCP_BACKLOG, bind_listeners, bind_tcp_listener, bind_udp_socket,
};
use crate::relay::AcceptBackoff;

/// What a Forward reaches: one Service on exactly the key its binding selects now.
#[derive(Clone, Debug)]
pub(crate) struct ForwardTarget {
    pub(crate) binding: Binding,
    pub(crate) service: String,
}

impl ForwardTarget {
    /// A Forward to a literal key, which never changes.
    #[cfg(test)]
    pub(crate) fn pinned(peer: EndpointIdentity, service: &str) -> Self {
        let (selected, binding) = watch::channel(Selected::Key(peer));
        // Kept by the receiver alone, the key stays as it is.
        drop(selected);
        Self {
            binding,
            service: service.to_owned(),
        }
    }

    /// The key to use now, and a future that resolves once the binding leaves it.
    fn current(&self) -> Option<(EndpointIdentity, impl Future<Output = ()> + use<>)> {
        let mut binding = self.binding.clone();
        let key = binding.borrow_and_update().key()?.clone();
        let moved = async move {
            if binding.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        };
        Some((key, moved))
    }
}

type PeerLinks = Arc<Links<PeerAuthenticator>>;

/// A listener's descriptor, then one more for each connection it accepts.
fn descriptor(descriptors: &Arc<Semaphore>) -> io::Result<OwnedSemaphorePermit> {
    descriptors
        .clone()
        .try_acquire_owned()
        .map_err(|_| io::Error::other("no descriptor left for a Forward"))
}

/// Every Forward of one process. Dropping it closes them all.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "held only so that every Forward stays open")
)]
pub(crate) struct Forwards {
    pub(crate) tcp: Vec<TcpForward>,
    pub(crate) udp: Vec<UdpForward>,
}

impl Forwards {
    /// Bind every address of `forwards`, each to what `bindings` selects for its peer, or none of
    /// them. Nothing is accepted before all have bound.
    pub(crate) fn bind(
        forwards: &[ForwardConfig],
        bindings: &Bindings,
        links: &PeerLinks,
        counters: &Arc<PeerCounters>,
        descriptors: &Arc<Semaphore>,
    ) -> io::Result<Self> {
        const KEY: &str = "forward[].listen";
        let skipped = |index: usize, transport| {
            move |_: &str, _: SocketAddr, error: &io::Error| {
                crate::runtime_log::forward_ipv6_loopback_skipped(index + 1, transport, error);
            }
        };
        let (mut tcp, mut udp) = (Vec::new(), Vec::new());
        for (index, forward) in forwards.iter().enumerate() {
            let target = bindings
                .target(&forward.target.peer, &forward.target.service)
                .ok_or_else(|| io::Error::other("a Forward has no binding"))?;
            if let Some(listen) = &forward.tcp {
                let bind = |address| Reserved::tcp(address, descriptors);
                let skipped = skipped(index, "tcp");
                for listener in bind_listeners(KEY, &listen.addresses(), bind, skipped)? {
                    tcp.push((listener, target.clone()));
                }
            }
            if let Some(listen) = &forward.udp {
                let bind = |address| Reserved::udp(address, descriptors);
                let skipped = skipped(index, "udp");
                for socket in bind_listeners(KEY, &listen.addresses(), bind, skipped)? {
                    udp.push((socket, target.clone()));
                }
            }
        }
        let shared = || (links.clone(), counters.clone(), descriptors.clone());
        Ok(Self {
            tcp: tcp
                .into_iter()
                .map(|(listener, target)| TcpForward::start(listener, target, shared()))
                .collect(),
            udp: udp
                .into_iter()
                .map(|(socket, target)| UdpForward::start(socket, target, shared()))
                .collect(),
        })
    }
}

/// A bound socket that nothing serves yet, and its descriptor.
struct Reserved<S> {
    socket: S,
    /// Where it bound, which tests dial.
    #[cfg(test)]
    address: SocketAddr,
    descriptor: OwnedSemaphorePermit,
}

impl Reserved<TcpListener> {
    fn tcp(listen: SocketAddr, descriptors: &Arc<Semaphore>) -> io::Result<Self> {
        let descriptor = descriptor(descriptors)?;
        let socket = bind_tcp_listener(listen, DEFAULT_TCP_BACKLOG)?;
        Ok(Self {
            #[cfg(test)]
            address: socket.local_addr()?,
            socket,
            descriptor,
        })
    }
}

impl Reserved<UdpSocket> {
    fn udp(listen: SocketAddr, descriptors: &Arc<Semaphore>) -> io::Result<Self> {
        let descriptor = descriptor(descriptors)?;
        let socket = UdpSocket::from_std(bind_udp_socket(listen)?)?;
        Ok(Self {
            #[cfg(test)]
            address: socket.local_addr()?,
            socket,
            descriptor,
        })
    }
}

/// What every Forward of a process shares.
type Shared = (PeerLinks, Arc<PeerCounters>, Arc<Semaphore>);

/// A TCP Forward. Dropping it closes the listener and every connection it carries.
pub(crate) struct TcpForward {
    #[cfg(test)]
    address: SocketAddr,
    _accepting: Owned,
}

impl TcpForward {
    #[cfg(test)]
    pub(crate) async fn bind(
        listen: SocketAddr,
        target: ForwardTarget,
        links: PeerLinks,
        counters: Arc<PeerCounters>,
        descriptors: Arc<Semaphore>,
    ) -> io::Result<Self> {
        let listener = Reserved::tcp(listen, &descriptors)?;
        Ok(Self::start(
            listener,
            target,
            (links, counters, descriptors),
        ))
    }

    fn start(
        reserved: Reserved<TcpListener>,
        target: ForwardTarget,
        (links, counters, descriptors): Shared,
    ) -> Self {
        #[cfg(test)]
        let address = reserved.address;
        let listener = reserved.socket;
        let listening = reserved.descriptor;
        let accepting = Owned::spawn(async move {
            let _listening = listening;
            let mut connections = JoinSet::new();
            let mut backoff = AcceptBackoff::default();
            loop {
                let accepted = tokio::select! {
                    accepted = listener.accept() => accepted,
                    Some(_) = connections.join_next() => continue,
                };
                let tcp = match accepted {
                    Ok((tcp, _)) => {
                        backoff.on_success();
                        tcp
                    }
                    Err(error) => match backoff.on_error(&error) {
                        Some(delay) => {
                            tokio::time::sleep(delay).await;
                            continue;
                        }
                        // The listener is broken, and the Forward ends with it.
                        None => return,
                    },
                };
                // Closed at once: there is no descriptor to carry it.
                let Ok(permit) = descriptor(&descriptors) else {
                    counters.refuse(Refusal::Busy);
                    continue;
                };
                let (target, links) = (target.clone(), links.clone());
                connections.spawn(forward_tcp(tcp, permit, target, links));
            }
        });
        Self {
            #[cfg(test)]
            address,
            _accepting: accepting,
        }
    }

    #[cfg(test)]
    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }
}

async fn forward_tcp(
    tcp: TcpStream,
    _descriptor: OwnedSemaphorePermit,
    target: ForwardTarget,
    links: PeerLinks,
) {
    // A disabled or unresolved Forward closes the connection at once.
    let Some((peer, moved)) = target.current() else {
        return;
    };
    let carried = async {
        let Ok(link) = links.link(&peer).await else {
            return;
        };
        let Ok(flow) = link.open_tcp(&target.service).await else {
            return;
        };
        let (reader, writer) = tcp.into_split();
        let _ = flow.proxy(reader, writer, &link).await;
    };
    // Leaving the key ends the flow and stops waiting for its link.
    tokio::select! {
        () = carried => {}
        () = moved => {}
    }
}

/// A UDP Forward. Dropping it closes the socket and every conversation.
pub(crate) struct UdpForward {
    #[cfg(test)]
    address: SocketAddr,
    #[cfg(test)]
    conversations: Arc<Mutex<Conversations>>,
    _serving: Owned,
}

#[derive(Default)]
struct Conversations {
    by_source: HashMap<SocketAddr, Conversation>,
    next: u64,
}

struct Conversation {
    /// Tells a conversation from a later one with the same source.
    generation: u64,
    /// `None` while its flow is being set up.
    sender: Option<FlowSender>,
}

fn lock(conversations: &Mutex<Conversations>) -> MutexGuard<'_, Conversations> {
    conversations.lock().unwrap_or_else(PoisonError::into_inner)
}

impl UdpForward {
    #[cfg(test)]
    pub(crate) async fn bind(
        listen: SocketAddr,
        target: ForwardTarget,
        links: PeerLinks,
        counters: Arc<PeerCounters>,
        descriptors: Arc<Semaphore>,
    ) -> io::Result<Self> {
        let socket = Reserved::udp(listen, &descriptors)?;
        Ok(Self::start(socket, target, (links, counters, descriptors)))
    }

    fn start(
        reserved: Reserved<UdpSocket>,
        target: ForwardTarget,
        (links, counters, _): Shared,
    ) -> Self {
        #[cfg(test)]
        let address = reserved.address;
        let socket = Arc::new(reserved.socket);
        let listening = reserved.descriptor;
        let conversations = Arc::new(Mutex::new(Conversations::default()));
        let serving = Owned::spawn({
            let conversations = conversations.clone();
            async move {
                let _listening = listening;
                let forward = Forward {
                    socket,
                    target,
                    links,
                    counters,
                    conversations,
                };
                forward.serve().await;
            }
        });
        Self {
            #[cfg(test)]
            address,
            #[cfg(test)]
            conversations,
            _serving: serving,
        }
    }

    #[cfg(test)]
    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }

    #[cfg(test)]
    pub(crate) fn conversations(&self) -> usize {
        lock(&self.conversations).by_source.len()
    }
}

struct Forward {
    socket: Arc<UdpSocket>,
    target: ForwardTarget,
    links: PeerLinks,
    counters: Arc<PeerCounters>,
    conversations: Arc<Mutex<Conversations>>,
}

impl Forward {
    async fn serve(self) {
        let forward = Arc::new(self);
        let mut running = JoinSet::new();
        // One byte more than a message, to tell a message that is too long.
        let mut message = vec![0; MESSAGE + 1];
        let mut backoff = AcceptBackoff::default();
        loop {
            let received = tokio::select! {
                received = forward.socket.recv_from(&mut message) => received,
                Some(_) = running.join_next() => continue,
            };
            let (length, source) = match received {
                Ok(received) => {
                    backoff.on_success();
                    received
                }
                Err(error) => match backoff.on_error(&error) {
                    Some(delay) => {
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    // The socket is broken, and the Forward ends with it.
                    None => return,
                },
            };
            let message = &message[..length];
            if length > MESSAGE {
                forward.counters.drop_for(FlowDrop::Oversized);
                continue;
            }
            let mut conversations = lock(&forward.conversations);
            if let Some(conversation) = conversations.by_source.get(&source) {
                match &conversation.sender {
                    Some(sender) => sender.send(message),
                    None => forward.counters.drop_for(FlowDrop::Pending),
                }
                continue;
            }
            if conversations.by_source.len() >= MAX_CONVERSATIONS {
                forward.counters.refuse(Refusal::Busy);
                continue;
            }
            conversations.next += 1;
            let generation = conversations.next;
            conversations.by_source.insert(
                source,
                Conversation {
                    generation,
                    sender: None,
                },
            );
            drop(conversations);
            running.spawn(
                forward
                    .clone()
                    .converse(source, generation, message.to_vec()),
            );
        }
    }

    /// Carry one conversation until its flow ends or it goes idle.
    async fn converse(self: Arc<Self>, source: SocketAddr, generation: u64, first: Vec<u8>) {
        self.carry(source, generation, first).await;
        let mut conversations = lock(&self.conversations);
        if conversations
            .by_source
            .get(&source)
            .is_some_and(|conversation| conversation.generation == generation)
        {
            conversations.by_source.remove(&source);
        }
    }

    async fn carry(&self, source: SocketAddr, generation: u64, first: Vec<u8>) {
        let Some((peer, moved)) = self.target.current() else {
            return;
        };
        tokio::select! {
            () = self.converse_with(&peer, source, generation, first) => {}
            () = moved => {}
        }
    }

    async fn converse_with(
        &self,
        peer: &EndpointIdentity,
        source: SocketAddr,
        generation: u64,
        first: Vec<u8>,
    ) {
        let Ok(link) = self.links.link(peer).await else {
            return;
        };
        let opened = link
            .open_udp(&self.target.service, self.socket.clone(), source)
            .await;
        let Ok(mut flow) = opened else {
            return;
        };
        let sender = flow.sender();
        // Once, without waiting for the host. It may overtake the header and be lost.
        sender.send(&first);
        if let Some(conversation) = lock(&self.conversations).by_source.get_mut(&source)
            && conversation.generation == generation
        {
            conversation.sender = Some(sender);
        }
        let idle = link.idle();
        loop {
            let expiry = flow.last_activity() + idle;
            tokio::select! {
                () = flow.ended() => return,
                () = sleep_until(expiry) => {
                    if flow.last_activity() + idle <= Instant::now() {
                        return;
                    }
                }
            }
        }
    }
}
