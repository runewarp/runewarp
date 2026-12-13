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

use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until};

use std::future::Future;

use tokio::sync::watch;

use super::bindings::{Binding, Selected};
use super::flows::FlowSender;
use super::{
    FlowDrop, MAX_CONVERSATIONS, MESSAGE, Owned, PeerAuthenticator, PeerCounters, Refusal,
};
use crate::EndpointIdentity;
use crate::endpoint::links::Links;
use crate::listener_socket::{DEFAULT_TCP_BACKLOG, bind_tcp_listener, bind_udp_socket};
use crate::relay::AcceptBackoff;

/// What a Forward reaches: one Service on exactly the key its binding selects now.
#[derive(Clone, Debug)]
pub(crate) struct ForwardTarget {
    pub(crate) binding: Binding,
    pub(crate) service: String,
}

impl ForwardTarget {
    /// A Forward to a literal key, which never changes.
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

/// A TCP Forward. Dropping it closes the listener and every connection it carries.
pub(crate) struct TcpForward {
    address: SocketAddr,
    _accepting: Owned,
}

impl TcpForward {
    pub(crate) async fn bind(
        listen: SocketAddr,
        target: ForwardTarget,
        links: PeerLinks,
        counters: Arc<PeerCounters>,
        descriptors: Arc<Semaphore>,
    ) -> io::Result<Self> {
        let listening = descriptor(&descriptors)?;
        let listener = bind_tcp_listener(listen, DEFAULT_TCP_BACKLOG)?;
        let address = listener.local_addr()?;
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
        Ok(Self {
            address,
            _accepting: accepting,
        })
    }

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
        flow.proxy(tcp, &link).await;
    };
    // Leaving the key ends the flow and stops waiting for its link.
    tokio::select! {
        () = carried => {}
        () = moved => {}
    }
}

/// A UDP Forward. Dropping it closes the socket and every conversation.
pub(crate) struct UdpForward {
    address: SocketAddr,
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
    pub(crate) async fn bind(
        listen: SocketAddr,
        target: ForwardTarget,
        links: PeerLinks,
        counters: Arc<PeerCounters>,
        descriptors: Arc<Semaphore>,
    ) -> io::Result<Self> {
        let listening = descriptor(&descriptors)?;
        let socket = Arc::new(UdpSocket::from_std(bind_udp_socket(listen)?)?);
        let address = socket.local_addr()?;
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
        Ok(Self {
            address,
            conversations,
            _serving: serving,
        })
    }

    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }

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
