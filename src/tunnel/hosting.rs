//! What one joined Endpoint connection hosts: its latest offer, what the Relay accepted of it and
//! grants since, and the Visitor credit that follows.

use std::sync::{Arc, Mutex as StdMutex, PoisonError};

use tokio::sync::{Mutex, oneshot, watch};

use super::credit::VisitorCredits;
use super::events::RelayRuntimeGeneration;
use super::join::{Availability, encode_join};
use super::stream::VisitorSend;
use super::{TunnelError, datagrams::Contexts};

pub(crate) struct Hosting {
    connection: quinn::Connection,
    generation: RelayRuntimeGeneration,
    control: Arc<Mutex<VisitorSend>>,
    contexts: Arc<Contexts>,
    credits: Arc<VisitorCredits>,
    /// What the Relay acknowledged last, less any grant it has withdrawn since.
    availability: watch::Sender<Availability>,
    /// The Relay's latest word on what this key may host. Empty until a policy change.
    grants: watch::Sender<Availability>,
    offer: StdMutex<Offer>,
}

struct Offer {
    latest: Availability,
    /// Takes the acknowledgement of `latest`. A `joined` nobody waits for is a protocol error.
    answer: Option<oneshot::Sender<Availability>>,
}

impl Hosting {
    /// A connection that joined with `offer` and was acknowledged as `effective`.
    pub(super) fn new(
        connection: quinn::Connection,
        generation: RelayRuntimeGeneration,
        control: Arc<Mutex<VisitorSend>>,
        contexts: Arc<Contexts>,
        credits: Arc<VisitorCredits>,
        offer: Availability,
        effective: Availability,
    ) -> Arc<Self> {
        // Only a Visitor host reserves credit. Calls and links need none.
        credits.follow_role(effective.visitor);
        Arc::new(Self {
            connection,
            generation,
            control,
            contexts,
            credits,
            availability: watch::Sender::new(effective),
            grants: watch::Sender::new(Availability::default()),
            offer: StdMutex::new(Offer {
                latest: offer,
                answer: None,
            }),
        })
    }

    /// What this connection hosts now.
    pub(crate) fn availability(&self) -> watch::Receiver<Availability> {
        self.availability.subscribe()
    }

    /// The acknowledgement of an offer arrived. An error breaks the control protocol.
    pub(super) fn joined(&self, effective: Availability) -> Result<(), &'static str> {
        let mut offer = self.offer();
        let answer = offer.answer.take().ok_or("unexpected-control-message")?;
        if effective.intersect(offer.latest) != effective {
            return Err("joined-beyond-offer");
        }
        drop(offer);
        self.update(effective);
        let _ = answer.send(effective);
        Ok(())
    }

    /// A policy change altered what this key may host. What went is gone already; what came needs
    /// a fresh offer.
    pub(super) fn granted(&self, grants: Availability) {
        let left = self.availability.borrow().intersect(grants);
        self.update(left);
        self.grants.send_replace(grants);
    }

    fn update(&self, effective: Availability) {
        self.credits.follow_role(effective.visitor);
        self.availability
            .send_if_modified(|current| std::mem::replace(current, effective) != effective);
    }

    /// Offer what this Endpoint hosts now and return what the Relay acknowledges. Roles it gains
    /// take placement only from then on; roles it drops leave at once. One offer at a time. Fails
    /// once the connection takes no new work. Dropping this future may leave half a line on the
    /// control stream, so only do that along with the connection.
    pub(crate) async fn reoffer(&self, offer: Availability) -> Result<Availability, TunnelError> {
        let (answer, answered) = oneshot::channel();
        *self.offer() = Offer {
            latest: offer,
            answer: Some(answer),
        };
        let line = encode_join(self.generation, offer);
        let mut sealed = self.contexts.sealed();
        {
            let mut control = self.control.lock().await;
            // A withdrawal seals before it takes its turn here, and nothing may follow it.
            if *sealed.borrow() {
                return Err(TunnelError::ControlStreamEnded);
            }
            let written = control.write_all(&line).await;
            written.map_err(|_| TunnelError::ControlStreamEnded)?;
        }
        tokio::select! {
            effective = answered => effective.map_err(|_| TunnelError::ControlStreamEnded),
            _ = sealed.wait_for(|sealed| *sealed) => Err(TunnelError::ControlStreamEnded),
            error = self.connection.closed() => Err(TunnelError::Transport(error)),
        }
    }

    /// Offer again whenever `hosted` changes, and whenever the Relay grants more of it than this
    /// connection has. Ends once the connection takes no new work.
    pub(crate) async fn follow(&self, mut hosted: watch::Receiver<Availability>) {
        let mut grants = self.grants.subscribe();
        // Grants that arrived before this call count too.
        grants.mark_changed();
        let mut sealed = self.contexts.sealed();
        loop {
            let wanted = *hosted.borrow_and_update();
            let grantable = wanted.intersect(*grants.borrow_and_update());
            let lacking = grantable.intersect(*self.availability.borrow()) != grantable;
            let offered = self.offer().latest;
            if (wanted != offered || lacking) && self.reoffer(wanted).await.is_err() {
                return;
            }
            tokio::select! {
                _ = sealed.wait_for(|sealed| *sealed) => return,
                Ok(()) = hosted.changed() => {}
                Ok(()) = grants.changed() => {}
                else => return,
            }
        }
    }

    fn offer(&self) -> std::sync::MutexGuard<'_, Offer> {
        self.offer.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
