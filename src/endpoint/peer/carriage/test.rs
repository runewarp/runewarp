//! What tests use to watch packets cross a link's context, and change those that arrive as a
//! hostile Relay could. None of it is built outside tests.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use bytes::Bytes;

use super::lock;
use crate::tunnel::LINK_PACKET;

/// Changes each packet that arrives into whatever the test wants to arrive instead.
type Intercept = Box<dyn FnMut(Bytes) -> Vec<Bytes> + Send>;

/// Packets in one direction, by their size on the context.
#[derive(Default)]
pub(crate) struct Sizes {
    packets: AtomicU64,
    /// Exactly a link packet.
    full: AtomicU64,
    /// Exactly a link packet because the carriage padded them.
    padded: AtomicU64,
    largest: AtomicUsize,
}

impl Sizes {
    fn count(&self, wire: &[u8]) {
        self.packets.fetch_add(1, Ordering::Relaxed);
        if wire.len() == LINK_PACKET {
            self.full.fetch_add(1, Ordering::Relaxed);
            if wire[0] & 0x40 == 0 {
                self.padded.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.largest.fetch_max(wire.len(), Ordering::Relaxed);
    }

    /// Packets, of which exactly a link packet, of which padded, and the largest.
    pub(crate) fn get(&self) -> (u64, u64, u64, usize) {
        (
            self.packets.load(Ordering::Relaxed),
            self.full.load(Ordering::Relaxed),
            self.padded.load(Ordering::Relaxed),
            self.largest.load(Ordering::Relaxed),
        )
    }
}

#[derive(Default)]
pub(crate) struct Hooks {
    /// Every packet in either direction while a test records what the Relay sees, and whether this
    /// side sent it.
    recorded: Mutex<Option<Vec<(bool, Bytes)>>>,
    pub(crate) sent: Sizes,
    pub(crate) received: Sizes,
    intercept: Mutex<Option<Intercept>>,
}

impl Hooks {
    pub(super) fn depart(&self, wire: &[u8]) {
        self.sent.count(wire);
        if let Some(recorded) = lock(&self.recorded).as_mut() {
            recorded.push((true, Bytes::copy_from_slice(wire)));
        }
    }

    /// What reaches the carriage when `wire` arrives.
    pub(super) fn arrive(&self, wire: Bytes) -> Vec<Bytes> {
        self.received.count(&wire);
        if let Some(recorded) = lock(&self.recorded).as_mut() {
            recorded.push((false, wire.clone()));
        }
        match lock(&self.intercept).as_mut() {
            Some(intercept) => intercept(wire),
            None => vec![wire],
        }
    }

    /// Keep every packet from now on, as the Relay forwards it.
    pub(crate) fn record(&self) {
        *lock(&self.recorded) = Some(Vec::new());
    }

    /// Every packet recorded, sent or received.
    pub(crate) fn recorded(&self) -> Vec<Bytes> {
        self.recorded_where(|_| true)
    }

    pub(crate) fn sent(&self) -> Vec<Bytes> {
        self.recorded_where(|sent| sent)
    }

    pub(crate) fn received(&self) -> Vec<Bytes> {
        self.recorded_where(|sent| !sent)
    }

    fn recorded_where(&self, keep: impl Fn(bool) -> bool) -> Vec<Bytes> {
        lock(&self.recorded)
            .iter()
            .flatten()
            .filter(|(sent, _)| keep(*sent))
            .map(|(_, packet)| packet.clone())
            .collect()
    }

    /// Hand each packet that arrives from now on to `intercept` instead, or stop.
    pub(crate) fn intercept(
        &self,
        intercept: Option<impl FnMut(Bytes) -> Vec<Bytes> + Send + 'static>,
    ) {
        *lock(&self.intercept) = intercept.map(|intercept| Box::new(intercept) as Intercept);
    }
}
