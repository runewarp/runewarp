//! Relay runtime generations and the Relay state that Tunnel snapshots carry.
//!
//! The Relay sends its full current snapshot as the first Tunnel control stream message and again
//! whenever it changes. There is no history or acknowledgment: a slow reader receives only the
//! latest snapshot.

use std::fmt;
use std::sync::Arc;

use tokio::sync::watch;
use uuid::{Uuid, Variant, Version};

/// Opaque identifier of one Relay process incarnation.
///
/// A Relay mints a fresh UUIDv7 at startup. It is neither a credential nor enrollment identity;
/// Endpoints only compare values to tell one runtime generation of the same Relay from another.
/// UUIDv7 embeds its millisecond mint time, which it reveals. Generations from different processes
/// sort by that timestamp only to the millisecond; Core never relies on their order.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct RelayRuntimeGeneration(Uuid);

impl RelayRuntimeGeneration {
    /// Mint a fresh generation for a starting Relay process.
    pub fn generate() -> Self {
        Self(Uuid::now_v7())
    }

    /// Parse the wire form: a UUIDv7 in canonical lowercase hyphenated form. Uppercase,
    /// unhyphenated, braced, URN, other-version, and other-variant forms are rejected.
    pub(crate) fn parse(value: &str) -> Option<Self> {
        let uuid = Uuid::try_parse(value).ok()?;
        let canonical = uuid.hyphenated().encode_lower(&mut Uuid::encode_buffer()) == value;
        (canonical
            && uuid.get_version() == Some(Version::SortRand)
            && uuid.get_variant() == Variant::RFC4122)
            .then_some(Self(uuid))
    }
}

impl fmt::Display for RelayRuntimeGeneration {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0.hyphenated(), formatter)
    }
}

impl fmt::Debug for RelayRuntimeGeneration {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "RelayRuntimeGeneration({self})")
    }
}

/// Full Relay snapshot delivered on the Tunnel control stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TunnelEventState {
    /// Generation of the Relay runtime serving this connection.
    pub relay_generation: RelayRuntimeGeneration,
    /// Replacement hint: another runtime generation behind the same Relay address that Endpoints
    /// may open a candidate connection to. `None` when the Relay advertises no replacement.
    pub replacement_generation: Option<RelayRuntimeGeneration>,
}

impl TunnelEventState {
    /// Snapshot of a Relay running `relay_generation` with no replacement hint.
    pub(crate) fn current(relay_generation: RelayRuntimeGeneration) -> Self {
        Self {
            relay_generation,
            replacement_generation: None,
        }
    }

    /// The replacement hint, unless it names this snapshot's own generation.
    pub(crate) fn hinted_replacement(&self) -> Option<RelayRuntimeGeneration> {
        self.replacement_generation
            .filter(|replacement| *replacement != self.relay_generation)
    }
}

/// Relay-wide source of the current Tunnel snapshot.
///
/// Every Tunnel connection of one Relay runtime follows the same source. Publishing a new
/// replacement hint wakes each connection's control stream writer, which writes only the latest
/// snapshot: a writer blocked on flow control coalesces intermediate changes instead of queueing them.
#[derive(Clone, Debug)]
pub struct RelayTunnelEvents {
    snapshot: Arc<watch::Sender<TunnelEventState>>,
}

impl RelayTunnelEvents {
    /// Source for a Relay running `relay_generation`, starting with no replacement hint.
    pub fn new(relay_generation: RelayRuntimeGeneration) -> Self {
        Self {
            snapshot: Arc::new(watch::Sender::new(TunnelEventState::current(
                relay_generation,
            ))),
        }
    }

    /// Generation of this Relay runtime.
    pub fn relay_generation(&self) -> RelayRuntimeGeneration {
        self.snapshot.borrow().relay_generation
    }

    /// Advertise `replacement` to every live connection, or clear the hint with `None`.
    ///
    /// A hint naming this runtime's own generation is suppressed, so one input can be published
    /// to both the old and new runtime. Publishing the advertised value again wakes nobody.
    pub fn set_replacement_generation(&self, replacement: Option<RelayRuntimeGeneration>) {
        self.snapshot.send_if_modified(|snapshot| {
            let advertised = replacement.filter(|value| *value != snapshot.relay_generation);
            let changed = snapshot.replacement_generation != advertised;
            snapshot.replacement_generation = advertised;
            changed
        });
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<TunnelEventState> {
        self.snapshot.subscribe()
    }
}

impl From<RelayRuntimeGeneration> for RelayTunnelEvents {
    fn from(relay_generation: RelayRuntimeGeneration) -> Self {
        Self::new(relay_generation)
    }
}

#[cfg(test)]
mod tests {
    use super::{RelayRuntimeGeneration, RelayTunnelEvents};

    const GENERATION: &str = "01928f3e-7b6a-7c3d-8e4f-0123456789ab";
    const REPLACEMENT: &str = "01928f3e-9c1d-7fed-9cba-9876543210fe";

    fn generation(value: &str) -> RelayRuntimeGeneration {
        RelayRuntimeGeneration::parse(value).expect("valid generation")
    }

    #[test]
    fn generation_parsing_accepts_only_the_canonical_uuidv7_form() {
        assert!(RelayRuntimeGeneration::parse(GENERATION).is_some());
        for invalid in [
            "",
            "01928F3E-7B6A-7C3D-8E4F-0123456789AB",
            "01928f3e7b6a7c3d8e4f0123456789ab",
            "{01928f3e-7b6a-7c3d-8e4f-0123456789ab}",
            "urn:uuid:01928f3e-7b6a-7c3d-8e4f-0123456789ab",
            "01928f3e-7b6a-4c3d-8e4f-0123456789ab",
            "01928f3e-7b6a-7c3d-ce4f-0123456789ab",
            "01928f3e-7b6a-7c3d-8e4f-0123456789a",
            "0123456789abcdef0123456789abcdef",
            "00000000-0000-0000-0000-000000000000",
        ] {
            assert_eq!(RelayRuntimeGeneration::parse(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn published_hints_wake_subscribers_except_self_and_repeated_hints() {
        let events = RelayTunnelEvents::new(generation(GENERATION));
        let mut subscriber = events.subscribe();
        subscriber.mark_unchanged();

        events.set_replacement_generation(Some(generation(GENERATION)));
        assert!(!subscriber.has_changed().expect("source alive"));

        events.set_replacement_generation(Some(generation(REPLACEMENT)));
        assert!(subscriber.has_changed().expect("source alive"));
        assert_eq!(
            subscriber.borrow_and_update().replacement_generation,
            Some(generation(REPLACEMENT))
        );

        events.set_replacement_generation(Some(generation(REPLACEMENT)));
        assert!(!subscriber.has_changed().expect("source alive"));

        events.set_replacement_generation(Some(generation(GENERATION)));
        assert_eq!(subscriber.borrow_and_update().replacement_generation, None);
    }
}
