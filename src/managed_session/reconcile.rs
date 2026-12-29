//! Latest-state, non-preemptive reconciliation helpers.
//!
//! While an apply is in flight, newer snapshots collapse to a single pending
//! candidate. Equal applied revisions are skipped when idle. Previously applied
//! but non-current revisions remain valid rollback candidates because equality
//! is checked only against the current applied revision.

/// Memory-only applied revision retained by one Managed-session process.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AppliedRevision {
    revision: Option<String>,
}

impl AppliedRevision {
    pub fn new() -> Self {
        Self { revision: None }
    }

    pub fn get(&self) -> Option<&str> {
        self.revision.as_deref()
    }

    #[cfg(test)]
    pub fn matches(&self, revision: &str) -> bool {
        self.revision.as_deref() == Some(revision)
    }

    pub fn set(&mut self, revision: impl Into<String>) {
        self.revision = Some(revision.into());
    }
}

/// Latest successfully applied snapshot on one live Managed-session connection.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ConnectionApplied {
    revision: Option<String>,
    change_seq: Option<u64>,
    highest_change_seq: Option<(u64, String)>,
}

impl ConnectionApplied {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn matches(&self, revision: &str, change_seq: Option<u64>) -> bool {
        self.revision.as_deref() == Some(revision) && self.change_seq == change_seq
    }

    pub(crate) fn highest_change_seq(&self) -> Option<(u64, &str)> {
        self.highest_change_seq
            .as_ref()
            .map(|(seq, revision)| (*seq, revision.as_str()))
    }

    pub(crate) fn set(&mut self, revision: impl Into<String>, change_seq: Option<u64>) {
        let revision = revision.into();
        if let Some(seq) = change_seq {
            self.highest_change_seq = Some((seq, revision.clone()));
        }
        self.revision = Some(revision);
        self.change_seq = change_seq;
    }
}

/// A validated snapshot ready for role-adapter apply.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QueuedSnapshot<I> {
    pub revision: String,
    pub change_seq: Option<u64>,
    pub input: I,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct SnapshotMeta {
    revision: String,
    change_seq: Option<u64>,
}

/// Collapse queue for non-preemptive latest-state reconciliation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotQueue<I> {
    pending: Option<QueuedSnapshot<I>>,
    applying: Option<SnapshotMeta>,
}

impl<I> Default for SnapshotQueue<I> {
    fn default() -> Self {
        Self::new()
    }
}

impl<I> SnapshotQueue<I> {
    pub fn new() -> Self {
        Self {
            pending: None,
            applying: None,
        }
    }

    pub(crate) fn has_pending(&self) -> bool {
        self.pending.is_some()
    }

    pub(crate) fn pending_meta(&self) -> Option<(&str, Option<u64>)> {
        self.pending
            .as_ref()
            .map(|pending| (pending.revision.as_str(), pending.change_seq))
    }

    pub(crate) fn applying_meta(&self) -> Option<(&str, Option<u64>)> {
        self.applying
            .as_ref()
            .map(|applying| (applying.revision.as_str(), applying.change_seq))
    }

    /// Retain only the newest candidate while an apply is in flight.
    ///
    /// Returns the superseded pending revision when one is replaced.
    pub fn note_while_applying(&mut self, snapshot: QueuedSnapshot<I>) -> Option<String> {
        debug_assert!(self.applying.is_some());
        let superseded = self
            .pending
            .as_ref()
            .map(|pending| pending.revision.clone());
        self.pending = Some(snapshot);
        superseded
    }

    /// Retain a candidate while idle. Later [`take_next`] starts the apply.
    ///
    /// Returns the superseded pending revision when one is replaced.
    pub fn note_when_idle(&mut self, snapshot: QueuedSnapshot<I>) -> Option<String> {
        debug_assert!(self.applying.is_none());
        let superseded = self
            .pending
            .as_ref()
            .map(|pending| pending.revision.clone());
        self.pending = Some(snapshot);
        superseded
    }

    /// Take the newest pending candidate and mark apply in flight.
    pub fn take_next(&mut self) -> Option<QueuedSnapshot<I>> {
        if self.applying.is_some() {
            return None;
        }
        let next = self.pending.take()?;
        self.applying = Some(SnapshotMeta {
            revision: next.revision.clone(),
            change_seq: next.change_seq,
        });
        Some(next)
    }

    /// Mark the active apply finished so a pending candidate can start.
    pub fn finish_apply(&mut self) {
        self.applying = None;
    }
}

#[cfg(test)]
mod tests {
    use super::{AppliedRevision, QueuedSnapshot, SnapshotQueue};

    fn snapshot(revision: &str) -> QueuedSnapshot<&'static str> {
        QueuedSnapshot {
            revision: revision.to_owned(),
            change_seq: None,
            input: "input",
        }
    }

    #[test]
    fn equal_applied_revision_is_detectable_and_memory_only() {
        let mut applied = AppliedRevision::new();
        assert!(!applied.matches("rev-1"));
        applied.set("rev-1");
        assert!(applied.matches("rev-1"));
        assert!(!applied.matches("rev-2"));
        // A fresh process has no retained revision.
        assert_eq!(AppliedRevision::new().get(), None);
    }

    #[test]
    fn previously_applied_revision_remains_a_rollback_candidate() {
        let mut applied = AppliedRevision::new();
        applied.set("rev-a");
        applied.set("rev-b");
        // Equality is only against the current applied revision.
        assert!(!applied.matches("rev-a"));
        assert!(applied.matches("rev-b"));
    }

    #[test]
    fn queue_is_non_preemptive_and_keeps_only_latest_pending() {
        let mut queue = SnapshotQueue::new();
        queue.note_when_idle(snapshot("rev-1"));
        let first = queue.take_next().expect("idle take starts apply");
        assert_eq!(first.revision, "rev-1");
        assert!(
            queue.take_next().is_none(),
            "cannot start another apply while one is in flight"
        );

        queue.note_while_applying(snapshot("rev-2"));
        let superseded = queue.note_while_applying(snapshot("rev-3"));
        assert_eq!(superseded.as_deref(), Some("rev-2"));
        queue.finish_apply();

        let next = queue.take_next().expect("pending newest remains");
        assert_eq!(next.revision, "rev-3");
        queue.finish_apply();
        assert!(queue.take_next().is_none());
    }
}
