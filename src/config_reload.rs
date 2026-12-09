//! Reload plumbing shared by the Relay and the Endpoint: the outcome of one config reload,
//! the one-slot request channel that coalesces bursts, and the Unix SIGHUP forwarder.

/// What one config reload did. Logged once per reload and counted by outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigReloadOutcome {
    /// The candidate was valid and changed live state.
    Applied,
    /// The candidate was valid and equivalent to the running config.
    Unchanged,
    /// The candidate was invalid or changed a restart-only key; the running config stays.
    Rejected,
    /// This runtime takes no config reloads, such as a Managed Relay.
    Ignored,
}

impl ConfigReloadOutcome {
    pub const ALL: [Self; 4] = [
        Self::Applied,
        Self::Unchanged,
        Self::Rejected,
        Self::Ignored,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::Unchanged => "unchanged",
            Self::Rejected => "rejected",
            Self::Ignored => "ignored",
        }
    }
}

impl crate::metrics::LabelValue for ConfigReloadOutcome {
    const KEY: &'static str = "outcome";
    const ALL: &'static [Self] = &Self::ALL;

    fn as_str(self) -> &'static str {
        ConfigReloadOutcome::as_str(self)
    }

    fn index(self) -> usize {
        self as usize
    }
}

/// Sends reload requests. At most one request waits; more coalesce into it.
#[derive(Clone, Debug)]
pub struct ConfigReloadTrigger(tokio::sync::mpsc::Sender<()>);

/// Receives coalesced reload requests.
#[derive(Debug)]
pub struct ConfigReloadRequests(tokio::sync::mpsc::Receiver<()>);

/// A one-slot reload request channel.
pub fn config_reload_channel() -> (ConfigReloadTrigger, ConfigReloadRequests) {
    let (sender, receiver) = tokio::sync::mpsc::channel(1);
    (ConfigReloadTrigger(sender), ConfigReloadRequests(receiver))
}

impl ConfigReloadTrigger {
    /// Request a reload. Returns `false` when one is already waiting, which then covers this one:
    /// it reads the file when it runs, so it sees the latest edit.
    pub fn request(&self) -> bool {
        self.0.try_send(()).is_ok()
    }
}

impl ConfigReloadRequests {
    /// The next request, or `None` once every trigger is gone.
    pub async fn next(&mut self) -> Option<()> {
        self.0.recv().await
    }
}

/// Forward each SIGHUP to `trigger`. The handler is installed before this returns, so call it
/// before readiness opens: from then on SIGHUP no longer terminates the process.
#[cfg(unix)]
pub fn forward_sighup(trigger: ConfigReloadTrigger) -> std::io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut hangup = signal(SignalKind::hangup())?;
    tokio::spawn(async move {
        while hangup.recv().await.is_some() {
            trigger.request();
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::config_reload_channel;

    #[tokio::test]
    async fn a_burst_of_requests_coalesces_into_one_pending_reload() {
        let (trigger, mut requests) = config_reload_channel();

        assert!(trigger.request());
        assert!(!trigger.request(), "a second request joins the pending one");
        assert!(!trigger.request());
        assert_eq!(requests.next().await, Some(()));
        // Taken requests free the slot for the next burst.
        assert!(trigger.request());
        assert_eq!(requests.next().await, Some(()));

        drop(trigger);
        assert_eq!(requests.next().await, None);
    }
}
