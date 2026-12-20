//! Which key each persistent Forward reaches, which callers each Service admits, and which key a
//! one-shot `runewarp connect` call targets.
//!
//! Persistent Forwards ([`Bindings`]) resolve literal `rw1` keys and local `[peers]` pins only,
//! never Control's Managed peer directory — not at startup, not on directory updates, not on
//! reload, and not across process restart. Removing a local pin transitions its Forwards to
//! [`Selected::Unresolved`] and retires the old key's links and setups immediately, even if
//! Control's directory names the same key. Only an explicit local rebind (`[peers]` entry or
//! literal `rw1` key) selects a key again. Inbound `allow-peers` also resolves local `[peers]`
//! pins only.
//!
//! One-shot `runewarp connect` ([`OneShotBinding`]) resolves literal `rw1` keys, then local
//! `[peers]` pins, then Control's Managed peer directory. A local pin that overrides a different
//! key from Control's directory is warned about by count. Nothing here logs aliases or keys.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::watch;

use super::flows::{AllowPeers, PeerService, Services};
use super::forward::ForwardTarget;
use super::name::PeerName;
use crate::EndpointIdentity;

/// A local Service as configured, before its inbound names are resolved.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ServiceConfig {
    pub(crate) name: String,
    /// Backends as `HOST:PORT`.
    pub(crate) tcp: Option<String>,
    pub(crate) udp: Option<String>,
    /// `None` admits any caller the Relay admits, as `["*"]` does.
    pub(crate) allow: Option<Vec<PeerName>>,
}

/// Why a reload was refused. Nothing it carried took effect.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ReloadError {
    /// A Service admits an alias that no local pin names.
    UnknownInboundAlias,
}

impl std::fmt::Display for ReloadError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownInboundAlias => {
                formatter.write_str("a Service admits an alias that no local pin names")
            }
        }
    }
}

impl std::error::Error for ReloadError {}

/// Where one Forward or one-shot call leads now.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Selected {
    Key(EndpointIdentity),
    /// No local pin (or, for one-shot `connect`, directory entry) names its alias.
    Unresolved,
}

impl Selected {
    pub(crate) fn key(&self) -> Option<&EndpointIdentity> {
        match self {
            Self::Key(key) => Some(key),
            Self::Unresolved => None,
        }
    }
}

/// What a Forward or one-shot call follows to find its key.
pub(crate) type Binding = watch::Receiver<Selected>;

/// Ends links and setups to a key that no Forward selects any more.
pub(crate) trait Retire: Send + Sync {
    fn retire(&self, key: &EndpointIdentity);
}

/// Persistent Forward and inbound Service bindings of one `runewarp run` process.
///
/// Resolves literal `rw1` keys and local `[peers]` pins only; never consults Control's peer
/// directory.
pub(crate) struct Bindings {
    state: Mutex<State>,
    services: Arc<Services>,
    links: Arc<dyn Retire>,
}

struct State {
    local: HashMap<String, EndpointIdentity>,
    forwards: HashMap<PeerName, watch::Sender<Selected>>,
}

impl Bindings {
    /// Resolve every persistent Forward from local `[peers]` pins and literal `rw1` keys only.
    pub(crate) fn start(
        local: Vec<(String, EndpointIdentity)>,
        forwards: &[PeerName],
        services: Arc<Services>,
        links: Arc<dyn Retire>,
    ) -> Self {
        let mut state = State {
            local: local.into_iter().collect(),
            forwards: HashMap::new(),
        };
        for name in forwards {
            let selected = state.resolve(name);
            state
                .forwards
                .insert(name.clone(), watch::Sender::new(selected));
        }
        Self {
            state: Mutex::new(state),
            services,
            links,
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What a configured Forward to `peer` reaches, and follows.
    pub(crate) fn target(&self, peer: &PeerName, service: &str) -> Option<ForwardTarget> {
        let binding = self.lock().forwards.get(peer)?.subscribe();
        Some(ForwardTarget {
            binding,
            service: service.to_owned(),
        })
    }

    /// Apply new local pins and Services together, or nothing if any inbound alias is unknown.
    pub(crate) fn reload(
        &self,
        local: Vec<(String, EndpointIdentity)>,
        services: Vec<ServiceConfig>,
    ) -> Result<(), ReloadError> {
        let local: HashMap<_, _> = local.into_iter().collect();
        let services = inbound(services, &local)?;
        let mut state = self.lock();
        let before = state.selected_keys();
        state.local = local;
        let names: Vec<PeerName> = state.forwards.keys().cloned().collect();
        for name in names {
            if matches!(name, PeerName::Key(_)) {
                continue;
            }
            let selected = state.resolve(&name);
            state.select(&name, selected);
        }
        let retired = state.retired_since(&before);
        drop(state);
        self.services.replace(services);
        self.retire(retired);
        Ok(())
    }

    fn retire(&self, keys: Vec<EndpointIdentity>) {
        for key in &keys {
            self.links.retire(key);
        }
    }
}

impl State {
    fn resolve(&self, name: &PeerName) -> Selected {
        match name {
            PeerName::Key(key) => Selected::Key(key.clone()),
            PeerName::Alias(alias) => match self.local.get(alias) {
                Some(key) => Selected::Key(key.clone()),
                None => Selected::Unresolved,
            },
        }
    }

    fn select(&mut self, name: &PeerName, selected: Selected) {
        if let Some(forward) = self.forwards.get_mut(name) {
            forward.send_if_modified(|current| {
                std::mem::replace(current, selected.clone()) != selected
            });
        }
    }

    fn selected_keys(&self) -> HashSet<EndpointIdentity> {
        self.forwards
            .values()
            .filter_map(|forward| forward.borrow().key().cloned())
            .collect()
    }

    /// Keys selected before that no Forward selects now.
    fn retired_since(&self, before: &HashSet<EndpointIdentity>) -> Vec<EndpointIdentity> {
        let now = self.selected_keys();
        before.difference(&now).cloned().collect()
    }
}

/// Binding for a one-shot `runewarp connect` call: literal `rw1` key, then local `[peers]` pin,
/// then Control's Managed peer directory.
pub(crate) struct OneShotBinding {
    state: Mutex<OneShotState>,
}

struct OneShotState {
    local: HashMap<String, EndpointIdentity>,
    managed: HashMap<String, EndpointIdentity>,
    target: PeerName,
    selected: watch::Sender<Selected>,
    /// The names already warned about because their local pins override another key from Control.
    shadowed: HashSet<String>,
}

impl OneShotBinding {
    /// Resolve `target` from `local` pins ahead of Control's `managed` directory.
    pub(crate) fn start(
        local: Vec<(String, EndpointIdentity)>,
        managed: Vec<(String, EndpointIdentity)>,
        target: PeerName,
    ) -> Self {
        let mut state = OneShotState {
            local: local.into_iter().collect(),
            managed: managed.into_iter().collect(),
            target,
            selected: watch::Sender::new(Selected::Unresolved),
            shadowed: HashSet::new(),
        };
        state.warn_shadowed();
        let selected = state.resolve();
        state.selected.send_replace(selected);
        Self {
            state: Mutex::new(state),
        }
    }

    fn lock(&self) -> MutexGuard<'_, OneShotState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Watch handle for the resolved key of this call.
    pub(crate) fn binding(&self) -> Binding {
        self.lock().selected.subscribe()
    }

    /// Apply a complete Managed peer directory. Local `[peers]` pins stay strictly ahead of
    /// Control; an unpinned alias follows Control's directory.
    pub(crate) fn apply_managed(&self, managed: Vec<(String, EndpointIdentity)>) {
        let mut state = self.lock();
        state.managed = managed.into_iter().collect();
        state.warn_shadowed();
        let selected = state.resolve();
        state
            .selected
            .send_if_modified(|current| std::mem::replace(current, selected.clone()) != selected);
    }
}

impl OneShotState {
    /// Warn when the local pins that override a different key from Control's directory change. A
    /// pin for the very same key overrides nothing: it only confirms what Control says.
    fn warn_shadowed(&mut self) {
        let shadowed: HashSet<String> = self
            .local
            .iter()
            .filter(|(name, key)| self.managed.get(*name).is_some_and(|other| other != *key))
            .map(|(name, _)| name.clone())
            .collect();
        if shadowed != self.shadowed && !shadowed.is_empty() {
            crate::runtime_log::directory_names_shadowed(shadowed.len());
        }
        self.shadowed = shadowed;
    }

    fn resolve(&self) -> Selected {
        match &self.target {
            PeerName::Key(key) => Selected::Key(key.clone()),
            PeerName::Alias(alias) => match (self.local.get(alias), self.managed.get(alias)) {
                (Some(key), _) | (None, Some(key)) => Selected::Key(key.clone()),
                (None, None) => Selected::Unresolved,
            },
        }
    }
}

/// Resolve each Service's inbound names through local pins alone.
fn inbound(
    services: Vec<ServiceConfig>,
    local: &HashMap<String, EndpointIdentity>,
) -> Result<Vec<PeerService>, ReloadError> {
    services
        .into_iter()
        .map(|service| {
            let allow = match service.allow {
                None => AllowPeers::Any,
                Some(names) => AllowPeers::Only(
                    names
                        .into_iter()
                        .map(|name| match name {
                            PeerName::Key(key) => Ok(key),
                            PeerName::Alias(alias) => local
                                .get(&alias)
                                .cloned()
                                .ok_or(ReloadError::UnknownInboundAlias),
                        })
                        .collect::<Result<_, _>>()?,
                ),
            };
            Ok(PeerService {
                name: service.name,
                tcp: service.tcp,
                udp: service.udp,
                allow,
            })
        })
        .collect()
}
