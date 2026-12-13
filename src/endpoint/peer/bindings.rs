//! Which key each Forward reaches, and which callers each Service admits, as local pins and the
//! Managed directory change while the process runs.
//!
//! A Forward names a peer by a canonical key or by an alias. Local `[peers]` pins resolve an alias
//! ahead of the Managed directory, and only local pins name inbound callers. A Forward follows
//! deliberate changes: a new local pin for its alias, or a new directory entry while no local pin
//! covers it. It never falls through from a removed pin to the directory: once its pin goes, the
//! Forward is disabled until a local pin names a key again or the process restarts, unless the
//! directory names the very same key. Whenever a Forward
//! leaves a key, its flows to that key end, and so do the links and setups no Forward still needs.
//!
//! A pin that overrides a different key from the directory is warned about by count. Nothing here
//! logs aliases or keys.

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

/// Where one Forward leads now.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Selected {
    Key(EndpointIdentity),
    /// No pin or directory entry names its alias yet.
    Unresolved,
    /// Its local pin went away. Only a new local pin or a restart brings it back.
    Disabled,
}

impl Selected {
    pub(crate) fn key(&self) -> Option<&EndpointIdentity> {
        match self {
            Self::Key(key) => Some(key),
            Self::Unresolved | Self::Disabled => None,
        }
    }
}

/// What a Forward follows to find its key.
pub(crate) type Binding = watch::Receiver<Selected>;

/// Ends links and setups to a key that no Forward selects any more.
pub(crate) trait Retire: Send + Sync {
    fn retire(&self, key: &EndpointIdentity);
}

/// The bindings of one process.
pub(crate) struct Bindings {
    state: Mutex<State>,
    services: Arc<Services>,
    links: Arc<dyn Retire>,
}

struct State {
    local: HashMap<String, EndpointIdentity>,
    managed: HashMap<String, EndpointIdentity>,
    forwards: HashMap<PeerName, Forward>,
    /// The names already warned about because their pins override another key.
    shadowed: HashSet<String>,
}

struct Forward {
    selected: watch::Sender<Selected>,
    /// The key came from a local pin.
    pinned: bool,
}

impl Bindings {
    /// Resolve every Forward from this process's own inputs: a fresh start, which may select a
    /// directory key that an earlier process never used.
    pub(crate) fn start(
        local: Vec<(String, EndpointIdentity)>,
        managed: Vec<(String, EndpointIdentity)>,
        forwards: &[PeerName],
        services: Arc<Services>,
        links: Arc<dyn Retire>,
    ) -> Self {
        let mut state = State {
            local: local.into_iter().collect(),
            managed: managed.into_iter().collect(),
            forwards: HashMap::new(),
            shadowed: HashSet::new(),
        };
        state.warn_shadowed();
        for name in forwards {
            let (selected, pinned) = state.resolve(name);
            let forward = Forward {
                selected: watch::Sender::new(selected),
                pinned,
            };
            state.forwards.insert(name.clone(), forward);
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
        let binding = self.lock().forwards.get(peer)?.selected.subscribe();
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
        let previous = std::mem::replace(&mut state.local, local);
        state.warn_shadowed();
        let names: Vec<PeerName> = state.forwards.keys().cloned().collect();
        for name in names {
            let PeerName::Alias(alias) = &name else {
                continue;
            };
            let now = state.local.get(alias).cloned();
            let forward = &state.forwards[&name];
            let next = match (now, forward.pinned) {
                // An explicit local rebind, or the same pin kept: either way the pin decides.
                (Some(key), _) => Some((Selected::Key(key), true)),
                // The pin went. Falling through to the directory, now or on a later snapshot,
                // could send this Forward's traffic to a key the operator never chose for it.
                (None, true) => match (state.managed.get(alias), previous.get(alias)) {
                    (Some(key), Some(pinned)) if key == pinned => {
                        Some((Selected::Key(key.clone()), false))
                    }
                    _ => Some((Selected::Disabled, false)),
                },
                (None, false) => None,
            };
            if let Some((selected, pinned)) = next {
                state.select(&name, selected, pinned);
            }
        }
        let retired = state.retired_since(&before);
        drop(state);
        self.services.replace(services);
        self.retire(retired);
        Ok(())
    }

    /// Apply a complete Managed directory. It moves only Forwards that no local pin covers and
    /// that are not disabled.
    pub(crate) fn apply_managed(&self, managed: Vec<(String, EndpointIdentity)>) {
        let mut state = self.lock();
        let before = state.selected_keys();
        state.managed = managed.into_iter().collect();
        state.warn_shadowed();
        let names: Vec<PeerName> = state.forwards.keys().cloned().collect();
        for name in names {
            let PeerName::Alias(alias) = &name else {
                continue;
            };
            let forward = &state.forwards[&name];
            if forward.pinned || *forward.selected.borrow() == Selected::Disabled {
                continue;
            }
            let selected = match state.managed.get(alias) {
                Some(key) => Selected::Key(key.clone()),
                None => Selected::Unresolved,
            };
            state.select(&name, selected, false);
        }
        let retired = state.retired_since(&before);
        drop(state);
        self.retire(retired);
    }

    fn retire(&self, keys: Vec<EndpointIdentity>) {
        for key in &keys {
            self.links.retire(key);
        }
    }
}

impl State {
    /// Warn when the pins that override a different key from the directory change. A pin for the
    /// very same key overrides nothing: it only confirms what Control says.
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

    fn resolve(&self, name: &PeerName) -> (Selected, bool) {
        match name {
            PeerName::Key(key) => (Selected::Key(key.clone()), true),
            PeerName::Alias(alias) => match (self.local.get(alias), self.managed.get(alias)) {
                (Some(key), _) => (Selected::Key(key.clone()), true),
                (None, Some(key)) => (Selected::Key(key.clone()), false),
                (None, None) => (Selected::Unresolved, false),
            },
        }
    }

    fn select(&mut self, name: &PeerName, selected: Selected, pinned: bool) {
        if let Some(forward) = self.forwards.get_mut(name) {
            forward.pinned = pinned;
            forward.selected.send_if_modified(|current| {
                std::mem::replace(current, selected.clone()) != selected
            });
        }
    }

    fn selected_keys(&self) -> HashSet<EndpointIdentity> {
        self.forwards
            .values()
            .filter_map(|forward| forward.selected.borrow().key().cloned())
            .collect()
    }

    /// Keys selected before that no Forward selects now.
    fn retired_since(&self, before: &HashSet<EndpointIdentity>) -> Vec<EndpointIdentity> {
        let now = self.selected_keys();
        before.difference(&now).cloned().collect()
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
