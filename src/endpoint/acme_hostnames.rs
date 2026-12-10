//! Endpoint ACME runs one runtime per Terminate-mode hostname, so a config reload can add or
//! remove hostnames one at a time without touching the others.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use tokio::task::JoinHandle;

use crate::acme::{AcmeLifecycle, ManagedAcmeRuntime, build_endpoint_acme_state, run_acme_state};
use crate::runtime_log::{self, AcmeEvent, AcmeRole};
use crate::{EndpointAcmeConfig, PublicHostname};

/// The TLS configs one Endpoint ACME hostname serves. Their resolver picks up each certificate
/// the hostname's runtime issues or renews.
#[derive(Clone)]
pub(crate) struct AcmeTlsConfigs {
    pub(crate) hostname: PublicHostname,
    pub(crate) default: Arc<rustls::ServerConfig>,
    pub(crate) challenge: Arc<rustls::ServerConfig>,
}

/// A hostname's ACME runtime and the configs it serves, built but not yet driven.
pub(crate) struct PreparedAcmeHostname {
    pub(crate) configs: AcmeTlsConfigs,
    pub(crate) runtime: ManagedAcmeRuntime,
}

/// The client config that dials the ACME directory. It reads files or the system trust store.
pub(crate) fn acme_directory_client_config(
    acme: &EndpointAcmeConfig,
) -> Result<Arc<rustls::ClientConfig>, String> {
    crate::acme::acme_directory_client_config(acme.directory_ca_file.as_deref())
        .map_err(|error| format!("ACME directory trust: {error}"))
}

/// Build the ACME runtime of each of `hostnames`. Nothing is dialed until a runtime starts.
pub(crate) async fn prepare_acme_hostnames(
    acme: &EndpointAcmeConfig,
    client_config: Arc<rustls::ClientConfig>,
    hostnames: Vec<PublicHostname>,
) -> Result<Vec<PreparedAcmeHostname>, String> {
    let mut prepared = Vec::with_capacity(hostnames.len());
    for hostname in hostnames {
        let state = build_endpoint_acme_state(
            &[hostname.to_string()],
            acme.email.as_deref(),
            &acme.state_directory,
            &acme.directory,
            client_config.clone(),
        );
        let default = state.default_rustls_config_with_provider(crate::crypto::provider());
        let challenge = state.challenge_rustls_config_with_provider(crate::crypto::provider());
        let lifecycle =
            AcmeLifecycle::endpoint(hostname.as_str(), &acme.state_directory, &acme.directory)
                .await;
        prepared.push(PreparedAcmeHostname {
            configs: AcmeTlsConfigs {
                hostname,
                default,
                challenge,
            },
            runtime: ManagedAcmeRuntime { state, lifecycle },
        });
    }
    Ok(prepared)
}

/// The runtimes of the Endpoint's ACME hostnames, shared by the instance, which starts and
/// stops them with the process, and its config reloader, which adds and removes them.
#[derive(Clone)]
pub(crate) struct EndpointAcmeRuntimes {
    drive: Arc<Mutex<Drive>>,
}

enum Drive {
    /// Not started yet: runtimes wait here and start together.
    Idle(BTreeMap<String, ManagedAcmeRuntime>),
    Running(BTreeMap<String, JoinHandle<()>>),
    /// Stopped for shutdown: nothing starts again.
    Stopped,
}

impl EndpointAcmeRuntimes {
    pub(crate) fn new(runtimes: BTreeMap<String, ManagedAcmeRuntime>) -> Self {
        Self {
            drive: Arc::new(Mutex::new(Drive::Idle(runtimes))),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Drive> {
        // A panic while holding the lock leaves only a map behind, still usable.
        self.drive
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// How many hostnames have a runtime, started or not.
    pub(crate) fn count(&self) -> usize {
        match &*self.lock() {
            Drive::Idle(runtimes) => runtimes.len(),
            Drive::Running(handles) => handles.len(),
            Drive::Stopped => 0,
        }
    }

    /// Start every runtime, at most once.
    pub(crate) fn start_once(&self) {
        let mut drive = self.lock();
        if !matches!(&*drive, Drive::Idle(_)) {
            return;
        }
        let Drive::Idle(runtimes) = std::mem::replace(&mut *drive, Drive::Stopped) else {
            return;
        };
        *drive = Drive::Running(
            runtimes
                .into_iter()
                .map(|(hostname, runtime)| (hostname, spawn(runtime)))
                .collect(),
        );
    }

    /// Stop every runtime and wait for its task to end.
    pub(crate) async fn stop(&self) {
        let handles = match std::mem::replace(&mut *self.lock(), Drive::Stopped) {
            Drive::Running(handles) => handles,
            Drive::Idle(_) | Drive::Stopped => return,
        };
        for handle in handles.into_values() {
            handle.abort();
            let _ = handle.await;
        }
    }

    /// Stop every runtime without waiting.
    pub(crate) fn abort(&self) {
        if let Drive::Running(handles) = std::mem::replace(&mut *self.lock(), Drive::Stopped) {
            for handle in handles.into_values() {
                handle.abort();
            }
        }
    }

    /// Add runtimes for new hostnames, started at once if the others already run.
    pub(crate) fn add(&self, runtimes: impl IntoIterator<Item = (String, ManagedAcmeRuntime)>) {
        match &mut *self.lock() {
            Drive::Idle(idle) => idle.extend(runtimes),
            Drive::Running(handles) => handles.extend(
                runtimes
                    .into_iter()
                    .map(|(hostname, runtime)| (hostname, spawn(runtime))),
            ),
            Drive::Stopped => {}
        }
    }

    /// Remove the runtimes of `hostnames` and wait for each renewal task to end.
    pub(crate) async fn remove(&self, hostnames: &BTreeSet<String>) {
        let handles: Vec<_> = match &mut *self.lock() {
            Drive::Idle(idle) => {
                idle.retain(|hostname, _| !hostnames.contains(hostname));
                Vec::new()
            }
            Drive::Running(handles) => hostnames
                .iter()
                .filter_map(|hostname| Some((hostname, handles.remove(hostname)?)))
                .collect(),
            Drive::Stopped => Vec::new(),
        };
        for (hostname, handle) in handles {
            handle.abort();
            let _ = handle.await;
            runtime_log::acme(
                AcmeRole::Endpoint {
                    public_hostname: hostname,
                },
                AcmeEvent::Removed,
            );
        }
    }
}

fn spawn(runtime: ManagedAcmeRuntime) -> JoinHandle<()> {
    tokio::spawn(async move {
        let _ = run_acme_state(runtime.state, runtime.lifecycle).await;
    })
}
