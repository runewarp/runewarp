//! `runewarp connect PEER/SERVICE`: one TCP flow to one peer Service, carried on stdin and stdout.
//!
//! It hosts nothing, binds no listener and joins every Relay as a caller only. Stdout carries the
//! flow's bytes alone; every diagnostic goes to stderr. A Managed invocation opens its own session,
//! waits for that session's first revision and reports its own call until it exits.

use std::error::Error;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::sync::{Semaphore, oneshot};
use tokio::time::{Instant, timeout_at};

use crate::endpoint::connect::{CallError, Dial, Joined, OneShot};
use crate::endpoint::dial::{
    STAGGER_DELAY, bind_endpoint_udp_socket, order_candidates, race_candidates,
};
use crate::endpoint::peer::{Credentials, LinkTransport, PeerAuthenticator, PeerTiming};
use crate::endpoint::peer::{FlowError, SharedEndpoint};
use crate::startup::{
    classify_endpoint_connect_error, load_endpoint_identity_material,
    load_endpoint_quic_client_config,
};
use crate::tunnel::{Availability, EndpointTunnel};
use crate::{
    Endpoint, EndpointConfig, EndpointConnectError, HANDSHAKE_TIMEOUT, ManagedSessionRole,
    RelayAddress,
};

/// Why `runewarp connect` exits nonzero.
#[derive(Debug)]
pub enum ConnectError {
    /// The config names no `PEER/SERVICE`.
    NoTarget,
    /// Local material or the Control session could not start.
    Startup(Box<dyn Error + Send + Sync>),
    /// No flow opened.
    Call(String),
    /// The flow opened and then failed, or the host refused it.
    Flow(std::io::Error),
}

impl fmt::Display for ConnectError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoTarget => formatter.write_str("connect needs PEER/SERVICE"),
            Self::Startup(error) => write!(formatter, "{error}"),
            Self::Call(reason) => write!(formatter, "connect failed: {reason}"),
            Self::Flow(error) => write!(formatter, "the flow failed: {error}"),
        }
    }
}

impl Error for ConnectError {}

fn call_failure(error: CallError) -> String {
    match error {
        CallError::Unresolved => "no pin or directory entry names the peer".to_owned(),
        CallError::PinChanged => "the peer's key changed during setup".to_owned(),
        CallError::Mismatch => "another key answered for the peer".to_owned(),
        CallError::Exhausted => "no assigned Relay address carried a link in time".to_owned(),
        CallError::Flow(FlowError::Refused) => "the peer refused the Service".to_owned(),
        CallError::Flow(FlowError::Busy) => "the link carries its most flows".to_owned(),
        CallError::Flow(FlowError::Retired) => "the link ended before the flow opened".to_owned(),
    }
}

/// Run one call to the target `config` names, carrying stdin and stdout, until both directions end.
pub async fn run_connect(config: &EndpointConfig) -> Result<(), ConnectError> {
    let startup = |error: Box<dyn Error + Send + Sync>| ConnectError::Startup(error);
    let (one_shot, role) = OneShot::configured(config).ok_or(ConnectError::NoTarget)?;
    let (quic, _) = load_endpoint_quic_client_config(config).map_err(|e| startup(e.into()))?;
    let (chain, key) =
        load_endpoint_identity_material(&config.identity_key).map_err(|e| startup(e.into()))?;
    let endpoint = SharedEndpoint::new(Credentials { chain, key }, LinkTransport::default())
        .map_err(|e| startup(e.into()))?;
    let caller = PeerAuthenticator::caller(endpoint, PeerTiming::default(), Arc::default());

    let (stop, stopped) = oneshot::channel::<()>();
    let session = match (role, &config.control) {
        (Some(mut role), Some(control)) => {
            let material = crate::SessionMaterial {
                control_hostname: control.address.hostname().as_str().to_owned(),
                trust: control.trust.clone(),
                identity: crate::ControlRoleIdentityMaterial::endpoint(config.identity_key.clone()),
            };
            let mut session = crate::ManagedSession::new(
                control.address.clone(),
                ManagedSessionRole::Endpoint,
                material,
            )
            .map_err(|e| startup(e.into()))?;
            Some(tokio::spawn(async move {
                let log = |event| async move {
                    crate::runtime_log::managed_session_event(ManagedSessionRole::Endpoint, &event);
                };
                session.run(&mut role, log, stopped).await
            }))
        }
        _ => None,
    };

    let dial = RelayDial { quic };
    let outcome = match one_shot.call(&dial, Arc::new(caller)).await {
        Ok(call) => {
            crate::runtime_log::connect_linked(call.address());
            call.proxy(tokio::io::stdin(), tokio::io::stdout())
                .await
                .map_err(ConnectError::Flow)
        }
        Err(error) => Err(ConnectError::Call(call_failure(error))),
    };
    let _ = stop.send(());
    if let Some(session) = session {
        let _ = session.await;
    }
    outcome
}

/// Dials one Relay address as this Endpoint and joins it offering nothing to host.
struct RelayDial {
    quic: quinn::ClientConfig,
}

/// One caller-only connection. Dropping it closes the connection and its socket.
struct Held {
    tunnel: EndpointTunnel,
    endpoint: quinn::Endpoint,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.tunnel.close();
        self.endpoint.close(0_u8.into(), b"");
    }
}

impl Dial for RelayDial {
    async fn dial(&self, address: &RelayAddress, deadline: Instant) -> Option<Joined> {
        let joined = timeout_at(deadline, self.join(address)).await;
        match joined {
            Ok(Ok(held)) => {
                let (generation, contexts) =
                    (held.tunnel.relay_generation(), held.tunnel.contexts());
                Some(Joined::new(generation, contexts, Box::new(held)))
            }
            Ok(Err(error)) => {
                crate::runtime_log::connect_dial_failed(address, &error);
                None
            }
            Err(_) => {
                crate::runtime_log::connect_dial_failed(address, "timed out");
                None
            }
        }
    }
}

impl RelayDial {
    async fn join(&self, address: &RelayAddress) -> Result<Held, String> {
        let hostname = address.hostname();
        let resolved: Vec<SocketAddr> =
            tokio::net::lookup_host((hostname.as_str(), address.port()))
                .await
                .map_err(|error| error.to_string())?
                .collect();
        // Families race within one address, as a daemon's dial does.
        let race = race_candidates(
            order_candidates(resolved, 0),
            HANDSHAKE_TIMEOUT,
            STAGGER_DELAY,
            |relay_addr| {
                let quic = self.quic.clone();
                let server_name = hostname.as_str().to_owned();
                async move {
                    let socket =
                        bind_endpoint_udp_socket(relay_addr).map_err(EndpointConnectError::Bind)?;
                    Endpoint::handshake_quic_with_socket(socket, relay_addr, &server_name, quic)
                        .await
                }
            },
            classify_endpoint_connect_error,
            || EndpointConnectError::Handshake(quinn::ConnectionError::TimedOut),
        )
        .await
        .map_err(|failure| failure.error.to_string())?;
        let (endpoint, connection) = race.value;
        let tunnel = EndpointTunnel::establish_with_budget_observer(
            connection,
            hostname,
            // A caller hosts nothing, so it never spends Visitor credit.
            Arc::new(Semaphore::new(1)),
            Arc::new(|_| {}),
            crate::metrics::CreditGauges::default(),
            Availability::default(),
            None,
        )
        .await;
        match tunnel {
            Ok(tunnel) => Ok(Held { tunnel, endpoint }),
            Err(error) => {
                endpoint.close(0_u8.into(), b"");
                Err(error.to_string())
            }
        }
    }
}
