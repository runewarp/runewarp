//! `runewarp connect PEER/SERVICE`: one TCP flow to one peer Service, carried on stdin and stdout.
//!
//! It hosts nothing, binds no listener and joins every Relay as a caller only. Stdout carries the
//! flow's bytes alone; every diagnostic goes to stderr. A Managed invocation opens its own session,
//! waits for that session's first revision and reports its own call until it exits.

use std::error::Error;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use futures_util::future::join_all;
use tokio::io::AsyncWrite;
use tokio::sync::{Semaphore, oneshot};
use tokio::time::{Instant, timeout, timeout_at};

use crate::endpoint::connect::{CallError, Dial, Joined, OneShot};
use crate::endpoint::dial::{
    STAGGER_DELAY, bind_endpoint_udp_socket, order_candidates, race_candidates,
};
use crate::endpoint::peer::{Credentials, LinkTransport, PeerAuthenticator, PeerTiming};
use crate::endpoint::peer::{FlowError, SharedEndpoint};
use crate::startup::{
    classify_endpoint_connect_error, load_endpoint_identity_material_with_expected,
    load_endpoint_quic_client_config_for_identity,
};
use crate::tunnel::{Availability, EndpointTunnel, LinkRefusal};
use crate::{
    Endpoint, EndpointConfig, EndpointConnectError, EndpointSessionRole, HANDSHAKE_TIMEOUT,
    ManagedSessionRole, RelayAddress,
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
    Flow(io::Error),
    /// A signal ended the call.
    Interrupted,
}

/// How long an exit waits for its close to leave and for its Control session to stop. A close that
/// never leaves holds the session on the Relay until that times out.
const EXIT_WAIT: Duration = Duration::from_millis(100);

impl fmt::Display for ConnectError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoTarget => formatter.write_str("connect needs PEER/SERVICE"),
            Self::Startup(error) => write!(formatter, "{error}"),
            Self::Call(reason) => write!(formatter, "connect failed: {reason}"),
            Self::Flow(error) => write!(formatter, "the flow failed: {error}"),
            Self::Interrupted => formatter.write_str("a signal ended the call"),
        }
    }
}

impl Error for ConnectError {}

fn call_failure(error: CallError) -> String {
    match error {
        CallError::NoInput => "Control sent no valid input in time".to_owned(),
        CallError::Unresolved => "no pin or directory entry names the peer".to_owned(),
        CallError::PinChanged => "the peer's key changed during setup".to_owned(),
        CallError::Mismatch => "another key answered for the peer".to_owned(),
        CallError::Exhausted(None) => "no assigned Relay address could be joined".to_owned(),
        CallError::Exhausted(Some(refusal)) => match refusal {
            LinkRefusal::Unavailable | LinkRefusal::Cancelled => {
                "the peer is offline, unknown or closed to this key"
            }
            LinkRefusal::Timeout => "no link to the peer was ready in time",
            LinkRefusal::Busy => "a Relay or the peer is at a link limit",
            LinkRefusal::TooSmall => "the path to the peer does not carry packets large enough",
        }
        .to_owned(),
        CallError::Flow(FlowError::Refused) => "the peer refused the Service".to_owned(),
        CallError::Flow(FlowError::Busy) => "the link carries its most flows".to_owned(),
        CallError::Flow(FlowError::Retired) => "the link ended before the flow opened".to_owned(),
    }
}

/// Run one call to the target `config` names, carrying stdin and stdout, until both directions end
/// or `interrupted` resolves.
pub async fn run_connect(
    config: &EndpointConfig,
    interrupted: impl Future<Output = ()>,
) -> Result<(), ConnectError> {
    let startup = |error: Box<dyn Error + Send + Sync>| ConnectError::Startup(error);
    let (one_shot, role) = OneShot::configured(config).ok_or(ConnectError::NoTarget)?;
    let expected_identity = config
        .control
        .as_ref()
        .and_then(|control| control.expected_identity.as_ref());
    let (chain, key, startup_identity) =
        load_endpoint_identity_material_with_expected(&config.identity_key, expected_identity)
            .map_err(|e| startup(e.into()))?;
    let (quic, _) = load_endpoint_quic_client_config_for_identity(config, Some(&startup_identity))
        .map_err(|e| startup(e.into()))?;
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
                ManagedSessionRole::Endpoint(EndpointSessionRole::Caller),
                material,
            )
            .map_err(|e| startup(e.into()))?;
            if session.process_identity() != &startup_identity {
                return Err(startup(
                    io::Error::other(crate::identity::format_identity_change_error(
                        crate::IdentityRole::Endpoint,
                        &startup_identity,
                        session.process_identity(),
                    ))
                    .into(),
                ));
            }
            Some(tokio::spawn(async move {
                let log = |event| async move {
                    crate::runtime_log::managed_session_event(
                        ManagedSessionRole::Endpoint(EndpointSessionRole::Caller),
                        &event,
                    );
                };
                let _ = session.run(&mut role, log, stopped).await;
            }))
        }
        _ => None,
    };

    let dial = RelayDial {
        quic,
        endpoints: Mutex::default(),
    };
    let carried = async {
        match one_shot.call(&dial, Arc::new(caller)).await {
            Ok(call) => {
                crate::runtime_log::connect_linked(call.address());
                call.proxy(tokio::io::stdin(), Stdout(tokio::io::stdout()))
                    .await
                    .map_err(ConnectError::Flow)
            }
            Err(error) => Err(ConnectError::Call(call_failure(error))),
        }
    };
    let outcome = tokio::select! {
        outcome = carried => outcome,
        () = interrupted => Err(ConnectError::Interrupted),
    };
    // The call is gone by now, so its connection is closing.
    let _ = stop.send(());
    let session = async {
        if let Some(session) = session {
            let _ = session.await;
        }
    };
    let _ = timeout(EXIT_WAIT, async { tokio::join!(dial.closed(), session) }).await;
    outcome
}

/// Stdout, whose reader sees the end of the peer's direction while stdin still runs.
struct Stdout(tokio::io::Stdout);

impl AsyncWrite for Stdout {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(context, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.0).poll_shutdown(context))?;
        // Nothing in std closes stdout, so something else takes its descriptor.
        #[cfg(unix)]
        rustix::stdio::dup2_stdout(std::fs::File::options().write(true).open("/dev/null")?)?;
        Poll::Ready(Ok(()))
    }
}

/// Dials one Relay address as this Endpoint and joins it offering nothing to host.
struct RelayDial {
    quic: quinn::ClientConfig,
    /// The socket of every connection it made, at most one per assigned address.
    endpoints: Mutex<Vec<quinn::Endpoint>>,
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
    /// Wait until every connection it made is closed.
    async fn closed(&self) {
        let endpoints = std::mem::take(&mut *self.endpoints());
        join_all(endpoints.iter().map(quinn::Endpoint::wait_idle)).await;
    }

    fn endpoints(&self) -> std::sync::MutexGuard<'_, Vec<quinn::Endpoint>> {
        self.endpoints
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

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
        self.endpoints().push(endpoint.clone());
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
