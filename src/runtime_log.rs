use quinn::ConnectionError;
use std::borrow::Cow;
use std::fmt;
use std::io;
use std::io::IsTerminal;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use time::format_description::{self, OwnedFormatItem};
use tracing::dispatcher::{Dispatch, WeakDispatch};
use tracing::{Event, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::format::{FormatEvent, FormatFields, Writer};
use tracing_subscriber::fmt::time::UtcTime;
use tracing_subscriber::fmt::writer::MakeWriter;
use tracing_subscriber::fmt::{FmtContext, format::JsonFields};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::{fmt as tracing_fmt, reload};

use crate::client_hello::ClientHelloError;
use crate::shutdown::ShutdownMode;
use crate::{EndpointIdentity, LogFormat, LogLevel, ManagedSessionEvent, ManagedSessionRole};

static LOGGER: OnceLock<InstalledLogger> = OnceLock::new();

type RuntimeSubscriber = Box<dyn Subscriber + Send + Sync>;
type ReloadFilter = Box<dyn Fn(LogLevel) -> Result<(), InstallError> + Send + Sync>;

struct InstalledLogger {
    reload_filter: ReloadFilter,
    level: Mutex<LogLevel>,
    /// Process tracer provider, when trace export is on.
    traces: Option<opentelemetry_sdk::trace::SdkTracerProvider>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointTunnelAttemptKind {
    Initial,
    Retry,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointTunnelPhase {
    Establishing,
    Reconnecting,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InstallOutcome {
    Installed,
    Updated,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayRouteOutcome {
    Forwarded,
    RejectedRelayHostname,
    RejectedUnauthorized,
    RejectedSourceNotAllowed,
    NoActiveTunnelConnection,
    AcmeChallenge,
    MissingAcmeTlsConfig,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointRouteOutcome<'a> {
    Passthrough { backend_address: &'a str },
    Terminated { backend_address: &'a str },
    RejectedNoMatchingService,
    BackendConnectFailed { backend_address: &'a str },
    BackendWriteFailed { backend_address: &'a str },
    MissingTlsConfig,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcmeRole<'a> {
    Relay { relay_hostname: &'a str },
    Endpoint { public_hostname: &'a str },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcmeEvent<'a> {
    CachedCertificateReady {
        remaining_validity: &'a str,
        renewal_due: bool,
    },
    FirstIssuanceStarting {
        reason: &'a str,
    },
    RenewalStarting {
        reason: &'a str,
    },
    CertificateIssued,
    CertificateRenewed,
    ChallengeHandled,
    ChallengeFailed {
        error: &'a str,
    },
    RecoverableFailure {
        error: &'a str,
    },
    ManagerStopped,
    /// A config reload removed the hostname, and its renewal task has ended.
    Removed,
    NonStandardVisitorBind {
        bind_address: SocketAddr,
    },
}

#[derive(Debug)]
pub enum InstallError {
    SetGlobalDefault(tracing::dispatcher::SetGlobalDefaultError),
    Reload(String),
}

impl fmt::Display for InstallError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SetGlobalDefault(error) => {
                write!(formatter, "failed to install runtime logger: {error}")
            }
            Self::Reload(error) => write!(formatter, "failed to update runtime log level: {error}"),
        }
    }
}

impl std::error::Error for InstallError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SetGlobalDefault(error) => Some(error),
            Self::Reload(_) => None,
        }
    }
}

impl InstalledLogger {
    fn set_level(&self, level: LogLevel) -> Result<(), InstallError> {
        (self.reload_filter)(level)?;
        *self.level.lock().expect("runtime logger mutex poisoned") = level;
        Ok(())
    }
}

/// Installs the process-wide runtime logger. The first install fixes `format`; later installs
/// update only the level.
pub fn install(level: LogLevel, format: LogFormat) -> Result<InstallOutcome, InstallError> {
    // Without trace export the role and its generation are never used.
    let role = crate::TraceRole::Relay(crate::RelayRuntimeGeneration::generate());
    install_with_trace_export(level, format, None, role)
}

/// Installs the process-wide runtime logger with optional OTLP span export for `role`. The first
/// install fixes `format` and trace export; later installs update only the level. Trace export
/// needs a Tokio runtime: without one it stays off and an error is logged.
pub fn install_with_trace_export(
    level: LogLevel,
    format: LogFormat,
    trace_export: Option<&crate::TraceExportConfig>,
    role: crate::TraceRole,
) -> Result<InstallOutcome, InstallError> {
    if let Some(logger) = LOGGER.get() {
        logger.set_level(level)?;
        return Ok(InstallOutcome::Updated);
    }

    let (traces, trace_error) = match trace_export.map(|config| {
        tokio::runtime::Handle::try_current()
            .map_err(|error| format!("no Tokio runtime: {error}"))
            .and_then(|runtime| crate::trace_export::otlp_provider(config, role, runtime))
    }) {
        None => (None, None),
        Some(Ok(provider)) => (Some(provider), None),
        Some(Err(error)) => (None, Some(error)),
    };
    let use_ansi = io::stderr().is_terminal();
    let (subscriber, reload_filter) =
        build_subscriber(level, format, traces.as_ref(), io::stderr, use_ansi);
    tracing::dispatcher::set_global_default(subscriber).map_err(InstallError::SetGlobalDefault)?;

    let enabled = traces.is_some();
    let logger = InstalledLogger {
        reload_filter,
        level: Mutex::new(level),
        traces,
    };

    match LOGGER.set(logger) {
        Ok(()) => {
            match (trace_export, enabled, trace_error) {
                (Some(config), true, _) => crate::trace_export::log_enabled(config, role),
                (_, _, Some(error)) => emit(
                    EventLevel::Error,
                    &format!("{} trace export disabled: {error}", role.log_role()),
                ),
                _ => {}
            }
            Ok(InstallOutcome::Installed)
        }
        Err(_) => {
            let logger = LOGGER
                .get()
                .expect("runtime logger missing after global subscriber install");
            logger.set_level(level)?;
            Ok(InstallOutcome::Updated)
        }
    }
}

/// Flush queued spans and stop span export, waiting at most a few seconds. Call once as the
/// process finishes; a no-op when trace export is off.
pub async fn shutdown_trace_export() {
    let Some(provider) = LOGGER.get().and_then(|logger| logger.traces.clone()) else {
        return;
    };
    // Shutdown blocks while the exporter thread flushes through this runtime.
    let _ = tokio::task::spawn_blocking(move || crate::trace_export::shutdown(&provider)).await;
}

struct LazyDisplay<F>(F);

impl<F> std::fmt::Display for LazyDisplay<F>
where
    F: Fn(&mut std::fmt::Formatter<'_>) -> std::fmt::Result,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        (self.0)(f)
    }
}

fn emit_lazy<F>(level: EventLevel, format_message: F)
where
    F: Fn(&mut std::fmt::Formatter<'_>) -> std::fmt::Result,
{
    let message = LazyDisplay(format_message);
    match level {
        EventLevel::Error => tracing::error!("{message}"),
        EventLevel::Warn => tracing::warn!("{message}"),
        EventLevel::Info => tracing::info!("{message}"),
        EventLevel::Debug => tracing::debug!("{message}"),
        EventLevel::Trace => tracing::trace!("{message}"),
    }
}

fn write_correlated_message(f: &mut std::fmt::Formatter<'_>, message: &str) -> std::fmt::Result {
    f.write_str(message)?;
    if let Some(context) =
        crate::relay_connection_log::current().filter(|_| message.starts_with("relay "))
    {
        let separator = if message.contains(':') { " " } else { ": " };
        write!(
            f,
            "{separator}relay-generation={} connection-id={}",
            context.generation, context.connection_id
        )?;
    }
    Ok(())
}

pub fn emit(level: EventLevel, message: &str) {
    emit_lazy(level, |f| write_correlated_message(f, message));
}

/// Stream-open diagnostics exclude peer-provided reason strings and transport internals.
pub fn relay_tunnel_stream_open_failed(reason: &'static str, code: Option<u64>) {
    if let Some(context) = crate::relay_connection_log::current() {
        tracing::debug!(
            reason,
            code,
            "relay Visitor stream open failed: relay-generation={} connection-id={}",
            context.generation,
            context.connection_id
        );
    } else {
        tracing::debug!(reason, code, "relay Visitor stream open failed");
    }
}

fn relay_route_level(outcome: RelayRouteOutcome) -> EventLevel {
    match outcome {
        RelayRouteOutcome::NoActiveTunnelConnection | RelayRouteOutcome::MissingAcmeTlsConfig => {
            EventLevel::Warn
        }
        RelayRouteOutcome::Forwarded
        | RelayRouteOutcome::RejectedRelayHostname
        | RelayRouteOutcome::RejectedUnauthorized
        | RelayRouteOutcome::RejectedSourceNotAllowed
        | RelayRouteOutcome::AcmeChallenge => EventLevel::Debug,
    }
}

fn endpoint_route_level(outcome: &EndpointRouteOutcome<'_>) -> EventLevel {
    match outcome {
        EndpointRouteOutcome::Passthrough { .. } | EndpointRouteOutcome::Terminated { .. } => {
            EventLevel::Debug
        }
        EndpointRouteOutcome::RejectedNoMatchingService
        | EndpointRouteOutcome::BackendConnectFailed { .. }
        | EndpointRouteOutcome::BackendWriteFailed { .. }
        | EndpointRouteOutcome::MissingTlsConfig => EventLevel::Warn,
    }
}

pub fn relay_route(public_hostname: &str, outcome: RelayRouteOutcome) {
    emit_lazy(relay_route_level(outcome), |f| {
        let (_, message) = relay_route_event(public_hostname, outcome);
        write_correlated_message(f, &message)
    });
}

pub fn relay_route_rejected_client_hello(error: &ClientHelloError) {
    emit_lazy(EventLevel::Debug, |f| {
        let (_, message) = relay_route_rejected_client_hello_event(error);
        write_correlated_message(f, &message)
    });
}

pub fn endpoint_route(public_hostname: &str, outcome: EndpointRouteOutcome<'_>) {
    emit_lazy(endpoint_route_level(&outcome), |f| {
        let (_, message) = endpoint_route_event(public_hostname, outcome);
        write_correlated_message(f, &message)
    });
}

pub fn relay_tunnel_connection_accepted(endpoint_identity: &EndpointIdentity) {
    emit(
        EventLevel::Info,
        &relay_tunnel_connection_accepted_line(endpoint_identity),
    );
}

pub fn relay_tunnel_connection_terminated(
    endpoint_identity: &EndpointIdentity,
    error: &ConnectionError,
) {
    match error {
        ConnectionError::ApplicationClosed(_)
        | ConnectionError::ConnectionClosed(_)
        | ConnectionError::LocallyClosed => emit(
            EventLevel::Info,
            &relay_tunnel_connection_closed_line(endpoint_identity),
        ),
        _ => emit_relay_tunnel_connection_dropped(endpoint_identity, &error.to_string()),
    }
}

pub fn relay_tunnel_connection_failed(error: &str) {
    emit(
        EventLevel::Warn,
        &relay_tunnel_connection_failed_line(error),
    );
}

pub fn relay_admission_saturated(scope: &str, active_work: usize, limit: usize) {
    emit(
        EventLevel::Warn,
        &event_line(
            "relay admission saturated",
            [
                ("scope", Cow::Borrowed(scope)),
                ("active-work", Cow::Owned(active_work.to_string())),
                ("limit", Cow::Owned(limit.to_string())),
            ],
        ),
    );
}

pub fn relay_admission_recovered(scope: &str) {
    emit(
        EventLevel::Info,
        &event_line(
            "relay admission recovered",
            [("scope", Cow::Borrowed(scope))],
        ),
    );
}

/// A Relay handshake or Visitor intake task panicked. This line never carries the panic
/// payload, which may hold peer-provided data; the process panic hook reports the panic separately, and the `runewarp` binary's hook omits
/// the payload too.
pub(crate) fn relay_task_panicked(task: &'static str) {
    emit(
        EventLevel::Error,
        &event_line("relay task panicked", [("task", Cow::Borrowed(task))]),
    );
}

pub fn endpoint_stream_handler_saturated(active_work: usize, limit: usize) {
    emit(
        EventLevel::Warn,
        &event_line(
            "endpoint stream handlers saturated",
            [
                ("active-work", Cow::Owned(active_work.to_string())),
                ("limit", Cow::Owned(limit.to_string())),
            ],
        ),
    );
}

pub fn endpoint_stream_handler_recovered() {
    emit(
        EventLevel::Info,
        &event_line("endpoint stream handlers recovered", []),
    );
}

pub fn relay_visitor_listener_accept_retry(error: &io::Error, delay: Duration) {
    emit(
        EventLevel::Warn,
        &event_line_with_summary(
            "relay visitor listener accept retrying",
            [("next-retry-delay", Cow::Owned(format_duration(delay)))],
            &error.to_string(),
        ),
    );
}

pub fn relay_visitor_listener_accept_recovered() {
    emit(EventLevel::Info, "relay visitor listener accept recovered");
}

pub(crate) fn endpoint_visitor_capacity(configured: usize, effective: usize) {
    emit(
        EventLevel::Info,
        &format!(
            "endpoint Visitor capacity: max-visitor-streams={effective} configured={configured}"
        ),
    );
}

/// Logs each Service's resolved shape at startup: `Catch-all -> tls://HOST:PORT` for the
/// hostname-less Service, or the hostnames it routes.
pub fn endpoint_services(services: &[crate::ServiceConfig]) {
    for service in services {
        let scheme = match service.tls_mode {
            crate::EndpointTlsMode::Passthrough => "tls",
            crate::EndpointTlsMode::Terminate => "tcp",
        };
        let routes = match &service.public_hostnames {
            None => "Catch-all".to_owned(),
            Some(hostnames) => hostnames
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        };
        emit(
            EventLevel::Info,
            &format!(
                "endpoint Service: {routes} -> {scheme}://{}",
                service.backend_address
            ),
        );
    }
}

/// Logs what flags and the environment changed at startup: a created identity key, keys
/// from the environment and the file keys they shadow, replaced file lists, and unknown
/// variables. Names only, never values.
pub fn config_overrides(role: crate::ConfigRole, report: &crate::ConfigOverrideReport) {
    for (level, line) in config_override_lines(role, report) {
        emit(level, &line);
    }
}

fn config_override_lines(
    role: crate::ConfigRole,
    report: &crate::ConfigOverrideReport,
) -> Vec<(EventLevel, String)> {
    let label = role.log_label();
    let mut lines = Vec::new();
    if let Some(created) = &report.created_identity_key {
        let subject = match role {
            crate::ConfigRole::Endpoint => "endpoint",
            crate::ConfigRole::Relay => "relay",
        };
        lines.push((
            EventLevel::Info,
            format!(
                "{subject} identity key created at {}: {}",
                created.path.display(),
                created.identity
            ),
        ));
    }
    if !report.environment_keys.is_empty() {
        let keys = report
            .environment_keys
            .iter()
            .map(|key| format!("{} ({})", key.key, key.variable))
            .collect::<Vec<_>>()
            .join(", ");
        let shadowed = report
            .environment_keys
            .iter()
            .filter(|key| key.shadows_file)
            .map(|key| key.key)
            .collect::<Vec<_>>();
        let mut line = format!("{label}: from environment: {keys}");
        if !shadowed.is_empty() {
            line.push_str(&format!(
                "; overriding config file keys: {}",
                shadowed.join(", ")
            ));
        }
        lines.push((EventLevel::Info, line));
    }
    for list in &report.replaced_file_lists {
        lines.push((
            EventLevel::Info,
            format!(
                "{label}: {} replaces the config file's {} list",
                list.source, list.key
            ),
        ));
    }
    for variable in &report.unknown_environment {
        let mut message = format!("ignoring unknown environment variable {}", variable.name);
        if let Some(suggestion) = &variable.suggestion {
            message.push_str(&format!("; did you mean {suggestion}?"));
        }
        lines.push((EventLevel::Warn, warning_line(label, &message)));
    }
    lines
}

pub fn warning(role: &str, message: &str) {
    emit(EventLevel::Warn, &warning_line(role, message));
}

pub fn endpoint_tunnel_connecting(
    phase: EndpointTunnelPhase,
    attempt_kind: EndpointTunnelAttemptKind,
    configured_relay_addr: &str,
    resolved_relay_addrs: &[SocketAddr],
) {
    emit(
        EventLevel::Info,
        &endpoint_tunnel_connecting_line(
            phase,
            attempt_kind,
            configured_relay_addr,
            resolved_relay_addrs,
        ),
    );
}

pub fn endpoint_tunnel_connect_failed(
    phase: EndpointTunnelPhase,
    attempt_kind: EndpointTunnelAttemptKind,
    configured_relay_addr: &str,
    tried_relay_addrs: &[SocketAddr],
    next_retry_delay_secs: u64,
    error: &str,
) {
    emit_runtime_failure_with_debug_detail(
        endpoint_tunnel_startup_failure_level(phase, attempt_kind),
        &endpoint_tunnel_connect_failed_line(
            phase,
            attempt_kind,
            configured_relay_addr,
            tried_relay_addrs,
            next_retry_delay_secs,
            error,
        ),
        endpoint_tunnel_connect_failed_detail_line(
            phase,
            attempt_kind,
            configured_relay_addr,
            tried_relay_addrs,
            error,
        ),
        error,
    );
}

pub fn endpoint_tunnel_resolution_failed(
    phase: EndpointTunnelPhase,
    attempt_kind: EndpointTunnelAttemptKind,
    configured_relay_addr: &str,
    next_retry_delay_secs: u64,
    error: &str,
) {
    emit_runtime_failure_with_debug_detail(
        endpoint_tunnel_startup_failure_level(phase, attempt_kind),
        &endpoint_tunnel_resolution_failed_line(
            phase,
            attempt_kind,
            configured_relay_addr,
            next_retry_delay_secs,
            error,
        ),
        endpoint_tunnel_resolution_failed_detail_line(
            phase,
            attempt_kind,
            configured_relay_addr,
            error,
        ),
        error,
    );
}

pub fn endpoint_tunnel_connected(
    phase: EndpointTunnelPhase,
    configured_relay_addr: &str,
    resolved_relay_addr: SocketAddr,
) {
    emit(
        EventLevel::Info,
        &endpoint_tunnel_connected_line(phase, configured_relay_addr, resolved_relay_addr),
    );
}

pub fn endpoint_ready(configured_relay_addr: &str) {
    emit(
        EventLevel::Info,
        &endpoint_ready_line(configured_relay_addr),
    );
}

pub fn endpoint_assignment_convergence(status: crate::EndpointAssignmentConvergence) {
    emit(
        EventLevel::Info,
        &endpoint_assignment_convergence_line(status),
    );
}

pub fn endpoint_tunnel_disconnected(
    configured_relay_addr: &str,
    resolved_relay_addr: SocketAddr,
    next_retry_delay_secs: u64,
    error: &str,
) {
    emit_runtime_failure_with_debug_detail(
        EventLevel::Warn,
        &endpoint_tunnel_disconnected_line(
            configured_relay_addr,
            resolved_relay_addr,
            next_retry_delay_secs,
            error,
        ),
        endpoint_tunnel_disconnected_detail_line(configured_relay_addr, resolved_relay_addr, error),
        error,
    );
}

pub fn endpoint_tunnel_closed(
    configured_relay_addr: &str,
    resolved_relay_addr: SocketAddr,
    next_retry_delay_secs: u64,
) {
    emit(
        EventLevel::Info,
        &endpoint_tunnel_closed_line(
            configured_relay_addr,
            resolved_relay_addr,
            next_retry_delay_secs,
        ),
    );
}

pub fn endpoint_tunnel_retiring(configured_relay_addr: &str) {
    emit(
        EventLevel::Info,
        &endpoint_tunnel_retiring_line(configured_relay_addr),
    );
}

/// A Retiring Tunnel connection closed locally to keep address workers within their budget.
pub fn endpoint_tunnel_retiring_closed(configured_relay_addr: &str) {
    emit(
        EventLevel::Info,
        &endpoint_tunnel_retiring_closed_line(configured_relay_addr),
    );
}

pub fn endpoint_tunnel_unauthorized(
    attempt_kind: EndpointTunnelAttemptKind,
    configured_relay_addr: &str,
    tried_relay_addrs: &[SocketAddr],
    next_retry_delay_secs: u64,
    error: &str,
) {
    emit_runtime_failure_with_debug_detail(
        EventLevel::Warn,
        &endpoint_tunnel_unauthorized_line(
            attempt_kind,
            configured_relay_addr,
            tried_relay_addrs,
            next_retry_delay_secs,
        ),
        endpoint_tunnel_unauthorized_detail_line(
            attempt_kind,
            configured_relay_addr,
            tried_relay_addrs,
            next_retry_delay_secs,
            error,
        ),
        error,
    );
}

pub fn endpoint_trust_store_warning(errors: usize) {
    emit(
        EventLevel::Warn,
        &format!(
            "{errors} system trust-store certificate(s) could not be loaded; continuing with the successfully loaded trust anchors"
        ),
    );
}

/// `[acme]` is set, but every Terminate-mode Service has its own certificate files.
pub fn endpoint_unused_acme_warning() {
    emit(
        EventLevel::Warn,
        "endpoint warning: [acme] is set but no Terminate-mode Service uses it; every such Service has its own cert-file and key-file",
    );
}

pub fn relay_runtime_started(generation: crate::tunnel::RelayRuntimeGeneration) {
    emit(
        EventLevel::Info,
        &event_line(
            "relay runtime started",
            [("relay-generation", Cow::Owned(generation.to_string()))],
        ),
    );
}

pub fn relay_visitor_listener_ready(bind_address: SocketAddr) {
    emit(
        EventLevel::Info,
        &event_line(
            "relay visitor listener ready",
            [("bind-address", Cow::Owned(bind_address.to_string()))],
        ),
    );
}

pub fn relay_tunnel_listener_ready(bind_address: SocketAddr) {
    emit(
        EventLevel::Info,
        &event_line(
            "relay tunnel listener ready",
            [("bind-address", Cow::Owned(bind_address.to_string()))],
        ),
    );
}

pub fn relay_readiness_listener_enabled(bind_address: SocketAddr) {
    emit(
        EventLevel::Info,
        &event_line(
            "relay readiness listener enabled",
            [
                ("bind-address", Cow::Owned(bind_address.to_string())),
                ("kind", Cow::Borrowed("tcp-probe-only")),
            ],
        ),
    );
}

pub fn relay_http_redirect_listener_enabled(bind_address: SocketAddr) {
    emit(
        EventLevel::Info,
        &event_line(
            "relay http redirect listener enabled",
            [
                ("bind-address", Cow::Owned(bind_address.to_string())),
                ("kind", Cow::Borrowed("redirect-only")),
            ],
        ),
    );
}

pub fn relay_readiness_gained(bind_address: SocketAddr) {
    emit(
        EventLevel::Info,
        &event_line(
            "relay readiness gained",
            [("bind-address", Cow::Owned(bind_address.to_string()))],
        ),
    );
}

pub fn relay_readiness_lost(bind_address: SocketAddr) {
    emit(
        EventLevel::Info,
        &event_line(
            "relay readiness lost",
            [("bind-address", Cow::Owned(bind_address.to_string()))],
        ),
    );
}

/// `role` is `relay` or `endpoint`.
pub fn metrics_listener_enabled(role: &str, bind_address: SocketAddr) {
    emit(
        EventLevel::Info,
        &event_line(
            &format!("{role} metrics listener enabled"),
            [("bind-address", Cow::Owned(bind_address.to_string()))],
        ),
    );
}

/// The implicit default IPv6 listener could not bind because IPv6 is unavailable on this host.
pub fn relay_default_ipv6_listener_skipped(
    config_key: &str,
    bind_address: SocketAddr,
    error: &io::Error,
) {
    emit(
        EventLevel::Warn,
        &event_line_with_summary(
            "relay default IPv6 listener skipped",
            [
                ("config-key", Cow::Borrowed(config_key)),
                ("bind-address", Cow::Owned(bind_address.to_string())),
            ],
            &format!("IPv6 unavailable: {error}"),
        ),
    );
}

/// Metrics never gate serving: the runtime continues with metrics disabled.
pub fn metrics_listener_bind_failed(
    role: &str,
    config_key: &str,
    bind_address: SocketAddr,
    error: &io::Error,
) {
    emit(
        EventLevel::Error,
        &event_line_with_summary(
            &format!("{role} metrics listener disabled"),
            [
                ("config-key", Cow::Borrowed(config_key)),
                ("bind-address", Cow::Owned(bind_address.to_string())),
            ],
            &format!("bind failed: {error}"),
        ),
    );
}

/// Change counts for one applied Relay config reload.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RelayConfigReloadChanges {
    pub identities_added: usize,
    pub identities_removed: usize,
    pub hostname_patterns_added: usize,
    pub hostname_patterns_removed: usize,
    pub connections_closed: usize,
    pub streams_reset: usize,
    /// Set when the reload replaced the manual certificate chain.
    pub certificate: Option<CertificateFingerprintChange>,
}

/// Leaf fingerprints (hex SHA-256 of the DER) before and after a certificate replacement.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CertificateFingerprintChange {
    pub previous: String,
    pub next: String,
}

pub fn relay_config_reload_applied(changes: &RelayConfigReloadChanges) {
    let count = |value: usize| Cow::Owned(value.to_string());
    let mut fields = vec![
        ("outcome", Cow::Borrowed("applied")),
        ("identities-added", count(changes.identities_added)),
        ("identities-removed", count(changes.identities_removed)),
        ("hostnames-added", count(changes.hostname_patterns_added)),
        (
            "hostnames-removed",
            count(changes.hostname_patterns_removed),
        ),
        ("connections-closed", count(changes.connections_closed)),
        ("streams-reset", count(changes.streams_reset)),
    ];
    match &changes.certificate {
        None => fields.push(("certificate", Cow::Borrowed("unchanged"))),
        Some(change) => fields.extend([
            ("certificate", Cow::Borrowed("replaced")),
            (
                "previous-certificate-fingerprint",
                Cow::Borrowed(change.previous.as_str()),
            ),
            (
                "certificate-fingerprint",
                Cow::Borrowed(change.next.as_str()),
            ),
        ]),
    }
    emit(EventLevel::Info, &event_line("relay config reload", fields));
}

pub fn relay_config_reload_unchanged() {
    emit(
        EventLevel::Info,
        &event_line(
            "relay config reload",
            [("outcome", Cow::Borrowed("unchanged"))],
        ),
    );
}

/// The running config keeps serving; `reason` says why the candidate was refused.
pub fn relay_config_reload_rejected(reason: &str) {
    emit(
        EventLevel::Warn,
        &event_line_with_summary(
            "relay config reload",
            [("outcome", Cow::Borrowed("rejected"))],
            reason,
        ),
    );
}

pub fn relay_config_reload_ignored() {
    emit(
        EventLevel::Info,
        &event_line_with_summary(
            "relay config reload",
            [("outcome", Cow::Borrowed("ignored"))],
            "Managed mode takes authorization from Control",
        ),
    );
}

/// Change counts for one applied Endpoint config reload.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EndpointConfigReloadChanges {
    pub services_added: usize,
    pub services_removed: usize,
    pub services_changed: usize,
    pub certificates_replaced: usize,
    pub relays_added: usize,
    pub relays_removed: usize,
    pub acme_hostnames_added: usize,
    pub acme_hostnames_removed: usize,
}

pub fn endpoint_config_reload_applied(changes: &EndpointConfigReloadChanges) {
    let count = |value: usize| Cow::Owned(value.to_string());
    emit(
        EventLevel::Info,
        &event_line(
            "endpoint config reload",
            [
                ("outcome", Cow::Borrowed("applied")),
                ("services-added", count(changes.services_added)),
                ("services-removed", count(changes.services_removed)),
                ("services-changed", count(changes.services_changed)),
                (
                    "certificates-replaced",
                    count(changes.certificates_replaced),
                ),
                ("relays-added", count(changes.relays_added)),
                ("relays-removed", count(changes.relays_removed)),
                ("acme-hostnames-added", count(changes.acme_hostnames_added)),
                (
                    "acme-hostnames-removed",
                    count(changes.acme_hostnames_removed),
                ),
            ],
        ),
    );
}

pub fn endpoint_config_reload_unchanged() {
    emit(
        EventLevel::Info,
        &event_line(
            "endpoint config reload",
            [("outcome", Cow::Borrowed("unchanged"))],
        ),
    );
}

/// The running config keeps serving; `reason` says why the candidate was refused.
pub fn endpoint_config_reload_rejected(reason: &str) {
    emit(
        EventLevel::Warn,
        &event_line_with_summary(
            "endpoint config reload",
            [("outcome", Cow::Borrowed("rejected"))],
            reason,
        ),
    );
}

/// Control requested a Managed drain; the Relay runs its bounded graceful drain and keeps running.
pub fn relay_drain_started() {
    emit(EventLevel::Info, &event_line("relay drain started", []));
}

pub fn relay_orderly_shutdown_started(mode: ShutdownMode, effective_graceful_duration: Duration) {
    emit(
        EventLevel::Info,
        &event_line(
            "relay orderly shutdown started",
            [
                ("mode", Cow::Borrowed(shutdown_mode_label(mode))),
                (
                    "effective-graceful-duration",
                    Cow::Owned(format_duration(effective_graceful_duration)),
                ),
            ],
        ),
    );
}

pub fn relay_orderly_shutdown_escalated() {
    emit(
        EventLevel::Warn,
        "relay orderly shutdown escalated: mode=fast",
    );
}

pub fn relay_graceful_shutdown_deadline_expired(active_connections: usize) {
    emit(
        EventLevel::Warn,
        &event_line(
            "relay graceful shutdown deadline expired",
            [(
                "active-tunnel-connections",
                Cow::Owned(active_connections.to_string()),
            )],
        ),
    );
}

pub fn relay_orderly_shutdown_closing_tunnel_connections(
    mode: ShutdownMode,
    active_connections: usize,
) {
    emit(
        EventLevel::Info,
        &event_line(
            "relay orderly shutdown closing tunnel connections",
            [
                ("mode", Cow::Borrowed(shutdown_mode_label(mode))),
                (
                    "active-tunnel-connections",
                    Cow::Owned(active_connections.to_string()),
                ),
            ],
        ),
    );
}

pub fn endpoint_graceful_shutdown_started() {
    emit(
        EventLevel::Info,
        "endpoint instance graceful shutdown started",
    );
}

pub fn endpoint_graceful_shutdown_closing_tunnel_connection() {
    emit(
        EventLevel::Info,
        "endpoint instance graceful shutdown closing tunnel connection",
    );
}

pub fn endpoint_orderly_shutdown_escalated() {
    emit(
        EventLevel::Warn,
        "endpoint instance orderly shutdown escalated: mode=fast",
    );
}

pub fn endpoint_tunnel_withdrawal_confirmed(configured_relay_addr: &str) {
    emit(
        EventLevel::Info,
        &event_line(
            "endpoint tunnel withdrawal confirmed",
            [("relay-address", Cow::Borrowed(configured_relay_addr))],
        ),
    );
}

/// Quiescence was not confirmed, so active Visitors may have been terminated.
pub fn endpoint_tunnel_withdrawal_unconfirmed(
    configured_relay_addr: &str,
    reason: crate::tunnel::UnconfirmedDrain,
) {
    emit(
        EventLevel::Warn,
        &event_line(
            "endpoint tunnel withdrawal unconfirmed",
            [
                ("relay-address", Cow::Borrowed(configured_relay_addr)),
                ("reason", Cow::Owned(reason.to_string())),
            ],
        ),
    );
}

pub fn endpoint_tunnel_withdrawal_failed(
    configured_relay_addr: &str,
    failure: crate::tunnel::ProtocolFailure,
) {
    emit(
        EventLevel::Error,
        &event_line(
            "endpoint tunnel withdrawal failed",
            [
                ("relay-address", Cow::Borrowed(configured_relay_addr)),
                ("reason", Cow::Owned(failure.to_string())),
            ],
        ),
    );
}

/// A candidate attempt starts toward the hinted Relay runtime generation.
pub fn endpoint_tunnel_candidate_starting(
    configured_relay_addr: &str,
    replacement_generation: &str,
) {
    emit(
        EventLevel::Info,
        &event_line(
            "endpoint tunnel candidate starting",
            [
                ("relay-address", Cow::Borrowed(configured_relay_addr)),
                (
                    "replacement-generation",
                    Cow::Borrowed(replacement_generation),
                ),
            ],
        ),
    );
}

/// A candidate reached another Relay runtime generation and was closed.
pub fn endpoint_tunnel_candidate_rejected(
    configured_relay_addr: &str,
    tried_relay_addrs: &[SocketAddr],
    next_retry_delay_secs: u64,
) {
    emit(
        EventLevel::Warn,
        &event_line(
            "endpoint tunnel candidate rejected",
            [("relay-address", Cow::Borrowed(configured_relay_addr))]
                .into_iter()
                .chain(tried_addresses_field(tried_relay_addrs))
                .chain([("reason", Cow::Borrowed("wrong-generation"))])
                .chain(next_retry_delay_field(next_retry_delay_secs)),
        ),
    );
}

pub fn endpoint_tunnel_candidate_failed(
    configured_relay_addr: &str,
    tried_relay_addrs: &[SocketAddr],
    next_retry_delay_secs: u64,
    error: &str,
) {
    let fields = || {
        [("relay-address", Cow::Borrowed(configured_relay_addr))]
            .into_iter()
            .chain(tried_addresses_field(tried_relay_addrs))
            .chain(next_retry_delay_field(next_retry_delay_secs))
    };
    emit_runtime_failure_with_debug_detail(
        EventLevel::Warn,
        &event_line_with_summary(
            "endpoint tunnel candidate failed",
            fields(),
            summarize_error(error),
        ),
        event_line_with_summary("endpoint tunnel candidate failed detail", fields(), error),
        error,
    );
}

/// A validated candidate joined the address as a second active connection.
pub fn endpoint_tunnel_candidate_joined(
    configured_relay_addr: &str,
    resolved_relay_addr: Option<SocketAddr>,
    relay_generation: &str,
) {
    emit(
        EventLevel::Info,
        &event_line(
            "endpoint tunnel candidate joined",
            [("relay-address", Cow::Borrowed(configured_relay_addr))]
                .into_iter()
                .chain(
                    resolved_relay_addr
                        .map(|addr| ("resolved-address", Cow::Owned(addr.to_string()))),
                )
                .chain([("relay-generation", Cow::Borrowed(relay_generation))]),
        ),
    );
}

/// The primary ended and the address's other active connection took over without reconnecting.
pub fn endpoint_tunnel_handed_over(configured_relay_addr: &str) {
    emit(
        EventLevel::Info,
        &event_line(
            "endpoint tunnel handed over",
            [("relay-address", Cow::Borrowed(configured_relay_addr))],
        ),
    );
}

pub fn endpoint_tunnel_candidate_aborted(configured_relay_addr: &str, reason: &str) {
    emit(
        EventLevel::Info,
        &event_line(
            "endpoint tunnel candidate aborted",
            [
                ("relay-address", Cow::Borrowed(configured_relay_addr)),
                ("reason", Cow::Borrowed(reason)),
            ],
        ),
    );
}

pub fn managed_session_event(role: ManagedSessionRole, event: &ManagedSessionEvent) {
    let role = match role {
        ManagedSessionRole::Relay => "relay",
        ManagedSessionRole::Endpoint => "endpoint",
    };
    match event {
        ManagedSessionEvent::Snapshot { revision: _ } => emit(
            EventLevel::Info,
            &event_line(
                "managed session snapshot received",
                [("role", Cow::Borrowed(role))],
            ),
        ),
        ManagedSessionEvent::Applying { revision: _ } => emit(
            EventLevel::Info,
            &event_line(
                "managed session revision applying",
                [("role", Cow::Borrowed(role))],
            ),
        ),
        ManagedSessionEvent::Applied { revision: _ } => emit(
            EventLevel::Info,
            &event_line(
                "managed session revision applied",
                [("role", Cow::Borrowed(role))],
            ),
        ),
        ManagedSessionEvent::Rejected { revision: _ } => emit(
            EventLevel::Warn,
            &event_line(
                "managed session revision rejected",
                [("role", Cow::Borrowed(role))],
            ),
        ),
        ManagedSessionEvent::Superseded { revision: _ } => emit(
            EventLevel::Info,
            &event_line(
                "managed session revision superseded",
                [("role", Cow::Borrowed(role))],
            ),
        ),
        ManagedSessionEvent::Reconnecting { display_delay_secs } => emit(
            EventLevel::Warn,
            &event_line(
                "managed session reconnecting",
                [
                    ("role", Cow::Borrowed(role)),
                    (
                        "next-retry-delay",
                        Cow::Owned(format!("{display_delay_secs}s")),
                    ),
                ],
            ),
        ),
    }
}

fn shutdown_mode_label(mode: ShutdownMode) -> &'static str {
    match mode {
        ShutdownMode::Graceful => "graceful",
        ShutdownMode::Fast => "fast",
    }
}

fn format_duration(duration: Duration) -> String {
    if duration.subsec_nanos() == 0 {
        format!("{}s", duration.as_secs())
    } else {
        format!("{}ms", duration.as_millis())
    }
}

pub fn relay_tunnel_connection_unauthorized(endpoint_identity: &EndpointIdentity) {
    emit(
        EventLevel::Warn,
        &relay_tunnel_connection_unauthorized_line(endpoint_identity),
    );
}

pub fn acme(role: AcmeRole<'_>, event: AcmeEvent<'_>) {
    let (level, message) = acme_event(role, event);
    emit(level, &message);
}

/// An error and its `source()` chain on one line, `outer: inner: root`. A source whose text
/// the line already holds is skipped, since many errors print their source themselves.
pub(crate) fn error_chain(error: &(dyn std::error::Error + 'static)) -> String {
    let mut line = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        let text = cause.to_string();
        if !line.contains(&text) {
            line.push_str(": ");
            line.push_str(&text);
        }
        source = cause.source();
    }
    line
}

#[cfg(test)]
pub(crate) fn installed_level() -> Option<LogLevel> {
    LOGGER
        .get()
        .map(|logger| *logger.level.lock().expect("runtime logger mutex poisoned"))
}

fn build_subscriber<W>(
    level: LogLevel,
    format: LogFormat,
    traces: Option<&opentelemetry_sdk::trace::SdkTracerProvider>,
    writer: W,
    use_ansi: bool,
) -> (Dispatch, ReloadFilter)
where
    W: for<'writer> MakeWriter<'writer> + Send + Sync + 'static,
{
    // The level filters only log output, so spans export at every `log-level`. The log layer
    // never sees Runewarp trace spans, so text lines inside them keep today's shape.
    let (filter, reload_handle) = reload::Layer::new(LogFilter(level_filter(level)));
    let timer = UtcTime::new(log_timestamp_format());
    let layer = tracing_fmt::layer().with_writer(writer);
    // Set once the dispatch exists. Only JSON lines read it, and only with trace export.
    let dispatch = Arc::new(OnceLock::new());
    // JSON keeps the text envelope's timestamp, level and message as top-level keys, with event
    // fields flattened beside them. Span keys are omitted.
    let layer = match format {
        LogFormat::Text => layer
            .with_timer(timer)
            .with_target(false)
            .with_ansi(use_ansi)
            .boxed(),
        LogFormat::Json => {
            let json = tracing_fmt::format()
                .json()
                .flatten_event(true)
                .with_current_span(false)
                .with_span_list(false)
                .with_timer(timer)
                .with_target(false);
            let layer = layer.fmt_fields(JsonFields::new());
            if traces.is_some() {
                layer
                    .event_format(TraceCorrelatedJson {
                        inner: json,
                        dispatch: Arc::clone(&dispatch),
                    })
                    .boxed()
            } else {
                layer.event_format(json).boxed()
            }
        }
    };
    let logs = tracing_subscriber::registry().with(layer.with_filter(filter));
    // Without trace export, no layer enables Runewarp trace spans, so their callsites stay off.
    // An absent `Option` layer would still enable them and allocate registry spans per Visitor.
    let subscriber: RuntimeSubscriber = match traces {
        Some(provider) => Box::new(logs.with(crate::trace_export::layer(provider))),
        None => Box::new(logs),
    };
    let subscriber = Dispatch::new(subscriber);
    // The formatter holds a weak handle, so the dispatch does not keep itself alive.
    let _ = dispatch.set(subscriber.downgrade());

    let reload_filter = Box::new(move |level| {
        reload_handle
            .reload(LogFilter(level_filter(level)))
            .map_err(|error| InstallError::Reload(error.to_string()))
    });

    (subscriber, reload_filter)
}

/// JSON event format that adds `trace_id` and `span_id` of the nearest Runewarp trace span, so a
/// log line links to its trace. Lines outside every trace span keep the plain JSON shape.
struct TraceCorrelatedJson<F> {
    inner: F,
    dispatch: Arc<OnceLock<WeakDispatch>>,
}

impl<S, N, F> FormatEvent<S, N> for TraceCorrelatedJson<F>
where
    S: Subscriber + for<'lookup> LookupSpan<'lookup>,
    N: for<'writer> FormatFields<'writer> + 'static,
    F: FormatEvent<S, N>,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let ids = self
            .dispatch
            .get()
            .and_then(WeakDispatch::upgrade)
            .and_then(|dispatch| crate::trace_export::log_ids(&dispatch, event));
        let Some((trace_id, span_id)) = ids else {
            return self.inner.format_event(ctx, writer, event);
        };
        let mut line = String::new();
        self.inner
            .format_event(ctx, Writer::new(&mut line), event)?;
        // The JSON formatter writes one object and a newline. The IDs are hex, so they need no
        // escaping.
        match line.strip_suffix("}\n") {
            Some(object) => writeln!(
                writer,
                "{object},\"trace_id\":\"{trace_id}\",\"span_id\":\"{span_id}\"}}"
            ),
            None => writer.write_str(&line),
        }
    }
}

/// Log-layer filter: the runtime log level, minus Runewarp trace spans.
struct LogFilter(LevelFilter);

impl LogFilter {
    fn allows(&self, metadata: &tracing::Metadata<'_>) -> bool {
        self.0 >= *metadata.level() && crate::trace_export::visible_to_logs(metadata)
    }
}

impl<S> tracing_subscriber::layer::Filter<S> for LogFilter {
    fn enabled(
        &self,
        metadata: &tracing::Metadata<'_>,
        _: &tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        self.allows(metadata)
    }

    // The answer depends only on the callsite, so it is cached. Disabled callsites then cost
    // one cached check, and a level reload rebuilds the cache.
    fn callsite_enabled(
        &self,
        metadata: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        if self.allows(metadata) {
            tracing::subscriber::Interest::always()
        } else {
            tracing::subscriber::Interest::never()
        }
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(self.0)
    }
}

fn log_timestamp_format() -> OwnedFormatItem {
    static FORMAT: OnceLock<OwnedFormatItem> = OnceLock::new();
    FORMAT
        .get_or_init(|| {
            format_description::parse_owned::<2>(
                "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:6]Z",
            )
            .expect("runtime log timestamp format must stay valid")
        })
        .clone()
}

fn level_filter(level: LogLevel) -> LevelFilter {
    match level {
        LogLevel::Off => LevelFilter::OFF,
        LogLevel::Error => LevelFilter::ERROR,
        LogLevel::Warn => LevelFilter::WARN,
        LogLevel::Info => LevelFilter::INFO,
        LogLevel::Debug => LevelFilter::DEBUG,
        LogLevel::Trace => LevelFilter::TRACE,
    }
}

fn event_line<'a, I>(event: &str, fields: I) -> String
where
    I: IntoIterator<Item = (&'a str, Cow<'a, str>)>,
{
    let mut line = String::from(event);
    let mut fields = fields.into_iter().peekable();
    if fields.peek().is_none() {
        return line;
    }
    line.push(':');
    for (field, value) in fields {
        line.push(' ');
        line.push_str(field);
        line.push('=');
        line.push_str(value.as_ref());
    }
    line
}

fn event_line_with_summary<'a, I>(event: &str, fields: I, summary: &str) -> String
where
    I: IntoIterator<Item = (&'a str, Cow<'a, str>)>,
{
    let mut line = event_line(event, fields);
    line.push_str(": ");
    line.push_str(summary);
    line
}

fn relay_route_event(public_hostname: &str, outcome: RelayRouteOutcome) -> (EventLevel, String) {
    let (level, line) = match outcome {
        RelayRouteOutcome::Forwarded => (
            EventLevel::Debug,
            event_line(
                "relay route forwarded",
                [("public-hostname", Cow::Borrowed(public_hostname))],
            ),
        ),
        RelayRouteOutcome::RejectedRelayHostname => (
            EventLevel::Debug,
            event_line(
                "relay route rejected",
                [
                    ("public-hostname", Cow::Borrowed(public_hostname)),
                    ("reason", Cow::Borrowed("non-acme-relay-hostname")),
                ],
            ),
        ),
        RelayRouteOutcome::RejectedUnauthorized => (
            EventLevel::Debug,
            event_line(
                "relay route rejected",
                [
                    ("public-hostname", Cow::Borrowed(public_hostname)),
                    ("reason", Cow::Borrowed("unauthorized-public-hostname")),
                ],
            ),
        ),
        RelayRouteOutcome::RejectedSourceNotAllowed => (
            EventLevel::Debug,
            event_line(
                "relay route rejected",
                [
                    ("public-hostname", Cow::Borrowed(public_hostname)),
                    ("reason", Cow::Borrowed("source-not-allowed")),
                ],
            ),
        ),
        RelayRouteOutcome::NoActiveTunnelConnection => (
            EventLevel::Warn,
            event_line(
                "relay route unavailable",
                [
                    ("public-hostname", Cow::Borrowed(public_hostname)),
                    ("reason", Cow::Borrowed("no-active-tunnel-connection")),
                ],
            ),
        ),
        RelayRouteOutcome::AcmeChallenge => (
            EventLevel::Debug,
            event_line(
                "relay route acme-challenge",
                [("public-hostname", Cow::Borrowed(public_hostname))],
            ),
        ),
        RelayRouteOutcome::MissingAcmeTlsConfig => (
            EventLevel::Warn,
            event_line(
                "relay route unavailable",
                [
                    ("public-hostname", Cow::Borrowed(public_hostname)),
                    ("reason", Cow::Borrowed("acme-tls-config-missing")),
                ],
            ),
        ),
    };
    (level, line)
}

fn relay_route_rejected_client_hello_event(error: &ClientHelloError) -> (EventLevel, String) {
    let reason = match error {
        ClientHelloError::InvalidTls => "non-tls-client-hello",
        ClientHelloError::MissingSni => "missing-sni-client-hello",
        ClientHelloError::InvalidSni => "invalid-sni-client-hello",
        ClientHelloError::TimedOut { .. } => "client-hello-timeout",
        ClientHelloError::TooLong { .. } => "oversized-client-hello",
        ClientHelloError::UnexpectedEof => "incomplete-client-hello",
        ClientHelloError::Io(_) => "client-hello-io-error",
    };
    (
        EventLevel::Debug,
        event_line("relay route rejected", [("reason", Cow::Borrowed(reason))]),
    )
}

fn endpoint_route_event(
    public_hostname: &str,
    outcome: EndpointRouteOutcome<'_>,
) -> (EventLevel, String) {
    let (level, line) = match outcome {
        EndpointRouteOutcome::Passthrough { backend_address } => (
            EventLevel::Debug,
            event_line(
                "endpoint route passthrough",
                [
                    ("public-hostname", Cow::Borrowed(public_hostname)),
                    ("backend-address", Cow::Borrowed(backend_address)),
                ],
            ),
        ),
        EndpointRouteOutcome::Terminated { backend_address } => (
            EventLevel::Debug,
            event_line(
                "endpoint route terminate",
                [
                    ("public-hostname", Cow::Borrowed(public_hostname)),
                    ("backend-address", Cow::Borrowed(backend_address)),
                ],
            ),
        ),
        EndpointRouteOutcome::RejectedNoMatchingService => (
            EventLevel::Warn,
            event_line(
                "endpoint route unavailable",
                [
                    ("public-hostname", Cow::Borrowed(public_hostname)),
                    ("reason", Cow::Borrowed("no-matching-service")),
                ],
            ),
        ),
        EndpointRouteOutcome::BackendConnectFailed { backend_address } => (
            EventLevel::Warn,
            event_line(
                "endpoint route unavailable",
                [
                    ("public-hostname", Cow::Borrowed(public_hostname)),
                    ("backend-address", Cow::Borrowed(backend_address)),
                    ("reason", Cow::Borrowed("backend-connect-failed")),
                ],
            ),
        ),
        EndpointRouteOutcome::BackendWriteFailed { backend_address } => (
            EventLevel::Warn,
            event_line(
                "endpoint route unavailable",
                [
                    ("public-hostname", Cow::Borrowed(public_hostname)),
                    ("backend-address", Cow::Borrowed(backend_address)),
                    ("reason", Cow::Borrowed("backend-write-failed")),
                ],
            ),
        ),
        EndpointRouteOutcome::MissingTlsConfig => (
            EventLevel::Warn,
            event_line(
                "endpoint route unavailable",
                [
                    ("public-hostname", Cow::Borrowed(public_hostname)),
                    ("reason", Cow::Borrowed("tls-config-missing")),
                ],
            ),
        ),
    };
    (level, line)
}

fn acme_event(role: AcmeRole<'_>, event: AcmeEvent<'_>) -> (EventLevel, String) {
    let (event_name_prefix, hostname_field, hostname_value) = match role {
        AcmeRole::Relay { relay_hostname } => (
            "relay acme",
            "relay-hostname",
            Cow::Borrowed(relay_hostname),
        ),
        AcmeRole::Endpoint { public_hostname } => (
            "endpoint acme",
            "public-hostname",
            Cow::Borrowed(public_hostname),
        ),
    };
    match event {
        AcmeEvent::CachedCertificateReady {
            remaining_validity,
            renewal_due,
        } => (
            EventLevel::Info,
            event_line(
                &format!("{event_name_prefix} cached certificate ready"),
                [
                    (hostname_field, hostname_value),
                    ("remaining-validity", Cow::Borrowed(remaining_validity)),
                    (
                        "renewal",
                        Cow::Borrowed(if renewal_due { "due" } else { "not-due" }),
                    ),
                ],
            ),
        ),
        AcmeEvent::FirstIssuanceStarting { reason } => (
            EventLevel::Info,
            event_line(
                &format!("{event_name_prefix} first issuance starting"),
                [
                    (hostname_field, hostname_value),
                    ("reason", Cow::Borrowed(reason)),
                ],
            ),
        ),
        AcmeEvent::RenewalStarting { reason } => (
            EventLevel::Info,
            event_line(
                &format!("{event_name_prefix} renewal starting"),
                [
                    (hostname_field, hostname_value),
                    ("reason", Cow::Borrowed(reason)),
                ],
            ),
        ),
        AcmeEvent::CertificateIssued => (
            EventLevel::Info,
            event_line(
                &format!("{event_name_prefix} certificate issued"),
                [(hostname_field, hostname_value)],
            ),
        ),
        AcmeEvent::CertificateRenewed => (
            EventLevel::Info,
            event_line(
                &format!("{event_name_prefix} certificate renewed"),
                [(hostname_field, hostname_value)],
            ),
        ),
        AcmeEvent::ChallengeHandled => (
            EventLevel::Debug,
            event_line(
                &format!("{event_name_prefix} challenge handled"),
                [(hostname_field, hostname_value)],
            ),
        ),
        AcmeEvent::ChallengeFailed { error } => (
            EventLevel::Warn,
            event_line(
                &format!("{event_name_prefix} challenge failed"),
                [
                    (hostname_field, hostname_value),
                    ("error", Cow::Borrowed(error)),
                ],
            ),
        ),
        AcmeEvent::RecoverableFailure { error } => (
            EventLevel::Warn,
            event_line_with_summary(
                &format!("{event_name_prefix} failed"),
                [(hostname_field, hostname_value)],
                error,
            ),
        ),
        AcmeEvent::ManagerStopped => (
            EventLevel::Error,
            event_line_with_summary(
                &format!("{event_name_prefix} stopped"),
                [(hostname_field, hostname_value)],
                "automatic certificate management stopped unexpectedly",
            ),
        ),
        AcmeEvent::Removed => (
            EventLevel::Info,
            event_line(
                &format!("{event_name_prefix} removed"),
                [(hostname_field, hostname_value)],
            ),
        ),
        AcmeEvent::NonStandardVisitorBind { bind_address } => (
            EventLevel::Warn,
            event_line_with_summary(
                "relay acme challenge reachability",
                [("bind-address", Cow::Owned(bind_address.to_string()))],
                "TLS-ALPN-01 still requires public TCP 443 reachability; non-443 internal binds can still work behind NAT or container port mapping",
            ),
        ),
    }
}

fn warning_line(role: &str, message: &str) -> String {
    format!("{role} warning: {message}")
}

fn relay_tunnel_connection_accepted_line(endpoint_identity: &EndpointIdentity) -> String {
    format!("relay tunnel connection accepted: endpoint-identity={endpoint_identity}")
}

fn relay_tunnel_connection_closed_line(endpoint_identity: &EndpointIdentity) -> String {
    format!("relay tunnel connection closed: endpoint-identity={endpoint_identity}")
}

fn relay_tunnel_connection_unauthorized_line(endpoint_identity: &EndpointIdentity) -> String {
    event_line(
        "relay tunnel connection unauthorized",
        [(
            "endpoint-identity",
            Cow::Owned(endpoint_identity.to_string()),
        )],
    )
}

fn relay_tunnel_connection_failed_line(error: &str) -> String {
    format!(
        "relay tunnel connection failed: {}",
        summarize_live_connection_error(error)
    )
}

fn emit_relay_tunnel_connection_dropped(endpoint_identity: &EndpointIdentity, error: &str) {
    emit_runtime_failure_with_debug_detail(
        EventLevel::Warn,
        &relay_tunnel_connection_dropped_line(endpoint_identity, error),
        relay_tunnel_connection_dropped_detail_line(endpoint_identity, error),
        error,
    );
}

fn relay_tunnel_connection_dropped_line(
    endpoint_identity: &EndpointIdentity,
    error: &str,
) -> String {
    format!(
        "relay tunnel connection dropped: endpoint-identity={endpoint_identity}: {}",
        summarize_live_connection_error(error)
    )
}

fn relay_tunnel_connection_dropped_detail_line(
    endpoint_identity: &EndpointIdentity,
    error: &str,
) -> String {
    format!(
        "relay tunnel connection dropped detail: endpoint-identity={endpoint_identity}: {error}"
    )
}

fn format_socket_addrs(addrs: &[SocketAddr]) -> String {
    addrs
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn tried_addresses_field(addrs: &[SocketAddr]) -> Option<(&'static str, Cow<'static, str>)> {
    (!addrs.is_empty()).then(|| ("tried-addresses", Cow::Owned(format_socket_addrs(addrs))))
}

fn endpoint_tunnel_connecting_line(
    phase: EndpointTunnelPhase,
    attempt_kind: EndpointTunnelAttemptKind,
    configured_relay_addr: &str,
    resolved_relay_addrs: &[SocketAddr],
) -> String {
    let event = match (phase, attempt_kind) {
        (EndpointTunnelPhase::Establishing, EndpointTunnelAttemptKind::Initial) => {
            "endpoint tunnel connection connecting"
        }
        (EndpointTunnelPhase::Reconnecting, EndpointTunnelAttemptKind::Initial) => {
            "endpoint tunnel connection reconnecting"
        }
        (_, EndpointTunnelAttemptKind::Retry) => "endpoint tunnel connection retrying",
    };
    let retry = endpoint_tunnel_retry_field(attempt_kind);
    event_line(
        event,
        [
            ("relay-address", Cow::Borrowed(configured_relay_addr)),
            (
                "resolved-address",
                Cow::Owned(format_socket_addrs(resolved_relay_addrs)),
            ),
        ]
        .into_iter()
        .chain(retry),
    )
}

fn endpoint_tunnel_connect_failed_line(
    _phase: EndpointTunnelPhase,
    attempt_kind: EndpointTunnelAttemptKind,
    configured_relay_addr: &str,
    tried_relay_addrs: &[SocketAddr],
    next_retry_delay_secs: u64,
    error: &str,
) -> String {
    event_line_with_summary(
        "endpoint tunnel connection failed",
        [("relay-address", Cow::Borrowed(configured_relay_addr))]
            .into_iter()
            .chain(tried_addresses_field(tried_relay_addrs))
            .chain(endpoint_tunnel_attempt_field(attempt_kind))
            .chain(next_retry_delay_field(next_retry_delay_secs)),
        summarize_error(error),
    )
}

fn endpoint_tunnel_resolution_failed_line(
    _phase: EndpointTunnelPhase,
    attempt_kind: EndpointTunnelAttemptKind,
    configured_relay_addr: &str,
    next_retry_delay_secs: u64,
    error: &str,
) -> String {
    event_line_with_summary(
        "endpoint tunnel resolution failed",
        [("relay-address", Cow::Borrowed(configured_relay_addr))]
            .into_iter()
            .chain(endpoint_tunnel_attempt_field(attempt_kind))
            .chain(next_retry_delay_field(next_retry_delay_secs)),
        summarize_error(error),
    )
}

fn endpoint_tunnel_connected_line(
    phase: EndpointTunnelPhase,
    configured_relay_addr: &str,
    resolved_relay_addr: SocketAddr,
) -> String {
    let _ = phase;
    event_line(
        "endpoint tunnel connection connected",
        [
            ("relay-address", Cow::Borrowed(configured_relay_addr)),
            (
                "resolved-address",
                Cow::Owned(resolved_relay_addr.to_string()),
            ),
        ],
    )
}

fn endpoint_tunnel_disconnected_line(
    configured_relay_addr: &str,
    resolved_relay_addr: SocketAddr,
    next_retry_delay_secs: u64,
    error: &str,
) -> String {
    let _ = resolved_relay_addr;
    event_line_with_summary(
        "endpoint tunnel connection dropped",
        [("relay-address", Cow::Borrowed(configured_relay_addr))]
            .into_iter()
            .chain(next_retry_delay_field(next_retry_delay_secs)),
        summarize_live_connection_error(error),
    )
}

fn endpoint_tunnel_closed_line(
    configured_relay_addr: &str,
    resolved_relay_addr: SocketAddr,
    next_retry_delay_secs: u64,
) -> String {
    let _ = resolved_relay_addr;
    event_line(
        "endpoint tunnel connection closed",
        [("relay-address", Cow::Borrowed(configured_relay_addr))]
            .into_iter()
            .chain(next_retry_delay_field(next_retry_delay_secs)),
    )
}

fn endpoint_tunnel_retiring_line(configured_relay_addr: &str) -> String {
    event_line(
        "endpoint tunnel connection retiring",
        [("relay-address", Cow::Borrowed(configured_relay_addr))],
    )
}

fn endpoint_tunnel_retiring_closed_line(configured_relay_addr: &str) -> String {
    event_line(
        "endpoint tunnel connection closed",
        [
            ("relay-address", Cow::Borrowed(configured_relay_addr)),
            ("reason", Cow::Borrowed("worker-budget")),
        ],
    )
}

fn endpoint_ready_line(configured_relay_addr: &str) -> String {
    event_line(
        "endpoint ready",
        [("relay-address", Cow::Borrowed(configured_relay_addr))],
    )
}

fn endpoint_assignment_convergence_line(status: crate::EndpointAssignmentConvergence) -> String {
    let status = match status {
        crate::EndpointAssignmentConvergence::Unconverged => "unconverged",
        crate::EndpointAssignmentConvergence::PartiallyConverged => "partially-converged",
        crate::EndpointAssignmentConvergence::Converged => "converged",
    };
    event_line(
        "endpoint assignment convergence",
        [("status", Cow::Borrowed(status))],
    )
}

fn endpoint_tunnel_disconnected_detail_line(
    configured_relay_addr: &str,
    resolved_relay_addr: SocketAddr,
    error: &str,
) -> String {
    let _ = resolved_relay_addr;
    event_line_with_summary(
        "endpoint tunnel connection dropped detail",
        [("relay-address", Cow::Borrowed(configured_relay_addr))],
        error,
    )
}

fn endpoint_tunnel_unauthorized_line(
    attempt_kind: EndpointTunnelAttemptKind,
    configured_relay_addr: &str,
    tried_relay_addrs: &[SocketAddr],
    next_retry_delay_secs: u64,
) -> String {
    event_line(
        "endpoint tunnel connection unauthorized",
        [("relay-address", Cow::Borrowed(configured_relay_addr))]
            .into_iter()
            .chain(tried_addresses_field(tried_relay_addrs))
            .chain(endpoint_tunnel_attempt_field(attempt_kind))
            .chain(next_retry_delay_field(next_retry_delay_secs)),
    )
}

fn endpoint_tunnel_unauthorized_detail_line(
    attempt_kind: EndpointTunnelAttemptKind,
    configured_relay_addr: &str,
    tried_relay_addrs: &[SocketAddr],
    next_retry_delay_secs: u64,
    error: &str,
) -> String {
    event_line_with_summary(
        "endpoint tunnel connection unauthorized detail",
        [("relay-address", Cow::Borrowed(configured_relay_addr))]
            .into_iter()
            .chain(tried_addresses_field(tried_relay_addrs))
            .chain(endpoint_tunnel_attempt_field(attempt_kind))
            .chain(next_retry_delay_field(next_retry_delay_secs)),
        error,
    )
}

fn emit_runtime_failure_with_debug_detail(
    level: EventLevel,
    summary_line: &str,
    detail_line: String,
    error: &str,
) {
    emit(level, summary_line);
    if has_nested_error_detail(error) {
        emit(EventLevel::Debug, &detail_line);
    }
}

fn endpoint_tunnel_connect_failed_detail_line(
    _phase: EndpointTunnelPhase,
    attempt_kind: EndpointTunnelAttemptKind,
    configured_relay_addr: &str,
    tried_relay_addrs: &[SocketAddr],
    error: &str,
) -> String {
    event_line_with_summary(
        "endpoint tunnel connection failed detail",
        [("relay-address", Cow::Borrowed(configured_relay_addr))]
            .into_iter()
            .chain(tried_addresses_field(tried_relay_addrs))
            .chain(endpoint_tunnel_attempt_field(attempt_kind)),
        error,
    )
}

fn endpoint_tunnel_resolution_failed_detail_line(
    _phase: EndpointTunnelPhase,
    attempt_kind: EndpointTunnelAttemptKind,
    configured_relay_addr: &str,
    error: &str,
) -> String {
    event_line_with_summary(
        "endpoint tunnel resolution failed detail",
        [("relay-address", Cow::Borrowed(configured_relay_addr))]
            .into_iter()
            .chain(endpoint_tunnel_attempt_field(attempt_kind)),
        error,
    )
}

fn endpoint_tunnel_retry_field(
    attempt_kind: EndpointTunnelAttemptKind,
) -> Option<(&'static str, Cow<'static, str>)> {
    match attempt_kind {
        EndpointTunnelAttemptKind::Initial => None,
        EndpointTunnelAttemptKind::Retry => Some(("retry", Cow::Borrowed("retry"))),
    }
}

fn endpoint_tunnel_startup_failure_level(
    phase: EndpointTunnelPhase,
    attempt_kind: EndpointTunnelAttemptKind,
) -> EventLevel {
    if matches!(phase, EndpointTunnelPhase::Establishing)
        && matches!(attempt_kind, EndpointTunnelAttemptKind::Initial)
    {
        EventLevel::Error
    } else {
        EventLevel::Warn
    }
}

fn endpoint_tunnel_attempt_field(
    attempt_kind: EndpointTunnelAttemptKind,
) -> Option<(&'static str, Cow<'static, str>)> {
    match attempt_kind {
        EndpointTunnelAttemptKind::Initial => Some(("retry", Cow::Borrowed("initial"))),
        EndpointTunnelAttemptKind::Retry => Some(("retry", Cow::Borrowed("retry"))),
    }
}

fn next_retry_delay_field(next_retry_delay_secs: u64) -> Option<(&'static str, Cow<'static, str>)> {
    Some((
        "next-retry-delay",
        Cow::Owned(format!("{next_retry_delay_secs}s")),
    ))
}

fn has_nested_error_detail(error: &str) -> bool {
    summarize_error(error) != error
}

fn summarize_live_connection_error(error: &str) -> &str {
    match error.rsplit_once(": ") {
        Some((_, cause)) => cause,
        None => error,
    }
}

fn summarize_error(error: &str) -> &str {
    match error.split_once(": ") {
        Some((summary, _)) => summary,
        None => error,
    }
}

/// JSON log capture through the shipped subscriber, for tests in other modules.
#[cfg(test)]
pub(crate) mod test_support {
    use super::tests::SharedBuffer;
    use super::{LogFormat, LogLevel, build_subscriber};

    /// JSON lines from the shipped subscriber with trace export, installed as the thread
    /// default until dropped. Run under `trace_export::test_support::isolated`.
    pub(crate) struct JsonLogs {
        buffer: SharedBuffer,
        _default: tracing::dispatcher::DefaultGuard,
    }

    impl JsonLogs {
        pub(crate) fn install(traces: &opentelemetry_sdk::trace::SdkTracerProvider) -> Self {
            let buffer = SharedBuffer::default();
            let (dispatch, _) = build_subscriber(
                LogLevel::Debug,
                LogFormat::Json,
                Some(traces),
                buffer.clone(),
                false,
            );
            Self {
                buffer,
                _default: tracing::dispatcher::set_default(&dispatch),
            }
        }

        pub(crate) fn lines(&self) -> Vec<serde_json::Value> {
            self.buffer
                .read()
                .lines()
                .map(|line| serde_json::from_str(line).expect("line is JSON"))
                .collect()
        }

        /// Every line whose message contains `text`.
        pub(crate) fn containing(&self, text: &str) -> Vec<serde_json::Value> {
            self.lines()
                .into_iter()
                .filter(|line| line["message"].as_str().is_some_and(|m| m.contains(text)))
                .collect()
        }
    }

    /// The `trace_id` and `span_id` a line carries.
    pub(crate) fn ids(line: &serde_json::Value) -> Option<(String, String)> {
        Some((
            line.get("trace_id")?.as_str()?.to_owned(),
            line.get("span_id")?.as_str()?.to_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};
    use std::net::SocketAddr;
    use std::str::FromStr;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use quinn::ConnectionError;
    use time::OffsetDateTime;
    use time::format_description::well_known::Rfc3339;
    use tracing_subscriber::fmt::writer::MakeWriter;

    use super::{
        AcmeEvent, AcmeRole, EndpointRouteOutcome, EndpointTunnelAttemptKind, EndpointTunnelPhase,
        EventLevel, InstallOutcome, LogFormat, RelayRouteOutcome, acme, build_subscriber, emit,
        emit_relay_tunnel_connection_dropped, endpoint_graceful_shutdown_closing_tunnel_connection,
        endpoint_graceful_shutdown_started, endpoint_ready, endpoint_route,
        endpoint_trust_store_warning, endpoint_tunnel_candidate_aborted,
        endpoint_tunnel_candidate_failed, endpoint_tunnel_candidate_joined,
        endpoint_tunnel_candidate_rejected, endpoint_tunnel_candidate_starting,
        endpoint_tunnel_closed, endpoint_tunnel_connect_failed, endpoint_tunnel_connected,
        endpoint_tunnel_connecting, endpoint_tunnel_disconnected, endpoint_tunnel_handed_over,
        endpoint_tunnel_resolution_failed, endpoint_tunnel_retiring,
        endpoint_tunnel_retiring_closed, endpoint_tunnel_unauthorized, install, installed_level,
        managed_session_event, relay_admission_saturated, relay_graceful_shutdown_deadline_expired,
        relay_orderly_shutdown_closing_tunnel_connections, relay_orderly_shutdown_escalated,
        relay_orderly_shutdown_started, relay_readiness_gained, relay_readiness_listener_enabled,
        relay_readiness_lost, relay_route, relay_route_rejected_client_hello,
        relay_tunnel_connection_accepted, relay_tunnel_connection_failed,
        relay_tunnel_connection_terminated, relay_tunnel_connection_unauthorized,
        relay_tunnel_listener_ready, relay_visitor_listener_ready, warning,
    };
    use crate::{
        ClientHelloError, EndpointIdentity, LogLevel, ManagedSessionEvent, ManagedSessionRole,
        ShutdownMode,
    };

    static INSTALL_LOCK: Mutex<()> = Mutex::new(());

    #[derive(Clone, Default)]
    pub(super) struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

    pub(super) struct BufferWriter(SharedBuffer);

    impl SharedBuffer {
        pub(super) fn read(&self) -> String {
            String::from_utf8(self.0.lock().expect("buffer mutex poisoned").clone())
                .expect("runtime log output must be valid UTF-8")
        }
    }

    impl Write for BufferWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .0
                .lock()
                .expect("buffer mutex poisoned")
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'writer> MakeWriter<'writer> for SharedBuffer {
        type Writer = BufferWriter;

        fn make_writer(&'writer self) -> Self::Writer {
            BufferWriter(self.clone())
        }
    }

    fn capture(level: LogLevel, emit_logs: impl FnOnce()) -> String {
        capture_with_ansi(level, false, emit_logs)
    }

    fn capture_with_ansi(level: LogLevel, ansi: bool, emit_logs: impl FnOnce()) -> String {
        let buffer = SharedBuffer::default();
        // Text tests use the default format so they also guard default output stability.
        let (subscriber, _) =
            build_subscriber(level, LogFormat::default(), None, buffer.clone(), ansi);
        tracing::dispatcher::with_default(&subscriber, emit_logs);
        buffer.read()
    }

    fn capture_json(level: LogLevel, emit_logs: impl FnOnce()) -> Vec<serde_json::Value> {
        let buffer = SharedBuffer::default();
        let (subscriber, _) = build_subscriber(level, LogFormat::Json, None, buffer.clone(), true);
        tracing::dispatcher::with_default(&subscriber, emit_logs);
        buffer
            .read()
            .lines()
            .map(|line| {
                serde_json::from_str(line)
                    .unwrap_or_else(|error| panic!("line is not JSON ({error}): {line}"))
            })
            .collect()
    }

    /// Emit runtime events inside Runewarp trace spans, with and without a third-party span.
    fn emit_inside_trace_spans() {
        let visitor = tracing::info_span!(
            target: crate::trace_export::TARGET,
            "visitor",
            runewarp.outcome = tracing::field::Empty
        );
        let _visitor = visitor.enter();
        tracing::info_span!(target: crate::trace_export::TARGET, parent: &visitor, "route")
            .in_scope(|| {
                relay_route("app.example.test", RelayRouteOutcome::Forwarded);
                relay_admission_saturated("visitor-global", 4_096, 4_096);
            });
        tracing::info_span!("dependency", peer = "kept").in_scope(|| {
            tracing::warn!("dependency event");
        });
        visitor.record(crate::trace_export::OUTCOME, "placed");
    }

    fn capture_format(
        format: LogFormat,
        traces: Option<&opentelemetry_sdk::trace::SdkTracerProvider>,
        emit_logs: impl FnOnce(),
    ) -> Vec<String> {
        let buffer = SharedBuffer::default();
        let (subscriber, _) =
            build_subscriber(LogLevel::Debug, format, traces, buffer.clone(), false);
        tracing::dispatcher::with_default(&subscriber, emit_logs);
        // Drop the timestamp so runs compare byte for byte.
        buffer
            .read()
            .lines()
            .map(|line| match format {
                LogFormat::Text => line.split_once(' ').expect("timestamp").1.to_owned(),
                LogFormat::Json => {
                    let mut value: serde_json::Value =
                        serde_json::from_str(line).expect("line is JSON");
                    value.as_object_mut().expect("object").remove("timestamp");
                    value.to_string()
                }
            })
            .collect()
    }

    #[test]
    fn unreachable_collector_logs_only_the_rate_limited_failure_line() {
        use crate::trace_export::{TARGET, TraceExportConfig, TraceRole};
        // The exporter thread and HTTP tasks log through the global subscriber, so this test
        // needs its own process.
        if !crate::trace_export::test_support::isolated(
            module_path!(),
            "unreachable_collector_logs_only_the_rate_limited_failure_line",
        ) {
            return;
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("address"));
        drop(listener);
        let config = TraceExportConfig::new(&endpoint, None).expect("config");
        let provider = crate::trace_export::otlp_provider(
            &config,
            TraceRole::Relay(crate::RelayRuntimeGeneration::generate()),
            runtime.handle().clone(),
        )
        .expect("provider");
        let buffer = SharedBuffer::default();
        let (subscriber, _) = build_subscriber(
            LogLevel::Trace,
            LogFormat::Text,
            Some(&provider),
            buffer.clone(),
            false,
        );
        tracing::dispatcher::set_global_default(subscriber).expect("global subscriber");

        for _ in 0..3 {
            tracing::info_span!(target: TARGET, "probe").in_scope(|| {});
            let _ = provider.force_flush();
        }
        crate::trace_export::shutdown(&provider);

        let output = buffer.read();
        let lines = output.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 1, "{output}");
        assert!(
            lines[0].contains("DEBUG relay trace export failed:")
                && lines[0].ends_with("suppressed=0"),
            "{output}"
        );
    }

    #[test]
    fn trace_export_leaves_text_log_lines_unchanged() {
        if !crate::trace_export::test_support::isolated(
            module_path!(),
            "trace_export_leaves_text_log_lines_unchanged",
        ) {
            return;
        }
        let plain = capture_format(LogFormat::Text, None, emit_inside_trace_spans);
        let captured = crate::trace_export::test_support::CapturedSpans::new(1.0);
        let traced = capture_format(
            LogFormat::Text,
            Some(captured.provider()),
            emit_inside_trace_spans,
        );

        assert_eq!(plain.len(), 3, "{plain:?}");
        assert_eq!(traced, plain, "text output changed with trace export");
        assert!(
            plain
                .iter()
                .all(|line| !line.contains("visitor:") && !line.contains("route:"))
        );
        let mut names = captured.names();
        names.sort_unstable();
        assert_eq!(names, ["route", "visitor"]);
        let text = plain;
        assert_eq!(
            text[0],
            "DEBUG relay route forwarded: public-hostname=app.example.test"
        );
        // Spans from other targets keep their place in log lines.
        assert_eq!(text[2], " WARN dependency{peer=\"kept\"}: dependency event");
    }

    #[test]
    fn json_lines_inside_trace_spans_carry_the_nearest_trace_span_ids() {
        if !crate::trace_export::test_support::isolated(
            module_path!(),
            "json_lines_inside_trace_spans_carry_the_nearest_trace_span_ids",
        ) {
            return;
        }
        let emit_logs = || {
            emit_inside_trace_spans();
            emit(EventLevel::Info, "relay outside spans");
        };
        let parse = |lines: Vec<String>| {
            lines
                .iter()
                .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("JSON"))
                .collect::<Vec<_>>()
        };
        let plain = parse(capture_format(LogFormat::Json, None, emit_logs));
        let captured = crate::trace_export::test_support::CapturedSpans::new(1.0);
        let traced = parse(capture_format(
            LogFormat::Json,
            Some(captured.provider()),
            emit_logs,
        ));

        assert_eq!(plain.len(), 4, "{plain:?}");
        for line in &plain {
            assert!(line.get("trace_id").is_none() && line.get("span_id").is_none());
        }
        let ids = |name: &str| {
            let context = captured.span(name).expect("span exported").span_context;
            (
                context.trace_id().to_string(),
                context.span_id().to_string(),
            )
        };
        let ids_of = |line: &serde_json::Value| {
            (
                line["trace_id"].as_str().expect("trace_id").to_owned(),
                line["span_id"].as_str().expect("span_id").to_owned(),
            )
        };
        // Both route lines carry the route span; the third-party span defers to its Runewarp
        // parent, and the line outside every span carries neither field.
        assert_eq!(ids_of(&traced[0]), ids("route"));
        assert_eq!(ids_of(&traced[1]), ids("route"));
        assert_eq!(ids_of(&traced[2]), ids("visitor"));
        assert!(traced[3].get("trace_id").is_none() && traced[3].get("span_id").is_none());
        // Apart from the two IDs, each line is the plain line.
        for (traced, plain) in traced.iter().zip(&plain) {
            let mut traced = traced.clone();
            let object = traced.as_object_mut().expect("object");
            object.remove("trace_id");
            object.remove("span_id");
            assert_eq!(&traced, plain);
        }
    }

    #[test]
    fn json_lines_inside_sampled_out_trace_spans_carry_no_ids() {
        if !crate::trace_export::test_support::isolated(
            module_path!(),
            "json_lines_inside_sampled_out_trace_spans_carry_no_ids",
        ) {
            return;
        }
        // A sampled-out span is never exported, so its IDs would link to no trace.
        let captured = crate::trace_export::test_support::CapturedSpans::new(0.0);
        let lines = capture_format(
            LogFormat::Json,
            Some(captured.provider()),
            emit_inside_trace_spans,
        );

        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(
            lines
                .iter()
                .all(|line| !line.contains("trace_id") && !line.contains("span_id")),
            "{lines:?}"
        );
        assert!(captured.finished().is_empty());
    }

    #[test]
    fn without_trace_export_runewarp_trace_spans_are_disabled() {
        let (subscriber, _) = build_subscriber(
            LogLevel::Trace,
            LogFormat::Text,
            None,
            SharedBuffer::default(),
            false,
        );
        // Ask the subscriber directly: callsite interest is cached process-wide across tests.
        let visitor = tracing::info_span!(target: crate::trace_export::TARGET, "visitor");
        let metadata = visitor
            .metadata()
            .expect("spans keep metadata when disabled");
        assert!(
            subscriber.register_callsite(metadata).is_never(),
            "no layer may enable trace spans without trace export"
        );
    }

    #[test]
    fn log_filter_caches_callsites_by_level_and_hides_trace_spans() {
        use tracing_subscriber::layer::Filter;
        let filter = super::LogFilter(super::level_filter(LogLevel::Info));
        let interest = |span: tracing::Span| {
            let metadata = span.metadata().expect("spans keep metadata when disabled");
            Filter::<tracing_subscriber::Registry>::callsite_enabled(&filter, metadata)
        };

        assert!(interest(tracing::info_span!("dependency")).is_always());
        assert!(interest(tracing::debug_span!("dependency")).is_never());
        assert!(
            interest(tracing::info_span!(
                target: crate::trace_export::TARGET,
                "visitor"
            ))
            .is_never()
        );
    }

    #[test]
    fn level_reload_takes_effect_for_cached_callsites() {
        // Reload rebuilds process-wide callsite interest; run alone so parallel tests can't race.
        if !crate::trace_export::test_support::isolated(
            module_path!(),
            "level_reload_takes_effect_for_cached_callsites",
        ) {
            return;
        }
        let buffer = SharedBuffer::default();
        let (subscriber, reload) =
            build_subscriber(LogLevel::Info, LogFormat::Text, None, buffer.clone(), false);
        tracing::dispatcher::with_default(&subscriber, || {
            let debug = || tracing::debug!("reload probe");
            debug();
            reload(LogLevel::Debug).expect("reload");
            debug();
            reload(LogLevel::Info).expect("reload");
            debug();
        });
        assert_eq!(buffer.read().matches("reload probe").count(), 1);
    }

    #[test]
    fn trace_export_runs_when_runtime_logs_are_off() {
        if !crate::trace_export::test_support::isolated(
            module_path!(),
            "trace_export_runs_when_runtime_logs_are_off",
        ) {
            return;
        }
        let captured = crate::trace_export::test_support::CapturedSpans::new(1.0);
        let buffer = SharedBuffer::default();
        let (subscriber, _) = build_subscriber(
            LogLevel::Off,
            LogFormat::Text,
            Some(captured.provider()),
            buffer.clone(),
            false,
        );
        tracing::dispatcher::with_default(&subscriber, emit_inside_trace_spans);

        assert_eq!(buffer.read(), "");
        assert_eq!(captured.finished().len(), 2);
    }

    #[test]
    fn default_text_format_keeps_the_exact_envelope() {
        let output = capture(LogLevel::Info, || {
            relay_admission_saturated("visitor-global", 4_096, 4_096);
            emit(EventLevel::Error, "relay failed");
        });
        let lines = output.lines().collect::<Vec<_>>();

        assert_eq!(lines.len(), 2);
        let (timestamp, rest) = lines[0].split_once(' ').expect("timestamp separator");
        assert!(OffsetDateTime::parse(timestamp, &Rfc3339).is_ok());
        assert_eq!(
            rest,
            " WARN relay admission saturated: scope=visitor-global active-work=4096 limit=4096"
        );
        let (_, rest) = lines[1].split_once(' ').expect("timestamp separator");
        assert_eq!(rest, "ERROR relay failed");
        assert!(output.ends_with('\n'));
    }

    #[test]
    fn json_format_writes_text_envelope_fields_as_one_object_per_line() {
        let lines = capture_json(LogLevel::Info, || {
            emit(EventLevel::Debug, "filtered detail");
            relay_admission_saturated("visitor-global", 4_096, 4_096);
            endpoint_route(
                "app.example.test",
                EndpointRouteOutcome::RejectedNoMatchingService,
            );
        });

        assert_eq!(lines.len(), 2);
        for line in &lines {
            let object = line.as_object().expect("each line is a JSON object");
            let mut keys = object.keys().map(String::as_str).collect::<Vec<_>>();
            keys.sort_unstable();
            assert_eq!(keys, ["level", "message", "timestamp"]);
            let timestamp = object["timestamp"].as_str().expect("timestamp string");
            assert!(OffsetDateTime::parse(timestamp, &Rfc3339).is_ok());
            assert!(timestamp.ends_with('Z'));
        }
        assert_eq!(lines[0]["level"], "WARN");
        assert_eq!(
            lines[0]["message"],
            "relay admission saturated: scope=visitor-global active-work=4096 limit=4096"
        );
        assert_eq!(lines[1]["level"], "WARN");
        assert_eq!(
            lines[1]["message"],
            "endpoint route unavailable: public-hostname=app.example.test reason=no-matching-service"
        );
    }

    #[test]
    fn json_format_flattens_structured_event_fields_and_never_emits_ansi() {
        let buffer = SharedBuffer::default();
        let (subscriber, _) =
            build_subscriber(LogLevel::Debug, LogFormat::Json, None, buffer.clone(), true);
        tracing::dispatcher::with_default(&subscriber, || {
            tracing::debug!(reason = "refused", code = 7_u64, "stream open failed");
        });
        let output = buffer.read();
        let line: serde_json::Value =
            serde_json::from_str(output.trim_end()).expect("line is JSON");

        assert!(!output.contains("\u{1b}["));
        assert_eq!(line["level"], "DEBUG");
        assert_eq!(line["message"], "stream open failed");
        assert_eq!(line["reason"], "refused");
        assert_eq!(line["code"], 7);
    }

    #[test]
    fn off_level_suppresses_runtime_events() {
        let output = capture(LogLevel::Off, || {
            emit(
                EventLevel::Info,
                "relay route app.example.test -> forwarded",
            );
            warning("endpoint", "tunnel connection lost");
        });

        assert!(output.is_empty());
    }

    #[test]
    fn admission_saturation_exposes_active_work_and_limit() {
        let output = capture(LogLevel::Info, || {
            relay_admission_saturated("visitor-global", 4_096, 4_096);
        });

        assert!(output.contains(
            "WARN relay admission saturated: scope=visitor-global active-work=4096 limit=4096"
        ));
    }

    #[test]
    fn info_level_filters_out_debug_routing_events_but_keeps_warn_routes() {
        let output = capture(LogLevel::Info, || {
            emit(EventLevel::Debug, "debug detail");
            endpoint_route(
                "app.example.test",
                EndpointRouteOutcome::Passthrough {
                    backend_address: "127.0.0.1:8443",
                },
            );
            endpoint_route(
                "api.example.test",
                EndpointRouteOutcome::RejectedNoMatchingService,
            );
            warning("endpoint", "tunnel connection lost");
        });

        assert!(!output.contains("debug detail"));
        assert!(!output.contains(
            "endpoint route passthrough: public-hostname=app.example.test backend-address=127.0.0.1:8443"
        ));
        assert!(output.contains(
            "WARN endpoint route unavailable: public-hostname=api.example.test reason=no-matching-service"
        ));
        assert!(output.contains("endpoint warning: tunnel connection lost"));
    }

    #[test]
    fn candidate_lifecycle_lines_are_concise() {
        let generation = crate::tunnel::RelayRuntimeGeneration::generate().to_string();
        let output = capture(LogLevel::Info, || {
            endpoint_tunnel_candidate_starting("a.example.test:443", &generation);
            endpoint_tunnel_candidate_rejected("a.example.test:443", &[], 2);
            endpoint_tunnel_candidate_failed(
                "a.example.test:443",
                &[],
                3,
                "failed to connect: connection refused",
            );
            endpoint_tunnel_candidate_joined(
                "a.example.test:443",
                Some("[2001:db8::1]:443".parse().unwrap()),
                &generation,
            );
            endpoint_tunnel_candidate_aborted("a.example.test:443", "hint-withdrawn");
            endpoint_tunnel_handed_over("a.example.test:443");
        });

        for line in [
            format!(
                "INFO endpoint tunnel candidate starting: relay-address=a.example.test:443 replacement-generation={generation}"
            ),
            "WARN endpoint tunnel candidate rejected: relay-address=a.example.test:443 reason=wrong-generation next-retry-delay=2s".to_owned(),
            "WARN endpoint tunnel candidate failed: relay-address=a.example.test:443 next-retry-delay=3s: failed to connect".to_owned(),
            format!(
                "INFO endpoint tunnel candidate joined: relay-address=a.example.test:443 resolved-address=[2001:db8::1]:443 relay-generation={generation}"
            ),
            "INFO endpoint tunnel candidate aborted: relay-address=a.example.test:443 reason=hint-withdrawn".to_owned(),
            "INFO endpoint tunnel handed over: relay-address=a.example.test:443".to_owned(),
        ] {
            assert!(output.contains(&line), "{line}\n{output}");
        }
        assert!(!output.contains("connection refused"));
    }

    #[test]
    fn relay_connection_fields_preserve_event_text_levels_and_debug_details() {
        use crate::relay_connection_log::{CONNECTION_LOG, ConnectionLogContext};
        let generation =
            crate::tunnel::RelayRuntimeGeneration::parse("01928f3e-7b6a-7c3d-8e4f-0123456789ab")
                .expect("canonical UUIDv7 literal");
        let context = ConnectionLogContext {
            generation,
            connection_id: 42,
        };
        let identity: EndpointIdentity =
            "rwid_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .parse()
                .unwrap();
        let events = || {
            CONNECTION_LOG.sync_scope(context, || {
                for outcome in [
                    RelayRouteOutcome::Forwarded,
                    RelayRouteOutcome::RejectedRelayHostname,
                    RelayRouteOutcome::RejectedUnauthorized,
                    RelayRouteOutcome::NoActiveTunnelConnection,
                    RelayRouteOutcome::AcmeChallenge,
                    RelayRouteOutcome::MissingAcmeTlsConfig,
                ] {
                    relay_route("app.example.test", outcome);
                }
                relay_route_rejected_client_hello(&ClientHelloError::InvalidTls);
                relay_tunnel_connection_accepted(&identity);
                relay_tunnel_connection_terminated(&identity, &ConnectionError::LocallyClosed);
                relay_tunnel_connection_unauthorized(&identity);
                relay_tunnel_connection_failed("handshake timed out");
                emit_relay_tunnel_connection_dropped(
                    &identity,
                    "aborted by peer: transport error: timed out",
                );
                super::relay_tunnel_stream_open_failed("session-stream-error", Some(256));
            })
        };
        let fields = format!("relay-generation={generation} connection-id=42");
        let info = capture(LogLevel::Info, events);
        for expected in [
            format!("INFO relay tunnel connection accepted: endpoint-identity={identity} {fields}"),
            format!("INFO relay tunnel connection closed: endpoint-identity={identity} {fields}"),
            format!(
                "WARN relay tunnel connection unauthorized: endpoint-identity={identity} {fields}"
            ),
            format!("WARN relay tunnel connection failed: handshake timed out {fields}"),
            format!(
                "WARN relay tunnel connection dropped: endpoint-identity={identity}: timed out {fields}"
            ),
            format!(
                "WARN relay route unavailable: public-hostname=app.example.test reason=no-active-tunnel-connection {fields}"
            ),
        ] {
            assert!(info.contains(&expected), "{expected}\n{info}");
        }
        assert!(!info.contains("relay route forwarded"));
        assert!(!info.contains("relay route rejected"));
        assert!(!info.contains("dropped detail"));
        assert!(!info.contains("stream open failed"));
        let debug = capture(LogLevel::Debug, events);
        for line in debug.lines() {
            assert!(
                line.contains(&fields),
                "every connection diagnostic is correlated: {line}"
            );
        }
        assert!(debug.contains(&format!(
            "DEBUG relay route forwarded: public-hostname=app.example.test {fields}"
        )));
        assert!(debug.contains(&format!(
            "DEBUG relay route rejected: public-hostname=app.example.test reason=non-acme-relay-hostname {fields}"
        )));
        assert!(debug.contains(&format!(
            "DEBUG relay route rejected: reason=non-tls-client-hello {fields}"
        )));
        assert!(debug.contains(&format!("DEBUG relay tunnel connection dropped detail: endpoint-identity={identity}: aborted by peer: transport error: timed out {fields}")));
        assert!(debug.contains(&format!("DEBUG relay Visitor stream open failed: {fields}")));
        assert!(debug.contains("reason=\"session-stream-error\""));
        assert!(debug.contains("code=256"));
    }

    #[test]
    fn debug_level_keeps_debug_routing_events() {
        let output = capture(LogLevel::Debug, || {
            emit(EventLevel::Debug, "debug detail");
            relay_route("app.example.test", RelayRouteOutcome::Forwarded);
        });

        assert!(output.contains("debug detail"));
        assert!(output.contains("relay route forwarded: public-hostname=app.example.test"));
    }

    #[test]
    fn managed_session_snapshot_logs_role_without_opaque_revision() {
        let output = capture(LogLevel::Info, || {
            managed_session_event(
                ManagedSessionRole::Endpoint,
                &ManagedSessionEvent::Snapshot {
                    revision: "control-supplied-secret".to_owned(),
                },
            );
        });

        assert!(output.contains("INFO managed session snapshot received: role=endpoint"));
        assert!(!output.contains("control-supplied-secret"));
        assert!(!output.contains("revision="));
    }

    #[test]
    fn debug_level_emits_client_hello_reject_reasons() {
        let output = capture(LogLevel::Debug, || {
            relay_route_rejected_client_hello(&ClientHelloError::InvalidTls);
            relay_route_rejected_client_hello(&ClientHelloError::MissingSni);
        });

        assert!(output.contains("DEBUG relay route rejected: reason=non-tls-client-hello"));
        assert!(output.contains("DEBUG relay route rejected: reason=missing-sni-client-hello"));
    }

    #[test]
    fn warn_level_keeps_endpoint_routing_availability_failures() {
        let output = capture(LogLevel::Warn, || {
            endpoint_route(
                "app.example.test",
                EndpointRouteOutcome::BackendConnectFailed {
                    backend_address: "127.0.0.1:8443",
                },
            );
            endpoint_route(
                "app.example.test",
                EndpointRouteOutcome::BackendWriteFailed {
                    backend_address: "127.0.0.1:8443",
                },
            );
            endpoint_route("app.example.test", EndpointRouteOutcome::MissingTlsConfig);
        });

        assert!(output.contains(
            "WARN endpoint route unavailable: public-hostname=app.example.test backend-address=127.0.0.1:8443 reason=backend-connect-failed"
        ));
        assert!(output.contains(
            "WARN endpoint route unavailable: public-hostname=app.example.test backend-address=127.0.0.1:8443 reason=backend-write-failed"
        ));
        assert!(output.contains(
            "WARN endpoint route unavailable: public-hostname=app.example.test reason=tls-config-missing"
        ));
    }

    #[test]
    fn formatter_includes_fixed_width_utc_rfc3339_timestamp_level_and_message() {
        let output = capture(LogLevel::Warn, || {
            endpoint_route(
                "app.example.test",
                EndpointRouteOutcome::RejectedNoMatchingService,
            );
        });
        let line = output
            .lines()
            .next()
            .expect("expected a formatted log line");
        let parts = line.split_whitespace().collect::<Vec<_>>();

        assert!(OffsetDateTime::parse(parts[0], &Rfc3339).is_ok());
        assert!(parts[0].ends_with('Z'));
        let (_, time_and_zone) = parts[0]
            .split_once('T')
            .expect("timestamp should separate date and time");
        let (time_part, _) = time_and_zone
            .split_once('Z')
            .expect("timestamp should end with Z");
        let (_, fractional) = time_part
            .split_once('.')
            .expect("timestamp should include fractional seconds");
        assert_eq!(fractional.len(), 6);
        assert_eq!(parts[1], "WARN");
        assert_eq!(
            parts[2..].join(" "),
            "endpoint route unavailable: public-hostname=app.example.test reason=no-matching-service"
        );
    }

    #[test]
    fn formatter_disables_ansi_when_not_requested() {
        let output = capture_with_ansi(LogLevel::Warn, false, || {
            emit(
                EventLevel::Warn,
                "endpoint route: public-hostname=app.example.test",
            );
        });

        assert!(!output.contains("\u{1b}["));
    }

    #[test]
    fn formatter_can_enable_ansi_when_requested() {
        let output = capture_with_ansi(LogLevel::Warn, true, || {
            emit(
                EventLevel::Warn,
                "endpoint route: public-hostname=app.example.test",
            );
        });

        assert!(output.contains("\u{1b}["));
    }

    #[test]
    fn install_is_safe_to_repeat_for_current_process_model() {
        let _guard = INSTALL_LOCK.lock().expect("install mutex poisoned");

        let first = install(LogLevel::Info, LogFormat::Text).expect("first install should succeed");
        assert!(matches!(
            first,
            InstallOutcome::Installed | InstallOutcome::Updated
        ));
        assert_eq!(installed_level(), Some(LogLevel::Info));

        let second =
            install(LogLevel::Debug, LogFormat::Text).expect("second install should succeed");
        assert_eq!(second, InstallOutcome::Updated);
        assert_eq!(installed_level(), Some(LogLevel::Debug));
    }

    #[test]
    fn endpoint_tunnel_lifecycle_logs_use_shared_field_style_and_report_tried_and_winning_addresses()
     {
        let configured_relay_addr = "tunnel.example.test:443";
        let ipv6_relay_addr: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let resolved_relay_addr: SocketAddr = "203.0.113.10:443".parse().unwrap();
        let output = capture(LogLevel::Info, || {
            endpoint_tunnel_connecting(
                EndpointTunnelPhase::Establishing,
                EndpointTunnelAttemptKind::Initial,
                configured_relay_addr,
                &[resolved_relay_addr],
            );
            endpoint_tunnel_connect_failed(
                EndpointTunnelPhase::Establishing,
                EndpointTunnelAttemptKind::Initial,
                configured_relay_addr,
                &[ipv6_relay_addr, resolved_relay_addr],
                5,
                "DNS timeout",
            );
            endpoint_tunnel_connecting(
                EndpointTunnelPhase::Reconnecting,
                EndpointTunnelAttemptKind::Retry,
                configured_relay_addr,
                &[resolved_relay_addr],
            );
            endpoint_tunnel_connected(
                EndpointTunnelPhase::Reconnecting,
                configured_relay_addr,
                resolved_relay_addr,
            );
            endpoint_tunnel_retiring(configured_relay_addr);
            endpoint_tunnel_retiring_closed(configured_relay_addr);
            endpoint_ready(configured_relay_addr);
            endpoint_tunnel_closed(configured_relay_addr, resolved_relay_addr, 5);
            endpoint_tunnel_disconnected(
                configured_relay_addr,
                resolved_relay_addr,
                5,
                "connection reset by peer",
            );
            endpoint_trust_store_warning(2);
        });

        assert!(output.contains(
            "INFO endpoint tunnel connection connecting: relay-address=tunnel.example.test:443 resolved-address=203.0.113.10:443"
        ));
        assert!(output.contains(
            "ERROR endpoint tunnel connection failed: relay-address=tunnel.example.test:443 tried-addresses=[2001:db8::1]:443,203.0.113.10:443 retry=initial next-retry-delay=5s: DNS timeout"
        ));
        assert!(output.contains(
            "INFO endpoint tunnel connection retrying: relay-address=tunnel.example.test:443 resolved-address=203.0.113.10:443 retry=retry"
        ));
        assert!(output.contains(
            "INFO endpoint tunnel connection connected: relay-address=tunnel.example.test:443 resolved-address=203.0.113.10:443"
        ));
        assert!(output.contains(
            "INFO endpoint tunnel connection retiring: relay-address=tunnel.example.test:443"
        ));
        assert!(output.contains(
            "INFO endpoint tunnel connection closed: relay-address=tunnel.example.test:443 reason=worker-budget"
        ));
        assert!(output.contains("INFO endpoint ready: relay-address=tunnel.example.test:443"));
        assert!(output.contains(
            "INFO endpoint tunnel connection closed: relay-address=tunnel.example.test:443 next-retry-delay=5s"
        ));
        assert!(output.contains(
            "WARN endpoint tunnel connection dropped: relay-address=tunnel.example.test:443 next-retry-delay=5s: connection reset by peer"
        ));
        assert!(!output.contains(
            "INFO endpoint tunnel connection closed: relay-address=tunnel.example.test:443 resolved-address="
        ));
        assert!(!output.contains(
            "WARN endpoint tunnel connection dropped: relay-address=tunnel.example.test:443 resolved-address="
        ));
        assert!(output.contains(
            "WARN 2 system trust-store certificate(s) could not be loaded; continuing with the successfully loaded trust anchors"
        ));
    }

    #[test]
    fn relay_listener_ready_logs_render_distinct_lines() {
        let output = capture(LogLevel::Info, || {
            relay_visitor_listener_ready("127.0.0.1:443".parse().unwrap());
            relay_tunnel_listener_ready("127.0.0.1:443".parse().unwrap());
        });

        assert!(output.contains("INFO relay visitor listener ready: bind-address=127.0.0.1:443"));
        assert!(output.contains("INFO relay tunnel listener ready: bind-address=127.0.0.1:443"));
    }

    #[test]
    fn orderly_shutdown_and_readiness_logs_render_explicit_runtime_lines() {
        let output = capture(LogLevel::Info, || {
            relay_readiness_listener_enabled("127.0.0.1:9000".parse().unwrap());
            relay_readiness_gained("127.0.0.1:9000".parse().unwrap());
            relay_orderly_shutdown_started(ShutdownMode::Graceful, Duration::from_secs(60));
            relay_orderly_shutdown_escalated();
            relay_readiness_lost("127.0.0.1:9000".parse().unwrap());
            relay_graceful_shutdown_deadline_expired(2);
            relay_orderly_shutdown_closing_tunnel_connections(ShutdownMode::Fast, 2);
            endpoint_graceful_shutdown_started();
            endpoint_graceful_shutdown_closing_tunnel_connection();
        });

        assert!(output.contains(
            "INFO relay readiness listener enabled: bind-address=127.0.0.1:9000 kind=tcp-probe-only"
        ));
        assert!(output.contains("INFO relay readiness gained: bind-address=127.0.0.1:9000"));
        assert!(output.contains(
            "INFO relay orderly shutdown started: mode=graceful effective-graceful-duration=60s"
        ));
        assert!(output.contains("WARN relay orderly shutdown escalated: mode=fast"));
        assert!(output.contains("INFO relay readiness lost: bind-address=127.0.0.1:9000"));
        assert!(output.contains(
            "WARN relay graceful shutdown deadline expired: active-tunnel-connections=2"
        ));
        assert!(output.contains(
            "INFO relay orderly shutdown closing tunnel connections: mode=fast active-tunnel-connections=2"
        ));
        assert!(output.contains("INFO endpoint instance graceful shutdown started"));
        assert!(
            output.contains("INFO endpoint instance graceful shutdown closing tunnel connection")
        );
    }

    #[test]
    fn acme_lifecycle_logs_use_role_specific_wording_and_levels() {
        let output = capture(LogLevel::Debug, || {
            acme(
                AcmeRole::Relay {
                    relay_hostname: "tunnel.example.test",
                },
                AcmeEvent::CachedCertificateReady {
                    remaining_validity: "89d",
                    renewal_due: false,
                },
            );
            acme(
                AcmeRole::Endpoint {
                    public_hostname: "app.example.test",
                },
                AcmeEvent::FirstIssuanceStarting {
                    reason: "no-ready-cached-certificate",
                },
            );
            acme(
                AcmeRole::Endpoint {
                    public_hostname: "api.example.test",
                },
                AcmeEvent::RenewalStarting {
                    reason: "expired-cached-certificate",
                },
            );
            acme(
                AcmeRole::Endpoint {
                    public_hostname: "app.example.test",
                },
                AcmeEvent::RecoverableFailure {
                    error: "order: authorization for app.example.test failed too many times",
                },
            );
            acme(
                AcmeRole::Relay {
                    relay_hostname: "tunnel.example.test",
                },
                AcmeEvent::ManagerStopped,
            );
            acme(
                AcmeRole::Relay {
                    relay_hostname: "tunnel.example.test",
                },
                AcmeEvent::NonStandardVisitorBind {
                    bind_address: "127.0.0.1:8443".parse().unwrap(),
                },
            );
            acme(
                AcmeRole::Endpoint {
                    public_hostname: "app.example.test",
                },
                AcmeEvent::ChallengeHandled,
            );
        });

        assert!(output.contains(
            "INFO relay acme cached certificate ready: relay-hostname=tunnel.example.test remaining-validity=89d renewal=not-due"
        ));
        assert!(output.contains(
            "INFO endpoint acme first issuance starting: public-hostname=app.example.test reason=no-ready-cached-certificate"
        ));
        assert!(output.contains(
            "INFO endpoint acme renewal starting: public-hostname=api.example.test reason=expired-cached-certificate"
        ));
        assert!(output.contains(
            "WARN endpoint acme failed: public-hostname=app.example.test: order: authorization for app.example.test failed too many times"
        ));
        assert!(output.contains(
            "ERROR relay acme stopped: relay-hostname=tunnel.example.test: automatic certificate management stopped unexpectedly"
        ));
        assert!(output.contains(
            "WARN relay acme challenge reachability: bind-address=127.0.0.1:8443: TLS-ALPN-01 still requires public TCP 443 reachability; non-443 internal binds can still work behind NAT or container port mapping"
        ));
        assert!(
            output.contains(
                "DEBUG endpoint acme challenge handled: public-hostname=app.example.test"
            )
        );
    }

    #[test]
    fn endpoint_tunnel_failure_logs_drop_nested_error_detail() {
        let configured_relay_addr = "tunnel.example.test:443";
        let resolved_relay_addr: SocketAddr = "203.0.113.10:443".parse().unwrap();
        let output = capture(LogLevel::Info, || {
            endpoint_tunnel_resolution_failed(
                EndpointTunnelPhase::Establishing,
                EndpointTunnelAttemptKind::Initial,
                configured_relay_addr,
                5,
                "failed to resolve the Relay hostname: failed to lookup address information: nodename nor servname provided, or not known",
            );
            endpoint_tunnel_connect_failed(
                EndpointTunnelPhase::Establishing,
                EndpointTunnelAttemptKind::Initial,
                configured_relay_addr,
                &[resolved_relay_addr],
                5,
                "QUIC handshake failed: timed out",
            );
            endpoint_tunnel_resolution_failed(
                EndpointTunnelPhase::Reconnecting,
                EndpointTunnelAttemptKind::Retry,
                configured_relay_addr,
                5,
                "failed to resolve the Relay hostname: temporary failure in name resolution",
            );
        });

        assert!(output.contains(
            "ERROR endpoint tunnel resolution failed: relay-address=tunnel.example.test:443 retry=initial next-retry-delay=5s: failed to resolve the Relay hostname"
        ));
        assert!(output.contains(
            "ERROR endpoint tunnel connection failed: relay-address=tunnel.example.test:443 tried-addresses=203.0.113.10:443 retry=initial next-retry-delay=5s: QUIC handshake failed"
        ));
        assert!(output.contains(
            "WARN endpoint tunnel resolution failed: relay-address=tunnel.example.test:443 retry=retry next-retry-delay=5s: failed to resolve the Relay hostname"
        ));
        assert!(!output.contains("after waiting 5s"));
        assert!(!output.contains("timed out"));
        assert!(!output.contains("failed to lookup address information"));
    }

    #[test]
    fn debug_level_keeps_full_endpoint_tunnel_failure_detail_on_separate_lines() {
        let configured_relay_addr = "tunnel.example.test:443";
        let resolved_relay_addr: SocketAddr = "203.0.113.10:443".parse().unwrap();
        let output = capture(LogLevel::Debug, || {
            endpoint_tunnel_resolution_failed(
                EndpointTunnelPhase::Establishing,
                EndpointTunnelAttemptKind::Initial,
                configured_relay_addr,
                5,
                "failed to resolve the Relay hostname: failed to lookup address information: nodename nor servname provided, or not known",
            );
            endpoint_tunnel_connect_failed(
                EndpointTunnelPhase::Establishing,
                EndpointTunnelAttemptKind::Initial,
                configured_relay_addr,
                &[resolved_relay_addr],
                5,
                "QUIC handshake failed: timed out",
            );
        });

        assert!(output.contains(
            "ERROR endpoint tunnel resolution failed: relay-address=tunnel.example.test:443 retry=initial next-retry-delay=5s: failed to resolve the Relay hostname"
        ));
        assert!(output.contains(
            "DEBUG endpoint tunnel resolution failed detail: relay-address=tunnel.example.test:443 retry=initial: failed to resolve the Relay hostname: failed to lookup address information: nodename nor servname provided, or not known"
        ));
        assert!(output.contains(
            "ERROR endpoint tunnel connection failed: relay-address=tunnel.example.test:443 tried-addresses=203.0.113.10:443 retry=initial next-retry-delay=5s: QUIC handshake failed"
        ));
        assert!(output.contains(
            "DEBUG endpoint tunnel connection failed detail: relay-address=tunnel.example.test:443 tried-addresses=203.0.113.10:443 retry=initial: QUIC handshake failed: timed out"
        ));
    }

    #[test]
    fn live_tunnel_failure_logs_keep_short_causes_and_debug_detail() {
        let configured_relay_addr = "tunnel.example.test:443";
        let resolved_relay_addr: SocketAddr = "203.0.113.10:443".parse().unwrap();
        let endpoint_identity = EndpointIdentity::from_str(
            "rwid_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();
        let remote_addr: SocketAddr = "203.0.113.11:443".parse().unwrap();

        let info_output = capture(LogLevel::Info, || {
            endpoint_tunnel_disconnected(
                configured_relay_addr,
                resolved_relay_addr,
                5,
                "closed by peer: transport error: timed out",
            );
            emit_relay_tunnel_connection_dropped(
                &endpoint_identity,
                "aborted by peer: transport error: peer sent malformed frame",
            );
        });

        assert!(info_output.contains(
            "WARN endpoint tunnel connection dropped: relay-address=tunnel.example.test:443 next-retry-delay=5s: timed out"
        ));
        assert!(info_output.contains(format!(
            "WARN relay tunnel connection dropped: endpoint-identity={endpoint_identity}: peer sent malformed frame"
        ).as_str()));
        assert!(!info_output.contains("closed by peer: transport error: timed out"));
        assert!(
            !info_output.contains("aborted by peer: transport error: peer sent malformed frame")
        );

        let debug_output = capture(LogLevel::Debug, || {
            endpoint_tunnel_disconnected(
                configured_relay_addr,
                resolved_relay_addr,
                5,
                "closed by peer: transport error: timed out",
            );
            emit_relay_tunnel_connection_dropped(
                &endpoint_identity,
                "aborted by peer: transport error: peer sent malformed frame",
            );
        });

        assert!(debug_output.contains(
            "DEBUG endpoint tunnel connection dropped detail: relay-address=tunnel.example.test:443: closed by peer: transport error: timed out"
        ));
        assert!(debug_output.contains(format!(
            "DEBUG relay tunnel connection dropped detail: endpoint-identity={endpoint_identity}: aborted by peer: transport error: peer sent malformed frame"
        ).as_str()));
        assert!(!debug_output.contains(remote_addr.to_string().as_str()));
    }

    #[test]
    fn relay_tunnel_lifecycle_logs_keep_remote_addresses_out_of_info_and_warn_lines() {
        let endpoint_identity = EndpointIdentity::from_str(
            "rwid_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();
        let first_remote_addr: SocketAddr = "203.0.113.10:443".parse().unwrap();
        let output = capture(LogLevel::Info, || {
            relay_tunnel_connection_accepted(&endpoint_identity);
            relay_tunnel_connection_terminated(&endpoint_identity, &ConnectionError::TimedOut);
            relay_tunnel_connection_failed("handshake timed out");
        });

        assert!(
            output.contains(
                format!(
                    "INFO relay tunnel connection accepted: endpoint-identity={endpoint_identity}"
                )
                .as_str()
            )
        );
        assert!(output.contains(format!(
            "WARN relay tunnel connection dropped: endpoint-identity={endpoint_identity}: timed out"
        ).as_str()));
        assert!(output.contains("WARN relay tunnel connection failed: handshake timed out"));
        assert!(!output.contains(first_remote_addr.to_string().as_str()));
    }

    #[test]
    fn unauthorized_tunnel_diagnostics_stay_concise_at_warn_and_keep_debug_detail() {
        let configured_relay_addr = "tunnel.example.test:443";
        let endpoint_identity = EndpointIdentity::from_str(
            "rwid_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();

        let info_output = capture(LogLevel::Info, || {
            endpoint_tunnel_unauthorized(
                EndpointTunnelAttemptKind::Initial,
                configured_relay_addr,
                &[],
                1,
                "QUIC handshake failed: peer doesn't support any known protocol",
            );
            relay_tunnel_connection_unauthorized(&endpoint_identity);
        });

        assert!(info_output.contains(
            "WARN endpoint tunnel connection unauthorized: relay-address=tunnel.example.test:443 retry=initial next-retry-delay=1s"
        ));
        assert!(
            info_output.contains(
                format!(
                    "WARN relay tunnel connection unauthorized: endpoint-identity={endpoint_identity}"
                )
                .as_str()
            )
        );
        assert!(!info_output.contains("peer doesn't support any known protocol"));

        let debug_output = capture(LogLevel::Debug, || {
            endpoint_tunnel_unauthorized(
                EndpointTunnelAttemptKind::Initial,
                configured_relay_addr,
                &[],
                1,
                "QUIC handshake failed: invalid peer certificate: ApplicationVerificationFailure",
            );
        });

        assert!(debug_output.contains(
            "DEBUG endpoint tunnel connection unauthorized detail: relay-address=tunnel.example.test:443 retry=initial next-retry-delay=1s: QUIC handshake failed: invalid peer certificate: ApplicationVerificationFailure"
        ));
    }

    #[test]
    fn error_chain_appends_sources_the_message_does_not_already_show() {
        #[derive(Debug)]
        struct Wrapped {
            message: &'static str,
            source: Option<Box<dyn std::error::Error + 'static>>,
        }
        impl std::fmt::Display for Wrapped {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str(self.message)
            }
        }
        impl std::error::Error for Wrapped {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                self.source.as_deref()
            }
        }
        let error = Wrapped {
            message: "certificate storage unavailable",
            source: Some(Box::new(Wrapped {
                message: "committed: permission denied",
                source: Some(Box::new(io::Error::from(io::ErrorKind::PermissionDenied))),
            })),
        };

        assert_eq!(
            super::error_chain(&error),
            "certificate storage unavailable: committed: permission denied"
        );
    }

    #[test]
    fn route_emitters_deliver_events_to_event_only_subscribers() {
        use std::sync::{Arc, Mutex};
        use tracing_subscriber::layer::SubscriberExt as _;

        struct EventOnlyCapture(Arc<Mutex<Vec<String>>>);
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for EventOnlyCapture {
            fn enabled(
                &self,
                meta: &tracing::Metadata<'_>,
                _ctx: tracing_subscriber::layer::Context<'_, S>,
            ) -> bool {
                meta.is_event() && meta.fields().field("message").is_some()
            }

            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _ctx: tracing_subscriber::layer::Context<'_, S>,
            ) {
                struct Visitor(String);
                impl tracing::field::Visit for Visitor {
                    fn record_debug(
                        &mut self,
                        field: &tracing::field::Field,
                        value: &dyn std::fmt::Debug,
                    ) {
                        if field.name() == "message" {
                            self.0 = format!("{value:?}");
                        }
                    }
                }
                let mut visitor = Visitor(String::new());
                event.record(&mut visitor);
                self.0.lock().unwrap().push(visitor.0);
            }
        }

        let captured = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::registry().with(EventOnlyCapture(captured.clone()));
        tracing::subscriber::with_default(subscriber, || {
            relay_route("app.example.test", RelayRouteOutcome::Forwarded);
            endpoint_route(
                "app.example.test",
                EndpointRouteOutcome::Passthrough {
                    backend_address: "127.0.0.1:8443",
                },
            );
        });

        let lines = captured.lock().unwrap();
        assert_eq!(lines.len(), 2, "captured lines: {lines:?}");
        assert!(lines[0].contains("relay route forwarded"));
        assert!(lines[1].contains("endpoint route passthrough"));
    }

    #[test]
    fn config_override_lines_name_keys_and_variables_but_never_values() {
        let report = crate::ConfigOverrideReport {
            replaced_file_lists: vec![crate::config::ReplacedList {
                key: "relays",
                source: "RUNEWARP_RELAYS".to_owned(),
            }],
            environment_keys: vec![
                crate::config::EnvironmentKey {
                    key: "relays",
                    variable: "RUNEWARP_RELAYS".to_owned(),
                    shadows_file: true,
                },
                crate::config::EnvironmentKey {
                    key: "log-level",
                    variable: "RUNEWARP_LOG_LEVEL".to_owned(),
                    shadows_file: false,
                },
            ],
            unknown_environment: vec![crate::config::UnknownVariable {
                name: "RUNEWARP_RELAY".to_owned(),
                suggestion: Some("RUNEWARP_RELAYS".to_owned()),
            }],
            created_identity_key: Some(crate::config::CreatedIdentityKey {
                path: std::path::PathBuf::from("/data/identity.key"),
                identity: "rwid_00".to_owned(),
            }),
        };

        let lines = super::config_override_lines(crate::ConfigRole::Endpoint, &report)
            .into_iter()
            .map(|(_, line)| line)
            .collect::<Vec<_>>();

        assert_eq!(
            lines,
            vec![
                "endpoint identity key created at /data/identity.key: rwid_00",
                "endpoint config: from environment: relays (RUNEWARP_RELAYS), log-level (RUNEWARP_LOG_LEVEL); overriding config file keys: relays",
                "endpoint config: RUNEWARP_RELAYS replaces the config file's relays list",
                "endpoint config warning: ignoring unknown environment variable RUNEWARP_RELAY; did you mean RUNEWARP_RELAYS?",
            ]
        );
    }
}
