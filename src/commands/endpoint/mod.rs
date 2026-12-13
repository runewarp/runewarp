use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use runewarp::{
    ConfigEnvironment, ConfigReloadRequests, ConfigRole, EndpointConfigSource, EndpointRuntime,
    EndpointRuntimeArgs,
};

use crate::cli;
use crate::commands::CommandResult;
use crate::config_hints::wrap_endpoint_config_resolution_error;
use crate::error_handling::{LoggedRuntimeError, logged_runtime_failure};

pub(crate) mod identity;

pub(crate) async fn run(config: Option<PathBuf>, command: cli::RunArgs) -> CommandResult {
    // Install the SIGHUP handler before the Endpoint dials, so a reload never kills it.
    let (reload_trigger, reload_requests) = runewarp::config_reload_channel();
    #[cfg(unix)]
    runewarp::forward_sighup(reload_trigger)?;
    #[cfg(not(unix))]
    drop(reload_trigger);
    let runtime = EndpointRuntimeArgs {
        flags: command.keys.values,
        services: command.services,
        forwards: command.forwards,
        peers: command.peers,
        call: None,
        environment: ConfigEnvironment::from_process(ConfigRole::Endpoint)?,
    };
    let source = EndpointConfigSource::from_cli(config, runtime)
        .map_err(wrap_endpoint_config_resolution_error)?;
    let config = source
        .resolve()
        .map_err(wrap_endpoint_config_resolution_error)?;
    runewarp::runtime_log::install_with_trace_export(
        config.log_level,
        config.log_format,
        config.trace_export.as_ref(),
        runewarp::TraceRole::Endpoint,
    )?;
    runewarp::runtime_log::config_overrides(ConfigRole::Endpoint, &config.overrides);
    runewarp::runtime_log::endpoint_services(&config);
    let result = serve(config, source, reload_requests).await;
    runewarp::runtime_log::shutdown_trace_export().await;
    result
}

async fn serve(
    config: runewarp::EndpointConfig,
    source: EndpointConfigSource,
    reload_requests: ConfigReloadRequests,
) -> CommandResult {
    // Like the Relay, only a first Ctrl-C or SIGQUIT arms graceful-to-fast escalation.
    let escalates = std::sync::atomic::AtomicBool::new(false);
    EndpointRuntime::prepare(&config, wildcard(0))
        .await
        .map_err(|error| logged_runtime_failure(Box::new(error)))?
        .with_config_reloads(reload_requests, source)
        .run_with_escalation(
            async {
                let signal = super::wait_for_initial_shutdown_signal().await?;
                escalates.store(
                    super::should_escalate_to_fast(signal),
                    std::sync::atomic::Ordering::SeqCst,
                );
                Ok::<runewarp::ShutdownMode, std::io::Error>(
                    super::shutdown_mode_for_first_signal(signal),
                )
            },
            async {
                if !escalates.load(std::sync::atomic::Ordering::SeqCst) {
                    return std::future::pending().await;
                }
                loop {
                    match super::wait_for_fast_shutdown_signal().await {
                        Ok(signal) if super::should_escalate_to_fast(signal) => return,
                        Ok(_) => {}
                        Err(error) => {
                            runewarp::runtime_log::warning(
                                "endpoint",
                                &format!(
                                    "fast shutdown escalation signal handling unavailable; continuing graceful shutdown: {error}"
                                ),
                            );
                            return std::future::pending().await;
                        }
                    }
                }
            },
        )
        .await
        .map_err(logged_runtime_failure)
}

/// `runewarp connect PEER/SERVICE`: stdout carries the connection alone, so logs go to stderr.
pub(crate) async fn connect(config: Option<PathBuf>, command: cli::ConnectArgs) -> CommandResult {
    let interrupted = super::call_interrupted()?;
    let runtime = EndpointRuntimeArgs {
        flags: command.keys.values,
        peers: command.peers,
        call: Some(command.target),
        environment: ConfigEnvironment::from_process(ConfigRole::Endpoint)?,
        ..EndpointRuntimeArgs::default()
    };
    let source = EndpointConfigSource::from_cli(config, runtime)
        .map_err(wrap_endpoint_config_resolution_error)?;
    let config = source
        .resolve()
        .map_err(wrap_endpoint_config_resolution_error)?;
    runewarp::runtime_log::install_with_trace_export(
        config.log_level,
        config.log_format,
        config.trace_export.as_ref(),
        runewarp::TraceRole::Endpoint,
    )?;
    runewarp::runtime_log::config_overrides(ConfigRole::Endpoint, &config.overrides);
    let result = runewarp::run_connect(&config, interrupted).await;
    runewarp::runtime_log::shutdown_trace_export().await;
    result.map_err(|error| match error {
        // Expected, as when ssh ends its ProxyCommand, so it is no error to report.
        runewarp::ConnectError::Interrupted => {
            runewarp::runtime_log::emit(
                runewarp::runtime_log::EventLevel::Info,
                &error.to_string(),
            );
            Box::new(LoggedRuntimeError).into()
        }
        error => logged_runtime_failure(Box::new(error)),
    })
}

fn wildcard(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))
}
