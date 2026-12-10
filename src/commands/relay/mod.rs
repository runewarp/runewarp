use std::path::PathBuf;

use runewarp::{
    ConfigEnvironment, ConfigRole, RelayConfigSource, RelayRuntime, RelayRuntimeArgs, ShutdownMode,
};

use crate::cli;
use crate::commands::CommandResult;
use crate::config_hints::wrap_relay_config_resolution_error;
use crate::error_handling::logged_runtime_failure;

mod cert;

pub(crate) async fn run(config: Option<PathBuf>, command: cli::RelayArgs) -> CommandResult {
    let environment = ConfigEnvironment::from_process(ConfigRole::Relay)?;
    if let Some(cli::RelaySubcommand::Cert(cert_command)) = command.command {
        let mut given = command.keys.given();
        if !command.tunnels.is_empty() {
            given.insert(0, "--tunnel".to_owned());
        }
        if let Some(flag) = given.first() {
            return Err(format!(
                "{flag} is only supported for `runewarp relay`, not `runewarp relay cert`; \
                 `runewarp relay cert` takes its own --hostname, --cert-file and --key-file after `cert`"
            )
            .into());
        }
        return cert::run(config, cert_command, &environment);
    }
    // Install the SIGHUP handler before readiness can open, so a reload never kills the Relay.
    let (reload_trigger, reload_requests) = runewarp::config_reload_channel();
    #[cfg(unix)]
    runewarp::forward_sighup(reload_trigger)?;
    #[cfg(not(unix))]
    drop(reload_trigger);
    let runtime = RelayRuntimeArgs {
        flags: command.keys.values,
        tunnels: command.tunnels,
        environment,
    };

    let source =
        RelayConfigSource::from_cli(config, runtime).map_err(wrap_relay_config_resolution_error)?;
    let config = source
        .resolve()
        .map_err(wrap_relay_config_resolution_error)?;
    // Mint the generation first so every exported span carries it.
    let generation = runewarp::RelayRuntimeGeneration::generate();
    runewarp::runtime_log::install_with_trace_export(
        config.log_level,
        config.log_format,
        config.trace_export.as_ref(),
        runewarp::TraceRole::Relay(generation),
    )?;
    runewarp::runtime_log::config_overrides(ConfigRole::Relay, &config.overrides);
    let result = serve(config, source, reload_requests, generation).await;
    runewarp::runtime_log::shutdown_trace_export().await;
    result
}

async fn serve(
    config: runewarp::RelayConfig,
    source: RelayConfigSource,
    reload_requests: runewarp::ConfigReloadRequests,
    generation: runewarp::RelayRuntimeGeneration,
) -> CommandResult {
    let relay = match RelayRuntime::prepare_configured(&config, generation).await {
        Ok(relay) => relay,
        Err(error) => return Err(logged_runtime_failure(error)),
    };
    let shutdown = relay.shutdown();
    let shutdown_signal = shutdown.clone();
    tokio::spawn(async move {
        let first_signal = match super::wait_for_initial_shutdown_signal().await {
            Ok(signal) => signal,
            Err(error) => {
                runewarp::runtime_log::emit(
                    runewarp::runtime_log::EventLevel::Error,
                    &format!(
                        "relay shutdown signal handling unavailable; forcing fast shutdown: {error}"
                    ),
                );
                let _ = shutdown_signal.begin_fast();
                return;
            }
        };
        let mode = super::shutdown_mode_for_first_signal(first_signal);
        let effective_graceful_duration = match mode {
            ShutdownMode::Graceful => config.graceful_shutdown_duration,
            ShutdownMode::Fast => std::time::Duration::ZERO,
        };
        runewarp::runtime_log::relay_orderly_shutdown_started(mode, effective_graceful_duration);
        match mode {
            ShutdownMode::Graceful => {
                let _ = shutdown_signal.begin_graceful();
                if super::should_escalate_to_fast(first_signal) {
                    match super::wait_for_fast_shutdown_signal().await {
                        Ok(signal) => {
                            if super::should_escalate_to_fast(signal)
                                && shutdown_signal.begin_fast()
                                    == runewarp::ShutdownTransition::EscalatedToFast
                            {
                                runewarp::runtime_log::relay_orderly_shutdown_escalated();
                            }
                        }
                        Err(error) => {
                            runewarp::runtime_log::warning(
                                "relay",
                                &format!(
                                    "fast shutdown escalation signal handling unavailable; continuing graceful shutdown: {error}"
                                ),
                            );
                        }
                    }
                }
            }
            ShutdownMode::Fast => {
                let _ = shutdown_signal.begin_fast();
            }
        }
    });
    let relay_result = relay
        .run_with_reloads(reload_requests, source, config)
        .await;
    if let Err(error) = relay_result {
        return Err(logged_runtime_failure(Box::new(error)));
    }
    Ok(())
}
