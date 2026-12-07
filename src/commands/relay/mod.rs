use std::path::PathBuf;

use runewarp::{RelayRuntime, RelayRuntimeArgs, ShutdownMode, resolve_relay_config_from_cli};

use crate::cli;
use crate::commands::CommandResult;
use crate::config_hints::wrap_relay_config_resolution_error;
use crate::error_handling::logged_runtime_failure;

mod cert;

pub(crate) async fn run(config: Option<PathBuf>, command: cli::RelayArgs) -> CommandResult {
    let runtime = RelayRuntimeArgs {
        hostname: command.hostname,
        control_address: command.control,
        ca_file: command.ca_file,
        log_format: command.log_format.map(Into::into),
        acme: command.acme,
    };
    if let Some(cli::RelaySubcommand::Cert(command)) = command.command {
        if let Some(hostname) = runtime.hostname {
            return Err(format!(
                "--hostname before `cert` is only supported for `runewarp relay`, not `runewarp relay cert` \
                 (got `{hostname}`). Pass it after `cert`: `runewarp relay cert --hostname ...`."
            )
            .into());
        }
        if let Some(control_address) = runtime.control_address {
            return Err(format!(
                "--control is only supported for `runewarp relay`, not `runewarp relay cert` \
                 (got `{control_address}`)."
            )
            .into());
        }
        if let Some(ca_file) = runtime.ca_file {
            return Err(format!(
                "--ca-file is only supported for `runewarp relay`, not `runewarp relay cert` \
                 (got `{}`).",
                ca_file.display()
            )
            .into());
        }
        if runtime.log_format.is_some() {
            return Err(
                "--log-format is only supported for `runewarp relay`, not `runewarp relay cert`"
                    .into(),
            );
        }
        if runtime.acme {
            return Err(
                "--acme is only supported for `runewarp relay`, not `runewarp relay cert`".into(),
            );
        }
        return cert::run(config, command);
    }

    let config = resolve_relay_config_from_cli(config, runtime)
        .map_err(wrap_relay_config_resolution_error)?;
    // Mint the generation first so every exported span carries it.
    let generation = runewarp::RelayRuntimeGeneration::generate();
    runewarp::runtime_log::install_with_trace_export(
        config.log_level,
        config.log_format,
        config.trace_export.as_ref(),
        runewarp::TraceRole::Relay(generation),
    )?;
    let result = serve(config, generation).await;
    runewarp::runtime_log::shutdown_trace_export().await;
    result
}

async fn serve(
    config: runewarp::RelayConfig,
    generation: runewarp::RelayRuntimeGeneration,
) -> CommandResult {
    let relay = match RelayRuntime::prepare_listeners(
        &config,
        config.visitor_bind_addresses.clone(),
        config.tunnel_connection_bind_addresses.clone(),
        generation,
    )
    .await
    {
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
    let relay_result = relay.run().await;
    if let Err(error) = relay_result {
        return Err(logged_runtime_failure(Box::new(error)));
    }
    Ok(())
}
