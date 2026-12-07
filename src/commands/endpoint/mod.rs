use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use runewarp::{EndpointRuntime, EndpointRuntimeArgs, resolve_endpoint_config_from_cli};

use crate::cli;
use crate::commands::CommandResult;
use crate::config_hints::wrap_endpoint_config_resolution_error;
use crate::error_handling::logged_runtime_failure;

pub(crate) mod identity;

pub(crate) async fn run(config: Option<PathBuf>, command: cli::RunArgs) -> CommandResult {
    let cli::RunArgs {
        relays,
        services,
        control,
        ca_file,
        log_format,
        acme,
    } = command;

    let runtime = EndpointRuntimeArgs {
        relay_addresses: relays.map(|relays| relays.0).unwrap_or_default(),
        services,
        control_address: control,
        ca_file,
        log_format: log_format.map(Into::into),
        acme,
    };
    let config = resolve_endpoint_config_from_cli(config, runtime)
        .map_err(wrap_endpoint_config_resolution_error)?;
    runewarp::runtime_log::install_with_trace_export(
        config.log_level,
        config.log_format,
        config.trace_export.as_ref(),
        runewarp::TraceRole::Endpoint,
    )?;
    for key in &config.replaced_file_lists {
        runewarp::runtime_log::endpoint_config_list_replaced(key);
    }
    let result = serve(config).await;
    runewarp::runtime_log::shutdown_trace_export().await;
    result
}

async fn serve(config: runewarp::EndpointConfig) -> CommandResult {
    // Like the Relay, only a first Ctrl-C or SIGQUIT arms graceful-to-fast escalation.
    let escalates = std::sync::atomic::AtomicBool::new(false);
    EndpointRuntime::prepare(&config, wildcard(0))
        .await
        .map_err(|error| logged_runtime_failure(Box::new(error)))?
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

fn wildcard(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))
}
