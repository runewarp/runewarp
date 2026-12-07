use std::path::{Path, PathBuf};

use runewarp::{
    ConfigEnvironment, ConfigRole, IdentityKey, IdentityKeyInit,
    endpoint_identity_key_from_environment, init_identity_key, is_managed_selected_endpoint_config,
    resolve_endpoint_identity_key_path, rotate_identity_key,
};

use crate::cli;
use crate::commands::CommandResult;

pub(crate) fn run(config: Option<PathBuf>, command: cli::EndpointIdentityArgs) -> CommandResult {
    let environment = ConfigEnvironment::from_process(ConfigRole::Endpoint)?;
    match command.command {
        cli::EndpointIdentitySubcommand::Init(args) => {
            reject_managed_config_derived_identity_command(
                config.clone(),
                args.identity_key.is_some(),
                &environment,
            )?;
            let key_path =
                resolve_endpoint_identity_key_path(config, args.identity_key, &environment)?;
            match init_identity_key(&key_path)? {
                IdentityKeyInit::Created(identity) => print_endpoint_identity_summary(
                    "Endpoint identity initialized",
                    &key_path,
                    identity,
                ),
                IdentityKeyInit::Existing(identity) => print_endpoint_identity_summary(
                    "Endpoint identity already exists",
                    &key_path,
                    identity,
                ),
            }
            Ok(())
        }
        cli::EndpointIdentitySubcommand::Rotate(args) => {
            reject_managed_config_derived_identity_command(
                config.clone(),
                args.identity_key.is_some(),
                &environment,
            )?;
            let key_path =
                resolve_endpoint_identity_key_path(config, args.identity_key, &environment)?;
            let rotated = rotate_identity_key(&key_path)?;
            print_endpoint_identity_summary("Endpoint identity rotated", &key_path, rotated);
            Ok(())
        }
        cli::EndpointIdentitySubcommand::Show(args) => {
            let key_path =
                resolve_endpoint_identity_key_path(config, args.identity_key, &environment)?;
            println!("{}", IdentityKey::read(&key_path)?.endpoint_identity());
            Ok(())
        }
    }
}

/// `init` and `rotate` need an explicit key (`--identity-key` or `RUNEWARP_IDENTITY_KEY`) in
/// Managed mode (`RUNEWARP_CONTROL` or `control` in the selected config).
fn reject_managed_config_derived_identity_command(
    config: Option<PathBuf>,
    explicit_key: bool,
    environment: &ConfigEnvironment,
) -> Result<(), Box<dyn std::error::Error>> {
    if explicit_key || endpoint_identity_key_from_environment(environment).is_some() {
        return Ok(());
    }
    if is_managed_selected_endpoint_config(config, environment)? {
        return Err(
            "identity init and rotate are not supported in managed mode without --identity-key or RUNEWARP_IDENTITY_KEY"
                .into(),
        );
    }
    Ok(())
}

fn print_endpoint_identity_summary(
    headline: &str,
    key_path: &Path,
    endpoint_identity: runewarp::EndpointIdentity,
) {
    println!("{headline}: {endpoint_identity}");
    println!("Identity key: {}", key_path.display());
}
