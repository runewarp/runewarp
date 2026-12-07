use std::path::PathBuf;

use runewarp::{
    ConfigEnvironment, generate_self_signed_relay_certificate, resolve_relay_cert_file,
    resolve_relay_cert_hostname, resolve_relay_key_file,
};

use crate::cli;
use crate::commands::CommandResult;

pub(crate) fn run(
    config: Option<PathBuf>,
    args: cli::RelayCertArgs,
    environment: &ConfigEnvironment,
) -> CommandResult {
    let hostname = resolve_relay_cert_hostname(config.clone(), args.hostname, environment)?;
    let cert_file = resolve_relay_cert_file(config.clone(), args.cert_file, environment)?;
    let key_file = resolve_relay_key_file(config, args.key_file, environment)?;
    generate_self_signed_relay_certificate(&cert_file, &key_file, &hostname)?;
    println!("Relay certificate generated");
    println!("Relay hostname: {hostname}");
    println!("Certificate: {}", cert_file.display());
    println!("Private key: {}", key_file.display());
    Ok(())
}
