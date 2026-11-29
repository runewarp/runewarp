use std::path::{Path, PathBuf};

use runewarp::{
    SERVICE_CA_FILENAME, SERVICE_CERT_FILENAME, SERVICE_CERT_LIFETIME_DAYS, SERVICE_KEY_FILENAME,
    default_config_path, initialize_manual_service_cert, renew_manual_service_cert,
    resolve_selected_terminating_hostnames, resolve_service_cert_material_dir,
    rotate_manual_service_cert_authority,
};

use crate::cli;
use crate::commands::{CommandResult, certs};

pub(crate) fn run(config: Option<PathBuf>, command: cli::ServiceCertArgs) -> CommandResult {
    match command.command {
        cli::ServiceCertSubcommand::Init(args) => {
            let directory_config = config.clone();
            let hostnames = resolve_service_cert_hostnames(config, args.hostname)?;
            let directory = resolve_service_cert_material_dir(directory_config, args.dir)?;
            let mut initialized_hostnames = Vec::new();
            let mut existing_hostnames = Vec::new();
            for hostname in &hostnames {
                match inspect_service_cert_init_state(&directory, hostname) {
                    ServiceCertInitState::ReadyToInitialize => {
                        initialize_manual_service_cert(&directory, hostname)?;
                        initialized_hostnames.push(hostname.clone());
                    }
                    ServiceCertInitState::AlreadyExists => {
                        existing_hostnames.push(hostname.clone());
                    }
                    ServiceCertInitState::Partial(existing_paths) => {
                        return Err(format!(
                            "Public hostname certificate material in {} is incomplete or \
                             inconsistent. Repair or remove the existing files and rerun \
                             `runewarp client public-cert init`.\nExisting files: {}",
                            directory.display(),
                            existing_paths
                                .iter()
                                .map(|path| path.display().to_string())
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                        .into());
                    }
                }
            }
            if !existing_hostnames.is_empty() {
                println!(
                    "Public hostname certificate material already exists for: {}",
                    existing_hostnames.join(", ")
                );
            }
            println!(
                "Public hostname CA: {}",
                directory.join(SERVICE_CA_FILENAME).display()
            );
            if !initialized_hostnames.is_empty() {
                println!(
                    "Initialized leaf certificate(s) for: {}",
                    initialized_hostnames.join(", ")
                );
            }
            print_service_cert_timestamps(
                &directory,
                initialized_hostnames.first().unwrap_or(&hostnames[0]),
            )?;
            Ok(())
        }
        cli::ServiceCertSubcommand::Renew(args) => {
            let directory_config = config.clone();
            let hostnames = resolve_service_cert_hostnames(config, args.hostname)?;
            let directory = resolve_service_cert_material_dir(directory_config, args.dir)?;
            for hostname in &hostnames {
                renew_manual_service_cert(&directory, hostname)?;
            }
            println!("Renewed leaf certificate(s) for: {}", hostnames.join(", "));
            print_service_cert_timestamps(&directory, &hostnames[0])?;
            Ok(())
        }
        cli::ServiceCertSubcommand::RotateCa(args) => {
            let directory_config = config.clone();
            let hostnames = resolve_service_cert_hostnames_from_config_required(config)?;
            let directory = resolve_service_cert_material_dir(directory_config, args.dir)?;
            rotate_manual_service_cert_authority(&directory, &hostnames)?;
            println!(
                "Public hostname CA rotated: {}",
                directory.join(SERVICE_CA_FILENAME).display()
            );
            println!("Reissued leaf certificate(s) for: {}", hostnames.join(", "));
            print_service_cert_timestamps(&directory, &hostnames[0])?;
            Ok(())
        }
    }
}

fn resolve_service_cert_hostnames(
    config: Option<PathBuf>,
    hostname: Option<String>,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    if let Some(hostname) = hostname {
        return Ok(vec![hostname]);
    }
    let Some(selected) = resolve_selected_terminating_hostnames(config)? else {
        return Err(
            "--hostname is required, or supply --config or a default client config to derive \
             targets from client.services[].public-hostnames (tls-mode = \"terminate\")"
                .into(),
        );
    };
    let Some(hostnames) = selected.hostnames else {
        return Err(format!(
            "config file {} has no [client] section; cannot derive terminating hostnames",
            selected.path.display()
        )
        .into());
    };
    if hostnames.is_empty() {
        return Err(format!(
            "config file {} has no tls-mode = \"terminate\" services with explicit \
             public-hostnames; use --hostname to specify the target explicitly",
            selected.path.display()
        )
        .into());
    }
    Ok(hostnames.into_iter().map(String::from).collect())
}

fn resolve_service_cert_hostnames_from_config_required(
    config: Option<PathBuf>,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let Some(selected) = resolve_selected_terminating_hostnames(config)? else {
        let default_path = default_config_path()?;
        return Err(format!(
            "no selected config file for `client public-cert rotate-ca`; use -c, --config \
             or create the default config at {}",
            default_path.display()
        )
        .into());
    };
    let Some(hostnames) = selected.hostnames else {
        return Err(format!(
            "config file {} has no [client] section; cannot derive terminating hostnames",
            selected.path.display()
        )
        .into());
    };
    if hostnames.is_empty() {
        return Err(format!(
            "config file {} has no tls-mode = \"terminate\" services with explicit \
             public-hostnames",
            selected.path.display()
        )
        .into());
    }
    Ok(hostnames.into_iter().map(String::from).collect())
}

fn print_service_cert_timestamps(
    directory: &Path,
    hostname: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let certificate_path =
        runewarp::service_cert_leaf_dir(directory, hostname).join(SERVICE_CERT_FILENAME);
    let certificate_window = certs::read_certificate_window(&certificate_path)?;

    println!("Leaf certificate lifetime: {SERVICE_CERT_LIFETIME_DAYS} days");
    println!(
        "Issued at (UTC): {}",
        certs::format_utc(certificate_window.issued_at)
    );
    println!(
        "Renew after (UTC): {}",
        certs::format_utc(
            certificate_window.issued_at
                + time::Duration::days(certs::MANUAL_CERT_RENEW_AFTER_DAYS),
        )
    );
    println!(
        "Expires at (UTC): {}",
        certs::format_utc(certificate_window.expires_at)
    );
    Ok(())
}

enum ServiceCertInitState {
    ReadyToInitialize,
    AlreadyExists,
    Partial(Vec<PathBuf>),
}

fn inspect_service_cert_init_state(directory: &Path, hostname: &str) -> ServiceCertInitState {
    let ca_cert = directory.join(SERVICE_CA_FILENAME);
    let ca_key = directory.join("state/public-ca.key");
    let leaf_dir = runewarp::service_cert_leaf_dir(directory, hostname);
    let leaf_cert = leaf_dir.join(SERVICE_CERT_FILENAME);
    let leaf_key = leaf_dir.join(SERVICE_KEY_FILENAME);

    let ca_complete = ca_cert.exists() && ca_key.exists();
    let ca_partial = ca_cert.exists() ^ ca_key.exists();
    let leaf_complete = leaf_cert.exists() && leaf_key.exists();
    let leaf_partial = leaf_cert.exists() ^ leaf_key.exists();

    if !ca_complete && !leaf_complete && !ca_partial && !leaf_partial {
        return ServiceCertInitState::ReadyToInitialize;
    }
    if ca_complete && !leaf_complete && !leaf_partial {
        return ServiceCertInitState::ReadyToInitialize;
    }
    if ca_complete && leaf_complete {
        return ServiceCertInitState::AlreadyExists;
    }

    ServiceCertInitState::Partial(
        [ca_cert, ca_key, leaf_cert, leaf_key]
            .into_iter()
            .filter(|path| path.exists())
            .collect(),
    )
}
