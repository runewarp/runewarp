use std::env;

use runewarp::cloud::{
    ManagementClient, ManagementClientConfig, ManagementOrigin, RUNEWARP_CLOUD_ENV,
};

use super::CommandResult;
use crate::cli::{CloudArgs, CloudLoginArgs, CloudSubcommand};

pub(super) async fn run(args: CloudArgs) -> CommandResult {
    match args.command {
        CloudSubcommand::Login(login) => run_login(login).await,
    }
}

async fn run_login(args: CloudLoginArgs) -> CommandResult {
    let origin = resolve_origin(args.cloud.as_deref())?;
    let config = build_client_config()?;
    let client = ManagementClient::new(config);

    let (metadata, _device) = client.start_device_authorization(&origin).await?;

    Err(format!(
        "verified management origin {} (paired Control: {}) and started device authorization, \
         but device authorization polling and local session storage are not implemented yet",
        metadata.issuer, metadata.runewarp_control
    )
    .into())
}

fn resolve_origin(flag: Option<&str>) -> Result<ManagementOrigin, Box<dyn std::error::Error>> {
    if let Some(value) = flag {
        return ManagementOrigin::parse(value)
            .map_err(|error| format!("invalid --cloud value: {error}").into());
    }

    if let Some(raw_env) = env::var_os(RUNEWARP_CLOUD_ENV) {
        let value = raw_env
            .into_string()
            .map_err(|_| format!("environment variable {RUNEWARP_CLOUD_ENV} is not valid UTF-8"))?;
        if !value.is_empty() {
            return ManagementOrigin::parse(&value)
                .map_err(|error| format!("invalid {RUNEWARP_CLOUD_ENV} value: {error}").into());
        }
    }

    Ok(ManagementOrigin::default())
}

fn build_client_config() -> Result<ManagementClientConfig, Box<dyn std::error::Error>> {
    let mut config = ManagementClientConfig::default();

    #[cfg(debug_assertions)]
    {
        if let Some(ca_file) = env::var_os("RUNEWARP_TEST_CLOUD_CA_FILE")
            && !ca_file.is_empty()
        {
            config.trust = runewarp::ControlTrust::CaFile(std::path::PathBuf::from(ca_file));
        }
        if let Some(connect_addr) = env::var_os("RUNEWARP_TEST_CLOUD_CONNECT_ADDR")
            && !connect_addr.is_empty()
        {
            let value = connect_addr.into_string().map_err(
                |_| "environment variable RUNEWARP_TEST_CLOUD_CONNECT_ADDR is not valid UTF-8",
            )?;
            let addr: std::net::SocketAddr = value.parse().map_err(|error| {
                format!("invalid RUNEWARP_TEST_CLOUD_CONNECT_ADDR `{value}`: {error}")
            })?;
            config.connect_addr = Some(addr);
        }
    }

    Ok(config)
}
