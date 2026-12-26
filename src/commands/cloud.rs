use std::env;
use std::future::Future;
use std::io::{self, Write};

use runewarp::cloud::{
    DevicePollOptions, ManagementClient, ManagementClientConfig, ManagementOrigin,
    RUNEWARP_CLOUD_ENV, SessionStore, StoredSession,
};

use super::CommandResult;
use crate::cli::{CloudArgs, CloudLoginArgs, CloudSubcommand};

pub(super) async fn run(args: CloudArgs) -> CommandResult {
    match args.command {
        CloudSubcommand::Login(login) => run_login(login).await,
    }
}

async fn run_login(args: CloudLoginArgs) -> CommandResult {
    let origin =
        ManagementOrigin::resolve_os(args.cloud.as_deref(), env::var_os(RUNEWARP_CLOUD_ENV))?;
    let (config, poll_options) = build_client_settings()?;
    let client = ManagementClient::new(config);

    let (metadata, device) = client.start_device_authorization(&origin).await?;

    {
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "To sign in to {}:", metadata.issuer)?;
        writeln!(stdout)?;
        writeln!(stdout, "  Verification URL: {}", device.verification_uri)?;
        writeln!(stdout, "  User code:        {}", device.user_code)?;
        if let Some(complete_uri) = &device.verification_uri_complete {
            writeln!(stdout, "  Direct URL:       {complete_uri}")?;
        }
        writeln!(stdout)?;
        writeln!(stdout, "Waiting for authorization...")?;
        stdout.flush()?;
    }

    let cancel = login_cancelled()?;
    tokio::pin!(cancel);

    let token = client
        .poll_device_token(&origin, &metadata, &device, poll_options, &mut cancel)
        .await?;

    let session = StoredSession::from_verified(&origin, &metadata, token);
    let store = SessionStore::open_default()?;
    store
        .save_with_cancel(&origin, &session, &mut cancel)
        .await?;

    let _ = writeln!(
        io::stdout(),
        "Signed in to {} (paired Control: {}).",
        metadata.issuer,
        metadata.runewarp_control
    );
    Ok(())
}

fn login_cancelled() -> io::Result<impl Future<Output = ()>> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut terminate = signal(SignalKind::terminate())?;
        Ok(async move {
            tokio::select! {
                _ = interrupt.recv() => {}
                _ = terminate.recv() => {}
            }
        })
    }

    #[cfg(not(unix))]
    {
        Ok(async {
            if tokio::signal::ctrl_c().await.is_err() {
                std::future::pending().await
            }
        })
    }
}

#[cfg(debug_assertions)]
fn build_client_settings()
-> Result<(ManagementClientConfig, DevicePollOptions), Box<dyn std::error::Error>> {
    let mut config = ManagementClientConfig::default();
    let mut poll_options = DevicePollOptions::default();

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
    if let Some(scale_ms) = env::var_os("RUNEWARP_TEST_CLOUD_POLL_SCALE_MS")
        && !scale_ms.is_empty()
    {
        let value = scale_ms.into_string().map_err(
            |_| "environment variable RUNEWARP_TEST_CLOUD_POLL_SCALE_MS is not valid UTF-8",
        )?;
        let ms: u64 = value.parse().map_err(|error| {
            format!("invalid RUNEWARP_TEST_CLOUD_POLL_SCALE_MS `{value}`: {error}")
        })?;
        if ms == 0 {
            return Err("RUNEWARP_TEST_CLOUD_POLL_SCALE_MS must be greater than zero".into());
        }
        poll_options.second_unit = std::time::Duration::from_millis(ms);
    }

    Ok((config, poll_options))
}

#[cfg(not(debug_assertions))]
fn build_client_settings()
-> Result<(ManagementClientConfig, DevicePollOptions), Box<dyn std::error::Error>> {
    Ok((
        ManagementClientConfig::default(),
        DevicePollOptions::default(),
    ))
}
