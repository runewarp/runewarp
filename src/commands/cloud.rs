use std::env;
use std::future::Future;
use std::io::{self, Write};

use runewarp::cloud::{
    AccountIdentity, ConditionalDeleteOutcome, DEFAULT_MANAGEMENT_HOST, DevicePollOptions,
    ManagementApiError, ManagementClient, ManagementClientConfig, ManagementClientError,
    ManagementOrigin, ManagementSession, RUNEWARP_CLOUD_ENV, SessionStore, StoredSession,
    validate_session_id,
};
use serde::Serialize;

use super::CommandResult;
use crate::cli::{
    CloudAccountSubcommand, CloudArgs, CloudJsonArgs, CloudLogoutArgs, CloudSessionRevokeArgs,
    CloudSessionSubcommand, CloudSubcommand,
};

pub(super) async fn run(args: CloudArgs) -> CommandResult {
    let origin =
        ManagementOrigin::resolve_os(args.cloud.as_deref(), env::var_os(RUNEWARP_CLOUD_ENV))?;
    match args.command {
        CloudSubcommand::Login => run_login(origin).await,
        CloudSubcommand::Status(opts) => run_status(origin, opts).await,
        CloudSubcommand::Account(account) => match account.command {
            CloudAccountSubcommand::Show(opts) => run_account_show(origin, opts).await,
        },
        CloudSubcommand::Session(session) => match session.command {
            CloudSessionSubcommand::List(opts) => run_session_list(origin, opts).await,
            CloudSessionSubcommand::Revoke(revoke) => run_session_revoke(origin, revoke).await,
        },
        CloudSubcommand::Logout(logout) => run_logout(origin, logout).await,
    }
}

async fn run_login(origin: ManagementOrigin) -> CommandResult {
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

#[derive(Serialize)]
struct AccountSummaryJson {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

#[derive(Serialize)]
struct UserSummaryJson {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

#[derive(Serialize)]
struct StatusJson {
    status: &'static str,
    origin: String,
    issuer: String,
    control: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    account: Option<AccountSummaryJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<UserSummaryJson>,
}

#[derive(Serialize)]
struct SessionListJson {
    origin: String,
    sessions: Vec<ManagementSession>,
}

impl StatusJson {
    fn signed_out(origin: &ManagementOrigin) -> Self {
        Self {
            status: "signed_out",
            origin: origin.authority(),
            issuer: origin.https_origin(),
            control: origin.expected_control_address().to_string(),
            session_id: None,
            account: None,
            user: None,
        }
    }

    fn signed_in(session: &StoredSession, account: &AccountIdentity) -> Self {
        Self {
            status: "signed_in",
            origin: session.origin.clone(),
            issuer: session.issuer.clone(),
            control: session.control.to_string(),
            session_id: account
                .session_id
                .clone()
                .or_else(|| session.session_id.clone()),
            account: Some(AccountSummaryJson {
                id: account.account_id.clone(),
                name: account.account_name.clone(),
            }),
            user: Some(UserSummaryJson {
                id: account.user_id.clone(),
                email: account.user_email.clone(),
                name: account.user_name.clone(),
            }),
        }
    }

    fn from_local_error(status: &'static str, session: &StoredSession) -> Self {
        Self {
            status,
            origin: session.origin.clone(),
            issuer: session.issuer.clone(),
            control: session.control.to_string(),
            session_id: session.session_id.clone(),
            account: None,
            user: None,
        }
    }
}

fn format_login_hint(origin: &ManagementOrigin) -> String {
    if origin.authority() == DEFAULT_MANAGEMENT_HOST {
        "runewarp cloud login".to_owned()
    } else {
        format!("runewarp cloud login --cloud {}", origin.authority())
    }
}

fn write_json_stdout<T: Serialize>(value: &T) -> io::Result<()> {
    let encoded = serde_json::to_string_pretty(value)
        .map_err(|error| io::Error::other(format!("failed to encode JSON output: {error}")))?;
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{encoded}")?;
    stdout.flush()
}

fn write_account_identity_human(
    stdout: &mut impl Write,
    status_label: Option<&str>,
    session: &StoredSession,
    account: &AccountIdentity,
) -> io::Result<()> {
    if let Some(label) = status_label {
        writeln!(stdout, "Status:  {label}")?;
    }
    writeln!(stdout, "Origin:  {}", session.origin)?;
    writeln!(stdout, "Issuer:  {}", session.issuer)?;
    writeln!(stdout, "Control: {}", session.control)?;
    match &account.account_name {
        Some(name) => writeln!(stdout, "Account: {} ({name})", account.account_id)?,
        None => writeln!(stdout, "Account: {}", account.account_id)?,
    }
    match (&account.user_name, &account.user_email) {
        (Some(name), Some(email)) => {
            writeln!(stdout, "User:    {} ({name}, {email})", account.user_id)?
        }
        (Some(name), None) => writeln!(stdout, "User:    {} ({name})", account.user_id)?,
        (None, Some(email)) => writeln!(stdout, "User:    {} ({email})", account.user_id)?,
        (None, None) => writeln!(stdout, "User:    {}", account.user_id)?,
    }
    if let Some(session_id) = account
        .session_id
        .as_deref()
        .or(session.session_id.as_deref())
    {
        writeln!(stdout, "Session: {session_id}")?;
    }
    Ok(())
}

async fn run_status(origin: ManagementOrigin, opts: CloudJsonArgs) -> CommandResult {
    let store = SessionStore::open_default()?;
    let Some(session) = store.load(&origin)? else {
        if opts.json {
            write_json_stdout(&StatusJson::signed_out(&origin))?;
        } else {
            let mut stdout = io::stdout().lock();
            writeln!(stdout, "Status:  signed out")?;
            writeln!(stdout, "Origin:  {}", origin.authority())?;
            writeln!(stdout, "Control: {}", origin.expected_control_address())?;
        }
        return Ok(());
    };

    let (config, _) = build_client_settings()?;
    let client = ManagementClient::new(config);
    let login_hint = format_login_hint(&origin);

    match client.get_account(&origin, &session.access_token).await {
        Ok(account) => {
            if opts.json {
                write_json_stdout(&StatusJson::signed_in(&session, &account))?;
            } else {
                let mut stdout = io::stdout().lock();
                write_account_identity_human(&mut stdout, Some("signed in"), &session, &account)?;
            }
            Ok(())
        }
        Err(ManagementClientError::Api(
            ManagementApiError::Unauthorized { .. }
            | ManagementApiError::RecentVerificationRequired,
        )) => {
            if opts.json {
                write_json_stdout(&StatusJson::from_local_error("unauthorized", &session))?;
            } else {
                let mut stdout = io::stdout().lock();
                writeln!(stdout, "Status:  unauthorized (revoked)")?;
                writeln!(stdout, "Origin:  {}", session.origin)?;
                writeln!(stdout, "Issuer:  {}", session.issuer)?;
                writeln!(stdout, "Control: {}", session.control)?;
            }
            Err(format!(
                "management session for {} is unauthorized or revoked; run `{login_hint}` to sign in again",
                origin.authority()
            )
            .into())
        }
        Err(error) => {
            if opts.json {
                write_json_stdout(&StatusJson::from_local_error("unreachable", &session))?;
            } else {
                let mut stdout = io::stdout().lock();
                writeln!(stdout, "Status:  unreachable")?;
                writeln!(stdout, "Origin:  {}", session.origin)?;
                writeln!(stdout, "Issuer:  {}", session.issuer)?;
                writeln!(stdout, "Control: {}", session.control)?;
            }
            Err(format!(
                "management server for {} is unreachable: {error}",
                origin.authority()
            )
            .into())
        }
    }
}

async fn run_account_show(origin: ManagementOrigin, opts: CloudJsonArgs) -> CommandResult {
    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin);
    let Some(session) = store.load(&origin)? else {
        if opts.json {
            write_json_stdout(&StatusJson::signed_out(&origin))?;
        }
        return Err(format!(
            "not signed in to {}; run `{login_hint}`",
            origin.authority()
        )
        .into());
    };

    let (config, _) = build_client_settings()?;
    let client = ManagementClient::new(config);

    match client.get_account(&origin, &session.access_token).await {
        Ok(account) => {
            if opts.json {
                write_json_stdout(&StatusJson::signed_in(&session, &account))?;
            } else {
                let mut stdout = io::stdout().lock();
                write_account_identity_human(&mut stdout, None, &session, &account)?;
            }
            Ok(())
        }
        Err(ManagementClientError::Api(
            ManagementApiError::Unauthorized { .. }
            | ManagementApiError::RecentVerificationRequired,
        )) => {
            if opts.json {
                write_json_stdout(&StatusJson::from_local_error("unauthorized", &session))?;
            }
            Err(format!(
                "management session for {} is unauthorized or revoked; run `{login_hint}` to sign in again",
                origin.authority()
            )
            .into())
        }
        Err(error) => {
            if opts.json {
                write_json_stdout(&StatusJson::from_local_error("unreachable", &session))?;
            }
            Err(format!(
                "management server for {} is unreachable: {error}",
                origin.authority()
            )
            .into())
        }
    }
}

async fn run_session_list(origin: ManagementOrigin, opts: CloudJsonArgs) -> CommandResult {
    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin);
    let Some(session) = store.load(&origin)? else {
        return Err(format!(
            "not signed in to {}; run `{login_hint}`",
            origin.authority()
        )
        .into());
    };

    let (config, _) = build_client_settings()?;
    let client = ManagementClient::new(config);
    let sessions = client.list_sessions(&origin, &session.access_token).await?;

    if opts.json {
        write_json_stdout(&SessionListJson {
            origin: session.origin,
            sessions,
        })?;
        return Ok(());
    }

    let mut stdout = io::stdout().lock();
    if sessions.is_empty() {
        writeln!(
            stdout,
            "No active management sessions for {}.",
            session.origin
        )?;
        return Ok(());
    }

    writeln!(stdout, "CUR  ID  CREATED  LAST_USED  DEVICE")?;
    for item in &sessions {
        let marker = if item.current { "*" } else { " " };
        let last_used = item.last_used_at.as_deref().unwrap_or("-");
        let device = item.device_label.as_deref().unwrap_or("-");
        writeln!(
            stdout,
            "{marker}    {}  {}  {last_used}  {device}",
            item.id, item.created_at
        )?;
    }
    Ok(())
}

async fn run_session_revoke(
    origin: ManagementOrigin,
    args: CloudSessionRevokeArgs,
) -> CommandResult {
    validate_session_id(&args.id)?;

    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin);
    let Some(session) = store.load(&origin)? else {
        return Err(format!(
            "not signed in to {}; run `{login_hint}`",
            origin.authority()
        )
        .into());
    };

    let (config, _) = build_client_settings()?;
    let client = ManagementClient::new(config);
    match client
        .revoke_session(&origin, &session.access_token, &args.id)
        .await
    {
        Ok(()) => {
            writeln!(
                io::stdout(),
                "Revoked management session {} for {}.",
                args.id,
                origin.authority()
            )?;
            Ok(())
        }
        Err(ManagementClientError::Api(ManagementApiError::RecentVerificationRequired)) => {
            let retry_cmd = if origin.authority() == DEFAULT_MANAGEMENT_HOST {
                format!("runewarp cloud session revoke {}", args.id)
            } else {
                format!(
                    "runewarp cloud session revoke {} --cloud {}",
                    args.id,
                    origin.authority()
                )
            };
            Err(format!(
                "revoking session `{}` requires recent verification; run `{login_hint}` and then explicitly retry `{retry_cmd}`",
                args.id
            )
            .into())
        }
        Err(error) => Err(error.into()),
    }
}

async fn run_logout(origin: ManagementOrigin, args: CloudLogoutArgs) -> CommandResult {
    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin);
    let Some(session) = store.load(&origin)? else {
        if args.all {
            return Err(format!(
                "not signed in to {}; run `{login_hint}` before revoking all sessions",
                origin.authority()
            )
            .into());
        }
        writeln!(
            io::stdout(),
            "Already signed out of {}.",
            origin.authority()
        )?;
        return Ok(());
    };

    let expected_token = session.access_token.clone();
    drop(session);

    let (config, _) = build_client_settings()?;
    let client = ManagementClient::new(config);

    if args.all {
        let remote_result = client.logout_all_sessions(&origin, &expected_token).await;
        match remote_result {
            Ok(()) => {
                let outcome = store.delete_if_matches(&origin, &expected_token)?;
                if outcome == ConditionalDeleteOutcome::Replaced {
                    writeln!(
                        io::stdout(),
                        "Revoked all prior sessions for {}; kept newer local session.",
                        origin.authority()
                    )?;
                } else {
                    writeln!(
                        io::stdout(),
                        "Signed out of all sessions for {}.",
                        origin.authority()
                    )?;
                }
                Ok(())
            }
            Err(ManagementClientError::Api(ManagementApiError::RecentVerificationRequired)) => {
                let retry_cmd = if origin.authority() == DEFAULT_MANAGEMENT_HOST {
                    "runewarp cloud logout --all".to_owned()
                } else {
                    format!("runewarp cloud logout --all --cloud {}", origin.authority())
                };
                Err(format!(
                    "revoking all sessions requires recent verification; local session was preserved. Run `{login_hint}` and then explicitly retry `{retry_cmd}`"
                )
                .into())
            }
            Err(error) => {
                let outcome = store.delete_if_matches(&origin, &expected_token)?;
                let local_note = if outcome == ConditionalDeleteOutcome::Replaced {
                    "kept newer local session"
                } else {
                    "removed local session"
                };
                Err(format!(
                    "{local_note} for {}, but remote revocation is uncertain: global sign-out could not be confirmed ({error})",
                    origin.authority()
                )
                .into())
            }
        }
    } else {
        let remote_result = client
            .logout_current_session(&origin, &expected_token)
            .await;
        if let Err(ManagementClientError::Api(ManagementApiError::RecentVerificationRequired)) =
            remote_result
        {
            let retry_cmd = if origin.authority() == DEFAULT_MANAGEMENT_HOST {
                "runewarp cloud logout".to_owned()
            } else {
                format!("runewarp cloud logout --cloud {}", origin.authority())
            };
            return Err(format!(
                "signing out requires recent verification; local session was preserved. Run `{login_hint}` and then explicitly retry `{retry_cmd}`"
            )
            .into());
        }

        let outcome = store.delete_if_matches(&origin, &expected_token)?;
        match remote_result {
            Ok(()) => {
                if outcome == ConditionalDeleteOutcome::Replaced {
                    writeln!(
                        io::stdout(),
                        "Revoked prior session for {}; kept newer local session.",
                        origin.authority()
                    )?;
                } else {
                    writeln!(io::stdout(), "Signed out of {}.", origin.authority())?;
                }
                Ok(())
            }
            Err(ManagementClientError::Api(ManagementApiError::Unauthorized { .. })) => {
                if outcome == ConditionalDeleteOutcome::Replaced {
                    writeln!(
                        io::stdout(),
                        "Prior session for {} was already unauthorized; kept newer local session.",
                        origin.authority()
                    )?;
                } else {
                    writeln!(
                        io::stdout(),
                        "Signed out of {} (session was already unauthorized on server).",
                        origin.authority()
                    )?;
                }
                Ok(())
            }
            Err(error) => {
                if outcome == ConditionalDeleteOutcome::Replaced {
                    writeln!(
                        io::stderr(),
                        "Warning: remote revocation is uncertain for {} ({error}); kept newer local session.",
                        origin.authority()
                    )?;
                } else {
                    writeln!(
                        io::stderr(),
                        "Warning: removed local session for {}, but remote revocation is uncertain ({error}).",
                        origin.authority()
                    )?;
                }
                Ok(())
            }
        }
    }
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

#[cfg(test)]
mod tests {
    use runewarp::cloud::{
        AccessToken, AccountIdentity, ManagementOrigin, ManagementSession, SESSION_SCHEMA_VERSION,
        StoredSession,
    };

    use super::{SessionListJson, StatusJson};

    #[test]
    fn json_outputs_for_status_account_and_sessions_contain_no_secrets() {
        let secret = "rw_tok_super_secret_json_check";
        let origin = ManagementOrigin::parse("cloud.example.test:8443").unwrap();
        let session = StoredSession {
            version: SESSION_SCHEMA_VERSION,
            origin: origin.authority(),
            issuer: origin.https_origin(),
            control: origin.expected_control_address().clone(),
            access_token: AccessToken::new(secret.to_owned()).unwrap(),
            scope: Some("management:read management:write".to_owned()),
            session_id: Some("sess_local".to_owned()),
            user_id: Some("usr_01".to_owned()),
            account_id: Some("acct_01".to_owned()),
            created_at: Some("2026-12-26T05:00:00Z".to_owned()),
        };
        let account = AccountIdentity {
            account_id: "acct_01".to_owned(),
            account_name: Some("Acme".to_owned()),
            user_id: "usr_01".to_owned(),
            user_email: Some("alice@example.com".to_owned()),
            user_name: Some("Alice".to_owned()),
            session_id: Some("sess_01".to_owned()),
        };

        for encoded in [
            serde_json::to_string(&StatusJson::signed_out(&origin)).unwrap(),
            serde_json::to_string(&StatusJson::signed_in(&session, &account)).unwrap(),
            serde_json::to_string(&StatusJson::from_local_error("unauthorized", &session)).unwrap(),
            serde_json::to_string(&StatusJson::from_local_error("unreachable", &session)).unwrap(),
            serde_json::to_string(&SessionListJson {
                origin: session.origin.clone(),
                sessions: vec![ManagementSession {
                    id: "sess_01".to_owned(),
                    created_at: "2026-12-26T05:00:00Z".to_owned(),
                    last_used_at: Some("2026-12-26T05:30:00Z".to_owned()),
                    current: true,
                    device_label: Some("laptop".to_owned()),
                }],
            })
            .unwrap(),
        ] {
            let parsed: serde_json::Value = serde_json::from_str(&encoded).unwrap();
            assert!(parsed.is_object());
            assert!(!encoded.contains(secret));
            assert!(!encoded.contains("access_token"));
            assert!(!encoded.contains("Bearer"));
        }
    }
}
