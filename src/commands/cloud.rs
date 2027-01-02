use std::env;
use std::future::Future;
#[cfg(unix)]
use std::io::IsTerminal as _;
use std::io::{self, Write};
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::time::{Duration, Instant};

use runewarp::cloud::{
    AccountIdentity, AssignmentEnforcement, AssignmentHostnameKind, AssignmentLifecycle,
    CallerGrant, ConditionalDeleteOutcome, DEFAULT_MANAGEMENT_HOST, DeleteGatewaySpec,
    DevicePollOptions, DomainAddOutcome, DomainApiError, DomainEnforcement, DomainProofState,
    EndpointApiError, EndpointConnectionState, EndpointEnforcement, EndpointLifecycle,
    EnrollmentError, GatewayApiError, GatewayAssignment, GatewayCreateOutcome, GatewayCreateSpec,
    GatewayEnforcement, GatewayState, GrantApiError, GrantCreateOutcome, GrantEnforcement,
    GrantLifecycle, GrantTargetSpec, InventoryFreshness, ManagedDomain, ManagedEndpoint,
    ManagedGateway, ManagementApiError, ManagementClient, ManagementClientConfig,
    ManagementClientError, ManagementOrigin, ManagementSession, PublishAssignmentSpec,
    RUNEWARP_CLOUD_ENV, ReleaseDomainSpec, ResumeGatewaySpec, RetargetGatewaySpec, SessionStore,
    StoredSession, SuspendGatewaySpec, WILDCARD_SERVICE_WARNING, WithdrawAssignmentSpec,
    find_assignment_for_withdrawal, generate_request_id, validate_assignment_id,
    validate_domain_id, validate_endpoint_id, validate_expected_version, validate_gateway_id,
    validate_grant_id, validate_installation_name, validate_request_id, validate_service_name,
    validate_session_id,
};
#[cfg(unix)]
use runewarp::cloud::{
    EnrollmentCallerCandidate, EnrollmentOwner, InstallationBinding, InstallationStore,
    parse_caller_selection,
};
use runewarp::{
    ConfigEnvironment, ConfigRole, IdentityKey, PublicHostnamePattern,
    resolve_endpoint_identity_key_path,
};
use serde::Serialize;

use super::CommandResult;
use crate::cli::{
    CloudAccountSubcommand, CloudArgs, CloudDomainAddArgs, CloudDomainReleaseArgs,
    CloudDomainShowArgs, CloudDomainSubcommand, CloudDomainVerifyArgs, CloudEndpointRenameArgs,
    CloudEndpointRetireArgs, CloudEndpointShowArgs, CloudEndpointSubcommand, CloudEnrollArgs,
    CloudGatewayCreateArgs, CloudGatewayDeleteArgs, CloudGatewayPublishArgs,
    CloudGatewayRenameArgs, CloudGatewayResumeArgs, CloudGatewayShowArgs, CloudGatewaySubcommand,
    CloudGatewaySuspendArgs, CloudGatewayTargetArgs, CloudGatewayUnpublishArgs,
    CloudGrantCreateArgs, CloudGrantListArgs, CloudGrantRevokeArgs, CloudGrantSubcommand,
    CloudJsonArgs, CloudLoginArgs, CloudLogoutArgs, CloudSessionRevokeArgs, CloudSessionSubcommand,
    CloudSubcommand,
};

pub(super) async fn run(config_path: Option<PathBuf>, args: CloudArgs) -> CommandResult {
    let explicit_cloud = args.cloud.is_some();
    let origin =
        ManagementOrigin::resolve_os(args.cloud.as_deref(), env::var_os(RUNEWARP_CLOUD_ENV))?;
    match args.command {
        CloudSubcommand::Login(login_args) => run_login(config_path, origin, login_args).await,
        CloudSubcommand::Enroll(enroll_args) => {
            run_enroll(config_path, origin, enroll_args, None).await
        }
        CloudSubcommand::Status(opts) => run_status(origin, explicit_cloud, opts).await,
        CloudSubcommand::Account(account) => match account.command {
            CloudAccountSubcommand::Show(opts) => {
                run_account_show(origin, explicit_cloud, opts).await
            }
        },
        CloudSubcommand::Domain(domain) => match domain.command {
            CloudDomainSubcommand::Add(opts) => run_domain_add(origin, explicit_cloud, opts).await,
            CloudDomainSubcommand::List(opts) => {
                run_domain_list(origin, explicit_cloud, opts).await
            }
            CloudDomainSubcommand::Show(opts) => {
                run_domain_show(origin, explicit_cloud, opts).await
            }
            CloudDomainSubcommand::Verify(opts) => {
                run_domain_verify(origin, explicit_cloud, opts).await
            }
            CloudDomainSubcommand::Release(opts) => {
                run_domain_release(origin, explicit_cloud, opts).await
            }
        },
        CloudSubcommand::Endpoint(endpoint) => match endpoint.command {
            CloudEndpointSubcommand::List(opts) => {
                run_endpoint_list(origin, explicit_cloud, opts).await
            }
            CloudEndpointSubcommand::Show(opts) => {
                run_endpoint_show(origin, explicit_cloud, opts).await
            }
            CloudEndpointSubcommand::Rename(opts) => {
                run_endpoint_rename(origin, explicit_cloud, opts).await
            }
            CloudEndpointSubcommand::Retire(opts) => {
                run_endpoint_retire(origin, explicit_cloud, opts).await
            }
        },
        CloudSubcommand::Gateway(gateway) => match gateway.command {
            CloudGatewaySubcommand::Create(opts) => {
                run_gateway_create(origin, explicit_cloud, opts).await
            }
            CloudGatewaySubcommand::List(opts) => {
                run_gateway_list(origin, explicit_cloud, opts).await
            }
            CloudGatewaySubcommand::Show(opts) => {
                run_gateway_show(origin, explicit_cloud, opts).await
            }
            CloudGatewaySubcommand::Rename(opts) => {
                run_gateway_rename(origin, explicit_cloud, opts).await
            }
            CloudGatewaySubcommand::Publish(opts) => {
                run_gateway_publish(origin, explicit_cloud, opts).await
            }
            CloudGatewaySubcommand::Unpublish(opts) => {
                run_gateway_unpublish(origin, explicit_cloud, opts).await
            }
            CloudGatewaySubcommand::Target(opts) => {
                run_gateway_target(origin, explicit_cloud, opts).await
            }
            CloudGatewaySubcommand::Suspend(opts) => {
                run_gateway_suspend(origin, explicit_cloud, opts).await
            }
            CloudGatewaySubcommand::Resume(opts) => {
                run_gateway_resume(origin, explicit_cloud, opts).await
            }
            CloudGatewaySubcommand::Delete(opts) => {
                run_gateway_delete(origin, explicit_cloud, opts).await
            }
        },
        CloudSubcommand::Grant(grant) => match grant.command {
            CloudGrantSubcommand::List(opts) => run_grant_list(origin, explicit_cloud, opts).await,
            CloudGrantSubcommand::Create(opts) => {
                run_grant_create(origin, explicit_cloud, opts).await
            }
            CloudGrantSubcommand::Revoke(opts) => {
                run_grant_revoke(origin, explicit_cloud, opts).await
            }
        },
        CloudSubcommand::Session(session) => match session.command {
            CloudSessionSubcommand::List(opts) => {
                run_session_list(origin, explicit_cloud, opts).await
            }
            CloudSessionSubcommand::Revoke(revoke) => {
                run_session_revoke(origin, explicit_cloud, revoke).await
            }
        },
        CloudSubcommand::Logout(logout) => run_logout(origin, explicit_cloud, logout).await,
    }
}

async fn run_login(
    config_path: Option<PathBuf>,
    origin: ManagementOrigin,
    args: CloudLoginArgs,
) -> CommandResult {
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

    if args.enroll {
        let enroll_args = CloudEnrollArgs {
            identity_key: args.identity_key,
            name: args.name,
            json: false,
        };
        if let Err(error) = run_enroll(
            config_path,
            origin.clone(),
            enroll_args,
            Some(&session.access_token),
        )
        .await
        {
            return Err(format!(
                "signed in to {} (login session preserved), but enrollment failed: {error}",
                origin.authority()
            )
            .into());
        }
    }

    Ok(())
}

#[cfg(unix)]
fn default_installation_name() -> String {
    let candidates = [
        env::var("HOSTNAME").ok(),
        std::fs::read_to_string("/etc/hostname").ok(),
        std::fs::read_to_string("/proc/sys/kernel/hostname").ok(),
    ];
    for candidate in candidates.into_iter().flatten() {
        if let Ok(valid) = validate_installation_name(&candidate) {
            return valid;
        }
    }
    "runewarp-endpoint".to_owned()
}

#[cfg(unix)]
fn format_owner_account(owner: &EnrollmentOwner) -> String {
    match &owner.account_name {
        Some(name) => format!("{} ({name})", owner.account_id),
        None => owner.account_id.clone(),
    }
}

#[cfg(unix)]
fn format_owner_user(owner: &EnrollmentOwner) -> String {
    match (&owner.user_name, &owner.user_email) {
        (Some(name), Some(email)) => format!("{} ({name}, {email})", owner.user_id),
        (Some(name), None) => format!("{} ({name})", owner.user_id),
        (None, Some(email)) => format!("{} ({email})", owner.user_id),
        (None, None) => owner.user_id.clone(),
    }
}

#[cfg(unix)]
const MAX_TERMINAL_LINE_BYTES: usize = 1024;

#[cfg(unix)]
enum TerminalLineOutcome {
    Line(String),
    Eof,
}

#[cfg(unix)]
fn ensure_interactive_stdin() -> Result<(), EnrollmentError> {
    if !io::stdin().is_terminal() {
        return Err(EnrollmentError::InteractiveTerminalRequired);
    }
    Ok(())
}

#[cfg(unix)]
fn reject_pre_supplied_confirmation() -> Result<(), EnrollmentError> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use rustix::io::{Errno, read};
    use rustix::termios::{QueueSelector, tcflush};

    let stdin = io::stdin();
    if !stdin.is_terminal() {
        return Err(EnrollmentError::InteractiveTerminalRequired);
    }

    let zero = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    loop {
        let mut fds = [PollFd::new(&stdin, PollFlags::IN)];
        match poll(&mut fds, Some(&zero)) {
            Ok(0) => {
                tcflush(&stdin, QueueSelector::IFlush)
                    .map_err(|_| EnrollmentError::TerminalReadFailed)?;
                return Ok(());
            }
            Ok(_) => {
                let revents = fds[0].revents();
                if revents.contains(PollFlags::IN) {
                    let mut byte = [0u8; 1];
                    match read(&stdin, &mut byte) {
                        Ok(0) | Err(Errno::IO) => {
                            return Err(EnrollmentError::ConfirmationDeclined);
                        }
                        Ok(_) => return Err(EnrollmentError::PreSuppliedConfirmation),
                        Err(Errno::INTR) => continue,
                        Err(_) => return Err(EnrollmentError::TerminalReadFailed),
                    }
                }
                if revents.contains(PollFlags::HUP) {
                    return Err(EnrollmentError::ConfirmationDeclined);
                }
                if revents.intersects(PollFlags::ERR | PollFlags::NVAL) {
                    return Err(EnrollmentError::TerminalReadFailed);
                }
                tcflush(&stdin, QueueSelector::IFlush)
                    .map_err(|_| EnrollmentError::TerminalReadFailed)?;
                return Ok(());
            }
            Err(Errno::INTR) => continue,
            Err(_) => return Err(EnrollmentError::TerminalReadFailed),
        }
    }
}

#[cfg(unix)]
fn finish_terminal_bytes(
    mut buf: Vec<u8>,
    eof: bool,
) -> Result<TerminalLineOutcome, EnrollmentError> {
    if eof {
        return Ok(TerminalLineOutcome::Eof);
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    let text = String::from_utf8(buf).map_err(|_| EnrollmentError::TerminalReadFailed)?;
    Ok(TerminalLineOutcome::Line(text))
}

#[cfg(unix)]
fn read_terminal_line_unix_blocking(
    deadline: Option<Instant>,
    stop: &AtomicBool,
) -> Result<TerminalLineOutcome, EnrollmentError> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use rustix::io::{Errno, read};

    let stdin = io::stdin();
    let mut buf = Vec::new();
    loop {
        if stop.load(Ordering::SeqCst) {
            return Err(EnrollmentError::Cancelled);
        }
        let timeout = match deadline {
            Some(limit) => {
                let now = Instant::now();
                if now >= limit {
                    return Err(EnrollmentError::Expired);
                }
                let rem = limit
                    .saturating_duration_since(now)
                    .min(Duration::from_millis(50));
                Timespec {
                    tv_sec: rem.as_secs() as _,
                    tv_nsec: rem.subsec_nanos() as _,
                }
            }
            None => Timespec {
                tv_sec: 0,
                tv_nsec: 50_000_000,
            },
        };

        let mut fds = [PollFd::new(&stdin, PollFlags::IN)];
        match poll(&mut fds, Some(&timeout)) {
            Ok(0) => continue,
            Err(Errno::INTR) => continue,
            Err(_) => return Err(EnrollmentError::TerminalReadFailed),
            Ok(_) => {
                let revents = fds[0].revents();
                if revents.contains(PollFlags::IN) {
                    let mut byte = [0u8; 1];
                    match read(&stdin, &mut byte) {
                        Ok(0) | Err(Errno::IO) => return finish_terminal_bytes(buf, true),
                        Err(Errno::INTR) => continue,
                        Err(_) => return Err(EnrollmentError::TerminalReadFailed),
                        Ok(_) => {
                            if byte[0] == b'\n' {
                                return finish_terminal_bytes(buf, false);
                            }
                            if buf.len() >= MAX_TERMINAL_LINE_BYTES {
                                return Err(EnrollmentError::TerminalInputTooLong);
                            }
                            buf.push(byte[0]);
                        }
                    }
                } else if revents.contains(PollFlags::HUP) {
                    return finish_terminal_bytes(buf, true);
                } else if revents.intersects(PollFlags::ERR | PollFlags::NVAL) {
                    return Err(EnrollmentError::TerminalReadFailed);
                }
            }
        }
    }
}

#[cfg(unix)]
async fn read_terminal_line<CancelFut>(
    deadline: Option<Instant>,
    cancel: &mut std::pin::Pin<&mut CancelFut>,
) -> Result<TerminalLineOutcome, EnrollmentError>
where
    CancelFut: Future<Output = ()>,
{
    let stop = Arc::new(AtomicBool::new(false));
    let stop_worker = Arc::clone(&stop);
    let mut handle = tokio::task::spawn_blocking(move || {
        read_terminal_line_unix_blocking(deadline, &stop_worker)
    });
    tokio::select! {
        biased;
        _ = cancel.as_mut() => {
            stop.store(true, Ordering::SeqCst);
            Err(EnrollmentError::Cancelled)
        }
        res = &mut handle => match res {
            Ok(outcome) => outcome,
            Err(_) => Err(EnrollmentError::TerminalReadFailed),
        },
    }
}

#[cfg(unix)]
fn write_stderr_prompt(text: &str) -> io::Result<()> {
    let mut stderr = io::stderr().lock();
    write!(stderr, "{text}")?;
    stderr.flush()
}

#[cfg(unix)]
fn write_prompt(json_mode: bool, text: &str) -> io::Result<()> {
    if json_mode {
        let mut stderr = io::stderr().lock();
        write!(stderr, "{text}")?;
        stderr.flush()
    } else {
        let mut stdout = io::stdout().lock();
        write!(stdout, "{text}")?;
        stdout.flush()
    }
}

#[cfg(unix)]
fn check_enrollment_token_not_reflected(
    values: &[Option<&str>],
    active_login_token: Option<&runewarp::cloud::AccessToken>,
) -> Result<(), EnrollmentError> {
    let Some(token) = active_login_token else {
        return Ok(());
    };
    let secret = token.expose_secret();
    if secret.is_empty() {
        return Ok(());
    }
    for value in values.iter().flatten() {
        if value.contains(secret) {
            return Err(EnrollmentError::SecretReflected("active_session_token"));
        }
    }
    Ok(())
}

#[cfg(unix)]
async fn run_enroll(
    config_path: Option<PathBuf>,
    origin: ManagementOrigin,
    args: CloudEnrollArgs,
    active_login_token: Option<&runewarp::cloud::AccessToken>,
) -> CommandResult {
    let environment = ConfigEnvironment::from_process(ConfigRole::Endpoint)?;
    let key_path =
        resolve_endpoint_identity_key_path(config_path, args.identity_key, &environment)?;
    let key = IdentityKey::read(&key_path)?;
    let identity = key.endpoint_identity();
    let comparison_fp = identity.comparison_fingerprint();

    let installation_store = InstallationStore::open_default()?;
    if let Some(existing) = installation_store.load()? {
        if existing.endpoint_identity != identity {
            return Err(format!(
                "refusing to replace existing installation binding at {}: already bound to Endpoint identity {} (installation {}, environment {}); Runewarp never silently replaces a bound identity",
                installation_store.binding_path().display(),
                existing.endpoint_identity,
                existing.installation_id,
                existing.origin
            )
            .into());
        }
        if existing.origin != origin.authority()
            || &existing.control != origin.expected_control_address()
        {
            return Err(format!(
                "refusing to move existing installation binding at {} from {} (Control {}) to {}; Runewarp never silently moves an existing binding",
                installation_store.binding_path().display(),
                existing.origin,
                existing.control,
                origin.authority()
            )
            .into());
        }
        return Err(format!(
            "refusing to replace existing installation binding at {}: Endpoint identity {} is already enrolled as installation {} for {} (Control {}); remove only the binding file if recovering missing metadata",
            installation_store.binding_path().display(),
            existing.endpoint_identity,
            existing.installation_id,
            existing.origin,
            existing.control
        )
        .into());
    }

    ensure_interactive_stdin()?;

    let cancel = login_cancelled()?;
    tokio::pin!(cancel);

    let requested_name = match args.name {
        Some(raw) => validate_installation_name(&raw)?,
        None => {
            let default_name = default_installation_name();
            write_prompt(args.json, &format!("Installation name [{default_name}]: "))?;
            match read_terminal_line(None, &mut cancel).await? {
                TerminalLineOutcome::Line(line) if line.trim().is_empty() => default_name,
                TerminalLineOutcome::Line(line) => validate_installation_name(&line)?,
                TerminalLineOutcome::Eof => return Err(EnrollmentError::TerminalInputClosed.into()),
            }
        }
    };

    let (config, poll_options) = build_client_settings()?;
    let client = ManagementClient::new(config);
    let metadata = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(EnrollmentError::Cancelled.into()),
        result = client.discover_metadata(&origin) => result?,
    };
    let started = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(EnrollmentError::Cancelled.into()),
        result = client.start_enrollment(&origin, &key, &requested_name) => result?,
    };

    check_enrollment_token_not_reflected(
        &[
            Some(started.enrollment_id.as_str()),
            Some(started.installation_name.as_str()),
            Some(started.user_code.as_str()),
            Some(started.verification_uri.as_str()),
            started
                .verification_uri_complete
                .as_ref()
                .map(|u| u.as_str()),
        ],
        active_login_token,
    )?;

    let mut prompt_block = String::new();
    {
        use std::fmt::Write as _;
        let _ = writeln!(
            prompt_block,
            "To enroll this Endpoint with {}:",
            metadata.issuer
        );
        let _ = writeln!(prompt_block);
        let _ = writeln!(
            prompt_block,
            "  Environment:            {}",
            metadata.issuer
        );
        let _ = writeln!(
            prompt_block,
            "  Control:                {}",
            metadata.runewarp_control
        );
        let _ = writeln!(
            prompt_block,
            "  Installation name:      {}",
            started.installation_name
        );
        let _ = writeln!(prompt_block, "  Comparison fingerprint: {comparison_fp}");
        let _ = writeln!(prompt_block, "  Endpoint identity:      {identity}");
        let _ = writeln!(
            prompt_block,
            "  Offline inspection:     runewarp identity show --identity-key {}",
            key_path.display()
        );
        let _ = writeln!(
            prompt_block,
            "  Verification URL:       {}",
            started.verification_uri
        );
        let _ = writeln!(
            prompt_block,
            "  User code:              {}",
            started.user_code
        );
        if let Some(complete_uri) = &started.verification_uri_complete {
            let _ = writeln!(prompt_block, "  Direct URL:             {complete_uri}");
        }
        let _ = writeln!(prompt_block);
        let _ = writeln!(prompt_block, "Waiting for approval from another device...");
    }
    write_prompt(args.json, &prompt_block)?;

    let (approved, deadline) = client
        .poll_enrollment_status(&origin, &key, &started, poll_options, &mut cancel)
        .await?;

    // Under `login --enroll`, ensure the server never reflects the newly issued login bearer token
    // in approval details or offered existing callers (the token is never sent to enrollment APIs).
    check_enrollment_token_not_reflected(
        &[
            Some(approved.enrollment_id.as_str()),
            Some(approved.installation_name.as_str()),
            Some(approved.owner.account_id.as_str()),
            approved.owner.account_name.as_deref(),
            Some(approved.owner.user_id.as_str()),
            approved.owner.user_email.as_deref(),
            approved.owner.user_name.as_deref(),
        ],
        active_login_token,
    )?;
    for candidate in &approved.available_callers {
        check_enrollment_token_not_reflected(
            &[
                Some(candidate.id.as_str()),
                Some(candidate.name.as_str()),
                Some(candidate.endpoint_identity.as_str()),
            ],
            active_login_token,
        )?;
    }

    let mut approval_block = String::new();
    {
        use std::fmt::Write as _;
        let _ = writeln!(approval_block);
        let _ = writeln!(
            approval_block,
            "Approval received. Verify these details before completing enrollment:"
        );
        let _ = writeln!(
            approval_block,
            "  Environment:            {}",
            metadata.issuer
        );
        let _ = writeln!(
            approval_block,
            "  Control:                {}",
            metadata.runewarp_control
        );
        let _ = writeln!(
            approval_block,
            "  Approving account:      {}",
            format_owner_account(&approved.owner)
        );
        let _ = writeln!(
            approval_block,
            "  Approving user:         {}",
            format_owner_user(&approved.owner)
        );
        if approved.installation_name != started.installation_name {
            let _ = writeln!(
                approval_block,
                "  Installation name:      {} (edited remotely from {})",
                approved.installation_name, started.installation_name
            );
        } else {
            let _ = writeln!(
                approval_block,
                "  Installation name:      {}",
                approved.installation_name
            );
        }
        let _ = writeln!(
            approval_block,
            "  User code:              {}",
            started.user_code
        );
        let _ = writeln!(approval_block, "  Comparison fingerprint: {comparison_fp}");
        let _ = writeln!(approval_block, "  Endpoint identity:      {identity}");
    }
    write_prompt(args.json, &approval_block)?;

    if Instant::now() >= deadline {
        return Err(EnrollmentError::Expired.into());
    }
    reject_pre_supplied_confirmation()?;

    write_prompt(
        args.json,
        "Confirm approving identity and complete enrollment? [y/N]: ",
    )?;

    let confirmation = read_terminal_line(Some(deadline), &mut cancel).await?;
    let confirmed = match confirmation {
        TerminalLineOutcome::Line(line) => {
            let trimmed = line.trim();
            trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes")
        }
        TerminalLineOutcome::Eof => false,
    };
    if !confirmed {
        return Err(EnrollmentError::ConfirmationDeclined.into());
    }

    let mut selected_callers: Vec<EnrollmentCallerCandidate> = Vec::new();
    if !approved.available_callers.is_empty() {
        let mut offer_block = String::new();
        {
            use std::fmt::Write as _;
            let _ = writeln!(offer_block);
            let _ = writeln!(
                offer_block,
                "Optional: existing enrolled Endpoints that may be granted directional Caller access TO this enrolling Endpoint ({}):",
                approved.installation_name
            );
            let _ = writeln!(
                offer_block,
                "  None are selected by default. Selected callers can open links to this Endpoint only (never reverse)."
            );
            let _ = writeln!(offer_block, "  {WILDCARD_SERVICE_WARNING}");
            for (idx, candidate) in approved.available_callers.iter().enumerate() {
                let _ = writeln!(
                    offer_block,
                    "  [{}] {} (ID: {}, version: {}, fingerprint: {}, identity: {})",
                    idx + 1,
                    candidate.name,
                    candidate.id,
                    candidate.version,
                    candidate.comparison_fingerprint,
                    candidate.endpoint_identity
                );
            }
        }
        write_prompt(args.json, &offer_block)?;

        if Instant::now() >= deadline {
            return Err(EnrollmentError::Expired.into());
        }
        reject_pre_supplied_confirmation()?;

        write_prompt(
            args.json,
            "Select existing callers by number (comma-separated, or press Enter for none) [none]: ",
        )?;

        let selection_line = match read_terminal_line(Some(deadline), &mut cancel).await? {
            TerminalLineOutcome::Line(line) => line,
            TerminalLineOutcome::Eof => return Err(EnrollmentError::TerminalInputClosed.into()),
        };
        let indices = parse_caller_selection(&selection_line, approved.available_callers.len())
            .map_err(|reason| format!("invalid caller selection: {reason}"))?;
        if !indices.is_empty() {
            selected_callers = indices
                .into_iter()
                .map(|i| approved.available_callers[i].clone())
                .collect();

            let mut grant_consent_block = String::new();
            {
                use std::fmt::Write as _;
                let _ = writeln!(grant_consent_block);
                let _ = writeln!(
                    grant_consent_block,
                    "Separate consent required to grant directional Caller access:"
                );
                let _ = writeln!(
                    grant_consent_block,
                    "  Target host: {} ({identity})",
                    approved.installation_name
                );
                for caller in &selected_callers {
                    let _ = writeln!(
                        grant_consent_block,
                        "  Caller -> Host: {} (ID: {}, version: {}, fingerprint: {}, identity: {}) -> {}",
                        caller.name,
                        caller.id,
                        caller.version,
                        caller.comparison_fingerprint,
                        caller.endpoint_identity,
                        approved.installation_name
                    );
                }
                let _ = writeln!(
                    grant_consent_block,
                    "  Directionality: Selected callers may initiate links to this Endpoint only. Reverse access is never inferred."
                );
                let _ = writeln!(grant_consent_block, "  {WILDCARD_SERVICE_WARNING}");
            }
            write_prompt(args.json, &grant_consent_block)?;

            if Instant::now() >= deadline {
                return Err(EnrollmentError::Expired.into());
            }
            reject_pre_supplied_confirmation()?;

            write_prompt(
                args.json,
                "Confirm granting directional caller access to the selected caller(s) above? [y/N]: ",
            )?;
            let caller_confirm = read_terminal_line(Some(deadline), &mut cancel).await?;
            let caller_confirmed = match caller_confirm {
                TerminalLineOutcome::Line(line) => {
                    let trimmed = line.trim();
                    trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes")
                }
                TerminalLineOutcome::Eof => false,
            };
            if !caller_confirmed {
                return Err(EnrollmentError::ConfirmationDeclined.into());
            }
        }
    }

    let grant_request_id = if selected_callers.is_empty() {
        None
    } else {
        Some(generate_request_id())
    };

    let verified = client
        .finalize_enrollment_with_callers_and_recovery(
            &origin,
            &metadata,
            &key,
            &approved,
            &started.enrollment_handle,
            &selected_callers,
            grant_request_id.as_deref(),
            deadline,
            poll_options,
            &mut cancel,
        )
        .await?;

    check_enrollment_token_not_reflected(
        &[
            Some(verified.installation_id.as_str()),
            Some(verified.installation_name.as_str()),
            Some(verified.owner.account_id.as_str()),
            verified.owner.account_name.as_deref(),
            Some(verified.owner.user_id.as_str()),
            verified.owner.user_email.as_deref(),
            verified.owner.user_name.as_deref(),
            verified.enrolled_at.as_deref(),
        ],
        active_login_token,
    )?;
    for granted in &verified.initial_caller_grants {
        check_enrollment_token_not_reflected(
            &[
                Some(granted.grant_id.as_str()),
                Some(granted.caller_endpoint_id.as_str()),
                Some(granted.caller_name.as_str()),
                Some(granted.caller_identity.as_str()),
            ],
            active_login_token,
        )?;
    }

    let binding = InstallationBinding::from_verified(&verified)?;
    let binding_path = installation_store
        .save_if_unchanged_with_cancel(None, &binding, &mut cancel)
        .await?;

    if args.json {
        write_json_stdout(&verified)?;
    } else {
        let mut stdout = io::stdout().lock();
        writeln!(stdout)?;
        writeln!(stdout, "Enrollment verified:")?;
        writeln!(stdout, "  Environment:            {}", verified.issuer)?;
        writeln!(stdout, "  Control:                {}", verified.control)?;
        writeln!(
            stdout,
            "  Installation ID:        {}",
            verified.installation_id
        )?;
        writeln!(
            stdout,
            "  Installation name:      {}",
            verified.installation_name
        )?;
        writeln!(
            stdout,
            "  Approving account:      {}",
            format_owner_account(&verified.owner)
        )?;
        writeln!(
            stdout,
            "  Approving user:         {}",
            format_owner_user(&verified.owner)
        )?;
        writeln!(
            stdout,
            "  Comparison fingerprint: {}",
            verified.comparison_fingerprint
        )?;
        writeln!(
            stdout,
            "  Endpoint identity:      {}",
            verified.endpoint_identity
        )?;
        if let Some(enrolled_at) = &verified.enrolled_at {
            writeln!(stdout, "  Enrolled at:            {enrolled_at}")?;
        }
        writeln!(
            stdout,
            "  Binding saved:          {}",
            binding_path.display()
        )?;
        if !verified.initial_caller_grants.is_empty() {
            writeln!(stdout, "  Initial caller grants:")?;
            for grant in &verified.initial_caller_grants {
                let enforcement = match grant.enforcement {
                    Some(GrantEnforcement::Pending) => "pending",
                    Some(GrantEnforcement::Enforced) => "enforced",
                    None => "unknown",
                };
                writeln!(
                    stdout,
                    "    {} (grant {}, version {}, {}, enforcement: {}) -> {}",
                    grant.caller_name,
                    grant.grant_id,
                    grant.caller_version,
                    grant.caller_identity,
                    enforcement,
                    verified.installation_name
                )?;
            }
        }
        stdout.flush()?;
    }

    Ok(())
}

#[cfg(not(unix))]
async fn run_enroll(
    config_path: Option<PathBuf>,
    _origin: ManagementOrigin,
    args: CloudEnrollArgs,
    _active_login_token: Option<&runewarp::cloud::AccessToken>,
) -> CommandResult {
    let environment = ConfigEnvironment::from_process(ConfigRole::Endpoint)?;
    let key_path =
        resolve_endpoint_identity_key_path(config_path, args.identity_key, &environment)?;
    let _ = IdentityKey::read(&key_path)?;
    Err(EnrollmentError::InteractiveTerminalRequired.into())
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

#[derive(Serialize)]
struct EndpointListJson {
    origin: String,
    endpoints: Vec<ManagedEndpoint>,
}

#[derive(Serialize)]
struct EndpointShowJson {
    origin: String,
    endpoint: ManagedEndpoint,
}

#[derive(Serialize)]
struct GrantListJson {
    origin: String,
    grants: Vec<CallerGrant>,
}

#[derive(Serialize)]
struct GrantCreateJson {
    origin: String,
    request_id: String,
    outcome: GrantCreateOutcome,
    reverse_access_inferred: bool,
    wildcard_service_warning: &'static str,
    grant: CallerGrant,
}

#[derive(Serialize)]
struct GrantRevokeJson {
    origin: String,
    request_id: String,
    grant: CallerGrant,
}

#[derive(Serialize)]
struct GatewayListJson {
    origin: String,
    gateways: Vec<ManagedGateway>,
}

#[derive(Serialize)]
struct GatewayShowJson {
    origin: String,
    gateway: ManagedGateway,
}

#[derive(Serialize)]
struct GatewayCreateJson {
    origin: String,
    request_id: String,
    outcome: GatewayCreateOutcome,
    published_services_count: usize,
    gateway: ManagedGateway,
}

#[derive(Serialize)]
struct GatewayPublishJson {
    origin: String,
    request_id: String,
    gateway: ManagedGateway,
    assignment: GatewayAssignment,
}

#[derive(Serialize)]
struct GatewayUnpublishJson {
    origin: String,
    request_id: String,
    status: AssignmentEnforcement,
    gateway: ManagedGateway,
    assignment: GatewayAssignment,
}

#[derive(Serialize)]
struct GatewayRetargetJson {
    origin: String,
    request_id: String,
    enforcement: GatewayEnforcement,
    #[serde(skip_serializing_if = "Option::is_none")]
    preserved_public_address: Option<String>,
    gateway: ManagedGateway,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    inactive_assignments: Vec<String>,
}

#[derive(Serialize)]
struct GatewayLifecycleJson {
    origin: String,
    request_id: String,
    enforcement: GatewayEnforcement,
    gateway: ManagedGateway,
}

fn validated_stored_session_id(session: &StoredSession) -> Option<String> {
    let secret = session.access_token.expose_secret();
    session
        .session_id
        .as_deref()
        .and_then(|value| validate_session_id(value.trim()).ok())
        .filter(|value| secret.is_empty() || !value.contains(secret))
        .map(str::to_owned)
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
                .or_else(|| validated_stored_session_id(session)),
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
            session_id: validated_stored_session_id(session),
            account: None,
            user: None,
        }
    }
}

fn format_cloud_command(base: &str, origin: &ManagementOrigin, explicit_cloud: bool) -> String {
    if explicit_cloud || origin.authority() != DEFAULT_MANAGEMENT_HOST {
        format!("{base} --cloud {}", origin.authority())
    } else {
        base.to_owned()
    }
}

fn format_login_hint(origin: &ManagementOrigin, explicit_cloud: bool) -> String {
    format_cloud_command("runewarp cloud login", origin, explicit_cloud)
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
    let validated_local_id = validated_stored_session_id(session);
    if let Some(session_id) = account
        .session_id
        .as_deref()
        .or(validated_local_id.as_deref())
    {
        writeln!(stdout, "Session: {session_id}")?;
    }
    Ok(())
}

async fn run_status(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    opts: CloudJsonArgs,
) -> CommandResult {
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
    let login_hint = format_login_hint(&origin, explicit_cloud);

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

async fn run_account_show(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    opts: CloudJsonArgs,
) -> CommandResult {
    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin, explicit_cloud);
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

async fn run_session_list(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    opts: CloudJsonArgs,
) -> CommandResult {
    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin, explicit_cloud);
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

fn format_revoke_retry_command(
    id: &str,
    origin: &ManagementOrigin,
    explicit_cloud: bool,
) -> String {
    let base = format_cloud_command("runewarp cloud session revoke", origin, explicit_cloud);
    if id.starts_with('-') {
        format!("{base} -- {id}")
    } else {
        format!("{base} {id}")
    }
}

fn format_endpoint_id_arg(id: &str) -> String {
    if id.starts_with('-') {
        format!("-- {id}")
    } else {
        id.to_owned()
    }
}

fn format_rename_retry_command(
    id: &str,
    name: &str,
    expected_version: u64,
    origin: &ManagementOrigin,
    explicit_cloud: bool,
) -> String {
    let base = format_cloud_command("runewarp cloud endpoint rename", origin, explicit_cloud);
    let quoted_name = if name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        name.to_owned()
    } else {
        format!("'{}'", name.replace('\'', "'\\''"))
    };
    if id.starts_with('-') || name.starts_with('-') {
        format!("{base} --expected-version {expected_version} -- {id} {quoted_name}")
    } else {
        format!("{base} --expected-version {expected_version} {id} {quoted_name}")
    }
}

fn format_endpoint_lifecycle_label(endpoint: &ManagedEndpoint) -> &'static str {
    match (endpoint.lifecycle, endpoint.enforcement) {
        (EndpointLifecycle::Active, _) => "active",
        (EndpointLifecycle::Retired, Some(EndpointEnforcement::Pending)) => {
            "retired (enforcement pending)"
        }
        (EndpointLifecycle::Retired, Some(EndpointEnforcement::Enforced)) => "retired (enforced)",
        (EndpointLifecycle::Retired, None) => "retired",
    }
}

fn write_endpoint_detail_human(
    stdout: &mut impl Write,
    origin: &str,
    endpoint: &ManagedEndpoint,
) -> io::Result<()> {
    writeln!(stdout, "Origin:                 {origin}")?;
    writeln!(stdout, "Endpoint ID:            {}", endpoint.id)?;
    writeln!(stdout, "Name:                   {}", endpoint.name)?;
    writeln!(stdout, "Version:                {}", endpoint.version)?;
    writeln!(
        stdout,
        "Lifecycle:              {}",
        endpoint.lifecycle.as_str()
    )?;
    if let Some(enforcement) = endpoint.enforcement {
        match enforcement {
            EndpointEnforcement::Pending => writeln!(
                stdout,
                "Enforcement:            pending (server is applying retirement to live sessions)"
            )?,
            EndpointEnforcement::Enforced => {
                writeln!(stdout, "Enforcement:            enforced")?;
            }
        }
    }
    writeln!(
        stdout,
        "Comparison fingerprint: {}",
        endpoint.comparison_fingerprint
    )?;
    writeln!(
        stdout,
        "Endpoint identity:      {}",
        endpoint.endpoint_identity
    )?;
    writeln!(
        stdout,
        "Connection:             {}",
        endpoint.connection.state.display_label()
    )?;
    if let Some(detail) = &endpoint.connection.detail {
        writeln!(stdout, "Connection detail:      {detail}")?;
    }
    if let Some(last_seen) = &endpoint.connection.last_seen_at {
        writeln!(stdout, "Last seen:              {last_seen}")?;
    }
    let services_text = if endpoint.last_known_inventory.services.is_empty() {
        "(none)".to_owned()
    } else {
        endpoint.last_known_inventory.services.join(", ")
    };
    writeln!(stdout, "Last-known inventory:   {services_text}")?;
    writeln!(
        stdout,
        "Inventory freshness:    {}",
        endpoint.last_known_inventory.freshness.as_str()
    )?;
    if let Some(reported_at) = &endpoint.last_known_inventory.reported_at {
        writeln!(stdout, "Inventory reported:     {reported_at}")?;
    }
    if let Some(enrolled_at) = &endpoint.enrolled_at {
        writeln!(stdout, "Enrolled at:            {enrolled_at}")?;
    }
    if let Some(retired_at) = &endpoint.retired_at {
        writeln!(stdout, "Retired at:             {retired_at}")?;
    }
    if let Some(local_peer) = &endpoint.local_peer {
        writeln!(
            stdout,
            "Local Peer entry (copy manually into config.toml; Runewarp never edits local pins):"
        )?;
        for line in local_peer.toml.lines() {
            writeln!(stdout, "  {line}")?;
        }
        writeln!(stdout, "  CLI flag: {}", local_peer.flag)?;
    }
    Ok(())
}

fn map_endpoint_client_error(
    error: ManagementClientError,
    action: &str,
    retry_cmd: &str,
    origin: &ManagementOrigin,
    explicit_cloud: bool,
) -> Box<dyn std::error::Error> {
    let login_hint = format_login_hint(origin, explicit_cloud);
    match error {
        ManagementClientError::EndpointApi(EndpointApiError::RecentVerificationRequired) => {
            format!(
                "{action} requires recent verification (expired proof); run `{login_hint}` and then explicitly retry `{retry_cmd}`"
            )
            .into()
        }
        ManagementClientError::EndpointApi(EndpointApiError::Unauthorized { status }) => format!(
            "management session for {} is unauthorized or revoked (HTTP {status}); run `{login_hint}` to sign in again",
            origin.authority()
        )
        .into(),
        other => other.into(),
    }
}

async fn run_endpoint_list(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    opts: CloudJsonArgs,
) -> CommandResult {
    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin, explicit_cloud);
    let Some(session) = store.load(&origin)? else {
        return Err(format!(
            "not signed in to {}; run `{login_hint}`",
            origin.authority()
        )
        .into());
    };

    let (config, _) = build_client_settings()?;
    let client = ManagementClient::new(config);
    let retry_cmd = format_cloud_command("runewarp cloud endpoint list", &origin, explicit_cloud);
    let endpoints = client
        .list_endpoints(&origin, &session.access_token)
        .await
        .map_err(|error| {
            map_endpoint_client_error(
                error,
                "listing Endpoints",
                &retry_cmd,
                &origin,
                explicit_cloud,
            )
        })?;

    if opts.json {
        write_json_stdout(&EndpointListJson {
            origin: session.origin,
            endpoints,
        })?;
        return Ok(());
    }

    let mut stdout = io::stdout().lock();
    if endpoints.is_empty() {
        writeln!(stdout, "No enrolled Endpoints for {}.", session.origin)?;
        return Ok(());
    }

    writeln!(
        stdout,
        "ID  NAME  VER  LIFECYCLE  CONNECTION  LAST_KNOWN_INVENTORY  FRESHNESS  FINGERPRINT"
    )?;
    for ep in &endpoints {
        let services = if ep.last_known_inventory.services.is_empty() {
            "-".to_owned()
        } else {
            ep.last_known_inventory.services.join(",")
        };
        writeln!(
            stdout,
            "{}  {}  {}  {}  {}  {services}  {}  {}",
            ep.id,
            ep.name,
            ep.version,
            format_endpoint_lifecycle_label(ep),
            ep.connection.state.display_label(),
            ep.last_known_inventory.freshness.as_str(),
            ep.comparison_fingerprint
        )?;
    }
    Ok(())
}

async fn run_endpoint_show(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    args: CloudEndpointShowArgs,
) -> CommandResult {
    validate_endpoint_id(&args.id)?;

    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin, explicit_cloud);
    let Some(session) = store.load(&origin)? else {
        return Err(format!(
            "not signed in to {}; run `{login_hint}`",
            origin.authority()
        )
        .into());
    };

    let (config, _) = build_client_settings()?;
    let client = ManagementClient::new(config);
    let retry_cmd = format!(
        "{} {}",
        format_cloud_command("runewarp cloud endpoint show", &origin, explicit_cloud),
        format_endpoint_id_arg(&args.id)
    );
    let endpoint = client
        .get_endpoint(&origin, &session.access_token, &args.id)
        .await
        .map_err(|error| {
            map_endpoint_client_error(
                error,
                &format!("inspecting Endpoint `{}`", args.id),
                &retry_cmd,
                &origin,
                explicit_cloud,
            )
        })?;

    if args.json {
        write_json_stdout(&EndpointShowJson {
            origin: session.origin,
            endpoint,
        })?;
        return Ok(());
    }

    let mut stdout = io::stdout().lock();
    write_endpoint_detail_human(&mut stdout, &session.origin, &endpoint)?;
    Ok(())
}

async fn run_endpoint_rename(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    args: CloudEndpointRenameArgs,
) -> CommandResult {
    validate_endpoint_id(&args.id)?;
    let valid_name =
        validate_installation_name(&args.name).map_err(|_| EndpointApiError::InvalidName)?;
    validate_expected_version(args.expected_version)?;

    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin, explicit_cloud);
    let Some(session) = store.load(&origin)? else {
        return Err(format!(
            "not signed in to {}; run `{login_hint}`",
            origin.authority()
        )
        .into());
    };

    let (config, _) = build_client_settings()?;
    let client = ManagementClient::new(config);
    let retry_cmd = format_rename_retry_command(
        &args.id,
        &valid_name,
        args.expected_version,
        &origin,
        explicit_cloud,
    );
    let endpoint = client
        .rename_endpoint(
            &origin,
            &session.access_token,
            &args.id,
            &valid_name,
            args.expected_version,
        )
        .await
        .map_err(|error| {
            map_endpoint_client_error(
                error,
                &format!("renaming Endpoint `{}`", args.id),
                &retry_cmd,
                &origin,
                explicit_cloud,
            )
        })?;

    if args.json {
        write_json_stdout(&EndpointShowJson {
            origin: session.origin,
            endpoint,
        })?;
        return Ok(());
    }

    let mut stdout = io::stdout().lock();
    writeln!(
        stdout,
        "Renamed Endpoint {} to {} (version {}).",
        endpoint.id, endpoint.name, endpoint.version
    )?;
    writeln!(stdout, "Endpoint identity: {}", endpoint.endpoint_identity)?;
    Ok(())
}

fn map_retire_terminal_error(error: EnrollmentError) -> Box<dyn std::error::Error> {
    match error {
        EnrollmentError::InteractiveTerminalRequired => {
            "Endpoint retirement requires an interactive terminal for confirmation".into()
        }
        EnrollmentError::PreSuppliedConfirmation => {
            "Endpoint retirement aborted: pre-supplied terminal input is not allowed before the confirmation prompt is displayed"
                .into()
        }
        EnrollmentError::ConfirmationDeclined => "Endpoint retirement cancelled".into(),
        EnrollmentError::TerminalInputClosed => {
            "Endpoint retirement cancelled: terminal input closed".into()
        }
        EnrollmentError::TerminalInputTooLong => {
            "Endpoint retirement cancelled: terminal input exceeded the maximum line length".into()
        }
        EnrollmentError::TerminalReadFailed => {
            "Endpoint retirement cancelled: failed to read confirmation from terminal".into()
        }
        EnrollmentError::Cancelled => "Endpoint retirement cancelled".into(),
        other => other.into(),
    }
}

#[cfg(unix)]
async fn run_endpoint_retire(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    args: CloudEndpointRetireArgs,
) -> CommandResult {
    validate_endpoint_id(&args.id)?;
    if let Some(expected_version) = args.expected_version {
        validate_expected_version(expected_version)?;
    }

    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin, explicit_cloud);
    let Some(session) = store.load(&origin)? else {
        return Err(format!(
            "not signed in to {}; run `{login_hint}`",
            origin.authority()
        )
        .into());
    };

    ensure_interactive_stdin().map_err(map_retire_terminal_error)?;

    let cancel = login_cancelled()?;
    tokio::pin!(cancel);

    let (config, _) = build_client_settings()?;
    let client = ManagementClient::new(config);
    let retry_cmd = match args.expected_version {
        Some(ver) => format!(
            "{} --expected-version {ver} {}",
            format_cloud_command("runewarp cloud endpoint retire", &origin, explicit_cloud),
            format_endpoint_id_arg(&args.id)
        ),
        None => format!(
            "{} {}",
            format_cloud_command("runewarp cloud endpoint retire", &origin, explicit_cloud),
            format_endpoint_id_arg(&args.id)
        ),
    };

    let fetched = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(map_retire_terminal_error(EnrollmentError::Cancelled)),
        result = client.get_endpoint(&origin, &session.access_token, &args.id) => result.map_err(|error| {
            map_endpoint_client_error(
                error,
                &format!("retiring Endpoint `{}`", args.id),
                &retry_cmd,
                &origin,
                explicit_cloud,
            )
        })?,
    };

    if fetched.lifecycle == EndpointLifecycle::Retired {
        return Err(EndpointApiError::AlreadyRetired.into());
    }
    if let Some(expected_version) = args.expected_version
        && fetched.version != expected_version
    {
        return Err(EndpointApiError::VersionConflict.into());
    }

    let mut prompt_block = String::new();
    {
        use std::fmt::Write as _;
        let _ = writeln!(
            prompt_block,
            "You are about to permanently retire this enrolled Endpoint:"
        );
        let _ = writeln!(prompt_block, "  Origin:                 {}", session.origin);
        let _ = writeln!(prompt_block, "  Endpoint ID:            {}", fetched.id);
        let _ = writeln!(prompt_block, "  Current name:           {}", fetched.name);
        let _ = writeln!(
            prompt_block,
            "  Version:                {}",
            fetched.version
        );
        let _ = writeln!(
            prompt_block,
            "  Comparison fingerprint: {}",
            fetched.comparison_fingerprint
        );
        let _ = writeln!(
            prompt_block,
            "  Endpoint identity:      {}",
            fetched.endpoint_identity
        );
        let _ = writeln!(
            prompt_block,
            "Retirement is permanent and never rotates keys or modifies local config or Peer pins."
        );
    }
    write_prompt(args.json, &prompt_block)?;

    reject_pre_supplied_confirmation().map_err(map_retire_terminal_error)?;

    write_prompt(
        args.json,
        &format!(
            "Type the exact current name ({}) to confirm retirement: ",
            fetched.name
        ),
    )?;

    let typed = match read_terminal_line(None, &mut cancel)
        .await
        .map_err(map_retire_terminal_error)?
    {
        TerminalLineOutcome::Line(line) => line,
        TerminalLineOutcome::Eof => {
            return Err(map_retire_terminal_error(
                EnrollmentError::TerminalInputClosed,
            ));
        }
    };
    if typed != fetched.name {
        return Err(
            "Endpoint retirement cancelled: typed name did not match the Endpoint's exact current name"
                .into(),
        );
    }

    // Recheck immutable ID, version, name, and identity before committing retirement, while
    // continuing to honor SIGINT/SIGTERM cancellation so an interrupted slow recheck never
    // proceeds to POST /retire.
    let rechecked = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(map_retire_terminal_error(EnrollmentError::Cancelled)),
        result = client.get_endpoint(&origin, &session.access_token, &fetched.id) => result.map_err(|error| {
            map_endpoint_client_error(
                error,
                &format!("retiring Endpoint `{}`", fetched.id),
                &retry_cmd,
                &origin,
                explicit_cloud,
            )
        })?,
    };

    if rechecked.lifecycle == EndpointLifecycle::Retired {
        return Err(EndpointApiError::AlreadyRetired.into());
    }
    if rechecked.id != fetched.id
        || rechecked.version != fetched.version
        || rechecked.name != fetched.name
        || rechecked.endpoint_identity != fetched.endpoint_identity
    {
        return Err(
            "Endpoint retirement aborted: Endpoint changed while confirming (ID, version, name, or identity no longer matches); inspect the Endpoint again before retrying"
                .into(),
        );
    }

    let retired = client
        .retire_endpoint(
            &origin,
            &session.access_token,
            &rechecked.id,
            rechecked.version,
            &rechecked.name,
            &rechecked.endpoint_identity,
        )
        .await
        .map_err(|error| {
            map_endpoint_client_error(
                error,
                &format!("retiring Endpoint `{}`", rechecked.id),
                &retry_cmd,
                &origin,
                explicit_cloud,
            )
        })?;

    if args.json {
        write_json_stdout(&EndpointShowJson {
            origin: session.origin,
            endpoint: retired,
        })?;
        return Ok(());
    }

    let mut stdout = io::stdout().lock();
    writeln!(stdout)?;
    writeln!(
        stdout,
        "Retired Endpoint {} ({}, version {}).",
        retired.id, retired.name, retired.version
    )?;
    writeln!(stdout, "Endpoint identity: {}", retired.endpoint_identity)?;
    match retired.enforcement {
        Some(EndpointEnforcement::Pending) => writeln!(
            stdout,
            "Enforcement: pending (live tunnel disconnection and grant revocation are applied by the server)."
        )?,
        Some(EndpointEnforcement::Enforced) => {
            writeln!(stdout, "Enforcement: enforced.")?;
        }
        None => {}
    }
    Ok(())
}

#[cfg(not(unix))]
async fn run_endpoint_retire(
    _origin: ManagementOrigin,
    _explicit_cloud: bool,
    args: CloudEndpointRetireArgs,
) -> CommandResult {
    validate_endpoint_id(&args.id)?;
    if let Some(expected_version) = args.expected_version {
        validate_expected_version(expected_version)?;
    }
    Err(map_retire_terminal_error(
        EnrollmentError::InteractiveTerminalRequired,
    ))
}

fn format_shell_quoted_arg(value: &str) -> String {
    if value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

fn format_gateway_create_hint(origin: &ManagementOrigin, explicit_cloud: bool) -> String {
    format!(
        "{} --endpoint <ENDPOINT_ID>",
        format_cloud_command("runewarp cloud gateway create", origin, explicit_cloud)
    )
}

fn format_gateway_create_retry_command(
    endpoint_id: &str,
    name: Option<&str>,
    endpoint_version: Option<u64>,
    request_id: Option<&str>,
    origin: &ManagementOrigin,
    explicit_cloud: bool,
) -> String {
    let mut cmd = format_cloud_command("runewarp cloud gateway create", origin, explicit_cloud);
    cmd.push_str(&format!(" --endpoint {endpoint_id}"));
    if let Some(n) = name {
        cmd.push_str(&format!(" --name {}", format_shell_quoted_arg(n)));
    }
    if let Some(ver) = endpoint_version {
        cmd.push_str(&format!(" --endpoint-version {ver}"));
    }
    if let Some(req_id) = request_id {
        cmd.push_str(&format!(" --request-id {req_id}"));
    }
    cmd
}

fn format_gateway_rename_retry_command(
    id: &str,
    name: &str,
    expected_version: u64,
    origin: &ManagementOrigin,
    explicit_cloud: bool,
) -> String {
    let base = format_cloud_command("runewarp cloud gateway rename", origin, explicit_cloud);
    let quoted_name = format_shell_quoted_arg(name);
    if id.starts_with('-') || name.starts_with('-') {
        format!("{base} --expected-version {expected_version} -- {id} {quoted_name}")
    } else {
        format!("{base} --expected-version {expected_version} {id} {quoted_name}")
    }
}

fn write_gateway_detail_human(
    stdout: &mut impl Write,
    origin: &str,
    gateway: &ManagedGateway,
) -> io::Result<()> {
    writeln!(stdout, "Origin:                 {origin}")?;
    writeln!(stdout, "Gateway ID:             {}", gateway.id)?;
    writeln!(stdout, "Name:                   {}", gateway.name)?;
    writeln!(stdout, "Version:                {}", gateway.version)?;
    writeln!(
        stdout,
        "State:                  {}",
        gateway.state.display_label()
    )?;
    if let Some(enforcement) = gateway.enforcement {
        writeln!(stdout, "Enforcement:            {}", enforcement.as_str())?;
    }
    if let Some(addr) = &gateway.public_address {
        writeln!(stdout, "Public address:         {addr}")?;
    } else {
        writeln!(stdout, "Public address:         (pending allocation)")?;
    }
    if let Some(alloc) = &gateway.allocation_id {
        writeln!(stdout, "Allocation ID:          {alloc}")?;
    }
    if let Some(detail) = &gateway.status_detail {
        writeln!(stdout, "Status detail:          {detail}")?;
    }
    writeln!(
        stdout,
        "Target Endpoint:        {} (ID: {}, version: {})",
        gateway.target_endpoint.name, gateway.target_endpoint.id, gateway.target_endpoint.version
    )?;
    writeln!(
        stdout,
        "Comparison fingerprint: {}",
        gateway.target_endpoint.comparison_fingerprint
    )?;
    writeln!(
        stdout,
        "Endpoint identity:      {}",
        gateway.target_endpoint.endpoint_identity
    )?;
    if gateway.published_services.is_empty() {
        writeln!(stdout, "Published Services:     none")?;
    } else {
        writeln!(
            stdout,
            "Published Services:     {}",
            gateway.published_services.join(", ")
        )?;
    }
    if let Some(created_at) = &gateway.created_at {
        writeln!(stdout, "Created at:             {created_at}")?;
    }
    if let Some(updated_at) = &gateway.updated_at {
        writeln!(stdout, "Updated at:             {updated_at}")?;
    }
    if let Some(suspended_at) = &gateway.suspended_at {
        writeln!(stdout, "Suspended at:           {suspended_at}")?;
    }
    Ok(())
}

fn map_gateway_client_error(
    error: ManagementClientError,
    action: &str,
    retry_cmd: &str,
    origin: &ManagementOrigin,
    explicit_cloud: bool,
    suggest_create_on_not_found: bool,
) -> Box<dyn std::error::Error> {
    let login_hint = format_login_hint(origin, explicit_cloud);
    let create_hint = format_gateway_create_hint(origin, explicit_cloud);
    match error {
        ManagementClientError::GatewayApi(GatewayApiError::RecentVerificationRequired)
        | ManagementClientError::EndpointApi(EndpointApiError::RecentVerificationRequired)
        | ManagementClientError::Api(ManagementApiError::RecentVerificationRequired) => {
            format!(
                "{action} requires recent verification (expired proof); run `{login_hint}` and then explicitly retry `{retry_cmd}`"
            )
            .into()
        }
        ManagementClientError::GatewayApi(GatewayApiError::Unauthorized { status })
        | ManagementClientError::EndpointApi(EndpointApiError::Unauthorized { status })
        | ManagementClientError::Api(ManagementApiError::Unauthorized { status }) => format!(
            "management session for {} is unauthorized or revoked (HTTP {status}); run `{login_hint}` to sign in again",
            origin.authority()
        )
        .into(),
        ManagementClientError::GatewayApi(GatewayApiError::NotFound)
            if suggest_create_on_not_found =>
        {
            format!(
                "Gateway target not found for {}; create one explicitly with `{create_hint}`",
                origin.authority()
            )
            .into()
        }
        ManagementClientError::GatewayApi(GatewayApiError::NotFound) => format!(
            "selected Endpoint or Gateway API resource not found while {action} on {}",
            origin.authority()
        )
        .into(),
        ManagementClientError::GatewayApi(GatewayApiError::UncertainReply { request_id }) => {
            format!(
                "{action} received an uncertain reply (request ID: {request_id}); the server may have already applied the change. Retry with the original request identity: `{retry_cmd}`"
            )
            .into()
        }
        ManagementClientError::GatewayApi(GatewayApiError::CancelledUncertain { request_id }) => {
            format!(
                "{action} was cancelled after dispatch (request ID: {request_id}); the server may have already applied the change. Retry with the original request identity: `{retry_cmd}`"
            )
            .into()
        }
        other => other.into(),
    }
}

async fn run_gateway_list(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    opts: CloudJsonArgs,
) -> CommandResult {
    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin, explicit_cloud);
    let Some(session) = store.load(&origin)? else {
        return Err(format!(
            "not signed in to {}; run `{login_hint}`",
            origin.authority()
        )
        .into());
    };

    let (config, _) = build_client_settings()?;
    let client = ManagementClient::new(config);
    let retry_cmd = format_cloud_command("runewarp cloud gateway list", &origin, explicit_cloud);
    let gateways = client
        .list_gateways(&origin, &session.access_token)
        .await
        .map_err(|error| {
            map_gateway_client_error(
                error,
                "listing Gateways",
                &retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?;

    if opts.json {
        write_json_stdout(&GatewayListJson {
            origin: session.origin,
            gateways,
        })?;
        return Ok(());
    }

    let mut stdout = io::stdout().lock();
    if gateways.is_empty() {
        let create_hint = format_gateway_create_hint(&origin, explicit_cloud);
        writeln!(stdout, "No Gateway targets exist for {}.", session.origin)?;
        writeln!(
            stdout,
            "Create one explicitly with `{create_hint}` (selecting an enrolled Endpoint ID)."
        )?;
        return Ok(());
    }

    writeln!(
        stdout,
        "ID  NAME  VER  STATE  PUBLIC_ADDRESS  TARGET_ENDPOINT (ID, VER, FINGERPRINT)"
    )?;
    for gw in &gateways {
        let addr = gw.public_address.as_deref().unwrap_or("-");
        let state_label = if gw.enforcement == Some(GatewayEnforcement::Pending) {
            format!("{} (enforcement pending)", gw.state.display_label())
        } else {
            gw.state.display_label().to_owned()
        };
        writeln!(
            stdout,
            "{}  {}  {}  {}  {addr}  {} ({}, v{}, {})",
            gw.id,
            gw.name,
            gw.version,
            state_label,
            gw.target_endpoint.name,
            gw.target_endpoint.id,
            gw.target_endpoint.version,
            gw.target_endpoint.comparison_fingerprint,
        )?;
    }
    Ok(())
}

async fn run_gateway_show(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    args: CloudGatewayShowArgs,
) -> CommandResult {
    validate_gateway_id(&args.id)?;

    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin, explicit_cloud);
    let Some(session) = store.load(&origin)? else {
        return Err(format!(
            "not signed in to {}; run `{login_hint}`",
            origin.authority()
        )
        .into());
    };

    let (config, _) = build_client_settings()?;
    let client = ManagementClient::new(config);
    let retry_cmd = format!(
        "{} {}",
        format_cloud_command("runewarp cloud gateway show", &origin, explicit_cloud),
        format_endpoint_id_arg(&args.id)
    );
    let gateway = client
        .get_gateway(&origin, &session.access_token, &args.id)
        .await
        .map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("inspecting Gateway `{}`", args.id),
                &retry_cmd,
                &origin,
                explicit_cloud,
                true,
            )
        })?;

    if args.json {
        write_json_stdout(&GatewayShowJson {
            origin: session.origin,
            gateway,
        })?;
        return Ok(());
    }

    let mut stdout = io::stdout().lock();
    write_gateway_detail_human(&mut stdout, &session.origin, &gateway)?;
    if gateway.state == GatewayState::ProvisioningFailed {
        let create_cmd = format_gateway_create_retry_command(
            &gateway.target_endpoint.id,
            Some(&gateway.name),
            None,
            None,
            &origin,
            explicit_cloud,
        );
        writeln!(stdout)?;
        writeln!(
            stdout,
            "Note: Provisioning failed, but the Gateway allocation is retained. Retry with `{create_cmd} --request-id <REQUEST_ID>`."
        )?;
    }
    Ok(())
}

async fn run_gateway_create(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    args: CloudGatewayCreateArgs,
) -> CommandResult {
    validate_endpoint_id(&args.endpoint)?;
    let valid_name = match args.name {
        Some(ref raw) => {
            Some(validate_installation_name(raw).map_err(|_| GatewayApiError::InvalidName)?)
        }
        None => None,
    };
    if let Some(ver) = args.endpoint_version {
        validate_expected_version(ver)?;
    }
    let request_id = match args.request_id {
        Some(ref id) => validate_request_id(id)
            .map_err(|_| GatewayApiError::InvalidRequestId)?
            .to_owned(),
        None => generate_request_id(),
    };

    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin, explicit_cloud);
    let Some(session) = store.load(&origin)? else {
        return Err(format!(
            "not signed in to {}; run `{login_hint}`",
            origin.authority()
        )
        .into());
    };

    let cancel = login_cancelled()?;
    tokio::pin!(cancel);

    let (config, poll_options) = build_client_settings()?;
    let client = ManagementClient::new(config);
    let retry_cmd = format_gateway_create_retry_command(
        &args.endpoint,
        valid_name.as_deref(),
        args.endpoint_version,
        Some(&request_id),
        &origin,
        explicit_cloud,
    );

    // Fetch the explicitly selected enrolled Endpoint to verify its identity and version
    // (never inferred from the CLI machine's local installation or identity key).
    let target_ep = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.get_endpoint(&origin, &session.access_token, &args.endpoint) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("inspecting enrolled Endpoint `{}`", args.endpoint),
                &retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?,
    };

    if target_ep.lifecycle == EndpointLifecycle::Retired {
        return Err(GatewayApiError::EndpointRetired.into());
    }
    if let Some(expected_ver) = args.endpoint_version
        && target_ep.version != expected_ver
    {
        return Err(GatewayApiError::VersionConflict.into());
    }

    let spec = GatewayCreateSpec {
        endpoint_id: &target_ep.id,
        endpoint_expected_version: target_ep.version,
        endpoint_expected_identity: &target_ep.endpoint_identity,
        name: valid_name.as_deref(),
    };

    let created = client
        .create_gateway_with_recovery(
            &origin,
            &session.access_token,
            &request_id,
            &spec,
            poll_options,
            &mut cancel,
        )
        .await
        .map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("creating Gateway for Endpoint `{}`", target_ep.id),
                &retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?;

    if args.json {
        write_json_stdout(&GatewayCreateJson {
            origin: session.origin,
            request_id: created.request_id,
            outcome: created.outcome,
            published_services_count: created.gateway.published_services.len(),
            gateway: created.gateway,
        })?;
        return Ok(());
    }

    let mut stdout = io::stdout().lock();
    match created.outcome {
        GatewayCreateOutcome::Created => writeln!(
            stdout,
            "Created Gateway {} (version {}, request ID: {}).",
            created.gateway.id, created.gateway.version, created.request_id
        )?,
        GatewayCreateOutcome::Reused => writeln!(
            stdout,
            "Reused existing Gateway allocation {} (version {}, request ID: {}).",
            created.gateway.id, created.gateway.version, created.request_id
        )?,
    }
    write_gateway_detail_human(&mut stdout, &session.origin, &created.gateway)?;
    writeln!(
        stdout,
        "Note: Creating a Gateway publishes no Service. Verify the target Endpoint identity above before assigning hostnames."
    )?;
    if created.gateway.state == GatewayState::ProvisioningFailed {
        writeln!(
            stdout,
            "Provisioning failed, but the allocation is retained. Retry with: `{retry_cmd}`"
        )?;
    }
    Ok(())
}

async fn run_gateway_rename(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    args: CloudGatewayRenameArgs,
) -> CommandResult {
    validate_gateway_id(&args.id)?;
    let valid_name =
        validate_installation_name(&args.name).map_err(|_| GatewayApiError::InvalidName)?;
    validate_expected_version(args.expected_version)?;

    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin, explicit_cloud);
    let Some(session) = store.load(&origin)? else {
        return Err(format!(
            "not signed in to {}; run `{login_hint}`",
            origin.authority()
        )
        .into());
    };

    let (config, _) = build_client_settings()?;
    let client = ManagementClient::new(config);
    let retry_cmd = format_gateway_rename_retry_command(
        &args.id,
        &valid_name,
        args.expected_version,
        &origin,
        explicit_cloud,
    );
    let gateway = client
        .rename_gateway(
            &origin,
            &session.access_token,
            &args.id,
            &valid_name,
            args.expected_version,
        )
        .await
        .map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("renaming Gateway `{}`", args.id),
                &retry_cmd,
                &origin,
                explicit_cloud,
                true,
            )
        })?;

    if args.json {
        write_json_stdout(&GatewayShowJson {
            origin: session.origin,
            gateway,
        })?;
        return Ok(());
    }

    let mut stdout = io::stdout().lock();
    writeln!(
        stdout,
        "Renamed Gateway {} to {} (version {}).",
        gateway.id, gateway.name, gateway.version
    )?;
    if let Some(addr) = &gateway.public_address {
        writeln!(stdout, "Public address:    {addr} (preserved)")?;
    }
    writeln!(
        stdout,
        "Target Endpoint:   {} ({}, {})",
        gateway.target_endpoint.name,
        gateway.target_endpoint.id,
        gateway.target_endpoint.endpoint_identity
    )?;
    Ok(())
}

fn format_gateway_publish_retry_command(
    service: &str,
    gateway_id: Option<&str>,
    hostname: Option<&str>,
    http_redirect: bool,
    request_id: Option<&str>,
    origin: &ManagementOrigin,
    explicit_cloud: bool,
) -> String {
    let mut cmd = format_cloud_command("runewarp cloud gateway publish", origin, explicit_cloud);
    if let Some(gw) = gateway_id {
        cmd.push_str(&format!(" --gateway {gw}"));
    }
    if let Some(host) = hostname {
        cmd.push_str(&format!(" --hostname {}", format_shell_quoted_arg(host)));
    }
    if !http_redirect {
        cmd.push_str(" --http-redirect false");
    }
    if let Some(req_id) = request_id {
        cmd.push_str(&format!(" --request-id {req_id}"));
    }
    cmd.push_str(&format!(" {service}"));
    cmd
}

fn format_gateway_unpublish_retry_command(
    hostname: &str,
    gateway_id: Option<&str>,
    assignment_id: Option<&str>,
    request_id: Option<&str>,
    origin: &ManagementOrigin,
    explicit_cloud: bool,
) -> String {
    let mut cmd = format_cloud_command("runewarp cloud gateway unpublish", origin, explicit_cloud);
    if let Some(gw) = gateway_id {
        cmd.push_str(&format!(" --gateway {gw}"));
    }
    if let Some(asgn) = assignment_id {
        cmd.push_str(&format!(" --assignment-id {asgn}"));
    }
    if let Some(req_id) = request_id {
        cmd.push_str(&format!(" --request-id {req_id}"));
    }
    cmd.push_str(&format!(" {}", format_shell_quoted_arg(hostname)));
    cmd
}

fn format_signed_in_user_label(account: &AccountIdentity) -> String {
    match (&account.user_name, &account.user_email) {
        (Some(name), Some(email)) => format!("{name} <{email}> ({})", account.user_id),
        (Some(name), None) => format!("{name} ({})", account.user_id),
        (None, Some(email)) => format!("{email} ({})", account.user_id),
        (None, None) => account.user_id.clone(),
    }
}

fn format_account_owner_label(account: &AccountIdentity) -> String {
    match &account.account_name {
        Some(name) => format!("{name} ({})", account.account_id),
        None => account.account_id.clone(),
    }
}

#[cfg(unix)]
async fn resolve_selected_gateway(
    client: &ManagementClient,
    origin: &ManagementOrigin,
    token: &runewarp::cloud::AccessToken,
    explicit_gateway_id: Option<&str>,
    action: &str,
    retry_cmd: &str,
    explicit_cloud: bool,
) -> Result<ManagedGateway, Box<dyn std::error::Error>> {
    if let Some(gw_id) = explicit_gateway_id {
        return client
            .get_gateway(origin, token, gw_id)
            .await
            .map_err(|error| {
                map_gateway_client_error(error, action, retry_cmd, origin, explicit_cloud, true)
            });
    }
    let gateways = client.list_gateways(origin, token).await.map_err(|error| {
        map_gateway_client_error(error, action, retry_cmd, origin, explicit_cloud, false)
    })?;
    match gateways.len() {
        0 => {
            let create_hint = format_gateway_create_hint(origin, explicit_cloud);
            Err(format!(
                "no Gateway targets exist for {}; create one explicitly with `{create_hint}`",
                origin.authority()
            )
            .into())
        }
        1 => Ok(gateways.into_iter().next().expect("checked len == 1")),
        _ => {
            let choices = gateways
                .iter()
                .map(|gw| format!("{} ({})", gw.id, gw.name))
                .collect::<Vec<_>>()
                .join(", ");
            Err(format!(
                "multiple Gateways exist for {} ({choices}); pass `--gateway <ID>` to select one explicitly",
                origin.authority()
            )
            .into())
        }
    }
}

#[cfg(unix)]
async fn run_gateway_publish(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    args: CloudGatewayPublishArgs,
) -> CommandResult {
    validate_service_name(&args.service)?;
    if let Some(ref gw_id) = args.gateway {
        validate_gateway_id(gw_id)?;
    }
    let custom_hostname = match args.hostname {
        Some(ref raw) => Some(
            raw.parse::<PublicHostnamePattern>()
                .map_err(|_| GatewayApiError::InvalidHostname)?,
        ),
        None => None,
    };
    let request_id = match args.request_id {
        Some(ref id) => validate_request_id(id)
            .map_err(|_| GatewayApiError::InvalidRequestId)?
            .to_owned(),
        None => generate_request_id(),
    };

    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin, explicit_cloud);
    let Some(session) = store.load(&origin)? else {
        return Err(format!(
            "not signed in to {}; run `{login_hint}`",
            origin.authority()
        )
        .into());
    };

    ensure_interactive_stdin().map_err(|e| map_grant_terminal_error("Hostname publication", e))?;

    let cancel = login_cancelled()?;
    tokio::pin!(cancel);

    let (config, poll_options) = build_client_settings()?;
    let client = ManagementClient::new(config);
    let custom_host_str = custom_hostname.as_ref().map(ToString::to_string);
    let initial_retry_cmd = format_gateway_publish_retry_command(
        &args.service,
        args.gateway.as_deref(),
        custom_host_str.as_deref(),
        args.http_redirect,
        Some(&request_id),
        &origin,
        explicit_cloud,
    );

    let account = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.get_account(&origin, &session.access_token) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                "verifying signed-in account",
                &initial_retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?,
    };

    let gateway = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = resolve_selected_gateway(
            &client,
            &origin,
            &session.access_token,
            args.gateway.as_deref(),
            "resolving Gateway target",
            &initial_retry_cmd,
            explicit_cloud,
        ) => result?,
    };

    let retry_cmd = format_gateway_publish_retry_command(
        &args.service,
        Some(&gateway.id),
        custom_host_str.as_deref(),
        args.http_redirect,
        Some(&request_id),
        &origin,
        explicit_cloud,
    );

    let endpoint = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.get_endpoint(&origin, &session.access_token, &gateway.target_endpoint.id) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("inspecting target Endpoint `{}`", gateway.target_endpoint.id),
                &retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?,
    };

    if endpoint.id != gateway.target_endpoint.id
        || endpoint.endpoint_identity != gateway.target_endpoint.endpoint_identity
    {
        return Err(
            "Gateway target Endpoint identity does not match live Endpoint record; inspect the Gateway before retrying"
                .into(),
        );
    }
    if endpoint.lifecycle == EndpointLifecycle::Retired {
        return Err(GatewayApiError::EndpointRetired.into());
    }
    if endpoint.last_known_inventory.freshness != InventoryFreshness::Fresh {
        return Err(GatewayApiError::StaleInventory.into());
    }
    if !endpoint
        .last_known_inventory
        .services
        .iter()
        .any(|s| s == &args.service)
    {
        return Err(GatewayApiError::ServiceNotOptedIn.into());
    }

    let (target_hostname, hostname_kind, hostname_kind_label) = match custom_hostname {
        Some(pattern) => {
            let label = if pattern.is_wildcard() {
                "single-label wildcard"
            } else {
                "custom hostname"
            };
            (pattern, AssignmentHostnameKind::Custom, label)
        }
        None => {
            let Some(ref public_addr) = gateway.public_address else {
                return Err(format!(
                    "Gateway `{}` has no allocated public address yet (state: {}); wait for provisioning to complete before publishing a provider hostname",
                    gateway.id,
                    gateway.state.display_label()
                )
                .into());
            };
            let provider_name = format!("{}.{}", args.service, public_addr);
            let pattern: PublicHostnamePattern = provider_name
                .parse()
                .map_err(|_| GatewayApiError::InvalidHostname)?;
            (
                pattern,
                AssignmentHostnameKind::Provider,
                "provider hostname",
            )
        }
    };

    let redirect_label = if args.http_redirect {
        "HTTP -> HTTPS redirect enabled"
    } else {
        "HTTP -> HTTPS redirect disabled"
    };

    let mut prompt_block = String::new();
    {
        use std::fmt::Write as _;
        let _ = writeln!(prompt_block, "You are about to publish this hostname:");
        let _ = writeln!(prompt_block, "  Origin:                 {}", session.origin);
        let _ = writeln!(
            prompt_block,
            "  Signed-in identity:     {}",
            format_signed_in_user_label(&account)
        );
        let _ = writeln!(
            prompt_block,
            "  Account owner:          {}",
            format_account_owner_label(&account)
        );
        if let Some(cell_ver) = gateway.cell_edit_version {
            let _ = writeln!(
                prompt_block,
                "  Gateway:                {} ({}, v{}, cell edit v{})",
                gateway.name, gateway.id, gateway.version, cell_ver
            );
        } else {
            let _ = writeln!(
                prompt_block,
                "  Gateway:                {} ({}, v{})",
                gateway.name, gateway.id, gateway.version
            );
        }
        let _ = writeln!(
            prompt_block,
            "  Target Endpoint:        {} ({}, v{})",
            endpoint.name, endpoint.id, endpoint.version
        );
        let _ = writeln!(
            prompt_block,
            "  Target fingerprint:     {} ({})",
            endpoint.comparison_fingerprint, endpoint.endpoint_identity
        );
        let _ = writeln!(
            prompt_block,
            "  Service:                {} (opted-in inventory: fresh)",
            args.service
        );
        let _ = writeln!(
            prompt_block,
            "  Address:                {} ({hostname_kind_label})",
            target_hostname
        );
        let _ = writeln!(prompt_block, "  Redirect behavior:      {redirect_label}");
        let _ = writeln!(
            prompt_block,
            "  Note:                   Publishing this address does not modify other assigned names or local configuration."
        );
    }
    write_stderr_prompt(&prompt_block)?;

    reject_pre_supplied_confirmation()
        .map_err(|e| map_grant_terminal_error("Hostname publication", e))?;

    write_stderr_prompt(&format!(
        "Confirm publishing {} -> {} on Gateway {} ({})? [y/N]: ",
        target_hostname, args.service, gateway.name, gateway.id
    ))?;

    let confirmed = match read_terminal_line(None, &mut cancel)
        .await
        .map_err(|e| map_grant_terminal_error("Hostname publication", e))?
    {
        TerminalLineOutcome::Line(line) => {
            let trimmed = line.trim();
            trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes")
        }
        TerminalLineOutcome::Eof => false,
    };
    if !confirmed {
        return Err(map_grant_terminal_error(
            "Hostname publication",
            EnrollmentError::ConfirmationDeclined,
        ));
    }

    // Pre-commit recheck: stop and require reconfirmation on stale versions, stale inventory,
    // or target changes.
    let rechecked_gw = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.get_gateway(&origin, &session.access_token, &gateway.id) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("rechecking Gateway `{}`", gateway.id),
                &retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?,
    };
    let rechecked_ep = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.get_endpoint(&origin, &session.access_token, &rechecked_gw.target_endpoint.id) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("rechecking target Endpoint `{}`", rechecked_gw.target_endpoint.id),
                &retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?,
    };

    if rechecked_gw.id != gateway.id
        || rechecked_gw.version != gateway.version
        || rechecked_gw.state != gateway.state
        || rechecked_gw.cell_edit_version != gateway.cell_edit_version
        || rechecked_gw.public_address != gateway.public_address
        || rechecked_gw.target_endpoint.id != gateway.target_endpoint.id
        || rechecked_gw.target_endpoint.version != gateway.target_endpoint.version
        || rechecked_gw.target_endpoint.endpoint_identity
            != gateway.target_endpoint.endpoint_identity
        || rechecked_ep.id != endpoint.id
        || rechecked_ep.version != endpoint.version
        || rechecked_ep.endpoint_identity != endpoint.endpoint_identity
        || rechecked_ep.lifecycle != EndpointLifecycle::Active
    {
        return Err(
            "Hostname publication aborted: Gateway or target Endpoint changed while confirming (stale version or target change); re-run to inspect and reconfirm"
                .into(),
        );
    }
    if rechecked_ep.last_known_inventory.freshness != InventoryFreshness::Fresh {
        return Err(GatewayApiError::StaleInventory.into());
    }
    if !rechecked_ep
        .last_known_inventory
        .services
        .iter()
        .any(|s| s == &args.service)
    {
        return Err(GatewayApiError::ServiceNotOptedIn.into());
    }

    let spec = PublishAssignmentSpec {
        gateway_id: &rechecked_gw.id,
        gateway_expected_version: rechecked_gw.version,
        cell_edit_version: rechecked_gw.cell_edit_version,
        target_endpoint_id: &rechecked_ep.id,
        target_endpoint_expected_version: rechecked_ep.version,
        target_endpoint_expected_identity: &rechecked_ep.endpoint_identity,
        service: &args.service,
        hostname: &target_hostname,
        hostname_kind,
        http_redirect: args.http_redirect,
    };

    let published = client
        .publish_gateway_assignment_with_recovery(
            &origin,
            &session.access_token,
            &request_id,
            &spec,
            poll_options,
            &mut cancel,
        )
        .await
        .map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("publishing hostname `{target_hostname}`"),
                &retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?;

    if args.json {
        write_json_stdout(&GatewayPublishJson {
            origin: session.origin,
            request_id: published.request_id,
            gateway: rechecked_gw,
            assignment: published.assignment,
        })?;
        return Ok(());
    }

    let mut stdout = io::stdout().lock();
    writeln!(
        stdout,
        "Published {} -> {} on Gateway {} ({}) (assignment ID: {}, version {}, request ID: {}).",
        published.assignment.hostname,
        published.assignment.service,
        rechecked_gw.name,
        rechecked_gw.id,
        published.assignment.id,
        published.assignment.version,
        published.request_id
    )?;
    writeln!(
        stdout,
        "  Target Endpoint:   {} ({}, {})",
        rechecked_ep.name, rechecked_ep.id, rechecked_ep.endpoint_identity
    )?;
    writeln!(stdout, "  Redirect behavior: {redirect_label}")?;
    match published.assignment.enforcement {
        Some(AssignmentEnforcement::Pending) => {
            writeln!(
                stdout,
                "  Enforcement:       pending (server is applying this assignment to live Relays)."
            )?;
        }
        Some(AssignmentEnforcement::Enforced) => {
            writeln!(stdout, "  Enforcement:       enforced.")?;
        }
        None => {}
    }
    Ok(())
}

#[cfg(not(unix))]
async fn run_gateway_publish(
    _origin: ManagementOrigin,
    _explicit_cloud: bool,
    args: CloudGatewayPublishArgs,
) -> CommandResult {
    validate_service_name(&args.service)?;
    if let Some(ref gw_id) = args.gateway {
        validate_gateway_id(gw_id)?;
    }
    if let Some(ref raw) = args.hostname {
        raw.parse::<PublicHostnamePattern>()
            .map_err(|_| GatewayApiError::InvalidHostname)?;
    }
    if let Some(ref id) = args.request_id {
        validate_request_id(id).map_err(|_| GatewayApiError::InvalidRequestId)?;
    }
    Err(map_grant_terminal_error(
        "Hostname publication",
        EnrollmentError::InteractiveTerminalRequired,
    ))
}

#[cfg(unix)]
async fn run_gateway_unpublish(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    args: CloudGatewayUnpublishArgs,
) -> CommandResult {
    let requested_hostname: PublicHostnamePattern = args
        .hostname
        .parse()
        .map_err(|_| GatewayApiError::InvalidHostname)?;
    if let Some(ref gw_id) = args.gateway {
        validate_gateway_id(gw_id)?;
    }
    if let Some(ref asgn_id) = args.assignment_id {
        validate_assignment_id(asgn_id)?;
    }
    let request_id = match args.request_id {
        Some(ref id) => validate_request_id(id)
            .map_err(|_| GatewayApiError::InvalidRequestId)?
            .to_owned(),
        None => generate_request_id(),
    };

    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin, explicit_cloud);
    let Some(session) = store.load(&origin)? else {
        return Err(format!(
            "not signed in to {}; run `{login_hint}`",
            origin.authority()
        )
        .into());
    };

    ensure_interactive_stdin().map_err(|e| map_grant_terminal_error("Hostname withdrawal", e))?;

    let cancel = login_cancelled()?;
    tokio::pin!(cancel);

    let (config, poll_options) = build_client_settings()?;
    let client = ManagementClient::new(config);
    let normalized_host = requested_hostname.to_string();
    let initial_retry_cmd = format_gateway_unpublish_retry_command(
        &normalized_host,
        args.gateway.as_deref(),
        args.assignment_id.as_deref(),
        Some(&request_id),
        &origin,
        explicit_cloud,
    );

    let account = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.get_account(&origin, &session.access_token) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                "verifying signed-in account",
                &initial_retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?,
    };

    let gateway = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = resolve_selected_gateway(
            &client,
            &origin,
            &session.access_token,
            args.gateway.as_deref(),
            "resolving Gateway target",
            &initial_retry_cmd,
            explicit_cloud,
        ) => result?,
    };

    let assignments = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.list_gateway_assignments(&origin, &session.access_token, &gateway.id) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("listing assignments for Gateway `{}`", gateway.id),
                &initial_retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?,
    };

    let target_assignment = find_assignment_for_withdrawal(
        &assignments,
        &requested_hostname,
        args.assignment_id.as_deref(),
    )?
    .clone();

    if target_assignment.lifecycle == AssignmentLifecycle::Withdrawn {
        if args.assignment_id.is_some() && args.request_id.is_some() {
            let enforcement = target_assignment
                .enforcement
                .unwrap_or(AssignmentEnforcement::Enforced);
            if args.json {
                write_json_stdout(&GatewayUnpublishJson {
                    origin: session.origin,
                    request_id,
                    status: enforcement,
                    gateway,
                    assignment: target_assignment,
                })?;
                return Ok(());
            }
            let mut stdout = io::stdout().lock();
            match enforcement {
                AssignmentEnforcement::Pending => {
                    writeln!(
                        stdout,
                        "Withdrawal already saved; enforcement is pending for {} (assignment ID: {}, version {}, request ID: {}).",
                        target_assignment.hostname,
                        target_assignment.id,
                        target_assignment.version,
                        request_id
                    )?;
                    writeln!(
                        stdout,
                        "  Status:          pending withdrawal (server is removing this hostname from live Relays and Endpoint)."
                    )?;
                }
                AssignmentEnforcement::Enforced => {
                    writeln!(
                        stdout,
                        "Withdrawal already confirmed (enforced) for {} (assignment ID: {}, version {}, request ID: {}).",
                        target_assignment.hostname,
                        target_assignment.id,
                        target_assignment.version,
                        request_id
                    )?;
                    writeln!(
                        stdout,
                        "  Status:          confirmed completion (enforced)."
                    )?;
                }
            }
            writeln!(
                stdout,
                "  Gateway:         {} ({})",
                gateway.name, gateway.id
            )?;
            writeln!(
                stdout,
                "  Target Endpoint: {} ({}, {})",
                gateway.target_endpoint.name,
                gateway.target_endpoint.id,
                gateway.target_endpoint.endpoint_identity
            )?;
            return Ok(());
        }
        return Err(GatewayApiError::AlreadyWithdrawn.into());
    }

    let retry_cmd = format_gateway_unpublish_retry_command(
        &normalized_host,
        Some(&gateway.id),
        Some(&target_assignment.id),
        Some(&request_id),
        &origin,
        explicit_cloud,
    );

    let redirect_label = if target_assignment.http_redirect {
        "HTTP -> HTTPS redirect enabled"
    } else {
        "HTTP -> HTTPS redirect disabled"
    };

    let mut prompt_block = String::new();
    {
        use std::fmt::Write as _;
        let _ = writeln!(prompt_block, "You are about to withdraw this hostname:");
        let _ = writeln!(prompt_block, "  Origin:                 {}", session.origin);
        let _ = writeln!(
            prompt_block,
            "  Signed-in identity:     {}",
            format_signed_in_user_label(&account)
        );
        let _ = writeln!(
            prompt_block,
            "  Account owner:          {}",
            format_account_owner_label(&account)
        );
        if let Some(cell_ver) = gateway.cell_edit_version {
            let _ = writeln!(
                prompt_block,
                "  Gateway:                {} ({}, v{}, cell edit v{})",
                gateway.name, gateway.id, gateway.version, cell_ver
            );
        } else {
            let _ = writeln!(
                prompt_block,
                "  Gateway:                {} ({}, v{})",
                gateway.name, gateway.id, gateway.version
            );
        }
        let _ = writeln!(
            prompt_block,
            "  Target Endpoint:        {} ({}, v{})",
            gateway.target_endpoint.name,
            gateway.target_endpoint.id,
            gateway.target_endpoint.version
        );
        let _ = writeln!(
            prompt_block,
            "  Target fingerprint:     {} ({})",
            gateway.target_endpoint.comparison_fingerprint,
            gateway.target_endpoint.endpoint_identity
        );
        let _ = writeln!(
            prompt_block,
            "  Assignment ID:          {} (v{})",
            target_assignment.id, target_assignment.version
        );
        let _ = writeln!(
            prompt_block,
            "  Service:                {}",
            target_assignment.service
        );
        let _ = writeln!(
            prompt_block,
            "  Address:                {}",
            target_assignment.hostname
        );
        let _ = writeln!(prompt_block, "  Redirect behavior:      {redirect_label}");
        let _ = writeln!(
            prompt_block,
            "  Note:                   Withdrawing this address preserves other assigned hostnames and private Peer access."
        );
    }
    write_stderr_prompt(&prompt_block)?;

    reject_pre_supplied_confirmation()
        .map_err(|e| map_grant_terminal_error("Hostname withdrawal", e))?;

    write_stderr_prompt(&format!(
        "Confirm withdrawing {} (assignment {}) from Gateway {} ({})? [y/N]: ",
        target_assignment.hostname, target_assignment.id, gateway.name, gateway.id
    ))?;

    let confirmed = match read_terminal_line(None, &mut cancel)
        .await
        .map_err(|e| map_grant_terminal_error("Hostname withdrawal", e))?
    {
        TerminalLineOutcome::Line(line) => {
            let trimmed = line.trim();
            trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes")
        }
        TerminalLineOutcome::Eof => false,
    };
    if !confirmed {
        return Err(map_grant_terminal_error(
            "Hostname withdrawal",
            EnrollmentError::ConfirmationDeclined,
        ));
    }

    // Pre-commit recheck: verify Gateway, target Endpoint, and exact immutable assignment ID/version.
    let rechecked_gw = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.get_gateway(&origin, &session.access_token, &gateway.id) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("rechecking Gateway `{}`", gateway.id),
                &retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?,
    };
    let rechecked_assignments = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.list_gateway_assignments(&origin, &session.access_token, &rechecked_gw.id) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("rechecking assignments for Gateway `{}`", rechecked_gw.id),
                &retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?,
    };

    if rechecked_gw.id != gateway.id
        || rechecked_gw.version != gateway.version
        || rechecked_gw.state != gateway.state
        || rechecked_gw.cell_edit_version != gateway.cell_edit_version
        || rechecked_gw.target_endpoint.id != gateway.target_endpoint.id
        || rechecked_gw.target_endpoint.version != gateway.target_endpoint.version
        || rechecked_gw.target_endpoint.endpoint_identity
            != gateway.target_endpoint.endpoint_identity
    {
        return Err(
            "Hostname withdrawal aborted: Gateway or target Endpoint changed while confirming (stale version or target change); re-run to inspect and reconfirm"
                .into(),
        );
    }

    let rechecked_assignment = find_assignment_for_withdrawal(
        &rechecked_assignments,
        &requested_hostname,
        Some(&target_assignment.id),
    )?;
    if rechecked_assignment.id != target_assignment.id
        || rechecked_assignment.version != target_assignment.version
        || rechecked_assignment.lifecycle != target_assignment.lifecycle
        || rechecked_assignment.service != target_assignment.service
        || rechecked_assignment.hostname != target_assignment.hostname
    {
        return Err(
            "Hostname withdrawal aborted: assignment changed while confirming (stale version or replacement assignment); re-run to inspect and reconfirm"
                .into(),
        );
    }

    let spec = WithdrawAssignmentSpec {
        gateway_id: &rechecked_gw.id,
        gateway_expected_version: rechecked_gw.version,
        cell_edit_version: rechecked_gw.cell_edit_version,
        target_endpoint_id: &rechecked_gw.target_endpoint.id,
        target_endpoint_expected_version: rechecked_gw.target_endpoint.version,
        target_endpoint_expected_identity: &rechecked_gw.target_endpoint.endpoint_identity,
        assignment_id: &rechecked_assignment.id,
        assignment_expected_version: rechecked_assignment.version,
        hostname: &rechecked_assignment.hostname,
    };

    let withdrawn = client
        .withdraw_gateway_assignment_with_recovery(
            &origin,
            &session.access_token,
            &request_id,
            &spec,
            poll_options,
            &mut cancel,
        )
        .await
        .map_err(|error| {
            map_gateway_client_error(
                error,
                &format!(
                    "withdrawing hostname `{}` (assignment `{}`)",
                    rechecked_assignment.hostname, rechecked_assignment.id
                ),
                &retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?;

    if args.json {
        write_json_stdout(&GatewayUnpublishJson {
            origin: session.origin,
            request_id: withdrawn.request_id,
            status: withdrawn.enforcement,
            gateway: rechecked_gw,
            assignment: withdrawn.assignment,
        })?;
        return Ok(());
    }

    let mut stdout = io::stdout().lock();
    match withdrawn.enforcement {
        AssignmentEnforcement::Pending => {
            writeln!(
                stdout,
                "Withdrawal saved; enforcement is pending for {} (assignment ID: {}, version {}, request ID: {}).",
                withdrawn.assignment.hostname,
                withdrawn.assignment.id,
                withdrawn.assignment.version,
                withdrawn.request_id
            )?;
            writeln!(
                stdout,
                "  Status:          pending withdrawal (server is removing this hostname from live Relays and Endpoint)."
            )?;
        }
        AssignmentEnforcement::Enforced => {
            writeln!(
                stdout,
                "Withdrawal confirmed (enforced) for {} (assignment ID: {}, version {}, request ID: {}).",
                withdrawn.assignment.hostname,
                withdrawn.assignment.id,
                withdrawn.assignment.version,
                withdrawn.request_id
            )?;
            writeln!(
                stdout,
                "  Status:          confirmed completion (enforced)."
            )?;
        }
    }
    writeln!(
        stdout,
        "  Gateway:         {} ({})",
        rechecked_gw.name, rechecked_gw.id
    )?;
    writeln!(
        stdout,
        "  Target Endpoint: {} ({}, {})",
        rechecked_gw.target_endpoint.name,
        rechecked_gw.target_endpoint.id,
        rechecked_gw.target_endpoint.endpoint_identity
    )?;
    Ok(())
}

#[cfg(not(unix))]
async fn run_gateway_unpublish(
    _origin: ManagementOrigin,
    _explicit_cloud: bool,
    args: CloudGatewayUnpublishArgs,
) -> CommandResult {
    args.hostname
        .parse::<PublicHostnamePattern>()
        .map_err(|_| GatewayApiError::InvalidHostname)?;
    if let Some(ref gw_id) = args.gateway {
        validate_gateway_id(gw_id)?;
    }
    if let Some(ref asgn_id) = args.assignment_id {
        validate_assignment_id(asgn_id)?;
    }
    if let Some(ref id) = args.request_id {
        validate_request_id(id).map_err(|_| GatewayApiError::InvalidRequestId)?;
    }
    Err(map_grant_terminal_error(
        "Hostname withdrawal",
        EnrollmentError::InteractiveTerminalRequired,
    ))
}

fn format_gateway_target_retry_command(
    gateway_id: &str,
    endpoint_id: &str,
    expected_version: Option<u64>,
    endpoint_version: Option<u64>,
    request_id: Option<&str>,
    origin: &ManagementOrigin,
    explicit_cloud: bool,
) -> String {
    let mut cmd = format_cloud_command("runewarp cloud gateway target", origin, explicit_cloud);
    cmd.push_str(&format!(" --endpoint {endpoint_id}"));
    if let Some(ver) = expected_version {
        cmd.push_str(&format!(" --expected-version {ver}"));
    }
    if let Some(ep_ver) = endpoint_version {
        cmd.push_str(&format!(" --endpoint-version {ep_ver}"));
    }
    if let Some(req_id) = request_id {
        cmd.push_str(&format!(" --request-id {req_id}"));
    }
    cmd.push_str(&format!(" {gateway_id}"));
    cmd
}

fn format_gateway_lifecycle_retry_command(
    subcommand: &str,
    gateway_id: &str,
    expected_version: Option<u64>,
    request_id: Option<&str>,
    origin: &ManagementOrigin,
    explicit_cloud: bool,
) -> String {
    let mut cmd = format_cloud_command(
        &format!("runewarp cloud gateway {subcommand}"),
        origin,
        explicit_cloud,
    );
    if let Some(ver) = expected_version {
        cmd.push_str(&format!(" --expected-version {ver}"));
    }
    if let Some(req_id) = request_id {
        cmd.push_str(&format!(" --request-id {req_id}"));
    }
    cmd.push_str(&format!(" {gateway_id}"));
    cmd
}

#[cfg(unix)]
fn format_endpoint_connection_summary(endpoint: Option<&ManagedEndpoint>) -> String {
    match endpoint {
        Some(ep) => {
            let base = ep.connection.state.display_label();
            if ep.connection.state == EndpointConnectionState::Disconnected
                || ep.connection.state == EndpointConnectionState::NeverConnected
            {
                format!("{base} (offline; public traffic cannot reach this Endpoint)")
            } else {
                base.to_owned()
            }
        }
        None => {
            "unavailable (Endpoint record not found; proceeding with Gateway snapshot)".to_owned()
        }
    }
}

#[cfg(unix)]
fn write_assignments_eligibility_preview(
    prompt_block: &mut String,
    assignments: &[GatewayAssignment],
    target_endpoint: Option<&ManagedEndpoint>,
    target_label: &str,
) {
    use std::fmt::Write as _;

    let active: Vec<&GatewayAssignment> = assignments
        .iter()
        .filter(|a| a.lifecycle == AssignmentLifecycle::Active)
        .collect();
    if active.is_empty() {
        let _ = writeln!(prompt_block, "  Affected hostnames:     none");
        return;
    }

    let mut missing_services = Vec::new();
    let _ = writeln!(prompt_block, "  Affected hostnames ({}):", active.len());
    for assignment in &active {
        let status = match target_endpoint {
            Some(ep) => {
                let opted_in = ep
                    .last_known_inventory
                    .services
                    .iter()
                    .any(|svc| svc == &assignment.service);
                if opted_in {
                    match ep.last_known_inventory.freshness {
                        InventoryFreshness::Fresh => "eligible (opted in, fresh inventory)",
                        InventoryFreshness::Stale => {
                            "listed in stale inventory (may be out of date)"
                        }
                        InventoryFreshness::Unknown => {
                            "listed in unknown-freshness inventory (may be out of date)"
                        }
                    }
                } else {
                    if !missing_services.contains(&assignment.service) {
                        missing_services.push(assignment.service.clone());
                    }
                    "MISSING or not opted in on target (will remain inactive)"
                }
            }
            None => "target inventory unavailable",
        };
        let _ = writeln!(
            prompt_block,
            "    - {} -> Service `{}` [{}]",
            assignment.hostname, assignment.service, status
        );
    }

    if let Some(ep) = target_endpoint
        && ep.last_known_inventory.freshness != InventoryFreshness::Fresh
    {
        let _ = writeln!(
            prompt_block,
            "  Inventory warning:      {target_label} Service inventory is {}; Service eligibility may be out of date.",
            ep.last_known_inventory.freshness.as_str()
        );
    }
    if !missing_services.is_empty() {
        let _ = writeln!(
            prompt_block,
            "  Eligibility gap:        Service(s) not opted in on {target_label}: {}. Unmatched assignments will remain inactive until those Services set `managed-hostnames = true` and reload.",
            missing_services.join(", ")
        );
    }
}

#[cfg(unix)]
async fn run_gateway_target(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    args: CloudGatewayTargetArgs,
) -> CommandResult {
    let gateway_id = validate_gateway_id(&args.id)?.to_owned();
    let new_endpoint_id = validate_endpoint_id(&args.endpoint)
        .map_err(|_| GatewayApiError::InvalidEndpointId)?
        .to_owned();
    if let Some(ver) = args.expected_version {
        validate_expected_version(ver).map_err(|_| GatewayApiError::InvalidExpectedVersion)?;
    }
    if let Some(ep_ver) = args.endpoint_version {
        validate_expected_version(ep_ver).map_err(|_| GatewayApiError::InvalidExpectedVersion)?;
    }
    let supplied_request_id = args.request_id.is_some();
    let request_id = match args.request_id {
        Some(ref id) => validate_request_id(id)
            .map_err(|_| GatewayApiError::InvalidRequestId)?
            .to_owned(),
        None => generate_request_id(),
    };

    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin, explicit_cloud);
    let Some(session) = store.load(&origin)? else {
        return Err(format!(
            "not signed in to {}; run `{login_hint}`",
            origin.authority()
        )
        .into());
    };

    ensure_interactive_stdin().map_err(|e| map_grant_terminal_error("Gateway move", e))?;

    let cancel = login_cancelled()?;
    tokio::pin!(cancel);

    let (config, poll_options) = build_client_settings()?;
    let client = ManagementClient::new(config);
    let initial_retry_cmd = format_gateway_target_retry_command(
        &gateway_id,
        &new_endpoint_id,
        args.expected_version,
        args.endpoint_version,
        Some(&request_id),
        &origin,
        explicit_cloud,
    );

    let account = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.get_account(&origin, &session.access_token) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                "verifying signed-in account",
                &initial_retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?,
    };

    let gateway = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.get_gateway(&origin, &session.access_token, &gateway_id) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("inspecting Gateway `{gateway_id}`"),
                &initial_retry_cmd,
                &origin,
                explicit_cloud,
                true,
            )
        })?,
    };

    if gateway.state == GatewayState::Deleted {
        return Err(GatewayApiError::AlreadyDeleted.into());
    }
    let is_pending_stale_replay = supplied_request_id
        && gateway.enforcement == Some(GatewayEnforcement::Pending)
        && args
            .expected_version
            .is_some_and(|expected_ver| gateway.version > expected_ver);
    let is_already_moved_same_target = gateway.target_endpoint.id == new_endpoint_id
        && gateway.enforcement != Some(GatewayEnforcement::Pending);
    if is_already_moved_same_target || is_pending_stale_replay {
        if !supplied_request_id {
            return Err(GatewayApiError::SameTargetEndpoint.into());
        }
        if let Some(expected_ver) = args.expected_version
            && gateway.version < expected_ver
        {
            return Err(GatewayApiError::StaleResponse(
                "Gateway version is older than expected_version",
            )
            .into());
        }
        let replay_expected_version = args.expected_version.unwrap_or(gateway.version);
        let fetched_target_ep = if gateway.target_endpoint.id == new_endpoint_id {
            None
        } else {
            Some(tokio::select! {
                biased;
                _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
                result = client.get_endpoint(&origin, &session.access_token, &new_endpoint_id) => result.map_err(|error| {
                    map_gateway_client_error(
                        error,
                        &format!("inspecting target Endpoint `{new_endpoint_id}`"),
                        &initial_retry_cmd,
                        &origin,
                        explicit_cloud,
                        false,
                    )
                })?,
            })
        };
        let (target_ep_id, target_ep_ver, target_ep_identity) = match fetched_target_ep.as_ref() {
            Some(ep) => (
                ep.id.as_str(),
                args.endpoint_version.unwrap_or(ep.version),
                &ep.endpoint_identity,
            ),
            None => (
                gateway.target_endpoint.id.as_str(),
                args.endpoint_version
                    .unwrap_or(gateway.target_endpoint.version),
                &gateway.target_endpoint.endpoint_identity,
            ),
        };
        let replay_retry_cmd = format_gateway_target_retry_command(
            &gateway.id,
            target_ep_id,
            Some(replay_expected_version),
            Some(target_ep_ver),
            Some(&request_id),
            &origin,
            explicit_cloud,
        );
        let spec = RetargetGatewaySpec {
            gateway_id: &gateway.id,
            gateway_expected_version: replay_expected_version,
            cell_edit_version: gateway.cell_edit_version,
            expected_public_address: gateway.public_address.as_deref(),
            previous_endpoint_id: &gateway.target_endpoint.id,
            previous_endpoint_expected_version: gateway.target_endpoint.version,
            previous_endpoint_expected_identity: &gateway.target_endpoint.endpoint_identity,
            target_endpoint_id: target_ep_id,
            target_endpoint_expected_version: target_ep_ver,
            target_endpoint_expected_identity: target_ep_identity,
        };
        let moved = client
            .retarget_gateway_with_recovery(
                &origin,
                &session.access_token,
                &request_id,
                &spec,
                poll_options,
                &mut cancel,
            )
            .await
            .map_err(|error| {
                map_gateway_client_error(
                    error,
                    &format!(
                        "confirming move of Gateway `{}` to Endpoint `{new_endpoint_id}`",
                        gateway.id
                    ),
                    &replay_retry_cmd,
                    &origin,
                    explicit_cloud,
                    false,
                )
            })?;
        if args.json {
            write_json_stdout(&GatewayRetargetJson {
                origin: session.origin,
                request_id: moved.request_id,
                enforcement: moved.enforcement,
                preserved_public_address: moved.gateway.public_address.clone(),
                gateway: moved.gateway,
                inactive_assignments: moved.inactive_assignments,
            })?;
            return Ok(());
        }
        let mut stdout = io::stdout().lock();
        match moved.enforcement {
            GatewayEnforcement::Pending => {
                writeln!(
                    stdout,
                    "Move saved; enforcement is pending for Gateway {} ({}, version {}, request ID: {}).",
                    moved.gateway.name, moved.gateway.id, moved.gateway.version, moved.request_id
                )?;
                writeln!(
                    stdout,
                    "  Enforcement:            pending (no automatic activation is scheduled; inspect the Gateway and run a fresh explicit retry if interrupted)."
                )?;
            }
            GatewayEnforcement::Enforced => {
                writeln!(
                    stdout,
                    "Gateway {} ({}, version {}) targets {} ({}, enforcement: {}, request ID: {}).",
                    moved.gateway.name,
                    moved.gateway.id,
                    moved.gateway.version,
                    moved.gateway.target_endpoint.name,
                    moved.gateway.target_endpoint.id,
                    moved.enforcement.as_str(),
                    moved.request_id
                )?;
            }
        }
        if let Some(ref addr) = moved.gateway.public_address {
            writeln!(stdout, "  Public address:         {addr} (preserved)")?;
        }
        if !moved.inactive_assignments.is_empty() {
            writeln!(
                stdout,
                "  Inactive assignments:   {} (missing or not opted in on new target)",
                moved.inactive_assignments.join(", ")
            )?;
        }
        return Ok(());
    }
    if let Some(expected_ver) = args.expected_version
        && gateway.version != expected_ver
    {
        return Err(GatewayApiError::VersionConflict.into());
    }

    let assignments = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.list_gateway_assignments(&origin, &session.access_token, &gateway.id) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("listing assignments for Gateway `{}`", gateway.id),
                &initial_retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?,
    };

    let new_ep = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.get_endpoint(&origin, &session.access_token, &new_endpoint_id) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("inspecting new target Endpoint `{new_endpoint_id}`"),
                &initial_retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?,
    };
    if new_ep.lifecycle == EndpointLifecycle::Retired {
        return Err(GatewayApiError::EndpointRetired.into());
    }
    if let Some(ep_ver) = args.endpoint_version
        && new_ep.version != ep_ver
    {
        return Err(GatewayApiError::VersionConflict.into());
    }

    // Best-effort lookup of old target Endpoint status (tolerate NotFound so moving off a
    // removed or offline old target still works).
    let old_ep = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.get_endpoint(&origin, &session.access_token, &gateway.target_endpoint.id) => {
            match result {
                Ok(ep) => Some(ep),
                Err(ManagementClientError::EndpointApi(EndpointApiError::NotFound)) => None,
                Err(error) => {
                    return Err(map_gateway_client_error(
                        error,
                        &format!("inspecting current target Endpoint `{}`", gateway.target_endpoint.id),
                        &initial_retry_cmd,
                        &origin,
                        explicit_cloud,
                        false,
                    ));
                }
            }
        }
    };

    let retry_cmd = format_gateway_target_retry_command(
        &gateway.id,
        &new_ep.id,
        Some(gateway.version),
        Some(new_ep.version),
        Some(&request_id),
        &origin,
        explicit_cloud,
    );

    let mut prompt_block = String::new();
    {
        use std::fmt::Write as _;
        let _ = writeln!(
            prompt_block,
            "You are about to move this Gateway to a different target Endpoint:"
        );
        let _ = writeln!(prompt_block, "  Origin:                 {}", session.origin);
        let _ = writeln!(
            prompt_block,
            "  Signed-in identity:     {}",
            format_signed_in_user_label(&account)
        );
        let _ = writeln!(
            prompt_block,
            "  Account owner:          {}",
            format_account_owner_label(&account)
        );
        if let Some(cell_ver) = gateway.cell_edit_version {
            let _ = writeln!(
                prompt_block,
                "  Gateway:                {} ({}, v{}, cell edit v{}, state: {})",
                gateway.name,
                gateway.id,
                gateway.version,
                cell_ver,
                gateway.state.display_label()
            );
        } else {
            let _ = writeln!(
                prompt_block,
                "  Gateway:                {} ({}, v{}, state: {})",
                gateway.name,
                gateway.id,
                gateway.version,
                gateway.state.display_label()
            );
        }
        if gateway.enforcement == Some(GatewayEnforcement::Pending) {
            let _ = writeln!(prompt_block, "  Pending enforcement:    pending");
        }
        if let Some(ref addr) = gateway.public_address {
            let _ = writeln!(
                prompt_block,
                "  Stable public address:  {addr} (preserved across move)"
            );
        }
        let _ = writeln!(
            prompt_block,
            "  Current target:         {} ({}, v{})",
            gateway.target_endpoint.name,
            gateway.target_endpoint.id,
            gateway.target_endpoint.version
        );
        let _ = writeln!(
            prompt_block,
            "  Current fingerprint:    {} ({})",
            gateway.target_endpoint.comparison_fingerprint,
            gateway.target_endpoint.endpoint_identity
        );
        let _ = writeln!(
            prompt_block,
            "  Current target status:  {}",
            format_endpoint_connection_summary(old_ep.as_ref())
        );
        let _ = writeln!(
            prompt_block,
            "  New target:             {} ({}, v{})",
            new_ep.name, new_ep.id, new_ep.version
        );
        let _ = writeln!(
            prompt_block,
            "  New fingerprint:        {} ({})",
            new_ep.comparison_fingerprint, new_ep.endpoint_identity
        );
        let _ = writeln!(
            prompt_block,
            "  New target status:      {}",
            format_endpoint_connection_summary(Some(&new_ep))
        );
        let _ = writeln!(
            prompt_block,
            "  New target inventory:   {}",
            new_ep.last_known_inventory.freshness.as_str()
        );
        write_assignments_eligibility_preview(
            &mut prompt_block,
            &assignments,
            Some(&new_ep),
            "new target Endpoint",
        );
        let _ = writeln!(
            prompt_block,
            "  Downtime notice:        Moving the target Endpoint interrupts active public connections and may cause brief downtime while routing switches."
        );
        let _ = writeln!(
            prompt_block,
            "  Safety notice:          Private calls, private Caller grants, and local files are unaffected. An interrupted move never schedules automatic activation."
        );
    }
    write_stderr_prompt(&prompt_block)?;

    reject_pre_supplied_confirmation().map_err(|e| map_grant_terminal_error("Gateway move", e))?;

    write_stderr_prompt(&format!(
        "Confirm moving Gateway {} ({}) from {} ({}) to {} ({})? [y/N]: ",
        gateway.name,
        gateway.id,
        gateway.target_endpoint.name,
        gateway.target_endpoint.id,
        new_ep.name,
        new_ep.id
    ))?;

    let confirmed = match read_terminal_line(None, &mut cancel)
        .await
        .map_err(|e| map_grant_terminal_error("Gateway move", e))?
    {
        TerminalLineOutcome::Line(line) => {
            let trimmed = line.trim();
            trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes")
        }
        TerminalLineOutcome::Eof => false,
    };
    if !confirmed {
        return Err(map_grant_terminal_error(
            "Gateway move",
            EnrollmentError::ConfirmationDeclined,
        ));
    }

    // Pre-commit recheck: verify immutable Gateway ID, version/state/cell_edit_version, stable
    // address, and both old and new Endpoint identities and versions did not drift.
    let rechecked_gw = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.get_gateway(&origin, &session.access_token, &gateway.id) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("rechecking Gateway `{}`", gateway.id),
                &retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?,
    };
    let rechecked_new_ep = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.get_endpoint(&origin, &session.access_token, &new_ep.id) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("rechecking new target Endpoint `{}`", new_ep.id),
                &retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?,
    };

    if rechecked_gw.id != gateway.id
        || rechecked_gw.version != gateway.version
        || rechecked_gw.state != gateway.state
        || rechecked_gw.cell_edit_version != gateway.cell_edit_version
        || rechecked_gw.public_address != gateway.public_address
        || rechecked_gw.target_endpoint.id != gateway.target_endpoint.id
        || rechecked_gw.target_endpoint.version != gateway.target_endpoint.version
        || rechecked_gw.target_endpoint.endpoint_identity
            != gateway.target_endpoint.endpoint_identity
    {
        return Err(
            "Gateway move aborted: Gateway or current target Endpoint changed while confirming (stale version or target drift); re-run to inspect and reconfirm"
                .into(),
        );
    }
    if rechecked_new_ep.id != new_ep.id
        || rechecked_new_ep.version != new_ep.version
        || rechecked_new_ep.endpoint_identity != new_ep.endpoint_identity
        || rechecked_new_ep.lifecycle == EndpointLifecycle::Retired
    {
        return Err(
            "Gateway move aborted: new target Endpoint changed or was retired while confirming; re-run to inspect and reconfirm"
                .into(),
        );
    }

    let spec = RetargetGatewaySpec {
        gateway_id: &rechecked_gw.id,
        gateway_expected_version: rechecked_gw.version,
        cell_edit_version: rechecked_gw.cell_edit_version,
        expected_public_address: rechecked_gw.public_address.as_deref(),
        previous_endpoint_id: &rechecked_gw.target_endpoint.id,
        previous_endpoint_expected_version: rechecked_gw.target_endpoint.version,
        previous_endpoint_expected_identity: &rechecked_gw.target_endpoint.endpoint_identity,
        target_endpoint_id: &rechecked_new_ep.id,
        target_endpoint_expected_version: rechecked_new_ep.version,
        target_endpoint_expected_identity: &rechecked_new_ep.endpoint_identity,
    };

    let moved = client
        .retarget_gateway_with_recovery(
            &origin,
            &session.access_token,
            &request_id,
            &spec,
            poll_options,
            &mut cancel,
        )
        .await
        .map_err(|error| {
            map_gateway_client_error(
                error,
                &format!(
                    "moving Gateway `{}` to Endpoint `{}`",
                    rechecked_gw.id, rechecked_new_ep.id
                ),
                &retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?;

    if args.json {
        write_json_stdout(&GatewayRetargetJson {
            origin: session.origin,
            request_id: moved.request_id,
            enforcement: moved.enforcement,
            preserved_public_address: moved.gateway.public_address.clone(),
            gateway: moved.gateway,
            inactive_assignments: moved.inactive_assignments,
        })?;
        return Ok(());
    }

    let mut stdout = io::stdout().lock();
    match moved.enforcement {
        GatewayEnforcement::Pending => {
            writeln!(
                stdout,
                "Move saved; enforcement is pending for Gateway {} ({}, version {}, request ID: {}).",
                moved.gateway.name, moved.gateway.id, moved.gateway.version, moved.request_id
            )?;
            writeln!(
                stdout,
                "  Enforcement:            pending (no automatic activation is scheduled; inspect the Gateway and run a fresh explicit retry if interrupted)."
            )?;
        }
        GatewayEnforcement::Enforced => {
            writeln!(
                stdout,
                "Moved Gateway {} ({}, version {}, request ID: {}).",
                moved.gateway.name, moved.gateway.id, moved.gateway.version, moved.request_id
            )?;
            writeln!(stdout, "  Enforcement:            enforced.")?;
        }
    }
    if let Some(ref addr) = moved.gateway.public_address {
        writeln!(stdout, "  Public address:         {addr} (preserved)")?;
    }
    writeln!(
        stdout,
        "  Target Endpoint:        {} ({}, v{}, {})",
        moved.gateway.target_endpoint.name,
        moved.gateway.target_endpoint.id,
        moved.gateway.target_endpoint.version,
        moved.gateway.target_endpoint.endpoint_identity
    )?;
    if !moved.inactive_assignments.is_empty() {
        writeln!(
            stdout,
            "  Inactive assignments:   {} (missing or not opted in on new target)",
            moved.inactive_assignments.join(", ")
        )?;
    }
    Ok(())
}

#[cfg(not(unix))]
async fn run_gateway_target(
    _origin: ManagementOrigin,
    _explicit_cloud: bool,
    args: CloudGatewayTargetArgs,
) -> CommandResult {
    validate_gateway_id(&args.id)?;
    validate_endpoint_id(&args.endpoint).map_err(|_| GatewayApiError::InvalidEndpointId)?;
    if let Some(ver) = args.expected_version {
        validate_expected_version(ver).map_err(|_| GatewayApiError::InvalidExpectedVersion)?;
    }
    if let Some(ep_ver) = args.endpoint_version {
        validate_expected_version(ep_ver).map_err(|_| GatewayApiError::InvalidExpectedVersion)?;
    }
    if let Some(ref id) = args.request_id {
        validate_request_id(id).map_err(|_| GatewayApiError::InvalidRequestId)?;
    }
    Err(map_grant_terminal_error(
        "Gateway move",
        EnrollmentError::InteractiveTerminalRequired,
    ))
}

#[cfg(unix)]
async fn run_gateway_suspend(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    args: CloudGatewaySuspendArgs,
) -> CommandResult {
    let gateway_id = validate_gateway_id(&args.id)?.to_owned();
    if let Some(ver) = args.expected_version {
        validate_expected_version(ver).map_err(|_| GatewayApiError::InvalidExpectedVersion)?;
    }
    let supplied_request_id = args.request_id.is_some();
    let request_id = match args.request_id {
        Some(ref id) => validate_request_id(id)
            .map_err(|_| GatewayApiError::InvalidRequestId)?
            .to_owned(),
        None => generate_request_id(),
    };

    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin, explicit_cloud);
    let Some(session) = store.load(&origin)? else {
        return Err(format!(
            "not signed in to {}; run `{login_hint}`",
            origin.authority()
        )
        .into());
    };

    ensure_interactive_stdin().map_err(|e| map_grant_terminal_error("Gateway suspension", e))?;

    let cancel = login_cancelled()?;
    tokio::pin!(cancel);

    let (config, poll_options) = build_client_settings()?;
    let client = ManagementClient::new(config);
    let initial_retry_cmd = format_gateway_lifecycle_retry_command(
        "suspend",
        &gateway_id,
        args.expected_version,
        Some(&request_id),
        &origin,
        explicit_cloud,
    );

    let account = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.get_account(&origin, &session.access_token) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                "verifying signed-in account",
                &initial_retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?,
    };

    let gateway = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.get_gateway(&origin, &session.access_token, &gateway_id) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("inspecting Gateway `{gateway_id}`"),
                &initial_retry_cmd,
                &origin,
                explicit_cloud,
                true,
            )
        })?,
    };

    if gateway.state == GatewayState::Deleted {
        return Err(GatewayApiError::AlreadyDeleted.into());
    }
    if gateway.state == GatewayState::Suspended {
        if !supplied_request_id {
            return Err(GatewayApiError::AlreadySuspended.into());
        }
        if let Some(expected_ver) = args.expected_version
            && gateway.version < expected_ver
        {
            return Err(GatewayApiError::StaleResponse(
                "Gateway version is older than expected_version",
            )
            .into());
        }
        let replay_expected_version = args.expected_version.unwrap_or(gateway.version);
        let replay_retry_cmd = format_gateway_lifecycle_retry_command(
            "suspend",
            &gateway.id,
            Some(replay_expected_version),
            Some(&request_id),
            &origin,
            explicit_cloud,
        );
        let spec = SuspendGatewaySpec {
            gateway_id: &gateway.id,
            expected_version: replay_expected_version,
            cell_edit_version: gateway.cell_edit_version,
            target_endpoint_id: &gateway.target_endpoint.id,
            target_endpoint_expected_version: gateway.target_endpoint.version,
            target_endpoint_expected_identity: &gateway.target_endpoint.endpoint_identity,
        };
        let suspended = client
            .suspend_gateway_with_recovery(
                &origin,
                &session.access_token,
                &request_id,
                &spec,
                poll_options,
                &mut cancel,
            )
            .await
            .map_err(|error| {
                map_gateway_client_error(
                    error,
                    &format!("confirming suspension of Gateway `{}`", gateway.id),
                    &replay_retry_cmd,
                    &origin,
                    explicit_cloud,
                    false,
                )
            })?;
        if args.json {
            write_json_stdout(&GatewayLifecycleJson {
                origin: session.origin,
                request_id: suspended.request_id,
                enforcement: suspended.enforcement,
                gateway: suspended.gateway,
            })?;
            return Ok(());
        }
        let mut stdout = io::stdout().lock();
        writeln!(
            stdout,
            "Gateway {} ({}, version {}) is suspended (enforcement: {}, request ID: {}). Private calls and Caller grants continue unaffected.",
            suspended.gateway.name,
            suspended.gateway.id,
            suspended.gateway.version,
            suspended.enforcement.as_str(),
            suspended.request_id
        )?;
        return Ok(());
    }

    if let Some(expected_ver) = args.expected_version
        && gateway.version != expected_ver
    {
        return Err(GatewayApiError::VersionConflict.into());
    }

    let assignments = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.list_gateway_assignments(&origin, &session.access_token, &gateway.id) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("listing assignments for Gateway `{}`", gateway.id),
                &initial_retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?,
    };

    let retry_cmd = format_gateway_lifecycle_retry_command(
        "suspend",
        &gateway.id,
        Some(gateway.version),
        Some(&request_id),
        &origin,
        explicit_cloud,
    );

    let active_hostnames: Vec<String> = assignments
        .iter()
        .filter(|a| a.lifecycle == AssignmentLifecycle::Active)
        .map(|a| format!("{} (Service `{}`)", a.hostname, a.service))
        .collect();

    let mut prompt_block = String::new();
    {
        use std::fmt::Write as _;
        let _ = writeln!(
            prompt_block,
            "You are about to suspend public ingress on this Gateway:"
        );
        let _ = writeln!(prompt_block, "  Origin:                 {}", session.origin);
        let _ = writeln!(
            prompt_block,
            "  Signed-in identity:     {}",
            format_signed_in_user_label(&account)
        );
        let _ = writeln!(
            prompt_block,
            "  Account owner:          {}",
            format_account_owner_label(&account)
        );
        if let Some(cell_ver) = gateway.cell_edit_version {
            let _ = writeln!(
                prompt_block,
                "  Gateway:                {} ({}, v{}, cell edit v{}, state: {})",
                gateway.name,
                gateway.id,
                gateway.version,
                cell_ver,
                gateway.state.display_label()
            );
        } else {
            let _ = writeln!(
                prompt_block,
                "  Gateway:                {} ({}, v{}, state: {})",
                gateway.name,
                gateway.id,
                gateway.version,
                gateway.state.display_label()
            );
        }
        if let Some(ref addr) = gateway.public_address {
            let _ = writeln!(
                prompt_block,
                "  Stable public address:  {addr} (preserved while suspended)"
            );
        }
        let _ = writeln!(
            prompt_block,
            "  Target Endpoint:        {} ({}, v{})",
            gateway.target_endpoint.name,
            gateway.target_endpoint.id,
            gateway.target_endpoint.version
        );
        let _ = writeln!(
            prompt_block,
            "  Target fingerprint:     {} ({})",
            gateway.target_endpoint.comparison_fingerprint,
            gateway.target_endpoint.endpoint_identity
        );
        if active_hostnames.is_empty() {
            let _ = writeln!(prompt_block, "  Affected hostnames:     none");
        } else {
            let _ = writeln!(
                prompt_block,
                "  Affected hostnames:     {}",
                active_hostnames.join(", ")
            );
        }
        let _ = writeln!(
            prompt_block,
            "  Downtime notice:        Suspending stops public Visitor traffic for all assigned hostnames until resumed."
        );
        let _ = writeln!(
            prompt_block,
            "  Private access:         Private calls, private Caller grants, and local files continue unaffected."
        );
    }
    write_stderr_prompt(&prompt_block)?;

    reject_pre_supplied_confirmation()
        .map_err(|e| map_grant_terminal_error("Gateway suspension", e))?;

    write_stderr_prompt(&format!(
        "Confirm suspending Gateway {} ({})? [y/N]: ",
        gateway.name, gateway.id
    ))?;

    let confirmed = match read_terminal_line(None, &mut cancel)
        .await
        .map_err(|e| map_grant_terminal_error("Gateway suspension", e))?
    {
        TerminalLineOutcome::Line(line) => {
            let trimmed = line.trim();
            trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes")
        }
        TerminalLineOutcome::Eof => false,
    };
    if !confirmed {
        return Err(map_grant_terminal_error(
            "Gateway suspension",
            EnrollmentError::ConfirmationDeclined,
        ));
    }

    let rechecked_gw = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.get_gateway(&origin, &session.access_token, &gateway.id) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("rechecking Gateway `{}`", gateway.id),
                &retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?,
    };
    if rechecked_gw.id != gateway.id
        || rechecked_gw.version != gateway.version
        || rechecked_gw.state != gateway.state
        || rechecked_gw.cell_edit_version != gateway.cell_edit_version
        || rechecked_gw.target_endpoint.id != gateway.target_endpoint.id
        || rechecked_gw.target_endpoint.version != gateway.target_endpoint.version
        || rechecked_gw.target_endpoint.endpoint_identity
            != gateway.target_endpoint.endpoint_identity
    {
        return Err(
            "Gateway suspension aborted: Gateway or target Endpoint changed while confirming (stale version or state change); re-run to inspect and reconfirm"
                .into(),
        );
    }

    let spec = SuspendGatewaySpec {
        gateway_id: &rechecked_gw.id,
        expected_version: rechecked_gw.version,
        cell_edit_version: rechecked_gw.cell_edit_version,
        target_endpoint_id: &rechecked_gw.target_endpoint.id,
        target_endpoint_expected_version: rechecked_gw.target_endpoint.version,
        target_endpoint_expected_identity: &rechecked_gw.target_endpoint.endpoint_identity,
    };

    let suspended = client
        .suspend_gateway_with_recovery(
            &origin,
            &session.access_token,
            &request_id,
            &spec,
            poll_options,
            &mut cancel,
        )
        .await
        .map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("suspending Gateway `{}`", rechecked_gw.id),
                &retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?;

    if args.json {
        write_json_stdout(&GatewayLifecycleJson {
            origin: session.origin,
            request_id: suspended.request_id,
            enforcement: suspended.enforcement,
            gateway: suspended.gateway,
        })?;
        return Ok(());
    }

    let mut stdout = io::stdout().lock();
    match suspended.enforcement {
        GatewayEnforcement::Pending => {
            writeln!(
                stdout,
                "Suspension saved; enforcement is pending for Gateway {} ({}, version {}, request ID: {}).",
                suspended.gateway.name,
                suspended.gateway.id,
                suspended.gateway.version,
                suspended.request_id
            )?;
            writeln!(
                stdout,
                "  Enforcement:            pending (server is withdrawing public ingress from live Relays)."
            )?;
        }
        GatewayEnforcement::Enforced => {
            writeln!(
                stdout,
                "Suspended Gateway {} ({}, version {}, request ID: {}).",
                suspended.gateway.name,
                suspended.gateway.id,
                suspended.gateway.version,
                suspended.request_id
            )?;
            writeln!(stdout, "  Enforcement:            enforced.")?;
        }
    }
    writeln!(
        stdout,
        "  Private access:         Private calls and private Caller grants continue unaffected."
    )?;
    Ok(())
}

#[cfg(not(unix))]
async fn run_gateway_suspend(
    _origin: ManagementOrigin,
    _explicit_cloud: bool,
    args: CloudGatewaySuspendArgs,
) -> CommandResult {
    validate_gateway_id(&args.id)?;
    if let Some(ver) = args.expected_version {
        validate_expected_version(ver).map_err(|_| GatewayApiError::InvalidExpectedVersion)?;
    }
    if let Some(ref id) = args.request_id {
        validate_request_id(id).map_err(|_| GatewayApiError::InvalidRequestId)?;
    }
    Err(map_grant_terminal_error(
        "Gateway suspension",
        EnrollmentError::InteractiveTerminalRequired,
    ))
}

#[cfg(unix)]
async fn run_gateway_resume(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    args: CloudGatewayResumeArgs,
) -> CommandResult {
    let gateway_id = validate_gateway_id(&args.id)?.to_owned();
    if let Some(ver) = args.expected_version {
        validate_expected_version(ver).map_err(|_| GatewayApiError::InvalidExpectedVersion)?;
    }
    let supplied_request_id = args.request_id.is_some();
    let request_id = match args.request_id {
        Some(ref id) => validate_request_id(id)
            .map_err(|_| GatewayApiError::InvalidRequestId)?
            .to_owned(),
        None => generate_request_id(),
    };

    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin, explicit_cloud);
    let Some(session) = store.load(&origin)? else {
        return Err(format!(
            "not signed in to {}; run `{login_hint}`",
            origin.authority()
        )
        .into());
    };

    ensure_interactive_stdin().map_err(|e| map_grant_terminal_error("Gateway resume", e))?;

    let cancel = login_cancelled()?;
    tokio::pin!(cancel);

    let (config, poll_options) = build_client_settings()?;
    let client = ManagementClient::new(config);
    let initial_retry_cmd = format_gateway_lifecycle_retry_command(
        "resume",
        &gateway_id,
        args.expected_version,
        Some(&request_id),
        &origin,
        explicit_cloud,
    );

    let account = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.get_account(&origin, &session.access_token) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                "verifying signed-in account",
                &initial_retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?,
    };

    let gateway = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.get_gateway(&origin, &session.access_token, &gateway_id) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("inspecting Gateway `{gateway_id}`"),
                &initial_retry_cmd,
                &origin,
                explicit_cloud,
                true,
            )
        })?,
    };

    if gateway.state == GatewayState::Deleted {
        return Err(GatewayApiError::AlreadyDeleted.into());
    }
    let pending_resume_replay = supplied_request_id
        && gateway.enforcement == Some(GatewayEnforcement::Pending)
        && matches!(
            gateway.state,
            GatewayState::Active | GatewayState::Suspended
        )
        && args
            .expected_version
            .is_some_and(|expected_ver| gateway.version > expected_ver);
    if (gateway.state == GatewayState::Active
        && gateway.enforcement != Some(GatewayEnforcement::Pending))
        || pending_resume_replay
    {
        if !supplied_request_id {
            return Err(GatewayApiError::AlreadyActive.into());
        }
        if let Some(expected_ver) = args.expected_version
            && gateway.version < expected_ver
        {
            return Err(GatewayApiError::StaleResponse(
                "Gateway version is older than expected_version",
            )
            .into());
        }
        let replay_expected_version = args.expected_version.unwrap_or(gateway.version);
        let replay_retry_cmd = format_gateway_lifecycle_retry_command(
            "resume",
            &gateway.id,
            Some(replay_expected_version),
            Some(&request_id),
            &origin,
            explicit_cloud,
        );
        let spec = ResumeGatewaySpec {
            gateway_id: &gateway.id,
            expected_version: replay_expected_version,
            cell_edit_version: gateway.cell_edit_version,
            target_endpoint_id: &gateway.target_endpoint.id,
            target_endpoint_expected_version: gateway.target_endpoint.version,
            target_endpoint_expected_identity: &gateway.target_endpoint.endpoint_identity,
        };
        let resumed = client
            .resume_gateway_with_recovery(
                &origin,
                &session.access_token,
                &request_id,
                &spec,
                poll_options,
                &mut cancel,
            )
            .await
            .map_err(|error| {
                map_gateway_client_error(
                    error,
                    &format!("confirming resume of Gateway `{}`", gateway.id),
                    &replay_retry_cmd,
                    &origin,
                    explicit_cloud,
                    false,
                )
            })?;
        if args.json {
            write_json_stdout(&GatewayLifecycleJson {
                origin: session.origin,
                request_id: resumed.request_id,
                enforcement: resumed.enforcement,
                gateway: resumed.gateway,
            })?;
            return Ok(());
        }
        let mut stdout = io::stdout().lock();
        match resumed.enforcement {
            GatewayEnforcement::Pending => {
                writeln!(
                    stdout,
                    "Resume saved; enforcement is pending for Gateway {} ({}, version {}, request ID: {}).",
                    resumed.gateway.name,
                    resumed.gateway.id,
                    resumed.gateway.version,
                    resumed.request_id
                )?;
                writeln!(
                    stdout,
                    "  Enforcement:            pending (no automatic activation is scheduled; inspect the Gateway and run a fresh explicit retry if interrupted)."
                )?;
            }
            GatewayEnforcement::Enforced => {
                writeln!(
                    stdout,
                    "Gateway {} ({}, version {}) is active (enforcement: {}, request ID: {}).",
                    resumed.gateway.name,
                    resumed.gateway.id,
                    resumed.gateway.version,
                    resumed.enforcement.as_str(),
                    resumed.request_id
                )?;
            }
        }
        return Ok(());
    }

    if let Some(expected_ver) = args.expected_version
        && gateway.version != expected_ver
    {
        return Err(GatewayApiError::VersionConflict.into());
    }

    let assignments = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.list_gateway_assignments(&origin, &session.access_token, &gateway.id) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("listing assignments for Gateway `{}`", gateway.id),
                &initial_retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?,
    };

    let target_ep = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.get_endpoint(&origin, &session.access_token, &gateway.target_endpoint.id) => {
            match result {
                Ok(ep) => Some(ep),
                Err(ManagementClientError::EndpointApi(EndpointApiError::NotFound)) => None,
                Err(error) => {
                    return Err(map_gateway_client_error(
                        error,
                        &format!("inspecting target Endpoint `{}`", gateway.target_endpoint.id),
                        &initial_retry_cmd,
                        &origin,
                        explicit_cloud,
                        false,
                    ));
                }
            }
        }
    };

    let retry_cmd = format_gateway_lifecycle_retry_command(
        "resume",
        &gateway.id,
        Some(gateway.version),
        Some(&request_id),
        &origin,
        explicit_cloud,
    );

    let mut prompt_block = String::new();
    {
        use std::fmt::Write as _;
        let _ = writeln!(
            prompt_block,
            "You are about to resume public ingress on this Gateway:"
        );
        let _ = writeln!(prompt_block, "  Origin:                 {}", session.origin);
        let _ = writeln!(
            prompt_block,
            "  Signed-in identity:     {}",
            format_signed_in_user_label(&account)
        );
        let _ = writeln!(
            prompt_block,
            "  Account owner:          {}",
            format_account_owner_label(&account)
        );
        if let Some(cell_ver) = gateway.cell_edit_version {
            let _ = writeln!(
                prompt_block,
                "  Gateway:                {} ({}, v{}, cell edit v{}, state: {})",
                gateway.name,
                gateway.id,
                gateway.version,
                cell_ver,
                gateway.state.display_label()
            );
        } else {
            let _ = writeln!(
                prompt_block,
                "  Gateway:                {} ({}, v{}, state: {})",
                gateway.name,
                gateway.id,
                gateway.version,
                gateway.state.display_label()
            );
        }
        if gateway.enforcement == Some(GatewayEnforcement::Pending) {
            let _ = writeln!(prompt_block, "  Pending enforcement:    pending");
        }
        if let Some(ref addr) = gateway.public_address {
            let _ = writeln!(prompt_block, "  Stable public address:  {addr}");
        }
        let _ = writeln!(
            prompt_block,
            "  Target Endpoint:        {} ({}, v{})",
            gateway.target_endpoint.name,
            gateway.target_endpoint.id,
            gateway.target_endpoint.version
        );
        let _ = writeln!(
            prompt_block,
            "  Target fingerprint:     {} ({})",
            gateway.target_endpoint.comparison_fingerprint,
            gateway.target_endpoint.endpoint_identity
        );
        let _ = writeln!(
            prompt_block,
            "  Target status:          {}",
            format_endpoint_connection_summary(target_ep.as_ref())
        );
        write_assignments_eligibility_preview(
            &mut prompt_block,
            &assignments,
            target_ep.as_ref(),
            "target Endpoint",
        );
        let _ = writeln!(
            prompt_block,
            "  Safety notice:          An interrupted resume never schedules automatic activation; if enforcement remains pending, inspect and run a fresh explicit retry."
        );
    }
    write_stderr_prompt(&prompt_block)?;

    reject_pre_supplied_confirmation()
        .map_err(|e| map_grant_terminal_error("Gateway resume", e))?;

    write_stderr_prompt(&format!(
        "Confirm resuming Gateway {} ({})? [y/N]: ",
        gateway.name, gateway.id
    ))?;

    let confirmed = match read_terminal_line(None, &mut cancel)
        .await
        .map_err(|e| map_grant_terminal_error("Gateway resume", e))?
    {
        TerminalLineOutcome::Line(line) => {
            let trimmed = line.trim();
            trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes")
        }
        TerminalLineOutcome::Eof => false,
    };
    if !confirmed {
        return Err(map_grant_terminal_error(
            "Gateway resume",
            EnrollmentError::ConfirmationDeclined,
        ));
    }

    let rechecked_gw = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.get_gateway(&origin, &session.access_token, &gateway.id) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("rechecking Gateway `{}`", gateway.id),
                &retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?,
    };
    if rechecked_gw.id != gateway.id
        || rechecked_gw.version != gateway.version
        || rechecked_gw.state != gateway.state
        || rechecked_gw.cell_edit_version != gateway.cell_edit_version
        || rechecked_gw.target_endpoint.id != gateway.target_endpoint.id
        || rechecked_gw.target_endpoint.version != gateway.target_endpoint.version
        || rechecked_gw.target_endpoint.endpoint_identity
            != gateway.target_endpoint.endpoint_identity
    {
        return Err(
            "Gateway resume aborted: Gateway or target Endpoint changed while confirming (stale version or state change); re-run to inspect and reconfirm"
                .into(),
        );
    }

    let spec = ResumeGatewaySpec {
        gateway_id: &rechecked_gw.id,
        expected_version: rechecked_gw.version,
        cell_edit_version: rechecked_gw.cell_edit_version,
        target_endpoint_id: &rechecked_gw.target_endpoint.id,
        target_endpoint_expected_version: rechecked_gw.target_endpoint.version,
        target_endpoint_expected_identity: &rechecked_gw.target_endpoint.endpoint_identity,
    };

    let resumed = client
        .resume_gateway_with_recovery(
            &origin,
            &session.access_token,
            &request_id,
            &spec,
            poll_options,
            &mut cancel,
        )
        .await
        .map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("resuming Gateway `{}`", rechecked_gw.id),
                &retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?;

    if args.json {
        write_json_stdout(&GatewayLifecycleJson {
            origin: session.origin,
            request_id: resumed.request_id,
            enforcement: resumed.enforcement,
            gateway: resumed.gateway,
        })?;
        return Ok(());
    }

    let mut stdout = io::stdout().lock();
    match resumed.enforcement {
        GatewayEnforcement::Pending => {
            writeln!(
                stdout,
                "Resume saved; enforcement is pending for Gateway {} ({}, version {}, request ID: {}).",
                resumed.gateway.name,
                resumed.gateway.id,
                resumed.gateway.version,
                resumed.request_id
            )?;
            writeln!(
                stdout,
                "  Enforcement:            pending (no automatic activation is scheduled; inspect the Gateway and run a fresh explicit retry if interrupted)."
            )?;
        }
        GatewayEnforcement::Enforced => {
            writeln!(
                stdout,
                "Resumed Gateway {} ({}, version {}, request ID: {}).",
                resumed.gateway.name,
                resumed.gateway.id,
                resumed.gateway.version,
                resumed.request_id
            )?;
            writeln!(stdout, "  Enforcement:            enforced.")?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
async fn run_gateway_resume(
    _origin: ManagementOrigin,
    _explicit_cloud: bool,
    args: CloudGatewayResumeArgs,
) -> CommandResult {
    validate_gateway_id(&args.id)?;
    if let Some(ver) = args.expected_version {
        validate_expected_version(ver).map_err(|_| GatewayApiError::InvalidExpectedVersion)?;
    }
    if let Some(ref id) = args.request_id {
        validate_request_id(id).map_err(|_| GatewayApiError::InvalidRequestId)?;
    }
    Err(map_grant_terminal_error(
        "Gateway resume",
        EnrollmentError::InteractiveTerminalRequired,
    ))
}

#[cfg(unix)]
async fn run_gateway_delete(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    args: CloudGatewayDeleteArgs,
) -> CommandResult {
    let gateway_id = validate_gateway_id(&args.id)?.to_owned();
    if let Some(ver) = args.expected_version {
        validate_expected_version(ver).map_err(|_| GatewayApiError::InvalidExpectedVersion)?;
    }
    let supplied_request_id = args.request_id.is_some();
    let request_id = match args.request_id {
        Some(ref id) => validate_request_id(id)
            .map_err(|_| GatewayApiError::InvalidRequestId)?
            .to_owned(),
        None => generate_request_id(),
    };

    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin, explicit_cloud);
    let Some(session) = store.load(&origin)? else {
        return Err(format!(
            "not signed in to {}; run `{login_hint}`",
            origin.authority()
        )
        .into());
    };

    ensure_interactive_stdin().map_err(|e| map_grant_terminal_error("Gateway deletion", e))?;

    let cancel = login_cancelled()?;
    tokio::pin!(cancel);

    let (config, poll_options) = build_client_settings()?;
    let client = ManagementClient::new(config);
    let initial_retry_cmd = format_gateway_lifecycle_retry_command(
        "delete",
        &gateway_id,
        args.expected_version,
        Some(&request_id),
        &origin,
        explicit_cloud,
    );

    let account = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.get_account(&origin, &session.access_token) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                "verifying signed-in account",
                &initial_retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?,
    };

    let gateway = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.get_gateway(&origin, &session.access_token, &gateway_id) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("inspecting Gateway `{gateway_id}`"),
                &initial_retry_cmd,
                &origin,
                explicit_cloud,
                true,
            )
        })?,
    };

    if gateway.state == GatewayState::Deleted {
        if !supplied_request_id {
            return Err(GatewayApiError::AlreadyDeleted.into());
        }
        if let Some(expected_ver) = args.expected_version
            && gateway.version < expected_ver
        {
            return Err(GatewayApiError::StaleResponse(
                "Gateway version is older than expected_version",
            )
            .into());
        }
        let replay_expected_version = args.expected_version.unwrap_or(gateway.version);
        let replay_retry_cmd = format_gateway_lifecycle_retry_command(
            "delete",
            &gateway.id,
            Some(replay_expected_version),
            Some(&request_id),
            &origin,
            explicit_cloud,
        );
        let spec = DeleteGatewaySpec {
            gateway_id: &gateway.id,
            expected_version: replay_expected_version,
            cell_edit_version: gateway.cell_edit_version,
            expected_name: &gateway.name,
            target_endpoint_id: &gateway.target_endpoint.id,
            target_endpoint_expected_version: gateway.target_endpoint.version,
            target_endpoint_expected_identity: &gateway.target_endpoint.endpoint_identity,
        };
        let deleted = client
            .delete_gateway_with_recovery(
                &origin,
                &session.access_token,
                &request_id,
                &spec,
                poll_options,
                &mut cancel,
            )
            .await
            .map_err(|error| {
                map_gateway_client_error(
                    error,
                    &format!("confirming deletion of Gateway `{}`", gateway.id),
                    &replay_retry_cmd,
                    &origin,
                    explicit_cloud,
                    false,
                )
            })?;
        if args.json {
            write_json_stdout(&GatewayLifecycleJson {
                origin: session.origin,
                request_id: deleted.request_id,
                enforcement: deleted.enforcement,
                gateway: deleted.gateway,
            })?;
            return Ok(());
        }
        let mut stdout = io::stdout().lock();
        writeln!(
            stdout,
            "Gateway {} ({}, version {}) is already deleted (enforcement: {}, request ID: {}).",
            deleted.gateway.name,
            deleted.gateway.id,
            deleted.gateway.version,
            deleted.enforcement.as_str(),
            deleted.request_id
        )?;
        return Ok(());
    }

    if let Some(expected_ver) = args.expected_version
        && gateway.version != expected_ver
    {
        return Err(GatewayApiError::VersionConflict.into());
    }

    let assignments = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.list_gateway_assignments(&origin, &session.access_token, &gateway.id) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("listing assignments for Gateway `{}`", gateway.id),
                &initial_retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?,
    };

    let retry_cmd = format_gateway_lifecycle_retry_command(
        "delete",
        &gateway.id,
        Some(gateway.version),
        Some(&request_id),
        &origin,
        explicit_cloud,
    );

    let active_hostnames: Vec<String> = assignments
        .iter()
        .filter(|a| a.lifecycle == AssignmentLifecycle::Active)
        .map(|a| format!("{} (Service `{}`)", a.hostname, a.service))
        .collect();

    let mut prompt_block = String::new();
    {
        use std::fmt::Write as _;
        let _ = writeln!(
            prompt_block,
            "You are about to permanently delete this Gateway:"
        );
        let _ = writeln!(prompt_block, "  Origin:                 {}", session.origin);
        let _ = writeln!(
            prompt_block,
            "  Signed-in identity:     {}",
            format_signed_in_user_label(&account)
        );
        let _ = writeln!(
            prompt_block,
            "  Account owner:          {}",
            format_account_owner_label(&account)
        );
        if let Some(cell_ver) = gateway.cell_edit_version {
            let _ = writeln!(
                prompt_block,
                "  Gateway:                {} ({}, v{}, cell edit v{}, state: {})",
                gateway.name,
                gateway.id,
                gateway.version,
                cell_ver,
                gateway.state.display_label()
            );
        } else {
            let _ = writeln!(
                prompt_block,
                "  Gateway:                {} ({}, v{}, state: {})",
                gateway.name,
                gateway.id,
                gateway.version,
                gateway.state.display_label()
            );
        }
        if gateway.enforcement == Some(GatewayEnforcement::Pending) {
            let _ = writeln!(prompt_block, "  Pending enforcement:    pending");
        }
        if let Some(ref addr) = gateway.public_address {
            let _ = writeln!(
                prompt_block,
                "  Stable public address:  {addr} (will be permanently released)"
            );
        }
        let _ = writeln!(
            prompt_block,
            "  Target Endpoint:        {} ({}, v{})",
            gateway.target_endpoint.name,
            gateway.target_endpoint.id,
            gateway.target_endpoint.version
        );
        let _ = writeln!(
            prompt_block,
            "  Target fingerprint:     {} ({})",
            gateway.target_endpoint.comparison_fingerprint,
            gateway.target_endpoint.endpoint_identity
        );
        if active_hostnames.is_empty() {
            let _ = writeln!(prompt_block, "  Affected hostnames:     none");
        } else {
            let _ = writeln!(
                prompt_block,
                "  Affected hostnames:     {}",
                active_hostnames.join(", ")
            );
        }
        let _ = writeln!(
            prompt_block,
            "  Downtime notice:        Deleting permanently removes public ingress and releases the stable public address."
        );
        let _ = writeln!(
            prompt_block,
            "  Safety notice:          Bound to immutable Gateway ID `{}` and version {}. Reusing this display name on a replacement Gateway cannot redirect this request. Private calls, private Caller grants, and local files are unaffected.",
            gateway.id, gateway.version
        );
    }
    write_stderr_prompt(&prompt_block)?;

    reject_pre_supplied_confirmation()
        .map_err(|e| map_grant_terminal_error("Gateway deletion", e))?;

    let expected_name = gateway.name.clone();
    write_stderr_prompt(&format!(
        "Type the current Gateway display name ({expected_name}) to confirm deleting Gateway {} (v{}): ",
        gateway.id, gateway.version
    ))?;

    let confirmed = match read_terminal_line(None, &mut cancel)
        .await
        .map_err(|e| map_grant_terminal_error("Gateway deletion", e))?
    {
        TerminalLineOutcome::Line(line) => line.trim() == expected_name,
        TerminalLineOutcome::Eof => false,
    };
    if !confirmed {
        return Err(map_grant_terminal_error(
            "Gateway deletion",
            EnrollmentError::ConfirmationDeclined,
        ));
    }

    // Pre-commit recheck: verify immutable Gateway ID, version, current display name, state, and
    // target Endpoint so reusing a display name on a replacement Gateway cannot redirect this
    // request.
    let rechecked_gw = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(GatewayApiError::Cancelled.into()),
        result = client.get_gateway(&origin, &session.access_token, &gateway.id) => result.map_err(|error| {
            map_gateway_client_error(
                error,
                &format!("rechecking Gateway `{}`", gateway.id),
                &retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?,
    };
    if rechecked_gw.id != gateway.id
        || rechecked_gw.version != gateway.version
        || rechecked_gw.name != gateway.name
        || rechecked_gw.state != gateway.state
        || rechecked_gw.cell_edit_version != gateway.cell_edit_version
        || rechecked_gw.target_endpoint.id != gateway.target_endpoint.id
        || rechecked_gw.target_endpoint.version != gateway.target_endpoint.version
        || rechecked_gw.target_endpoint.endpoint_identity
            != gateway.target_endpoint.endpoint_identity
    {
        return Err(
            "Gateway deletion aborted: Gateway changed while confirming (stale version, name, or state change); re-run to inspect and reconfirm"
                .into(),
        );
    }

    let spec = DeleteGatewaySpec {
        gateway_id: &rechecked_gw.id,
        expected_version: rechecked_gw.version,
        cell_edit_version: rechecked_gw.cell_edit_version,
        expected_name: &rechecked_gw.name,
        target_endpoint_id: &rechecked_gw.target_endpoint.id,
        target_endpoint_expected_version: rechecked_gw.target_endpoint.version,
        target_endpoint_expected_identity: &rechecked_gw.target_endpoint.endpoint_identity,
    };

    let deleted = client
        .delete_gateway_with_recovery(
            &origin,
            &session.access_token,
            &request_id,
            &spec,
            poll_options,
            &mut cancel,
        )
        .await
        .map_err(|error| {
            map_gateway_client_error(
                error,
                &format!(
                    "deleting Gateway `{}` ({})",
                    rechecked_gw.id, rechecked_gw.name
                ),
                &retry_cmd,
                &origin,
                explicit_cloud,
                false,
            )
        })?;

    if args.json {
        write_json_stdout(&GatewayLifecycleJson {
            origin: session.origin,
            request_id: deleted.request_id,
            enforcement: deleted.enforcement,
            gateway: deleted.gateway,
        })?;
        return Ok(());
    }

    let mut stdout = io::stdout().lock();
    match deleted.enforcement {
        GatewayEnforcement::Pending => {
            writeln!(
                stdout,
                "Deletion saved; enforcement is pending for Gateway {} ({}, version {}, request ID: {}).",
                deleted.gateway.name,
                deleted.gateway.id,
                deleted.gateway.version,
                deleted.request_id
            )?;
            writeln!(
                stdout,
                "  Enforcement:            pending (server is removing public ingress from live Relays)."
            )?;
        }
        GatewayEnforcement::Enforced => {
            writeln!(
                stdout,
                "Deleted Gateway {} ({}, version {}, request ID: {}).",
                deleted.gateway.name,
                deleted.gateway.id,
                deleted.gateway.version,
                deleted.request_id
            )?;
            writeln!(stdout, "  Enforcement:            enforced.")?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
async fn run_gateway_delete(
    _origin: ManagementOrigin,
    _explicit_cloud: bool,
    args: CloudGatewayDeleteArgs,
) -> CommandResult {
    validate_gateway_id(&args.id)?;
    if let Some(ver) = args.expected_version {
        validate_expected_version(ver).map_err(|_| GatewayApiError::InvalidExpectedVersion)?;
    }
    if let Some(ref id) = args.request_id {
        validate_request_id(id).map_err(|_| GatewayApiError::InvalidRequestId)?;
    }
    Err(map_grant_terminal_error(
        "Gateway deletion",
        EnrollmentError::InteractiveTerminalRequired,
    ))
}

fn format_grant_lifecycle_label(grant: &CallerGrant) -> &'static str {
    match (grant.lifecycle, grant.enforcement) {
        (GrantLifecycle::Active, Some(GrantEnforcement::Pending)) => "active (enforcement pending)",
        (GrantLifecycle::Active, Some(GrantEnforcement::Enforced)) => "active (enforced)",
        (GrantLifecycle::Active, None) => "active",
        (GrantLifecycle::Revoked, Some(GrantEnforcement::Pending)) => {
            "revoked (enforcement pending)"
        }
        (GrantLifecycle::Revoked, Some(GrantEnforcement::Enforced)) => "revoked (enforced)",
        (GrantLifecycle::Revoked, None) => "revoked",
    }
}

fn format_grant_create_retry_command(
    caller_id: &str,
    host_id: &str,
    caller_version: Option<u64>,
    host_version: Option<u64>,
    request_id: Option<&str>,
    origin: &ManagementOrigin,
    explicit_cloud: bool,
) -> String {
    let mut cmd = format_cloud_command("runewarp cloud grant create", origin, explicit_cloud);
    cmd.push_str(&format!(" --caller {caller_id} --host {host_id}"));
    if let Some(ver) = caller_version {
        cmd.push_str(&format!(" --caller-version {ver}"));
    }
    if let Some(ver) = host_version {
        cmd.push_str(&format!(" --host-version {ver}"));
    }
    if let Some(req_id) = request_id {
        cmd.push_str(&format!(" --request-id {req_id}"));
    }
    cmd
}

fn format_grant_revoke_retry_command(
    grant_id: &str,
    expected_version: Option<u64>,
    request_id: Option<&str>,
    origin: &ManagementOrigin,
    explicit_cloud: bool,
) -> String {
    let mut cmd = format_cloud_command("runewarp cloud grant revoke", origin, explicit_cloud);
    if let Some(ver) = expected_version {
        cmd.push_str(&format!(" --expected-version {ver}"));
    }
    if let Some(req_id) = request_id {
        cmd.push_str(&format!(" --request-id {req_id}"));
    }
    cmd.push(' ');
    cmd.push_str(&format_endpoint_id_arg(grant_id));
    cmd
}

fn map_grant_client_error(
    error: ManagementClientError,
    action: &str,
    retry_cmd: &str,
    origin: &ManagementOrigin,
    explicit_cloud: bool,
) -> Box<dyn std::error::Error> {
    let login_hint = format_login_hint(origin, explicit_cloud);
    match error {
        ManagementClientError::GrantApi(GrantApiError::RecentVerificationRequired)
        | ManagementClientError::EndpointApi(EndpointApiError::RecentVerificationRequired) => {
            format!(
                "{action} requires recent verification (expired proof); run `{login_hint}` and then explicitly retry `{retry_cmd}`"
            )
            .into()
        }
        ManagementClientError::GrantApi(GrantApiError::Unauthorized { status })
        | ManagementClientError::EndpointApi(EndpointApiError::Unauthorized { status }) => format!(
            "management session for {} is unauthorized or revoked (HTTP {status}); run `{login_hint}` to sign in again",
            origin.authority()
        )
        .into(),
        ManagementClientError::GrantApi(GrantApiError::UncertainReply { request_id }) => format!(
            "{action} received an uncertain reply (request ID: {request_id}); the server may have already applied the change. Retry with the original request identity: `{retry_cmd}`"
        )
        .into(),
        ManagementClientError::GrantApi(GrantApiError::CancelledUncertain { request_id }) => format!(
            "{action} was cancelled after dispatch (request ID: {request_id}); the server may have already applied the change. Retry with the original request identity: `{retry_cmd}`"
        )
        .into(),
        other => other.into(),
    }
}

fn map_grant_terminal_error(action: &str, error: EnrollmentError) -> Box<dyn std::error::Error> {
    match error {
        EnrollmentError::InteractiveTerminalRequired => {
            format!("{action} requires an interactive terminal for confirmation").into()
        }
        EnrollmentError::PreSuppliedConfirmation => format!(
            "{action} aborted: pre-supplied terminal input is not allowed before the confirmation prompt is displayed"
        )
        .into(),
        EnrollmentError::ConfirmationDeclined => format!("{action} cancelled").into(),
        EnrollmentError::TerminalInputClosed => {
            format!("{action} cancelled: terminal input closed").into()
        }
        EnrollmentError::TerminalInputTooLong => {
            format!("{action} cancelled: terminal input exceeded the maximum line length").into()
        }
        EnrollmentError::TerminalReadFailed => {
            format!("{action} cancelled: failed to read confirmation from terminal").into()
        }
        EnrollmentError::Cancelled => format!("{action} cancelled").into(),
        other => other.into(),
    }
}

async fn run_grant_list(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    args: CloudGrantListArgs,
) -> CommandResult {
    if let Some(ref caller_id) = args.caller {
        validate_endpoint_id(caller_id)?;
    }
    if let Some(ref host_id) = args.host {
        validate_endpoint_id(host_id)?;
    }

    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin, explicit_cloud);
    let Some(session) = store.load(&origin)? else {
        return Err(format!(
            "not signed in to {}; run `{login_hint}`",
            origin.authority()
        )
        .into());
    };

    let (config, _) = build_client_settings()?;
    let client = ManagementClient::new(config);
    let retry_cmd = format_cloud_command("runewarp cloud grant list", &origin, explicit_cloud);
    let grants = client
        .list_grants(
            &origin,
            &session.access_token,
            args.caller.as_deref(),
            args.host.as_deref(),
        )
        .await
        .map_err(|error| {
            map_grant_client_error(
                error,
                "listing Caller grants",
                &retry_cmd,
                &origin,
                explicit_cloud,
            )
        })?;

    if args.json {
        write_json_stdout(&GrantListJson {
            origin: session.origin,
            grants,
        })?;
        return Ok(());
    }

    let mut stdout = io::stdout().lock();
    if grants.is_empty() {
        writeln!(
            stdout,
            "No directional Caller grants for {}.",
            session.origin
        )?;
        writeln!(
            stdout,
            "Note: Caller grants are strictly directional (caller -> host); reverse access is never inferred."
        )?;
        return Ok(());
    }

    writeln!(
        stdout,
        "ID  VER  STATUS  CALLER (ID, VER, FINGERPRINT)  ->  HOST (ID, VER, FINGERPRINT)"
    )?;
    for grant in &grants {
        writeln!(
            stdout,
            "{}  {}  {}  {} ({}, v{}, {})  ->  {} ({}, v{}, {})",
            grant.id,
            grant.version,
            format_grant_lifecycle_label(grant),
            grant.caller.name,
            grant.caller.id,
            grant.caller.version,
            grant.caller.endpoint_identity,
            grant.host.name,
            grant.host.id,
            grant.host.version,
            grant.host.endpoint_identity,
        )?;
    }
    writeln!(stdout)?;
    writeln!(
        stdout,
        "Note: Grants are strictly directional (caller -> host only; reverse access is never inferred)."
    )?;
    writeln!(stdout, "Note: {WILDCARD_SERVICE_WARNING}")?;
    Ok(())
}

#[cfg(unix)]
async fn run_grant_create(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    args: CloudGrantCreateArgs,
) -> CommandResult {
    validate_endpoint_id(&args.caller)?;
    validate_endpoint_id(&args.host)?;
    if args.caller == args.host {
        return Err(GrantApiError::SelfGrantNotAllowed.into());
    }
    if let Some(ver) = args.caller_version {
        validate_expected_version(ver)?;
    }
    if let Some(ver) = args.host_version {
        validate_expected_version(ver)?;
    }
    let request_id = match args.request_id {
        Some(ref id) => validate_request_id(id)?.to_owned(),
        None => generate_request_id(),
    };

    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin, explicit_cloud);
    let Some(session) = store.load(&origin)? else {
        return Err(format!(
            "not signed in to {}; run `{login_hint}`",
            origin.authority()
        )
        .into());
    };

    ensure_interactive_stdin().map_err(|e| map_grant_terminal_error("Caller grant creation", e))?;

    let cancel = login_cancelled()?;
    tokio::pin!(cancel);

    let (config, poll_options) = build_client_settings()?;
    let client = ManagementClient::new(config);
    let retry_cmd = format_grant_create_retry_command(
        &args.caller,
        &args.host,
        args.caller_version,
        args.host_version,
        Some(&request_id),
        &origin,
        explicit_cloud,
    );

    let caller_ep = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(map_grant_terminal_error("Caller grant creation", EnrollmentError::Cancelled)),
        result = client.get_endpoint(&origin, &session.access_token, &args.caller) => result.map_err(|error| {
            map_grant_client_error(
                error,
                &format!("inspecting caller Endpoint `{}`", args.caller),
                &retry_cmd,
                &origin,
                explicit_cloud,
            )
        })?,
    };
    let host_ep = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(map_grant_terminal_error("Caller grant creation", EnrollmentError::Cancelled)),
        result = client.get_endpoint(&origin, &session.access_token, &args.host) => result.map_err(|error| {
            map_grant_client_error(
                error,
                &format!("inspecting host Endpoint `{}`", args.host),
                &retry_cmd,
                &origin,
                explicit_cloud,
            )
        })?,
    };

    if caller_ep.lifecycle == EndpointLifecycle::Retired
        || host_ep.lifecycle == EndpointLifecycle::Retired
    {
        return Err(GrantApiError::EndpointRetired.into());
    }
    if let Some(expected_ver) = args.caller_version
        && caller_ep.version != expected_ver
    {
        return Err(GrantApiError::VersionConflict.into());
    }
    if let Some(expected_ver) = args.host_version
        && host_ep.version != expected_ver
    {
        return Err(GrantApiError::VersionConflict.into());
    }

    let mut prompt_block = String::new();
    {
        use std::fmt::Write as _;
        let _ = writeln!(
            prompt_block,
            "You are about to create a directional Caller grant:"
        );
        let _ = writeln!(prompt_block, "  Origin:                 {}", session.origin);
        let _ = writeln!(
            prompt_block,
            "  Direction:              {} ({}, v{})  -->  {} ({}, v{})",
            caller_ep.name,
            caller_ep.id,
            caller_ep.version,
            host_ep.name,
            host_ep.id,
            host_ep.version
        );
        let _ = writeln!(prompt_block, "  Caller:");
        let _ = writeln!(prompt_block, "    Endpoint ID:          {}", caller_ep.id);
        let _ = writeln!(prompt_block, "    Name:                 {}", caller_ep.name);
        let _ = writeln!(
            prompt_block,
            "    Version:              {}",
            caller_ep.version
        );
        let _ = writeln!(
            prompt_block,
            "    Connection:           {}",
            caller_ep.connection.state.display_label()
        );
        let _ = writeln!(
            prompt_block,
            "    Comparison fp:        {}",
            caller_ep.comparison_fingerprint
        );
        let _ = writeln!(
            prompt_block,
            "    Endpoint identity:    {}",
            caller_ep.endpoint_identity
        );
        let _ = writeln!(prompt_block, "  Host:");
        let _ = writeln!(prompt_block, "    Endpoint ID:          {}", host_ep.id);
        let _ = writeln!(prompt_block, "    Name:                 {}", host_ep.name);
        let _ = writeln!(
            prompt_block,
            "    Version:              {}",
            host_ep.version
        );
        let _ = writeln!(
            prompt_block,
            "    Connection:           {}",
            host_ep.connection.state.display_label()
        );
        let _ = writeln!(
            prompt_block,
            "    Comparison fp:        {}",
            host_ep.comparison_fingerprint
        );
        let _ = writeln!(
            prompt_block,
            "    Endpoint identity:    {}",
            host_ep.endpoint_identity
        );
        let _ = writeln!(
            prompt_block,
            "  Directionality:         This allows ONLY {} to initiate Endpoint links to {}. Reverse access ({} -> {}) is NEVER inferred.",
            caller_ep.name, host_ep.name, host_ep.name, caller_ep.name
        );
        let _ = writeln!(
            prompt_block,
            "  Wildcard Services:      {WILDCARD_SERVICE_WARNING}"
        );
        let _ = writeln!(
            prompt_block,
            "  Local pins:             Runewarp never edits local config.toml or [peers] pins automatically."
        );
    }
    write_prompt(args.json, &prompt_block)?;

    reject_pre_supplied_confirmation()
        .map_err(|e| map_grant_terminal_error("Caller grant creation", e))?;

    write_prompt(
        args.json,
        &format!(
            "Confirm directional Caller grant ({} -> {})? [y/N]: ",
            caller_ep.name, host_ep.name
        ),
    )?;

    let confirmed = match read_terminal_line(None, &mut cancel)
        .await
        .map_err(|e| map_grant_terminal_error("Caller grant creation", e))?
    {
        TerminalLineOutcome::Line(line) => {
            let trimmed = line.trim();
            trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes")
        }
        TerminalLineOutcome::Eof => false,
    };
    if !confirmed {
        return Err(map_grant_terminal_error(
            "Caller grant creation",
            EnrollmentError::ConfirmationDeclined,
        ));
    }

    // Recheck both Endpoints before committing to guard against concurrent rename/version/identity
    // drift while the operator was confirming.
    let rechecked_caller = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(map_grant_terminal_error("Caller grant creation", EnrollmentError::Cancelled)),
        result = client.get_endpoint(&origin, &session.access_token, &caller_ep.id) => result.map_err(|error| {
            map_grant_client_error(
                error,
                &format!("rechecking caller Endpoint `{}`", caller_ep.id),
                &retry_cmd,
                &origin,
                explicit_cloud,
            )
        })?,
    };
    let rechecked_host = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(map_grant_terminal_error("Caller grant creation", EnrollmentError::Cancelled)),
        result = client.get_endpoint(&origin, &session.access_token, &host_ep.id) => result.map_err(|error| {
            map_grant_client_error(
                error,
                &format!("rechecking host Endpoint `{}`", host_ep.id),
                &retry_cmd,
                &origin,
                explicit_cloud,
            )
        })?,
    };

    if rechecked_caller.lifecycle == EndpointLifecycle::Retired
        || rechecked_host.lifecycle == EndpointLifecycle::Retired
    {
        return Err(GrantApiError::EndpointRetired.into());
    }
    if rechecked_caller.id != caller_ep.id
        || rechecked_caller.version != caller_ep.version
        || rechecked_caller.name != caller_ep.name
        || rechecked_caller.endpoint_identity != caller_ep.endpoint_identity
        || rechecked_host.id != host_ep.id
        || rechecked_host.version != host_ep.version
        || rechecked_host.name != host_ep.name
        || rechecked_host.endpoint_identity != host_ep.endpoint_identity
    {
        return Err(
            "Caller grant creation aborted: caller or host Endpoint changed while confirming (ID, version, name, or identity no longer matches); inspect both Endpoints before retrying"
                .into(),
        );
    }

    let spec = GrantTargetSpec {
        caller_id: &rechecked_caller.id,
        caller_expected_version: rechecked_caller.version,
        caller_expected_identity: &rechecked_caller.endpoint_identity,
        host_id: &rechecked_host.id,
        host_expected_version: rechecked_host.version,
        host_expected_identity: &rechecked_host.endpoint_identity,
    };

    let created = client
        .create_grant_with_recovery(
            &origin,
            &session.access_token,
            &request_id,
            &spec,
            poll_options,
            &mut cancel,
        )
        .await
        .map_err(|error| {
            map_grant_client_error(
                error,
                &format!(
                    "creating Caller grant ({} -> {})",
                    rechecked_caller.id, rechecked_host.id
                ),
                &retry_cmd,
                &origin,
                explicit_cloud,
            )
        })?;

    if args.json {
        write_json_stdout(&GrantCreateJson {
            origin: session.origin,
            request_id: created.request_id,
            outcome: created.outcome,
            reverse_access_inferred: false,
            wildcard_service_warning: WILDCARD_SERVICE_WARNING,
            grant: created.grant,
        })?;
        return Ok(());
    }

    let mut stdout = io::stdout().lock();
    writeln!(stdout)?;
    match created.outcome {
        GrantCreateOutcome::Created => writeln!(
            stdout,
            "Created directional Caller grant {} (version {}, request ID: {}).",
            created.grant.id, created.grant.version, created.request_id
        )?,
        GrantCreateOutcome::Unchanged => writeln!(
            stdout,
            "Caller grant {} already exists (identical regrant, version {}, request ID: {}).",
            created.grant.id, created.grant.version, created.request_id
        )?,
    }
    writeln!(
        stdout,
        "  Direction:   {} ({}, v{}, {}) -> {} ({}, v{}, {})",
        created.grant.caller.name,
        created.grant.caller.id,
        created.grant.caller.version,
        created.grant.caller.endpoint_identity,
        created.grant.host.name,
        created.grant.host.id,
        created.grant.host.version,
        created.grant.host.endpoint_identity
    )?;
    match created.grant.enforcement {
        Some(GrantEnforcement::Pending) => writeln!(
            stdout,
            "  Enforcement: pending (server is applying this grant to Relays)."
        )?,
        Some(GrantEnforcement::Enforced) => {
            writeln!(stdout, "  Enforcement: enforced.")?;
        }
        None => {}
    }
    writeln!(
        stdout,
        "  Note:        This grant allows only {} -> {} and does not grant or infer reverse access ({} -> {}).",
        created.grant.caller.name,
        created.grant.host.name,
        created.grant.host.name,
        created.grant.caller.name
    )?;
    writeln!(stdout, "  Note:        {WILDCARD_SERVICE_WARNING}")?;
    Ok(())
}

#[cfg(not(unix))]
async fn run_grant_create(
    _origin: ManagementOrigin,
    _explicit_cloud: bool,
    args: CloudGrantCreateArgs,
) -> CommandResult {
    validate_endpoint_id(&args.caller)?;
    validate_endpoint_id(&args.host)?;
    if args.caller == args.host {
        return Err(GrantApiError::SelfGrantNotAllowed.into());
    }
    if let Some(ver) = args.caller_version {
        validate_expected_version(ver)?;
    }
    if let Some(ver) = args.host_version {
        validate_expected_version(ver)?;
    }
    if let Some(ref id) = args.request_id {
        validate_request_id(id)?;
    }
    Err(map_grant_terminal_error(
        "Caller grant creation",
        EnrollmentError::InteractiveTerminalRequired,
    ))
}

#[cfg(unix)]
async fn run_grant_revoke(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    args: CloudGrantRevokeArgs,
) -> CommandResult {
    validate_grant_id(&args.id)?;
    if let Some(ver) = args.expected_version {
        validate_expected_version(ver)?;
    }
    let request_id = match args.request_id {
        Some(ref id) => validate_request_id(id)?.to_owned(),
        None => generate_request_id(),
    };

    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin, explicit_cloud);
    let Some(session) = store.load(&origin)? else {
        return Err(format!(
            "not signed in to {}; run `{login_hint}`",
            origin.authority()
        )
        .into());
    };

    ensure_interactive_stdin()
        .map_err(|e| map_grant_terminal_error("Caller grant revocation", e))?;

    let cancel = login_cancelled()?;
    tokio::pin!(cancel);

    let (config, poll_options) = build_client_settings()?;
    let client = ManagementClient::new(config);
    let retry_cmd = format_grant_revoke_retry_command(
        &args.id,
        args.expected_version,
        Some(&request_id),
        &origin,
        explicit_cloud,
    );

    let fetched = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(map_grant_terminal_error("Caller grant revocation", EnrollmentError::Cancelled)),
        result = client.get_grant(&origin, &session.access_token, &args.id) => result.map_err(|error| {
            map_grant_client_error(
                error,
                &format!("inspecting Caller grant `{}`", args.id),
                &retry_cmd,
                &origin,
                explicit_cloud,
            )
        })?,
    };

    if fetched.lifecycle == GrantLifecycle::Revoked {
        return Err(GrantApiError::AlreadyRevoked.into());
    }
    if let Some(expected_ver) = args.expected_version
        && fetched.version != expected_ver
    {
        return Err(GrantApiError::VersionConflict.into());
    }

    let mut prompt_block = String::new();
    {
        use std::fmt::Write as _;
        let _ = writeln!(
            prompt_block,
            "You are about to revoke this directional Caller grant:"
        );
        let _ = writeln!(prompt_block, "  Origin:                 {}", session.origin);
        let _ = writeln!(prompt_block, "  Grant ID:               {}", fetched.id);
        let _ = writeln!(
            prompt_block,
            "  Grant version:          {}",
            fetched.version
        );
        let _ = writeln!(
            prompt_block,
            "  Direction:              {} ({}, v{})  -->  {} ({}, v{})",
            fetched.caller.name,
            fetched.caller.id,
            fetched.caller.version,
            fetched.host.name,
            fetched.host.id,
            fetched.host.version
        );
        let _ = writeln!(
            prompt_block,
            "  Caller fingerprint:     {} ({})",
            fetched.caller.comparison_fingerprint, fetched.caller.endpoint_identity
        );
        let _ = writeln!(
            prompt_block,
            "  Host fingerprint:       {} ({})",
            fetched.host.comparison_fingerprint, fetched.host.endpoint_identity
        );
        let _ = writeln!(
            prompt_block,
            "  Note:                   Revoking this grant affects only {} -> {}; any separate reverse grant is independent.",
            fetched.caller.name, fetched.host.name
        );
    }
    write_prompt(args.json, &prompt_block)?;

    reject_pre_supplied_confirmation()
        .map_err(|e| map_grant_terminal_error("Caller grant revocation", e))?;

    write_prompt(
        args.json,
        &format!(
            "Confirm revoking directional Caller grant {} ({} -> {})? [y/N]: ",
            fetched.id, fetched.caller.name, fetched.host.name
        ),
    )?;

    let confirmed = match read_terminal_line(None, &mut cancel)
        .await
        .map_err(|e| map_grant_terminal_error("Caller grant revocation", e))?
    {
        TerminalLineOutcome::Line(line) => {
            let trimmed = line.trim();
            trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes")
        }
        TerminalLineOutcome::Eof => false,
    };
    if !confirmed {
        return Err(map_grant_terminal_error(
            "Caller grant revocation",
            EnrollmentError::ConfirmationDeclined,
        ));
    }

    let rechecked = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(map_grant_terminal_error("Caller grant revocation", EnrollmentError::Cancelled)),
        result = client.get_grant(&origin, &session.access_token, &fetched.id) => result.map_err(|error| {
            map_grant_client_error(
                error,
                &format!("rechecking Caller grant `{}`", fetched.id),
                &retry_cmd,
                &origin,
                explicit_cloud,
            )
        })?,
    };

    if rechecked.lifecycle == GrantLifecycle::Revoked {
        return Err(GrantApiError::AlreadyRevoked.into());
    }
    if rechecked.id != fetched.id
        || rechecked.version != fetched.version
        || rechecked.caller.id != fetched.caller.id
        || rechecked.caller.name != fetched.caller.name
        || rechecked.caller.version != fetched.caller.version
        || rechecked.caller.endpoint_identity != fetched.caller.endpoint_identity
        || rechecked.host.id != fetched.host.id
        || rechecked.host.name != fetched.host.name
        || rechecked.host.version != fetched.host.version
        || rechecked.host.endpoint_identity != fetched.host.endpoint_identity
    {
        return Err(
            "Caller grant revocation aborted: grant changed while confirming (ID, version, names, or Endpoint identities no longer match); inspect the grant before retrying"
                .into(),
        );
    }

    let spec = GrantTargetSpec {
        caller_id: &rechecked.caller.id,
        caller_expected_version: rechecked.caller.version,
        caller_expected_identity: &rechecked.caller.endpoint_identity,
        host_id: &rechecked.host.id,
        host_expected_version: rechecked.host.version,
        host_expected_identity: &rechecked.host.endpoint_identity,
    };

    let revoked = client
        .revoke_grant_with_recovery(
            &origin,
            &session.access_token,
            &rechecked.id,
            &request_id,
            rechecked.version,
            &spec,
            poll_options,
            &mut cancel,
        )
        .await
        .map_err(|error| {
            map_grant_client_error(
                error,
                &format!("revoking Caller grant `{}`", rechecked.id),
                &retry_cmd,
                &origin,
                explicit_cloud,
            )
        })?;

    if args.json {
        write_json_stdout(&GrantRevokeJson {
            origin: session.origin,
            request_id: revoked.request_id,
            grant: revoked.grant,
        })?;
        return Ok(());
    }

    let mut stdout = io::stdout().lock();
    writeln!(stdout)?;
    writeln!(
        stdout,
        "Revoked directional Caller grant {} (version {}, request ID: {}).",
        revoked.grant.id, revoked.grant.version, revoked.request_id
    )?;
    writeln!(
        stdout,
        "  Direction:   {} ({}, v{}, {}) -> {} ({}, v{}, {})",
        revoked.grant.caller.name,
        revoked.grant.caller.id,
        revoked.grant.caller.version,
        revoked.grant.caller.endpoint_identity,
        revoked.grant.host.name,
        revoked.grant.host.id,
        revoked.grant.host.version,
        revoked.grant.host.endpoint_identity
    )?;
    match revoked.grant.enforcement {
        Some(GrantEnforcement::Pending) => writeln!(
            stdout,
            "  Enforcement: pending (server is removing this grant from live Relays)."
        )?,
        Some(GrantEnforcement::Enforced) => {
            writeln!(stdout, "  Enforcement: enforced.")?;
        }
        None => {}
    }
    Ok(())
}

#[cfg(not(unix))]
async fn run_grant_revoke(
    _origin: ManagementOrigin,
    _explicit_cloud: bool,
    args: CloudGrantRevokeArgs,
) -> CommandResult {
    validate_grant_id(&args.id)?;
    if let Some(ver) = args.expected_version {
        validate_expected_version(ver)?;
    }
    if let Some(ref id) = args.request_id {
        validate_request_id(id)?;
    }
    Err(map_grant_terminal_error(
        "Caller grant revocation",
        EnrollmentError::InteractiveTerminalRequired,
    ))
}

async fn run_session_revoke(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    args: CloudSessionRevokeArgs,
) -> CommandResult {
    if args.id.eq_ignore_ascii_case("current") {
        let logout_cmd = format_cloud_command("runewarp cloud logout", &origin, explicit_cloud);
        return Err(format!(
            "cannot revoke the current session with `session revoke`; run `{logout_cmd}` instead"
        )
        .into());
    }
    validate_session_id(&args.id)?;

    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin, explicit_cloud);
    let Some(session) = store.load(&origin)? else {
        return Err(format!(
            "not signed in to {}; run `{login_hint}`",
            origin.authority()
        )
        .into());
    };

    if session.session_id.as_deref() == Some(args.id.as_str()) {
        let logout_cmd = format_cloud_command("runewarp cloud logout", &origin, explicit_cloud);
        return Err(format!(
            "cannot revoke the current session `{}` with `session revoke`; run `{logout_cmd}` instead",
            args.id
        )
        .into());
    }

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
            let retry_cmd = format_revoke_retry_command(&args.id, &origin, explicit_cloud);
            Err(format!(
                "revoking session `{}` requires recent verification; run `{login_hint}` and then explicitly retry `{retry_cmd}`",
                args.id
            )
            .into())
        }
        Err(error) => Err(error.into()),
    }
}

async fn run_logout(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    args: CloudLogoutArgs,
) -> CommandResult {
    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin, explicit_cloud);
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
                let retry_cmd =
                    format_cloud_command("runewarp cloud logout --all", &origin, explicit_cloud);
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
            let retry_cmd = format_cloud_command("runewarp cloud logout", &origin, explicit_cloud);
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

#[derive(Serialize)]
struct DomainListJson {
    origin: String,
    domains: Vec<ManagedDomain>,
}

#[derive(Serialize)]
struct DomainShowJson {
    origin: String,
    domain: ManagedDomain,
}

#[derive(Serialize)]
struct DomainAddJson {
    origin: String,
    request_id: String,
    outcome: DomainAddOutcome,
    domain: ManagedDomain,
}

#[derive(Serialize)]
struct DomainVerifyJson {
    origin: String,
    domain: ManagedDomain,
}

#[derive(Serialize)]
struct DomainReleaseJson {
    origin: String,
    request_id: String,
    enforcement: DomainEnforcement,
    domain: ManagedDomain,
}

fn format_domain_owner_label(domain: &ManagedDomain) -> String {
    match &domain.canonical_owner.account_name {
        Some(name) => format!("{} ({name})", domain.canonical_owner.account_id),
        None => domain.canonical_owner.account_id.clone(),
    }
}

fn format_domain_add_retry_command(
    domain: &str,
    request_id: Option<&str>,
    origin: &ManagementOrigin,
    explicit_cloud: bool,
) -> String {
    let mut cmd = format_cloud_command("runewarp cloud domain add", origin, explicit_cloud);
    if let Some(req_id) = request_id {
        cmd.push_str(&format!(" --request-id {req_id}"));
    }
    let quoted_domain = format_shell_quoted_arg(domain);
    cmd.push_str(&format!(" {quoted_domain}"));
    cmd
}

fn format_domain_release_retry_command(
    id: &str,
    expected_version: Option<u64>,
    request_id: Option<&str>,
    origin: &ManagementOrigin,
    explicit_cloud: bool,
) -> String {
    let mut cmd = format_cloud_command("runewarp cloud domain release", origin, explicit_cloud);
    if let Some(ver) = expected_version {
        cmd.push_str(&format!(" --expected-version {ver}"));
    }
    if let Some(req_id) = request_id {
        cmd.push_str(&format!(" --request-id {req_id}"));
    }
    if id.starts_with('-') {
        cmd.push_str(&format!(" -- {id}"));
    } else {
        cmd.push_str(&format!(" {id}"));
    }
    cmd
}

fn map_domain_client_error(
    error: ManagementClientError,
    action: &str,
    retry_cmd: &str,
    origin: &ManagementOrigin,
    explicit_cloud: bool,
) -> Box<dyn std::error::Error> {
    let login_hint = format_login_hint(origin, explicit_cloud);
    match error {
        ManagementClientError::DomainApi(DomainApiError::RecentVerificationRequired)
        | ManagementClientError::Api(ManagementApiError::RecentVerificationRequired) => format!(
            "{action} requires recent verification (expired proof); run `{login_hint}` and then explicitly retry `{retry_cmd}`"
        )
        .into(),
        ManagementClientError::DomainApi(DomainApiError::Unauthorized { status })
        | ManagementClientError::Api(ManagementApiError::Unauthorized { status }) => format!(
            "management session for {} is unauthorized or revoked (HTTP {status}); run `{login_hint}` to sign in again",
            origin.authority()
        )
        .into(),
        ManagementClientError::DomainApi(DomainApiError::UncertainReply { request_id }) => format!(
            "{action} received an uncertain reply (request ID: {request_id}); the server may have already applied the change. Retry with the original request identity: `{retry_cmd}`"
        )
        .into(),
        ManagementClientError::DomainApi(DomainApiError::CancelledUncertain { request_id }) => {
            format!(
                "{action} was cancelled after dispatch (request ID: {request_id}); the server may have already applied the change. Retry with the original request identity: `{retry_cmd}`"
            )
            .into()
        }
        other => other.into(),
    }
}

fn write_domain_detail_human(
    stdout: &mut impl Write,
    origin: &str,
    domain: &ManagedDomain,
) -> io::Result<()> {
    writeln!(stdout, "Origin:                 {origin}")?;
    writeln!(stdout, "Domain ID:              {}", domain.id)?;
    writeln!(stdout, "Version:                {}", domain.version)?;
    writeln!(
        stdout,
        "Canonical domain:       {}",
        domain.canonical_domain
    )?;
    writeln!(
        stdout,
        "Canonical owner:        {}",
        format_domain_owner_label(domain)
    )?;
    writeln!(
        stdout,
        "Proof state:            {}",
        domain.proof_state.display_label()
    )?;
    writeln!(
        stdout,
        "Attachment state:       {}",
        domain.attachment_state.display_label()
    )?;
    writeln!(
        stdout,
        "Certificate state:      {}",
        domain.certificate_state.display_label()
    )?;
    writeln!(
        stdout,
        "Routing state:          {}",
        domain.routing_state.display_label()
    )?;
    if domain.expansion_blocked {
        writeln!(
            stdout,
            "Expansion blocked:      yes (uncertainty, proof loss, or dispute blocks expansion)"
        )?;
    }
    if domain.dispute_frozen {
        writeln!(
            stdout,
            "Dispute/freeze:         active (fresh Account-bound proof required after dispute resolution; DNS proof alone cannot transfer ownership)"
        )?;
    }
    if domain.has_pending_enforcement() {
        writeln!(
            stdout,
            "Pending withdrawal:     yes (server-side enforcement in progress; release is blocked until complete)"
        )?;
    }
    if let Some(detail) = &domain.status_detail {
        writeln!(stdout, "Status detail:          {detail}")?;
    }
    writeln!(
        stdout,
        "Dedicated namespace:    {}",
        domain.dedicated_namespace
    )?;
    if let Some(parent) = &domain.wildcard_parent {
        writeln!(stdout, "Wildcard parent:        {parent}")?;
    }
    if let Some(root_txt) = &domain.root_txt_proof {
        writeln!(
            stdout,
            "Root TXT proof:         TXT {} = {}",
            root_txt.host, root_txt.value
        )?;
    }
    if let Some(parent_txt) = &domain.wildcard_parent_txt_proof {
        writeln!(
            stdout,
            "Wildcard-parent TXT:    TXT {} = {}",
            parent_txt.host, parent_txt.value
        )?;
    }
    if let Some(alias) = &domain.alias_destination {
        writeln!(
            stdout,
            "Alias destination:      {} {} -> {}",
            alias.record_type, alias.host, alias.target
        )?;
    }
    if let Some(created_at) = &domain.created_at {
        writeln!(stdout, "Created at:             {created_at}")?;
    }
    if let Some(updated_at) = &domain.updated_at {
        writeln!(stdout, "Updated at:             {updated_at}")?;
    }
    if let Some(verified_at) = &domain.verified_at {
        writeln!(stdout, "Verified at:            {verified_at}")?;
    }
    if let Some(released_at) = &domain.released_at {
        writeln!(stdout, "Released at:            {released_at}")?;
    }
    writeln!(stdout)?;
    writeln!(
        stdout,
        "DNS guidance: Direct TXT proof records live in the dedicated `{}` namespace so existing DNS records stay untouched. Runewarp never edits your DNS.",
        domain.dedicated_namespace
    )?;
    if domain.wildcard_parent.is_some() || domain.wildcard_parent_txt_proof.is_some() {
        writeln!(
            stdout,
            "Wildcard scope: Wildcard claims require a separate wildcard-parent TXT proof in addition to the root TXT proof. Single-label scope (`*.parent.example`) covers one leftmost label under `parent.example`, never the parent itself or deeper labels."
        )?;
    }
    writeln!(
        stdout,
        "Policy: DNS proof alone cannot transfer ownership from another Account and never publishes or reactivates a hostname (publish separately with `runewarp cloud gateway publish`)."
    )?;
    Ok(())
}

async fn run_domain_list(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    args: CloudJsonArgs,
) -> CommandResult {
    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin, explicit_cloud);
    let Some(session) = store.load(&origin)? else {
        return Err(format!(
            "not signed in to {}; run `{login_hint}`",
            origin.authority()
        )
        .into());
    };

    let (config, _) = build_client_settings()?;
    let client = ManagementClient::new(config);
    let retry_cmd = format_cloud_command("runewarp cloud domain list", &origin, explicit_cloud);
    let domains = client
        .list_domains(&origin, &session.access_token)
        .await
        .map_err(|error| {
            map_domain_client_error(
                error,
                "listing Domain claims",
                &retry_cmd,
                &origin,
                explicit_cloud,
            )
        })?;

    if args.json {
        write_json_stdout(&DomainListJson {
            origin: session.origin,
            domains,
        })?;
        return Ok(());
    }

    let mut stdout = io::stdout().lock();
    if domains.is_empty() {
        let add_hint = format!(
            "{} <DOMAIN>",
            format_cloud_command("runewarp cloud domain add", &origin, explicit_cloud)
        );
        writeln!(
            stdout,
            "No customer Domain claims found for {}. Request one with `{add_hint}`.",
            session.origin
        )?;
        return Ok(());
    }

    writeln!(
        stdout,
        "Customer Domain claims for {} ({}):",
        session.origin,
        domains.len()
    )?;
    for domain in &domains {
        let mut flags = Vec::new();
        if domain.expansion_blocked {
            flags.push("expansion-blocked");
        }
        if domain.dispute_frozen {
            flags.push("disputed/frozen");
        }
        if domain.has_pending_enforcement() {
            flags.push("pending-withdrawal");
        }
        let flag_suffix = if flags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", flags.join(", "))
        };
        writeln!(
            stdout,
            "  {}  v{}  {}  owner={}  proof={}  attachment={}  certificate={}  routing={}{}",
            domain.id,
            domain.version,
            domain.canonical_domain,
            format_domain_owner_label(domain),
            domain.proof_state.as_str(),
            domain.attachment_state.as_str(),
            domain.certificate_state.as_str(),
            domain.routing_state.as_str(),
            flag_suffix
        )?;
    }
    Ok(())
}

async fn run_domain_show(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    args: CloudDomainShowArgs,
) -> CommandResult {
    let domain_id = validate_domain_id(&args.id)?.to_owned();
    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin, explicit_cloud);
    let Some(session) = store.load(&origin)? else {
        return Err(format!(
            "not signed in to {}; run `{login_hint}`",
            origin.authority()
        )
        .into());
    };

    let (config, _) = build_client_settings()?;
    let client = ManagementClient::new(config);
    let retry_cmd = format!(
        "{} {domain_id}",
        format_cloud_command("runewarp cloud domain show", &origin, explicit_cloud)
    );
    let domain = client
        .get_domain(&origin, &session.access_token, &domain_id)
        .await
        .map_err(|error| {
            map_domain_client_error(
                error,
                &format!("inspecting Domain claim `{domain_id}`"),
                &retry_cmd,
                &origin,
                explicit_cloud,
            )
        })?;

    if args.json {
        write_json_stdout(&DomainShowJson {
            origin: session.origin,
            domain,
        })?;
        return Ok(());
    }

    let mut stdout = io::stdout().lock();
    write_domain_detail_human(&mut stdout, &session.origin, &domain)?;
    Ok(())
}

async fn run_domain_add(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    args: CloudDomainAddArgs,
) -> CommandResult {
    let requested_domain: PublicHostnamePattern = args
        .domain
        .parse()
        .map_err(|_| DomainApiError::InvalidDomainName)?;
    let request_id = match args.request_id {
        Some(ref id) => validate_request_id(id)
            .map_err(|_| DomainApiError::InvalidRequestId)?
            .to_owned(),
        None => generate_request_id(),
    };

    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin, explicit_cloud);
    let Some(session) = store.load(&origin)? else {
        return Err(format!(
            "not signed in to {}; run `{login_hint}`",
            origin.authority()
        )
        .into());
    };

    let cancel = login_cancelled()?;
    tokio::pin!(cancel);

    let (config, poll_options) = build_client_settings()?;
    let client = ManagementClient::new(config);
    let normalized = requested_domain.to_string();
    let retry_cmd =
        format_domain_add_retry_command(&normalized, Some(&request_id), &origin, explicit_cloud);
    let result = client
        .add_domain_with_recovery(
            &origin,
            &session.access_token,
            &request_id,
            &requested_domain,
            poll_options,
            &mut cancel,
        )
        .await
        .map_err(|error| {
            map_domain_client_error(
                error,
                &format!("requesting Domain claim for `{normalized}`"),
                &retry_cmd,
                &origin,
                explicit_cloud,
            )
        })?;

    if args.json {
        write_json_stdout(&DomainAddJson {
            origin: session.origin,
            request_id: result.request_id,
            outcome: result.outcome,
            domain: result.domain,
        })?;
        return Ok(());
    }

    let mut stdout = io::stdout().lock();
    match result.outcome {
        DomainAddOutcome::Created => writeln!(
            stdout,
            "Created Domain claim {} for {} (request ID: {}).",
            result.domain.id, result.domain.canonical_domain, result.request_id
        )?,
        DomainAddOutcome::Reused => writeln!(
            stdout,
            "Reused existing Domain claim {} for {} (request ID: {}).",
            result.domain.id, result.domain.canonical_domain, result.request_id
        )?,
    }
    writeln!(stdout)?;
    write_domain_detail_human(&mut stdout, &session.origin, &result.domain)?;
    Ok(())
}

async fn run_domain_verify(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    args: CloudDomainVerifyArgs,
) -> CommandResult {
    let domain_id = validate_domain_id(&args.id)?.to_owned();
    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin, explicit_cloud);
    let Some(session) = store.load(&origin)? else {
        return Err(format!(
            "not signed in to {}; run `{login_hint}`",
            origin.authority()
        )
        .into());
    };

    let (config, _) = build_client_settings()?;
    let client = ManagementClient::new(config);
    let retry_cmd = format!(
        "{} {domain_id}",
        format_cloud_command("runewarp cloud domain verify", &origin, explicit_cloud)
    );
    let domain = client
        .verify_domain(&origin, &session.access_token, &domain_id)
        .await
        .map_err(|error| {
            map_domain_client_error(
                error,
                &format!("verifying Domain claim `{domain_id}`"),
                &retry_cmd,
                &origin,
                explicit_cloud,
            )
        })?;

    if args.json {
        write_json_stdout(&DomainVerifyJson {
            origin: session.origin,
            domain,
        })?;
        return Ok(());
    }

    let mut stdout = io::stdout().lock();
    writeln!(
        stdout,
        "Verification check completed for {} ({}, version {}): proof={}, routing={}.",
        domain.canonical_domain,
        domain.id,
        domain.version,
        domain.proof_state.as_str(),
        domain.routing_state.as_str()
    )?;
    writeln!(stdout)?;
    write_domain_detail_human(&mut stdout, &session.origin, &domain)?;
    Ok(())
}

#[cfg(unix)]
async fn run_domain_release(
    origin: ManagementOrigin,
    explicit_cloud: bool,
    args: CloudDomainReleaseArgs,
) -> CommandResult {
    let domain_id = validate_domain_id(&args.id)?.to_owned();
    if let Some(expected_version) = args.expected_version {
        validate_expected_version(expected_version)
            .map_err(|_| DomainApiError::InvalidExpectedVersion)?;
    }
    let supplied_request_id = args.request_id.is_some();
    let request_id = match args.request_id {
        Some(ref id) => validate_request_id(id)
            .map_err(|_| DomainApiError::InvalidRequestId)?
            .to_owned(),
        None => generate_request_id(),
    };

    let store = SessionStore::open_default()?;
    let login_hint = format_login_hint(&origin, explicit_cloud);
    let Some(session) = store.load(&origin)? else {
        return Err(format!(
            "not signed in to {}; run `{login_hint}`",
            origin.authority()
        )
        .into());
    };

    ensure_interactive_stdin().map_err(|e| map_grant_terminal_error("Domain release", e))?;

    let cancel = login_cancelled()?;
    tokio::pin!(cancel);

    let (config, poll_options) = build_client_settings()?;
    let client = ManagementClient::new(config);
    let initial_retry_cmd = format_domain_release_retry_command(
        &domain_id,
        args.expected_version,
        Some(&request_id),
        &origin,
        explicit_cloud,
    );

    let account = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(DomainApiError::Cancelled.into()),
        result = client.get_account(&origin, &session.access_token) => result.map_err(|error| {
            map_domain_client_error(
                error,
                "verifying signed-in account",
                &initial_retry_cmd,
                &origin,
                explicit_cloud,
            )
        })?,
    };

    let domain = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(DomainApiError::Cancelled.into()),
        result = client.get_domain(&origin, &session.access_token, &domain_id) => result.map_err(|error| {
            map_domain_client_error(
                error,
                &format!("inspecting Domain claim `{domain_id}`"),
                &initial_retry_cmd,
                &origin,
                explicit_cloud,
            )
        })?,
    };

    if domain.proof_state == DomainProofState::Released {
        if !supplied_request_id {
            return Err(DomainApiError::AlreadyReleased.into());
        }
        if let Some(expected_version) = args.expected_version
            && domain.version < expected_version
        {
            return Err(DomainApiError::StaleResponse(
                "domain claim version is older than expected_version",
            )
            .into());
        }
        let replay_expected_version = args.expected_version.unwrap_or(domain.version);
        let replay_retry_cmd = format_domain_release_retry_command(
            &domain.id,
            Some(replay_expected_version),
            Some(&request_id),
            &origin,
            explicit_cloud,
        );
        let spec = ReleaseDomainSpec {
            domain_id: &domain.id,
            expected_version: replay_expected_version,
            canonical_domain: &domain.canonical_domain,
            canonical_owner_account_id: &domain.canonical_owner.account_id,
        };
        let released = client
            .release_domain_with_recovery(
                &origin,
                &session.access_token,
                &request_id,
                &spec,
                poll_options,
                &mut cancel,
            )
            .await
            .map_err(|error| {
                map_domain_client_error(
                    error,
                    &format!(
                        "confirming release of Domain claim `{}` ({})",
                        domain.id, domain.canonical_domain
                    ),
                    &replay_retry_cmd,
                    &origin,
                    explicit_cloud,
                )
            })?;
        if args.json {
            write_json_stdout(&DomainReleaseJson {
                origin: session.origin,
                request_id: released.request_id,
                enforcement: released.enforcement,
                domain: released.domain,
            })?;
            return Ok(());
        }
        let mut stdout = io::stdout().lock();
        writeln!(
            stdout,
            "Domain claim {} ({}, version {}) is already released (enforcement: {}, request ID: {}).",
            released.domain.canonical_domain,
            released.domain.id,
            released.domain.version,
            released.enforcement.as_str(),
            released.request_id
        )?;
        return Ok(());
    }

    if let Some(expected_version) = args.expected_version
        && domain.version != expected_version
    {
        return Err(DomainApiError::VersionConflict.into());
    }

    if domain.has_pending_enforcement() {
        return Err(DomainApiError::PendingEnforcement.into());
    }

    let retry_cmd = format_domain_release_retry_command(
        &domain.id,
        Some(domain.version),
        Some(&request_id),
        &origin,
        explicit_cloud,
    );

    let mut prompt_block = String::new();
    {
        use std::fmt::Write as _;
        let _ = writeln!(
            prompt_block,
            "You are about to explicitly release this customer Domain claim:"
        );
        let _ = writeln!(prompt_block, "  Origin:                 {}", session.origin);
        let _ = writeln!(
            prompt_block,
            "  Signed-in identity:     {}",
            format_signed_in_user_label(&account)
        );
        let _ = writeln!(
            prompt_block,
            "  Account owner:          {}",
            format_account_owner_label(&account)
        );
        let _ = writeln!(
            prompt_block,
            "  Domain ID:              {} (v{})",
            domain.id, domain.version
        );
        let _ = writeln!(
            prompt_block,
            "  Canonical domain:       {}",
            domain.canonical_domain
        );
        let _ = writeln!(
            prompt_block,
            "  Canonical owner:        {}",
            format_domain_owner_label(&domain)
        );
        let _ = writeln!(
            prompt_block,
            "  Proof state:            {}",
            domain.proof_state.display_label()
        );
        let _ = writeln!(
            prompt_block,
            "  Attachment state:       {}",
            domain.attachment_state.display_label()
        );
        let _ = writeln!(
            prompt_block,
            "  Certificate state:      {}",
            domain.certificate_state.display_label()
        );
        let _ = writeln!(
            prompt_block,
            "  Routing state:          {}",
            domain.routing_state.display_label()
        );
        let _ = writeln!(
            prompt_block,
            "  Note:                   Releasing relinquishes authority over this claim; Runewarp never edits your DNS or local config."
        );
    }
    write_stderr_prompt(&prompt_block)?;

    reject_pre_supplied_confirmation()
        .map_err(|e| map_grant_terminal_error("Domain release", e))?;

    let expected_name = domain.canonical_domain.to_string();
    write_stderr_prompt(&format!(
        "Type the canonical domain name ({expected_name}) to confirm releasing claim {} (v{}): ",
        domain.id, domain.version
    ))?;

    let confirmed = match read_terminal_line(None, &mut cancel)
        .await
        .map_err(|e| map_grant_terminal_error("Domain release", e))?
    {
        TerminalLineOutcome::Line(line) => line.trim() == expected_name,
        TerminalLineOutcome::Eof => false,
    };
    if !confirmed {
        return Err(map_grant_terminal_error(
            "Domain release",
            EnrollmentError::ConfirmationDeclined,
        ));
    }

    // Pre-commit recheck: verify immutable claim ID, version, canonical domain, owner, and state.
    let rechecked = tokio::select! {
        biased;
        _ = cancel.as_mut() => return Err(DomainApiError::Cancelled.into()),
        result = client.get_domain(&origin, &session.access_token, &domain.id) => result.map_err(|error| {
            map_domain_client_error(
                error,
                &format!("rechecking Domain claim `{}`", domain.id),
                &retry_cmd,
                &origin,
                explicit_cloud,
            )
        })?,
    };

    if rechecked.has_pending_enforcement() {
        return Err(DomainApiError::PendingEnforcement.into());
    }
    if rechecked.id != domain.id
        || rechecked.version != domain.version
        || rechecked.canonical_domain != domain.canonical_domain
        || rechecked.canonical_owner.account_id != domain.canonical_owner.account_id
        || rechecked.proof_state != domain.proof_state
    {
        return Err(
            "Domain release aborted: claim changed while confirming (stale version or state change); re-run to inspect and reconfirm"
                .into(),
        );
    }

    let spec = ReleaseDomainSpec {
        domain_id: &rechecked.id,
        expected_version: rechecked.version,
        canonical_domain: &rechecked.canonical_domain,
        canonical_owner_account_id: &rechecked.canonical_owner.account_id,
    };

    let released = client
        .release_domain_with_recovery(
            &origin,
            &session.access_token,
            &request_id,
            &spec,
            poll_options,
            &mut cancel,
        )
        .await
        .map_err(|error| {
            map_domain_client_error(
                error,
                &format!(
                    "releasing Domain claim `{}` ({})",
                    rechecked.id, rechecked.canonical_domain
                ),
                &retry_cmd,
                &origin,
                explicit_cloud,
            )
        })?;

    if args.json {
        write_json_stdout(&DomainReleaseJson {
            origin: session.origin,
            request_id: released.request_id,
            enforcement: released.enforcement,
            domain: released.domain,
        })?;
        return Ok(());
    }

    let mut stdout = io::stdout().lock();
    match released.enforcement {
        DomainEnforcement::Pending => {
            writeln!(
                stdout,
                "Release saved; enforcement is pending for {} (Domain ID: {}, version {}, request ID: {}).",
                released.domain.canonical_domain,
                released.domain.id,
                released.domain.version,
                released.request_id
            )?;
            writeln!(
                stdout,
                "  Enforcement: pending (server is completing release enforcement)."
            )?;
        }
        DomainEnforcement::Enforced => {
            writeln!(
                stdout,
                "Released Domain claim {} (Domain ID: {}, version {}, request ID: {}).",
                released.domain.canonical_domain,
                released.domain.id,
                released.domain.version,
                released.request_id
            )?;
            writeln!(stdout, "  Enforcement: enforced.")?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
async fn run_domain_release(
    _origin: ManagementOrigin,
    _explicit_cloud: bool,
    args: CloudDomainReleaseArgs,
) -> CommandResult {
    validate_domain_id(&args.id)?;
    if let Some(expected_version) = args.expected_version {
        validate_expected_version(expected_version)
            .map_err(|_| DomainApiError::InvalidExpectedVersion)?;
    }
    if let Some(ref req_id) = args.request_id {
        validate_request_id(req_id).map_err(|_| DomainApiError::InvalidRequestId)?;
    }
    Err(map_grant_terminal_error(
        "Domain release",
        EnrollmentError::InteractiveTerminalRequired,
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

    #[test]
    fn json_outputs_omit_invalid_stored_session_id_and_preserve_explicit_cloud_flag() {
        let default_origin = ManagementOrigin::parse("cloud.runewarp.com").unwrap();
        assert_eq!(
            super::format_cloud_command("runewarp cloud login", &default_origin, false),
            "runewarp cloud login"
        );
        assert_eq!(
            super::format_cloud_command("runewarp cloud login", &default_origin, true),
            "runewarp cloud login --cloud cloud.runewarp.com"
        );

        let session = StoredSession {
            version: SESSION_SCHEMA_VERSION,
            origin: default_origin.authority(),
            issuer: default_origin.https_origin(),
            control: default_origin.expected_control_address().clone(),
            access_token: AccessToken::new("rw_tok_stored_meta_check".to_owned()).unwrap(),
            scope: None,
            session_id: Some("sess;bad".to_owned()),
            user_id: None,
            account_id: None,
            created_at: None,
        };
        let encoded =
            serde_json::to_string(&StatusJson::from_local_error("unreachable", &session)).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        assert!(parsed.get("session_id").is_none());

        // Stored session_id containing the active bearer token must be omitted even if syntactically valid.
        let reflected_session = StoredSession {
            session_id: Some("rw_tok_stored_meta_check".to_owned()),
            ..session
        };
        let account_without_sid = AccountIdentity {
            account_id: "acct_01".to_owned(),
            account_name: Some("Acme".to_owned()),
            user_id: "usr_01".to_owned(),
            user_email: None,
            user_name: None,
            session_id: None,
        };
        for encoded in [
            serde_json::to_string(&StatusJson::signed_in(
                &reflected_session,
                &account_without_sid,
            ))
            .unwrap(),
            serde_json::to_string(&StatusJson::from_local_error(
                "unreachable",
                &reflected_session,
            ))
            .unwrap(),
        ] {
            assert!(!encoded.contains("rw_tok_stored_meta_check"));
            let parsed: serde_json::Value = serde_json::from_str(&encoded).unwrap();
            assert!(parsed.get("session_id").is_none());
        }

        // Leading-hyphen IDs place `--cloud` before `-- <ID>` so retry commands stay valid.
        assert_eq!(
            super::format_revoke_retry_command("-abc", &default_origin, false),
            "runewarp cloud session revoke -- -abc"
        );
        assert_eq!(
            super::format_revoke_retry_command("-abc", &default_origin, true),
            "runewarp cloud session revoke --cloud cloud.runewarp.com -- -abc"
        );
        assert_eq!(
            super::format_revoke_retry_command("sess_01", &default_origin, true),
            "runewarp cloud session revoke --cloud cloud.runewarp.com sess_01"
        );
    }

    #[test]
    fn gateway_not_found_hint_avoids_circular_create_suggestion() {
        let origin = ManagementOrigin::parse("cloud.example.test:8443").unwrap();
        let show_err = super::map_gateway_client_error(
            runewarp::cloud::ManagementClientError::GatewayApi(
                runewarp::cloud::GatewayApiError::NotFound,
            ),
            "inspecting Gateway `gw_missing`",
            "runewarp cloud gateway show gw_missing",
            &origin,
            true,
            true,
        )
        .to_string();
        assert!(show_err.contains("Gateway target not found"));
        assert!(show_err.contains("runewarp cloud gateway create"));

        let create_err = super::map_gateway_client_error(
            runewarp::cloud::ManagementClientError::GatewayApi(
                runewarp::cloud::GatewayApiError::NotFound,
            ),
            "creating Gateway for Endpoint `inst_remote`",
            "runewarp cloud gateway create --endpoint inst_remote",
            &origin,
            true,
            false,
        )
        .to_string();
        assert!(create_err.contains("creating Gateway for Endpoint `inst_remote`"));
        assert!(!create_err.contains("runewarp cloud gateway create"));
    }
}
