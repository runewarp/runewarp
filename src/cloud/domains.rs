use std::fmt;
use std::future::Future;
use std::time::Duration;

use http::StatusCode;
use serde::{Deserialize, Serialize, Serializer};

use super::api::sanitize_display_text;
use super::client::ManagementClientError;
use super::device::SensitiveBytes;
use super::endpoints::validate_expected_version;
use super::grants::validate_request_id;
use super::token::{AccessToken, DevicePollOptions, MAX_TRANSIENT_BACKOFF_SECS};
use crate::PublicHostnamePattern;

/// Management API collection path for customer Domain claims.
pub const DOMAINS_PATH: &str = "/v1/domains";

/// Maximum accepted length for an immutable Domain claim identifier.
pub const MAX_DOMAIN_ID_LEN: usize = 256;

/// Maximum attempts when recovering a Domain mutation after uncertain replies (transport error,
/// timeout, or 5xx).
pub const MAX_DOMAIN_RECOVERY_ATTEMPTS: usize = 4;

/// Default dedicated DNS TXT verification namespace label.
pub const DEFAULT_DEDICATED_TXT_NAMESPACE: &str = "_runewarp-challenge";

/// Proof verification state of a customer Domain claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainProofState {
    Pending,
    Verified,
    Uncertain,
    Lost,
    Disputed,
    Released,
}

impl DomainProofState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Verified => "verified",
            Self::Uncertain => "uncertain",
            Self::Lost => "lost",
            Self::Disputed => "disputed",
            Self::Released => "released",
        }
    }

    pub const fn display_label(self) -> &'static str {
        match self {
            Self::Pending => "pending (awaiting direct DNS TXT proof)",
            Self::Verified => "verified",
            Self::Uncertain => "uncertain (expansion blocked until DNS proof is confirmed)",
            Self::Lost => "lost (direct DNS TXT proof no longer observed; expansion blocked)",
            Self::Disputed => {
                "disputed/frozen (fresh Account-bound proof required after dispute resolution; proof alone cannot transfer ownership)"
            }
            Self::Released => "released",
        }
    }
}

/// Attachment state of a customer Domain claim relative to Gateways and Services.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainAttachmentState {
    Unattached,
    Attached,
    PendingWithdrawal,
    Withdrawn,
}

impl DomainAttachmentState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unattached => "unattached",
            Self::Attached => "attached",
            Self::PendingWithdrawal => "pending_withdrawal",
            Self::Withdrawn => "withdrawn",
        }
    }

    pub const fn display_label(self) -> &'static str {
        match self {
            Self::Unattached => "unattached (not assigned to any Gateway or Service)",
            Self::Attached => "attached",
            Self::PendingWithdrawal => "pending withdrawal (server-side enforcement in progress)",
            Self::Withdrawn => "withdrawn",
        }
    }
}

/// Certificate provisioning state for a customer Domain claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainCertificateState {
    NotRequested,
    Pending,
    Ready,
    Degraded,
    Failed,
    Revoked,
}

impl DomainCertificateState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotRequested => "not_requested",
            Self::Pending => "pending",
            Self::Ready => "ready",
            Self::Degraded => "degraded",
            Self::Failed => "failed",
            Self::Revoked => "revoked",
        }
    }

    pub const fn display_label(self) -> &'static str {
        match self {
            Self::NotRequested => "not requested",
            Self::Pending => "pending",
            Self::Ready => "ready",
            Self::Degraded => "degraded",
            Self::Failed => "failed",
            Self::Revoked => "revoked",
        }
    }
}

/// Public routing state for a customer Domain claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainRoutingState {
    Unpublished,
    Active,
    PendingWithdrawal,
    Suspended,
    Withdrawn,
}

impl DomainRoutingState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unpublished => "unpublished",
            Self::Active => "active",
            Self::PendingWithdrawal => "pending_withdrawal",
            Self::Suspended => "suspended",
            Self::Withdrawn => "withdrawn",
        }
    }

    pub const fn display_label(self) -> &'static str {
        match self {
            Self::Unpublished => {
                "unpublished (not routing; verifying a claim does not publish hostnames)"
            }
            Self::Active => "active",
            Self::PendingWithdrawal => "pending withdrawal (server-side enforcement in progress)",
            Self::Suspended => "suspended",
            Self::Withdrawn => "withdrawn",
        }
    }
}

/// Server-side enforcement progress for a Domain release mutation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainEnforcement {
    Enforced,
    Pending,
}

impl DomainEnforcement {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enforced => "enforced",
            Self::Pending => "pending",
        }
    }
}

/// Outcome of `POST /v1/domains`, distinguishing a new claim from an idempotent reuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainAddOutcome {
    Created,
    Reused,
}

impl DomainAddOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Reused => "reused",
        }
    }
}

/// Canonical Account owner bound to a customer Domain claim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DomainOwner {
    pub account_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_name: Option<String>,
}

/// Direct DNS TXT proof record requested by the management server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DomainTxtRecord {
    pub host: String,
    pub value: String,
}

/// Applicable DNS alias or CNAME destination returned by the management server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DomainAliasDestination {
    pub record_type: String,
    pub host: String,
    pub target: String,
}

fn serialize_hostname_pattern<S>(
    pattern: &PublicHostnamePattern,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(&pattern.to_string())
}

/// Verified customer Domain claim returned by the management API.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ManagedDomain {
    pub id: String,
    pub version: u64,
    #[serde(serialize_with = "serialize_hostname_pattern")]
    pub canonical_domain: PublicHostnamePattern,
    pub canonical_owner: DomainOwner,
    pub dedicated_namespace: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wildcard_parent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_txt_proof: Option<DomainTxtRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wildcard_parent_txt_proof: Option<DomainTxtRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias_destination: Option<DomainAliasDestination>,
    pub proof_state: DomainProofState,
    pub attachment_state: DomainAttachmentState,
    pub certificate_state: DomainCertificateState,
    pub routing_state: DomainRoutingState,
    pub expansion_blocked: bool,
    pub dispute_frozen: bool,
    pub pending_withdrawal: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enforcement: Option<DomainEnforcement>,
    pub published_hostnames: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub released_at: Option<String>,
}

impl ManagedDomain {
    /// Returns `true` when this claim has pending withdrawal or enforcement that blocks release.
    pub fn has_pending_enforcement(&self) -> bool {
        self.pending_withdrawal
            || self.enforcement == Some(DomainEnforcement::Pending)
            || self.attachment_state == DomainAttachmentState::PendingWithdrawal
            || self.routing_state == DomainRoutingState::PendingWithdrawal
    }
}

/// Verified result of requesting (or idempotently reusing) a customer Domain claim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AddDomainResult {
    pub request_id: String,
    pub outcome: DomainAddOutcome,
    pub domain: ManagedDomain,
}

/// Verified result of explicitly releasing a customer Domain claim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReleaseDomainResult {
    pub request_id: String,
    pub enforcement: DomainEnforcement,
    pub domain: ManagedDomain,
}

/// Confirmed immutable claim tuple bound into a Domain release request.
#[derive(Clone, Copy, Debug)]
pub struct ReleaseDomainSpec<'a> {
    pub domain_id: &'a str,
    pub expected_version: u64,
    pub canonical_domain: &'a PublicHostnamePattern,
    pub canonical_owner_account_id: &'a str,
}

/// Errors from validating, parsing, or classifying customer Domain management API calls.
///
/// Never embeds raw server response text or Serde diagnostics so secrets cannot leak.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DomainApiError {
    InvalidDomainId,
    InvalidDomainName,
    InvalidExpectedVersion,
    InvalidRequestId,
    InvalidResponseJson,
    InvalidDomainResponse(&'static str),
    Unauthorized {
        status: StatusCode,
    },
    AccessDenied,
    RecentVerificationRequired,
    NotFound,
    VersionConflict,
    DomainConflict,
    UnsupportedApex,
    DisputedFrozen,
    PendingEnforcement,
    AlreadyReleased,
    DomainReplaced {
        expected_id: String,
        actual_id: String,
    },
    StaleResponse(&'static str),
    RequestIdConflict,
    UncertainReply {
        request_id: String,
    },
    Cancelled,
    CancelledUncertain {
        request_id: String,
    },
    ReflectedSecret,
}

impl fmt::Display for DomainApiError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDomainId => formatter.write_str(
                "invalid Domain claim ID: must be a non-empty identifier using only ASCII letters, digits, `.`, `_`, or `-`, and must not be `.` or contain `..`",
            ),
            Self::InvalidDomainName => formatter.write_str(
                "invalid domain name: must be a fully qualified public hostname or single-label wildcard (`*.parent.example`)",
            ),
            Self::InvalidExpectedVersion => {
                formatter.write_str("invalid expected version: must be a positive integer (>= 1)")
            }
            Self::InvalidRequestId => formatter.write_str(
                "invalid request ID: must be a non-empty identifier using only ASCII letters, digits, `.`, `_`, or `-`, and must not be `.` or contain `..`",
            ),
            Self::InvalidResponseJson => {
                formatter.write_str("invalid JSON response from management server")
            }
            Self::InvalidDomainResponse(reason) => write!(
                formatter,
                "invalid Domain response from management server: {reason}"
            ),
            Self::Unauthorized { status } => write!(
                formatter,
                "management session is unauthorized or revoked (HTTP {status}); run `runewarp cloud login` to sign in again"
            ),
            Self::AccessDenied => formatter.write_str(
                "access denied by management server (HTTP 403): this session does not have permission for this Domain claim",
            ),
            Self::RecentVerificationRequired => formatter.write_str(
                "this action requires recent verification (expired proof); run `runewarp cloud login` and explicitly retry the command",
            ),
            Self::NotFound => formatter.write_str("Domain claim not found"),
            Self::VersionConflict => formatter.write_str(
                "Domain claim changed concurrently (stale expected version); re-read the claim with `runewarp cloud domain show <ID>` and retry with its current version",
            ),
            Self::DomainConflict => formatter.write_str(
                "domain is already claimed by another Account; DNS proof alone cannot transfer ownership",
            ),
            Self::UnsupportedApex => formatter.write_str(
                "apex domain is not supported by the management server for this claim; claim a subdomain (for example `app.example.com`) or check server apex policy",
            ),
            Self::DisputedFrozen => formatter.write_str(
                "Domain claim is disputed or frozen; fresh Account-bound proof is required after dispute resolution, and DNS proof alone cannot transfer ownership",
            ),
            Self::PendingEnforcement => formatter.write_str(
                "cannot release Domain claim while withdrawal or enforcement is still pending; wait for pending enforcement to finish and re-check with `runewarp cloud domain show <ID>`",
            ),
            Self::AlreadyReleased => formatter.write_str("Domain claim is already released"),
            Self::DomainReplaced {
                expected_id,
                actual_id,
            } => write!(
                formatter,
                "refusing stale or replacement Domain claim `{actual_id}` (request is bound to immutable claim ID `{expected_id}`)"
            ),
            Self::StaleResponse(reason) => write!(
                formatter,
                "refusing stale Domain response from management server: {reason}"
            ),
            Self::RequestIdConflict => formatter.write_str(
                "request ID was already used for a different Domain request; omit --request-id or supply a fresh request ID",
            ),
            Self::UncertainReply { request_id } => write!(
                formatter,
                "Domain request received an uncertain reply and could not be verified (request ID: {request_id}); the server may have already applied the change"
            ),
            Self::Cancelled => formatter.write_str("Domain operation cancelled"),
            Self::CancelledUncertain { request_id } => write!(
                formatter,
                "Domain operation cancelled after request was dispatched (request ID: {request_id}); the server may have already applied the change"
            ),
            Self::ReflectedSecret => formatter.write_str(
                "management server response unexpectedly reflected the active bearer token",
            ),
        }
    }
}

impl std::error::Error for DomainApiError {}

/// Validates an immutable Domain claim identifier before interpolating it into `/v1/domains/<id>`.
pub fn validate_domain_id(id: &str) -> Result<&str, DomainApiError> {
    if id.is_empty()
        || id.len() > MAX_DOMAIN_ID_LEN
        || id == "."
        || id.contains("..")
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(DomainApiError::InvalidDomainId);
    }
    Ok(id)
}

/// Encodes a `POST /v1/domains` request body bound to `request_id` and normalized `domain`.
pub(crate) fn encode_add_domain_request_body(
    request_id: &str,
    domain: &PublicHostnamePattern,
) -> Result<SensitiveBytes, DomainApiError> {
    let valid_request_id =
        validate_request_id(request_id).map_err(|_| DomainApiError::InvalidRequestId)?;

    #[derive(Serialize)]
    struct AddDomainRequest<'a> {
        request_id: &'a str,
        domain: String,
    }

    let mut out = SensitiveBytes::empty();
    serde_json::to_writer(
        &mut out,
        &AddDomainRequest {
            request_id: valid_request_id,
            domain: domain.to_string(),
        },
    )
    .map_err(|_| DomainApiError::InvalidResponseJson)?;
    Ok(out)
}

/// Encodes a `POST /v1/domains/<id>/release` request body bound to `request_id`, immutable claim
/// ID/version, canonical domain, and canonical owner Account ID.
pub(crate) fn encode_release_domain_request_body(
    request_id: &str,
    spec: &ReleaseDomainSpec<'_>,
) -> Result<SensitiveBytes, DomainApiError> {
    let valid_request_id =
        validate_request_id(request_id).map_err(|_| DomainApiError::InvalidRequestId)?;
    let valid_domain_id = validate_domain_id(spec.domain_id)?;
    let expected_version = validate_expected_version(spec.expected_version)
        .map_err(|_| DomainApiError::InvalidExpectedVersion)?;
    let account_id = spec.canonical_owner_account_id.trim();
    if account_id.is_empty() {
        return Err(DomainApiError::InvalidDomainResponse(
            "missing canonical owner account ID",
        ));
    }

    #[derive(Serialize)]
    struct ReleaseDomainRequest<'a> {
        request_id: &'a str,
        domain_id: &'a str,
        expected_version: u64,
        canonical_domain: String,
        canonical_owner_account_id: &'a str,
    }

    let mut out = SensitiveBytes::empty();
    serde_json::to_writer(
        &mut out,
        &ReleaseDomainRequest {
            request_id: valid_request_id,
            domain_id: valid_domain_id,
            expected_version,
            canonical_domain: spec.canonical_domain.to_string(),
            canonical_owner_account_id: account_id,
        },
    )
    .map_err(|_| DomainApiError::InvalidResponseJson)?;
    Ok(out)
}

fn check_not_reflected(
    value: Option<&str>,
    active_token: Option<&AccessToken>,
) -> Result<(), DomainApiError> {
    let Some(token) = active_token else {
        return Ok(());
    };
    let secret = token.expose_secret();
    if secret.is_empty() {
        return Ok(());
    }
    if let Some(text) = value
        && text.contains(secret)
    {
        return Err(DomainApiError::ReflectedSecret);
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawDomainsListEnvelope {
    Wrapped { domains: Vec<RawManagedDomain> },
    List(Vec<RawManagedDomain>),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawDomainEnvelope {
    Wrapped {
        domain: RawManagedDomain,
        #[serde(default)]
        outcome: Option<String>,
        #[serde(default)]
        already_exists: Option<bool>,
        #[serde(default)]
        enforcement: Option<String>,
        #[serde(default)]
        request_id: Option<String>,
    },
    Flat(RawManagedDomain),
}

#[derive(Deserialize)]
struct RawDomainOwner {
    #[serde(alias = "id")]
    account_id: String,
    #[serde(default, alias = "name")]
    account_name: Option<String>,
}

#[derive(Deserialize)]
struct RawDomainTxtRecord {
    #[serde(alias = "name", alias = "owner")]
    host: String,
    #[serde(alias = "txt", alias = "data")]
    value: String,
}

#[derive(Deserialize)]
struct RawDomainAliasDestination {
    #[serde(default, alias = "type")]
    record_type: Option<String>,
    #[serde(alias = "name")]
    host: String,
    #[serde(alias = "destination", alias = "value")]
    target: String,
}

#[derive(Deserialize)]
struct RawDnsRecords {
    #[serde(default, alias = "txt_proof", alias = "root_txt")]
    root_txt_proof: Option<RawDomainTxtRecord>,
    #[serde(default, alias = "parent_txt_proof", alias = "wildcard_parent_txt")]
    wildcard_parent_txt_proof: Option<RawDomainTxtRecord>,
    #[serde(default, alias = "cname_destination", alias = "alias")]
    alias_destination: Option<RawDomainAliasDestination>,
}

#[derive(Deserialize)]
struct RawManagedDomain {
    #[serde(alias = "domain_id", alias = "claim_id")]
    id: String,
    version: u64,
    #[serde(alias = "domain", alias = "name", alias = "canonical_name")]
    canonical_domain: String,
    #[serde(default, alias = "owner")]
    canonical_owner: Option<RawDomainOwner>,
    #[serde(default)]
    owner_account_id: Option<String>,
    #[serde(default)]
    owner_account_name: Option<String>,
    #[serde(default)]
    dedicated_namespace: Option<String>,
    #[serde(default)]
    wildcard_parent: Option<String>,
    #[serde(default)]
    dns_records: Option<RawDnsRecords>,
    #[serde(default, alias = "txt_proof")]
    root_txt_proof: Option<RawDomainTxtRecord>,
    #[serde(default, alias = "parent_txt_proof")]
    wildcard_parent_txt_proof: Option<RawDomainTxtRecord>,
    #[serde(default, alias = "cname_destination")]
    alias_destination: Option<RawDomainAliasDestination>,
    proof_state: String,
    attachment_state: String,
    certificate_state: String,
    routing_state: String,
    #[serde(default)]
    expansion_blocked: Option<bool>,
    #[serde(default)]
    dispute_frozen: Option<bool>,
    #[serde(default)]
    pending_withdrawal: Option<bool>,
    #[serde(default)]
    enforcement: Option<String>,
    #[serde(default)]
    published_hostnames: Vec<String>,
    #[serde(default, alias = "detail", alias = "reason")]
    status_detail: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
    #[serde(default)]
    verified_at: Option<String>,
    #[serde(default)]
    released_at: Option<String>,
    #[serde(default)]
    outcome: Option<String>,
    #[serde(default)]
    already_exists: Option<bool>,
    #[serde(default)]
    request_id: Option<String>,
}

fn parse_proof_state(raw: &str) -> Result<DomainProofState, DomainApiError> {
    match raw.trim() {
        "pending" | "unverified" => Ok(DomainProofState::Pending),
        "verified" => Ok(DomainProofState::Verified),
        "uncertain" => Ok(DomainProofState::Uncertain),
        "lost" | "proof_lost" => Ok(DomainProofState::Lost),
        "disputed" | "frozen" | "disputed_frozen" => Ok(DomainProofState::Disputed),
        "released" => Ok(DomainProofState::Released),
        _ => Err(DomainApiError::InvalidDomainResponse("unknown proof_state")),
    }
}

fn parse_attachment_state(raw: &str) -> Result<DomainAttachmentState, DomainApiError> {
    match raw.trim() {
        "unattached" | "detached" | "none" => Ok(DomainAttachmentState::Unattached),
        "attached" => Ok(DomainAttachmentState::Attached),
        "pending_withdrawal" | "pending_enforcement" => {
            Ok(DomainAttachmentState::PendingWithdrawal)
        }
        "withdrawn" => Ok(DomainAttachmentState::Withdrawn),
        _ => Err(DomainApiError::InvalidDomainResponse(
            "unknown attachment_state",
        )),
    }
}

fn parse_certificate_state(raw: &str) -> Result<DomainCertificateState, DomainApiError> {
    match raw.trim() {
        "not_requested" | "none" | "inactive" => Ok(DomainCertificateState::NotRequested),
        "pending" => Ok(DomainCertificateState::Pending),
        "ready" | "active" | "issued" => Ok(DomainCertificateState::Ready),
        "degraded" | "uncertain" => Ok(DomainCertificateState::Degraded),
        "failed" => Ok(DomainCertificateState::Failed),
        "revoked" => Ok(DomainCertificateState::Revoked),
        _ => Err(DomainApiError::InvalidDomainResponse(
            "unknown certificate_state",
        )),
    }
}

fn parse_routing_state(raw: &str) -> Result<DomainRoutingState, DomainApiError> {
    match raw.trim() {
        "unpublished" | "not_published" | "inactive" | "none" => {
            Ok(DomainRoutingState::Unpublished)
        }
        "active" | "routing" => Ok(DomainRoutingState::Active),
        "pending_withdrawal" | "pending_enforcement" => Ok(DomainRoutingState::PendingWithdrawal),
        "suspended" => Ok(DomainRoutingState::Suspended),
        "withdrawn" => Ok(DomainRoutingState::Withdrawn),
        _ => Err(DomainApiError::InvalidDomainResponse(
            "unknown routing_state",
        )),
    }
}

fn parse_enforcement(raw: &str) -> Result<DomainEnforcement, DomainApiError> {
    match raw.trim() {
        "enforced" | "completed" | "confirmed" => Ok(DomainEnforcement::Enforced),
        "pending" | "pending_enforcement" | "pending_withdrawal" => Ok(DomainEnforcement::Pending),
        _ => Err(DomainApiError::InvalidDomainResponse(
            "unknown enforcement state",
        )),
    }
}

fn validate_raw_txt_record(
    raw: RawDomainTxtRecord,
    active_token: Option<&AccessToken>,
) -> Result<DomainTxtRecord, DomainApiError> {
    check_not_reflected(Some(raw.host.as_str()), active_token)?;
    check_not_reflected(Some(raw.value.as_str()), active_token)?;

    let host = sanitize_display_text(&raw.host).ok_or(DomainApiError::InvalidDomainResponse(
        "empty TXT proof host",
    ))?;
    let value = sanitize_display_text(&raw.value).ok_or(DomainApiError::InvalidDomainResponse(
        "empty TXT proof value",
    ))?;

    check_not_reflected(Some(host.as_str()), active_token)?;
    check_not_reflected(Some(value.as_str()), active_token)?;

    Ok(DomainTxtRecord { host, value })
}

fn validate_raw_alias_destination(
    raw: RawDomainAliasDestination,
    active_token: Option<&AccessToken>,
) -> Result<DomainAliasDestination, DomainApiError> {
    check_not_reflected(raw.record_type.as_deref(), active_token)?;
    check_not_reflected(Some(raw.host.as_str()), active_token)?;
    check_not_reflected(Some(raw.target.as_str()), active_token)?;

    let record_type = match raw.record_type.as_deref() {
        Some(rt) => sanitize_display_text(rt)
            .ok_or(DomainApiError::InvalidDomainResponse(
                "empty alias record_type",
            ))?
            .to_ascii_uppercase(),
        None => "CNAME".to_owned(),
    };
    let host = sanitize_display_text(&raw.host)
        .ok_or(DomainApiError::InvalidDomainResponse("empty alias host"))?;
    let target = sanitize_display_text(&raw.target)
        .ok_or(DomainApiError::InvalidDomainResponse("empty alias target"))?;

    check_not_reflected(Some(record_type.as_str()), active_token)?;
    check_not_reflected(Some(host.as_str()), active_token)?;
    check_not_reflected(Some(target.as_str()), active_token)?;

    Ok(DomainAliasDestination {
        record_type,
        host,
        target,
    })
}

fn validate_raw_domain(
    raw: RawManagedDomain,
    active_token: Option<&AccessToken>,
) -> Result<ManagedDomain, DomainApiError> {
    for candidate in [
        Some(raw.id.as_str()),
        Some(raw.canonical_domain.as_str()),
        raw.owner_account_id.as_deref(),
        raw.owner_account_name.as_deref(),
        raw.dedicated_namespace.as_deref(),
        raw.wildcard_parent.as_deref(),
        Some(raw.proof_state.as_str()),
        Some(raw.attachment_state.as_str()),
        Some(raw.certificate_state.as_str()),
        Some(raw.routing_state.as_str()),
        raw.enforcement.as_deref(),
        raw.status_detail.as_deref(),
        raw.created_at.as_deref(),
        raw.updated_at.as_deref(),
        raw.verified_at.as_deref(),
        raw.released_at.as_deref(),
        raw.outcome.as_deref(),
        raw.request_id.as_deref(),
    ] {
        check_not_reflected(candidate, active_token)?;
    }
    if let Some(ref owner) = raw.canonical_owner {
        check_not_reflected(Some(owner.account_id.as_str()), active_token)?;
        check_not_reflected(owner.account_name.as_deref(), active_token)?;
    }
    for host in &raw.published_hostnames {
        check_not_reflected(Some(host.as_str()), active_token)?;
    }

    let id = validate_domain_id(raw.id.trim())
        .map_err(|_| DomainApiError::InvalidDomainResponse("invalid Domain claim ID"))?
        .to_owned();
    let version = validate_expected_version(raw.version)
        .map_err(|_| DomainApiError::InvalidDomainResponse("invalid Domain claim version"))?;
    let canonical_domain: PublicHostnamePattern = raw
        .canonical_domain
        .trim()
        .parse()
        .map_err(|_| DomainApiError::InvalidDomainResponse("invalid canonical_domain"))?;

    let (raw_owner_id, raw_owner_name) = match raw.canonical_owner {
        Some(owner) => (Some(owner.account_id), owner.account_name),
        None => (raw.owner_account_id, raw.owner_account_name),
    };
    let owner_account_id = raw_owner_id
        .as_deref()
        .and_then(sanitize_display_text)
        .ok_or(DomainApiError::InvalidDomainResponse(
            "missing canonical_owner account_id",
        ))?;
    let owner_account_name = raw_owner_name.as_deref().and_then(sanitize_display_text);
    check_not_reflected(Some(owner_account_id.as_str()), active_token)?;
    check_not_reflected(owner_account_name.as_deref(), active_token)?;

    let dedicated_namespace = raw
        .dedicated_namespace
        .as_deref()
        .and_then(sanitize_display_text)
        .unwrap_or_else(|| DEFAULT_DEDICATED_TXT_NAMESPACE.to_owned());

    let wildcard_parent = match raw
        .wildcard_parent
        .as_deref()
        .and_then(sanitize_display_text)
    {
        Some(parent) => Some(parent),
        None => match &canonical_domain {
            PublicHostnamePattern::Wildcard(parent) => Some(parent.as_str().to_owned()),
            PublicHostnamePattern::Exact(_) => None,
        },
    };

    let (nested_root_txt, nested_parent_txt, nested_alias) = match raw.dns_records {
        Some(records) => (
            records.root_txt_proof,
            records.wildcard_parent_txt_proof,
            records.alias_destination,
        ),
        None => (None, None, None),
    };
    let root_txt_proof = match nested_root_txt.or(raw.root_txt_proof) {
        Some(rec) => Some(validate_raw_txt_record(rec, active_token)?),
        None => None,
    };
    let wildcard_parent_txt_proof = match nested_parent_txt.or(raw.wildcard_parent_txt_proof) {
        Some(rec) => Some(validate_raw_txt_record(rec, active_token)?),
        None => None,
    };
    let alias_destination = match nested_alias.or(raw.alias_destination) {
        Some(alias) => Some(validate_raw_alias_destination(alias, active_token)?),
        None => None,
    };

    let proof_state = parse_proof_state(&raw.proof_state)?;
    let attachment_state = parse_attachment_state(&raw.attachment_state)?;
    let certificate_state = parse_certificate_state(&raw.certificate_state)?;
    let routing_state = parse_routing_state(&raw.routing_state)?;
    let enforcement = match raw.enforcement.as_deref() {
        Some(e) => Some(parse_enforcement(e)?),
        None => None,
    };

    let dispute_frozen =
        raw.dispute_frozen.unwrap_or(false) || proof_state == DomainProofState::Disputed;
    let expansion_blocked = raw.expansion_blocked.unwrap_or(false)
        || matches!(
            proof_state,
            DomainProofState::Uncertain | DomainProofState::Lost | DomainProofState::Disputed
        );
    let pending_withdrawal = raw.pending_withdrawal.unwrap_or(false)
        || enforcement == Some(DomainEnforcement::Pending)
        || attachment_state == DomainAttachmentState::PendingWithdrawal
        || routing_state == DomainRoutingState::PendingWithdrawal;

    let mut published_hostnames = Vec::with_capacity(raw.published_hostnames.len());
    for host in raw.published_hostnames {
        if let Some(clean) = sanitize_display_text(&host) {
            check_not_reflected(Some(clean.as_str()), active_token)?;
            published_hostnames.push(clean);
        }
    }

    let status_detail = raw.status_detail.as_deref().and_then(sanitize_display_text);
    let created_at = raw.created_at.as_deref().and_then(sanitize_display_text);
    let updated_at = raw.updated_at.as_deref().and_then(sanitize_display_text);
    let verified_at = raw.verified_at.as_deref().and_then(sanitize_display_text);
    let released_at = raw.released_at.as_deref().and_then(sanitize_display_text);

    for sanitized in [
        Some(id.as_str()),
        Some(dedicated_namespace.as_str()),
        wildcard_parent.as_deref(),
        status_detail.as_deref(),
        created_at.as_deref(),
        updated_at.as_deref(),
        verified_at.as_deref(),
        released_at.as_deref(),
    ] {
        check_not_reflected(sanitized, active_token)?;
    }

    Ok(ManagedDomain {
        id,
        version,
        canonical_domain,
        canonical_owner: DomainOwner {
            account_id: owner_account_id,
            account_name: owner_account_name,
        },
        dedicated_namespace,
        wildcard_parent,
        root_txt_proof,
        wildcard_parent_txt_proof,
        alias_destination,
        proof_state,
        attachment_state,
        certificate_state,
        routing_state,
        expansion_blocked,
        dispute_frozen,
        pending_withdrawal,
        enforcement,
        published_hostnames,
        status_detail,
        created_at,
        updated_at,
        verified_at,
        released_at,
    })
}

/// Parses and validates a `GET /v1/domains` JSON response, rejecting reflected bearer tokens.
pub fn parse_domains_list_response_checked(
    body: &[u8],
    active_token: Option<&AccessToken>,
) -> Result<Vec<ManagedDomain>, DomainApiError> {
    let envelope: RawDomainsListEnvelope =
        serde_json::from_slice(body).map_err(|_| DomainApiError::InvalidResponseJson)?;
    let raw_list = match envelope {
        RawDomainsListEnvelope::Wrapped { domains } | RawDomainsListEnvelope::List(domains) => {
            domains
        }
    };

    let mut domains = Vec::with_capacity(raw_list.len());
    for raw in raw_list {
        domains.push(validate_raw_domain(raw, active_token)?);
    }
    Ok(domains)
}

/// Parses and validates a single Domain JSON response (`GET /v1/domains/<id>`), optionally
/// verifying that the returned immutable ID matches `expected_id`.
pub fn parse_domain_response_checked(
    body: &[u8],
    expected_id: Option<&str>,
    active_token: Option<&AccessToken>,
) -> Result<ManagedDomain, DomainApiError> {
    let envelope: RawDomainEnvelope =
        serde_json::from_slice(body).map_err(|_| DomainApiError::InvalidResponseJson)?;
    let raw = match envelope {
        RawDomainEnvelope::Wrapped {
            domain,
            outcome,
            enforcement,
            request_id,
            ..
        } => {
            check_not_reflected(outcome.as_deref(), active_token)?;
            check_not_reflected(enforcement.as_deref(), active_token)?;
            check_not_reflected(request_id.as_deref(), active_token)?;
            domain
        }
        RawDomainEnvelope::Flat(domain) => domain,
    };
    let domain = validate_raw_domain(raw, active_token)?;
    if let Some(expected) = expected_id
        && domain.id != expected
    {
        return Err(DomainApiError::DomainReplaced {
            expected_id: expected.to_owned(),
            actual_id: domain.id,
        });
    }
    Ok(domain)
}

fn parse_add_outcome(
    outcome: Option<&str>,
    already_exists: Option<bool>,
    status: StatusCode,
) -> Result<DomainAddOutcome, DomainApiError> {
    if let Some(raw) = outcome {
        return match raw.trim() {
            "created" => Ok(DomainAddOutcome::Created),
            "reused" | "unchanged" | "existing" | "already_exists" | "retried" => {
                Ok(DomainAddOutcome::Reused)
            }
            _ => Err(DomainApiError::InvalidDomainResponse(
                "unknown Domain add outcome",
            )),
        };
    }
    if already_exists == Some(true) || status == StatusCode::OK {
        return Ok(DomainAddOutcome::Reused);
    }
    Ok(DomainAddOutcome::Created)
}

/// Parses and validates a `POST /v1/domains` response.
///
/// Rejects responses whose canonical domain does not match `expected_domain` or that claim to have
/// published hostnames or active routing (claiming a Domain must never publish a hostname).
pub fn parse_add_domain_response_checked(
    body: &[u8],
    status: StatusCode,
    request_id: &str,
    expected_domain: &PublicHostnamePattern,
    active_token: Option<&AccessToken>,
) -> Result<AddDomainResult, DomainApiError> {
    let envelope: RawDomainEnvelope =
        serde_json::from_slice(body).map_err(|_| DomainApiError::InvalidResponseJson)?;
    let (raw, env_outcome, env_already_exists, env_request_id) = match envelope {
        RawDomainEnvelope::Wrapped {
            domain,
            outcome,
            already_exists,
            enforcement,
            request_id,
        } => {
            check_not_reflected(outcome.as_deref(), active_token)?;
            check_not_reflected(enforcement.as_deref(), active_token)?;
            check_not_reflected(request_id.as_deref(), active_token)?;
            (domain, outcome, already_exists, request_id)
        }
        RawDomainEnvelope::Flat(domain) => (domain, None, None, None),
    };

    let outcome_raw = env_outcome.or_else(|| raw.outcome.clone());
    let already_exists = env_already_exists.or(raw.already_exists);
    let returned_request_id = env_request_id.or_else(|| raw.request_id.clone());

    if let Some(ref returned_req) = returned_request_id
        && returned_req.trim() != request_id
    {
        return Err(DomainApiError::InvalidDomainResponse(
            "returned request_id does not match request",
        ));
    }

    let domain = validate_raw_domain(raw, active_token)?;
    if &domain.canonical_domain != expected_domain {
        return Err(DomainApiError::InvalidDomainResponse(
            "returned canonical_domain does not match requested domain",
        ));
    }
    if domain.routing_state == DomainRoutingState::Active || !domain.published_hostnames.is_empty()
    {
        return Err(DomainApiError::InvalidDomainResponse(
            "domain claim add unexpectedly reported published hostnames or active routing",
        ));
    }

    let outcome = parse_add_outcome(outcome_raw.as_deref(), already_exists, status)?;
    Ok(AddDomainResult {
        request_id: request_id.to_owned(),
        outcome,
        domain,
    })
}

/// Parses and validates a `POST /v1/domains/<id>/verify` response.
///
/// Verifies that the returned immutable claim ID matches `expected_id`, and rejects any response
/// claiming active routing or published hostnames for an unattached claim (a verified claim alone
/// must never publish a hostname).
pub fn parse_verify_domain_response_checked(
    body: &[u8],
    expected_id: &str,
    active_token: Option<&AccessToken>,
) -> Result<ManagedDomain, DomainApiError> {
    let domain = parse_domain_response_checked(body, Some(expected_id), active_token)?;
    if domain.attachment_state == DomainAttachmentState::Unattached
        && (domain.routing_state == DomainRoutingState::Active
            || !domain.published_hostnames.is_empty())
    {
        return Err(DomainApiError::InvalidDomainResponse(
            "verified domain claim unexpectedly reported published hostnames or active routing",
        ));
    }
    Ok(domain)
}

/// Parses and validates a `POST /v1/domains/<id>/release` response.
///
/// Binds strictly to the original immutable claim ID, canonical domain, and minimum version,
/// rejecting replacement claims (`DomainReplaced`) and stale version responses.
pub fn parse_release_domain_response_checked(
    body: &[u8],
    status: StatusCode,
    request_id: &str,
    spec: &ReleaseDomainSpec<'_>,
    active_token: Option<&AccessToken>,
) -> Result<ReleaseDomainResult, DomainApiError> {
    let envelope: RawDomainEnvelope =
        serde_json::from_slice(body).map_err(|_| DomainApiError::InvalidResponseJson)?;
    let (raw, env_enforcement, env_request_id) = match envelope {
        RawDomainEnvelope::Wrapped {
            domain,
            outcome,
            enforcement,
            request_id,
            ..
        } => {
            check_not_reflected(outcome.as_deref(), active_token)?;
            check_not_reflected(enforcement.as_deref(), active_token)?;
            check_not_reflected(request_id.as_deref(), active_token)?;
            (domain, enforcement, request_id)
        }
        RawDomainEnvelope::Flat(domain) => (domain, None, None),
    };

    let returned_request_id = env_request_id.or_else(|| raw.request_id.clone());
    if let Some(ref returned_req) = returned_request_id
        && returned_req.trim() != request_id
    {
        return Err(DomainApiError::InvalidDomainResponse(
            "returned request_id does not match release request",
        ));
    }

    let domain = validate_raw_domain(raw, active_token)?;
    if domain.id != spec.domain_id {
        return Err(DomainApiError::DomainReplaced {
            expected_id: spec.domain_id.to_owned(),
            actual_id: domain.id,
        });
    }
    if &domain.canonical_domain != spec.canonical_domain {
        return Err(DomainApiError::InvalidDomainResponse(
            "released domain does not match requested canonical_domain",
        ));
    }
    if domain.canonical_owner.account_id != spec.canonical_owner_account_id {
        return Err(DomainApiError::InvalidDomainResponse(
            "released domain owner does not match requested canonical_owner",
        ));
    }
    if domain.version < spec.expected_version {
        return Err(DomainApiError::StaleResponse(
            "release response version is older than expected_version",
        ));
    }

    let enforcement = match env_enforcement.as_deref() {
        Some(raw_enf) => parse_enforcement(raw_enf)?,
        None => match domain.enforcement {
            Some(enf) => enf,
            None if status == StatusCode::ACCEPTED => DomainEnforcement::Pending,
            None => DomainEnforcement::Enforced,
        },
    };

    match enforcement {
        DomainEnforcement::Enforced => {
            if domain.proof_state != DomainProofState::Released {
                return Err(DomainApiError::StaleResponse(
                    "enforced release response did not report proof_state=released",
                ));
            }
        }
        DomainEnforcement::Pending => {
            if domain.proof_state != DomainProofState::Released && !domain.has_pending_enforcement()
            {
                return Err(DomainApiError::StaleResponse(
                    "pending release response did not report released or pending enforcement",
                ));
            }
        }
    }

    Ok(ReleaseDomainResult {
        request_id: request_id.to_owned(),
        enforcement,
        domain,
    })
}

#[derive(Deserialize)]
struct RawDomainErrorBody {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

fn is_step_up_or_expired_proof_code(code: &str) -> bool {
    code.eq_ignore_ascii_case("recent_verification_required")
        || code.eq_ignore_ascii_case("fresh_verification_required")
        || code.eq_ignore_ascii_case("step_up_required")
        || code.eq_ignore_ascii_case("expired_proof")
        || code.eq_ignore_ascii_case("proof_expired")
}

/// Classifies non-2xx Domain management API errors without echoing arbitrary server text.
pub fn classify_domain_error(status: StatusCode, body: &[u8]) -> DomainApiError {
    let code = serde_json::from_slice::<RawDomainErrorBody>(body)
        .ok()
        .and_then(|parsed| parsed.error.or(parsed.code));

    if let Some(ref code) = code {
        if is_step_up_or_expired_proof_code(code) {
            return DomainApiError::RecentVerificationRequired;
        }
        if code.eq_ignore_ascii_case("unsupported_apex")
            || code.eq_ignore_ascii_case("apex_not_supported")
            || code.eq_ignore_ascii_case("apex_unsupported")
        {
            return DomainApiError::UnsupportedApex;
        }
        if code.eq_ignore_ascii_case("disputed")
            || code.eq_ignore_ascii_case("domain_disputed")
            || code.eq_ignore_ascii_case("domain_frozen")
            || code.eq_ignore_ascii_case("frozen")
            || code.eq_ignore_ascii_case("disputed_frozen")
        {
            return DomainApiError::DisputedFrozen;
        }
        if code.eq_ignore_ascii_case("pending_enforcement")
            || code.eq_ignore_ascii_case("pending_withdrawal")
            || code.eq_ignore_ascii_case("withdrawal_pending")
            || code.eq_ignore_ascii_case("enforcement_pending")
        {
            return DomainApiError::PendingEnforcement;
        }
        if code.eq_ignore_ascii_case("already_released")
            || code.eq_ignore_ascii_case("domain_released")
        {
            return DomainApiError::AlreadyReleased;
        }
        if code.eq_ignore_ascii_case("request_id_conflict")
            || code.eq_ignore_ascii_case("idempotency_conflict")
        {
            return DomainApiError::RequestIdConflict;
        }
        if code.eq_ignore_ascii_case("version_conflict")
            || code.eq_ignore_ascii_case("stale_version")
            || code.eq_ignore_ascii_case("precondition_failed")
        {
            return DomainApiError::VersionConflict;
        }
        if code.eq_ignore_ascii_case("domain_conflict")
            || code.eq_ignore_ascii_case("already_claimed")
            || code.eq_ignore_ascii_case("owned_by_another_account")
        {
            return DomainApiError::DomainConflict;
        }
    }

    match status {
        StatusCode::UNAUTHORIZED => DomainApiError::Unauthorized { status },
        StatusCode::FORBIDDEN => DomainApiError::AccessDenied,
        StatusCode::NOT_FOUND => DomainApiError::NotFound,
        StatusCode::LOCKED => DomainApiError::DisputedFrozen,
        StatusCode::CONFLICT | StatusCode::PRECONDITION_FAILED => DomainApiError::VersionConflict,
        _ => DomainApiError::InvalidDomainResponse("unexpected management server error"),
    }
}

/// Returns `true` when `error` represents an uncertain mutation reply (transport error, timeout,
/// or 5xx) where the server may have already applied the Domain mutation.
pub(crate) fn is_uncertain_domain_reply(error: &ManagementClientError) -> bool {
    matches!(
        error,
        ManagementClientError::Timeout
            | ManagementClientError::Connect(_)
            | ManagementClientError::Dns(_)
            | ManagementClientError::Http(_)
    ) || matches!(
        error,
        ManagementClientError::UnexpectedStatus { status } if status.is_server_error()
    )
}

fn is_unverified_dispatched_reply(error: &ManagementClientError) -> bool {
    matches!(
        error,
        ManagementClientError::ResponseTooLarge { .. }
            | ManagementClientError::DomainApi(
                DomainApiError::InvalidResponseJson | DomainApiError::InvalidDomainResponse(_)
            )
    ) || matches!(
        error,
        ManagementClientError::UnexpectedStatus { status } if status.is_success()
    )
}

/// Retries a Domain mutation across uncertain replies (transport error, timeout, or 5xx) while
/// preserving the original `request_id` on every attempt.
pub(crate) async fn retry_domain_mutation_with<
    T,
    AttemptFn,
    AttemptFut,
    DispatchedFn,
    SleepFn,
    SleepFut,
    CancelFut,
>(
    request_id: &str,
    max_attempts: usize,
    options: DevicePollOptions,
    mut attempt: AttemptFn,
    was_dispatched: DispatchedFn,
    mut sleep: SleepFn,
    cancel: CancelFut,
) -> Result<T, ManagementClientError>
where
    AttemptFn: FnMut() -> AttemptFut,
    AttemptFut: Future<Output = Result<T, ManagementClientError>>,
    DispatchedFn: Fn() -> bool,
    SleepFn: FnMut(Duration) -> SleepFut,
    SleepFut: Future<Output = ()>,
    CancelFut: Future<Output = ()>,
{
    tokio::pin!(cancel);

    let attempts = max_attempts.max(1);
    let mut backoff_secs: u64 = 1;
    let mut saw_uncertain = false;

    for attempt_index in 0..attempts {
        let outcome = tokio::select! {
            biased;
            _ = &mut cancel => {
                if saw_uncertain || was_dispatched() {
                    return Err(ManagementClientError::DomainApi(
                        DomainApiError::CancelledUncertain {
                            request_id: request_id.to_owned(),
                        },
                    ));
                }
                return Err(ManagementClientError::DomainApi(DomainApiError::Cancelled));
            }
            result = attempt() => result,
        };

        match outcome {
            Ok(value) => return Ok(value),
            Err(error) if is_uncertain_domain_reply(&error) => {
                saw_uncertain = true;
                if attempt_index + 1 >= attempts {
                    return Err(ManagementClientError::DomainApi(
                        DomainApiError::UncertainReply {
                            request_id: request_id.to_owned(),
                        },
                    ));
                }
                let delay = options.scale_seconds(backoff_secs);
                backoff_secs = (backoff_secs.saturating_mul(2)).min(MAX_TRANSIENT_BACKOFF_SECS);
                tokio::select! {
                    biased;
                    _ = &mut cancel => {
                        return Err(ManagementClientError::DomainApi(
                            DomainApiError::CancelledUncertain {
                                request_id: request_id.to_owned(),
                            },
                        ));
                    }
                    _ = sleep(delay) => {}
                }
            }
            Err(
                error @ ManagementClientError::DomainApi(
                    DomainApiError::RequestIdConflict
                    | DomainApiError::DomainReplaced { .. }
                    | DomainApiError::StaleResponse(_)
                    | DomainApiError::ReflectedSecret
                    | DomainApiError::RecentVerificationRequired
                    | DomainApiError::PendingEnforcement
                    | DomainApiError::DisputedFrozen
                    | DomainApiError::UnsupportedApex
                    | DomainApiError::AlreadyReleased,
                ),
            ) => {
                return Err(error);
            }
            Err(error)
                if saw_uncertain
                    || (was_dispatched() && is_unverified_dispatched_reply(&error)) =>
            {
                return Err(ManagementClientError::DomainApi(
                    DomainApiError::UncertainReply {
                        request_id: request_id.to_owned(),
                    },
                ));
            }
            Err(error) => return Err(error),
        }
    }

    Err(ManagementClientError::DomainApi(
        DomainApiError::UncertainReply {
            request_id: request_id.to_owned(),
        },
    ))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use http::StatusCode;
    use serde_json::json;

    use super::{
        DomainAddOutcome, DomainApiError, DomainAttachmentState, DomainCertificateState,
        DomainEnforcement, DomainProofState, DomainRoutingState, MAX_DOMAIN_ID_LEN,
        ReleaseDomainSpec, classify_domain_error, encode_add_domain_request_body,
        encode_release_domain_request_body, parse_add_domain_response_checked,
        parse_domain_response_checked, parse_domains_list_response_checked,
        parse_release_domain_response_checked, parse_verify_domain_response_checked,
        retry_domain_mutation_with, validate_domain_id,
    };
    use crate::PublicHostnamePattern;
    use crate::cloud::{AccessToken, DevicePollOptions, ManagementClientError};

    fn sample_domain_json() -> serde_json::Value {
        json!({
            "id": "dom_01",
            "version": 1,
            "canonical_domain": "app.example.com",
            "canonical_owner": {
                "account_id": "acct_01",
                "account_name": "Acme Corp"
            },
            "dedicated_namespace": "_runewarp-challenge",
            "root_txt_proof": {
                "host": "_runewarp-challenge.app.example.com",
                "value": "runewarp-verify=acct_01:tok-root-1"
            },
            "alias_destination": {
                "record_type": "CNAME",
                "host": "app.example.com",
                "target": "gw-01.ingress.runewarp.net"
            },
            "proof_state": "pending",
            "attachment_state": "unattached",
            "certificate_state": "not_requested",
            "routing_state": "unpublished",
            "published_hostnames": []
        })
    }

    #[test]
    fn validate_domain_id_accepts_safe_segments_and_rejects_traversal_and_control_chars() {
        for valid in [
            "dom_01",
            "dom-abc-123",
            "0195f1e2-3a4b-7c8d-9e0f-123456789abc",
            "claim.v1",
        ] {
            assert_eq!(validate_domain_id(valid).unwrap(), valid);
        }

        for invalid in [
            "",
            ".",
            "..",
            "../other",
            "a/b",
            "a\\b",
            "a..b",
            "dom?x=1",
            "dom#frag",
            "dom id",
            "dom\nid",
            "dom\x1b[31m",
            "non-ascii-\u{00e9}",
        ] {
            assert_eq!(
                validate_domain_id(invalid).unwrap_err(),
                DomainApiError::InvalidDomainId,
                "expected invalid domain id for {invalid:?}"
            );
        }

        let oversized = "d".repeat(MAX_DOMAIN_ID_LEN + 1);
        assert_eq!(
            validate_domain_id(&oversized).unwrap_err(),
            DomainApiError::InvalidDomainId
        );
    }

    #[test]
    fn encodes_add_and_release_request_bodies() {
        let exact: PublicHostnamePattern = "App.Example.COM.".parse().unwrap();
        let body = encode_add_domain_request_body("req_01", &exact).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(body.as_slice()).unwrap();
        assert_eq!(parsed["request_id"], "req_01");
        assert_eq!(parsed["domain"], "app.example.com");

        let spec = ReleaseDomainSpec {
            domain_id: "dom_01",
            expected_version: 3,
            canonical_domain: &exact,
            canonical_owner_account_id: "acct_01",
        };
        let rel = encode_release_domain_request_body("req_02", &spec).unwrap();
        let parsed_rel: serde_json::Value = serde_json::from_slice(rel.as_slice()).unwrap();
        assert_eq!(parsed_rel["request_id"], "req_02");
        assert_eq!(parsed_rel["domain_id"], "dom_01");
        assert_eq!(parsed_rel["expected_version"], 3);
        assert_eq!(parsed_rel["canonical_domain"], "app.example.com");
        assert_eq!(parsed_rel["canonical_owner_account_id"], "acct_01");
    }

    #[test]
    fn parses_root_only_and_wildcard_parent_claims_with_distinct_states() {
        let wildcard_body = serde_json::to_vec(&json!({
            "domains": [
                sample_domain_json(),
                {
                    "id": "dom_wc",
                    "version": 2,
                    "canonical_domain": "*.apps.example.com",
                    "canonical_owner": { "account_id": "acct_01" },
                    "dns_records": {
                        "root_txt_proof": {
                            "host": "_runewarp-challenge.example.com",
                            "value": "runewarp-verify=acct_01:root"
                        },
                        "wildcard_parent_txt_proof": {
                            "host": "_runewarp-challenge.apps.example.com",
                            "value": "runewarp-verify=acct_01:parent"
                        },
                        "alias_destination": {
                            "record_type": "CNAME",
                            "host": "*.apps.example.com",
                            "target": "gw-01.ingress.runewarp.net"
                        }
                    },
                    "proof_state": "uncertain",
                    "attachment_state": "unattached",
                    "certificate_state": "not_requested",
                    "routing_state": "unpublished"
                }
            ]
        }))
        .unwrap();

        let domains = parse_domains_list_response_checked(&wildcard_body, None).unwrap();
        assert_eq!(domains.len(), 2);

        assert_eq!(domains[0].id, "dom_01");
        assert_eq!(domains[0].proof_state, DomainProofState::Pending);
        assert_eq!(
            domains[0].attachment_state,
            DomainAttachmentState::Unattached
        );
        assert_eq!(
            domains[0].certificate_state,
            DomainCertificateState::NotRequested
        );
        assert_eq!(domains[0].routing_state, DomainRoutingState::Unpublished);
        assert!(!domains[0].expansion_blocked);
        assert!(domains[0].wildcard_parent_txt_proof.is_none());

        assert_eq!(domains[1].id, "dom_wc");
        assert_eq!(
            domains[1].canonical_domain.to_string(),
            "*.apps.example.com"
        );
        assert_eq!(
            domains[1].wildcard_parent.as_deref(),
            Some("apps.example.com")
        );
        assert_eq!(
            domains[1].root_txt_proof.as_ref().map(|r| r.host.as_str()),
            Some("_runewarp-challenge.example.com")
        );
        assert_eq!(
            domains[1]
                .wildcard_parent_txt_proof
                .as_ref()
                .map(|r| r.host.as_str()),
            Some("_runewarp-challenge.apps.example.com")
        );
        assert_eq!(domains[1].proof_state, DomainProofState::Uncertain);
        assert!(domains[1].expansion_blocked);
    }

    #[test]
    fn add_and_verify_reject_unexpected_hostname_publication() {
        let host: PublicHostnamePattern = "app.example.com".parse().unwrap();

        let mut published_add = sample_domain_json();
        published_add["routing_state"] = json!("active");
        let add_body = serde_json::to_vec(&json!({
            "outcome": "created",
            "request_id": "req_1",
            "domain": published_add
        }))
        .unwrap();
        assert_eq!(
            parse_add_domain_response_checked(&add_body, StatusCode::CREATED, "req_1", &host, None)
                .unwrap_err(),
            DomainApiError::InvalidDomainResponse(
                "domain claim add unexpectedly reported published hostnames or active routing"
            )
        );

        let mut published_verify = sample_domain_json();
        published_verify["proof_state"] = json!("verified");
        published_verify["published_hostnames"] = json!(["app.example.com"]);
        let verify_body = serde_json::to_vec(&published_verify).unwrap();
        assert_eq!(
            parse_verify_domain_response_checked(&verify_body, "dom_01", None).unwrap_err(),
            DomainApiError::InvalidDomainResponse(
                "verified domain claim unexpectedly reported published hostnames or active routing"
            )
        );

        // Verified + unattached + unpublished succeeds cleanly.
        let mut clean_verify = sample_domain_json();
        clean_verify["proof_state"] = json!("verified");
        let clean_body = serde_json::to_vec(&clean_verify).unwrap();
        let verified = parse_verify_domain_response_checked(&clean_body, "dom_01", None).unwrap();
        assert_eq!(verified.proof_state, DomainProofState::Verified);
        assert_eq!(verified.routing_state, DomainRoutingState::Unpublished);
        assert!(verified.published_hostnames.is_empty());

        let clean_add_body = serde_json::to_vec(&json!({
            "outcome": "created",
            "request_id": "req_2",
            "domain": sample_domain_json()
        }))
        .unwrap();
        let added = parse_add_domain_response_checked(
            &clean_add_body,
            StatusCode::CREATED,
            "req_2",
            &host,
            None,
        )
        .unwrap();
        assert_eq!(added.outcome, DomainAddOutcome::Created);
        assert_eq!(added.domain.id, "dom_01");
    }

    #[test]
    fn release_rejects_replacement_claim_and_stale_version_response() {
        let host: PublicHostnamePattern = "app.example.com".parse().unwrap();
        let spec = ReleaseDomainSpec {
            domain_id: "dom_01",
            expected_version: 3,
            canonical_domain: &host,
            canonical_owner_account_id: "acct_01",
        };

        // Replacement claim ID
        let mut replaced = sample_domain_json();
        replaced["id"] = json!("dom_replacement");
        replaced["version"] = json!(4);
        replaced["proof_state"] = json!("released");
        let body = serde_json::to_vec(&replaced).unwrap();
        assert_eq!(
            parse_release_domain_response_checked(&body, StatusCode::OK, "req_r1", &spec, None)
                .unwrap_err(),
            DomainApiError::DomainReplaced {
                expected_id: "dom_01".to_owned(),
                actual_id: "dom_replacement".to_owned(),
            }
        );

        // Stale version (< expected_version)
        let mut stale = sample_domain_json();
        stale["version"] = json!(2);
        stale["proof_state"] = json!("released");
        let stale_body = serde_json::to_vec(&stale).unwrap();
        assert_eq!(
            parse_release_domain_response_checked(
                &stale_body,
                StatusCode::OK,
                "req_r1",
                &spec,
                None
            )
            .unwrap_err(),
            DomainApiError::StaleResponse(
                "release response version is older than expected_version"
            )
        );

        // Stale pre-release 200 OK (still verified, not released)
        let mut unreleased = sample_domain_json();
        unreleased["version"] = json!(3);
        unreleased["proof_state"] = json!("verified");
        let unreleased_body = serde_json::to_vec(&unreleased).unwrap();
        assert_eq!(
            parse_release_domain_response_checked(
                &unreleased_body,
                StatusCode::OK,
                "req_r1",
                &spec,
                None
            )
            .unwrap_err(),
            DomainApiError::StaleResponse(
                "enforced release response did not report proof_state=released"
            )
        );

        // Mismatched canonical_owner
        let mut wrong_owner = sample_domain_json();
        wrong_owner["version"] = json!(4);
        wrong_owner["proof_state"] = json!("released");
        wrong_owner["canonical_owner"]["account_id"] = json!("acct_other");
        let wrong_owner_body = serde_json::to_vec(&wrong_owner).unwrap();
        assert_eq!(
            parse_release_domain_response_checked(
                &wrong_owner_body,
                StatusCode::OK,
                "req_r1",
                &spec,
                None
            )
            .unwrap_err(),
            DomainApiError::InvalidDomainResponse(
                "released domain owner does not match requested canonical_owner"
            )
        );

        // Accepted -> pending enforcement
        let mut pending = sample_domain_json();
        pending["version"] = json!(4);
        pending["proof_state"] = json!("released");
        let pending_body = serde_json::to_vec(&pending).unwrap();
        let result = parse_release_domain_response_checked(
            &pending_body,
            StatusCode::ACCEPTED,
            "req_r1",
            &spec,
            None,
        )
        .unwrap();
        assert_eq!(result.enforcement, DomainEnforcement::Pending);
        assert_eq!(result.domain.version, 4);
    }

    #[test]
    fn rejects_reflected_bearer_token_raw_and_post_sanitization() {
        let token = AccessToken::new("rw_tok_domain_secret_4455".to_owned()).unwrap();

        let mut raw_reflected = sample_domain_json();
        raw_reflected["status_detail"] = json!("detail rw_tok_domain_secret_4455 leaked");
        let body = serde_json::to_vec(&raw_reflected).unwrap();
        assert_eq!(
            parse_domain_response_checked(&body, Some("dom_01"), Some(&token)).unwrap_err(),
            DomainApiError::ReflectedSecret
        );

        let mut split_reflected = sample_domain_json();
        split_reflected["root_txt_proof"]["value"] = json!("rw_tok_domain_\x1bsecret_4455");
        let split_body = serde_json::to_vec(&split_reflected).unwrap();
        assert_eq!(
            parse_domain_response_checked(&split_body, Some("dom_01"), Some(&token)).unwrap_err(),
            DomainApiError::ReflectedSecret
        );
    }

    #[test]
    fn classifies_domain_errors_without_echoing_server_text() {
        assert_eq!(
            classify_domain_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                br#"{"error":"unsupported_apex"}"#
            ),
            DomainApiError::UnsupportedApex
        );
        assert_eq!(
            classify_domain_error(StatusCode::CONFLICT, br#"{"code":"domain_disputed"}"#),
            DomainApiError::DisputedFrozen
        );
        assert_eq!(
            classify_domain_error(StatusCode::CONFLICT, br#"{"error":"pending_enforcement"}"#),
            DomainApiError::PendingEnforcement
        );
        assert_eq!(
            classify_domain_error(StatusCode::FORBIDDEN, br#"{"error":"expired_proof"}"#),
            DomainApiError::RecentVerificationRequired
        );
        assert_eq!(
            classify_domain_error(StatusCode::FORBIDDEN, br#"{"error":"forbidden"}"#),
            DomainApiError::AccessDenied
        );
        assert_eq!(
            classify_domain_error(StatusCode::UNAUTHORIZED, br#"{"error":"revoked"}"#),
            DomainApiError::Unauthorized {
                status: StatusCode::UNAUTHORIZED
            }
        );

        let sentinel = "rw_secret_leak_check_7788";
        let err = classify_domain_error(
            StatusCode::BAD_REQUEST,
            format!(r#"{{"error":"{sentinel}"}}"#).as_bytes(),
        );
        assert!(!err.to_string().contains(sentinel));
    }

    #[tokio::test]
    async fn retry_domain_mutation_recovers_from_5xx_and_surfaces_request_id_conflict() {
        let attempts = AtomicUsize::new(0);
        let result: Result<&'static str, ManagementClientError> = retry_domain_mutation_with(
            "req_dom_1",
            3,
            DevicePollOptions::default(),
            || {
                let n = attempts.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n == 0 {
                        Err(ManagementClientError::UnexpectedStatus {
                            status: StatusCode::SERVICE_UNAVAILABLE,
                        })
                    } else {
                        Ok("ok")
                    }
                }
            },
            || true,
            |_| async {},
            std::future::pending::<()>(),
        )
        .await;
        assert_eq!(result.unwrap(), "ok");
        assert_eq!(attempts.load(Ordering::SeqCst), 2);

        // RequestIdConflict after transient retry is surfaced directly.
        let conflict_attempts = AtomicUsize::new(0);
        let conflict: Result<&'static str, ManagementClientError> = retry_domain_mutation_with(
            "req_dom_2",
            3,
            DevicePollOptions::default(),
            || {
                let n = conflict_attempts.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n == 0 {
                        Err(ManagementClientError::Timeout)
                    } else {
                        Err(ManagementClientError::DomainApi(
                            DomainApiError::RequestIdConflict,
                        ))
                    }
                }
            },
            || true,
            |_| async {},
            std::future::pending::<()>(),
        )
        .await;
        assert!(matches!(
            conflict.unwrap_err(),
            ManagementClientError::DomainApi(DomainApiError::RequestIdConflict)
        ));
    }
}
