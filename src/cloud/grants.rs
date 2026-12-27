use std::fmt;
use std::future::Future;
use std::time::Duration;

use http::StatusCode;
use serde::{Deserialize, Serialize, Serializer};
use uuid::Uuid;

use super::api::sanitize_display_text;
use super::client::ManagementClientError;
use super::device::SensitiveBytes;
use super::endpoints::{validate_endpoint_id, validate_expected_version};
use super::enrollment::validate_installation_name;
use super::token::{AccessToken, DevicePollOptions, MAX_TRANSIENT_BACKOFF_SECS};
use crate::EndpointIdentity;

/// Management API collection path for directional Caller grants.
pub const GRANTS_PATH: &str = "/v1/grants";

/// HTTP header carrying the stable client-generated request identity for idempotent grant mutations.
pub const HEADER_IDEMPOTENCY_KEY: &str = "idempotency-key";

/// Maximum accepted length for an immutable Caller grant identifier.
pub const MAX_GRANT_ID_LEN: usize = 256;

/// Maximum accepted length for a client-generated or operator-supplied request identity.
pub const MAX_REQUEST_ID_LEN: usize = 256;

/// Maximum attempts when recovering a grant mutation after uncertain replies (transport error,
/// timeout, or 5xx).
pub const MAX_GRANT_RECOVERY_ATTEMPTS: usize = 4;

/// Explicit warning displayed whenever creating or inspecting directional Caller grants.
pub const WILDCARD_SERVICE_WARNING: &str = "A host Service configured with allow-peers = [\"*\"] accepts all present and future Relay-admitted callers, not only callers listed by name.";

/// Lifecycle state of a directional Caller grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantLifecycle {
    Active,
    Revoked,
}

impl GrantLifecycle {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Revoked => "revoked",
        }
    }
}

/// Server-side enforcement progress for a Caller grant creation or revocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantEnforcement {
    Enforced,
    Pending,
}

impl GrantEnforcement {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enforced => "enforced",
            Self::Pending => "pending",
        }
    }
}

/// Outcome of a `POST /v1/grants` request, distinguishing a new grant from an identical regrant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantCreateOutcome {
    Created,
    Unchanged,
}

impl GrantCreateOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Unchanged => "unchanged",
        }
    }
}

/// Verified Endpoint reference on one side (caller or host) of a directional Caller grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GrantEndpointRef {
    pub id: String,
    pub name: String,
    pub version: u64,
    #[serde(serialize_with = "serialize_endpoint_identity")]
    pub endpoint_identity: EndpointIdentity,
    pub comparison_fingerprint: String,
}

/// Verified directional Caller grant record returned by the management API.
///
/// Always represents `caller -> host` only; reverse access (`host -> caller`) is never inferred.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CallerGrant {
    pub id: String,
    pub version: u64,
    pub direction: &'static str,
    pub caller: GrantEndpointRef,
    pub host: GrantEndpointRef,
    pub lifecycle: GrantLifecycle,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enforcement: Option<GrantEnforcement>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

/// Verified result of creating (or idempotently regranting) a directional Caller grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CreateGrantResult {
    pub request_id: String,
    pub outcome: GrantCreateOutcome,
    pub grant: CallerGrant,
}

/// Verified result of revoking a directional Caller grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RevokeGrantResult {
    pub request_id: String,
    pub grant: CallerGrant,
}

/// Confirmed caller and host identity/version tuple bound into a grant create or revoke request.
#[derive(Clone, Copy, Debug)]
pub struct GrantTargetSpec<'a> {
    pub caller_id: &'a str,
    pub caller_expected_version: u64,
    pub caller_expected_identity: &'a EndpointIdentity,
    pub host_id: &'a str,
    pub host_expected_version: u64,
    pub host_expected_identity: &'a EndpointIdentity,
}

fn serialize_endpoint_identity<S>(
    identity: &EndpointIdentity,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(&identity.to_string())
}

/// Errors from validating, parsing, or classifying Caller grant management API calls.
///
/// Never embeds raw server response text or Serde diagnostics so secrets cannot leak.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GrantApiError {
    InvalidGrantId,
    InvalidEndpointId,
    InvalidExpectedVersion,
    InvalidRequestId,
    SelfGrantNotAllowed,
    InvalidResponseJson,
    InvalidGrantResponse(&'static str),
    Unauthorized { status: StatusCode },
    AccessDenied,
    RecentVerificationRequired,
    NotFound,
    VersionConflict,
    EndpointRetired,
    AlreadyRevoked,
    RequestIdConflict,
    UncertainReply { request_id: String },
    Cancelled,
    CancelledUncertain { request_id: String },
    ReflectedSecret,
}

impl fmt::Display for GrantApiError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidGrantId => formatter.write_str(
                "invalid grant ID: must be a non-empty identifier using only ASCII letters, digits, `.`, `_`, or `-`, and must not be `.` or contain `..`",
            ),
            Self::InvalidEndpointId => formatter.write_str(
                "invalid Endpoint ID: must be a non-empty identifier using only ASCII letters, digits, `.`, `_`, or `-`, and must not be `.` or contain `..`",
            ),
            Self::InvalidExpectedVersion => {
                formatter.write_str("invalid expected version: must be a positive integer (>= 1)")
            }
            Self::InvalidRequestId => formatter.write_str(
                "invalid request ID: must be a non-empty identifier using only ASCII letters, digits, `.`, `_`, or `-`, and must not be `.` or contain `..`",
            ),
            Self::SelfGrantNotAllowed => formatter.write_str(
                "caller and host Endpoint IDs must be different; an Endpoint cannot grant calls to itself",
            ),
            Self::InvalidResponseJson => {
                formatter.write_str("invalid JSON response from management server")
            }
            Self::InvalidGrantResponse(reason) => write!(
                formatter,
                "invalid Caller grant response from management server: {reason}"
            ),
            Self::Unauthorized { status } => write!(
                formatter,
                "management session is unauthorized or revoked (HTTP {status}); run `runewarp cloud login` to sign in again"
            ),
            Self::AccessDenied => formatter.write_str(
                "access denied by management server (HTTP 403): this session does not have permission for this Caller grant",
            ),
            Self::RecentVerificationRequired => formatter.write_str(
                "this action requires recent verification (expired proof); run `runewarp cloud login` and explicitly retry the command",
            ),
            Self::NotFound => formatter.write_str("Caller grant or Endpoint not found"),
            Self::VersionConflict => formatter.write_str(
                "Endpoint or Caller grant changed concurrently (stale expected version); inspect the current state and retry with updated versions",
            ),
            Self::EndpointRetired => formatter.write_str(
                "cannot create a Caller grant involving a retired Endpoint",
            ),
            Self::AlreadyRevoked => formatter.write_str("Caller grant is already revoked"),
            Self::RequestIdConflict => formatter.write_str(
                "request ID was already used for a different Caller grant request; omit --request-id or supply a fresh request ID",
            ),
            Self::UncertainReply { request_id } => write!(
                formatter,
                "Caller grant request received an uncertain reply and could not be verified (request ID: {request_id}); the server may have already applied the change"
            ),
            Self::Cancelled => formatter.write_str("Caller grant operation cancelled"),
            Self::CancelledUncertain { request_id } => write!(
                formatter,
                "Caller grant operation cancelled after request was dispatched (request ID: {request_id}); the server may have already applied the change"
            ),
            Self::ReflectedSecret => formatter.write_str(
                "management server response unexpectedly reflected the active bearer token",
            ),
        }
    }
}

impl std::error::Error for GrantApiError {}

/// Generates a fresh stable UUIDv7 request identity for an idempotent grant mutation.
pub fn generate_request_id() -> String {
    Uuid::now_v7().to_string()
}

/// Validates an immutable Caller grant identifier before interpolating it into `/v1/grants/<id>`.
pub fn validate_grant_id(id: &str) -> Result<&str, GrantApiError> {
    if id.is_empty()
        || id.len() > MAX_GRANT_ID_LEN
        || id == "."
        || id.contains("..")
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(GrantApiError::InvalidGrantId);
    }
    Ok(id)
}

/// Validates a stable request identity (`--request-id` / `Idempotency-Key`).
pub fn validate_request_id(id: &str) -> Result<&str, GrantApiError> {
    if id.is_empty()
        || id.len() > MAX_REQUEST_ID_LEN
        || id == "."
        || id.contains("..")
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(GrantApiError::InvalidRequestId);
    }
    Ok(id)
}

/// Encodes a `POST /v1/grants` request body bound to the original request ID and the confirmed
/// caller and host IDs, versions, and full `rw1...` identities.
pub(crate) fn encode_create_grant_request_body(
    request_id: &str,
    spec: &GrantTargetSpec<'_>,
) -> Result<SensitiveBytes, GrantApiError> {
    let valid_request_id = validate_request_id(request_id)?;
    let caller_id =
        validate_endpoint_id(spec.caller_id).map_err(|_| GrantApiError::InvalidEndpointId)?;
    let host_id =
        validate_endpoint_id(spec.host_id).map_err(|_| GrantApiError::InvalidEndpointId)?;
    if caller_id == host_id {
        return Err(GrantApiError::SelfGrantNotAllowed);
    }
    let caller_version = validate_expected_version(spec.caller_expected_version)
        .map_err(|_| GrantApiError::InvalidExpectedVersion)?;
    let host_version = validate_expected_version(spec.host_expected_version)
        .map_err(|_| GrantApiError::InvalidExpectedVersion)?;

    #[derive(Serialize)]
    struct CreateGrantRequest<'a> {
        request_id: &'a str,
        direction: &'static str,
        caller_endpoint_id: &'a str,
        caller_expected_version: u64,
        caller_expected_identity: String,
        host_endpoint_id: &'a str,
        host_expected_version: u64,
        host_expected_identity: String,
    }

    let mut out = SensitiveBytes::empty();
    serde_json::to_writer(
        &mut out,
        &CreateGrantRequest {
            request_id: valid_request_id,
            direction: "caller_to_host",
            caller_endpoint_id: caller_id,
            caller_expected_version: caller_version,
            caller_expected_identity: spec.caller_expected_identity.to_string(),
            host_endpoint_id: host_id,
            host_expected_version: host_version,
            host_expected_identity: spec.host_expected_identity.to_string(),
        },
    )
    .map_err(|_| GrantApiError::InvalidResponseJson)?;
    Ok(out)
}

/// Encodes a `POST /v1/grants/<id>/revoke` request body bound to the original request ID,
/// rechecked grant version, and both Endpoint IDs, versions, and full `rw1...` identities.
pub(crate) fn encode_revoke_grant_request_body(
    request_id: &str,
    expected_version: u64,
    spec: &GrantTargetSpec<'_>,
) -> Result<SensitiveBytes, GrantApiError> {
    let valid_request_id = validate_request_id(request_id)?;
    let version = validate_expected_version(expected_version)
        .map_err(|_| GrantApiError::InvalidExpectedVersion)?;
    let caller_id =
        validate_endpoint_id(spec.caller_id).map_err(|_| GrantApiError::InvalidEndpointId)?;
    let host_id =
        validate_endpoint_id(spec.host_id).map_err(|_| GrantApiError::InvalidEndpointId)?;
    let caller_version = validate_expected_version(spec.caller_expected_version)
        .map_err(|_| GrantApiError::InvalidExpectedVersion)?;
    let host_version = validate_expected_version(spec.host_expected_version)
        .map_err(|_| GrantApiError::InvalidExpectedVersion)?;

    #[derive(Serialize)]
    struct RevokeGrantRequest<'a> {
        request_id: &'a str,
        expected_version: u64,
        expected_caller_endpoint_id: &'a str,
        expected_caller_version: u64,
        expected_caller_identity: String,
        expected_host_endpoint_id: &'a str,
        expected_host_version: u64,
        expected_host_identity: String,
    }

    let mut out = SensitiveBytes::empty();
    serde_json::to_writer(
        &mut out,
        &RevokeGrantRequest {
            request_id: valid_request_id,
            expected_version: version,
            expected_caller_endpoint_id: caller_id,
            expected_caller_version: caller_version,
            expected_caller_identity: spec.caller_expected_identity.to_string(),
            expected_host_endpoint_id: host_id,
            expected_host_version: host_version,
            expected_host_identity: spec.host_expected_identity.to_string(),
        },
    )
    .map_err(|_| GrantApiError::InvalidResponseJson)?;
    Ok(out)
}

fn check_not_reflected(
    value: Option<&str>,
    active_token: Option<&AccessToken>,
) -> Result<(), GrantApiError> {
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
        return Err(GrantApiError::ReflectedSecret);
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawGrantsListEnvelope {
    Wrapped { grants: Vec<RawCallerGrant> },
    List(Vec<RawCallerGrant>),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawGrantEnvelope {
    Wrapped {
        grant: RawCallerGrant,
        #[serde(default)]
        outcome: Option<String>,
        #[serde(default)]
        already_exists: Option<bool>,
        #[serde(default)]
        request_id: Option<String>,
    },
    Flat(RawCallerGrant),
}

#[derive(Deserialize)]
struct RawGrantEndpointRef {
    #[serde(alias = "endpoint_id", alias = "installation_id")]
    id: String,
    #[serde(alias = "installation_name")]
    name: String,
    version: u64,
    endpoint_identity: String,
}

#[derive(Deserialize)]
struct RawCallerGrant {
    #[serde(alias = "grant_id")]
    id: String,
    version: u64,
    #[serde(default)]
    direction: Option<String>,
    caller: RawGrantEndpointRef,
    host: RawGrantEndpointRef,
    #[serde(alias = "status")]
    lifecycle: String,
    #[serde(default)]
    enforcement: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    revoked_at: Option<String>,
    #[serde(default)]
    outcome: Option<String>,
    #[serde(default)]
    already_exists: Option<bool>,
    #[serde(default)]
    request_id: Option<String>,
}

fn parse_grant_lifecycle(raw: &str) -> Result<GrantLifecycle, GrantApiError> {
    match raw.trim() {
        "active" => Ok(GrantLifecycle::Active),
        "revoked" => Ok(GrantLifecycle::Revoked),
        _ => Err(GrantApiError::InvalidGrantResponse(
            "unknown grant lifecycle state",
        )),
    }
}

pub(crate) fn parse_grant_enforcement(raw: &str) -> Result<GrantEnforcement, GrantApiError> {
    match raw.trim() {
        "enforced" => Ok(GrantEnforcement::Enforced),
        "pending" => Ok(GrantEnforcement::Pending),
        _ => Err(GrantApiError::InvalidGrantResponse(
            "unknown grant enforcement state",
        )),
    }
}

fn validate_raw_endpoint_ref(
    raw: RawGrantEndpointRef,
    role: &'static str,
    active_token: Option<&AccessToken>,
) -> Result<GrantEndpointRef, GrantApiError> {
    for candidate in [
        Some(raw.id.as_str()),
        Some(raw.name.as_str()),
        Some(raw.endpoint_identity.as_str()),
    ] {
        check_not_reflected(candidate, active_token)?;
    }

    let id = validate_endpoint_id(raw.id.trim())
        .map_err(|_| match role {
            "caller" => GrantApiError::InvalidGrantResponse("invalid caller Endpoint ID"),
            _ => GrantApiError::InvalidGrantResponse("invalid host Endpoint ID"),
        })?
        .to_owned();
    let name = validate_installation_name(&raw.name).map_err(|_| match role {
        "caller" => GrantApiError::InvalidGrantResponse("invalid caller Endpoint name"),
        _ => GrantApiError::InvalidGrantResponse("invalid host Endpoint name"),
    })?;
    let version = validate_expected_version(raw.version).map_err(|_| match role {
        "caller" => GrantApiError::InvalidGrantResponse("invalid caller Endpoint version"),
        _ => GrantApiError::InvalidGrantResponse("invalid host Endpoint version"),
    })?;
    let endpoint_identity: EndpointIdentity =
        raw.endpoint_identity
            .trim()
            .parse()
            .map_err(|_| match role {
                "caller" => GrantApiError::InvalidGrantResponse("invalid caller Endpoint identity"),
                _ => GrantApiError::InvalidGrantResponse("invalid host Endpoint identity"),
            })?;

    for sanitized in [Some(id.as_str()), Some(name.as_str())] {
        check_not_reflected(sanitized, active_token)?;
    }

    let comparison_fingerprint = endpoint_identity.comparison_fingerprint();
    Ok(GrantEndpointRef {
        id,
        name,
        version,
        endpoint_identity,
        comparison_fingerprint,
    })
}

fn validate_raw_grant(
    raw: RawCallerGrant,
    active_token: Option<&AccessToken>,
) -> Result<CallerGrant, GrantApiError> {
    for candidate in [
        Some(raw.id.as_str()),
        raw.direction.as_deref(),
        Some(raw.lifecycle.as_str()),
        raw.enforcement.as_deref(),
        raw.created_at.as_deref(),
        raw.revoked_at.as_deref(),
        raw.outcome.as_deref(),
        raw.request_id.as_deref(),
    ] {
        check_not_reflected(candidate, active_token)?;
    }

    if let Some(dir) = raw.direction.as_deref()
        && dir.trim() != "caller_to_host"
    {
        return Err(GrantApiError::InvalidGrantResponse(
            "unexpected grant direction (must be caller_to_host)",
        ));
    }

    let id = validate_grant_id(raw.id.trim())
        .map_err(|_| GrantApiError::InvalidGrantResponse("invalid grant ID"))?
        .to_owned();
    let version = validate_expected_version(raw.version)
        .map_err(|_| GrantApiError::InvalidGrantResponse("invalid grant version"))?;
    let caller = validate_raw_endpoint_ref(raw.caller, "caller", active_token)?;
    let host = validate_raw_endpoint_ref(raw.host, "host", active_token)?;
    if caller.id == host.id {
        return Err(GrantApiError::InvalidGrantResponse(
            "grant caller and host IDs must differ",
        ));
    }
    let lifecycle = parse_grant_lifecycle(&raw.lifecycle)?;
    let enforcement = match raw.enforcement.as_deref() {
        Some(value) => Some(parse_grant_enforcement(value)?),
        None => None,
    };
    let created_at = raw.created_at.as_deref().and_then(sanitize_display_text);
    let revoked_at = raw.revoked_at.as_deref().and_then(sanitize_display_text);

    for sanitized in [
        Some(id.as_str()),
        created_at.as_deref(),
        revoked_at.as_deref(),
    ] {
        check_not_reflected(sanitized, active_token)?;
    }

    Ok(CallerGrant {
        id,
        version,
        direction: "caller_to_host",
        caller,
        host,
        lifecycle,
        enforcement,
        created_at,
        revoked_at,
    })
}

/// Parses and validates a `GET /v1/grants` JSON response, rejecting reflected bearer tokens.
pub fn parse_grants_list_response_checked(
    body: &[u8],
    active_token: Option<&AccessToken>,
) -> Result<Vec<CallerGrant>, GrantApiError> {
    let envelope: RawGrantsListEnvelope =
        serde_json::from_slice(body).map_err(|_| GrantApiError::InvalidResponseJson)?;
    let raw_list = match envelope {
        RawGrantsListEnvelope::Wrapped { grants } | RawGrantsListEnvelope::List(grants) => grants,
    };

    let mut grants = Vec::with_capacity(raw_list.len());
    for raw in raw_list {
        grants.push(validate_raw_grant(raw, active_token)?);
    }
    Ok(grants)
}

/// Parses and validates a single `GET /v1/grants/<id>` JSON response, optionally verifying that
/// the returned immutable grant ID matches `expected_id`.
pub fn parse_grant_response_checked(
    body: &[u8],
    expected_id: Option<&str>,
    active_token: Option<&AccessToken>,
) -> Result<CallerGrant, GrantApiError> {
    let envelope: RawGrantEnvelope =
        serde_json::from_slice(body).map_err(|_| GrantApiError::InvalidResponseJson)?;
    let raw = match envelope {
        RawGrantEnvelope::Wrapped {
            grant,
            outcome,
            request_id,
            ..
        } => {
            check_not_reflected(outcome.as_deref(), active_token)?;
            check_not_reflected(request_id.as_deref(), active_token)?;
            grant
        }
        RawGrantEnvelope::Flat(grant) => grant,
    };
    let grant = validate_raw_grant(raw, active_token)?;
    if let Some(expected) = expected_id
        && grant.id != expected
    {
        return Err(GrantApiError::InvalidGrantResponse(
            "returned grant ID does not match requested ID",
        ));
    }
    Ok(grant)
}

fn parse_create_outcome(
    outcome: Option<&str>,
    already_exists: Option<bool>,
) -> Result<GrantCreateOutcome, GrantApiError> {
    if let Some(raw) = outcome {
        return match raw.trim() {
            "created" => Ok(GrantCreateOutcome::Created),
            "unchanged" | "regranted" | "existing" | "already_exists" => {
                Ok(GrantCreateOutcome::Unchanged)
            }
            _ => Err(GrantApiError::InvalidGrantResponse(
                "unknown grant create outcome",
            )),
        };
    }
    if already_exists == Some(true) {
        return Ok(GrantCreateOutcome::Unchanged);
    }
    Ok(GrantCreateOutcome::Created)
}

/// Parses and validates a `POST /v1/grants` response (`200 OK`, `201 Created`, or `202 Accepted`).
///
/// Verifies that the returned directional grant matches the confirmed caller and host IDs and full
/// `rw1...` identities (never accepting swapped direction), distinguishes identical regrant
/// (`Unchanged`) from a newly created grant (`Created`), and distinguishes `pending` from
/// `enforced`. When `202 Accepted` is returned without an explicit `enforcement` field, defaults
/// `enforcement` to `pending`.
pub fn parse_create_grant_response_checked(
    body: &[u8],
    status: StatusCode,
    request_id: &str,
    spec: &GrantTargetSpec<'_>,
    active_token: Option<&AccessToken>,
) -> Result<CreateGrantResult, GrantApiError> {
    let envelope: RawGrantEnvelope =
        serde_json::from_slice(body).map_err(|_| GrantApiError::InvalidResponseJson)?;
    let (raw, env_outcome, env_already_exists, env_request_id) = match envelope {
        RawGrantEnvelope::Wrapped {
            grant,
            outcome,
            already_exists,
            request_id: resp_req_id,
        } => {
            check_not_reflected(outcome.as_deref(), active_token)?;
            check_not_reflected(resp_req_id.as_deref(), active_token)?;
            (grant, outcome, already_exists, resp_req_id)
        }
        RawGrantEnvelope::Flat(grant) => (grant, None, None, None),
    };

    let outcome_raw = env_outcome.or_else(|| raw.outcome.clone());
    let already_exists = env_already_exists.or(raw.already_exists);
    let resp_req_id = env_request_id.or_else(|| raw.request_id.clone());
    if let Some(ref echoed_id) = resp_req_id
        && echoed_id.trim() != request_id
    {
        return Err(GrantApiError::InvalidGrantResponse(
            "returned request ID does not match original request identity",
        ));
    }

    let mut grant = validate_raw_grant(raw, active_token)?;
    if grant.caller.id != spec.caller_id
        || &grant.caller.endpoint_identity != spec.caller_expected_identity
        || grant.host.id != spec.host_id
        || &grant.host.endpoint_identity != spec.host_expected_identity
    {
        return Err(GrantApiError::InvalidGrantResponse(
            "returned grant direction or Endpoint identity does not match confirmed request",
        ));
    }
    if grant.lifecycle != GrantLifecycle::Active {
        return Err(GrantApiError::InvalidGrantResponse(
            "create grant response did not report active lifecycle",
        ));
    }
    if status == StatusCode::ACCEPTED {
        if grant.enforcement == Some(GrantEnforcement::Enforced) {
            return Err(GrantApiError::InvalidGrantResponse(
                "202 Accepted grant response cannot report enforced status",
            ));
        }
        if grant.enforcement.is_none() {
            grant.enforcement = Some(GrantEnforcement::Pending);
        }
    }

    let outcome = parse_create_outcome(outcome_raw.as_deref(), already_exists)?;
    Ok(CreateGrantResult {
        request_id: request_id.to_owned(),
        outcome,
        grant,
    })
}

/// Parses and validates a `POST /v1/grants/<id>/revoke` response (`200 OK` or `202 Accepted`).
///
/// Verifies that the returned grant ID, caller, and host match the confirmed target, that the
/// lifecycle is `revoked`, and distinguishes `pending` from `enforced`.
pub fn parse_revoke_grant_response_checked(
    body: &[u8],
    status: StatusCode,
    request_id: &str,
    expected_id: &str,
    spec: &GrantTargetSpec<'_>,
    active_token: Option<&AccessToken>,
) -> Result<RevokeGrantResult, GrantApiError> {
    let envelope: RawGrantEnvelope =
        serde_json::from_slice(body).map_err(|_| GrantApiError::InvalidResponseJson)?;
    let (raw, env_request_id) = match envelope {
        RawGrantEnvelope::Wrapped {
            grant,
            outcome,
            request_id: resp_req_id,
            ..
        } => {
            check_not_reflected(outcome.as_deref(), active_token)?;
            check_not_reflected(resp_req_id.as_deref(), active_token)?;
            (grant, resp_req_id)
        }
        RawGrantEnvelope::Flat(grant) => (grant, None),
    };

    let resp_req_id = env_request_id.or_else(|| raw.request_id.clone());
    if let Some(ref echoed_id) = resp_req_id
        && echoed_id.trim() != request_id
    {
        return Err(GrantApiError::InvalidGrantResponse(
            "returned request ID does not match original request identity",
        ));
    }

    let mut grant = validate_raw_grant(raw, active_token)?;
    if grant.id != expected_id {
        return Err(GrantApiError::InvalidGrantResponse(
            "returned grant ID does not match confirmed grant ID",
        ));
    }
    if grant.caller.id != spec.caller_id
        || &grant.caller.endpoint_identity != spec.caller_expected_identity
        || grant.host.id != spec.host_id
        || &grant.host.endpoint_identity != spec.host_expected_identity
    {
        return Err(GrantApiError::InvalidGrantResponse(
            "returned grant endpoints do not match confirmed target",
        ));
    }
    if grant.lifecycle != GrantLifecycle::Revoked {
        return Err(GrantApiError::InvalidGrantResponse(
            "revoke response did not report revoked lifecycle",
        ));
    }
    if status == StatusCode::ACCEPTED {
        if grant.enforcement == Some(GrantEnforcement::Enforced) {
            return Err(GrantApiError::InvalidGrantResponse(
                "202 Accepted revoke response cannot report enforced status",
            ));
        }
        if grant.enforcement.is_none() {
            grant.enforcement = Some(GrantEnforcement::Pending);
        }
    }

    Ok(RevokeGrantResult {
        request_id: request_id.to_owned(),
        grant,
    })
}

#[derive(Deserialize)]
struct RawGrantErrorBody {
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

/// Classifies non-2xx Caller grant management API errors without echoing arbitrary server text.
pub fn classify_grant_error(status: StatusCode, body: &[u8]) -> GrantApiError {
    let code = serde_json::from_slice::<RawGrantErrorBody>(body)
        .ok()
        .and_then(|parsed| parsed.error.or(parsed.code));

    if let Some(ref code) = code {
        if is_step_up_or_expired_proof_code(code) {
            return GrantApiError::RecentVerificationRequired;
        }
        if code.eq_ignore_ascii_case("already_revoked")
            || code.eq_ignore_ascii_case("grant_revoked")
        {
            return GrantApiError::AlreadyRevoked;
        }
        if code.eq_ignore_ascii_case("endpoint_retired")
            || code.eq_ignore_ascii_case("already_retired")
            || code.eq_ignore_ascii_case("installation_retired")
        {
            return GrantApiError::EndpointRetired;
        }
        if code.eq_ignore_ascii_case("request_id_conflict")
            || code.eq_ignore_ascii_case("idempotency_conflict")
        {
            return GrantApiError::RequestIdConflict;
        }
        if code.eq_ignore_ascii_case("version_conflict")
            || code.eq_ignore_ascii_case("stale_version")
            || code.eq_ignore_ascii_case("precondition_failed")
        {
            return GrantApiError::VersionConflict;
        }
        if code.eq_ignore_ascii_case("self_grant_not_allowed") {
            return GrantApiError::SelfGrantNotAllowed;
        }
    }

    match status {
        StatusCode::UNAUTHORIZED => GrantApiError::Unauthorized { status },
        StatusCode::FORBIDDEN => GrantApiError::AccessDenied,
        StatusCode::NOT_FOUND => GrantApiError::NotFound,
        StatusCode::CONFLICT | StatusCode::PRECONDITION_FAILED => GrantApiError::VersionConflict,
        _ => GrantApiError::InvalidGrantResponse("unexpected management server error"),
    }
}

/// Returns `true` when `error` represents an uncertain mutation reply (transport error, timeout,
/// or 5xx) where the server may have already applied the grant change.
pub(crate) fn is_uncertain_grant_reply(error: &ManagementClientError) -> bool {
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

/// Retries a grant mutation across uncertain replies (transport error, timeout, or 5xx) while
/// preserving the original `request_id` on every attempt.
pub(crate) async fn retry_grant_mutation_with<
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
                    return Err(ManagementClientError::GrantApi(GrantApiError::CancelledUncertain {
                        request_id: request_id.to_owned(),
                    }));
                }
                return Err(ManagementClientError::GrantApi(GrantApiError::Cancelled));
            }
            result = attempt() => result,
        };

        match outcome {
            Ok(value) => return Ok(value),
            Err(error) if is_uncertain_grant_reply(&error) => {
                saw_uncertain = true;
                if attempt_index + 1 >= attempts {
                    return Err(ManagementClientError::GrantApi(
                        GrantApiError::UncertainReply {
                            request_id: request_id.to_owned(),
                        },
                    ));
                }
                let delay = options.scale_seconds(backoff_secs);
                backoff_secs = (backoff_secs.saturating_mul(2)).min(MAX_TRANSIENT_BACKOFF_SECS);
                tokio::select! {
                    biased;
                    _ = &mut cancel => {
                        return Err(ManagementClientError::GrantApi(
                            GrantApiError::CancelledUncertain {
                                request_id: request_id.to_owned(),
                            },
                        ));
                    }
                    _ = sleep(delay) => {}
                }
            }
            Err(error) => return Err(error),
        }
    }

    Err(ManagementClientError::GrantApi(
        GrantApiError::UncertainReply {
            request_id: request_id.to_owned(),
        },
    ))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use http::StatusCode;
    use serde_json::json;

    use super::{
        GrantApiError, GrantCreateOutcome, GrantEnforcement, GrantLifecycle, GrantTargetSpec,
        classify_grant_error, encode_create_grant_request_body, encode_revoke_grant_request_body,
        generate_request_id, parse_create_grant_response_checked, parse_grant_response_checked,
        parse_grants_list_response_checked, parse_revoke_grant_response_checked,
        retry_grant_mutation_with, validate_grant_id, validate_request_id,
    };
    use crate::EndpointIdentity;
    use crate::cloud::{AccessToken, DevicePollOptions, ManagementClientError};

    const KEY_CALLER: &str = "rw1faak775mpuxjhy0f9j99ma4yfcqjx3t83x4ummcpydzk0zdtehhsxsqd7a";
    const KEY_HOST: &str = "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md";

    fn sample_grant_json(lifecycle: &str, enforcement: Option<&str>) -> serde_json::Value {
        let mut obj = json!({
            "id": "gr_01",
            "version": 1,
            "direction": "caller_to_host",
            "caller": {
                "id": "inst_laptop",
                "name": "laptop",
                "version": 2,
                "endpoint_identity": KEY_CALLER,
            },
            "host": {
                "id": "inst_home",
                "name": "home",
                "version": 3,
                "endpoint_identity": KEY_HOST,
            },
            "lifecycle": lifecycle,
            "created_at": "2026-12-27T10:00:00Z",
        });
        if let Some(enf) = enforcement {
            obj["enforcement"] = json!(enf);
        }
        obj
    }

    #[test]
    fn validates_grant_and_request_ids_and_rejects_self_grant() {
        assert_eq!(validate_grant_id("gr_01").unwrap(), "gr_01");
        assert!(validate_request_id(&generate_request_id()).is_ok());

        for bad in ["", ".", "..", "a/b", "a..b", "gr?x=1", "gr id", "gr\n1"] {
            assert_eq!(
                validate_grant_id(bad).unwrap_err(),
                GrantApiError::InvalidGrantId
            );
            assert_eq!(
                validate_request_id(bad).unwrap_err(),
                GrantApiError::InvalidRequestId
            );
        }

        let key_caller: EndpointIdentity = KEY_CALLER.parse().unwrap();
        let spec = GrantTargetSpec {
            caller_id: "inst_same",
            caller_expected_version: 1,
            caller_expected_identity: &key_caller,
            host_id: "inst_same",
            host_expected_version: 1,
            host_expected_identity: &key_caller,
        };
        assert_eq!(
            encode_create_grant_request_body("req_01", &spec).unwrap_err(),
            GrantApiError::SelfGrantNotAllowed
        );
    }

    #[test]
    fn encodes_create_and_revoke_request_bodies_with_ids_versions_identities_and_request_id() {
        let key_caller: EndpointIdentity = KEY_CALLER.parse().unwrap();
        let key_host: EndpointIdentity = KEY_HOST.parse().unwrap();
        let spec = GrantTargetSpec {
            caller_id: "inst_laptop",
            caller_expected_version: 2,
            caller_expected_identity: &key_caller,
            host_id: "inst_home",
            host_expected_version: 3,
            host_expected_identity: &key_host,
        };

        let create_bytes = encode_create_grant_request_body("req_123", &spec).unwrap();
        let create_val: serde_json::Value =
            serde_json::from_slice(create_bytes.as_slice()).unwrap();
        assert_eq!(create_val["request_id"], "req_123");
        assert_eq!(create_val["direction"], "caller_to_host");
        assert_eq!(create_val["caller_endpoint_id"], "inst_laptop");
        assert_eq!(create_val["caller_expected_version"], 2);
        assert_eq!(create_val["caller_expected_identity"], KEY_CALLER);
        assert_eq!(create_val["host_endpoint_id"], "inst_home");
        assert_eq!(create_val["host_expected_version"], 3);
        assert_eq!(create_val["host_expected_identity"], KEY_HOST);

        let revoke_bytes = encode_revoke_grant_request_body("req_456", 5, &spec).unwrap();
        let revoke_val: serde_json::Value =
            serde_json::from_slice(revoke_bytes.as_slice()).unwrap();
        assert_eq!(revoke_val["request_id"], "req_456");
        assert_eq!(revoke_val["expected_version"], 5);
        assert_eq!(revoke_val["expected_caller_endpoint_id"], "inst_laptop");
        assert_eq!(revoke_val["expected_caller_version"], 2);
        assert_eq!(revoke_val["expected_caller_identity"], KEY_CALLER);
        assert_eq!(revoke_val["expected_host_endpoint_id"], "inst_home");
        assert_eq!(revoke_val["expected_host_version"], 3);
        assert_eq!(revoke_val["expected_host_identity"], KEY_HOST);
    }

    #[test]
    fn parses_list_and_rejects_reflected_secret_and_non_directional_grant() {
        let token = AccessToken::new("rw_tok_secret_grant_check".to_owned()).unwrap();
        let body = serde_json::to_vec(&json!({
            "grants": [sample_grant_json("active", Some("enforced"))]
        }))
        .unwrap();
        let grants = parse_grants_list_response_checked(&body, Some(&token)).unwrap();
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].direction, "caller_to_host");
        assert_eq!(grants[0].caller.id, "inst_laptop");
        assert_eq!(grants[0].host.id, "inst_home");
        assert_eq!(grants[0].enforcement, Some(GrantEnforcement::Enforced));

        // Bidirectional or unknown direction must be rejected.
        let mut bad_dir = sample_grant_json("active", Some("enforced"));
        bad_dir["direction"] = json!("bidirectional");
        let bad_body = serde_json::to_vec(&json!({ "grants": [bad_dir] })).unwrap();
        assert_eq!(
            parse_grants_list_response_checked(&bad_body, Some(&token)).unwrap_err(),
            GrantApiError::InvalidGrantResponse(
                "unexpected grant direction (must be caller_to_host)"
            )
        );

        // Reflected bearer token in any field must fail closed.
        let mut reflected = sample_grant_json("active", Some("enforced"));
        reflected["caller"]["name"] = json!("laptop rw_tok_secret_grant_check");
        let reflected_body = serde_json::to_vec(&json!({ "grants": [reflected] })).unwrap();
        assert_eq!(
            parse_grants_list_response_checked(&reflected_body, Some(&token)).unwrap_err(),
            GrantApiError::ReflectedSecret
        );
    }

    #[test]
    fn create_and_revoke_parsers_distinguish_pending_enforced_identical_regrant_and_reject_swapped_direction()
     {
        let token = AccessToken::new("rw_tok_grant_test".to_owned()).unwrap();
        let key_caller: EndpointIdentity = KEY_CALLER.parse().unwrap();
        let key_host: EndpointIdentity = KEY_HOST.parse().unwrap();
        let spec = GrantTargetSpec {
            caller_id: "inst_laptop",
            caller_expected_version: 2,
            caller_expected_identity: &key_caller,
            host_id: "inst_home",
            host_expected_version: 3,
            host_expected_identity: &key_host,
        };

        // 202 Accepted defaults enforcement to pending.
        let body_202 = serde_json::to_vec(&json!({
            "request_id": "req_01",
            "grant": sample_grant_json("active", None),
        }))
        .unwrap();
        let res = parse_create_grant_response_checked(
            &body_202,
            StatusCode::ACCEPTED,
            "req_01",
            &spec,
            Some(&token),
        )
        .unwrap();
        assert_eq!(res.outcome, GrantCreateOutcome::Created);
        assert_eq!(res.grant.enforcement, Some(GrantEnforcement::Pending));

        // Identical regrant with pending enforcement preserves both outcome and pending state.
        let body_regrant = serde_json::to_vec(&json!({
            "request_id": "req_02",
            "outcome": "unchanged",
            "already_exists": true,
            "grant": sample_grant_json("active", Some("pending")),
        }))
        .unwrap();
        let res_regrant = parse_create_grant_response_checked(
            &body_regrant,
            StatusCode::OK,
            "req_02",
            &spec,
            Some(&token),
        )
        .unwrap();
        assert_eq!(res_regrant.outcome, GrantCreateOutcome::Unchanged);
        assert_eq!(
            res_regrant.grant.enforcement,
            Some(GrantEnforcement::Pending)
        );

        // Swapped caller/host in server response must be rejected (never accept reverse direction).
        let swapped = json!({
            "grant": {
                "id": "gr_01",
                "version": 1,
                "direction": "caller_to_host",
                "caller": {
                    "id": "inst_home",
                    "name": "home",
                    "version": 3,
                    "endpoint_identity": KEY_HOST,
                },
                "host": {
                    "id": "inst_laptop",
                    "name": "laptop",
                    "version": 2,
                    "endpoint_identity": KEY_CALLER,
                },
                "lifecycle": "active",
                "enforcement": "enforced",
            }
        });
        let swapped_bytes = serde_json::to_vec(&swapped).unwrap();
        assert_eq!(
            parse_create_grant_response_checked(
                &swapped_bytes,
                StatusCode::CREATED,
                "req_03",
                &spec,
                Some(&token),
            )
            .unwrap_err(),
            GrantApiError::InvalidGrantResponse(
                "returned grant direction or Endpoint identity does not match confirmed request"
            )
        );

        // Revoke 202 defaults to pending; 200 with enforced reports enforced.
        let revoke_202 = serde_json::to_vec(&json!({
            "request_id": "req_04",
            "grant": sample_grant_json("revoked", None),
        }))
        .unwrap();
        let revoked = parse_revoke_grant_response_checked(
            &revoke_202,
            StatusCode::ACCEPTED,
            "req_04",
            "gr_01",
            &spec,
            Some(&token),
        )
        .unwrap();
        assert_eq!(revoked.grant.lifecycle, GrantLifecycle::Revoked);
        assert_eq!(revoked.grant.enforcement, Some(GrantEnforcement::Pending));

        // Single grant lookup enforces expected ID.
        let single_bytes =
            serde_json::to_vec(&sample_grant_json("active", Some("enforced"))).unwrap();
        assert_eq!(
            parse_grant_response_checked(&single_bytes, Some("gr_other"), Some(&token))
                .unwrap_err(),
            GrantApiError::InvalidGrantResponse("returned grant ID does not match requested ID")
        );
    }

    #[test]
    fn classifies_grant_errors_without_echoing_raw_server_text() {
        assert_eq!(
            classify_grant_error(
                StatusCode::FORBIDDEN,
                br#"{"error":"expired_proof","detail":"raw secret"}"#
            ),
            GrantApiError::RecentVerificationRequired
        );
        assert_eq!(
            classify_grant_error(StatusCode::FORBIDDEN, br#"{"error":"forbidden"}"#),
            GrantApiError::AccessDenied
        );
        assert_eq!(
            classify_grant_error(StatusCode::CONFLICT, br#"{"error":"already_revoked"}"#),
            GrantApiError::AlreadyRevoked
        );
        assert_eq!(
            classify_grant_error(StatusCode::CONFLICT, br#"{"error":"endpoint_retired"}"#),
            GrantApiError::EndpointRetired
        );
        assert_eq!(
            classify_grant_error(StatusCode::CONFLICT, br#"{"error":"idempotency_conflict"}"#),
            GrantApiError::RequestIdConflict
        );
        assert_eq!(
            classify_grant_error(StatusCode::PRECONDITION_FAILED, br#"{}"#),
            GrantApiError::VersionConflict
        );
    }

    #[tokio::test]
    async fn retries_uncertain_grant_reply_preserving_request_id_and_stops_on_exhaustion() {
        let attempts = AtomicUsize::new(0);
        let dispatched = AtomicBool::new(false);
        let options = DevicePollOptions {
            second_unit: Duration::from_millis(1),
        };

        let result = retry_grant_mutation_with(
            "req_preserve_01",
            3,
            options,
            || {
                let n = attempts.fetch_add(1, Ordering::SeqCst);
                dispatched.store(true, Ordering::SeqCst);
                async move {
                    if n < 2 {
                        Err(ManagementClientError::UnexpectedStatus {
                            status: StatusCode::SERVICE_UNAVAILABLE,
                        })
                    } else {
                        Ok("recovered")
                    }
                }
            },
            || dispatched.load(Ordering::SeqCst),
            |_| async {},
            std::future::pending(),
        )
        .await
        .unwrap();
        assert_eq!(result, "recovered");
        assert_eq!(attempts.load(Ordering::SeqCst), 3);

        // Exhausting retries returns UncertainReply carrying the exact original request_id.
        let err = retry_grant_mutation_with::<(), _, _, _, _, _, _>(
            "req_exhaust_02",
            2,
            options,
            || async { Err(ManagementClientError::Timeout) },
            || true,
            |_| async {},
            std::future::pending(),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            ManagementClientError::GrantApi(GrantApiError::UncertainReply { ref request_id })
                if request_id == "req_exhaust_02"
        ));
    }
}
