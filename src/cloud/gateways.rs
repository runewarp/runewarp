use std::fmt;
use std::future::Future;
use std::time::Duration;

use http::StatusCode;
use serde::{Deserialize, Serialize, Serializer};

use super::api::sanitize_display_text;
use super::client::ManagementClientError;
use super::device::SensitiveBytes;
use super::endpoints::{validate_endpoint_id, validate_expected_version};
use super::enrollment::validate_installation_name;
use super::grants::validate_request_id;
use super::token::{AccessToken, DevicePollOptions, MAX_TRANSIENT_BACKOFF_SECS};
use crate::{EndpointIdentity, PublicHostnamePattern};

/// Management API collection path for persistent public ingress Gateways.
pub const GATEWAYS_PATH: &str = "/v1/gateways";

/// Maximum accepted length for an immutable Gateway identifier.
pub const MAX_GATEWAY_ID_LEN: usize = 256;

/// Maximum accepted length for an immutable hostname assignment identifier.
pub const MAX_ASSIGNMENT_ID_LEN: usize = 256;

/// Maximum attempts when recovering a Gateway create after uncertain replies (transport error,
/// timeout, or 5xx).
pub const MAX_GATEWAY_RECOVERY_ATTEMPTS: usize = 4;

/// Lifecycle and provisioning state of a persistent public ingress Gateway.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayState {
    Provisioning,
    ProvisioningFailed,
    Active,
    Suspended,
    Deleted,
}

impl GatewayState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Provisioning => "provisioning",
            Self::ProvisioningFailed => "provisioning_failed",
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Deleted => "deleted",
        }
    }

    pub const fn display_label(self) -> &'static str {
        match self {
            Self::Provisioning => "provisioning",
            Self::ProvisioningFailed => "failed provisioning (allocation retained for retry)",
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Deleted => "deleted",
        }
    }
}

/// Server-side enforcement progress for a Gateway lifecycle mutation (move, suspend, resume, delete).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayEnforcement {
    Enforced,
    Pending,
}

impl GatewayEnforcement {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enforced => "enforced",
            Self::Pending => "pending",
        }
    }
}

/// Outcome of a `POST /v1/gateways` request, distinguishing a newly created allocation from
/// reusing an existing allocation (for example on idempotent replay or provisioning retry).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayCreateOutcome {
    Created,
    Reused,
}

impl GatewayCreateOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Reused => "reused",
        }
    }
}

/// Verified enrolled Endpoint reference receiving traffic for a Gateway.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GatewayEndpointRef {
    pub id: String,
    pub name: String,
    pub version: u64,
    #[serde(serialize_with = "serialize_endpoint_identity")]
    pub endpoint_identity: EndpointIdentity,
    pub comparison_fingerprint: String,
}

/// Verified persistent public ingress Gateway record returned by the management API.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ManagedGateway {
    pub id: String,
    pub name: String,
    pub version: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cell_edit_version: Option<u64>,
    pub state: GatewayState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enforcement: Option<GatewayEnforcement>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allocation_id: Option<String>,
    pub target_endpoint: GatewayEndpointRef,
    pub published_services: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suspended_at: Option<String>,
}

/// Verified result of creating (or idempotently reusing) a persistent public ingress Gateway.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CreateGatewayResult {
    pub request_id: String,
    pub outcome: GatewayCreateOutcome,
    pub gateway: ManagedGateway,
}

/// Explicitly selected enrolled Endpoint identity/version bound into a Gateway create request.
#[derive(Clone, Copy, Debug)]
pub struct GatewayCreateSpec<'a> {
    pub endpoint_id: &'a str,
    pub endpoint_expected_version: u64,
    pub endpoint_expected_identity: &'a EndpointIdentity,
    pub name: Option<&'a str>,
}

/// Whether an assignment uses the Gateway's provider hostname or a customer hostname/wildcard.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssignmentHostnameKind {
    Provider,
    Custom,
}

impl AssignmentHostnameKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Provider => "provider",
            Self::Custom => "custom",
        }
    }
}

/// Lifecycle state of one Gateway hostname assignment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssignmentLifecycle {
    Active,
    Withdrawn,
}

impl AssignmentLifecycle {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Withdrawn => "withdrawn",
        }
    }
}

/// Server-side enforcement progress for a Gateway hostname assignment mutation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssignmentEnforcement {
    Enforced,
    Pending,
}

impl AssignmentEnforcement {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enforced => "enforced",
            Self::Pending => "pending",
        }
    }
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

/// Verified hostname assignment record belonging to one Gateway.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GatewayAssignment {
    pub id: String,
    pub gateway_id: String,
    pub version: u64,
    pub service: String,
    #[serde(serialize_with = "serialize_hostname_pattern")]
    pub hostname: PublicHostnamePattern,
    pub hostname_kind: AssignmentHostnameKind,
    pub http_redirect: bool,
    pub lifecycle: AssignmentLifecycle,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enforcement: Option<AssignmentEnforcement>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub withdrawn_at: Option<String>,
}

/// Verified result of publishing one hostname assignment on a Gateway.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PublishAssignmentResult {
    pub request_id: String,
    pub assignment: GatewayAssignment,
}

/// Verified result of withdrawing one hostname assignment from a Gateway.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WithdrawAssignmentResult {
    pub request_id: String,
    pub enforcement: AssignmentEnforcement,
    pub assignment: GatewayAssignment,
}

/// Confirmed target and hostname tuple bound into a publish assignment request.
#[derive(Clone, Copy, Debug)]
pub struct PublishAssignmentSpec<'a> {
    pub gateway_id: &'a str,
    pub gateway_expected_version: u64,
    pub cell_edit_version: Option<u64>,
    pub target_endpoint_id: &'a str,
    pub target_endpoint_expected_version: u64,
    pub target_endpoint_expected_identity: &'a EndpointIdentity,
    pub service: &'a str,
    pub hostname: &'a PublicHostnamePattern,
    pub hostname_kind: AssignmentHostnameKind,
    pub http_redirect: bool,
}

/// Confirmed target and immutable assignment tuple bound into a withdraw assignment request.
#[derive(Clone, Copy, Debug)]
pub struct WithdrawAssignmentSpec<'a> {
    pub gateway_id: &'a str,
    pub gateway_expected_version: u64,
    pub cell_edit_version: Option<u64>,
    pub target_endpoint_id: &'a str,
    pub target_endpoint_expected_version: u64,
    pub target_endpoint_expected_identity: &'a EndpointIdentity,
    pub assignment_id: &'a str,
    pub assignment_expected_version: u64,
    pub hostname: &'a PublicHostnamePattern,
}

/// Confirmed old and new target Endpoint identities/versions bound into a Gateway move (`target`)
/// request while preserving the Gateway's stable public address.
#[derive(Clone, Copy, Debug)]
pub struct RetargetGatewaySpec<'a> {
    pub gateway_id: &'a str,
    pub gateway_expected_version: u64,
    pub cell_edit_version: Option<u64>,
    pub expected_public_address: Option<&'a str>,
    pub previous_endpoint_id: &'a str,
    pub previous_endpoint_expected_version: u64,
    pub previous_endpoint_expected_identity: &'a EndpointIdentity,
    pub target_endpoint_id: &'a str,
    pub target_endpoint_expected_version: u64,
    pub target_endpoint_expected_identity: &'a EndpointIdentity,
}

/// Verified result of moving a Gateway to a new target Endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RetargetGatewayResult {
    pub request_id: String,
    pub enforcement: GatewayEnforcement,
    pub gateway: ManagedGateway,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub inactive_assignments: Vec<String>,
}

/// Confirmed Gateway and target Endpoint tuple bound into a Gateway suspend request.
#[derive(Clone, Copy, Debug)]
pub struct SuspendGatewaySpec<'a> {
    pub gateway_id: &'a str,
    pub expected_version: u64,
    pub cell_edit_version: Option<u64>,
    pub target_endpoint_id: &'a str,
    pub target_endpoint_expected_version: u64,
    pub target_endpoint_expected_identity: &'a EndpointIdentity,
}

/// Verified result of suspending a Gateway.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SuspendGatewayResult {
    pub request_id: String,
    pub enforcement: GatewayEnforcement,
    pub gateway: ManagedGateway,
}

/// Confirmed Gateway and target Endpoint tuple bound into a Gateway resume request.
#[derive(Clone, Copy, Debug)]
pub struct ResumeGatewaySpec<'a> {
    pub gateway_id: &'a str,
    pub expected_version: u64,
    pub cell_edit_version: Option<u64>,
    pub target_endpoint_id: &'a str,
    pub target_endpoint_expected_version: u64,
    pub target_endpoint_expected_identity: &'a EndpointIdentity,
}

/// Verified result of resuming a suspended Gateway.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ResumeGatewayResult {
    pub request_id: String,
    pub enforcement: GatewayEnforcement,
    pub gateway: ManagedGateway,
}

/// Confirmed immutable Gateway ID, version, current display name, and target Endpoint tuple bound
/// into a Gateway delete request so reusing a display name on a replacement Gateway cannot
/// redirect an old request.
#[derive(Clone, Copy, Debug)]
pub struct DeleteGatewaySpec<'a> {
    pub gateway_id: &'a str,
    pub expected_version: u64,
    pub cell_edit_version: Option<u64>,
    pub expected_name: &'a str,
    pub target_endpoint_id: &'a str,
    pub target_endpoint_expected_version: u64,
    pub target_endpoint_expected_identity: &'a EndpointIdentity,
}

/// Verified result of deleting a Gateway.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DeleteGatewayResult {
    pub request_id: String,
    pub enforcement: GatewayEnforcement,
    pub gateway: ManagedGateway,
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

/// Errors from validating, parsing, or classifying Gateway management API calls.
///
/// Never embeds raw server response text or Serde diagnostics so secrets cannot leak.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GatewayApiError {
    InvalidGatewayId,
    InvalidAssignmentId,
    InvalidEndpointId,
    InvalidServiceName,
    InvalidHostname,
    InvalidExpectedVersion,
    InvalidName,
    InvalidRequestId,
    InvalidResponseJson,
    InvalidGatewayResponse(&'static str),
    Unauthorized {
        status: StatusCode,
    },
    AccessDenied,
    RecentVerificationRequired,
    NotFound,
    AssignmentNotFound,
    VersionConflict,
    NameConflict,
    HostnameConflict,
    ServiceNotOptedIn,
    StaleInventory,
    WildcardChildRefused {
        wildcard: String,
        assignment_id: String,
    },
    AssignmentReplaced {
        expected_id: String,
        actual_id: String,
    },
    AlreadyWithdrawn,
    SaveFailed,
    EndpointRetired,
    SameTargetEndpoint,
    PendingEnforcement,
    AlreadySuspended,
    AlreadyActive,
    AlreadyDeleted,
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

impl fmt::Display for GatewayApiError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidGatewayId => formatter.write_str(
                "invalid Gateway ID: must be a non-empty identifier using only ASCII letters, digits, `.`, `_`, or `-`, and must not be `.` or contain `..`",
            ),
            Self::InvalidAssignmentId => formatter.write_str(
                "invalid assignment ID: must be a non-empty identifier using only ASCII letters, digits, `.`, `_`, or `-`, and must not be `.` or contain `..`",
            ),
            Self::InvalidEndpointId => formatter.write_str(
                "invalid Endpoint ID: must be a non-empty identifier using only ASCII letters, digits, `.`, `_`, or `-`, and must not be `.` or contain `..`",
            ),
            Self::InvalidServiceName => formatter.write_str(
                "invalid Service name: must be 1 to 63 lowercase ASCII letters, digits, or interior hyphens",
            ),
            Self::InvalidHostname => formatter.write_str(
                "invalid hostname: must be a fully qualified public hostname or single-label wildcard (`*.parent.example`)",
            ),
            Self::InvalidExpectedVersion => {
                formatter.write_str("invalid expected version: must be a positive integer (>= 1)")
            }
            Self::InvalidName => formatter.write_str(
                "invalid Gateway name: must be 1 to 128 visible characters with no control characters",
            ),
            Self::InvalidRequestId => formatter.write_str(
                "invalid request ID: must be a non-empty identifier using only ASCII letters, digits, `.`, `_`, or `-`, and must not be `.` or contain `..`",
            ),
            Self::InvalidResponseJson => {
                formatter.write_str("invalid JSON response from management server")
            }
            Self::InvalidGatewayResponse(reason) => write!(
                formatter,
                "invalid Gateway response from management server: {reason}"
            ),
            Self::Unauthorized { status } => write!(
                formatter,
                "management session is unauthorized or revoked (HTTP {status}); run `runewarp cloud login` to sign in again"
            ),
            Self::AccessDenied => formatter.write_str(
                "access denied by management server (HTTP 403): this session does not have permission for this Gateway",
            ),
            Self::RecentVerificationRequired => formatter.write_str(
                "this action requires recent verification (expired proof); run `runewarp cloud login` and explicitly retry the command",
            ),
            Self::NotFound => formatter.write_str("Gateway target not found"),
            Self::AssignmentNotFound => {
                formatter.write_str("hostname assignment not found on the selected Gateway")
            }
            Self::VersionConflict => formatter.write_str(
                "Gateway, assignment, or Endpoint changed concurrently (stale expected version); re-read the resource and retry with its current version",
            ),
            Self::NameConflict => {
                formatter.write_str("Gateway name conflicts with an existing Gateway")
            }
            Self::HostnameConflict => formatter.write_str(
                "hostname is already assigned or conflicts with an existing assignment",
            ),
            Self::ServiceNotOptedIn => formatter.write_str(
                "Service is not opted in for managed hostnames on the target Endpoint; set `managed-hostnames = true` on that Service and reload",
            ),
            Self::StaleInventory => formatter.write_str(
                "target Endpoint Service inventory is stale or unknown; ensure the Endpoint hosting session is connected and reporting fresh inventory before publishing",
            ),
            Self::WildcardChildRefused {
                wildcard,
                assignment_id,
            } => write!(
                formatter,
                "cannot withdraw a child name covered by wildcard assignment `{wildcard}` (ID: `{assignment_id}`); withdraw the literal wildcard `{wildcard}` explicitly if you intend to remove it"
            ),
            Self::AssignmentReplaced {
                expected_id,
                actual_id,
            } => write!(
                formatter,
                "refusing to replay withdrawal against replacement assignment `{actual_id}` (retry is bound to original assignment ID `{expected_id}`)"
            ),
            Self::AlreadyWithdrawn => {
                formatter.write_str("hostname assignment is already withdrawn")
            }
            Self::SaveFailed => formatter.write_str(
                "failed to save Gateway change on the management server; no change was applied",
            ),
            Self::EndpointRetired => {
                formatter.write_str("cannot target a retired Endpoint")
            }
            Self::SameTargetEndpoint => {
                formatter.write_str("Gateway already targets the selected Endpoint")
            }
            Self::PendingEnforcement => formatter.write_str(
                "Gateway has pending enforcement from an earlier change; wait for enforcement to finish or inspect the Gateway before retrying explicitly",
            ),
            Self::AlreadySuspended => formatter.write_str("Gateway is already suspended"),
            Self::AlreadyActive => formatter.write_str("Gateway is already active"),
            Self::AlreadyDeleted => formatter.write_str("Gateway is already deleted"),
            Self::StaleResponse(reason) => write!(
                formatter,
                "stale or mismatched Gateway response from management server: {reason}"
            ),
            Self::RequestIdConflict => formatter.write_str(
                "request ID was already used for a different Gateway request; omit --request-id or supply a fresh request ID",
            ),
            Self::UncertainReply { request_id } => write!(
                formatter,
                "Gateway request received an uncertain reply and could not be verified (request ID: {request_id}); the server may have already applied the change"
            ),
            Self::Cancelled => formatter.write_str("Gateway operation cancelled"),
            Self::CancelledUncertain { request_id } => write!(
                formatter,
                "Gateway operation cancelled after request was dispatched (request ID: {request_id}); the server may have already applied the change"
            ),
            Self::ReflectedSecret => formatter.write_str(
                "management server response unexpectedly reflected the active bearer token",
            ),
        }
    }
}

impl std::error::Error for GatewayApiError {}

/// Validates an immutable Gateway identifier before interpolating it into `/v1/gateways/<id>`.
pub fn validate_gateway_id(id: &str) -> Result<&str, GatewayApiError> {
    if id.is_empty()
        || id.len() > MAX_GATEWAY_ID_LEN
        || id == "."
        || id.contains("..")
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(GatewayApiError::InvalidGatewayId);
    }
    Ok(id)
}

/// Validates an immutable assignment identifier before interpolating it into
/// `/v1/gateways/<gateway_id>/assignments/<id>`.
pub fn validate_assignment_id(id: &str) -> Result<&str, GatewayApiError> {
    if id.is_empty()
        || id.len() > MAX_ASSIGNMENT_ID_LEN
        || id == "."
        || id.contains("..")
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(GatewayApiError::InvalidAssignmentId);
    }
    Ok(id)
}

/// Validates a Service name using Core's Service name grammar (1..=63 lowercase ASCII letters,
/// digits, or interior hyphens).
pub fn validate_service_name(name: &str) -> Result<&str, GatewayApiError> {
    if !crate::endpoint::peer::valid_name(name) {
        return Err(GatewayApiError::InvalidServiceName);
    }
    Ok(name)
}

/// Encodes a `POST /v1/gateways/<id>/assignments` publish request body bound to the original
/// `request_id`, Gateway version, optional Cell edit version, and target Endpoint ID/version/identity.
pub(crate) fn encode_publish_assignment_request_body(
    request_id: &str,
    spec: &PublishAssignmentSpec<'_>,
) -> Result<SensitiveBytes, GatewayApiError> {
    let valid_request_id =
        validate_request_id(request_id).map_err(|_| GatewayApiError::InvalidRequestId)?;
    validate_gateway_id(spec.gateway_id)?;
    let gateway_expected_version = validate_expected_version(spec.gateway_expected_version)
        .map_err(|_| GatewayApiError::InvalidExpectedVersion)?;
    let cell_edit_version = match spec.cell_edit_version {
        Some(ver) => Some(
            validate_expected_version(ver).map_err(|_| GatewayApiError::InvalidExpectedVersion)?,
        ),
        None => None,
    };
    let target_endpoint_id = validate_endpoint_id(spec.target_endpoint_id)
        .map_err(|_| GatewayApiError::InvalidEndpointId)?;
    let target_endpoint_expected_version =
        validate_expected_version(spec.target_endpoint_expected_version)
            .map_err(|_| GatewayApiError::InvalidExpectedVersion)?;
    let service = validate_service_name(spec.service)?;

    #[derive(Serialize)]
    struct PublishAssignmentRequest<'a> {
        request_id: &'a str,
        service: &'a str,
        hostname: String,
        hostname_kind: AssignmentHostnameKind,
        http_redirect: bool,
        gateway_expected_version: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        cell_edit_version: Option<u64>,
        target_endpoint_id: &'a str,
        target_endpoint_expected_version: u64,
        target_endpoint_expected_identity: String,
    }

    let mut out = SensitiveBytes::empty();
    serde_json::to_writer(
        &mut out,
        &PublishAssignmentRequest {
            request_id: valid_request_id,
            service,
            hostname: spec.hostname.to_string(),
            hostname_kind: spec.hostname_kind,
            http_redirect: spec.http_redirect,
            gateway_expected_version,
            cell_edit_version,
            target_endpoint_id,
            target_endpoint_expected_version,
            target_endpoint_expected_identity: spec.target_endpoint_expected_identity.to_string(),
        },
    )
    .map_err(|_| GatewayApiError::InvalidResponseJson)?;
    Ok(out)
}

/// Encodes a `POST /v1/gateways/<id>/assignments/<assignment_id>/withdraw` request body bound to
/// the original `request_id`, immutable assignment ID/version, Gateway version, optional Cell edit
/// version, and target Endpoint ID/version/identity.
pub(crate) fn encode_withdraw_assignment_request_body(
    request_id: &str,
    spec: &WithdrawAssignmentSpec<'_>,
) -> Result<SensitiveBytes, GatewayApiError> {
    let valid_request_id =
        validate_request_id(request_id).map_err(|_| GatewayApiError::InvalidRequestId)?;
    validate_gateway_id(spec.gateway_id)?;
    validate_assignment_id(spec.assignment_id)?;
    let expected_version = validate_expected_version(spec.assignment_expected_version)
        .map_err(|_| GatewayApiError::InvalidExpectedVersion)?;
    let gateway_expected_version = validate_expected_version(spec.gateway_expected_version)
        .map_err(|_| GatewayApiError::InvalidExpectedVersion)?;
    let cell_edit_version = match spec.cell_edit_version {
        Some(ver) => Some(
            validate_expected_version(ver).map_err(|_| GatewayApiError::InvalidExpectedVersion)?,
        ),
        None => None,
    };
    let target_endpoint_id = validate_endpoint_id(spec.target_endpoint_id)
        .map_err(|_| GatewayApiError::InvalidEndpointId)?;
    let target_endpoint_expected_version =
        validate_expected_version(spec.target_endpoint_expected_version)
            .map_err(|_| GatewayApiError::InvalidExpectedVersion)?;

    #[derive(Serialize)]
    struct WithdrawAssignmentRequest<'a> {
        request_id: &'a str,
        expected_version: u64,
        hostname: String,
        gateway_expected_version: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        cell_edit_version: Option<u64>,
        target_endpoint_id: &'a str,
        target_endpoint_expected_version: u64,
        target_endpoint_expected_identity: String,
    }

    let mut out = SensitiveBytes::empty();
    serde_json::to_writer(
        &mut out,
        &WithdrawAssignmentRequest {
            request_id: valid_request_id,
            expected_version,
            hostname: spec.hostname.to_string(),
            gateway_expected_version,
            cell_edit_version,
            target_endpoint_id,
            target_endpoint_expected_version,
            target_endpoint_expected_identity: spec.target_endpoint_expected_identity.to_string(),
        },
    )
    .map_err(|_| GatewayApiError::InvalidResponseJson)?;
    Ok(out)
}

/// Encodes a `POST /v1/gateways` request body bound to the original request ID and the
/// explicitly selected enrolled Endpoint's ID, version, and full `rw1...` identity.
pub(crate) fn encode_create_gateway_request_body(
    request_id: &str,
    spec: &GatewayCreateSpec<'_>,
) -> Result<SensitiveBytes, GatewayApiError> {
    let valid_request_id =
        validate_request_id(request_id).map_err(|_| GatewayApiError::InvalidRequestId)?;
    let endpoint_id =
        validate_endpoint_id(spec.endpoint_id).map_err(|_| GatewayApiError::InvalidEndpointId)?;
    let endpoint_version = validate_expected_version(spec.endpoint_expected_version)
        .map_err(|_| GatewayApiError::InvalidExpectedVersion)?;
    let valid_name = match spec.name {
        Some(raw) => {
            Some(validate_installation_name(raw).map_err(|_| GatewayApiError::InvalidName)?)
        }
        None => None,
    };

    #[derive(Serialize)]
    struct CreateGatewayRequest<'a> {
        request_id: &'a str,
        endpoint_id: &'a str,
        endpoint_expected_version: u64,
        endpoint_expected_identity: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<&'a str>,
    }

    let mut out = SensitiveBytes::empty();
    serde_json::to_writer(
        &mut out,
        &CreateGatewayRequest {
            request_id: valid_request_id,
            endpoint_id,
            endpoint_expected_version: endpoint_version,
            endpoint_expected_identity: spec.endpoint_expected_identity.to_string(),
            name: valid_name.as_deref(),
        },
    )
    .map_err(|_| GatewayApiError::InvalidResponseJson)?;
    Ok(out)
}

/// Encodes a `PATCH /v1/gateways/<id>` rename request body with an expected version.
pub(crate) fn encode_rename_gateway_request_body(
    name: &str,
    expected_version: u64,
) -> Result<SensitiveBytes, GatewayApiError> {
    let valid_name = validate_installation_name(name).map_err(|_| GatewayApiError::InvalidName)?;
    let version = validate_expected_version(expected_version)
        .map_err(|_| GatewayApiError::InvalidExpectedVersion)?;

    #[derive(Serialize)]
    struct RenameGatewayRequest<'a> {
        name: &'a str,
        expected_version: u64,
    }

    let mut out = SensitiveBytes::empty();
    serde_json::to_writer(
        &mut out,
        &RenameGatewayRequest {
            name: &valid_name,
            expected_version: version,
        },
    )
    .map_err(|_| GatewayApiError::InvalidResponseJson)?;
    Ok(out)
}

/// Encodes a `POST /v1/gateways/<id>/target` request body bound to the original `request_id`,
/// Gateway version, optional Cell edit version, and both previous and new target Endpoint
/// IDs/versions/identities.
pub(crate) fn encode_retarget_gateway_request_body(
    request_id: &str,
    spec: &RetargetGatewaySpec<'_>,
) -> Result<SensitiveBytes, GatewayApiError> {
    let valid_request_id =
        validate_request_id(request_id).map_err(|_| GatewayApiError::InvalidRequestId)?;
    validate_gateway_id(spec.gateway_id)?;
    let gateway_expected_version = validate_expected_version(spec.gateway_expected_version)
        .map_err(|_| GatewayApiError::InvalidExpectedVersion)?;
    let cell_edit_version = match spec.cell_edit_version {
        Some(ver) => Some(
            validate_expected_version(ver).map_err(|_| GatewayApiError::InvalidExpectedVersion)?,
        ),
        None => None,
    };
    let previous_endpoint_id = validate_endpoint_id(spec.previous_endpoint_id)
        .map_err(|_| GatewayApiError::InvalidEndpointId)?;
    let previous_endpoint_expected_version =
        validate_expected_version(spec.previous_endpoint_expected_version)
            .map_err(|_| GatewayApiError::InvalidExpectedVersion)?;
    let target_endpoint_id = validate_endpoint_id(spec.target_endpoint_id)
        .map_err(|_| GatewayApiError::InvalidEndpointId)?;
    let target_endpoint_expected_version =
        validate_expected_version(spec.target_endpoint_expected_version)
            .map_err(|_| GatewayApiError::InvalidExpectedVersion)?;

    #[derive(Serialize)]
    struct RetargetGatewayRequest<'a> {
        request_id: &'a str,
        gateway_expected_version: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        cell_edit_version: Option<u64>,
        previous_endpoint_id: &'a str,
        previous_endpoint_expected_version: u64,
        previous_endpoint_expected_identity: String,
        target_endpoint_id: &'a str,
        target_endpoint_expected_version: u64,
        target_endpoint_expected_identity: String,
    }

    let mut out = SensitiveBytes::empty();
    serde_json::to_writer(
        &mut out,
        &RetargetGatewayRequest {
            request_id: valid_request_id,
            gateway_expected_version,
            cell_edit_version,
            previous_endpoint_id,
            previous_endpoint_expected_version,
            previous_endpoint_expected_identity: spec
                .previous_endpoint_expected_identity
                .to_string(),
            target_endpoint_id,
            target_endpoint_expected_version,
            target_endpoint_expected_identity: spec.target_endpoint_expected_identity.to_string(),
        },
    )
    .map_err(|_| GatewayApiError::InvalidResponseJson)?;
    Ok(out)
}

/// Encodes a `POST /v1/gateways/<id>/suspend` request body bound to `request_id`, expected Gateway
/// version, optional Cell edit version, and target Endpoint ID/version/identity.
pub(crate) fn encode_suspend_gateway_request_body(
    request_id: &str,
    spec: &SuspendGatewaySpec<'_>,
) -> Result<SensitiveBytes, GatewayApiError> {
    let valid_request_id =
        validate_request_id(request_id).map_err(|_| GatewayApiError::InvalidRequestId)?;
    validate_gateway_id(spec.gateway_id)?;
    let expected_version = validate_expected_version(spec.expected_version)
        .map_err(|_| GatewayApiError::InvalidExpectedVersion)?;
    let cell_edit_version = match spec.cell_edit_version {
        Some(ver) => Some(
            validate_expected_version(ver).map_err(|_| GatewayApiError::InvalidExpectedVersion)?,
        ),
        None => None,
    };
    let target_endpoint_id = validate_endpoint_id(spec.target_endpoint_id)
        .map_err(|_| GatewayApiError::InvalidEndpointId)?;
    let target_endpoint_expected_version =
        validate_expected_version(spec.target_endpoint_expected_version)
            .map_err(|_| GatewayApiError::InvalidExpectedVersion)?;

    #[derive(Serialize)]
    struct SuspendGatewayRequest<'a> {
        request_id: &'a str,
        expected_version: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        cell_edit_version: Option<u64>,
        target_endpoint_id: &'a str,
        target_endpoint_expected_version: u64,
        target_endpoint_expected_identity: String,
    }

    let mut out = SensitiveBytes::empty();
    serde_json::to_writer(
        &mut out,
        &SuspendGatewayRequest {
            request_id: valid_request_id,
            expected_version,
            cell_edit_version,
            target_endpoint_id,
            target_endpoint_expected_version,
            target_endpoint_expected_identity: spec.target_endpoint_expected_identity.to_string(),
        },
    )
    .map_err(|_| GatewayApiError::InvalidResponseJson)?;
    Ok(out)
}

/// Encodes a `POST /v1/gateways/<id>/resume` request body bound to `request_id`, expected Gateway
/// version, optional Cell edit version, and target Endpoint ID/version/identity.
pub(crate) fn encode_resume_gateway_request_body(
    request_id: &str,
    spec: &ResumeGatewaySpec<'_>,
) -> Result<SensitiveBytes, GatewayApiError> {
    let valid_request_id =
        validate_request_id(request_id).map_err(|_| GatewayApiError::InvalidRequestId)?;
    validate_gateway_id(spec.gateway_id)?;
    let expected_version = validate_expected_version(spec.expected_version)
        .map_err(|_| GatewayApiError::InvalidExpectedVersion)?;
    let cell_edit_version = match spec.cell_edit_version {
        Some(ver) => Some(
            validate_expected_version(ver).map_err(|_| GatewayApiError::InvalidExpectedVersion)?,
        ),
        None => None,
    };
    let target_endpoint_id = validate_endpoint_id(spec.target_endpoint_id)
        .map_err(|_| GatewayApiError::InvalidEndpointId)?;
    let target_endpoint_expected_version =
        validate_expected_version(spec.target_endpoint_expected_version)
            .map_err(|_| GatewayApiError::InvalidExpectedVersion)?;

    #[derive(Serialize)]
    struct ResumeGatewayRequest<'a> {
        request_id: &'a str,
        expected_version: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        cell_edit_version: Option<u64>,
        target_endpoint_id: &'a str,
        target_endpoint_expected_version: u64,
        target_endpoint_expected_identity: String,
    }

    let mut out = SensitiveBytes::empty();
    serde_json::to_writer(
        &mut out,
        &ResumeGatewayRequest {
            request_id: valid_request_id,
            expected_version,
            cell_edit_version,
            target_endpoint_id,
            target_endpoint_expected_version,
            target_endpoint_expected_identity: spec.target_endpoint_expected_identity.to_string(),
        },
    )
    .map_err(|_| GatewayApiError::InvalidResponseJson)?;
    Ok(out)
}

/// Encodes a `POST /v1/gateways/<id>/delete` request body bound to `request_id`, immutable Gateway
/// ID, expected version, optional Cell edit version, exact current display name, and target
/// Endpoint ID/version/identity.
pub(crate) fn encode_delete_gateway_request_body(
    request_id: &str,
    spec: &DeleteGatewaySpec<'_>,
) -> Result<SensitiveBytes, GatewayApiError> {
    let valid_request_id =
        validate_request_id(request_id).map_err(|_| GatewayApiError::InvalidRequestId)?;
    validate_gateway_id(spec.gateway_id)?;
    let expected_version = validate_expected_version(spec.expected_version)
        .map_err(|_| GatewayApiError::InvalidExpectedVersion)?;
    let cell_edit_version = match spec.cell_edit_version {
        Some(ver) => Some(
            validate_expected_version(ver).map_err(|_| GatewayApiError::InvalidExpectedVersion)?,
        ),
        None => None,
    };
    let valid_name =
        validate_installation_name(spec.expected_name).map_err(|_| GatewayApiError::InvalidName)?;
    let target_endpoint_id = validate_endpoint_id(spec.target_endpoint_id)
        .map_err(|_| GatewayApiError::InvalidEndpointId)?;
    let target_endpoint_expected_version =
        validate_expected_version(spec.target_endpoint_expected_version)
            .map_err(|_| GatewayApiError::InvalidExpectedVersion)?;

    #[derive(Serialize)]
    struct DeleteGatewayRequest<'a> {
        request_id: &'a str,
        expected_version: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        cell_edit_version: Option<u64>,
        expected_name: &'a str,
        target_endpoint_id: &'a str,
        target_endpoint_expected_version: u64,
        target_endpoint_expected_identity: String,
    }

    let mut out = SensitiveBytes::empty();
    serde_json::to_writer(
        &mut out,
        &DeleteGatewayRequest {
            request_id: valid_request_id,
            expected_version,
            cell_edit_version,
            expected_name: &valid_name,
            target_endpoint_id,
            target_endpoint_expected_version,
            target_endpoint_expected_identity: spec.target_endpoint_expected_identity.to_string(),
        },
    )
    .map_err(|_| GatewayApiError::InvalidResponseJson)?;
    Ok(out)
}

fn check_not_reflected(
    value: Option<&str>,
    active_token: Option<&AccessToken>,
) -> Result<(), GatewayApiError> {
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
        return Err(GatewayApiError::ReflectedSecret);
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawGatewaysListEnvelope {
    Wrapped { gateways: Vec<RawManagedGateway> },
    List(Vec<RawManagedGateway>),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawGatewayEnvelope {
    Wrapped {
        gateway: RawManagedGateway,
        #[serde(default)]
        outcome: Option<String>,
        #[serde(default)]
        already_exists: Option<bool>,
        #[serde(default)]
        request_id: Option<String>,
        #[serde(default)]
        enforcement: Option<String>,
        #[serde(default)]
        inactive_assignments: Option<Vec<String>>,
    },
    Flat(RawManagedGateway),
}

#[derive(Deserialize)]
struct RawGatewayEndpointRef {
    #[serde(alias = "endpoint_id", alias = "installation_id")]
    id: String,
    #[serde(alias = "installation_name")]
    name: String,
    version: u64,
    endpoint_identity: String,
}

#[derive(Deserialize)]
struct RawManagedGateway {
    #[serde(alias = "gateway_id")]
    id: String,
    #[serde(alias = "display_name")]
    name: String,
    version: u64,
    #[serde(default)]
    cell_edit_version: Option<u64>,
    #[serde(alias = "status", alias = "lifecycle")]
    state: String,
    #[serde(default)]
    enforcement: Option<String>,
    #[serde(default, alias = "address", alias = "stable_address")]
    public_address: Option<String>,
    #[serde(default, alias = "reservation_id")]
    allocation_id: Option<String>,
    #[serde(alias = "endpoint", alias = "target")]
    target_endpoint: RawGatewayEndpointRef,
    #[serde(default)]
    published_services: Vec<String>,
    #[serde(
        default,
        alias = "detail",
        alias = "failure_reason",
        alias = "suspension_reason"
    )]
    status_detail: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
    #[serde(default)]
    suspended_at: Option<String>,
    #[serde(default)]
    outcome: Option<String>,
    #[serde(default)]
    already_exists: Option<bool>,
    #[serde(default)]
    request_id: Option<String>,
    #[serde(default)]
    inactive_assignments: Option<Vec<String>>,
}

fn parse_gateway_state(raw: &str) -> Result<GatewayState, GatewayApiError> {
    match raw.trim() {
        "provisioning" => Ok(GatewayState::Provisioning),
        "provisioning_failed" | "failed_provisioning" | "failed" => {
            Ok(GatewayState::ProvisioningFailed)
        }
        "active" => Ok(GatewayState::Active),
        "suspended" => Ok(GatewayState::Suspended),
        "deleted" => Ok(GatewayState::Deleted),
        _ => Err(GatewayApiError::InvalidGatewayResponse(
            "unknown Gateway state",
        )),
    }
}

fn parse_gateway_enforcement(
    raw: Option<&str>,
) -> Result<Option<GatewayEnforcement>, GatewayApiError> {
    match raw.map(str::trim) {
        None => Ok(None),
        Some("enforced") | Some("confirmed") => Ok(Some(GatewayEnforcement::Enforced)),
        Some("pending") => Ok(Some(GatewayEnforcement::Pending)),
        Some(_) => Err(GatewayApiError::InvalidGatewayResponse(
            "unknown Gateway enforcement state",
        )),
    }
}

fn validate_raw_endpoint_ref(
    raw: RawGatewayEndpointRef,
    active_token: Option<&AccessToken>,
) -> Result<GatewayEndpointRef, GatewayApiError> {
    for candidate in [
        Some(raw.id.as_str()),
        Some(raw.name.as_str()),
        Some(raw.endpoint_identity.as_str()),
    ] {
        check_not_reflected(candidate, active_token)?;
    }

    let id = validate_endpoint_id(raw.id.trim())
        .map_err(|_| GatewayApiError::InvalidGatewayResponse("invalid target Endpoint ID"))?
        .to_owned();
    let name = validate_installation_name(&raw.name)
        .map_err(|_| GatewayApiError::InvalidGatewayResponse("invalid target Endpoint name"))?;
    let version = validate_expected_version(raw.version)
        .map_err(|_| GatewayApiError::InvalidGatewayResponse("invalid target Endpoint version"))?;
    let endpoint_identity: EndpointIdentity =
        raw.endpoint_identity.trim().parse().map_err(|_| {
            GatewayApiError::InvalidGatewayResponse("invalid target Endpoint identity")
        })?;

    for sanitized in [Some(id.as_str()), Some(name.as_str())] {
        check_not_reflected(sanitized, active_token)?;
    }

    let comparison_fingerprint = endpoint_identity.comparison_fingerprint();
    Ok(GatewayEndpointRef {
        id,
        name,
        version,
        endpoint_identity,
        comparison_fingerprint,
    })
}

fn validate_raw_gateway(
    raw: RawManagedGateway,
    active_token: Option<&AccessToken>,
) -> Result<ManagedGateway, GatewayApiError> {
    for candidate in [
        Some(raw.id.as_str()),
        Some(raw.name.as_str()),
        Some(raw.state.as_str()),
        raw.enforcement.as_deref(),
        raw.public_address.as_deref(),
        raw.allocation_id.as_deref(),
        raw.status_detail.as_deref(),
        raw.created_at.as_deref(),
        raw.updated_at.as_deref(),
        raw.suspended_at.as_deref(),
        raw.outcome.as_deref(),
        raw.request_id.as_deref(),
    ] {
        check_not_reflected(candidate, active_token)?;
    }
    for svc in &raw.published_services {
        check_not_reflected(Some(svc.as_str()), active_token)?;
    }

    let id = validate_gateway_id(raw.id.trim())
        .map_err(|_| GatewayApiError::InvalidGatewayResponse("invalid Gateway ID"))?
        .to_owned();
    let name = validate_installation_name(&raw.name)
        .map_err(|_| GatewayApiError::InvalidGatewayResponse("invalid Gateway name"))?;
    let version = validate_expected_version(raw.version)
        .map_err(|_| GatewayApiError::InvalidGatewayResponse("invalid Gateway version"))?;
    let cell_edit_version = match raw.cell_edit_version {
        Some(ver) => Some(validate_expected_version(ver).map_err(|_| {
            GatewayApiError::InvalidGatewayResponse("invalid Gateway cell_edit_version")
        })?),
        None => None,
    };
    let state = parse_gateway_state(&raw.state)?;
    let enforcement = parse_gateway_enforcement(raw.enforcement.as_deref())?;
    let target_endpoint = validate_raw_endpoint_ref(raw.target_endpoint, active_token)?;

    let public_address = raw
        .public_address
        .as_deref()
        .and_then(sanitize_display_text);
    let allocation_id = raw.allocation_id.as_deref().and_then(sanitize_display_text);
    let status_detail = raw.status_detail.as_deref().and_then(sanitize_display_text);
    let created_at = raw.created_at.as_deref().and_then(sanitize_display_text);
    let updated_at = raw.updated_at.as_deref().and_then(sanitize_display_text);
    let suspended_at = raw.suspended_at.as_deref().and_then(sanitize_display_text);

    let mut published_services = Vec::with_capacity(raw.published_services.len());
    for svc in raw.published_services {
        if let Some(clean) = sanitize_display_text(&svc) {
            check_not_reflected(Some(clean.as_str()), active_token)?;
            published_services.push(clean);
        }
    }

    for sanitized in [
        Some(id.as_str()),
        Some(name.as_str()),
        public_address.as_deref(),
        allocation_id.as_deref(),
        status_detail.as_deref(),
        created_at.as_deref(),
        updated_at.as_deref(),
        suspended_at.as_deref(),
    ] {
        check_not_reflected(sanitized, active_token)?;
    }

    Ok(ManagedGateway {
        id,
        name,
        version,
        cell_edit_version,
        state,
        enforcement,
        public_address,
        allocation_id,
        target_endpoint,
        published_services,
        status_detail,
        created_at,
        updated_at,
        suspended_at,
    })
}

/// Parses and validates a `GET /v1/gateways` JSON response, rejecting reflected bearer tokens.
pub fn parse_gateways_list_response_checked(
    body: &[u8],
    active_token: Option<&AccessToken>,
) -> Result<Vec<ManagedGateway>, GatewayApiError> {
    let envelope: RawGatewaysListEnvelope =
        serde_json::from_slice(body).map_err(|_| GatewayApiError::InvalidResponseJson)?;
    let raw_list = match envelope {
        RawGatewaysListEnvelope::Wrapped { gateways } | RawGatewaysListEnvelope::List(gateways) => {
            gateways
        }
    };

    let mut gateways = Vec::with_capacity(raw_list.len());
    for raw in raw_list {
        gateways.push(validate_raw_gateway(raw, active_token)?);
    }
    Ok(gateways)
}

/// Parses and validates a single Gateway JSON response (`GET /v1/gateways/<id>` or
/// `PATCH /v1/gateways/<id>`), optionally verifying that the returned immutable ID matches
/// `expected_id`.
pub fn parse_gateway_response_checked(
    body: &[u8],
    expected_id: Option<&str>,
    active_token: Option<&AccessToken>,
) -> Result<ManagedGateway, GatewayApiError> {
    let envelope: RawGatewayEnvelope =
        serde_json::from_slice(body).map_err(|_| GatewayApiError::InvalidResponseJson)?;
    let raw = match envelope {
        RawGatewayEnvelope::Wrapped {
            gateway,
            outcome,
            request_id,
            ..
        } => {
            check_not_reflected(outcome.as_deref(), active_token)?;
            check_not_reflected(request_id.as_deref(), active_token)?;
            gateway
        }
        RawGatewayEnvelope::Flat(gateway) => gateway,
    };
    let gateway = validate_raw_gateway(raw, active_token)?;
    if let Some(expected) = expected_id
        && gateway.id != expected
    {
        return Err(GatewayApiError::InvalidGatewayResponse(
            "returned Gateway ID does not match requested ID",
        ));
    }
    Ok(gateway)
}

fn parse_create_outcome(
    outcome: Option<&str>,
    already_exists: Option<bool>,
) -> Result<GatewayCreateOutcome, GatewayApiError> {
    if let Some(raw) = outcome {
        return match raw.trim() {
            "created" => Ok(GatewayCreateOutcome::Created),
            "reused" | "unchanged" | "existing" | "already_exists" | "retried" => {
                Ok(GatewayCreateOutcome::Reused)
            }
            _ => Err(GatewayApiError::InvalidGatewayResponse(
                "unknown Gateway create outcome",
            )),
        };
    }
    if already_exists == Some(true) {
        return Ok(GatewayCreateOutcome::Reused);
    }
    Ok(GatewayCreateOutcome::Created)
}

/// Parses and validates a `POST /v1/gateways` response (`200 OK`, `201 Created`, or
/// `202 Accepted`).
///
/// Verifies that the returned Gateway targets the explicitly selected enrolled Endpoint ID and
/// full `rw1...` identity, that any echoed `request_id` matches the original request identity,
/// and that creating a target publishes no Service.
pub fn parse_create_gateway_response_checked(
    body: &[u8],
    request_id: &str,
    spec: &GatewayCreateSpec<'_>,
    active_token: Option<&AccessToken>,
) -> Result<CreateGatewayResult, GatewayApiError> {
    let envelope: RawGatewayEnvelope =
        serde_json::from_slice(body).map_err(|_| GatewayApiError::InvalidResponseJson)?;
    let (raw, env_outcome, env_already_exists, env_request_id) = match envelope {
        RawGatewayEnvelope::Wrapped {
            gateway,
            outcome,
            already_exists,
            request_id: resp_req_id,
            ..
        } => {
            check_not_reflected(outcome.as_deref(), active_token)?;
            check_not_reflected(resp_req_id.as_deref(), active_token)?;
            (gateway, outcome, already_exists, resp_req_id)
        }
        RawGatewayEnvelope::Flat(gateway) => (gateway, None, None, None),
    };

    let outcome_raw = env_outcome.or_else(|| raw.outcome.clone());
    let already_exists = env_already_exists.or(raw.already_exists);
    let resp_req_id = env_request_id.or_else(|| raw.request_id.clone());
    if let Some(ref echoed_id) = resp_req_id
        && echoed_id.trim() != request_id
    {
        return Err(GatewayApiError::InvalidGatewayResponse(
            "returned request ID does not match original request identity",
        ));
    }

    let gateway = validate_raw_gateway(raw, active_token)?;
    if gateway.target_endpoint.id != spec.endpoint_id
        || &gateway.target_endpoint.endpoint_identity != spec.endpoint_expected_identity
    {
        return Err(GatewayApiError::InvalidGatewayResponse(
            "returned Gateway target Endpoint does not match explicitly selected Endpoint",
        ));
    }
    if !gateway.published_services.is_empty() {
        return Err(GatewayApiError::InvalidGatewayResponse(
            "creating a Gateway must publish no Service",
        ));
    }

    let outcome = parse_create_outcome(outcome_raw.as_deref(), already_exists)?;
    Ok(CreateGatewayResult {
        request_id: request_id.to_owned(),
        outcome,
        gateway,
    })
}

fn resolve_gateway_lifecycle_enforcement(
    status: StatusCode,
    gateway: &mut ManagedGateway,
    env_enforcement: Option<&str>,
    action: &str,
) -> Result<GatewayEnforcement, GatewayApiError> {
    if gateway.enforcement.is_none()
        && let Some(enf) = parse_gateway_enforcement(env_enforcement)?
    {
        gateway.enforcement = Some(enf);
    }
    if status == StatusCode::ACCEPTED {
        if gateway.enforcement == Some(GatewayEnforcement::Enforced) {
            return Err(GatewayApiError::InvalidGatewayResponse(match action {
                "retarget" => "202 Accepted retarget response cannot report enforced status",
                "suspend" => "202 Accepted suspend response cannot report enforced status",
                "resume" => "202 Accepted resume response cannot report enforced status",
                _ => "202 Accepted delete response cannot report enforced status",
            }));
        }
        gateway.enforcement = Some(GatewayEnforcement::Pending);
        Ok(GatewayEnforcement::Pending)
    } else {
        match gateway.enforcement {
            Some(enf) => Ok(enf),
            None => {
                gateway.enforcement = Some(GatewayEnforcement::Enforced);
                Ok(GatewayEnforcement::Enforced)
            }
        }
    }
}

/// Parses and validates a `POST /v1/gateways/<id>/target` response (`200 OK` or `202 Accepted`),
/// verifying the immutable Gateway ID, non-regressing version, preserved stable public address,
/// target Endpoint identity, echoed `request_id`, and pending vs enforced status.
pub fn parse_retarget_gateway_response_checked(
    body: &[u8],
    status: StatusCode,
    request_id: &str,
    spec: &RetargetGatewaySpec<'_>,
    active_token: Option<&AccessToken>,
) -> Result<RetargetGatewayResult, GatewayApiError> {
    let envelope: RawGatewayEnvelope =
        serde_json::from_slice(body).map_err(|_| GatewayApiError::InvalidResponseJson)?;
    let (raw, env_req_id, env_enforcement, env_inactive) = match envelope {
        RawGatewayEnvelope::Wrapped {
            gateway,
            request_id: resp_req_id,
            enforcement,
            inactive_assignments,
            ..
        } => {
            check_not_reflected(resp_req_id.as_deref(), active_token)?;
            check_not_reflected(enforcement.as_deref(), active_token)?;
            if let Some(ref items) = inactive_assignments {
                for item in items {
                    check_not_reflected(Some(item.as_str()), active_token)?;
                }
            }
            (gateway, resp_req_id, enforcement, inactive_assignments)
        }
        RawGatewayEnvelope::Flat(gateway) => (gateway, None, None, None),
    };

    let echoed_req = env_req_id.or_else(|| raw.request_id.clone());
    if let Some(ref echoed_id) = echoed_req
        && echoed_id.trim() != request_id
    {
        return Err(GatewayApiError::StaleResponse(
            "returned request ID does not match original request identity",
        ));
    }

    let raw_inactive = env_inactive.or_else(|| raw.inactive_assignments.clone());
    let mut inactive_assignments = Vec::new();
    if let Some(items) = raw_inactive {
        for item in items {
            check_not_reflected(Some(item.as_str()), active_token)?;
            if let Some(clean) = sanitize_display_text(&item) {
                check_not_reflected(Some(clean.as_str()), active_token)?;
                inactive_assignments.push(clean);
            }
        }
    }

    let mut gateway = validate_raw_gateway(raw, active_token)?;
    if gateway.id != spec.gateway_id {
        return Err(GatewayApiError::StaleResponse(
            "returned Gateway ID does not match requested Gateway",
        ));
    }
    if gateway.version < spec.gateway_expected_version {
        return Err(GatewayApiError::StaleResponse(
            "returned Gateway version is older than expected_version",
        ));
    }
    if let Some(expected_addr) = spec.expected_public_address
        && gateway.public_address.as_deref() != Some(expected_addr)
    {
        return Err(GatewayApiError::InvalidGatewayResponse(
            "retarget response changed Gateway stable public address",
        ));
    }
    let enforcement = resolve_gateway_lifecycle_enforcement(
        status,
        &mut gateway,
        env_enforcement.as_deref(),
        "retarget",
    )?;
    let matches_target = gateway.target_endpoint.id == spec.target_endpoint_id
        && &gateway.target_endpoint.endpoint_identity == spec.target_endpoint_expected_identity;
    let matches_previous = gateway.target_endpoint.id == spec.previous_endpoint_id
        && &gateway.target_endpoint.endpoint_identity == spec.previous_endpoint_expected_identity;
    let valid_endpoint = match enforcement {
        GatewayEnforcement::Enforced => matches_target,
        GatewayEnforcement::Pending => matches_target || matches_previous,
    };
    if !valid_endpoint {
        return Err(GatewayApiError::StaleResponse(
            "returned Gateway target Endpoint does not match confirmed target Endpoint",
        ));
    }

    Ok(RetargetGatewayResult {
        request_id: request_id.to_owned(),
        enforcement,
        gateway,
        inactive_assignments,
    })
}

/// Parses and validates a `POST /v1/gateways/<id>/suspend` response (`200 OK` or `202 Accepted`).
pub fn parse_suspend_gateway_response_checked(
    body: &[u8],
    status: StatusCode,
    request_id: &str,
    spec: &SuspendGatewaySpec<'_>,
    active_token: Option<&AccessToken>,
) -> Result<SuspendGatewayResult, GatewayApiError> {
    let envelope: RawGatewayEnvelope =
        serde_json::from_slice(body).map_err(|_| GatewayApiError::InvalidResponseJson)?;
    let (raw, env_req_id, env_enforcement) = match envelope {
        RawGatewayEnvelope::Wrapped {
            gateway,
            request_id: resp_req_id,
            enforcement,
            ..
        } => {
            check_not_reflected(resp_req_id.as_deref(), active_token)?;
            check_not_reflected(enforcement.as_deref(), active_token)?;
            (gateway, resp_req_id, enforcement)
        }
        RawGatewayEnvelope::Flat(gateway) => (gateway, None, None),
    };

    let echoed_req = env_req_id.or_else(|| raw.request_id.clone());
    if let Some(ref echoed_id) = echoed_req
        && echoed_id.trim() != request_id
    {
        return Err(GatewayApiError::StaleResponse(
            "returned request ID does not match original request identity",
        ));
    }

    let mut gateway = validate_raw_gateway(raw, active_token)?;
    if gateway.id != spec.gateway_id {
        return Err(GatewayApiError::StaleResponse(
            "returned Gateway ID does not match requested Gateway",
        ));
    }
    if gateway.version < spec.expected_version {
        return Err(GatewayApiError::StaleResponse(
            "returned Gateway version is older than expected_version",
        ));
    }
    if gateway.state != GatewayState::Suspended {
        return Err(GatewayApiError::InvalidGatewayResponse(
            "suspend response did not report suspended Gateway state",
        ));
    }
    let enforcement = resolve_gateway_lifecycle_enforcement(
        status,
        &mut gateway,
        env_enforcement.as_deref(),
        "suspend",
    )?;

    Ok(SuspendGatewayResult {
        request_id: request_id.to_owned(),
        enforcement,
        gateway,
    })
}

/// Parses and validates a `POST /v1/gateways/<id>/resume` response (`200 OK` or `202 Accepted`).
pub fn parse_resume_gateway_response_checked(
    body: &[u8],
    status: StatusCode,
    request_id: &str,
    spec: &ResumeGatewaySpec<'_>,
    active_token: Option<&AccessToken>,
) -> Result<ResumeGatewayResult, GatewayApiError> {
    let envelope: RawGatewayEnvelope =
        serde_json::from_slice(body).map_err(|_| GatewayApiError::InvalidResponseJson)?;
    let (raw, env_req_id, env_enforcement) = match envelope {
        RawGatewayEnvelope::Wrapped {
            gateway,
            request_id: resp_req_id,
            enforcement,
            ..
        } => {
            check_not_reflected(resp_req_id.as_deref(), active_token)?;
            check_not_reflected(enforcement.as_deref(), active_token)?;
            (gateway, resp_req_id, enforcement)
        }
        RawGatewayEnvelope::Flat(gateway) => (gateway, None, None),
    };

    let echoed_req = env_req_id.or_else(|| raw.request_id.clone());
    if let Some(ref echoed_id) = echoed_req
        && echoed_id.trim() != request_id
    {
        return Err(GatewayApiError::StaleResponse(
            "returned request ID does not match original request identity",
        ));
    }

    let mut gateway = validate_raw_gateway(raw, active_token)?;
    if gateway.id != spec.gateway_id {
        return Err(GatewayApiError::StaleResponse(
            "returned Gateway ID does not match requested Gateway",
        ));
    }
    if gateway.version < spec.expected_version {
        return Err(GatewayApiError::StaleResponse(
            "returned Gateway version is older than expected_version",
        ));
    }
    let enforcement = resolve_gateway_lifecycle_enforcement(
        status,
        &mut gateway,
        env_enforcement.as_deref(),
        "resume",
    )?;
    let valid_state = match enforcement {
        GatewayEnforcement::Enforced => gateway.state == GatewayState::Active,
        GatewayEnforcement::Pending => {
            matches!(
                gateway.state,
                GatewayState::Active | GatewayState::Suspended
            )
        }
    };
    if !valid_state {
        return Err(GatewayApiError::InvalidGatewayResponse(
            "resume response did not report active or pending-resume Gateway state",
        ));
    }

    Ok(ResumeGatewayResult {
        request_id: request_id.to_owned(),
        enforcement,
        gateway,
    })
}

/// Parses and validates a `POST /v1/gateways/<id>/delete` response (`200 OK` or `202 Accepted`),
/// verifying the immutable Gateway ID, non-regressing version, confirmed display name, deleted
/// state, and pending vs enforced status.
pub fn parse_delete_gateway_response_checked(
    body: &[u8],
    status: StatusCode,
    request_id: &str,
    spec: &DeleteGatewaySpec<'_>,
    active_token: Option<&AccessToken>,
) -> Result<DeleteGatewayResult, GatewayApiError> {
    let envelope: RawGatewayEnvelope =
        serde_json::from_slice(body).map_err(|_| GatewayApiError::InvalidResponseJson)?;
    let (raw, env_req_id, env_enforcement) = match envelope {
        RawGatewayEnvelope::Wrapped {
            gateway,
            request_id: resp_req_id,
            enforcement,
            ..
        } => {
            check_not_reflected(resp_req_id.as_deref(), active_token)?;
            check_not_reflected(enforcement.as_deref(), active_token)?;
            (gateway, resp_req_id, enforcement)
        }
        RawGatewayEnvelope::Flat(gateway) => (gateway, None, None),
    };

    let echoed_req = env_req_id.or_else(|| raw.request_id.clone());
    if let Some(ref echoed_id) = echoed_req
        && echoed_id.trim() != request_id
    {
        return Err(GatewayApiError::StaleResponse(
            "returned request ID does not match original request identity",
        ));
    }

    let mut gateway = validate_raw_gateway(raw, active_token)?;
    if gateway.id != spec.gateway_id {
        return Err(GatewayApiError::StaleResponse(
            "returned Gateway ID does not match requested Gateway",
        ));
    }
    if gateway.version < spec.expected_version {
        return Err(GatewayApiError::StaleResponse(
            "returned Gateway version is older than expected_version",
        ));
    }
    if gateway.name != spec.expected_name {
        return Err(GatewayApiError::StaleResponse(
            "returned Gateway display name does not match confirmed display name",
        ));
    }
    if gateway.state != GatewayState::Deleted {
        return Err(GatewayApiError::InvalidGatewayResponse(
            "delete response did not report deleted Gateway state",
        ));
    }
    let enforcement = resolve_gateway_lifecycle_enforcement(
        status,
        &mut gateway,
        env_enforcement.as_deref(),
        "delete",
    )?;

    Ok(DeleteGatewayResult {
        request_id: request_id.to_owned(),
        enforcement,
        gateway,
    })
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawAssignmentsListEnvelope {
    Wrapped {
        assignments: Vec<RawGatewayAssignment>,
    },
    List(Vec<RawGatewayAssignment>),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawAssignmentEnvelope {
    Wrapped {
        assignment: RawGatewayAssignment,
        #[serde(default)]
        request_id: Option<String>,
        #[serde(default)]
        enforcement: Option<String>,
    },
    Flat(RawGatewayAssignment),
}

#[derive(Deserialize)]
struct RawGatewayAssignment {
    #[serde(alias = "assignment_id")]
    id: String,
    gateway_id: String,
    version: u64,
    #[serde(alias = "service_name")]
    service: String,
    hostname: String,
    #[serde(default)]
    hostname_kind: Option<String>,
    #[serde(default)]
    http_redirect: Option<bool>,
    #[serde(default, alias = "state", alias = "status")]
    lifecycle: Option<String>,
    #[serde(default)]
    enforcement: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
    #[serde(default)]
    withdrawn_at: Option<String>,
    #[serde(default)]
    request_id: Option<String>,
}

fn parse_hostname_kind(raw: Option<&str>) -> Result<AssignmentHostnameKind, GatewayApiError> {
    match raw.map(str::trim) {
        Some("provider") => Ok(AssignmentHostnameKind::Provider),
        Some("custom") | None => Ok(AssignmentHostnameKind::Custom),
        Some(_) => Err(GatewayApiError::InvalidGatewayResponse(
            "unknown assignment hostname_kind",
        )),
    }
}

fn parse_assignment_lifecycle(raw: Option<&str>) -> Result<AssignmentLifecycle, GatewayApiError> {
    match raw.map(str::trim) {
        Some("active") | None => Ok(AssignmentLifecycle::Active),
        Some("withdrawn") | Some("removed") => Ok(AssignmentLifecycle::Withdrawn),
        Some(_) => Err(GatewayApiError::InvalidGatewayResponse(
            "unknown assignment lifecycle",
        )),
    }
}

fn parse_assignment_enforcement(
    raw: Option<&str>,
) -> Result<Option<AssignmentEnforcement>, GatewayApiError> {
    match raw.map(str::trim) {
        None => Ok(None),
        Some("enforced") | Some("confirmed") => Ok(Some(AssignmentEnforcement::Enforced)),
        Some("pending") => Ok(Some(AssignmentEnforcement::Pending)),
        Some(_) => Err(GatewayApiError::InvalidGatewayResponse(
            "unknown assignment enforcement state",
        )),
    }
}

fn validate_raw_assignment(
    raw: RawGatewayAssignment,
    active_token: Option<&AccessToken>,
) -> Result<GatewayAssignment, GatewayApiError> {
    for candidate in [
        Some(raw.id.as_str()),
        Some(raw.gateway_id.as_str()),
        Some(raw.service.as_str()),
        Some(raw.hostname.as_str()),
        raw.hostname_kind.as_deref(),
        raw.lifecycle.as_deref(),
        raw.enforcement.as_deref(),
        raw.created_at.as_deref(),
        raw.updated_at.as_deref(),
        raw.withdrawn_at.as_deref(),
        raw.request_id.as_deref(),
    ] {
        check_not_reflected(candidate, active_token)?;
    }

    let id = validate_assignment_id(raw.id.trim())
        .map_err(|_| GatewayApiError::InvalidGatewayResponse("invalid assignment ID"))?
        .to_owned();
    let gateway_id = validate_gateway_id(raw.gateway_id.trim())
        .map_err(|_| GatewayApiError::InvalidGatewayResponse("invalid assignment gateway_id"))?
        .to_owned();
    let version = validate_expected_version(raw.version)
        .map_err(|_| GatewayApiError::InvalidGatewayResponse("invalid assignment version"))?;
    let service = validate_service_name(raw.service.trim())
        .map_err(|_| GatewayApiError::InvalidGatewayResponse("invalid assignment service name"))?
        .to_owned();
    let hostname: PublicHostnamePattern = raw
        .hostname
        .trim()
        .parse()
        .map_err(|_| GatewayApiError::InvalidGatewayResponse("invalid assignment hostname"))?;
    let hostname_kind = parse_hostname_kind(raw.hostname_kind.as_deref())?;
    let http_redirect = raw
        .http_redirect
        .ok_or(GatewayApiError::InvalidGatewayResponse(
            "missing assignment http_redirect flag",
        ))?;
    let lifecycle = parse_assignment_lifecycle(raw.lifecycle.as_deref())?;
    let enforcement = parse_assignment_enforcement(raw.enforcement.as_deref())?;
    let created_at = raw.created_at.as_deref().and_then(sanitize_display_text);
    let updated_at = raw.updated_at.as_deref().and_then(sanitize_display_text);
    let withdrawn_at = raw.withdrawn_at.as_deref().and_then(sanitize_display_text);

    for sanitized in [
        created_at.as_deref(),
        updated_at.as_deref(),
        withdrawn_at.as_deref(),
    ] {
        check_not_reflected(sanitized, active_token)?;
    }

    Ok(GatewayAssignment {
        id,
        gateway_id,
        version,
        service,
        hostname,
        hostname_kind,
        http_redirect,
        lifecycle,
        enforcement,
        created_at,
        updated_at,
        withdrawn_at,
    })
}

/// Parses and validates a `GET /v1/gateways/<id>/assignments` response, verifying every returned
/// assignment belongs to `expected_gateway_id` and rejecting reflected bearer tokens.
pub fn parse_gateway_assignments_list_response_checked(
    body: &[u8],
    expected_gateway_id: &str,
    active_token: Option<&AccessToken>,
) -> Result<Vec<GatewayAssignment>, GatewayApiError> {
    let envelope: RawAssignmentsListEnvelope =
        serde_json::from_slice(body).map_err(|_| GatewayApiError::InvalidResponseJson)?;
    let raw_list = match envelope {
        RawAssignmentsListEnvelope::Wrapped { assignments }
        | RawAssignmentsListEnvelope::List(assignments) => assignments,
    };
    let mut assignments = Vec::with_capacity(raw_list.len());
    for raw in raw_list {
        let assignment = validate_raw_assignment(raw, active_token)?;
        if assignment.gateway_id != expected_gateway_id {
            return Err(GatewayApiError::InvalidGatewayResponse(
                "returned assignment Gateway ID does not match requested Gateway",
            ));
        }
        assignments.push(assignment);
    }
    Ok(assignments)
}

/// Parses and validates a `POST /v1/gateways/<id>/assignments` publish response.
pub fn parse_publish_assignment_response_checked(
    body: &[u8],
    status: StatusCode,
    request_id: &str,
    spec: &PublishAssignmentSpec<'_>,
    active_token: Option<&AccessToken>,
) -> Result<PublishAssignmentResult, GatewayApiError> {
    let envelope: RawAssignmentEnvelope =
        serde_json::from_slice(body).map_err(|_| GatewayApiError::InvalidResponseJson)?;
    let (raw, env_req_id, env_enforcement) = match envelope {
        RawAssignmentEnvelope::Wrapped {
            assignment,
            request_id: resp_req_id,
            enforcement,
        } => {
            check_not_reflected(resp_req_id.as_deref(), active_token)?;
            check_not_reflected(enforcement.as_deref(), active_token)?;
            (assignment, resp_req_id, enforcement)
        }
        RawAssignmentEnvelope::Flat(assignment) => (assignment, None, None),
    };

    let echoed_req = env_req_id.or_else(|| raw.request_id.clone());
    if let Some(ref echoed_id) = echoed_req
        && echoed_id.trim() != request_id
    {
        return Err(GatewayApiError::InvalidGatewayResponse(
            "returned request ID does not match original request identity",
        ));
    }

    let mut assignment = validate_raw_assignment(raw, active_token)?;
    if assignment.enforcement.is_none()
        && let Some(enf) = parse_assignment_enforcement(env_enforcement.as_deref())?
    {
        assignment.enforcement = Some(enf);
    }
    if assignment.gateway_id != spec.gateway_id {
        return Err(GatewayApiError::InvalidGatewayResponse(
            "returned assignment Gateway ID does not match requested Gateway",
        ));
    }
    if assignment.service != spec.service
        || &assignment.hostname != spec.hostname
        || assignment.http_redirect != spec.http_redirect
    {
        return Err(GatewayApiError::InvalidGatewayResponse(
            "returned assignment does not match confirmed Service, hostname, or redirect behavior",
        ));
    }
    if assignment.lifecycle != AssignmentLifecycle::Active {
        return Err(GatewayApiError::InvalidGatewayResponse(
            "publish response did not report active assignment lifecycle",
        ));
    }
    if status == StatusCode::ACCEPTED {
        if assignment.enforcement == Some(AssignmentEnforcement::Enforced) {
            return Err(GatewayApiError::InvalidGatewayResponse(
                "202 Accepted publish response cannot report enforced status",
            ));
        }
        if assignment.enforcement.is_none() {
            assignment.enforcement = Some(AssignmentEnforcement::Pending);
        }
    }

    Ok(PublishAssignmentResult {
        request_id: request_id.to_owned(),
        assignment,
    })
}

/// Parses and validates a `POST /v1/gateways/<id>/assignments/<assignment_id>/withdraw` response,
/// distinguishing pending withdrawal (`202 Accepted` / `pending`) from confirmed completion
/// (`200 OK` / `enforced`).
pub fn parse_withdraw_assignment_response_checked(
    body: &[u8],
    status: StatusCode,
    request_id: &str,
    spec: &WithdrawAssignmentSpec<'_>,
    active_token: Option<&AccessToken>,
) -> Result<WithdrawAssignmentResult, GatewayApiError> {
    let envelope: RawAssignmentEnvelope =
        serde_json::from_slice(body).map_err(|_| GatewayApiError::InvalidResponseJson)?;
    let (raw, env_req_id, env_enforcement) = match envelope {
        RawAssignmentEnvelope::Wrapped {
            assignment,
            request_id: resp_req_id,
            enforcement,
        } => {
            check_not_reflected(resp_req_id.as_deref(), active_token)?;
            check_not_reflected(enforcement.as_deref(), active_token)?;
            (assignment, resp_req_id, enforcement)
        }
        RawAssignmentEnvelope::Flat(assignment) => (assignment, None, None),
    };

    let echoed_req = env_req_id.or_else(|| raw.request_id.clone());
    if let Some(ref echoed_id) = echoed_req
        && echoed_id.trim() != request_id
    {
        return Err(GatewayApiError::InvalidGatewayResponse(
            "returned request ID does not match original request identity",
        ));
    }

    let mut assignment = validate_raw_assignment(raw, active_token)?;
    if assignment.enforcement.is_none()
        && let Some(enf) = parse_assignment_enforcement(env_enforcement.as_deref())?
    {
        assignment.enforcement = Some(enf);
    }
    if assignment.gateway_id != spec.gateway_id {
        return Err(GatewayApiError::InvalidGatewayResponse(
            "returned assignment Gateway ID does not match requested Gateway",
        ));
    }
    if assignment.id != spec.assignment_id {
        return Err(GatewayApiError::InvalidGatewayResponse(
            "returned assignment ID does not match confirmed immutable assignment ID",
        ));
    }
    if &assignment.hostname != spec.hostname {
        return Err(GatewayApiError::InvalidGatewayResponse(
            "returned assignment hostname does not match confirmed hostname",
        ));
    }
    if assignment.lifecycle != AssignmentLifecycle::Withdrawn {
        return Err(GatewayApiError::InvalidGatewayResponse(
            "withdrawal response did not report withdrawn lifecycle",
        ));
    }

    let enforcement = if status == StatusCode::ACCEPTED {
        if assignment.enforcement == Some(AssignmentEnforcement::Enforced) {
            return Err(GatewayApiError::InvalidGatewayResponse(
                "202 Accepted withdrawal response cannot report enforced status",
            ));
        }
        assignment.enforcement = Some(AssignmentEnforcement::Pending);
        AssignmentEnforcement::Pending
    } else {
        match assignment.enforcement {
            Some(enf) => enf,
            None => {
                assignment.enforcement = Some(AssignmentEnforcement::Enforced);
                AssignmentEnforcement::Enforced
            }
        }
    };

    Ok(WithdrawAssignmentResult {
        request_id: request_id.to_owned(),
        enforcement,
        assignment,
    })
}

/// Resolves the target assignment to withdraw for `requested` (exact hostname or literal wildcard).
///
/// - Refuses a concrete child name covered by an active wildcard assignment.
/// - When `expected_assignment_id` is supplied (manual retry), refuses any replacement assignment
///   that reused the same hostname under a different immutable ID.
pub fn find_assignment_for_withdrawal<'a>(
    assignments: &'a [GatewayAssignment],
    requested: &PublicHostnamePattern,
    expected_assignment_id: Option<&str>,
) -> Result<&'a GatewayAssignment, GatewayApiError> {
    if let Some(expected_id) = expected_assignment_id {
        if let Some(by_id) = assignments.iter().find(|a| a.id == expected_id) {
            if &by_id.hostname != requested {
                return Err(GatewayApiError::InvalidGatewayResponse(
                    "bound assignment ID does not match the requested hostname",
                ));
            }
            return Ok(by_id);
        }
        if let Some(replacement) = assignments
            .iter()
            .find(|a| a.lifecycle == AssignmentLifecycle::Active && &a.hostname == requested)
        {
            return Err(GatewayApiError::AssignmentReplaced {
                expected_id: expected_id.to_owned(),
                actual_id: replacement.id.clone(),
            });
        }
        return Err(GatewayApiError::AssignmentNotFound);
    }

    if let Some(exact_match) = assignments
        .iter()
        .find(|a| a.lifecycle == AssignmentLifecycle::Active && &a.hostname == requested)
    {
        return Ok(exact_match);
    }

    if let PublicHostnamePattern::Exact(concrete_host) = requested
        && let Some(covering_wildcard) = assignments.iter().find(|a| {
            a.lifecycle == AssignmentLifecycle::Active
                && a.hostname.is_wildcard()
                && a.hostname.matches(concrete_host)
        })
    {
        return Err(GatewayApiError::WildcardChildRefused {
            wildcard: covering_wildcard.hostname.to_string(),
            assignment_id: covering_wildcard.id.clone(),
        });
    }

    Err(GatewayApiError::AssignmentNotFound)
}

#[derive(Deserialize)]
struct RawGatewayErrorBody {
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

/// Classifies non-2xx Gateway management API errors without echoing arbitrary server text.
pub fn classify_gateway_error(status: StatusCode, body: &[u8]) -> GatewayApiError {
    let code = serde_json::from_slice::<RawGatewayErrorBody>(body)
        .ok()
        .and_then(|parsed| parsed.error.or(parsed.code));

    if let Some(ref code) = code {
        if is_step_up_or_expired_proof_code(code) {
            return GatewayApiError::RecentVerificationRequired;
        }
        if code.eq_ignore_ascii_case("endpoint_retired")
            || code.eq_ignore_ascii_case("already_retired")
            || code.eq_ignore_ascii_case("installation_retired")
        {
            return GatewayApiError::EndpointRetired;
        }
        if code.eq_ignore_ascii_case("request_id_conflict")
            || code.eq_ignore_ascii_case("idempotency_conflict")
        {
            return GatewayApiError::RequestIdConflict;
        }
        if code.eq_ignore_ascii_case("version_conflict")
            || code.eq_ignore_ascii_case("stale_version")
            || code.eq_ignore_ascii_case("precondition_failed")
        {
            return GatewayApiError::VersionConflict;
        }
        if code.eq_ignore_ascii_case("name_conflict") || code.eq_ignore_ascii_case("alias_in_use") {
            return GatewayApiError::NameConflict;
        }
        if code.eq_ignore_ascii_case("hostname_conflict")
            || code.eq_ignore_ascii_case("hostname_in_use")
        {
            return GatewayApiError::HostnameConflict;
        }
        if code.eq_ignore_ascii_case("service_not_opted_in")
            || code.eq_ignore_ascii_case("service_not_found")
        {
            return GatewayApiError::ServiceNotOptedIn;
        }
        if code.eq_ignore_ascii_case("stale_inventory")
            || code.eq_ignore_ascii_case("inventory_stale")
        {
            return GatewayApiError::StaleInventory;
        }
        if code.eq_ignore_ascii_case("save_failed")
            || code.eq_ignore_ascii_case("withdrawal_save_failed")
        {
            return GatewayApiError::SaveFailed;
        }
        if code.eq_ignore_ascii_case("pending_enforcement")
            || code.eq_ignore_ascii_case("enforcement_pending")
            || code.eq_ignore_ascii_case("move_interrupted")
            || code.eq_ignore_ascii_case("resume_interrupted")
        {
            return GatewayApiError::PendingEnforcement;
        }
        if code.eq_ignore_ascii_case("already_suspended") {
            return GatewayApiError::AlreadySuspended;
        }
        if code.eq_ignore_ascii_case("already_active") {
            return GatewayApiError::AlreadyActive;
        }
        if code.eq_ignore_ascii_case("already_deleted") {
            return GatewayApiError::AlreadyDeleted;
        }
    }

    match status {
        StatusCode::UNAUTHORIZED => GatewayApiError::Unauthorized { status },
        StatusCode::FORBIDDEN => GatewayApiError::AccessDenied,
        StatusCode::NOT_FOUND => GatewayApiError::NotFound,
        StatusCode::CONFLICT | StatusCode::PRECONDITION_FAILED => GatewayApiError::VersionConflict,
        _ => GatewayApiError::InvalidGatewayResponse("unexpected management server error"),
    }
}

/// Returns `true` when `error` represents an uncertain mutation reply (transport error, timeout,
/// or 5xx) where the server may have already created or allocated the Gateway.
pub(crate) fn is_uncertain_gateway_reply(error: &ManagementClientError) -> bool {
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

/// Returns `true` when `error` represents an unverified post-dispatch response (malformed,
/// oversized, reflected-secret, or unexpected 2xx reply such as 204) where the server may have
/// already created or allocated the Gateway.
fn is_unverified_dispatched_reply(error: &ManagementClientError) -> bool {
    matches!(
        error,
        ManagementClientError::ResponseTooLarge { .. }
            | ManagementClientError::GatewayApi(
                GatewayApiError::InvalidResponseJson
                    | GatewayApiError::InvalidGatewayResponse(_)
                    | GatewayApiError::ReflectedSecret
            )
    ) || matches!(
        error,
        ManagementClientError::UnexpectedStatus { status } if status.is_success()
    )
}

/// Retries a Gateway create mutation across uncertain replies (transport error, timeout, or 5xx)
/// while preserving the original `request_id` on every attempt. Once a request has been dispatched
/// and its outcome is uncertain, any subsequent non-authoritative or unverified failure preserves
/// `UncertainReply { request_id }` so the operator never loses the original request identity.
pub(crate) async fn retry_gateway_mutation_with<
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
                    return Err(ManagementClientError::GatewayApi(
                        GatewayApiError::CancelledUncertain {
                            request_id: request_id.to_owned(),
                        },
                    ));
                }
                return Err(ManagementClientError::GatewayApi(GatewayApiError::Cancelled));
            }
            result = attempt() => result,
        };

        match outcome {
            Ok(value) => return Ok(value),
            Err(error) if is_uncertain_gateway_reply(&error) => {
                saw_uncertain = true;
                if attempt_index + 1 >= attempts {
                    return Err(ManagementClientError::GatewayApi(
                        GatewayApiError::UncertainReply {
                            request_id: request_id.to_owned(),
                        },
                    ));
                }
                let delay = options.scale_seconds(backoff_secs);
                backoff_secs = (backoff_secs.saturating_mul(2)).min(MAX_TRANSIENT_BACKOFF_SECS);
                tokio::select! {
                    biased;
                    _ = &mut cancel => {
                        return Err(ManagementClientError::GatewayApi(
                            GatewayApiError::CancelledUncertain {
                                request_id: request_id.to_owned(),
                            },
                        ));
                    }
                    _ = sleep(delay) => {}
                }
            }
            Err(
                error @ ManagementClientError::GatewayApi(
                    GatewayApiError::RequestIdConflict | GatewayApiError::StaleResponse(_),
                ),
            ) => {
                return Err(error);
            }
            Err(error)
                if saw_uncertain
                    || (was_dispatched() && is_unverified_dispatched_reply(&error)) =>
            {
                return Err(ManagementClientError::GatewayApi(
                    GatewayApiError::UncertainReply {
                        request_id: request_id.to_owned(),
                    },
                ));
            }
            Err(error) => return Err(error),
        }
    }

    Err(ManagementClientError::GatewayApi(
        GatewayApiError::UncertainReply {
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
        AssignmentEnforcement, AssignmentHostnameKind, AssignmentLifecycle, GatewayApiError,
        GatewayCreateOutcome, GatewayCreateSpec, GatewayState, PublishAssignmentSpec,
        WithdrawAssignmentSpec, classify_gateway_error, encode_create_gateway_request_body,
        encode_publish_assignment_request_body, encode_rename_gateway_request_body,
        encode_withdraw_assignment_request_body, find_assignment_for_withdrawal,
        parse_create_gateway_response_checked, parse_gateway_assignments_list_response_checked,
        parse_gateway_response_checked, parse_gateways_list_response_checked,
        parse_publish_assignment_response_checked, parse_withdraw_assignment_response_checked,
        retry_gateway_mutation_with, validate_assignment_id, validate_gateway_id,
        validate_service_name,
    };
    use crate::cloud::{AccessToken, DevicePollOptions, ManagementClientError};
    use crate::{EndpointIdentity, PublicHostnamePattern};

    const KEY_A: &str = "rw1faak775mpuxjhy0f9j99ma4yfcqjx3t83x4ummcpydzk0zdtehhsxsqd7a";
    const KEY_B: &str = "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md";

    fn sample_gateway_json(state: &str) -> serde_json::Value {
        json!({
            "id": "gw_01",
            "name": "public-edge",
            "version": 1,
            "state": state,
            "public_address": "gw-01.ingress.example.test",
            "allocation_id": "alloc_01",
            "target_endpoint": {
                "id": "inst_home",
                "name": "home",
                "version": 2,
                "endpoint_identity": KEY_A,
            },
            "published_services": [],
            "created_at": "2026-12-28T10:00:00Z",
        })
    }

    #[test]
    fn validates_gateway_id() {
        for valid in [
            "gw_01",
            "gw-abc-123",
            "0195f1e2-3a4b-7c8d-9e0f-123456789abc",
            "gateway.v1",
        ] {
            assert_eq!(validate_gateway_id(valid).unwrap(), valid);
        }

        for invalid in ["", ".", "..", "../other", "a/b", "a..b", "gw?x=1", "gw id"] {
            assert_eq!(
                validate_gateway_id(invalid).unwrap_err(),
                GatewayApiError::InvalidGatewayId
            );
        }
    }

    #[test]
    fn encodes_create_and_rename_requests_with_explicit_endpoint_and_version() {
        let key_a: EndpointIdentity = KEY_A.parse().unwrap();
        let spec = GatewayCreateSpec {
            endpoint_id: "inst_home",
            endpoint_expected_version: 2,
            endpoint_expected_identity: &key_a,
            name: Some("public-edge"),
        };
        let create_bytes = encode_create_gateway_request_body("req_01", &spec).unwrap();
        let create_json: serde_json::Value =
            serde_json::from_slice(create_bytes.as_slice()).unwrap();
        assert_eq!(create_json["request_id"], "req_01");
        assert_eq!(create_json["endpoint_id"], "inst_home");
        assert_eq!(create_json["endpoint_expected_version"], 2);
        assert_eq!(create_json["endpoint_expected_identity"], KEY_A);
        assert_eq!(create_json["name"], "public-edge");

        let rename_bytes = encode_rename_gateway_request_body("edge-renamed", 3).unwrap();
        let rename_json: serde_json::Value =
            serde_json::from_slice(rename_bytes.as_slice()).unwrap();
        assert_eq!(rename_json["name"], "edge-renamed");
        assert_eq!(rename_json["expected_version"], 3);

        assert_eq!(
            encode_rename_gateway_request_body("edge-renamed", 0).unwrap_err(),
            GatewayApiError::InvalidExpectedVersion
        );
    }

    #[test]
    fn parses_all_gateway_states_and_rejects_reflected_secrets() {
        let token = AccessToken::new("rw_tok_gateway_secret_check".to_owned()).unwrap();
        let body = serde_json::to_vec(&json!({
            "gateways": [
                sample_gateway_json("provisioning"),
                sample_gateway_json("provisioning_failed"),
                sample_gateway_json("active"),
                sample_gateway_json("suspended"),
            ]
        }))
        .unwrap();
        let gateways = parse_gateways_list_response_checked(&body, Some(&token)).unwrap();
        assert_eq!(gateways.len(), 4);
        assert_eq!(gateways[0].state, GatewayState::Provisioning);
        assert_eq!(gateways[1].state, GatewayState::ProvisioningFailed);
        assert_eq!(gateways[2].state, GatewayState::Active);
        assert_eq!(gateways[3].state, GatewayState::Suspended);
        assert_eq!(gateways[2].target_endpoint.id, "inst_home");
        assert_eq!(
            gateways[2].target_endpoint.endpoint_identity.to_string(),
            KEY_A
        );
        assert_eq!(
            gateways[2].public_address.as_deref(),
            Some("gw-01.ingress.example.test")
        );

        let mut reflected = sample_gateway_json("active");
        reflected["public_address"] = json!("gw-rw_tok_gateway_secret_check.example.test");
        let reflected_body = serde_json::to_vec(&json!({ "gateways": [reflected] })).unwrap();
        assert_eq!(
            parse_gateways_list_response_checked(&reflected_body, Some(&token)).unwrap_err(),
            GatewayApiError::ReflectedSecret
        );
    }

    #[test]
    fn create_parser_enforces_selected_endpoint_request_id_and_no_published_services() {
        let token = AccessToken::new("rw_tok_gateway_create".to_owned()).unwrap();
        let key_a: EndpointIdentity = KEY_A.parse().unwrap();
        let spec = GatewayCreateSpec {
            endpoint_id: "inst_home",
            endpoint_expected_version: 2,
            endpoint_expected_identity: &key_a,
            name: Some("public-edge"),
        };

        // Reused allocation on retry.
        let reused_body = serde_json::to_vec(&json!({
            "request_id": "req_01",
            "outcome": "reused",
            "gateway": sample_gateway_json("active"),
        }))
        .unwrap();
        let res =
            parse_create_gateway_response_checked(&reused_body, "req_01", &spec, Some(&token))
                .unwrap();
        assert_eq!(res.outcome, GatewayCreateOutcome::Reused);
        assert!(res.gateway.published_services.is_empty());

        // Creating a target must publish no Service.
        let mut with_svc = sample_gateway_json("active");
        with_svc["published_services"] = json!(["web"]);
        let with_svc_bytes = serde_json::to_vec(&json!({ "gateway": with_svc })).unwrap();
        assert_eq!(
            parse_create_gateway_response_checked(&with_svc_bytes, "req_01", &spec, Some(&token))
                .unwrap_err(),
            GatewayApiError::InvalidGatewayResponse("creating a Gateway must publish no Service")
        );

        // Mismatched target Endpoint identity is rejected.
        let mut wrong_ep = sample_gateway_json("active");
        wrong_ep["target_endpoint"]["endpoint_identity"] = json!(KEY_B);
        let wrong_ep_bytes = serde_json::to_vec(&json!({ "gateway": wrong_ep })).unwrap();
        assert_eq!(
            parse_create_gateway_response_checked(&wrong_ep_bytes, "req_01", &spec, Some(&token))
                .unwrap_err(),
            GatewayApiError::InvalidGatewayResponse(
                "returned Gateway target Endpoint does not match explicitly selected Endpoint"
            )
        );

        // Mismatched echoed request_id is rejected.
        let wrong_req = serde_json::to_vec(&json!({
            "request_id": "req_other",
            "gateway": sample_gateway_json("active"),
        }))
        .unwrap();
        assert_eq!(
            parse_create_gateway_response_checked(&wrong_req, "req_01", &spec, Some(&token))
                .unwrap_err(),
            GatewayApiError::InvalidGatewayResponse(
                "returned request ID does not match original request identity"
            )
        );

        // Single gateway lookup enforces expected ID.
        let single_bytes = serde_json::to_vec(&sample_gateway_json("active")).unwrap();
        assert_eq!(
            parse_gateway_response_checked(&single_bytes, Some("gw_other"), Some(&token))
                .unwrap_err(),
            GatewayApiError::InvalidGatewayResponse(
                "returned Gateway ID does not match requested ID"
            )
        );
    }

    #[test]
    fn classifies_gateway_errors_without_echoing_raw_server_text() {
        assert_eq!(
            classify_gateway_error(
                StatusCode::FORBIDDEN,
                br#"{"error":"expired_proof","detail":"raw secret"}"#
            ),
            GatewayApiError::RecentVerificationRequired
        );
        assert_eq!(
            classify_gateway_error(StatusCode::FORBIDDEN, br#"{"error":"forbidden"}"#),
            GatewayApiError::AccessDenied
        );
        assert_eq!(
            classify_gateway_error(StatusCode::UNAUTHORIZED, br#"{"error":"revoked"}"#),
            GatewayApiError::Unauthorized {
                status: StatusCode::UNAUTHORIZED
            }
        );
        assert_eq!(
            classify_gateway_error(StatusCode::NOT_FOUND, br#"{"error":"not_found"}"#),
            GatewayApiError::NotFound
        );
        assert_eq!(
            classify_gateway_error(StatusCode::CONFLICT, br#"{"error":"idempotency_conflict"}"#),
            GatewayApiError::RequestIdConflict
        );
        assert_eq!(
            classify_gateway_error(StatusCode::PRECONDITION_FAILED, br#"{}"#),
            GatewayApiError::VersionConflict
        );
        assert_eq!(
            classify_gateway_error(StatusCode::CONFLICT, br#"{"error":"endpoint_retired"}"#),
            GatewayApiError::EndpointRetired
        );
    }

    #[tokio::test]
    async fn retries_uncertain_gateway_create_and_preserves_request_id_on_exhaustion() {
        let attempts = AtomicUsize::new(0);
        let dispatched = AtomicBool::new(false);
        let options = DevicePollOptions {
            second_unit: Duration::from_millis(1),
        };

        // Recovers on 3rd attempt after two 503 replies.
        let recovered = retry_gateway_mutation_with(
            "req_recover",
            4,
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
                        Ok("ok")
                    }
                }
            },
            || dispatched.load(Ordering::SeqCst),
            |_| async {},
            std::future::pending::<()>(),
        )
        .await
        .unwrap();
        assert_eq!(recovered, "ok");
        assert_eq!(attempts.load(Ordering::SeqCst), 3);

        // Exhausting retries preserves UncertainReply with the exact request_id.
        let err = retry_gateway_mutation_with(
            "req_exhausted",
            2,
            options,
            || async { Err::<(), _>(ManagementClientError::Timeout) },
            || true,
            |_| async {},
            std::future::pending::<()>(),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            ManagementClientError::GatewayApi(GatewayApiError::UncertainReply { ref request_id })
                if request_id == "req_exhausted"
        ));

        // Transient 503 followed by authoritative RequestIdConflict must surface RequestIdConflict,
        // never masking it as UncertainReply.
        let conflict_attempts = AtomicUsize::new(0);
        let conflict_err = retry_gateway_mutation_with(
            "req_conflict",
            4,
            options,
            || {
                let n = conflict_attempts.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n == 0 {
                        Err::<(), _>(ManagementClientError::UnexpectedStatus {
                            status: StatusCode::SERVICE_UNAVAILABLE,
                        })
                    } else {
                        Err(ManagementClientError::GatewayApi(
                            GatewayApiError::RequestIdConflict,
                        ))
                    }
                }
            },
            || true,
            |_| async {},
            std::future::pending::<()>(),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            conflict_err,
            ManagementClientError::GatewayApi(GatewayApiError::RequestIdConflict)
        ));
        assert_eq!(conflict_attempts.load(Ordering::SeqCst), 2);
    }

    fn sample_assignment_json(
        id: &str,
        hostname: &str,
        service: &str,
        http_redirect: bool,
        lifecycle: &str,
        enforcement: Option<&str>,
    ) -> serde_json::Value {
        let mut obj = json!({
            "id": id,
            "gateway_id": "gw_01",
            "version": 1,
            "service": service,
            "hostname": hostname,
            "hostname_kind": if hostname.ends_with(".gw-01.ingress.example.test") { "provider" } else { "custom" },
            "http_redirect": http_redirect,
            "lifecycle": lifecycle,
            "created_at": "2026-12-28T10:05:00Z",
        });
        if let Some(enf) = enforcement {
            obj["enforcement"] = json!(enf);
        }
        obj
    }

    #[test]
    fn validates_assignment_id_and_service_name() {
        for valid in ["asgn_01", "asgn-abc-123", "assignment.v1"] {
            assert_eq!(validate_assignment_id(valid).unwrap(), valid);
        }
        for invalid in ["", ".", "..", "../other", "a/b", "a..b", "asgn id"] {
            assert_eq!(
                validate_assignment_id(invalid).unwrap_err(),
                GatewayApiError::InvalidAssignmentId
            );
        }

        for valid in ["web", "photos-1", "a", "my-app-2"] {
            assert_eq!(validate_service_name(valid).unwrap(), valid);
        }
        for invalid in ["", "-web", "web-", "Web", "my_app", "a.b"] {
            assert_eq!(
                validate_service_name(invalid).unwrap_err(),
                GatewayApiError::InvalidServiceName
            );
        }
    }

    #[test]
    fn encodes_publish_and_withdraw_assignment_requests_with_all_bindings() {
        let key_a: EndpointIdentity = KEY_A.parse().unwrap();
        let hostname: PublicHostnamePattern = "*.apps.example.com".parse().unwrap();
        let publish_spec = PublishAssignmentSpec {
            gateway_id: "gw_01",
            gateway_expected_version: 3,
            cell_edit_version: Some(7),
            target_endpoint_id: "inst_home",
            target_endpoint_expected_version: 2,
            target_endpoint_expected_identity: &key_a,
            service: "photos",
            hostname: &hostname,
            hostname_kind: AssignmentHostnameKind::Custom,
            http_redirect: false,
        };
        let pub_bytes = encode_publish_assignment_request_body("req_pub_1", &publish_spec).unwrap();
        let pub_json: serde_json::Value = serde_json::from_slice(pub_bytes.as_slice()).unwrap();
        assert_eq!(pub_json["request_id"], "req_pub_1");
        assert_eq!(pub_json["service"], "photos");
        assert_eq!(pub_json["hostname"], "*.apps.example.com");
        assert_eq!(pub_json["hostname_kind"], "custom");
        assert_eq!(pub_json["http_redirect"], false);
        assert_eq!(pub_json["gateway_expected_version"], 3);
        assert_eq!(pub_json["cell_edit_version"], 7);
        assert_eq!(pub_json["target_endpoint_id"], "inst_home");
        assert_eq!(pub_json["target_endpoint_expected_version"], 2);
        assert_eq!(pub_json["target_endpoint_expected_identity"], KEY_A);

        let withdraw_spec = WithdrawAssignmentSpec {
            gateway_id: "gw_01",
            gateway_expected_version: 4,
            cell_edit_version: Some(8),
            target_endpoint_id: "inst_home",
            target_endpoint_expected_version: 2,
            target_endpoint_expected_identity: &key_a,
            assignment_id: "asgn_01",
            assignment_expected_version: 1,
            hostname: &hostname,
        };
        let wd_bytes = encode_withdraw_assignment_request_body("req_wd_1", &withdraw_spec).unwrap();
        let wd_json: serde_json::Value = serde_json::from_slice(wd_bytes.as_slice()).unwrap();
        assert_eq!(wd_json["request_id"], "req_wd_1");
        assert_eq!(wd_json["expected_version"], 1);
        assert_eq!(wd_json["hostname"], "*.apps.example.com");
        assert_eq!(wd_json["gateway_expected_version"], 4);
        assert_eq!(wd_json["cell_edit_version"], 8);
        assert_eq!(wd_json["target_endpoint_id"], "inst_home");
        assert_eq!(wd_json["target_endpoint_expected_version"], 2);
        assert_eq!(wd_json["target_endpoint_expected_identity"], KEY_A);
    }

    #[test]
    fn parses_publish_and_withdraw_responses_and_distinguishes_pending_from_enforced() {
        let token = AccessToken::new("rw_tok_assign_secret_check".to_owned()).unwrap();
        let key_a: EndpointIdentity = KEY_A.parse().unwrap();
        let hostname: PublicHostnamePattern = "photos.example.com".parse().unwrap();

        let pub_spec = PublishAssignmentSpec {
            gateway_id: "gw_01",
            gateway_expected_version: 1,
            cell_edit_version: None,
            target_endpoint_id: "inst_home",
            target_endpoint_expected_version: 2,
            target_endpoint_expected_identity: &key_a,
            service: "photos",
            hostname: &hostname,
            hostname_kind: AssignmentHostnameKind::Custom,
            http_redirect: true,
        };
        let pub_body = serde_json::to_vec(&json!({
            "request_id": "req_pub_1",
            "assignment": sample_assignment_json("asgn_01", "photos.example.com", "photos", true, "active", Some("enforced")),
        }))
        .unwrap();
        let pub_res = parse_publish_assignment_response_checked(
            &pub_body,
            StatusCode::CREATED,
            "req_pub_1",
            &pub_spec,
            Some(&token),
        )
        .unwrap();
        assert_eq!(pub_res.assignment.id, "asgn_01");
        assert_eq!(pub_res.assignment.lifecycle, AssignmentLifecycle::Active);
        assert_eq!(
            pub_res.assignment.enforcement,
            Some(AssignmentEnforcement::Enforced)
        );

        let wd_spec = WithdrawAssignmentSpec {
            gateway_id: "gw_01",
            gateway_expected_version: 2,
            cell_edit_version: None,
            target_endpoint_id: "inst_home",
            target_endpoint_expected_version: 2,
            target_endpoint_expected_identity: &key_a,
            assignment_id: "asgn_01",
            assignment_expected_version: 1,
            hostname: &hostname,
        };

        // 202 Accepted defaults missing enforcement to Pending and rejects Enforced.
        let pending_body = serde_json::to_vec(&json!({
            "request_id": "req_wd_1",
            "assignment": sample_assignment_json("asgn_01", "photos.example.com", "photos", true, "withdrawn", None),
        }))
        .unwrap();
        let pending_res = parse_withdraw_assignment_response_checked(
            &pending_body,
            StatusCode::ACCEPTED,
            "req_wd_1",
            &wd_spec,
            Some(&token),
        )
        .unwrap();
        assert_eq!(pending_res.enforcement, AssignmentEnforcement::Pending);

        let bad_accepted_body = serde_json::to_vec(&json!({
            "request_id": "req_wd_1",
            "assignment": sample_assignment_json("asgn_01", "photos.example.com", "photos", true, "withdrawn", Some("enforced")),
        }))
        .unwrap();
        assert_eq!(
            parse_withdraw_assignment_response_checked(
                &bad_accepted_body,
                StatusCode::ACCEPTED,
                "req_wd_1",
                &wd_spec,
                Some(&token),
            )
            .unwrap_err(),
            GatewayApiError::InvalidGatewayResponse(
                "202 Accepted withdrawal response cannot report enforced status"
            )
        );

        // 200 OK with enforced reports confirmed completion.
        let enforced_body = serde_json::to_vec(&json!({
            "request_id": "req_wd_1",
            "assignment": sample_assignment_json("asgn_01", "photos.example.com", "photos", true, "withdrawn", Some("enforced")),
        }))
        .unwrap();
        let enforced_res = parse_withdraw_assignment_response_checked(
            &enforced_body,
            StatusCode::OK,
            "req_wd_1",
            &wd_spec,
            Some(&token),
        )
        .unwrap();
        assert_eq!(enforced_res.enforcement, AssignmentEnforcement::Enforced);
    }

    #[test]
    fn resolves_withdrawal_refusing_child_of_wildcard_and_replacement_assignment() {
        let list_body = serde_json::to_vec(&json!({
            "assignments": [
                sample_assignment_json("asgn_wc", "*.apps.example.com", "apps", true, "active", Some("enforced")),
                sample_assignment_json("asgn_exact_new", "photos.example.com", "photos", false, "active", Some("enforced")),
            ]
        }))
        .unwrap();
        let assignments =
            parse_gateway_assignments_list_response_checked(&list_body, "gw_01", None).unwrap();

        // Child name under wildcard is explicitly refused.
        let child: PublicHostnamePattern = "foo.apps.example.com".parse().unwrap();
        assert!(matches!(
            find_assignment_for_withdrawal(&assignments, &child, None).unwrap_err(),
            GatewayApiError::WildcardChildRefused { ref wildcard, ref assignment_id }
                if wildcard == "*.apps.example.com" && assignment_id == "asgn_wc"
        ));

        // Literal wildcard matches the wildcard assignment.
        let literal_wc: PublicHostnamePattern = "*.apps.example.com".parse().unwrap();
        let matched = find_assignment_for_withdrawal(&assignments, &literal_wc, None).unwrap();
        assert_eq!(matched.id, "asgn_wc");

        // Binding to an older immutable assignment ID refuses the replacement assignment.
        let exact: PublicHostnamePattern = "photos.example.com".parse().unwrap();
        assert!(matches!(
            find_assignment_for_withdrawal(&assignments, &exact, Some("asgn_exact_old")).unwrap_err(),
            GatewayApiError::AssignmentReplaced { ref expected_id, ref actual_id }
                if expected_id == "asgn_exact_old" && actual_id == "asgn_exact_new"
        ));
    }

    #[test]
    fn parses_optional_cell_edit_version_on_gateway() {
        let mut gw = sample_gateway_json("active");
        gw["cell_edit_version"] = json!(9);
        let bytes = serde_json::to_vec(&gw).unwrap();
        let parsed = parse_gateway_response_checked(&bytes, Some("gw_01"), None).unwrap();
        assert_eq!(parsed.cell_edit_version, Some(9));
    }

    #[test]
    fn encodes_and_parses_retarget_suspend_resume_and_delete_lifecycle_actions() {
        let token = AccessToken::new("rw_tok_lifecycle_secret".to_owned()).unwrap();
        let key_a: EndpointIdentity = KEY_A.parse().unwrap();
        let key_b: EndpointIdentity = KEY_B.parse().unwrap();

        // Retarget encoding and parsing (enforced + inactive_assignments + pending 202).
        let retarget_spec = super::RetargetGatewaySpec {
            gateway_id: "gw_01",
            gateway_expected_version: 3,
            cell_edit_version: Some(5),
            expected_public_address: Some("gw-01.ingress.example.test"),
            previous_endpoint_id: "inst_home",
            previous_endpoint_expected_version: 2,
            previous_endpoint_expected_identity: &key_a,
            target_endpoint_id: "inst_edge",
            target_endpoint_expected_version: 4,
            target_endpoint_expected_identity: &key_b,
        };
        let rt_bytes =
            super::encode_retarget_gateway_request_body("req_rt_1", &retarget_spec).unwrap();
        let rt_json: serde_json::Value = serde_json::from_slice(rt_bytes.as_slice()).unwrap();
        assert_eq!(rt_json["request_id"], "req_rt_1");
        assert_eq!(rt_json["gateway_expected_version"], 3);
        assert_eq!(rt_json["cell_edit_version"], 5);
        assert_eq!(rt_json["previous_endpoint_id"], "inst_home");
        assert_eq!(rt_json["previous_endpoint_expected_version"], 2);
        assert_eq!(rt_json["previous_endpoint_expected_identity"], KEY_A);
        assert_eq!(rt_json["target_endpoint_id"], "inst_edge");
        assert_eq!(rt_json["target_endpoint_expected_version"], 4);
        assert_eq!(rt_json["target_endpoint_expected_identity"], KEY_B);

        let mut moved_gw = sample_gateway_json("active");
        moved_gw["version"] = json!(4);
        moved_gw["target_endpoint"] = json!({
            "id": "inst_edge",
            "name": "edge",
            "version": 4,
            "endpoint_identity": KEY_B,
        });
        let rt_resp = serde_json::to_vec(&json!({
            "request_id": "req_rt_1",
            "enforcement": "pending",
            "gateway": moved_gw,
            "inactive_assignments": ["photos.example.com"],
        }))
        .unwrap();
        let rt_parsed = super::parse_retarget_gateway_response_checked(
            &rt_resp,
            StatusCode::ACCEPTED,
            "req_rt_1",
            &retarget_spec,
            Some(&token),
        )
        .unwrap();
        assert_eq!(rt_parsed.enforcement, super::GatewayEnforcement::Pending);
        assert_eq!(rt_parsed.gateway.target_endpoint.id, "inst_edge");
        assert_eq!(rt_parsed.inactive_assignments, vec!["photos.example.com"]);

        // Reject retarget response that changes stable public address.
        let mut changed_addr_gw = moved_gw.clone();
        changed_addr_gw["public_address"] = json!("gw-99.ingress.example.test");
        let changed_addr_resp = serde_json::to_vec(&json!({
            "request_id": "req_rt_1",
            "gateway": changed_addr_gw,
        }))
        .unwrap();
        assert_eq!(
            super::parse_retarget_gateway_response_checked(
                &changed_addr_resp,
                StatusCode::OK,
                "req_rt_1",
                &retarget_spec,
                Some(&token),
            )
            .unwrap_err(),
            GatewayApiError::InvalidGatewayResponse(
                "retarget response changed Gateway stable public address"
            )
        );

        // Reject stale version on retarget as StaleResponse.
        let mut stale_gw = moved_gw.clone();
        stale_gw["version"] = json!(2);
        let stale_resp = serde_json::to_vec(&json!({
            "request_id": "req_rt_1",
            "gateway": stale_gw,
        }))
        .unwrap();
        assert!(matches!(
            super::parse_retarget_gateway_response_checked(
                &stale_resp,
                StatusCode::OK,
                "req_rt_1",
                &retarget_spec,
                Some(&token),
            )
            .unwrap_err(),
            GatewayApiError::StaleResponse(_)
        ));

        // Suspend encoding and parsing.
        let suspend_spec = super::SuspendGatewaySpec {
            gateway_id: "gw_01",
            expected_version: 4,
            cell_edit_version: Some(5),
            target_endpoint_id: "inst_edge",
            target_endpoint_expected_version: 4,
            target_endpoint_expected_identity: &key_b,
        };
        let sus_bytes =
            super::encode_suspend_gateway_request_body("req_sus_1", &suspend_spec).unwrap();
        let sus_json: serde_json::Value = serde_json::from_slice(sus_bytes.as_slice()).unwrap();
        assert_eq!(sus_json["expected_version"], 4);
        assert_eq!(sus_json["target_endpoint_id"], "inst_edge");

        let mut sus_gw = moved_gw.clone();
        sus_gw["version"] = json!(5);
        sus_gw["state"] = json!("suspended");
        let sus_resp = serde_json::to_vec(&json!({
            "request_id": "req_sus_1",
            "enforcement": "enforced",
            "gateway": sus_gw,
        }))
        .unwrap();
        let sus_parsed = super::parse_suspend_gateway_response_checked(
            &sus_resp,
            StatusCode::OK,
            "req_sus_1",
            &suspend_spec,
            Some(&token),
        )
        .unwrap();
        assert_eq!(sus_parsed.enforcement, super::GatewayEnforcement::Enforced);
        assert_eq!(sus_parsed.gateway.state, GatewayState::Suspended);

        // Resume encoding and parsing (202 Accepted cannot report enforced).
        let resume_spec = super::ResumeGatewaySpec {
            gateway_id: "gw_01",
            expected_version: 5,
            cell_edit_version: None,
            target_endpoint_id: "inst_edge",
            target_endpoint_expected_version: 4,
            target_endpoint_expected_identity: &key_b,
        };
        let mut res_gw = moved_gw.clone();
        res_gw["version"] = json!(6);
        res_gw["state"] = json!("active");
        let bad_202 = serde_json::to_vec(&json!({
            "request_id": "req_res_1",
            "enforcement": "enforced",
            "gateway": res_gw,
        }))
        .unwrap();
        assert_eq!(
            super::parse_resume_gateway_response_checked(
                &bad_202,
                StatusCode::ACCEPTED,
                "req_res_1",
                &resume_spec,
                Some(&token),
            )
            .unwrap_err(),
            GatewayApiError::InvalidGatewayResponse(
                "202 Accepted resume response cannot report enforced status"
            )
        );

        // Delete encoding and parsing (name mismatch -> StaleResponse).
        let delete_spec = super::DeleteGatewaySpec {
            gateway_id: "gw_01",
            expected_version: 6,
            cell_edit_version: Some(7),
            expected_name: "public-edge",
            target_endpoint_id: "inst_edge",
            target_endpoint_expected_version: 4,
            target_endpoint_expected_identity: &key_b,
        };
        let del_bytes =
            super::encode_delete_gateway_request_body("req_del_1", &delete_spec).unwrap();
        let del_json: serde_json::Value = serde_json::from_slice(del_bytes.as_slice()).unwrap();
        assert_eq!(del_json["expected_name"], "public-edge");
        assert_eq!(del_json["expected_version"], 6);

        let mut wrong_name_gw = res_gw.clone();
        wrong_name_gw["version"] = json!(7);
        wrong_name_gw["state"] = json!("deleted");
        wrong_name_gw["name"] = json!("other-edge");
        let wrong_name_resp = serde_json::to_vec(&json!({
            "request_id": "req_del_1",
            "gateway": wrong_name_gw,
        }))
        .unwrap();
        assert!(matches!(
            super::parse_delete_gateway_response_checked(
                &wrong_name_resp,
                StatusCode::OK,
                "req_del_1",
                &delete_spec,
                Some(&token),
            )
            .unwrap_err(),
            GatewayApiError::StaleResponse(_)
        ));
    }

    #[tokio::test]
    async fn retry_surfaces_stale_response_unmasked_after_uncertain_reply() {
        let attempts = AtomicUsize::new(0);
        let options = DevicePollOptions {
            second_unit: Duration::from_millis(1),
        };
        let err = retry_gateway_mutation_with(
            "req_stale",
            4,
            options,
            || {
                let n = attempts.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n == 0 {
                        Err::<(), _>(ManagementClientError::UnexpectedStatus {
                            status: StatusCode::SERVICE_UNAVAILABLE,
                        })
                    } else {
                        Err(ManagementClientError::GatewayApi(
                            GatewayApiError::StaleResponse("stale version"),
                        ))
                    }
                }
            },
            || true,
            |_| async {},
            std::future::pending::<()>(),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            ManagementClientError::GatewayApi(GatewayApiError::StaleResponse(_))
        ));
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }
}
