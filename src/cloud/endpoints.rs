use std::fmt;

use http::StatusCode;
use serde::{Deserialize, Serialize, Serializer};

use super::api::sanitize_display_text;
use super::device::SensitiveBytes;
use super::enrollment::validate_installation_name;
use super::token::AccessToken;
use crate::EndpointIdentity;

/// Maximum accepted length for an immutable Endpoint identifier.
pub const MAX_ENDPOINT_ID_LEN: usize = 256;

/// Management API collection path for enrolled Endpoints.
pub const ENDPOINTS_PATH: &str = "/v1/endpoints";

const MAX_PEER_ALIAS_LEN: usize = 63;

/// Lifecycle state of an enrolled Endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointLifecycle {
    Active,
    Retired,
}

impl EndpointLifecycle {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Retired => "retired",
        }
    }
}

/// Server-side enforcement progress for a lifecycle mutation such as retirement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointEnforcement {
    Enforced,
    Pending,
}

impl EndpointEnforcement {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enforced => "enforced",
            Self::Pending => "pending",
        }
    }
}

/// Last-observed Managed-session connectivity and compatibility classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointConnectionState {
    Connected,
    Disconnected,
    Incompatible,
    UnknownFailure,
    NeverConnected,
    Unknown,
}

impl EndpointConnectionState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connected => "connected",
            Self::Disconnected => "disconnected",
            Self::Incompatible => "incompatible",
            Self::UnknownFailure => "unknown_failure",
            Self::NeverConnected => "never_connected",
            Self::Unknown => "unknown",
        }
    }

    pub const fn display_label(self) -> &'static str {
        match self {
            Self::Connected => "connected",
            Self::Disconnected => "disconnected",
            Self::Incompatible => "confirmed incompatibility",
            Self::UnknownFailure => "unknown connection failure",
            Self::NeverConnected => "never connected",
            Self::Unknown => "unknown",
        }
    }
}

/// Freshness of an Endpoint's last-known Service inventory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InventoryFreshness {
    Fresh,
    Stale,
    Unknown,
}

impl InventoryFreshness {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Stale => "stale",
            Self::Unknown => "unknown",
        }
    }
}

/// Connectivity and compatibility details reported by the management server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EndpointConnectionStatus {
    pub state: EndpointConnectionState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Last-known opted-in Service inventory reported by the Endpoint's hosting session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EndpointInventory {
    pub services: Vec<String>,
    pub freshness: InventoryFreshness,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reported_at: Option<String>,
}

/// Copyable local Peer configuration snippet derived from the verified `rw1...` fingerprint.
///
/// Runewarp never edits local config files or moves local pins automatically; operators copy
/// these entries into `config.toml` or `--peer` explicitly after comparing the fingerprint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LocalPeerEntry {
    pub name: String,
    pub endpoint_identity: String,
    pub toml: String,
    pub flag: String,
}

/// Verified enrolled Endpoint record returned by the management API.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ManagedEndpoint {
    pub id: String,
    pub name: String,
    pub version: u64,
    #[serde(serialize_with = "serialize_endpoint_identity")]
    pub endpoint_identity: EndpointIdentity,
    pub comparison_fingerprint: String,
    pub lifecycle: EndpointLifecycle,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enforcement: Option<EndpointEnforcement>,
    pub connection: EndpointConnectionStatus,
    pub last_known_inventory: EndpointInventory,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enrolled_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retired_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_peer: Option<LocalPeerEntry>,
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

/// Errors from validating, parsing, or classifying Endpoint management API calls.
///
/// Never embeds raw server response text or Serde diagnostics so secrets cannot leak.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EndpointApiError {
    InvalidEndpointId,
    InvalidExpectedVersion,
    InvalidName,
    InvalidResponseJson,
    InvalidEndpointResponse(&'static str),
    Unauthorized { status: StatusCode },
    AccessDenied,
    RecentVerificationRequired,
    NotFound,
    VersionConflict,
    AlreadyRetired,
    NameConflict,
    ReflectedSecret,
}

impl fmt::Display for EndpointApiError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEndpointId => formatter.write_str(
                "invalid Endpoint ID: must be a non-empty identifier using only ASCII letters, digits, `.`, `_`, or `-`, and must not be `.` or contain `..`",
            ),
            Self::InvalidExpectedVersion => {
                formatter.write_str("invalid expected version: must be a positive integer (>= 1)")
            }
            Self::InvalidName => formatter.write_str(
                "invalid Endpoint name: must be 1 to 128 visible characters with no control characters",
            ),
            Self::InvalidResponseJson => {
                formatter.write_str("invalid JSON response from management server")
            }
            Self::InvalidEndpointResponse(reason) => write!(
                formatter,
                "invalid Endpoint response from management server: {reason}"
            ),
            Self::Unauthorized { status } => write!(
                formatter,
                "management session is unauthorized or revoked (HTTP {status}); run `runewarp cloud login` to sign in again"
            ),
            Self::AccessDenied => formatter.write_str(
                "access denied by management server (HTTP 403): this session does not have permission for this Endpoint",
            ),
            Self::RecentVerificationRequired => formatter.write_str(
                "this action requires recent verification (expired proof); run `runewarp cloud login` and explicitly retry the command",
            ),
            Self::NotFound => formatter.write_str("enrolled Endpoint not found"),
            Self::VersionConflict => formatter.write_str(
                "Endpoint changed concurrently (stale expected version); re-read the Endpoint and retry with its current version",
            ),
            Self::AlreadyRetired => formatter.write_str("Endpoint is already retired"),
            Self::NameConflict => {
                formatter.write_str("Endpoint name conflicts with an existing active Endpoint")
            }
            Self::ReflectedSecret => formatter.write_str(
                "management server response unexpectedly reflected the active bearer token",
            ),
        }
    }
}

impl std::error::Error for EndpointApiError {}

/// Validates an immutable Endpoint identifier before interpolating it into `/v1/endpoints/<id>`.
pub fn validate_endpoint_id(id: &str) -> Result<&str, EndpointApiError> {
    if id.is_empty()
        || id.len() > MAX_ENDPOINT_ID_LEN
        || id == "."
        || id.contains("..")
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(EndpointApiError::InvalidEndpointId);
    }
    Ok(id)
}

/// Validates an optimistic-concurrency version number (strictly >= 1).
pub fn validate_expected_version(version: u64) -> Result<u64, EndpointApiError> {
    if version == 0 {
        return Err(EndpointApiError::InvalidExpectedVersion);
    }
    Ok(version)
}

/// Derives a valid local `[peers]` alias from an Endpoint's current display name.
///
/// The returned value is always 1–63 lowercase ASCII letters, digits, or interior hyphens and
/// never starts with `rw1`.
pub fn suggest_local_peer_name(name: &str) -> String {
    let mut slug = String::with_capacity(name.len().min(MAX_PEER_ALIAS_LEN));
    let mut last_hyphen = true;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_hyphen = false;
        } else if !last_hyphen {
            slug.push('-');
            last_hyphen = true;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.is_empty() {
        return "peer".to_owned();
    }
    if slug.starts_with("rw1") {
        slug.insert_str(0, "peer-");
    }
    if slug.len() > MAX_PEER_ALIAS_LEN {
        slug.truncate(MAX_PEER_ALIAS_LEN);
        while slug.ends_with('-') {
            slug.pop();
        }
    }
    if slug.is_empty() {
        "peer".to_owned()
    } else {
        slug
    }
}

/// Builds a copyable local Peer entry for an active enrolled Endpoint.
pub fn build_local_peer_entry(name: &str, identity: &EndpointIdentity) -> LocalPeerEntry {
    let peer_name = suggest_local_peer_name(name);
    let full = identity.to_string();
    let toml = format!("[peers]\n{peer_name} = \"{full}\"");
    let flag = format!("--peer {peer_name}={full}");
    LocalPeerEntry {
        name: peer_name,
        endpoint_identity: full,
        toml,
        flag,
    }
}

/// Encodes a `PATCH /v1/endpoints/<id>` rename request body with an expected version.
pub(crate) fn encode_rename_endpoint_request_body(
    name: &str,
    expected_version: u64,
) -> Result<SensitiveBytes, EndpointApiError> {
    let valid_name = validate_installation_name(name).map_err(|_| EndpointApiError::InvalidName)?;
    let version = validate_expected_version(expected_version)?;

    #[derive(Serialize)]
    struct RenameRequest<'a> {
        name: &'a str,
        expected_version: u64,
    }

    let mut out = SensitiveBytes::empty();
    serde_json::to_writer(
        &mut out,
        &RenameRequest {
            name: &valid_name,
            expected_version: version,
        },
    )
    .map_err(|_| EndpointApiError::InvalidResponseJson)?;
    Ok(out)
}

/// Encodes a `POST /v1/endpoints/<id>/retire` request body bound to the rechecked version,
/// exact current name, and full `rw1...` identity.
pub(crate) fn encode_retire_endpoint_request_body(
    expected_version: u64,
    expected_name: &str,
    expected_identity: &EndpointIdentity,
) -> Result<SensitiveBytes, EndpointApiError> {
    let version = validate_expected_version(expected_version)?;
    let valid_name =
        validate_installation_name(expected_name).map_err(|_| EndpointApiError::InvalidName)?;

    #[derive(Serialize)]
    struct RetireRequest<'a> {
        expected_version: u64,
        expected_name: &'a str,
        expected_endpoint_identity: String,
    }

    let mut out = SensitiveBytes::empty();
    serde_json::to_writer(
        &mut out,
        &RetireRequest {
            expected_version: version,
            expected_name: &valid_name,
            expected_endpoint_identity: expected_identity.to_string(),
        },
    )
    .map_err(|_| EndpointApiError::InvalidResponseJson)?;
    Ok(out)
}

fn check_not_reflected(
    value: Option<&str>,
    active_token: Option<&AccessToken>,
) -> Result<(), EndpointApiError> {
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
        return Err(EndpointApiError::ReflectedSecret);
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawEndpointsListEnvelope {
    Wrapped { endpoints: Vec<RawManagedEndpoint> },
    List(Vec<RawManagedEndpoint>),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawEndpointEnvelope {
    Wrapped { endpoint: RawManagedEndpoint },
    Flat(RawManagedEndpoint),
}

#[derive(Deserialize)]
struct RawEndpointConnection {
    state: String,
    #[serde(default)]
    last_seen_at: Option<String>,
    #[serde(default)]
    detail: Option<String>,
}

#[derive(Deserialize)]
struct RawEndpointInventory {
    #[serde(default)]
    services: Vec<String>,
    #[serde(default)]
    freshness: Option<String>,
    #[serde(default)]
    reported_at: Option<String>,
}

#[derive(Deserialize)]
struct RawManagedEndpoint {
    #[serde(alias = "installation_id")]
    id: String,
    #[serde(alias = "installation_name")]
    name: String,
    version: u64,
    endpoint_identity: String,
    lifecycle: String,
    #[serde(default)]
    enforcement: Option<String>,
    #[serde(default)]
    connection: Option<RawEndpointConnection>,
    #[serde(default, alias = "inventory")]
    last_known_inventory: Option<RawEndpointInventory>,
    #[serde(default)]
    enrolled_at: Option<String>,
    #[serde(default)]
    retired_at: Option<String>,
}

fn parse_lifecycle(raw: &str) -> Result<EndpointLifecycle, EndpointApiError> {
    match raw.trim() {
        "active" => Ok(EndpointLifecycle::Active),
        "retired" => Ok(EndpointLifecycle::Retired),
        _ => Err(EndpointApiError::InvalidEndpointResponse(
            "unknown lifecycle state",
        )),
    }
}

fn parse_enforcement(raw: &str) -> Result<EndpointEnforcement, EndpointApiError> {
    match raw.trim() {
        "enforced" => Ok(EndpointEnforcement::Enforced),
        "pending" => Ok(EndpointEnforcement::Pending),
        _ => Err(EndpointApiError::InvalidEndpointResponse(
            "unknown enforcement state",
        )),
    }
}

fn parse_connection_state(raw: &str) -> Result<EndpointConnectionState, EndpointApiError> {
    match raw.trim() {
        "connected" => Ok(EndpointConnectionState::Connected),
        "disconnected" => Ok(EndpointConnectionState::Disconnected),
        "incompatible" | "confirmed_incompatibility" => Ok(EndpointConnectionState::Incompatible),
        "unknown_failure" | "unknown_connection_failure" => {
            Ok(EndpointConnectionState::UnknownFailure)
        }
        "never_connected" => Ok(EndpointConnectionState::NeverConnected),
        "unknown" => Ok(EndpointConnectionState::Unknown),
        _ => Err(EndpointApiError::InvalidEndpointResponse(
            "unknown connection state",
        )),
    }
}

fn parse_freshness(raw: &str) -> Result<InventoryFreshness, EndpointApiError> {
    match raw.trim() {
        "fresh" => Ok(InventoryFreshness::Fresh),
        "stale" => Ok(InventoryFreshness::Stale),
        "unknown" => Ok(InventoryFreshness::Unknown),
        _ => Err(EndpointApiError::InvalidEndpointResponse(
            "unknown inventory freshness",
        )),
    }
}

fn validate_raw_endpoint(
    raw: RawManagedEndpoint,
    active_token: Option<&AccessToken>,
) -> Result<ManagedEndpoint, EndpointApiError> {
    // Check raw strings for bearer token reflection before any sanitization.
    for candidate in [
        Some(raw.id.as_str()),
        Some(raw.name.as_str()),
        Some(raw.endpoint_identity.as_str()),
        Some(raw.lifecycle.as_str()),
        raw.enforcement.as_deref(),
        raw.enrolled_at.as_deref(),
        raw.retired_at.as_deref(),
    ] {
        check_not_reflected(candidate, active_token)?;
    }
    if let Some(conn) = &raw.connection {
        for candidate in [
            Some(conn.state.as_str()),
            conn.last_seen_at.as_deref(),
            conn.detail.as_deref(),
        ] {
            check_not_reflected(candidate, active_token)?;
        }
    }
    if let Some(inv) = &raw.last_known_inventory {
        for candidate in [inv.freshness.as_deref(), inv.reported_at.as_deref()] {
            check_not_reflected(candidate, active_token)?;
        }
        for svc in &inv.services {
            check_not_reflected(Some(svc.as_str()), active_token)?;
        }
    }

    let id = validate_endpoint_id(raw.id.trim())
        .map_err(|_| EndpointApiError::InvalidEndpointResponse("invalid Endpoint ID"))?
        .to_owned();
    let name = validate_installation_name(&raw.name)
        .map_err(|_| EndpointApiError::InvalidEndpointResponse("invalid Endpoint name"))?;
    let version = validate_expected_version(raw.version)
        .map_err(|_| EndpointApiError::InvalidEndpointResponse("invalid Endpoint version"))?;
    let endpoint_identity: EndpointIdentity = raw
        .endpoint_identity
        .trim()
        .parse()
        .map_err(|_| EndpointApiError::InvalidEndpointResponse("invalid Endpoint identity"))?;
    let lifecycle = parse_lifecycle(&raw.lifecycle)?;
    let enforcement = match raw.enforcement.as_deref() {
        Some(value) => Some(parse_enforcement(value)?),
        None => None,
    };

    let connection = match raw.connection {
        Some(conn) => {
            let state = parse_connection_state(&conn.state)?;
            let last_seen_at = conn.last_seen_at.as_deref().and_then(sanitize_display_text);
            let detail = conn.detail.as_deref().and_then(sanitize_display_text);
            check_not_reflected(last_seen_at.as_deref(), active_token)?;
            check_not_reflected(detail.as_deref(), active_token)?;
            EndpointConnectionStatus {
                state,
                last_seen_at,
                detail,
            }
        }
        None => EndpointConnectionStatus {
            state: EndpointConnectionState::Unknown,
            last_seen_at: None,
            detail: None,
        },
    };

    let last_known_inventory = match raw.last_known_inventory {
        Some(inv) => {
            let freshness = match inv.freshness.as_deref() {
                Some(value) => parse_freshness(value)?,
                None => InventoryFreshness::Unknown,
            };
            let reported_at = inv.reported_at.as_deref().and_then(sanitize_display_text);
            check_not_reflected(reported_at.as_deref(), active_token)?;
            let mut services = Vec::with_capacity(inv.services.len());
            for svc in inv.services {
                if let Some(clean) = sanitize_display_text(&svc) {
                    check_not_reflected(Some(clean.as_str()), active_token)?;
                    services.push(clean);
                }
            }
            EndpointInventory {
                services,
                freshness,
                reported_at,
            }
        }
        None => EndpointInventory {
            services: Vec::new(),
            freshness: InventoryFreshness::Unknown,
            reported_at: None,
        },
    };

    let enrolled_at = raw.enrolled_at.as_deref().and_then(sanitize_display_text);
    let retired_at = raw.retired_at.as_deref().and_then(sanitize_display_text);
    for sanitized in [
        Some(id.as_str()),
        Some(name.as_str()),
        enrolled_at.as_deref(),
        retired_at.as_deref(),
    ] {
        check_not_reflected(sanitized, active_token)?;
    }

    let comparison_fingerprint = endpoint_identity.comparison_fingerprint();
    let local_peer = match lifecycle {
        EndpointLifecycle::Active => {
            let entry = build_local_peer_entry(&name, &endpoint_identity);
            for derived in [
                entry.name.as_str(),
                entry.toml.as_str(),
                entry.flag.as_str(),
            ] {
                check_not_reflected(Some(derived), active_token)?;
            }
            Some(entry)
        }
        EndpointLifecycle::Retired => None,
    };

    Ok(ManagedEndpoint {
        id,
        name,
        version,
        endpoint_identity,
        comparison_fingerprint,
        lifecycle,
        enforcement,
        connection,
        last_known_inventory,
        enrolled_at,
        retired_at,
        local_peer,
    })
}

/// Parses and validates a `GET /v1/endpoints` JSON response, rejecting reflected bearer tokens.
pub fn parse_endpoints_list_response_checked(
    body: &[u8],
    active_token: Option<&AccessToken>,
) -> Result<Vec<ManagedEndpoint>, EndpointApiError> {
    let envelope: RawEndpointsListEnvelope =
        serde_json::from_slice(body).map_err(|_| EndpointApiError::InvalidResponseJson)?;
    let raw_list = match envelope {
        RawEndpointsListEnvelope::Wrapped { endpoints }
        | RawEndpointsListEnvelope::List(endpoints) => endpoints,
    };

    let mut endpoints = Vec::with_capacity(raw_list.len());
    for raw in raw_list {
        endpoints.push(validate_raw_endpoint(raw, active_token)?);
    }
    Ok(endpoints)
}

/// Parses and validates a single Endpoint JSON response (`GET /v1/endpoints/<id>` or
/// `PATCH /v1/endpoints/<id>`), optionally verifying that the returned immutable ID matches
/// `expected_id`.
pub fn parse_endpoint_response_checked(
    body: &[u8],
    expected_id: Option<&str>,
    active_token: Option<&AccessToken>,
) -> Result<ManagedEndpoint, EndpointApiError> {
    let envelope: RawEndpointEnvelope =
        serde_json::from_slice(body).map_err(|_| EndpointApiError::InvalidResponseJson)?;
    let raw = match envelope {
        RawEndpointEnvelope::Wrapped { endpoint } | RawEndpointEnvelope::Flat(endpoint) => endpoint,
    };
    let endpoint = validate_raw_endpoint(raw, active_token)?;
    if let Some(expected) = expected_id
        && endpoint.id != expected
    {
        return Err(EndpointApiError::InvalidEndpointResponse(
            "returned Endpoint ID does not match requested ID",
        ));
    }
    Ok(endpoint)
}

/// Parses and validates a `POST /v1/endpoints/<id>/retire` response (`200 OK` or `202 Accepted`).
///
/// Verifies that the returned immutable ID and `rw1...` fingerprint match the confirmed target
/// and that the Endpoint lifecycle is `retired`. When the server returns `202 Accepted` without
/// an explicit `enforcement` field, defaults `enforcement` to `pending`.
pub fn parse_retire_endpoint_response_checked(
    body: &[u8],
    status: StatusCode,
    expected_id: &str,
    expected_identity: &EndpointIdentity,
    active_token: Option<&AccessToken>,
) -> Result<ManagedEndpoint, EndpointApiError> {
    let mut endpoint = parse_endpoint_response_checked(body, Some(expected_id), active_token)?;
    if &endpoint.endpoint_identity != expected_identity {
        return Err(EndpointApiError::InvalidEndpointResponse(
            "returned Endpoint identity does not match confirmed identity",
        ));
    }
    if endpoint.lifecycle != EndpointLifecycle::Retired {
        return Err(EndpointApiError::InvalidEndpointResponse(
            "retire response did not report retired lifecycle",
        ));
    }
    if status == StatusCode::ACCEPTED {
        if endpoint.enforcement == Some(EndpointEnforcement::Enforced) {
            return Err(EndpointApiError::InvalidEndpointResponse(
                "202 Accepted retire response cannot report enforced status",
            ));
        }
        if endpoint.enforcement.is_none() {
            endpoint.enforcement = Some(EndpointEnforcement::Pending);
        }
    }
    Ok(endpoint)
}

#[derive(Deserialize)]
struct RawEndpointErrorBody {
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

/// Classifies non-2xx Endpoint management API errors without echoing arbitrary server text.
pub fn classify_endpoint_error(status: StatusCode, body: &[u8]) -> EndpointApiError {
    let code = serde_json::from_slice::<RawEndpointErrorBody>(body)
        .ok()
        .and_then(|parsed| parsed.error.or(parsed.code));

    if let Some(ref code) = code {
        if is_step_up_or_expired_proof_code(code) {
            return EndpointApiError::RecentVerificationRequired;
        }
        if code.eq_ignore_ascii_case("already_retired")
            || code.eq_ignore_ascii_case("endpoint_retired")
            || code.eq_ignore_ascii_case("installation_retired")
        {
            return EndpointApiError::AlreadyRetired;
        }
        if code.eq_ignore_ascii_case("version_conflict")
            || code.eq_ignore_ascii_case("stale_version")
            || code.eq_ignore_ascii_case("precondition_failed")
        {
            return EndpointApiError::VersionConflict;
        }
        if code.eq_ignore_ascii_case("name_conflict") || code.eq_ignore_ascii_case("alias_in_use") {
            return EndpointApiError::NameConflict;
        }
    }

    match status {
        StatusCode::UNAUTHORIZED => EndpointApiError::Unauthorized { status },
        StatusCode::FORBIDDEN => EndpointApiError::AccessDenied,
        StatusCode::NOT_FOUND => EndpointApiError::NotFound,
        StatusCode::CONFLICT | StatusCode::PRECONDITION_FAILED => EndpointApiError::VersionConflict,
        _ => EndpointApiError::InvalidEndpointResponse("unexpected management server error"),
    }
}

#[cfg(test)]
mod tests {
    use http::StatusCode;
    use serde_json::json;

    use super::{
        EndpointApiError, EndpointConnectionState, EndpointEnforcement, EndpointLifecycle,
        InventoryFreshness, build_local_peer_entry, classify_endpoint_error,
        parse_endpoint_response_checked, parse_endpoints_list_response_checked,
        parse_retire_endpoint_response_checked, suggest_local_peer_name, validate_endpoint_id,
        validate_expected_version,
    };
    use crate::EndpointIdentity;
    use crate::cloud::AccessToken;

    const KEY_A: &str = "rw1faak775mpuxjhy0f9j99ma4yfcqjx3t83x4ummcpydzk0zdtehhsxsqd7a";
    const KEY_B: &str = "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md";

    #[test]
    fn validates_endpoint_id_and_expected_version() {
        for valid in [
            "inst_01",
            "ep-abc-123",
            "0195f1e2-3a4b-7c8d-9e0f-123456789abc",
            "endpoint.v1",
        ] {
            assert_eq!(validate_endpoint_id(valid).unwrap(), valid);
        }

        for invalid in [
            "",
            ".",
            "..",
            "../other",
            "a/b",
            "a\\b",
            "a..b",
            "ep?x=1",
            "ep#frag",
            "ep%2f1",
            "ep;id",
            "ep id",
            "ep\nid",
            "ep\x1b[31m",
            "non-ascii-\u{00e9}",
        ] {
            assert_eq!(
                validate_endpoint_id(invalid).unwrap_err(),
                EndpointApiError::InvalidEndpointId,
                "expected invalid endpoint id for {invalid:?}"
            );
        }

        assert_eq!(
            validate_expected_version(0).unwrap_err(),
            EndpointApiError::InvalidExpectedVersion
        );
        assert_eq!(validate_expected_version(1).unwrap(), 1);
    }

    #[test]
    fn suggests_valid_local_peer_names_and_builds_copyable_peer_entries() {
        assert_eq!(suggest_local_peer_name("home"), "home");
        assert_eq!(suggest_local_peer_name("Home Lab 01"), "home-lab-01");
        assert_eq!(suggest_local_peer_name("rw1-office"), "peer-rw1-office");
        assert_eq!(suggest_local_peer_name("..."), "peer");

        let long = format!("a{}", "b".repeat(80));
        let suggested = suggest_local_peer_name(&long);
        assert!(suggested.len() <= 63);
        assert!(!suggested.ends_with('-'));

        let id: EndpointIdentity = KEY_A.parse().unwrap();
        let entry = build_local_peer_entry("Home Server", &id);
        assert_eq!(entry.name, "home-server");
        assert_eq!(entry.endpoint_identity, KEY_A);
        assert_eq!(entry.toml, format!("[peers]\nhome-server = \"{KEY_A}\""));
        assert_eq!(entry.flag, format!("--peer home-server={KEY_A}"));
    }

    #[test]
    fn parses_list_distinguishing_inventory_freshness_incompatibility_retirement_and_unknown_failure()
     {
        let body = serde_json::to_vec(&json!({
            "endpoints": [
                {
                    "id": "inst_01",
                    "name": "home",
                    "version": 3,
                    "endpoint_identity": KEY_A,
                    "lifecycle": "active",
                    "connection": {
                        "state": "connected",
                        "last_seen_at": "2026-12-27T10:00:00Z"
                    },
                    "last_known_inventory": {
                        "services": ["ssh", "web"],
                        "freshness": "fresh",
                        "reported_at": "2026-12-27T09:59:45Z"
                    },
                    "enrolled_at": "2026-12-20T01:00:00Z"
                },
                {
                    "id": "inst_02",
                    "name": "office",
                    "version": 2,
                    "endpoint_identity": KEY_B,
                    "lifecycle": "active",
                    "connection": {
                        "state": "incompatible",
                        "last_seen_at": "2026-12-27T08:00:00Z",
                        "detail": "contract marker mismatch\x1b[31m"
                    },
                    "last_known_inventory": {
                        "services": ["db"],
                        "freshness": "stale",
                        "reported_at": "2026-12-26T12:00:00Z"
                    }
                },
                {
                    "id": "inst_03",
                    "name": "edge",
                    "version": 4,
                    "endpoint_identity": KEY_B,
                    "lifecycle": "active",
                    "connection": {
                        "state": "unknown_failure",
                        "last_seen_at": "2026-12-27T07:00:00Z"
                    },
                    "last_known_inventory": {
                        "services": [],
                        "freshness": "unknown"
                    }
                },
                {
                    "id": "inst_04",
                    "name": "home",
                    "version": 5,
                    "endpoint_identity": KEY_A,
                    "lifecycle": "retired",
                    "enforcement": "pending",
                    "connection": {
                        "state": "disconnected",
                        "last_seen_at": "2026-12-27T09:00:00Z"
                    },
                    "retired_at": "2026-12-27T10:05:00Z"
                }
            ]
        }))
        .unwrap();

        let endpoints = parse_endpoints_list_response_checked(&body, None).unwrap();
        assert_eq!(endpoints.len(), 4);

        assert_eq!(endpoints[0].lifecycle, EndpointLifecycle::Active);
        assert_eq!(
            endpoints[0].connection.state,
            EndpointConnectionState::Connected
        );
        assert_eq!(
            endpoints[0].last_known_inventory.freshness,
            InventoryFreshness::Fresh
        );
        assert_eq!(
            endpoints[0].last_known_inventory.services,
            vec!["ssh", "web"]
        );
        assert!(endpoints[0].local_peer.is_some());

        assert_eq!(
            endpoints[1].connection.state,
            EndpointConnectionState::Incompatible
        );
        assert_eq!(
            endpoints[1].connection.detail.as_deref(),
            Some("contract marker mismatch[31m")
        );
        assert_eq!(
            endpoints[1].last_known_inventory.freshness,
            InventoryFreshness::Stale
        );

        assert_eq!(
            endpoints[2].connection.state,
            EndpointConnectionState::UnknownFailure
        );
        assert_eq!(
            endpoints[2].last_known_inventory.freshness,
            InventoryFreshness::Unknown
        );

        assert_eq!(endpoints[3].lifecycle, EndpointLifecycle::Retired);
        assert_eq!(endpoints[3].enforcement, Some(EndpointEnforcement::Pending));
        assert!(endpoints[3].local_peer.is_none());
    }

    #[test]
    fn rejects_reflected_bearer_token_and_mismatched_retire_response() {
        let token = AccessToken::new("rw_tok_secret_ep_reflect".to_owned()).unwrap();
        let reflected = serde_json::to_vec(&json!({
            "endpoint": {
                "id": "inst_01",
                "name": "home",
                "version": 1,
                "endpoint_identity": KEY_A,
                "lifecycle": "active",
                "connection": {
                    "state": "connected",
                    "detail": "rw_tok_\x1bsecret_ep_reflect"
                }
            }
        }))
        .unwrap();
        assert_eq!(
            parse_endpoint_response_checked(&reflected, Some("inst_01"), Some(&token)).unwrap_err(),
            EndpointApiError::ReflectedSecret
        );

        let wrong_id = serde_json::to_vec(&json!({
            "id": "inst_other",
            "name": "home",
            "version": 2,
            "endpoint_identity": KEY_A,
            "lifecycle": "retired"
        }))
        .unwrap();
        let id_a: EndpointIdentity = KEY_A.parse().unwrap();
        assert!(matches!(
            parse_retire_endpoint_response_checked(
                &wrong_id,
                StatusCode::ACCEPTED,
                "inst_01",
                &id_a,
                None
            ),
            Err(EndpointApiError::InvalidEndpointResponse(_))
        ));

        // Derived local Peer alias matching the active bearer token must be rejected.
        let alias_token = AccessToken::new("secret-token-123".to_owned()).unwrap();
        let alias_reflected = serde_json::to_vec(&json!({
            "endpoint": {
                "id": "inst_01",
                "name": "SECRET TOKEN 123",
                "version": 1,
                "endpoint_identity": KEY_A,
                "lifecycle": "active"
            }
        }))
        .unwrap();
        assert_eq!(
            parse_endpoint_response_checked(&alias_reflected, Some("inst_01"), Some(&alias_token))
                .unwrap_err(),
            EndpointApiError::ReflectedSecret
        );

        // Omitted connection metadata stays unknown rather than fabricating never_connected.
        let omitted_conn = serde_json::to_vec(&json!({
            "id": "inst_01",
            "name": "home",
            "version": 1,
            "endpoint_identity": KEY_A,
            "lifecycle": "active"
        }))
        .unwrap();
        let parsed_omitted =
            parse_endpoint_response_checked(&omitted_conn, Some("inst_01"), None).unwrap();
        assert_eq!(
            parsed_omitted.connection.state,
            EndpointConnectionState::Unknown
        );

        // 202 Accepted with explicit enforcement="enforced" is contradictory and rejected.
        let contradictory = serde_json::to_vec(&json!({
            "id": "inst_01",
            "name": "home",
            "version": 2,
            "endpoint_identity": KEY_A,
            "lifecycle": "retired",
            "enforcement": "enforced"
        }))
        .unwrap();
        assert!(matches!(
            parse_retire_endpoint_response_checked(
                &contradictory,
                StatusCode::ACCEPTED,
                "inst_01",
                &id_a,
                None
            ),
            Err(EndpointApiError::InvalidEndpointResponse(_))
        ));

        let accepted = serde_json::to_vec(&json!({
            "id": "inst_01",
            "name": "home",
            "version": 2,
            "endpoint_identity": KEY_A,
            "lifecycle": "retired"
        }))
        .unwrap();
        let parsed = parse_retire_endpoint_response_checked(
            &accepted,
            StatusCode::ACCEPTED,
            "inst_01",
            &id_a,
            None,
        )
        .unwrap();
        assert_eq!(parsed.enforcement, Some(EndpointEnforcement::Pending));
    }

    #[test]
    fn classifies_expired_proof_denied_access_and_conflicts_without_leaking_secrets() {
        for body in [
            br#"{"error":"expired_proof"}"#.as_slice(),
            br#"{"code":"proof_expired"}"#.as_slice(),
            br#"{"error":"recent_verification_required"}"#.as_slice(),
            br#"{"code":"step_up_required"}"#.as_slice(),
        ] {
            assert_eq!(
                classify_endpoint_error(StatusCode::FORBIDDEN, body),
                EndpointApiError::RecentVerificationRequired
            );
            assert_eq!(
                classify_endpoint_error(StatusCode::UNAUTHORIZED, body),
                EndpointApiError::RecentVerificationRequired
            );
        }

        let sentinel = "rw_tok_must_not_leak_in_err";
        let denied_body = format!(r#"{{"error":"access_denied","detail":"{sentinel}"}}"#);
        let denied = classify_endpoint_error(StatusCode::FORBIDDEN, denied_body.as_bytes());
        assert_eq!(denied, EndpointApiError::AccessDenied);
        assert!(!denied.to_string().contains(sentinel));

        assert_eq!(
            classify_endpoint_error(
                StatusCode::CONFLICT,
                br#"{"error":"stale_version","message":"secret"}"#
            ),
            EndpointApiError::VersionConflict
        );
        assert_eq!(
            classify_endpoint_error(StatusCode::CONFLICT, br#"{"error":"already_retired"}"#),
            EndpointApiError::AlreadyRetired
        );
        assert_eq!(
            classify_endpoint_error(StatusCode::NOT_FOUND, b""),
            EndpointApiError::NotFound
        );
    }
}
