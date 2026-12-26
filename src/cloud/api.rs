use std::fmt;

use http::StatusCode;
use serde::{Deserialize, Serialize};

use super::token::AccessToken;

/// Maximum accepted length for a management session identifier.
pub const MAX_SESSION_ID_LEN: usize = 256;

/// Verified Account and User identity returned by `GET /v1/account`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AccountIdentity {
    pub account_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_name: Option<String>,
    pub user_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

/// One active management session returned by `GET /v1/sessions`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ManagementSession {
    pub id: String,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
    pub current: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_label: Option<String>,
}

/// Errors from validating or parsing authenticated management API calls.
///
/// Never embeds raw server response text or Serde diagnostics so secrets cannot leak.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManagementApiError {
    InvalidSessionId,
    InvalidResponseJson,
    InvalidAccountResponse(&'static str),
    InvalidSessionsResponse(&'static str),
    Unauthorized { status: StatusCode },
    RecentVerificationRequired,
    SessionNotFound,
    ReflectedSecret,
}

impl fmt::Display for ManagementApiError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSessionId => formatter.write_str(
                "invalid session ID: must be a non-empty identifier using only ASCII letters, digits, `.`, `_`, or `-`, and must not be `.`, `..`, or `current`",
            ),
            Self::InvalidResponseJson => {
                formatter.write_str("invalid JSON response from management server")
            }
            Self::InvalidAccountResponse(reason) => {
                write!(
                    formatter,
                    "invalid account response from management server: {reason}"
                )
            }
            Self::InvalidSessionsResponse(reason) => {
                write!(
                    formatter,
                    "invalid sessions response from management server: {reason}"
                )
            }
            Self::Unauthorized { status } => write!(
                formatter,
                "management session is unauthorized or revoked (HTTP {status}); run `runewarp cloud login` to sign in again"
            ),
            Self::RecentVerificationRequired => formatter.write_str(
                "this action requires recent verification; run `runewarp cloud login` and retry the command",
            ),
            Self::SessionNotFound => formatter.write_str("management session not found"),
            Self::ReflectedSecret => formatter.write_str(
                "management server response unexpectedly reflected the active bearer token",
            ),
        }
    }
}

impl std::error::Error for ManagementApiError {}

/// Validates a management session identifier before interpolating it into `/v1/sessions/<id>` or
/// displaying it in retry guidance.
///
/// Allows only non-empty ASCII identifiers composed of `[A-Za-z0-9._-]` up to 256 bytes, and
/// rejects `.`, `..` (anywhere), and `current` (case-insensitively) so `session revoke` cannot
/// traverse paths, inject shell syntax, or hit `DELETE /v1/sessions/current`.
pub fn validate_session_id(id: &str) -> Result<&str, ManagementApiError> {
    if id.is_empty()
        || id.len() > MAX_SESSION_ID_LEN
        || id == "."
        || id.contains("..")
        || id.eq_ignore_ascii_case("current")
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(ManagementApiError::InvalidSessionId);
    }
    Ok(id)
}

/// Sanitizes untrusted server-supplied text for safe terminal display by removing control
/// characters and Unicode bidirectional formatting controls.
pub fn sanitize_display_text(value: &str) -> Option<String> {
    let cleaned: String = value
        .chars()
        .filter(|&ch| !ch.is_control() && !is_bidi_control(ch))
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

fn require_clean_field(
    value: Option<String>,
    reason: &'static str,
) -> Result<String, &'static str> {
    let Some(raw) = value else {
        return Err(reason);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || is_bidi_control(ch))
    {
        return Err(reason);
    }
    Ok(trimmed.to_owned())
}

#[derive(Deserialize)]
struct RawAccountObject {
    id: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize)]
struct RawUserObject {
    id: Option<String>,
    email: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize)]
struct RawAccountResponse {
    account: Option<RawAccountObject>,
    user: Option<RawUserObject>,
    account_id: Option<String>,
    account_name: Option<String>,
    user_id: Option<String>,
    user_email: Option<String>,
    email: Option<String>,
    user_name: Option<String>,
    session_id: Option<String>,
}

fn check_not_reflected(
    value: Option<&str>,
    active_token: Option<&AccessToken>,
) -> Result<(), ManagementApiError> {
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
        return Err(ManagementApiError::ReflectedSecret);
    }
    Ok(())
}

/// Parses and validates a `GET /v1/account` JSON response.
///
/// Serde diagnostics are intentionally discarded so malformed responses never leak secrets.
pub fn parse_account_response(body: &[u8]) -> Result<AccountIdentity, ManagementApiError> {
    parse_account_response_checked(body, None)
}

/// Parses and validates a `GET /v1/account` JSON response, additionally rejecting any response
/// that reflects `active_token` (either raw or after terminal display sanitization).
pub fn parse_account_response_checked(
    body: &[u8],
    active_token: Option<&AccessToken>,
) -> Result<AccountIdentity, ManagementApiError> {
    let raw: RawAccountResponse =
        serde_json::from_slice(body).map_err(|_| ManagementApiError::InvalidResponseJson)?;

    let (nested_account_id, nested_account_name) = match raw.account {
        Some(account) => (account.id, account.name),
        None => (None, None),
    };
    let (nested_user_id, nested_user_email, nested_user_name) = match raw.user {
        Some(user) => (user.id, user.email, user.name),
        None => (None, None, None),
    };

    for candidate in [
        nested_account_id.as_deref(),
        nested_account_name.as_deref(),
        nested_user_id.as_deref(),
        nested_user_email.as_deref(),
        nested_user_name.as_deref(),
        raw.account_id.as_deref(),
        raw.account_name.as_deref(),
        raw.user_id.as_deref(),
        raw.user_email.as_deref(),
        raw.email.as_deref(),
        raw.user_name.as_deref(),
        raw.session_id.as_deref(),
    ] {
        check_not_reflected(candidate, active_token)?;
    }

    let account_id = require_clean_field(
        nested_account_id.or(raw.account_id),
        "missing or invalid account ID",
    )
    .map_err(ManagementApiError::InvalidAccountResponse)?;
    let user_id = require_clean_field(nested_user_id.or(raw.user_id), "missing or invalid user ID")
        .map_err(ManagementApiError::InvalidAccountResponse)?;

    let account_name = nested_account_name
        .or(raw.account_name)
        .as_deref()
        .and_then(sanitize_display_text);
    let user_email = nested_user_email
        .or(raw.user_email)
        .or(raw.email)
        .as_deref()
        .and_then(sanitize_display_text);
    let user_name = nested_user_name
        .or(raw.user_name)
        .as_deref()
        .and_then(sanitize_display_text);
    let session_id = raw
        .session_id
        .as_deref()
        .and_then(|value| validate_session_id(value.trim()).ok())
        .map(str::to_owned);

    for sanitized in [
        Some(account_id.as_str()),
        account_name.as_deref(),
        Some(user_id.as_str()),
        user_email.as_deref(),
        user_name.as_deref(),
        session_id.as_deref(),
    ] {
        check_not_reflected(sanitized, active_token)?;
    }

    Ok(AccountIdentity {
        account_id,
        account_name,
        user_id,
        user_email,
        user_name,
        session_id,
    })
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawSessionsEnvelope {
    Wrapped { sessions: Vec<RawManagementSession> },
    List(Vec<RawManagementSession>),
}

#[derive(Deserialize)]
struct RawManagementSession {
    #[serde(alias = "session_id")]
    id: String,
    created_at: String,
    #[serde(default)]
    last_used_at: Option<String>,
    #[serde(default, alias = "is_current")]
    current: bool,
    #[serde(default, alias = "label", alias = "device_name")]
    device_label: Option<String>,
}

/// Parses and validates a `GET /v1/sessions` JSON response.
///
/// Serde diagnostics are intentionally discarded so malformed responses never leak secrets.
pub fn parse_sessions_response(body: &[u8]) -> Result<Vec<ManagementSession>, ManagementApiError> {
    parse_sessions_response_checked(body, None)
}

/// Parses and validates a `GET /v1/sessions` JSON response, additionally rejecting any response
/// that reflects `active_token` (either raw or after terminal display sanitization).
pub fn parse_sessions_response_checked(
    body: &[u8],
    active_token: Option<&AccessToken>,
) -> Result<Vec<ManagementSession>, ManagementApiError> {
    let envelope: RawSessionsEnvelope =
        serde_json::from_slice(body).map_err(|_| ManagementApiError::InvalidResponseJson)?;
    let raw_sessions = match envelope {
        RawSessionsEnvelope::Wrapped { sessions } | RawSessionsEnvelope::List(sessions) => sessions,
    };

    let mut sessions = Vec::with_capacity(raw_sessions.len());
    for raw in raw_sessions {
        for candidate in [
            Some(raw.id.as_str()),
            Some(raw.created_at.as_str()),
            raw.last_used_at.as_deref(),
            raw.device_label.as_deref(),
        ] {
            check_not_reflected(candidate, active_token)?;
        }

        let id = validate_session_id(raw.id.trim())
            .map_err(|_| ManagementApiError::InvalidSessionsResponse("invalid session ID"))?
            .to_owned();
        let created_at = require_clean_field(Some(raw.created_at), "missing or invalid created_at")
            .map_err(ManagementApiError::InvalidSessionsResponse)?;
        let last_used_at = raw.last_used_at.as_deref().and_then(sanitize_display_text);
        let device_label = raw.device_label.as_deref().and_then(sanitize_display_text);

        for sanitized in [
            Some(id.as_str()),
            Some(created_at.as_str()),
            last_used_at.as_deref(),
            device_label.as_deref(),
        ] {
            check_not_reflected(sanitized, active_token)?;
        }

        sessions.push(ManagementSession {
            id,
            created_at,
            last_used_at,
            current: raw.current,
            device_label,
        });
    }

    Ok(sessions)
}

#[derive(Deserialize)]
struct RawAuthErrorBody {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

fn is_recent_verification_code(code: &str) -> bool {
    code.eq_ignore_ascii_case("recent_verification_required")
        || code.eq_ignore_ascii_case("fresh_verification_required")
        || code.eq_ignore_ascii_case("step_up_required")
}

/// Classifies an HTTP 401 or 403 management response into either a structured
/// recent-verification challenge or a general unauthorized/revoked error without echoing
/// arbitrary server text.
pub fn classify_auth_error(status: StatusCode, body: &[u8]) -> ManagementApiError {
    if let Ok(parsed) = serde_json::from_slice::<RawAuthErrorBody>(body)
        && (parsed
            .error
            .as_deref()
            .is_some_and(is_recent_verification_code)
            || parsed
                .code
                .as_deref()
                .is_some_and(is_recent_verification_code))
    {
        return ManagementApiError::RecentVerificationRequired;
    }
    ManagementApiError::Unauthorized { status }
}

#[cfg(test)]
mod tests {
    use http::StatusCode;
    use serde_json::json;

    use super::{
        ManagementApiError, classify_auth_error, parse_account_response, parse_sessions_response,
        sanitize_display_text, validate_session_id,
    };

    #[test]
    fn validate_session_id_accepts_safe_segments_and_rejects_traversal_and_control_chars() {
        for valid in [
            "sess_01",
            "sess-abc-123",
            "0195f1e2-3a4b-7c8d-9e0f-123456789abc",
            "session.v1",
        ] {
            assert_eq!(validate_session_id(valid).unwrap(), valid);
        }

        for invalid in [
            "",
            ".",
            "..",
            "current",
            "CURRENT",
            "Current",
            "../other",
            "a/b",
            "a\\b",
            "a..b",
            "sess?foo=bar",
            "sess#frag",
            "sess%2fother",
            "sess;id",
            "sess$(id)",
            "sess`id`",
            "sess'id",
            "sess\"id",
            "sess id",
            "sess\nid",
            "sess\tid",
            "sess\x1b[31m",
            "sess\0id",
            "non-ascii-\u{00e9}",
        ] {
            assert_eq!(
                validate_session_id(invalid).unwrap_err(),
                ManagementApiError::InvalidSessionId,
                "expected invalid session id for {invalid:?}"
            );
        }

        let oversized = "a".repeat(super::MAX_SESSION_ID_LEN + 1);
        assert_eq!(
            validate_session_id(&oversized).unwrap_err(),
            ManagementApiError::InvalidSessionId
        );
    }

    #[test]
    fn parses_nested_and_flat_account_responses_and_sanitizes_malformed_json() {
        let nested = serde_json::to_vec(&json!({
            "account": { "id": "acct_01", "name": "Acme\x1b[31m Corp" },
            "user": { "id": "usr_01", "email": "alice@example.com", "name": "Alice\r\n" },
            "session_id": "sess_01"
        }))
        .unwrap();
        let parsed = parse_account_response(&nested).unwrap();
        assert_eq!(parsed.account_id, "acct_01");
        assert_eq!(parsed.account_name.as_deref(), Some("Acme[31m Corp"));
        assert_eq!(parsed.user_id, "usr_01");
        assert_eq!(parsed.user_email.as_deref(), Some("alice@example.com"));
        assert_eq!(parsed.user_name.as_deref(), Some("Alice"));
        assert_eq!(parsed.session_id.as_deref(), Some("sess_01"));

        let flat = serde_json::to_vec(&json!({
            "account_id": "acct_02",
            "user_id": "usr_02",
            "email": "bob@example.com"
        }))
        .unwrap();
        let parsed_flat = parse_account_response(&flat).unwrap();
        assert_eq!(parsed_flat.account_id, "acct_02");
        assert_eq!(parsed_flat.user_id, "usr_02");
        assert_eq!(parsed_flat.user_email.as_deref(), Some("bob@example.com"));

        // Malformed JSON containing a sentinel secret must never echo it in Display output.
        let sentinel = "rw_secret_bearer_token_99887766";
        let malformed = format!(r#"{{"account_id":123,"secret":"{sentinel}"}}"#);
        let err = parse_account_response(malformed.as_bytes()).unwrap_err();
        assert_eq!(err, ManagementApiError::InvalidResponseJson);
        assert!(!err.to_string().contains(sentinel));
    }

    #[test]
    fn parses_sessions_response_and_sanitizes_device_labels() {
        let body = serde_json::to_vec(&json!({
            "sessions": [
                {
                    "id": "sess_current",
                    "created_at": "2026-12-26T05:00:00Z",
                    "last_used_at": "2026-12-26T05:30:00Z",
                    "current": true,
                    "device_label": "macbook\x1b[2J\u{202E}-pro\r\n"
                },
                {
                    "session_id": "sess_other",
                    "created_at": "2026-12-25T10:00:00Z",
                    "current": false,
                    "device_label": "   "
                }
            ]
        }))
        .unwrap();

        let sessions = parse_sessions_response(&body).unwrap();
        assert_eq!(sessions.len(), 2);
        assert_eq!(sessions[0].id, "sess_current");
        assert!(sessions[0].current);
        assert_eq!(sessions[0].created_at, "2026-12-26T05:00:00Z");
        assert_eq!(
            sessions[0].last_used_at.as_deref(),
            Some("2026-12-26T05:30:00Z")
        );
        assert_eq!(sessions[0].device_label.as_deref(), Some("macbook[2J-pro"));

        assert_eq!(sessions[1].id, "sess_other");
        assert!(!sessions[1].current);
        assert!(sessions[1].last_used_at.is_none());
        assert!(sessions[1].device_label.is_none());

        assert_eq!(sanitize_display_text("\x1b\r\n\u{202E}"), None);
    }

    #[test]
    fn classifies_recent_verification_challenges_and_sanitizes_auth_errors() {
        for body in [
            br#"{"error":"recent_verification_required"}"#.as_slice(),
            br#"{"code":"fresh_verification_required"}"#.as_slice(),
            br#"{"error":"step_up_required","message":"sensitive detail"}"#.as_slice(),
        ] {
            assert_eq!(
                classify_auth_error(StatusCode::FORBIDDEN, body),
                ManagementApiError::RecentVerificationRequired
            );
            assert_eq!(
                classify_auth_error(StatusCode::UNAUTHORIZED, body),
                ManagementApiError::RecentVerificationRequired
            );
        }

        let sentinel = "rw_secret_reflected_token_abc";
        let unknown = format!(r#"{{"error":"{sentinel}"}}"#);
        let err = classify_auth_error(StatusCode::UNAUTHORIZED, unknown.as_bytes());
        assert_eq!(
            err,
            ManagementApiError::Unauthorized {
                status: StatusCode::UNAUTHORIZED
            }
        );
        assert!(!err.to_string().contains(sentinel));
    }

    #[test]
    fn rejects_reflected_bearer_token_in_account_and_sessions_raw_and_post_sanitization() {
        let token = super::AccessToken::new("rw_tok_secret_reflect_999".to_owned()).unwrap();

        // Raw reflection in account name
        let acct_raw = serde_json::to_vec(&json!({
            "account": { "id": "acct_01", "name": "prefix rw_tok_secret_reflect_999 suffix" },
            "user": { "id": "usr_01" }
        }))
        .unwrap();
        assert_eq!(
            super::parse_account_response_checked(&acct_raw, Some(&token)).unwrap_err(),
            ManagementApiError::ReflectedSecret
        );

        // Post-sanitization reflection (split by control char that sanitizer strips)
        let acct_sanitized = serde_json::to_vec(&json!({
            "account": { "id": "acct_01" },
            "user": { "id": "usr_01", "name": "rw_tok_secret_\x1breflect_999" }
        }))
        .unwrap();
        assert_eq!(
            super::parse_account_response_checked(&acct_sanitized, Some(&token)).unwrap_err(),
            ManagementApiError::ReflectedSecret
        );

        // Raw and post-sanitization reflection in sessions device_label
        let sess_raw = serde_json::to_vec(&json!({
            "sessions": [{
                "id": "sess_01",
                "created_at": "2026-12-26T05:00:00Z",
                "current": true,
                "device_label": "rw_tok_secret_reflect_999"
            }]
        }))
        .unwrap();
        assert_eq!(
            super::parse_sessions_response_checked(&sess_raw, Some(&token)).unwrap_err(),
            ManagementApiError::ReflectedSecret
        );

        let sess_sanitized = serde_json::to_vec(&json!({
            "sessions": [{
                "id": "sess_01",
                "created_at": "2026-12-26T05:00:00Z",
                "current": true,
                "device_label": "rw_tok_\x1bsecret_reflect_999"
            }]
        }))
        .unwrap();
        assert_eq!(
            super::parse_sessions_response_checked(&sess_sanitized, Some(&token)).unwrap_err(),
            ManagementApiError::ReflectedSecret
        );
    }
}
