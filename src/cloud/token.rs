use std::fmt;
use std::future::Future;
use std::sync::atomic::{Ordering, compiler_fence};
use std::time::{Duration, Instant};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::client::ManagementClientError;
use super::device::{CLI_OAUTH_CLIENT_ID, DeviceCode, SensitiveBytes};

/// RFC 8628 Section 3.4 device code grant type.
pub const DEVICE_CODE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// RFC 8628 Section 3.5 increment added to the polling interval on every `slow_down`.
pub const SLOW_DOWN_INCREMENT_SECS: u64 = 5;

/// Upper bound on transient transport backoff during token polling (in advertised seconds).
pub const MAX_TRANSIENT_BACKOFF_SECS: u64 = 30;

/// Opaque bearer access token returned by the management token endpoint.
///
/// Redacted in `Debug`, never implements `Display`, and zeroes its buffer on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct AccessToken(Vec<u8>);

impl AccessToken {
    /// Creates an [`AccessToken`] after verifying it is non-empty and contains no whitespace or
    /// control characters.
    pub fn new(raw: String) -> Result<Self, TokenPollError> {
        let token = Self(raw.into_bytes());
        token.validate()?;
        Ok(token)
    }

    /// Validates the token bytes in place without copying into an unprotected `String`.
    pub(crate) fn validate(&self) -> Result<(), TokenPollError> {
        if self.0.is_empty() {
            return Err(TokenPollError::InvalidAccessToken);
        }
        if self
            .0
            .iter()
            .any(|&byte| !byte.is_ascii() || byte.is_ascii_whitespace() || byte.is_ascii_control())
        {
            return Err(TokenPollError::InvalidAccessToken);
        }
        Ok(())
    }

    /// Exposes the raw bearer token string for authenticated requests and protected storage.
    pub fn expose_secret(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or_default()
    }
}

impl Serialize for AccessToken {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.expose_secret())
    }
}

impl<'de> Deserialize<'de> for AccessToken {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Ok(Self(raw.into_bytes()))
    }
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AccessToken([redacted])")
    }
}

impl Drop for AccessToken {
    fn drop(&mut self) {
        self.0.fill(0);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Verified opaque bearer token response from the RFC 8628 token endpoint.
///
/// Does not require a `refresh_token`.
#[derive(Debug)]
pub struct VerifiedTokenResponse {
    pub access_token: AccessToken,
    pub scope: Option<String>,
    pub expires_in: Option<u64>,
    pub session_id: Option<String>,
    pub user_id: Option<String>,
    pub account_id: Option<String>,
    pub created_at: Option<String>,
}

#[derive(Deserialize)]
struct RawTokenSuccessResponse {
    access_token: AccessToken,
    token_type: String,
    scope: Option<String>,
    expires_in: Option<u64>,
    session_id: Option<String>,
    user_id: Option<String>,
    account_id: Option<String>,
    created_at: Option<String>,
}

#[derive(Deserialize)]
struct RawTokenErrorResponse {
    error: String,
}

/// Outcome of a single RFC 8628 token polling request.
#[derive(Debug)]
pub enum DeviceTokenPollOutcome {
    Authorized(VerifiedTokenResponse),
    AuthorizationPending,
    SlowDown,
}

/// Timing scale for device authorization polling.
///
/// Production code always uses [`DevicePollOptions::default()`] (1 advertised second = 1 real
/// second). Tests can scale the unit duration so CLI integration tests finish quickly while
/// preserving exact relative intervals (`interval`, `slow_down` +5 s, backoff, and `expires_in`).
#[derive(Clone, Copy, Debug)]
pub struct DevicePollOptions {
    pub second_unit: Duration,
}

impl Default for DevicePollOptions {
    fn default() -> Self {
        Self {
            second_unit: Duration::from_secs(1),
        }
    }
}

impl DevicePollOptions {
    pub(crate) fn scale_seconds(&self, secs: u64) -> Duration {
        let secs_u32 = u32::try_from(secs).unwrap_or(u32::MAX);
        self.second_unit.saturating_mul(secs_u32)
    }
}

/// Terminal error from RFC 8628 device token polling.
#[derive(Debug)]
pub enum TokenPollError {
    AccessDenied,
    ExpiredToken,
    Cancelled,
    InvalidResponseJson,
    InvalidErrorJson,
    UnsupportedTokenType,
    InvalidAccessToken,
    OAuthError,
    Transport(Box<ManagementClientError>),
}

impl TokenPollError {
    /// Returns true if this transport failure is transient and eligible for bounded backoff.
    pub(crate) fn is_transient_client_error(error: &ManagementClientError) -> bool {
        matches!(
            error,
            ManagementClientError::Timeout
                | ManagementClientError::Connect(_)
                | ManagementClientError::Dns(_)
                | ManagementClientError::Http(_)
        )
    }
}

impl fmt::Display for TokenPollError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccessDenied => formatter.write_str(
                "device authorization was denied; restart `runewarp cloud login` to try again",
            ),
            Self::ExpiredToken => formatter.write_str(
                "device authorization expired; restart `runewarp cloud login` to start a new login",
            ),
            Self::Cancelled => formatter.write_str("device authorization cancelled"),
            Self::InvalidResponseJson => formatter.write_str(
                "invalid token response JSON from management server; restart `runewarp cloud login`",
            ),
            Self::InvalidErrorJson => formatter.write_str(
                "invalid OAuth error response JSON from management server; restart `runewarp cloud login`",
            ),
            Self::UnsupportedTokenType => formatter.write_str(
                "management server returned unsupported token_type (expected Bearer); restart `runewarp cloud login`",
            ),
            Self::InvalidAccessToken => formatter.write_str(
                "management server returned an invalid access_token; restart `runewarp cloud login`",
            ),
            Self::OAuthError => formatter.write_str(
                "device authorization failed with an OAuth error from the management server; restart `runewarp cloud login`",
            ),
            Self::Transport(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for TokenPollError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error.as_ref()),
            _ => None,
        }
    }
}

/// Encodes the flat `application/x-www-form-urlencoded` body for the RFC 8628 token polling
/// request. Public client: sends `grant_type`, `device_code`, and `client_id` with no
/// `client_secret`. Returned in [`SensitiveBytes`] so `device_code` is zeroed on drop.
pub(crate) fn encode_device_token_request_body(device_code: &DeviceCode) -> SensitiveBytes {
    SensitiveBytes::from_vec(
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", DEVICE_CODE_GRANT_TYPE)
            .append_pair("device_code", device_code.as_str())
            .append_pair("client_id", CLI_OAUTH_CLIENT_ID)
            .finish()
            .into_bytes(),
    )
}

/// Parses and validates an HTTP 200 RFC 8628 token response.
///
/// Serde diagnostics are intentionally discarded so malformed responses never leak `access_token`.
pub fn parse_token_response(body: &[u8]) -> Result<VerifiedTokenResponse, TokenPollError> {
    let raw: RawTokenSuccessResponse =
        serde_json::from_slice(body).map_err(|_| TokenPollError::InvalidResponseJson)?;

    if !raw.token_type.eq_ignore_ascii_case("bearer") {
        return Err(TokenPollError::UnsupportedTokenType);
    }

    raw.access_token.validate()?;

    Ok(VerifiedTokenResponse {
        access_token: raw.access_token,
        scope: normalize_optional_metadata(raw.scope),
        expires_in: raw.expires_in,
        session_id: normalize_optional_metadata(raw.session_id),
        user_id: normalize_optional_metadata(raw.user_id),
        account_id: normalize_optional_metadata(raw.account_id),
        created_at: normalize_optional_metadata(raw.created_at),
    })
}

/// Parses an HTTP 400 RFC 8628 / RFC 6749 OAuth token error response.
///
/// Serde diagnostics and unknown server-supplied `error` strings are intentionally discarded so
/// malformed or adversarial responses never echo secrets to stderr.
pub fn parse_token_error_response(body: &[u8]) -> Result<DeviceTokenPollOutcome, TokenPollError> {
    let raw: RawTokenErrorResponse =
        serde_json::from_slice(body).map_err(|_| TokenPollError::InvalidErrorJson)?;

    match raw.error.as_str() {
        "authorization_pending" => Ok(DeviceTokenPollOutcome::AuthorizationPending),
        "slow_down" => Ok(DeviceTokenPollOutcome::SlowDown),
        "access_denied" => Err(TokenPollError::AccessDenied),
        "expired_token" => Err(TokenPollError::ExpiredToken),
        _ => Err(TokenPollError::OAuthError),
    }
}

fn normalize_optional_metadata(value: Option<String>) -> Option<String> {
    value.and_then(|text| {
        let trimmed = text.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            None
        } else {
            Some(trimmed.to_owned())
        }
    })
}

/// Polls an RFC 8628 token endpoint until authorization succeeds, fails terminally, expires,
/// or is cancelled.
///
/// The requester, clock, sleeper, and cancellation future are injectable so unit tests can
/// exercise every timing, backoff, deadline, and cancellation branch deterministically without
/// sleeping in real time.
pub(crate) async fn poll_device_token_with<ReqFn, ReqFut, NowFn, SleepFn, SleepFut, CancelFut>(
    initial_interval_secs: u64,
    expires_in_secs: u64,
    options: DevicePollOptions,
    mut request_once: ReqFn,
    mut now: NowFn,
    mut sleep: SleepFn,
    cancel: CancelFut,
) -> Result<VerifiedTokenResponse, TokenPollError>
where
    ReqFn: FnMut() -> ReqFut,
    ReqFut: Future<Output = Result<DeviceTokenPollOutcome, ManagementClientError>>,
    NowFn: FnMut() -> Instant,
    SleepFn: FnMut(Duration) -> SleepFut,
    SleepFut: Future<Output = ()>,
    CancelFut: Future<Output = ()>,
{
    let start = now();
    let deadline = start + options.scale_seconds(expires_in_secs);
    let mut interval_secs = initial_interval_secs.max(1);
    let mut transient_extra_secs: Option<u64> = None;

    tokio::pin!(cancel);

    loop {
        let current = now();
        if current >= deadline {
            return Err(TokenPollError::ExpiredToken);
        }

        let wait_secs = interval_secs.saturating_add(transient_extra_secs.unwrap_or(0));
        let wait_duration = options.scale_seconds(wait_secs);
        let remaining = deadline.saturating_duration_since(current);
        if wait_duration >= remaining {
            // Waiting the required polling interval would pass the device code expiry.
            let sleep_fut = sleep(remaining);
            tokio::select! {
                biased;
                _ = &mut cancel => return Err(TokenPollError::Cancelled),
                _ = sleep_fut => return Err(TokenPollError::ExpiredToken),
            }
        }

        let sleep_fut = sleep(wait_duration);
        tokio::select! {
            biased;
            _ = &mut cancel => return Err(TokenPollError::Cancelled),
            _ = sleep_fut => {}
        }

        let remaining_for_request = deadline.saturating_duration_since(now());
        if remaining_for_request.is_zero() {
            return Err(TokenPollError::ExpiredToken);
        }

        let outcome = {
            let expiry_fut = sleep(remaining_for_request);
            let poll_fut = request_once();
            tokio::select! {
                biased;
                _ = &mut cancel => return Err(TokenPollError::Cancelled),
                result = poll_fut => result,
                _ = expiry_fut => return Err(TokenPollError::ExpiredToken),
            }
        };

        // Re-check deadline after the in-flight request completes so a delayed response arriving
        // past `expires_in` is never accepted.
        if now() >= deadline {
            return Err(TokenPollError::ExpiredToken);
        }

        match outcome {
            Ok(DeviceTokenPollOutcome::Authorized(token)) => return Ok(token),
            Ok(DeviceTokenPollOutcome::AuthorizationPending) => {
                transient_extra_secs = None;
            }
            Ok(DeviceTokenPollOutcome::SlowDown) => {
                transient_extra_secs = None;
                interval_secs = interval_secs.saturating_add(SLOW_DOWN_INCREMENT_SECS);
            }
            Err(ManagementClientError::TokenPoll(terminal)) => return Err(terminal),
            Err(client_error) if TokenPollError::is_transient_client_error(&client_error) => {
                // RFC 8628 §3.5: reduce polling frequency immediately on the first timeout or
                // transient transport failure by adding bounded extra delay above `interval_secs`
                // (even when `interval_secs` is already >= MAX_TRANSIENT_BACKOFF_SECS).
                let next_extra = match transient_extra_secs {
                    None => SLOW_DOWN_INCREMENT_SECS,
                    Some(prev) => prev.saturating_mul(2).min(MAX_TRANSIENT_BACKOFF_SECS),
                };
                transient_extra_secs = Some(next_extra);
            }
            Err(terminal_client_error) => {
                return Err(TokenPollError::Transport(Box::new(terminal_client_error)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::rc::Rc;
    use std::time::{Duration, Instant};

    use http::StatusCode;
    use serde_json::json;

    use super::{
        AccessToken, CLI_OAUTH_CLIENT_ID, DEVICE_CODE_GRANT_TYPE, DevicePollOptions,
        DeviceTokenPollOutcome, TokenPollError, encode_device_token_request_body,
        parse_token_error_response, parse_token_response, poll_device_token_with,
    };
    use crate::cloud::ManagementClientError;
    use crate::cloud::device::DeviceCode;

    #[test]
    fn encodes_device_token_form_body_for_public_client_without_secret() {
        let code = DeviceCode::from_test_str("dev_code+with/chars=123");
        let body = encode_device_token_request_body(&code);
        let text = std::str::from_utf8(body.as_slice()).unwrap();
        let pairs: Vec<(String, String)> = url::form_urlencoded::parse(body.as_slice())
            .into_owned()
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("grant_type".to_owned(), DEVICE_CODE_GRANT_TYPE.to_owned()),
                (
                    "device_code".to_owned(),
                    "dev_code+with/chars=123".to_owned()
                ),
                ("client_id".to_owned(), CLI_OAUTH_CLIENT_ID.to_owned()),
            ]
        );
        assert!(!text.contains("client_secret"));
    }

    #[test]
    fn parses_opaque_bearer_token_without_refresh_token_and_redacts_debug() {
        let secret = "rw_tok_opaque_secret_value_12345";
        let body = serde_json::to_vec(&json!({
            "access_token": secret,
            "token_type": "BeArEr",
            "scope": "management:read management:write",
            "session_id": "sess_01",
            "user_id": "usr_01",
            "account_id": "acct_01",
            "created_at": "2026-12-26T05:00:00Z"
        }))
        .unwrap();

        let verified = parse_token_response(&body).unwrap();
        assert_eq!(verified.access_token.expose_secret(), secret);
        assert_eq!(
            verified.scope.as_deref(),
            Some("management:read management:write")
        );
        assert_eq!(verified.session_id.as_deref(), Some("sess_01"));
        assert_eq!(verified.user_id.as_deref(), Some("usr_01"));
        assert_eq!(verified.account_id.as_deref(), Some("acct_01"));
        assert_eq!(verified.created_at.as_deref(), Some("2026-12-26T05:00:00Z"));

        let debug = format!("{verified:?}");
        assert!(
            !debug.contains(secret),
            "access_token leaked in Debug: {debug}"
        );
        assert!(debug.contains("[redacted]"), "{debug}");
    }

    #[test]
    fn rejects_non_bearer_empty_and_malformed_token_responses_without_leaking_secret() {
        let non_bearer = serde_json::to_vec(&json!({
            "access_token": "tok_secret",
            "token_type": "DPoP"
        }))
        .unwrap();
        assert!(matches!(
            parse_token_response(&non_bearer),
            Err(TokenPollError::UnsupportedTokenType)
        ));

        let empty_token = serde_json::to_vec(&json!({
            "access_token": "",
            "token_type": "Bearer"
        }))
        .unwrap();
        assert!(matches!(
            parse_token_response(&empty_token),
            Err(TokenPollError::InvalidAccessToken)
        ));

        let whitespace_token = serde_json::to_vec(&json!({
            "access_token": "tok with space",
            "token_type": "Bearer"
        }))
        .unwrap();
        assert!(matches!(
            parse_token_response(&whitespace_token),
            Err(TokenPollError::InvalidAccessToken)
        ));

        let sentinel = "9876543210987654321";
        let malformed = format!(r#"{{"access_token":{sentinel},"token_type":"Bearer"}}"#);
        let err = parse_token_response(malformed.as_bytes()).unwrap_err();
        assert!(matches!(err, TokenPollError::InvalidResponseJson));
        assert!(
            !err.to_string().contains(sentinel),
            "sentinel leaked in error: {err}"
        );
    }

    #[test]
    fn parses_oauth_error_responses_and_sanitizes_malformed_json() {
        assert!(matches!(
            parse_token_error_response(br#"{"error":"authorization_pending"}"#),
            Ok(DeviceTokenPollOutcome::AuthorizationPending)
        ));
        assert!(matches!(
            parse_token_error_response(br#"{"error":"slow_down"}"#),
            Ok(DeviceTokenPollOutcome::SlowDown)
        ));
        assert!(matches!(
            parse_token_error_response(br#"{"error":"access_denied"}"#),
            Err(TokenPollError::AccessDenied)
        ));
        assert!(matches!(
            parse_token_error_response(br#"{"error":"expired_token"}"#),
            Err(TokenPollError::ExpiredToken)
        ));
        let err = parse_token_error_response(br#"{"error":"reflected_secret_device_code_999"}"#)
            .unwrap_err();
        assert!(matches!(err, TokenPollError::OAuthError));
        assert!(
            !err.to_string().contains("reflected_secret_device_code_999"),
            "unknown OAuth error must not echo server text: {err}"
        );

        let sentinel = "rw_secret_error_sentinel_12345";
        let malformed = format!(r#"{{"error":123,"detail":"{sentinel}"}}"#);
        let err = parse_token_error_response(malformed.as_bytes()).unwrap_err();
        assert!(matches!(err, TokenPollError::InvalidErrorJson));
        assert!(!err.to_string().contains(sentinel));
    }

    fn dummy_token(value: &str) -> super::VerifiedTokenResponse {
        super::VerifiedTokenResponse {
            access_token: AccessToken::new(value.to_owned()).unwrap(),
            scope: None,
            expires_in: None,
            session_id: None,
            user_id: None,
            account_id: None,
            created_at: None,
        }
    }

    #[tokio::test]
    async fn honors_interval_slow_down_and_bounded_transient_backoff() {
        let now_cell = Rc::new(RefCell::new(Instant::now()));
        let sleeps = Rc::new(RefCell::new(Vec::<Duration>::new()));
        let responses = Rc::new(RefCell::new(VecDeque::from([
            Ok(DeviceTokenPollOutcome::AuthorizationPending),
            Ok(DeviceTokenPollOutcome::SlowDown),
            Err(ManagementClientError::Timeout),
            Err(ManagementClientError::Timeout),
            Err(ManagementClientError::Timeout),
            Ok(DeviceTokenPollOutcome::AuthorizationPending),
            Ok(DeviceTokenPollOutcome::Authorized(dummy_token("tok_ok"))),
        ])));

        let now_ref = Rc::clone(&now_cell);
        let sleep_now_ref = Rc::clone(&now_cell);
        let sleeps_ref = Rc::clone(&sleeps);
        let responses_ref = Rc::clone(&responses);

        let token = poll_device_token_with(
            5,
            300,
            DevicePollOptions::default(),
            move || {
                let next = responses_ref.borrow_mut().pop_front().unwrap();
                async move { next }
            },
            move || *now_ref.borrow(),
            move |duration| {
                let sleeps_inner = Rc::clone(&sleeps_ref);
                let sleep_now = Rc::clone(&sleep_now_ref);
                async move {
                    sleeps_inner.borrow_mut().push(duration);
                    *sleep_now.borrow_mut() += duration;
                }
            },
            std::future::pending(),
        )
        .await
        .unwrap();

        assert_eq!(token.access_token.expose_secret(), "tok_ok");
        assert_eq!(
            *sleeps.borrow(),
            vec![
                Duration::from_secs(5),  // initial interval
                Duration::from_secs(5),  // after authorization_pending
                Duration::from_secs(10), // after slow_down (+5s)
                Duration::from_secs(15), // after 1st Timeout (+5s above 10s interval)
                Duration::from_secs(20), // after 2nd Timeout (+10s)
                Duration::from_secs(30), // after 3rd Timeout (+20s)
                Duration::from_secs(10), // reset to interval (10s) after authorization_pending
            ]
        );
    }

    #[tokio::test]
    async fn increases_delay_on_first_timeout_even_when_interval_is_30s_or_more() {
        let now_cell = Rc::new(RefCell::new(Instant::now()));
        let sleeps = Rc::new(RefCell::new(Vec::<Duration>::new()));
        let responses = Rc::new(RefCell::new(VecDeque::from([
            Err(ManagementClientError::Timeout),
            Err(ManagementClientError::Timeout),
            Err(ManagementClientError::Timeout),
            Err(ManagementClientError::Timeout),
            Err(ManagementClientError::Timeout),
            Ok(DeviceTokenPollOutcome::Authorized(
                parse_token_response(br#"{"access_token":"tok_slow","token_type":"Bearer"}"#)
                    .unwrap(),
            )),
        ])));

        let now_ref = Rc::clone(&now_cell);
        let sleep_now_ref = Rc::clone(&now_cell);
        let sleeps_ref = Rc::clone(&sleeps);
        let responses_ref = Rc::clone(&responses);

        let token = poll_device_token_with(
            30,
            600,
            DevicePollOptions::default(),
            move || {
                let next = responses_ref.borrow_mut().pop_front().unwrap();
                async move { next }
            },
            move || *now_ref.borrow(),
            move |duration| {
                let sleeps_inner = Rc::clone(&sleeps_ref);
                let sleep_now = Rc::clone(&sleep_now_ref);
                async move {
                    sleeps_inner.borrow_mut().push(duration);
                    *sleep_now.borrow_mut() += duration;
                }
            },
            std::future::pending(),
        )
        .await
        .unwrap();

        assert_eq!(token.access_token.expose_secret(), "tok_slow");
        assert_eq!(
            *sleeps.borrow(),
            vec![
                Duration::from_secs(30), // initial 30s interval
                Duration::from_secs(35), // 1st Timeout (+5s)
                Duration::from_secs(40), // 2nd Timeout (+10s)
                Duration::from_secs(50), // 3rd Timeout (+20s)
                Duration::from_secs(60), // 4th Timeout (+30s cap)
                Duration::from_secs(60), // 5th Timeout (stays capped at +30s)
            ]
        );
    }

    #[tokio::test]
    async fn rejects_delayed_success_arriving_after_expiry_deadline() {
        let now_cell = Rc::new(RefCell::new(Instant::now()));
        let now_ref = Rc::clone(&now_cell);
        let req_now_ref = Rc::clone(&now_cell);
        let sleep_now_ref = Rc::clone(&now_cell);

        let err = poll_device_token_with(
            5,
            10,
            DevicePollOptions::default(),
            move || {
                let req_now = Rc::clone(&req_now_ref);
                async move {
                    // Simulate an in-flight request that took 6s, pushing clock past the 10s deadline.
                    *req_now.borrow_mut() += Duration::from_secs(6);
                    Ok(DeviceTokenPollOutcome::Authorized(dummy_token(
                        "tok_too_late",
                    )))
                }
            },
            move || *now_ref.borrow(),
            move |duration| {
                let sleep_now = Rc::clone(&sleep_now_ref);
                async move {
                    *sleep_now.borrow_mut() += duration;
                }
            },
            std::future::pending(),
        )
        .await
        .unwrap_err();

        assert!(matches!(err, TokenPollError::ExpiredToken));
    }

    #[tokio::test]
    async fn expires_in_flight_request_when_deadline_elapses() {
        let now_cell = Rc::new(RefCell::new(Instant::now()));
        let now_ref = Rc::clone(&now_cell);
        let sleep_now_ref = Rc::clone(&now_cell);

        let err = poll_device_token_with(
            5,
            10,
            DevicePollOptions::default(),
            std::future::pending::<Result<DeviceTokenPollOutcome, ManagementClientError>>,
            move || *now_ref.borrow(),
            move |duration| {
                let sleep_now = Rc::clone(&sleep_now_ref);
                async move {
                    *sleep_now.borrow_mut() += duration;
                }
            },
            std::future::pending(),
        )
        .await
        .unwrap_err();

        assert!(matches!(err, TokenPollError::ExpiredToken));
    }

    #[tokio::test]
    async fn stops_immediately_on_terminal_errors_without_retrying() {
        let terminal_cases: Vec<Result<DeviceTokenPollOutcome, ManagementClientError>> = vec![
            Err(ManagementClientError::TokenPoll(
                TokenPollError::AccessDenied,
            )),
            Err(ManagementClientError::TokenPoll(
                TokenPollError::ExpiredToken,
            )),
            Err(ManagementClientError::RedirectNotAllowed {
                status: StatusCode::FOUND,
            }),
            Err(ManagementClientError::UnexpectedStatus {
                status: StatusCode::INTERNAL_SERVER_ERROR,
            }),
        ];

        for case in terminal_cases {
            let now_cell = Rc::new(RefCell::new(Instant::now()));
            let calls = Rc::new(RefCell::new(0usize));
            let case_cell = Rc::new(RefCell::new(Some(case)));

            let now_ref = Rc::clone(&now_cell);
            let sleep_now_ref = Rc::clone(&now_cell);
            let calls_ref = Rc::clone(&calls);

            let result = poll_device_token_with(
                5,
                60,
                DevicePollOptions::default(),
                move || {
                    *calls_ref.borrow_mut() += 1;
                    let item = case_cell.borrow_mut().take().unwrap();
                    async move { item }
                },
                move || *now_ref.borrow(),
                move |duration| {
                    *sleep_now_ref.borrow_mut() += duration;
                    async {}
                },
                std::future::pending(),
            )
            .await;

            assert!(result.is_err());
            assert_eq!(*calls.borrow(), 1, "must not retry after terminal error");
        }
    }

    #[tokio::test]
    async fn expires_when_deadline_is_reached() {
        let now_cell = Rc::new(RefCell::new(Instant::now()));
        let calls = Rc::new(RefCell::new(0usize));

        let now_ref = Rc::clone(&now_cell);
        let sleep_now_ref = Rc::clone(&now_cell);
        let calls_ref = Rc::clone(&calls);

        let err = poll_device_token_with(
            5,
            12,
            DevicePollOptions::default(),
            move || {
                *calls_ref.borrow_mut() += 1;
                async { Ok(DeviceTokenPollOutcome::AuthorizationPending) }
            },
            move || *now_ref.borrow(),
            move |duration| {
                let sleep_now = Rc::clone(&sleep_now_ref);
                async move {
                    *sleep_now.borrow_mut() += duration;
                }
            },
            std::future::pending(),
        )
        .await
        .unwrap_err();

        assert!(matches!(err, TokenPollError::ExpiredToken));
        // Polls at t=5s and t=10s; at t=10s remaining=2s < interval=5s so it expires without a 3rd poll.
        assert_eq!(*calls.borrow(), 2);
    }

    #[tokio::test]
    async fn cancels_cleanly_while_sleeping() {
        let now_cell = Rc::new(RefCell::new(Instant::now()));
        let calls = Rc::new(RefCell::new(0usize));

        let now_ref = Rc::clone(&now_cell);
        let calls_ref = Rc::clone(&calls);

        let err = poll_device_token_with(
            5,
            60,
            DevicePollOptions::default(),
            move || {
                *calls_ref.borrow_mut() += 1;
                async { Ok(DeviceTokenPollOutcome::AuthorizationPending) }
            },
            move || *now_ref.borrow(),
            move |_| std::future::pending::<()>(),
            async {},
        )
        .await
        .unwrap_err();

        assert!(matches!(err, TokenPollError::Cancelled));
        assert_eq!(*calls.borrow(), 0);
    }
}
