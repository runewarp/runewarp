use std::fmt;
use std::sync::atomic::{Ordering, compiler_fence};

use serde::{Deserialize, Deserializer};
use url::Url;

use super::metadata::{MetadataValidationError, validate_origin_https_url};
use super::origin::ManagementOrigin;

/// Default RFC 8628 polling interval in seconds when the server omits `interval`.
pub const DEFAULT_DEVICE_POLL_INTERVAL_SECS: u64 = 5;

/// Public OAuth client identifier for the native Runewarp CLI.
pub const CLI_OAUTH_CLIENT_ID: &str = "runewarp-cli";

/// Raw response bytes that may carry sensitive fields such as `device_code`.
///
/// Redacted in `Debug` and zeroed on drop (best-effort safe Rust zeroization).
pub(crate) struct SensitiveBytes(Vec<u8>);

impl SensitiveBytes {
    pub(crate) fn empty() -> Self {
        Self(Vec::new())
    }

    pub(crate) fn from_vec(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn extend_from_slice(&mut self, chunk: &[u8]) {
        self.0.extend_from_slice(chunk);
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for SensitiveBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl std::io::Write for SensitiveBytes {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `bytes::Buf` wrapper over [`SensitiveBytes`] so HTTP request bodies carrying secrets
/// (such as `device_code`) are zeroed on drop once hyper finishes writing them.
pub(crate) struct SensitiveBuf {
    bytes: SensitiveBytes,
    pos: usize,
}

impl SensitiveBuf {
    pub(crate) fn new(bytes: SensitiveBytes) -> Self {
        Self { bytes, pos: 0 }
    }
}

impl bytes::Buf for SensitiveBuf {
    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn chunk(&self) -> &[u8] {
        &self.bytes.as_slice()[self.pos..]
    }

    fn advance(&mut self, cnt: usize) {
        self.pos = self.pos.saturating_add(cnt).min(self.bytes.len());
    }
}

impl fmt::Debug for SensitiveBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SensitiveBytes([redacted])")
    }
}

impl Drop for SensitiveBytes {
    fn drop(&mut self) {
        self.0.fill(0);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Private RFC 8628 `device_code`.
///
/// Redacted in `Debug`, never implements `Display`, and zeroes its buffer on drop.
pub struct DeviceCode(Vec<u8>);

impl DeviceCode {
    #[cfg(test)]
    pub(crate) fn from_test_str(value: &str) -> Self {
        Self(value.as_bytes().to_vec())
    }

    pub(crate) fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or_default()
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<'de> Deserialize<'de> for DeviceCode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(|value| Self(value.into_bytes()))
    }
}

impl fmt::Debug for DeviceCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DeviceCode([redacted])")
    }
}

impl Drop for DeviceCode {
    fn drop(&mut self) {
        self.0.fill(0);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Verified RFC 8628 device authorization response bound to one [`ManagementOrigin`].
#[derive(Debug)]
pub struct VerifiedDeviceAuthorization {
    pub device_code: DeviceCode,
    pub user_code: String,
    pub verification_uri: Url,
    pub verification_uri_complete: Option<Url>,
    pub expires_in: u64,
    pub interval: u64,
}

#[derive(Deserialize)]
struct RawDeviceAuthorizationResponse {
    device_code: DeviceCode,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: Option<String>,
    expires_in: u64,
    interval: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceAuthorizationValidationError {
    InvalidJson,
    EmptyField(&'static str),
    InvalidUserCode,
    InvalidDuration(&'static str),
    InvalidVerificationUrl {
        field: &'static str,
        reason: &'static str,
    },
    SecretReflected(&'static str),
}

impl fmt::Display for DeviceAuthorizationValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJson => formatter.write_str("invalid device authorization response JSON"),
            Self::EmptyField(field) => {
                write!(
                    formatter,
                    "device authorization response `{field}` must not be empty"
                )
            }
            Self::InvalidUserCode => formatter
                .write_str("device authorization response `user_code` contains invalid characters"),
            Self::InvalidDuration(field) => write!(
                formatter,
                "device authorization response `{field}` must be greater than zero"
            ),
            Self::InvalidVerificationUrl { field, reason } => write!(
                formatter,
                "device authorization response `{field}` is invalid: {reason}"
            ),
            Self::SecretReflected(field) => write!(
                formatter,
                "device authorization response `{field}` must not contain `device_code`"
            ),
        }
    }
}

impl std::error::Error for DeviceAuthorizationValidationError {}

/// Encodes the flat `application/x-www-form-urlencoded` body for the RFC 8628 device
/// authorization request. Sends only `client_id` (public client, no client secret).
pub(crate) fn encode_device_authorization_request_body() -> SensitiveBytes {
    SensitiveBytes::from_vec(
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", CLI_OAUTH_CLIENT_ID)
            .finish()
            .into_bytes(),
    )
}

fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn contains_device_code_in_url(raw: &str, parsed: &Url, device_code: &str) -> bool {
    if raw.contains(device_code)
        || parsed.as_str().contains(device_code)
        || percent_decode_lossy(parsed.path()).contains(device_code)
        || percent_decode_lossy(raw).contains(device_code)
    {
        return true;
    }
    parsed
        .query_pairs()
        .any(|(key, value)| key.contains(device_code) || value.contains(device_code))
}

/// Parses and validates an RFC 8628 device authorization response against `origin`.
pub fn parse_and_verify_device_authorization(
    body: &[u8],
    origin: &ManagementOrigin,
) -> Result<VerifiedDeviceAuthorization, DeviceAuthorizationValidationError> {
    let raw: RawDeviceAuthorizationResponse = serde_json::from_slice(body)
        .map_err(|_| DeviceAuthorizationValidationError::InvalidJson)?;

    if raw.device_code.is_empty() {
        return Err(DeviceAuthorizationValidationError::EmptyField(
            "device_code",
        ));
    }
    if raw.user_code.trim().is_empty() {
        return Err(DeviceAuthorizationValidationError::EmptyField("user_code"));
    }
    if raw.user_code.chars().any(char::is_control) {
        return Err(DeviceAuthorizationValidationError::InvalidUserCode);
    }
    if raw.expires_in == 0 {
        return Err(DeviceAuthorizationValidationError::InvalidDuration(
            "expires_in",
        ));
    }
    let interval = raw.interval.unwrap_or(DEFAULT_DEVICE_POLL_INTERVAL_SECS);
    if interval == 0 {
        return Err(DeviceAuthorizationValidationError::InvalidDuration(
            "interval",
        ));
    }

    let device_code_str = raw.device_code.as_str();
    if raw.user_code.contains(device_code_str) {
        return Err(DeviceAuthorizationValidationError::SecretReflected(
            "user_code",
        ));
    }

    let verification_uri =
        validate_origin_https_url("verification_uri", &raw.verification_uri, origin)
            .map_err(|error| map_url_error("verification_uri", error))?;
    if contains_device_code_in_url(&raw.verification_uri, &verification_uri, device_code_str) {
        return Err(DeviceAuthorizationValidationError::SecretReflected(
            "verification_uri",
        ));
    }
    let verification_uri_complete = match raw.verification_uri_complete {
        Some(uri) => {
            let parsed = validate_origin_https_url("verification_uri_complete", &uri, origin)
                .map_err(|error| map_url_error("verification_uri_complete", error))?;
            if contains_device_code_in_url(&uri, &parsed, device_code_str) {
                return Err(DeviceAuthorizationValidationError::SecretReflected(
                    "verification_uri_complete",
                ));
            }
            Some(parsed)
        }
        None => None,
    };

    Ok(VerifiedDeviceAuthorization {
        device_code: raw.device_code,
        user_code: raw.user_code,
        verification_uri,
        verification_uri_complete,
        expires_in: raw.expires_in,
        interval,
    })
}

fn map_url_error(
    field: &'static str,
    error: MetadataValidationError,
) -> DeviceAuthorizationValidationError {
    match error {
        MetadataValidationError::InvalidUrl { reason, .. } => {
            DeviceAuthorizationValidationError::InvalidVerificationUrl { field, reason }
        }
        _ => DeviceAuthorizationValidationError::InvalidVerificationUrl {
            field,
            reason: "URL is invalid",
        },
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        CLI_OAUTH_CLIENT_ID, DEFAULT_DEVICE_POLL_INTERVAL_SECS, DeviceAuthorizationValidationError,
        encode_device_authorization_request_body, parse_and_verify_device_authorization,
    };
    use crate::cloud::ManagementOrigin;

    fn origin(raw: &str) -> ManagementOrigin {
        ManagementOrigin::parse(raw).unwrap()
    }

    #[test]
    fn encodes_public_client_form_body_without_secret() {
        let body = encode_device_authorization_request_body();
        let text = std::str::from_utf8(body.as_slice()).unwrap();
        assert_eq!(text, format!("client_id={CLI_OAUTH_CLIENT_ID}"));
        assert!(!text.contains("client_secret"));
    }

    #[test]
    fn rejects_device_code_reflected_in_user_code_or_verification_urls() {
        let origin = origin("cloud.example.test:8443");
        let secret = "rw_secret_reflected_device_code";

        let reflected_user_code = serde_json::to_vec(&json!({
            "device_code": secret,
            "user_code": format!("CODE-{secret}"),
            "verification_uri": "https://cloud.example.test:8443/device",
            "expires_in": 600
        }))
        .unwrap();
        let err = parse_and_verify_device_authorization(&reflected_user_code, &origin).unwrap_err();
        assert_eq!(
            err,
            DeviceAuthorizationValidationError::SecretReflected("user_code")
        );
        assert!(!err.to_string().contains(secret));

        let reflected_uri = serde_json::to_vec(&json!({
            "device_code": secret,
            "user_code": "WDJB-MJHT",
            "verification_uri": format!("https://cloud.example.test:8443/device?code={secret}"),
            "expires_in": 600
        }))
        .unwrap();
        let err = parse_and_verify_device_authorization(&reflected_uri, &origin).unwrap_err();
        assert_eq!(
            err,
            DeviceAuthorizationValidationError::SecretReflected("verification_uri")
        );
        assert!(!err.to_string().contains(secret));

        let reflected_complete = serde_json::to_vec(&json!({
            "device_code": secret,
            "user_code": "WDJB-MJHT",
            "verification_uri": "https://cloud.example.test:8443/device",
            "verification_uri_complete": format!("https://cloud.example.test:8443/device?user_code={secret}"),
            "expires_in": 600
        }))
        .unwrap();
        let err = parse_and_verify_device_authorization(&reflected_complete, &origin).unwrap_err();
        assert_eq!(
            err,
            DeviceAuthorizationValidationError::SecretReflected("verification_uri_complete")
        );
        assert!(!err.to_string().contains(secret));
    }

    #[test]
    fn accepts_valid_device_authorization_and_redacts_device_code_in_debug() {
        let origin = origin("cloud.example.test:8443");
        let secret = "super-secret-device-code-12345";
        let body = serde_json::to_vec(&json!({
            "device_code": secret,
            "user_code": "WDJB-MJHT",
            "verification_uri": "https://cloud.example.test:8443/device",
            "verification_uri_complete": "https://cloud.example.test:8443/device?user_code=WDJB-MJHT",
            "expires_in": 600
        }))
        .unwrap();

        let verified = parse_and_verify_device_authorization(&body, &origin).unwrap();
        assert_eq!(verified.user_code, "WDJB-MJHT");
        assert_eq!(verified.interval, DEFAULT_DEVICE_POLL_INTERVAL_SECS);
        assert_eq!(verified.expires_in, 600);

        let debug = format!("{verified:?}");
        assert!(
            !debug.contains(secret),
            "device_code leaked in Debug: {debug}"
        );
        assert!(debug.contains("[redacted]"), "{debug}");
    }

    #[test]
    fn rejects_invalid_verification_urls() {
        let origin = origin("cloud.example.test:8443");
        for bad_url in [
            "http://cloud.example.test:8443/device",
            "https://cloud.example.test/device",
            "https://cloud.example.test:9443/device",
            "https://evil.example.test:8443/device",
            "https://127.0.0.1:8443/device",
            "https://user@cloud.example.test:8443/device",
            "https:///@cloud.example.test:8443/device",
            "https://\\@cloud.example.test:8443/device",
            "https://cloud.example.test:8443\\@evil.example.test/device",
            "https://cloud.example.test:8443/device#frag",
        ] {
            let body = serde_json::to_vec(&json!({
                "device_code": "secret",
                "user_code": "ABCD-1234",
                "verification_uri": bad_url,
                "expires_in": 600
            }))
            .unwrap();
            assert!(
                matches!(
                    parse_and_verify_device_authorization(&body, &origin),
                    Err(DeviceAuthorizationValidationError::InvalidVerificationUrl {
                        field: "verification_uri",
                        ..
                    })
                ),
                "verification_uri: {bad_url}"
            );

            let complete_body = serde_json::to_vec(&json!({
                "device_code": "secret",
                "user_code": "ABCD-1234",
                "verification_uri": "https://cloud.example.test:8443/device",
                "verification_uri_complete": bad_url,
                "expires_in": 600
            }))
            .unwrap();
            assert!(
                matches!(
                    parse_and_verify_device_authorization(&complete_body, &origin),
                    Err(DeviceAuthorizationValidationError::InvalidVerificationUrl {
                        field: "verification_uri_complete",
                        ..
                    })
                ),
                "verification_uri_complete: {bad_url}"
            );
        }
    }

    #[test]
    fn rejects_empty_codes_and_zero_durations() {
        let origin = origin("cloud.example.test");
        let empty_device = serde_json::to_vec(&json!({
            "device_code": "",
            "user_code": "ABCD-1234",
            "verification_uri": "https://cloud.example.test/device",
            "expires_in": 600
        }))
        .unwrap();
        assert_eq!(
            parse_and_verify_device_authorization(&empty_device, &origin).unwrap_err(),
            DeviceAuthorizationValidationError::EmptyField("device_code")
        );

        let zero_expires = serde_json::to_vec(&json!({
            "device_code": "secret",
            "user_code": "ABCD-1234",
            "verification_uri": "https://cloud.example.test/device",
            "expires_in": 0
        }))
        .unwrap();
        assert_eq!(
            parse_and_verify_device_authorization(&zero_expires, &origin).unwrap_err(),
            DeviceAuthorizationValidationError::InvalidDuration("expires_in")
        );

        let zero_interval = serde_json::to_vec(&json!({
            "device_code": "secret",
            "user_code": "ABCD-1234",
            "verification_uri": "https://cloud.example.test/device",
            "expires_in": 600,
            "interval": 0
        }))
        .unwrap();
        assert_eq!(
            parse_and_verify_device_authorization(&zero_interval, &origin).unwrap_err(),
            DeviceAuthorizationValidationError::InvalidDuration("interval")
        );

        let wrong_type = br#"{"device_code":987654321098765,"user_code":"ABCD-1234"}"#;
        let err = parse_and_verify_device_authorization(wrong_type, &origin).unwrap_err();
        assert_eq!(err, DeviceAuthorizationValidationError::InvalidJson);
        assert!(!err.to_string().contains("987654321098765"));
    }

    #[test]
    fn rejects_percent_encoded_device_code_in_verification_url_paths() {
        let origin = origin("cloud.example.test");
        let encoded_uri = serde_json::to_vec(&json!({
            "device_code": "secret123",
            "user_code": "ABCD-1234",
            "verification_uri": "https://cloud.example.test/device/%73ecret123",
            "expires_in": 600
        }))
        .unwrap();
        assert_eq!(
            parse_and_verify_device_authorization(&encoded_uri, &origin).unwrap_err(),
            DeviceAuthorizationValidationError::SecretReflected("verification_uri")
        );

        let encoded_complete = serde_json::to_vec(&json!({
            "device_code": "secret123",
            "user_code": "ABCD-1234",
            "verification_uri": "https://cloud.example.test/device",
            "verification_uri_complete": "https://cloud.example.test/device/%73ecret123?user_code=ABCD-1234",
            "expires_in": 600
        }))
        .unwrap();
        assert_eq!(
            parse_and_verify_device_authorization(&encoded_complete, &origin).unwrap_err(),
            DeviceAuthorizationValidationError::SecretReflected("verification_uri_complete")
        );
    }
}
