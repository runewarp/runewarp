use std::fmt;
use std::future::Future;
use std::sync::atomic::{Ordering, compiler_fence};
use std::time::{Duration, Instant};

use base64::Engine as _;
use http::{Method, StatusCode};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use super::api::sanitize_display_text;
use super::client::ManagementClientError;
use super::device::{DEFAULT_DEVICE_POLL_INTERVAL_SECS, SensitiveBytes};
use super::metadata::{MetadataValidationError, validate_origin_https_url};
use super::origin::ManagementOrigin;
use super::token::{DevicePollOptions, MAX_TRANSIENT_BACKOFF_SECS, SLOW_DOWN_INCREMENT_SECS};
use crate::{ControlAddress, EndpointIdentity, IdentityKey};

/// Version header value for enrollment proof-of-possession requests.
pub const ENROLLMENT_PROOF_VERSION: &str = "1";

/// Domain separator for one-use HTTP request proofs.
pub const ENROLLMENT_PROOF_DOMAIN: &str = "runewarp-enrollment-proof-v1";

/// Domain separator for final enrollment consent signatures.
pub const ENROLLMENT_CONSENT_DOMAIN: &str = "runewarp-enrollment-consent-v1";

/// Path for requesting short-lived one-use enrollment challenges.
pub const ENROLLMENT_CHALLENGES_PATH: &str = "/v1/enrollments/challenges";

/// Path for starting a headless enrollment request.
pub const ENROLLMENT_START_PATH: &str = "/v1/enrollments";

/// Path for polling enrollment approval status (private handle goes in the POST body, never URL).
pub const ENROLLMENT_STATUS_PATH: &str = "/v1/enrollments/status";

/// Path for finalizing enrollment with bound consent and fresh proof.
pub const ENROLLMENT_FINALIZE_PATH: &str = "/v1/enrollments/finalize";

pub const HEADER_PROOF_VERSION: &str = "runewarp-proof-version";
pub const HEADER_PROOF_PURPOSE: &str = "runewarp-proof-purpose";
pub const HEADER_PROOF_CHALLENGE_ID: &str = "runewarp-proof-challenge-id";
pub const HEADER_PROOF_NONCE: &str = "runewarp-proof-nonce";
pub const HEADER_PROOF_KEY_ID: &str = "runewarp-proof-key-id";
pub const HEADER_PROOF_BODY_SHA256: &str = "runewarp-proof-body-sha256";
pub const HEADER_PROOF_SIGNATURE: &str = "runewarp-proof-signature";

/// Maximum TTL accepted for a short-lived one-use enrollment challenge (5 minutes).
pub const MAX_ENROLLMENT_CHALLENGE_TTL_SECS: u64 = 300;
pub const MIN_ENROLLMENT_NONCE_LEN: usize = 16;
pub const MAX_ENROLLMENT_NONCE_LEN: usize = 256;
pub const MAX_INSTALLATION_NAME_LEN: usize = 128;
pub const MAX_ENROLLMENT_ID_LEN: usize = 256;
pub const MAX_ENROLLMENT_HANDLE_LEN: usize = 512;
pub const MAX_FINALIZE_RECOVERY_ATTEMPTS: usize = 4;

/// Purpose of a short-lived one-use enrollment challenge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EnrollmentPurpose {
    Start,
    Poll,
    Finalize,
}

impl EnrollmentPurpose {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Start => "enrollment.start",
            Self::Poll => "enrollment.poll",
            Self::Finalize => "enrollment.finalize",
        }
    }
}

/// Private server-issued handle identifying an in-progress enrollment.
///
/// Redacted in `Debug`, never implements `Display`, never placed in URLs or headers,
/// and overwritten with zeroes on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct EnrollmentHandle(Vec<u8>);

impl EnrollmentHandle {
    #[cfg(test)]
    pub(crate) fn from_test_str(value: &str) -> Self {
        Self(value.as_bytes().to_vec())
    }

    pub(crate) fn expose_secret(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or_default()
    }

    fn is_valid(&self) -> bool {
        !self.0.is_empty()
            && self.0.len() <= MAX_ENROLLMENT_HANDLE_LEN
            && self
                .0
                .iter()
                .all(|&b| b.is_ascii() && !b.is_ascii_whitespace() && !b.is_ascii_control())
    }
}

impl<'de> Deserialize<'de> for EnrollmentHandle {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(|value| Self(value.into_bytes()))
    }
}

impl fmt::Debug for EnrollmentHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EnrollmentHandle([redacted])")
    }
}

impl Drop for EnrollmentHandle {
    fn drop(&mut self) {
        self.0.fill(0);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Verified short-lived one-use enrollment challenge returned by the management server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollmentChallenge {
    pub challenge_id: String,
    pub purpose: EnrollmentPurpose,
    pub nonce: String,
    pub expires_in: u64,
    pub expires_at: Instant,
}

/// Approving account and user identity displayed for confirmation and bound into final consent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EnrollmentOwner {
    pub account_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_name: Option<String>,
    pub user_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
}

/// Verified response from starting an enrollment request.
#[derive(Debug)]
pub struct EnrollmentStartResponse {
    pub enrollment_id: String,
    pub enrollment_handle: EnrollmentHandle,
    pub user_code: String,
    pub verification_uri: Url,
    pub verification_uri_complete: Option<Url>,
    pub installation_name: String,
    pub expires_in: u64,
    pub interval: u64,
    pub started_at: Instant,
}

impl EnrollmentStartResponse {
    /// Monotonic enrollment deadline derived when the start response was received.
    pub fn deadline(&self, options: DevicePollOptions) -> Instant {
        self.started_at + options.scale_seconds(self.expires_in)
    }
}

/// Remote approval details awaiting explicit confirmation on the originating terminal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovedEnrollment {
    pub enrollment_id: String,
    pub installation_name: String,
    pub owner: EnrollmentOwner,
}

/// Outcome of one enrollment status poll.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnrollmentPollStatus {
    Pending,
    SlowDown,
    Approved(ApprovedEnrollment),
}

/// Verified enrollment outcome returned to callers and persisted as an [`super::InstallationBinding`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct VerifiedEnrollmentResult {
    pub origin: String,
    pub issuer: String,
    pub control: String,
    pub enrollment_id: String,
    pub installation_id: String,
    pub installation_name: String,
    pub endpoint_identity: String,
    pub comparison_fingerprint: String,
    pub owner: EnrollmentOwner,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enrolled_at: Option<String>,
}

/// Signed request proof headers for one enrollment HTTP request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollmentProofHeaders {
    pub version: &'static str,
    pub purpose: EnrollmentPurpose,
    pub challenge_id: String,
    pub nonce: String,
    pub key_id: String,
    pub body_sha256: String,
    pub signature_b64: String,
}

impl EnrollmentProofHeaders {
    pub(crate) fn to_header_pairs(&self) -> Vec<(&'static str, String)> {
        vec![
            (HEADER_PROOF_VERSION, self.version.to_owned()),
            (HEADER_PROOF_PURPOSE, self.purpose.as_str().to_owned()),
            (HEADER_PROOF_CHALLENGE_ID, self.challenge_id.clone()),
            (HEADER_PROOF_NONCE, self.nonce.clone()),
            (HEADER_PROOF_KEY_ID, self.key_id.clone()),
            (HEADER_PROOF_BODY_SHA256, self.body_sha256.clone()),
            (HEADER_PROOF_SIGNATURE, self.signature_b64.clone()),
        ]
    }
}

/// Secret-free errors from enrollment proof-of-possession flows.
#[derive(Debug)]
pub enum EnrollmentError {
    InvalidInstallationName,
    InvalidResponseJson,
    InvalidChallenge(&'static str),
    ChallengePurposeMismatch,
    ChallengeExpired,
    ProofReplayed,
    InvalidProof,
    InvalidStartResponse(&'static str),
    InvalidPollResponse(&'static str),
    InvalidFinalizeResponse(&'static str),
    InvalidVerificationUrl {
        field: &'static str,
        reason: &'static str,
    },
    SecretReflected(&'static str),
    Denied,
    Expired,
    InteractiveTerminalRequired,
    PreSuppliedConfirmation,
    TerminalInputClosed,
    TerminalReadFailed,
    TerminalInputTooLong,
    ConfirmationDeclined,
    OwnerMismatch,
    IdentityRetired,
    EnrollmentMismatch(&'static str),
    UncertainReply,
    Cancelled,
    CancelledUncertain,
    SigningFailed,
    Transport(Box<ManagementClientError>),
}

impl EnrollmentError {
    pub(crate) fn is_transient_poll_transport(error: &ManagementClientError) -> bool {
        matches!(
            error,
            ManagementClientError::Timeout
                | ManagementClientError::Connect(_)
                | ManagementClientError::Dns(_)
                | ManagementClientError::Http(_)
        )
    }

    pub(crate) fn is_uncertain_finalize_transport(error: &ManagementClientError) -> bool {
        Self::is_transient_poll_transport(error)
            || matches!(
                error,
                ManagementClientError::UnexpectedStatus { status } if status.is_server_error()
            )
    }
}

impl fmt::Display for EnrollmentError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInstallationName => write!(
                formatter,
                "invalid installation name: must be 1 to {MAX_INSTALLATION_NAME_LEN} visible characters with no control characters"
            ),
            Self::InvalidResponseJson => {
                formatter.write_str("invalid JSON response from management server during enrollment")
            }
            Self::InvalidChallenge(reason) => {
                write!(formatter, "invalid enrollment challenge: {reason}")
            }
            Self::ChallengePurposeMismatch => formatter.write_str(
                "management server returned an enrollment challenge for a different purpose",
            ),
            Self::ChallengeExpired => {
                formatter.write_str("enrollment proof challenge expired before completion")
            }
            Self::ProofReplayed => formatter.write_str(
                "management server rejected the enrollment proof as already used (replayed)",
            ),
            Self::InvalidProof => formatter.write_str(
                "management server rejected the Endpoint proof-of-possession signature",
            ),
            Self::InvalidStartResponse(reason) => {
                write!(formatter, "invalid enrollment start response: {reason}")
            }
            Self::InvalidPollResponse(reason) => {
                write!(formatter, "invalid enrollment status response: {reason}")
            }
            Self::InvalidFinalizeResponse(reason) => {
                write!(formatter, "invalid enrollment finalize response: {reason}")
            }
            Self::InvalidVerificationUrl { field, reason } => {
                write!(
                    formatter,
                    "enrollment response `{field}` is invalid: {reason}"
                )
            }
            Self::SecretReflected(field) => write!(
                formatter,
                "enrollment response `{field}` unexpectedly reflected the private enrollment handle"
            ),
            Self::Denied => formatter.write_str("enrollment request was denied"),
            Self::Expired => {
                formatter.write_str("enrollment request expired; restart `runewarp cloud enroll`")
            }
            Self::InteractiveTerminalRequired => formatter.write_str(
                "enrollment requires an interactive terminal for approving-identity confirmation",
            ),
            Self::PreSuppliedConfirmation => formatter.write_str(
                "enrollment aborted: pre-supplied terminal input was already queued before confirmation was requested",
            ),
            Self::TerminalInputClosed => {
                formatter.write_str("enrollment aborted: terminal input closed before completion")
            }
            Self::TerminalReadFailed => {
                formatter.write_str("enrollment aborted: failed to read input from terminal")
            }
            Self::TerminalInputTooLong => {
                formatter.write_str("enrollment aborted: terminal input exceeded maximum length")
            }
            Self::ConfirmationDeclined => formatter.write_str(
                "enrollment aborted: approving identity was not confirmed on the originating terminal",
            ),
            Self::OwnerMismatch => formatter.write_str(
                "enrollment rejected: approving owner did not match the confirmed owner",
            ),
            Self::IdentityRetired => formatter.write_str(
                "enrollment rejected: this Endpoint identity has been retired or revoked; generate a new key before enrolling",
            ),
            Self::EnrollmentMismatch(field) => write!(
                formatter,
                "enrollment finalize response `{field}` did not match the confirmed enrollment"
            ),
            Self::UncertainReply => formatter.write_str(
                "enrollment finalization received an uncertain reply and could not be verified; the server may have already completed enrollment",
            ),
            Self::Cancelled => formatter.write_str("enrollment cancelled"),
            Self::CancelledUncertain => formatter.write_str(
                "enrollment cancelled after finalization was dispatched; the server may have already completed enrollment",
            ),
            Self::SigningFailed => {
                formatter.write_str("failed to sign enrollment proof with the selected P-256 key")
            }
            Self::Transport(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for EnrollmentError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error.as_ref()),
            _ => None,
        }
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

/// Validates and trims an installation name before sending or binding it.
pub fn validate_installation_name(raw: &str) -> Result<String, EnrollmentError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_INSTALLATION_NAME_LEN
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || is_bidi_control(ch))
    {
        return Err(EnrollmentError::InvalidInstallationName);
    }
    Ok(trimmed.to_owned())
}

fn validate_opaque_token(value: &str, min_len: usize, max_len: usize) -> Option<String> {
    if value.len() < min_len || value.len() > max_len {
        return None;
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii() && !b.is_ascii_whitespace() && !b.is_ascii_control())
    {
        return None;
    }
    Some(value.to_owned())
}

pub(super) fn is_clean_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ENROLLMENT_ID_LEN
        && value.trim() == value
        && !value
            .chars()
            .any(|ch| ch.is_control() || is_bidi_control(ch) || ch.is_whitespace())
}

fn require_clean_id(value: Option<String>) -> Option<String> {
    let raw = value?;
    let trimmed = raw.trim();
    if !is_clean_id(trimmed) {
        return None;
    }
    Some(trimmed.to_owned())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn encode_spki_b64(key: &IdentityKey) -> String {
    base64::engine::general_purpose::STANDARD.encode(key.subject_public_key_info())
}

/// Canonical domain-separated message signed by the Endpoint P-256 key for one enrollment request.
///
/// Binds purpose, origin, HTTP method, request target, challenge ID, single-use nonce, full
/// Endpoint public key (`endpoint_identity` and canonical DER SPKI), and SHA-256 of the raw HTTP
/// request body bytes.
#[allow(clippy::too_many_arguments)]
pub fn canonical_proof_message(
    purpose: EnrollmentPurpose,
    origin: &ManagementOrigin,
    method: &Method,
    target: &str,
    challenge_id: &str,
    nonce: &str,
    endpoint_identity: &EndpointIdentity,
    public_key_spki_b64: &str,
    body_sha256: &str,
) -> Vec<u8> {
    format!(
        "{ENROLLMENT_PROOF_DOMAIN}\npurpose={}\norigin={}\nmethod={}\ntarget={target}\nchallenge_id={challenge_id}\nnonce={nonce}\nendpoint_identity={endpoint_identity}\npublic_key_spki_b64={public_key_spki_b64}\nbody_sha256={body_sha256}\n",
        purpose.as_str(),
        origin.https_origin(),
        method.as_str(),
    )
    .into_bytes()
}

/// Canonical domain-separated final consent message signed by the Endpoint P-256 key after
/// explicit operator confirmation on the originating terminal.
///
/// Binds the verified origin, paired Control address, approved enrollment request ID, approving
/// owner (`account_id` and `user_id`), confirmed installation name (length-prefixed), and full
/// Endpoint public key (`endpoint_identity` and canonical DER SPKI).
pub fn canonical_consent_message(
    origin: &ManagementOrigin,
    control: &ControlAddress,
    enrollment_id: &str,
    owner: &EnrollmentOwner,
    installation_name: &str,
    endpoint_identity: &EndpointIdentity,
    public_key_spki_b64: &str,
) -> Vec<u8> {
    format!(
        "{ENROLLMENT_CONSENT_DOMAIN}\norigin={}\ncontrol={control}\nenrollment_id={enrollment_id}\nowner_account_id={}\nowner_user_id={}\ninstallation_name={}:{installation_name}\nendpoint_identity={endpoint_identity}\npublic_key_spki_b64={public_key_spki_b64}\n",
        origin.https_origin(),
        owner.account_id,
        owner.user_id,
        installation_name.len(),
    )
    .into_bytes()
}

/// Builds signed proof-of-possession HTTP headers for one enrollment request after verifying that
/// the challenge matches `purpose` and has not expired.
#[allow(clippy::too_many_arguments)]
pub fn build_request_proof(
    key: &IdentityKey,
    purpose: EnrollmentPurpose,
    origin: &ManagementOrigin,
    method: &Method,
    target: &str,
    challenge: &EnrollmentChallenge,
    raw_body: &[u8],
    now: Instant,
) -> Result<EnrollmentProofHeaders, EnrollmentError> {
    if challenge.purpose != purpose {
        return Err(EnrollmentError::ChallengePurposeMismatch);
    }
    if now >= challenge.expires_at {
        return Err(EnrollmentError::ChallengeExpired);
    }

    let endpoint_identity = key.endpoint_identity();
    let public_key_spki_b64 = encode_spki_b64(key);
    let body_sha256 = sha256_hex(raw_body);
    let message = canonical_proof_message(
        purpose,
        origin,
        method,
        target,
        &challenge.challenge_id,
        &challenge.nonce,
        &endpoint_identity,
        &public_key_spki_b64,
        &body_sha256,
    );
    let signature = key
        .sign_p256_sha256(&message)
        .map_err(|_| EnrollmentError::SigningFailed)?;
    let signature_b64 = base64::engine::general_purpose::STANDARD.encode(signature);

    Ok(EnrollmentProofHeaders {
        version: ENROLLMENT_PROOF_VERSION,
        purpose,
        challenge_id: challenge.challenge_id.clone(),
        nonce: challenge.nonce.clone(),
        key_id: endpoint_identity.to_string(),
        body_sha256,
        signature_b64,
    })
}

/// Signs the final consent commitment binding the approved request, owner, installation name,
/// verified environment, paired Control address, and full Endpoint public key.
pub fn build_final_consent_signature(
    key: &IdentityKey,
    origin: &ManagementOrigin,
    control: &ControlAddress,
    enrollment_id: &str,
    owner: &EnrollmentOwner,
    installation_name: &str,
) -> Result<String, EnrollmentError> {
    let validated_name = validate_installation_name(installation_name)?;
    let endpoint_identity = key.endpoint_identity();
    let public_key_spki_b64 = encode_spki_b64(key);
    let message = canonical_consent_message(
        origin,
        control,
        enrollment_id,
        owner,
        &validated_name,
        &endpoint_identity,
        &public_key_spki_b64,
    );
    let signature = key
        .sign_p256_sha256(&message)
        .map_err(|_| EnrollmentError::SigningFailed)?;
    Ok(base64::engine::general_purpose::STANDARD.encode(signature))
}

pub(crate) fn encode_challenge_request_body(
    purpose: EnrollmentPurpose,
    key: &IdentityKey,
) -> Result<SensitiveBytes, EnrollmentError> {
    let payload = serde_json::json!({
        "purpose": purpose.as_str(),
        "endpoint_identity": key.endpoint_identity().to_string(),
        "public_key_spki_b64": encode_spki_b64(key),
    });
    let mut out = SensitiveBytes::empty();
    serde_json::to_writer(&mut out, &payload).map_err(|_| EnrollmentError::InvalidResponseJson)?;
    Ok(out)
}

pub(crate) fn encode_start_request_body(
    key: &IdentityKey,
    installation_name: &str,
) -> Result<SensitiveBytes, EnrollmentError> {
    let payload = serde_json::json!({
        "endpoint_identity": key.endpoint_identity().to_string(),
        "public_key_spki_b64": encode_spki_b64(key),
        "installation_name": installation_name,
    });
    let mut out = SensitiveBytes::empty();
    serde_json::to_writer(&mut out, &payload).map_err(|_| EnrollmentError::InvalidResponseJson)?;
    Ok(out)
}

pub(crate) fn encode_status_request_body(
    handle: &EnrollmentHandle,
) -> Result<SensitiveBytes, EnrollmentError> {
    #[derive(Serialize)]
    struct StatusBody<'a> {
        enrollment_handle: &'a str,
    }
    let mut out = SensitiveBytes::empty();
    serde_json::to_writer(
        &mut out,
        &StatusBody {
            enrollment_handle: handle.expose_secret(),
        },
    )
    .map_err(|_| EnrollmentError::InvalidResponseJson)?;
    Ok(out)
}

pub(crate) fn encode_finalize_request_body(
    control: &ControlAddress,
    key: &IdentityKey,
    approved: &ApprovedEnrollment,
    handle: &EnrollmentHandle,
    consent_signature: &str,
) -> Result<SensitiveBytes, EnrollmentError> {
    #[derive(Serialize)]
    struct FinalizeOwner<'a> {
        account_id: &'a str,
        user_id: &'a str,
    }
    #[derive(Serialize)]
    struct FinalizeBody<'a> {
        enrollment_handle: &'a str,
        enrollment_id: &'a str,
        owner: FinalizeOwner<'a>,
        installation_name: &'a str,
        endpoint_identity: String,
        public_key_spki_b64: String,
        control: String,
        consent_signature: &'a str,
    }
    let mut out = SensitiveBytes::empty();
    serde_json::to_writer(
        &mut out,
        &FinalizeBody {
            enrollment_handle: handle.expose_secret(),
            enrollment_id: &approved.enrollment_id,
            owner: FinalizeOwner {
                account_id: &approved.owner.account_id,
                user_id: &approved.owner.user_id,
            },
            installation_name: &approved.installation_name,
            endpoint_identity: key.endpoint_identity().to_string(),
            public_key_spki_b64: encode_spki_b64(key),
            control: control.to_string(),
            consent_signature,
        },
    )
    .map_err(|_| EnrollmentError::InvalidResponseJson)?;
    Ok(out)
}

#[derive(Deserialize)]
struct RawChallengeResponse {
    challenge_id: String,
    purpose: String,
    nonce: String,
    expires_in: u64,
}

/// Parses and validates a short-lived one-use enrollment challenge response.
pub fn parse_challenge_response(
    body: &[u8],
    expected_purpose: EnrollmentPurpose,
    now: Instant,
) -> Result<EnrollmentChallenge, EnrollmentError> {
    let raw: RawChallengeResponse =
        serde_json::from_slice(body).map_err(|_| EnrollmentError::InvalidResponseJson)?;

    if raw.purpose != expected_purpose.as_str() {
        return Err(EnrollmentError::ChallengePurposeMismatch);
    }
    let challenge_id = validate_opaque_token(&raw.challenge_id, 1, MAX_ENROLLMENT_ID_LEN)
        .ok_or(EnrollmentError::InvalidChallenge("invalid challenge_id"))?;
    let nonce = validate_opaque_token(
        &raw.nonce,
        MIN_ENROLLMENT_NONCE_LEN,
        MAX_ENROLLMENT_NONCE_LEN,
    )
    .ok_or(EnrollmentError::InvalidChallenge(
        "nonce must be 16 to 256 non-whitespace ASCII characters",
    ))?;
    if raw.expires_in == 0 || raw.expires_in > MAX_ENROLLMENT_CHALLENGE_TTL_SECS {
        return Err(EnrollmentError::InvalidChallenge(
            "expires_in must be between 1 and 300 seconds",
        ));
    }

    Ok(EnrollmentChallenge {
        challenge_id,
        purpose: expected_purpose,
        nonce,
        expires_in: raw.expires_in,
        expires_at: now + Duration::from_secs(raw.expires_in),
    })
}

/// Rejects an enrollment challenge whose `challenge_id` or `nonce` reflects the private
/// `enrollment_handle`, preventing it from ever being signed or placed into proof headers.
pub fn check_challenge_handle_not_reflected(
    challenge: &EnrollmentChallenge,
    handle: &EnrollmentHandle,
) -> Result<(), EnrollmentError> {
    let secret = handle.expose_secret();
    if secret.is_empty() {
        return Ok(());
    }
    if challenge.challenge_id.contains(secret)
        || percent_decode_lossy(&challenge.challenge_id).contains(secret)
    {
        return Err(EnrollmentError::SecretReflected("challenge_id"));
    }
    if challenge.nonce.contains(secret) || percent_decode_lossy(&challenge.nonce).contains(secret) {
        return Err(EnrollmentError::SecretReflected("nonce"));
    }
    Ok(())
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

fn contains_secret_in_url(raw: &str, parsed: &Url, secret: &str) -> bool {
    if secret.is_empty() {
        return false;
    }
    if raw.contains(secret)
        || parsed.as_str().contains(secret)
        || percent_decode_lossy(parsed.path()).contains(secret)
        || percent_decode_lossy(raw).contains(secret)
    {
        return true;
    }
    parsed
        .query_pairs()
        .any(|(key, value)| key.contains(secret) || value.contains(secret))
}

fn check_handle_not_reflected(
    field: &'static str,
    value: Option<&str>,
    handle: &EnrollmentHandle,
) -> Result<(), EnrollmentError> {
    let secret = handle.expose_secret();
    if secret.is_empty() {
        return Ok(());
    }
    if let Some(text) = value {
        if text.contains(secret) {
            return Err(EnrollmentError::SecretReflected(field));
        }
        if let Some(sanitized) = sanitize_display_text(text)
            && sanitized.contains(secret)
        {
            return Err(EnrollmentError::SecretReflected(field));
        }
    }
    Ok(())
}

fn map_url_error(field: &'static str, error: MetadataValidationError) -> EnrollmentError {
    match error {
        MetadataValidationError::InvalidUrl { reason, .. } => {
            EnrollmentError::InvalidVerificationUrl { field, reason }
        }
        _ => EnrollmentError::InvalidVerificationUrl {
            field,
            reason: "URL is invalid",
        },
    }
}

#[derive(Deserialize)]
struct RawStartResponse {
    enrollment_id: String,
    enrollment_handle: EnrollmentHandle,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: Option<String>,
    installation_name: String,
    expires_in: u64,
    interval: Option<u64>,
}

/// Parses and validates the server response to `POST /v1/enrollments`.
pub fn parse_start_response(
    body: &[u8],
    origin: &ManagementOrigin,
) -> Result<EnrollmentStartResponse, EnrollmentError> {
    let raw: RawStartResponse =
        serde_json::from_slice(body).map_err(|_| EnrollmentError::InvalidResponseJson)?;

    if !raw.enrollment_handle.is_valid() {
        return Err(EnrollmentError::InvalidStartResponse(
            "missing or invalid enrollment_handle",
        ));
    }

    let handle = raw.enrollment_handle;
    check_handle_not_reflected("enrollment_id", Some(&raw.enrollment_id), &handle)?;
    check_handle_not_reflected("user_code", Some(&raw.user_code), &handle)?;
    check_handle_not_reflected("installation_name", Some(&raw.installation_name), &handle)?;

    let enrollment_id = require_clean_id(Some(raw.enrollment_id)).ok_or(
        EnrollmentError::InvalidStartResponse("invalid enrollment_id"),
    )?;
    let user_code = raw.user_code.trim().to_owned();
    if user_code.is_empty()
        || user_code
            .chars()
            .any(|ch| ch.is_control() || is_bidi_control(ch))
    {
        return Err(EnrollmentError::InvalidStartResponse("invalid user_code"));
    }
    let installation_name = validate_installation_name(&raw.installation_name)
        .map_err(|_| EnrollmentError::InvalidStartResponse("invalid installation_name"))?;

    if raw.expires_in == 0 {
        return Err(EnrollmentError::InvalidStartResponse(
            "expires_in must be greater than zero",
        ));
    }
    let interval = raw.interval.unwrap_or(DEFAULT_DEVICE_POLL_INTERVAL_SECS);
    if interval == 0 {
        return Err(EnrollmentError::InvalidStartResponse(
            "interval must be greater than zero",
        ));
    }

    let secret = handle.expose_secret();
    let verification_uri =
        validate_origin_https_url("verification_uri", &raw.verification_uri, origin)
            .map_err(|error| map_url_error("verification_uri", error))?;
    if contains_secret_in_url(&raw.verification_uri, &verification_uri, secret) {
        return Err(EnrollmentError::SecretReflected("verification_uri"));
    }

    let verification_uri_complete = match raw.verification_uri_complete {
        Some(uri) => {
            let parsed = validate_origin_https_url("verification_uri_complete", &uri, origin)
                .map_err(|error| map_url_error("verification_uri_complete", error))?;
            if contains_secret_in_url(&uri, &parsed, secret) {
                return Err(EnrollmentError::SecretReflected(
                    "verification_uri_complete",
                ));
            }
            Some(parsed)
        }
        None => None,
    };

    Ok(EnrollmentStartResponse {
        enrollment_id,
        enrollment_handle: handle,
        user_code,
        verification_uri,
        verification_uri_complete,
        installation_name,
        expires_in: raw.expires_in,
        interval,
        started_at: Instant::now(),
    })
}

#[derive(Deserialize)]
struct RawOwner {
    account_id: Option<String>,
    account_name: Option<String>,
    user_id: Option<String>,
    user_email: Option<String>,
    user_name: Option<String>,
}

fn parse_owner(
    raw: RawOwner,
    handle: &EnrollmentHandle,
    make_err: fn(&'static str) -> EnrollmentError,
) -> Result<EnrollmentOwner, EnrollmentError> {
    check_handle_not_reflected("owner.account_id", raw.account_id.as_deref(), handle)?;
    check_handle_not_reflected("owner.account_name", raw.account_name.as_deref(), handle)?;
    check_handle_not_reflected("owner.user_id", raw.user_id.as_deref(), handle)?;
    check_handle_not_reflected("owner.user_email", raw.user_email.as_deref(), handle)?;
    check_handle_not_reflected("owner.user_name", raw.user_name.as_deref(), handle)?;

    let account_id = require_clean_id(raw.account_id)
        .ok_or_else(|| make_err("missing or invalid approving account_id"))?;
    let user_id = require_clean_id(raw.user_id)
        .ok_or_else(|| make_err("missing or invalid approving user_id"))?;
    let account_name = raw.account_name.as_deref().and_then(sanitize_display_text);
    let user_email = raw.user_email.as_deref().and_then(sanitize_display_text);
    let user_name = raw.user_name.as_deref().and_then(sanitize_display_text);

    Ok(EnrollmentOwner {
        account_id,
        account_name,
        user_id,
        user_email,
        user_name,
    })
}

#[derive(Deserialize)]
struct RawPollResponse {
    status: String,
    enrollment_id: Option<String>,
    installation_name: Option<String>,
    #[serde(alias = "owner")]
    approving_identity: Option<RawOwner>,
}

/// Parses and validates an HTTP 200 response from `POST /v1/enrollments/status`.
pub fn parse_poll_response(
    body: &[u8],
    expected_enrollment_id: &str,
    handle: &EnrollmentHandle,
) -> Result<EnrollmentPollStatus, EnrollmentError> {
    let raw: RawPollResponse =
        serde_json::from_slice(body).map_err(|_| EnrollmentError::InvalidResponseJson)?;

    match raw.status.as_str() {
        "pending" | "authorization_pending" => Ok(EnrollmentPollStatus::Pending),
        "slow_down" => Ok(EnrollmentPollStatus::SlowDown),
        "denied" | "access_denied" => Err(EnrollmentError::Denied),
        "expired" => Err(EnrollmentError::Expired),
        "approved" => {
            check_handle_not_reflected("enrollment_id", raw.enrollment_id.as_deref(), handle)?;
            check_handle_not_reflected(
                "installation_name",
                raw.installation_name.as_deref(),
                handle,
            )?;

            let enrollment_id = require_clean_id(raw.enrollment_id).ok_or(
                EnrollmentError::InvalidPollResponse("missing enrollment_id"),
            )?;
            if enrollment_id != expected_enrollment_id {
                return Err(EnrollmentError::EnrollmentMismatch("enrollment_id"));
            }

            let raw_name = raw
                .installation_name
                .ok_or(EnrollmentError::InvalidPollResponse(
                    "missing installation_name",
                ))?;
            let installation_name = validate_installation_name(&raw_name)
                .map_err(|_| EnrollmentError::InvalidPollResponse("invalid installation_name"))?;

            let raw_owner = raw
                .approving_identity
                .ok_or(EnrollmentError::InvalidPollResponse(
                    "missing approving_identity",
                ))?;
            let owner = parse_owner(raw_owner, handle, EnrollmentError::InvalidPollResponse)?;

            Ok(EnrollmentPollStatus::Approved(ApprovedEnrollment {
                enrollment_id,
                installation_name,
                owner,
            }))
        }
        _ => Err(EnrollmentError::InvalidPollResponse(
            "unsupported enrollment status",
        )),
    }
}

#[derive(Deserialize)]
struct RawFinalizeResponse {
    enrollment_id: String,
    installation_id: String,
    installation_name: String,
    endpoint_identity: String,
    control: String,
    #[serde(default)]
    origin: Option<String>,
    owner: RawOwner,
    #[serde(default)]
    enrolled_at: Option<String>,
}

/// Parses and strictly verifies the response from `POST /v1/enrollments/finalize` against the
/// confirmed enrollment request, owner, installation name, full key, verified origin, and paired
/// Control address.
#[allow(clippy::too_many_arguments)]
pub fn parse_finalize_response(
    body: &[u8],
    origin: &ManagementOrigin,
    expected_control: &ControlAddress,
    expected_enrollment_id: &str,
    expected_owner: &EnrollmentOwner,
    expected_name: &str,
    expected_identity: &EndpointIdentity,
    handle: &EnrollmentHandle,
) -> Result<VerifiedEnrollmentResult, EnrollmentError> {
    let raw: RawFinalizeResponse =
        serde_json::from_slice(body).map_err(|_| EnrollmentError::InvalidResponseJson)?;

    check_handle_not_reflected("enrollment_id", Some(&raw.enrollment_id), handle)?;
    check_handle_not_reflected("installation_id", Some(&raw.installation_id), handle)?;
    check_handle_not_reflected("installation_name", Some(&raw.installation_name), handle)?;
    check_handle_not_reflected("endpoint_identity", Some(&raw.endpoint_identity), handle)?;
    check_handle_not_reflected("control", Some(&raw.control), handle)?;
    check_handle_not_reflected("origin", raw.origin.as_deref(), handle)?;
    check_handle_not_reflected("enrolled_at", raw.enrolled_at.as_deref(), handle)?;

    let enrollment_id = require_clean_id(Some(raw.enrollment_id)).ok_or(
        EnrollmentError::InvalidFinalizeResponse("invalid enrollment_id"),
    )?;
    if enrollment_id != expected_enrollment_id {
        return Err(EnrollmentError::EnrollmentMismatch("enrollment_id"));
    }

    let installation_id = require_clean_id(Some(raw.installation_id)).ok_or(
        EnrollmentError::InvalidFinalizeResponse("invalid installation_id"),
    )?;

    let installation_name = validate_installation_name(&raw.installation_name)
        .map_err(|_| EnrollmentError::InvalidFinalizeResponse("invalid installation_name"))?;
    if installation_name != expected_name {
        return Err(EnrollmentError::EnrollmentMismatch("installation_name"));
    }

    let returned_identity = raw
        .endpoint_identity
        .parse::<EndpointIdentity>()
        .map_err(|_| EnrollmentError::InvalidFinalizeResponse("invalid endpoint_identity"))?;
    if &returned_identity != expected_identity {
        return Err(EnrollmentError::EnrollmentMismatch("endpoint_identity"));
    }

    let returned_control = ControlAddress::parse(&raw.control)
        .map_err(|_| EnrollmentError::InvalidFinalizeResponse("invalid control address"))?;
    if &returned_control != expected_control {
        return Err(EnrollmentError::EnrollmentMismatch("control"));
    }

    if let Some(returned_origin) = raw.origin
        && returned_origin != origin.authority()
        && returned_origin != origin.https_origin()
    {
        return Err(EnrollmentError::EnrollmentMismatch("origin"));
    }

    let owner = parse_owner(raw.owner, handle, EnrollmentError::InvalidFinalizeResponse)?;
    if owner.account_id != expected_owner.account_id || owner.user_id != expected_owner.user_id {
        return Err(EnrollmentError::OwnerMismatch);
    }

    let enrolled_at = raw.enrolled_at.as_deref().and_then(sanitize_display_text);

    Ok(VerifiedEnrollmentResult {
        origin: origin.authority(),
        issuer: origin.https_origin(),
        control: expected_control.to_string(),
        enrollment_id,
        installation_id,
        installation_name,
        endpoint_identity: expected_identity.to_string(),
        comparison_fingerprint: expected_identity.comparison_fingerprint(),
        owner,
        enrolled_at,
    })
}

#[derive(Deserialize)]
struct RawEnrollmentErrorBody {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

/// Classifies a non-2xx enrollment API response into a secret-free [`EnrollmentError`].
pub fn classify_enrollment_error(status: StatusCode, body: &[u8]) -> EnrollmentError {
    if let Ok(parsed) = serde_json::from_slice::<RawEnrollmentErrorBody>(body) {
        let code = parsed.error.as_deref().or(parsed.code.as_deref());
        if let Some(code) = code {
            match code {
                "access_denied" | "enrollment_denied" | "denied" => return EnrollmentError::Denied,
                "expired_token" | "enrollment_expired" | "expired" => {
                    return EnrollmentError::Expired;
                }
                "challenge_expired" => return EnrollmentError::ChallengeExpired,
                "challenge_replayed" | "proof_replayed" | "nonce_replayed" => {
                    return EnrollmentError::ProofReplayed;
                }
                "invalid_proof" | "invalid_consent" => return EnrollmentError::InvalidProof,
                "owner_mismatch" => return EnrollmentError::OwnerMismatch,
                "identity_retired"
                | "retired_identity"
                | "identity_revoked"
                | "installation_retired" => return EnrollmentError::IdentityRetired,
                _ => {}
            }
        }
    }

    match status {
        StatusCode::GONE => EnrollmentError::Expired,
        StatusCode::FORBIDDEN => EnrollmentError::Denied,
        _ => {
            EnrollmentError::Transport(Box::new(ManagementClientError::UnexpectedStatus { status }))
        }
    }
}

/// Polls enrollment status until remote approval arrives, a terminal error occurs, `deadline`
/// elapses, or cancellation resolves.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn poll_enrollment_status_with<
    ReqFn,
    ReqFut,
    NowFn,
    SleepFn,
    SleepFut,
    CancelFut,
>(
    initial_interval_secs: u64,
    deadline: Instant,
    options: DevicePollOptions,
    mut request_once: ReqFn,
    mut now: NowFn,
    mut sleep: SleepFn,
    cancel: CancelFut,
) -> Result<ApprovedEnrollment, EnrollmentError>
where
    ReqFn: FnMut() -> ReqFut,
    ReqFut: Future<Output = Result<EnrollmentPollStatus, EnrollmentError>>,
    NowFn: FnMut() -> Instant,
    SleepFn: FnMut(Duration) -> SleepFut,
    SleepFut: Future<Output = ()>,
    CancelFut: Future<Output = ()>,
{
    let mut interval_secs = initial_interval_secs.max(1);
    let mut transient_extra_secs: Option<u64> = None;

    tokio::pin!(cancel);

    loop {
        let current = now();
        if current >= deadline {
            return Err(EnrollmentError::Expired);
        }

        let wait_secs = interval_secs.saturating_add(transient_extra_secs.unwrap_or(0));
        let wait_duration = options.scale_seconds(wait_secs);
        let remaining = deadline.saturating_duration_since(current);
        if wait_duration >= remaining {
            let sleep_fut = sleep(remaining);
            tokio::select! {
                biased;
                _ = &mut cancel => return Err(EnrollmentError::Cancelled),
                _ = sleep_fut => return Err(EnrollmentError::Expired),
            }
        }

        let sleep_fut = sleep(wait_duration);
        tokio::select! {
            biased;
            _ = &mut cancel => return Err(EnrollmentError::Cancelled),
            _ = sleep_fut => {}
        }

        let remaining_for_request = deadline.saturating_duration_since(now());
        if remaining_for_request.is_zero() {
            return Err(EnrollmentError::Expired);
        }

        let outcome = {
            let expiry_fut = sleep(remaining_for_request);
            let poll_fut = request_once();
            tokio::select! {
                biased;
                _ = &mut cancel => return Err(EnrollmentError::Cancelled),
                result = poll_fut => result,
                _ = expiry_fut => return Err(EnrollmentError::Expired),
            }
        };

        if now() >= deadline {
            return Err(EnrollmentError::Expired);
        }

        match outcome {
            Ok(EnrollmentPollStatus::Approved(approved)) => return Ok(approved),
            Ok(EnrollmentPollStatus::Pending) => {
                transient_extra_secs = None;
            }
            Ok(EnrollmentPollStatus::SlowDown) => {
                transient_extra_secs = None;
                interval_secs = interval_secs.saturating_add(SLOW_DOWN_INCREMENT_SECS);
            }
            Err(EnrollmentError::Transport(ref client_err))
                if EnrollmentError::is_transient_poll_transport(client_err) =>
            {
                let next_extra = match transient_extra_secs {
                    None => SLOW_DOWN_INCREMENT_SECS,
                    Some(prev) => prev.saturating_mul(2).min(MAX_TRANSIENT_BACKOFF_SECS),
                };
                transient_extra_secs = Some(next_extra);
            }
            Err(terminal) => return Err(terminal),
        }
    }
}

/// Finalizes an approved enrollment with bounded retry on uncertain replies.
///
/// Each retry invokes `attempt_once`, which fetches a fresh challenge and builds a fresh one-use
/// proof while keeping the original private enrollment handle. Once a finalize request may have
/// reached the server (`finalize_dispatched()` returns true), any subsequent deadline exhaustion
/// or lost reply preserves [`EnrollmentError::UncertainReply`] instead of reporting `Expired`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn finalize_enrollment_with_recovery_with<
    AttemptFn,
    AttemptFut,
    DispatchedFn,
    NowFn,
    SleepFn,
    SleepFut,
    CancelFut,
>(
    deadline: Instant,
    max_attempts: usize,
    options: DevicePollOptions,
    mut attempt_once: AttemptFn,
    mut finalize_dispatched: DispatchedFn,
    mut now: NowFn,
    mut sleep: SleepFn,
    cancel: CancelFut,
) -> Result<VerifiedEnrollmentResult, EnrollmentError>
where
    AttemptFn: FnMut() -> AttemptFut,
    AttemptFut: Future<Output = Result<VerifiedEnrollmentResult, EnrollmentError>>,
    DispatchedFn: FnMut() -> bool,
    NowFn: FnMut() -> Instant,
    SleepFn: FnMut(Duration) -> SleepFut,
    SleepFut: Future<Output = ()>,
    CancelFut: Future<Output = ()>,
{
    let attempts = max_attempts.max(1);
    tokio::pin!(cancel);

    for attempt in 0..attempts {
        let current = now();
        if current >= deadline {
            return Err(if finalize_dispatched() {
                EnrollmentError::UncertainReply
            } else {
                EnrollmentError::Expired
            });
        }
        let remaining = deadline.saturating_duration_since(current);

        let outcome = {
            let expiry_fut = sleep(remaining);
            let req_fut = attempt_once();
            tokio::select! {
                biased;
                _ = &mut cancel => {
                    return Err(if finalize_dispatched() {
                        EnrollmentError::CancelledUncertain
                    } else {
                        EnrollmentError::Cancelled
                    });
                }
                result = req_fut => result,
                _ = expiry_fut => {
                    return Err(if finalize_dispatched() {
                        EnrollmentError::UncertainReply
                    } else {
                        EnrollmentError::Expired
                    });
                }
            }
        };

        match outcome {
            Ok(verified) => return Ok(verified),
            Err(EnrollmentError::Transport(ref client_err))
                if EnrollmentError::is_uncertain_finalize_transport(client_err) =>
            {
                if attempt + 1 >= attempts {
                    return Err(EnrollmentError::UncertainReply);
                }
                let backoff_secs = 1u64 << attempt.min(3);
                let wait = options.scale_seconds(backoff_secs);
                let remaining_after = deadline.saturating_duration_since(now());
                if remaining_after.is_zero() || wait >= remaining_after {
                    return Err(if finalize_dispatched() {
                        EnrollmentError::UncertainReply
                    } else {
                        EnrollmentError::Expired
                    });
                }
                let sleep_fut = sleep(wait);
                tokio::select! {
                    biased;
                    _ = &mut cancel => {
                        return Err(if finalize_dispatched() {
                            EnrollmentError::CancelledUncertain
                        } else {
                            EnrollmentError::Cancelled
                        });
                    }
                    _ = sleep_fut => {}
                }
            }
            Err(terminal) => return Err(terminal),
        }
    }

    Err(EnrollmentError::UncertainReply)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
    use base64::Engine as _;
    use http::{Method, StatusCode};
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use x509_parser::asn1_rs::FromDer;
    use x509_parser::x509::SubjectPublicKeyInfo;

    use super::*;
    use crate::IdentityKey;
    use crate::cloud::ManagementOrigin;

    fn origin() -> ManagementOrigin {
        ManagementOrigin::parse("cloud.example.test:8443").unwrap()
    }

    fn hex_sha256(bytes: &[u8]) -> String {
        let digest = Sha256::digest(bytes);
        let mut out = String::with_capacity(64);
        for byte in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }

    #[test]
    fn validates_installation_name_and_rejects_control_and_empty_values() {
        assert_eq!(
            validate_installation_name("  edge-box-01  ").unwrap(),
            "edge-box-01"
        );
        for bad in ["", "   ", "bad\nname", "bad\x1b[31mname", "bad\u{202E}name"] {
            assert!(matches!(
                validate_installation_name(bad),
                Err(EnrollmentError::InvalidInstallationName)
            ));
        }
        let too_long = "a".repeat(MAX_INSTALLATION_NAME_LEN + 1);
        assert!(matches!(
            validate_installation_name(&too_long),
            Err(EnrollmentError::InvalidInstallationName)
        ));
    }

    #[test]
    fn builds_verifiable_request_proof_bound_to_all_fields_and_raw_body_digest() {
        let key = IdentityKey::generate().unwrap();
        let origin = origin();
        let now = Instant::now();
        let challenge = parse_challenge_response(
            &serde_json::to_vec(&json!({
                "challenge_id": "chg_01",
                "purpose": "enrollment.start",
                "nonce": "nonce_0123456789abcdef",
                "expires_in": 60
            }))
            .unwrap(),
            EnrollmentPurpose::Start,
            now,
        )
        .unwrap();

        let raw_body = br#"{"installation_name":"lab-box"}"#;
        let headers = build_request_proof(
            &key,
            EnrollmentPurpose::Start,
            &origin,
            &Method::POST,
            ENROLLMENT_START_PATH,
            &challenge,
            raw_body,
            now,
        )
        .unwrap();

        let expected_digest = hex_sha256(raw_body);
        assert_eq!(headers.body_sha256, expected_digest);
        assert_eq!(headers.key_id, key.endpoint_identity().to_string());
        assert_eq!(headers.nonce, "nonce_0123456789abcdef");

        let spki_b64 =
            base64::engine::general_purpose::STANDARD.encode(key.subject_public_key_info());
        let expected_message = format!(
            "{ENROLLMENT_PROOF_DOMAIN}\npurpose=enrollment.start\norigin=https://cloud.example.test:8443\nmethod=POST\ntarget=/v1/enrollments\nchallenge_id=chg_01\nnonce=nonce_0123456789abcdef\nendpoint_identity={}\npublic_key_spki_b64={spki_b64}\nbody_sha256={expected_digest}\n",
            key.endpoint_identity()
        );
        let sig = base64::engine::general_purpose::STANDARD
            .decode(&headers.signature_b64)
            .unwrap();
        let (_, spki) = SubjectPublicKeyInfo::from_der(key.subject_public_key_info()).unwrap();
        let verifier = UnparsedPublicKey::new(
            &ECDSA_P256_SHA256_FIXED,
            spki.subject_public_key.data.as_ref(),
        );
        verifier.verify(expected_message.as_bytes(), &sig).unwrap();

        // Expired challenge must be refused locally before signing/sending.
        let expired_now = now + Duration::from_secs(61);
        assert!(matches!(
            build_request_proof(
                &key,
                EnrollmentPurpose::Start,
                &origin,
                &Method::POST,
                ENROLLMENT_START_PATH,
                &challenge,
                raw_body,
                expired_now,
            ),
            Err(EnrollmentError::ChallengeExpired)
        ));
    }

    #[test]
    fn builds_verifiable_final_consent_bound_to_request_owner_name_and_full_key() {
        let key = IdentityKey::generate().unwrap();
        let origin = origin();
        let control = origin.expected_control_address().clone();
        let owner = EnrollmentOwner {
            account_id: "acct_01".to_owned(),
            account_name: Some("Acme".to_owned()),
            user_id: "usr_01".to_owned(),
            user_email: Some("alice@example.com".to_owned()),
            user_name: Some("Alice".to_owned()),
        };

        let sig_b64 = build_final_consent_signature(
            &key,
            &origin,
            &control,
            "enr_01",
            &owner,
            "prod-edge-01",
        )
        .unwrap();

        let spki_b64 =
            base64::engine::general_purpose::STANDARD.encode(key.subject_public_key_info());
        let expected_consent = format!(
            "{ENROLLMENT_CONSENT_DOMAIN}\norigin=https://cloud.example.test:8443\ncontrol=control.example.test:8443\nenrollment_id=enr_01\nowner_account_id=acct_01\nowner_user_id=usr_01\ninstallation_name=12:prod-edge-01\nendpoint_identity={}\npublic_key_spki_b64={spki_b64}\n",
            key.endpoint_identity()
        );
        let sig = base64::engine::general_purpose::STANDARD
            .decode(&sig_b64)
            .unwrap();
        let (_, spki) = SubjectPublicKeyInfo::from_der(key.subject_public_key_info()).unwrap();
        let verifier = UnparsedPublicKey::new(
            &ECDSA_P256_SHA256_FIXED,
            spki.subject_public_key.data.as_ref(),
        );
        verifier.verify(expected_consent.as_bytes(), &sig).unwrap();
    }

    #[test]
    fn rejects_wrong_challenge_purpose_and_long_ttl() {
        let now = Instant::now();
        let wrong_purpose = serde_json::to_vec(&json!({
            "challenge_id": "chg_01",
            "purpose": "enrollment.poll",
            "nonce": "nonce_0123456789abcdef",
            "expires_in": 60
        }))
        .unwrap();
        assert!(matches!(
            parse_challenge_response(&wrong_purpose, EnrollmentPurpose::Start, now),
            Err(EnrollmentError::ChallengePurposeMismatch)
        ));

        let long_ttl = serde_json::to_vec(&json!({
            "challenge_id": "chg_01",
            "purpose": "enrollment.start",
            "nonce": "nonce_0123456789abcdef",
            "expires_in": MAX_ENROLLMENT_CHALLENGE_TTL_SECS + 1
        }))
        .unwrap();
        assert!(matches!(
            parse_challenge_response(&long_ttl, EnrollmentPurpose::Start, now),
            Err(EnrollmentError::InvalidChallenge(_))
        ));
    }

    #[test]
    fn rejects_reflected_enrollment_handle_and_redacts_debug() {
        let origin = origin();
        let secret = "rw_enr_handle_secret_99887766";
        let reflected = serde_json::to_vec(&json!({
            "enrollment_id": "enr_01",
            "enrollment_handle": secret,
            "user_code": "ABCD-1234",
            "verification_uri": format!("https://cloud.example.test:8443/enroll?h={secret}"),
            "installation_name": "edge-01",
            "expires_in": 600
        }))
        .unwrap();
        let err = parse_start_response(&reflected, &origin).unwrap_err();
        assert!(matches!(
            err,
            EnrollmentError::SecretReflected("verification_uri")
        ));
        assert!(!err.to_string().contains(secret));

        let valid = serde_json::to_vec(&json!({
            "enrollment_id": "enr_01",
            "enrollment_handle": secret,
            "user_code": "ABCD-1234",
            "verification_uri": "https://cloud.example.test:8443/enroll",
            "verification_uri_complete": "https://cloud.example.test:8443/enroll?user_code=ABCD-1234",
            "installation_name": "edge-01",
            "expires_in": 600
        }))
        .unwrap();
        let started = parse_start_response(&valid, &origin).unwrap();
        let debug = format!("{started:?}");
        assert!(!debug.contains(secret));
        assert!(debug.contains("[redacted]"));
    }

    #[test]
    fn verifies_finalize_response_against_confirmed_owner_name_key_and_control() {
        let key = IdentityKey::generate().unwrap();
        let origin = origin();
        let control = origin.expected_control_address().clone();
        let owner = EnrollmentOwner {
            account_id: "acct_01".to_owned(),
            account_name: Some("Acme".to_owned()),
            user_id: "usr_01".to_owned(),
            user_email: Some("alice@example.com".to_owned()),
            user_name: Some("Alice".to_owned()),
        };
        let handle = EnrollmentHandle::from_test_str("rw_enr_handle_secret_123456");

        let mismatched_owner = serde_json::to_vec(&json!({
            "enrollment_id": "enr_01",
            "installation_id": "inst_01",
            "installation_name": "edge-01",
            "endpoint_identity": key.endpoint_identity().to_string(),
            "control": control.to_string(),
            "owner": { "account_id": "acct_other", "user_id": "usr_01" }
        }))
        .unwrap();
        assert!(matches!(
            parse_finalize_response(
                &mismatched_owner,
                &origin,
                &control,
                "enr_01",
                &owner,
                "edge-01",
                &key.endpoint_identity(),
                &handle,
            ),
            Err(EnrollmentError::OwnerMismatch)
        ));

        let valid = serde_json::to_vec(&json!({
            "enrollment_id": "enr_01",
            "installation_id": "inst_01",
            "installation_name": "edge-01",
            "endpoint_identity": key.endpoint_identity().to_string(),
            "control": control.to_string(),
            "owner": {
                "account_id": "acct_01",
                "account_name": "Acme",
                "user_id": "usr_01",
                "user_email": "alice@example.com",
                "user_name": "Alice"
            },
            "enrolled_at": "2026-12-27T02:00:00Z"
        }))
        .unwrap();
        let verified = parse_finalize_response(
            &valid,
            &origin,
            &control,
            "enr_01",
            &owner,
            "edge-01",
            &key.endpoint_identity(),
            &handle,
        )
        .unwrap();
        assert_eq!(verified.installation_id, "inst_01");
        assert_eq!(verified.control, "control.example.test:8443");
        assert_eq!(
            verified.endpoint_identity,
            key.endpoint_identity().to_string()
        );
        assert_eq!(
            verified.comparison_fingerprint,
            key.endpoint_identity().comparison_fingerprint()
        );
    }

    #[test]
    fn classifies_enrollment_errors_without_echoing_server_text() {
        assert!(matches!(
            classify_enrollment_error(StatusCode::FORBIDDEN, br#"{"error":"access_denied"}"#),
            EnrollmentError::Denied
        ));
        assert!(matches!(
            classify_enrollment_error(StatusCode::GONE, br#"{"error":"enrollment_expired"}"#),
            EnrollmentError::Expired
        ));
        assert!(matches!(
            classify_enrollment_error(StatusCode::CONFLICT, br#"{"error":"proof_replayed"}"#),
            EnrollmentError::ProofReplayed
        ));
        assert!(matches!(
            classify_enrollment_error(StatusCode::CONFLICT, br#"{"error":"owner_mismatch"}"#),
            EnrollmentError::OwnerMismatch
        ));
        assert!(matches!(
            classify_enrollment_error(StatusCode::FORBIDDEN, br#"{"error":"identity_retired"}"#),
            EnrollmentError::IdentityRetired
        ));
        assert!(matches!(
            classify_enrollment_error(StatusCode::FORBIDDEN, br#"{"code":"installation_retired"}"#),
            EnrollmentError::IdentityRetired
        ));
        let err = classify_enrollment_error(
            StatusCode::BAD_REQUEST,
            br#"{"error":"rw_secret_handle_echo"}"#,
        );
        assert!(!err.to_string().contains("rw_secret_handle_echo"));
    }

    #[test]
    fn rejects_challenge_reflecting_private_enrollment_handle_in_id_or_nonce() {
        let handle = EnrollmentHandle::from_test_str("rw_enr_secret_handle_abcdef123456");
        let now = Instant::now();

        let id_reflected = parse_challenge_response(
            &serde_json::to_vec(&json!({
                "challenge_id": "chg_rw_enr_secret_handle_abcdef123456",
                "purpose": "enrollment.poll",
                "nonce": "nonce_clean_value_0123456789",
                "expires_in": 60
            }))
            .unwrap(),
            EnrollmentPurpose::Poll,
            now,
        )
        .unwrap();
        let err = check_challenge_handle_not_reflected(&id_reflected, &handle).unwrap_err();
        assert!(matches!(
            err,
            EnrollmentError::SecretReflected("challenge_id")
        ));
        assert!(!err.to_string().contains(handle.expose_secret()));

        let nonce_reflected = parse_challenge_response(
            &serde_json::to_vec(&json!({
                "challenge_id": "chg_clean_01",
                "purpose": "enrollment.finalize",
                "nonce": "rw_enr_secret_handle_abcdef123456",
                "expires_in": 60
            }))
            .unwrap(),
            EnrollmentPurpose::Finalize,
            now,
        )
        .unwrap();
        let err = check_challenge_handle_not_reflected(&nonce_reflected, &handle).unwrap_err();
        assert!(matches!(err, EnrollmentError::SecretReflected("nonce")));
        assert!(!err.to_string().contains(handle.expose_secret()));
    }
}
