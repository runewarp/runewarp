//! Verified management origin discovery, OAuth device authorization, and protected session
//! storage boundary.

mod api;
mod client;
mod device;
mod endpoints;
mod enrollment;
mod installation;
mod metadata;
mod origin;
mod protected_fs;
mod session;
mod token;

pub use api::{
    AccountIdentity, MAX_SESSION_ID_LEN, ManagementApiError, ManagementSession,
    classify_auth_error, parse_account_response, parse_account_response_checked,
    parse_sessions_response, parse_sessions_response_checked, sanitize_display_text,
    validate_session_id,
};
pub use endpoints::{
    ENDPOINTS_PATH, EndpointApiError, EndpointConnectionState, EndpointConnectionStatus,
    EndpointEnforcement, EndpointInventory, EndpointLifecycle, InventoryFreshness, LocalPeerEntry,
    MAX_ENDPOINT_ID_LEN, ManagedEndpoint, build_local_peer_entry, classify_endpoint_error,
    parse_endpoint_response_checked, parse_endpoints_list_response_checked,
    parse_retire_endpoint_response_checked, suggest_local_peer_name, validate_endpoint_id,
    validate_expected_version,
};

pub use client::{
    DEFAULT_MANAGEMENT_REQUEST_TIMEOUT, MAX_MANAGEMENT_RESPONSE_BYTES, ManagementClient,
    ManagementClientConfig, ManagementClientError,
};
pub use device::{
    CLI_OAUTH_CLIENT_ID, DEFAULT_DEVICE_POLL_INTERVAL_SECS, DeviceAuthorizationValidationError,
    DeviceCode, VerifiedDeviceAuthorization, parse_and_verify_device_authorization,
};
pub use enrollment::{
    ApprovedEnrollment, ENROLLMENT_CHALLENGES_PATH, ENROLLMENT_CONSENT_DOMAIN,
    ENROLLMENT_FINALIZE_PATH, ENROLLMENT_PROOF_DOMAIN, ENROLLMENT_PROOF_VERSION,
    ENROLLMENT_START_PATH, ENROLLMENT_STATUS_PATH, EnrollmentChallenge, EnrollmentError,
    EnrollmentHandle, EnrollmentOwner, EnrollmentPollStatus, EnrollmentProofHeaders,
    EnrollmentPurpose, EnrollmentStartResponse, HEADER_PROOF_BODY_SHA256,
    HEADER_PROOF_CHALLENGE_ID, HEADER_PROOF_KEY_ID, HEADER_PROOF_NONCE, HEADER_PROOF_PURPOSE,
    HEADER_PROOF_SIGNATURE, HEADER_PROOF_VERSION, MAX_ENROLLMENT_CHALLENGE_TTL_SECS,
    MAX_FINALIZE_RECOVERY_ATTEMPTS, MAX_INSTALLATION_NAME_LEN, VerifiedEnrollmentResult,
    build_final_consent_signature, build_request_proof, canonical_consent_message,
    canonical_proof_message, check_challenge_handle_not_reflected, classify_enrollment_error,
    parse_challenge_response, parse_finalize_response, parse_poll_response, parse_start_response,
    validate_installation_name,
};
pub use installation::{
    INSTALLATION_BINDING_FILENAME, INSTALLATION_LOCK_FILENAME, INSTALLATION_SCHEMA_VERSION,
    InstallationBinding, InstallationLockGuard, InstallationStore, InstallationStoreError,
    MAX_INSTALLATION_FILE_BYTES,
};
pub use metadata::{MetadataValidationError, VerifiedMetadata, parse_and_verify_metadata};
pub use origin::{
    DEFAULT_MANAGEMENT_HOST, DEFAULT_MANAGEMENT_PORT, ManagementOrigin, ManagementOriginError,
    ManagementOriginResolveError, RUNEWARP_CLOUD_ENV,
};
pub use session::{
    ConditionalDeleteOutcome, MAX_SESSION_FILE_BYTES, SESSION_SCHEMA_VERSION, SessionLockGuard,
    SessionStore, SessionStoreError, StoredSession,
};
pub use token::{
    AccessToken, DEVICE_CODE_GRANT_TYPE, DevicePollOptions, DeviceTokenPollOutcome,
    MAX_TRANSIENT_BACKOFF_SECS, SLOW_DOWN_INCREMENT_SECS, TokenPollError, VerifiedTokenResponse,
    parse_token_error_response, parse_token_response,
};
