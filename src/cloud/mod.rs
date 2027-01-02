//! Verified management origin discovery, OAuth device authorization, and protected session
//! storage boundary.

mod api;
mod client;
mod device;
mod domains;
mod endpoints;
mod enrollment;
mod gateways;
mod grants;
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
pub use domains::{
    AddDomainResult, DEFAULT_DEDICATED_TXT_NAMESPACE, DOMAINS_PATH, DomainAddOutcome,
    DomainAliasDestination, DomainApiError, DomainAttachmentState, DomainCertificateState,
    DomainEnforcement, DomainOwner, DomainProofState, DomainRoutingState, DomainTxtRecord,
    MAX_DOMAIN_ID_LEN, MAX_DOMAIN_RECOVERY_ATTEMPTS, ManagedDomain, ReleaseDomainResult,
    ReleaseDomainSpec, classify_domain_error, parse_add_domain_response_checked,
    parse_domain_response_checked, parse_domains_list_response_checked,
    parse_release_domain_response_checked, parse_verify_domain_response_checked,
    validate_domain_id,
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
    ENROLLMENT_START_PATH, ENROLLMENT_STATUS_PATH, EnrollmentCallerCandidate, EnrollmentChallenge,
    EnrollmentError, EnrollmentGrantedCaller, EnrollmentHandle, EnrollmentOwner,
    EnrollmentPollStatus, EnrollmentProofHeaders, EnrollmentPurpose, EnrollmentStartResponse,
    HEADER_PROOF_BODY_SHA256, HEADER_PROOF_CHALLENGE_ID, HEADER_PROOF_KEY_ID, HEADER_PROOF_NONCE,
    HEADER_PROOF_PURPOSE, HEADER_PROOF_SIGNATURE, HEADER_PROOF_VERSION,
    MAX_ENROLLMENT_CHALLENGE_TTL_SECS, MAX_FINALIZE_RECOVERY_ATTEMPTS, MAX_INSTALLATION_NAME_LEN,
    VerifiedEnrollmentResult, build_final_consent_signature,
    build_final_consent_signature_with_callers, build_request_proof, canonical_consent_message,
    canonical_consent_message_with_callers, canonical_proof_message,
    check_challenge_handle_not_reflected, classify_enrollment_error, parse_caller_selection,
    parse_challenge_response, parse_finalize_response, parse_finalize_response_with_callers,
    parse_poll_response, parse_start_response, validate_installation_name,
};
pub use gateways::{
    AssignmentEnforcement, AssignmentHostnameKind, AssignmentLifecycle, CreateGatewayResult,
    DeleteGatewayResult, DeleteGatewaySpec, GATEWAYS_PATH, GatewayApiError, GatewayAssignment,
    GatewayCreateOutcome, GatewayCreateSpec, GatewayEndpointRef, GatewayEnforcement, GatewayState,
    MAX_ASSIGNMENT_ID_LEN, MAX_GATEWAY_ID_LEN, MAX_GATEWAY_RECOVERY_ATTEMPTS, ManagedGateway,
    PublishAssignmentResult, PublishAssignmentSpec, ResumeGatewayResult, ResumeGatewaySpec,
    RetargetGatewayResult, RetargetGatewaySpec, SuspendGatewayResult, SuspendGatewaySpec,
    WithdrawAssignmentResult, WithdrawAssignmentSpec, classify_gateway_error,
    find_assignment_for_withdrawal, parse_create_gateway_response_checked,
    parse_delete_gateway_response_checked, parse_gateway_assignments_list_response_checked,
    parse_gateway_response_checked, parse_gateways_list_response_checked,
    parse_publish_assignment_response_checked, parse_resume_gateway_response_checked,
    parse_retarget_gateway_response_checked, parse_suspend_gateway_response_checked,
    parse_withdraw_assignment_response_checked, validate_assignment_id, validate_gateway_id,
    validate_service_name,
};
pub use grants::{
    CallerGrant, CreateGrantResult, GRANTS_PATH, GrantApiError, GrantCreateOutcome,
    GrantEndpointRef, GrantEnforcement, GrantLifecycle, GrantTargetSpec, HEADER_IDEMPOTENCY_KEY,
    MAX_GRANT_ID_LEN, MAX_GRANT_RECOVERY_ATTEMPTS, MAX_REQUEST_ID_LEN, RevokeGrantResult,
    WILDCARD_SERVICE_WARNING, classify_grant_error, generate_request_id,
    parse_create_grant_response_checked, parse_grant_response_checked,
    parse_grants_list_response_checked, parse_revoke_grant_response_checked, validate_grant_id,
    validate_request_id,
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
