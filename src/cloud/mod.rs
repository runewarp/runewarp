//! Verified management origin discovery, OAuth device authorization, and protected session
//! storage boundary.

mod client;
mod device;
mod metadata;
mod origin;
mod session;
mod token;

pub use client::{
    DEFAULT_MANAGEMENT_REQUEST_TIMEOUT, MAX_MANAGEMENT_RESPONSE_BYTES, ManagementClient,
    ManagementClientConfig, ManagementClientError,
};
pub use device::{
    CLI_OAUTH_CLIENT_ID, DEFAULT_DEVICE_POLL_INTERVAL_SECS, DeviceAuthorizationValidationError,
    DeviceCode, VerifiedDeviceAuthorization, parse_and_verify_device_authorization,
};
pub use metadata::{MetadataValidationError, VerifiedMetadata, parse_and_verify_metadata};
pub use origin::{
    DEFAULT_MANAGEMENT_HOST, DEFAULT_MANAGEMENT_PORT, ManagementOrigin, ManagementOriginError,
    ManagementOriginResolveError, RUNEWARP_CLOUD_ENV,
};
pub use session::{
    MAX_SESSION_FILE_BYTES, SESSION_SCHEMA_VERSION, SessionLockGuard, SessionStore,
    SessionStoreError, StoredSession,
};
pub use token::{
    AccessToken, DEVICE_CODE_GRANT_TYPE, DevicePollOptions, DeviceTokenPollOutcome,
    MAX_TRANSIENT_BACKOFF_SECS, SLOW_DOWN_INCREMENT_SECS, TokenPollError, VerifiedTokenResponse,
    parse_token_error_response, parse_token_response,
};
