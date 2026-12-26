//! Verified management origin discovery and OAuth device authorization request boundary.

mod client;
mod device;
mod metadata;
mod origin;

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
