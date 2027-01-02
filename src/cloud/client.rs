use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Method, Request, StatusCode, Uri, header};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::api::{
    AccountIdentity, ManagementApiError, ManagementSession, classify_auth_error,
    parse_account_response_checked, parse_sessions_response_checked, validate_session_id,
};
use super::device::{
    DeviceAuthorizationValidationError, DeviceCode, SensitiveBuf, SensitiveBytes,
    VerifiedDeviceAuthorization, encode_device_authorization_request_body,
    parse_and_verify_device_authorization,
};
use super::domains::{
    AddDomainResult, DOMAINS_PATH, DomainApiError, MAX_DOMAIN_RECOVERY_ATTEMPTS, ManagedDomain,
    ReleaseDomainResult, ReleaseDomainSpec, classify_domain_error, encode_add_domain_request_body,
    encode_release_domain_request_body, parse_add_domain_response_checked,
    parse_domain_response_checked, parse_domains_list_response_checked,
    parse_release_domain_response_checked, parse_verify_domain_response_checked,
    retry_domain_mutation_with, validate_domain_id,
};
use super::endpoints::{
    ENDPOINTS_PATH, EndpointApiError, ManagedEndpoint, classify_endpoint_error,
    encode_rename_endpoint_request_body, encode_retire_endpoint_request_body,
    parse_endpoint_response_checked, parse_endpoints_list_response_checked,
    parse_retire_endpoint_response_checked, validate_endpoint_id,
};
use super::enrollment::{
    ApprovedEnrollment, ENROLLMENT_CHALLENGES_PATH, ENROLLMENT_FINALIZE_PATH,
    ENROLLMENT_START_PATH, ENROLLMENT_STATUS_PATH, EnrollmentCallerCandidate, EnrollmentChallenge,
    EnrollmentError, EnrollmentHandle, EnrollmentPollStatus, EnrollmentPurpose,
    EnrollmentStartResponse, MAX_FINALIZE_RECOVERY_ATTEMPTS, VerifiedEnrollmentResult,
    build_final_consent_signature_with_callers, build_request_proof,
    check_challenge_handle_not_reflected, classify_enrollment_error,
    classify_finalize_enrollment_error, encode_challenge_request_body,
    encode_finalize_request_body_with_callers, encode_start_request_body,
    encode_status_request_body, finalize_enrollment_with_recovery_with, parse_challenge_response,
    parse_finalize_response_with_callers, parse_poll_response, parse_start_response,
    poll_enrollment_status_with,
};
use super::gateways::{
    CreateGatewayResult, DeleteGatewayResult, DeleteGatewaySpec, GATEWAYS_PATH, GatewayApiError,
    GatewayAssignment, GatewayCreateSpec, MAX_GATEWAY_RECOVERY_ATTEMPTS, ManagedGateway,
    PublishAssignmentResult, PublishAssignmentSpec, ResumeGatewayResult, ResumeGatewaySpec,
    RetargetGatewayResult, RetargetGatewaySpec, SuspendGatewayResult, SuspendGatewaySpec,
    WithdrawAssignmentResult, WithdrawAssignmentSpec, classify_gateway_error,
    encode_create_gateway_request_body, encode_delete_gateway_request_body,
    encode_publish_assignment_request_body, encode_rename_gateway_request_body,
    encode_resume_gateway_request_body, encode_retarget_gateway_request_body,
    encode_suspend_gateway_request_body, encode_withdraw_assignment_request_body,
    parse_create_gateway_response_checked, parse_delete_gateway_response_checked,
    parse_gateway_assignments_list_response_checked, parse_gateway_response_checked,
    parse_gateways_list_response_checked, parse_publish_assignment_response_checked,
    parse_resume_gateway_response_checked, parse_retarget_gateway_response_checked,
    parse_suspend_gateway_response_checked, parse_withdraw_assignment_response_checked,
    retry_gateway_mutation_with, validate_assignment_id, validate_gateway_id,
};
use super::grants::{
    CallerGrant, CreateGrantResult, GRANTS_PATH, GrantApiError, GrantTargetSpec,
    HEADER_IDEMPOTENCY_KEY, MAX_GRANT_RECOVERY_ATTEMPTS, RevokeGrantResult, classify_grant_error,
    encode_create_grant_request_body, encode_revoke_grant_request_body,
    parse_create_grant_response_checked, parse_grant_response_checked,
    parse_grants_list_response_checked, parse_revoke_grant_response_checked,
    retry_grant_mutation_with, validate_grant_id, validate_request_id,
};
use super::metadata::{MetadataValidationError, VerifiedMetadata, parse_and_verify_metadata};
use super::origin::ManagementOrigin;
use super::token::{
    AccessToken, DevicePollOptions, DeviceTokenPollOutcome, TokenPollError, VerifiedTokenResponse,
    encode_device_token_request_body, parse_token_error_response, parse_token_response,
    poll_device_token_with,
};
use crate::tls_material::load_certificate_chain;
use crate::{ControlTrust, EndpointIdentity, IdentityKey, PublicHostnamePattern};

/// Maximum response body accepted from management discovery and device endpoints (64 KiB).
pub const MAX_MANAGEMENT_RESPONSE_BYTES: usize = 64 * 1024;

/// Default end-to-end timeout for each management HTTPS request.
pub const DEFAULT_MANAGEMENT_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

const ALPN_H2: &[u8] = b"h2";
const ALPN_HTTP11: &[u8] = b"http/1.1";

/// Transport configuration for native management HTTPS requests.
#[derive(Clone, Debug)]
pub struct ManagementClientConfig {
    pub trust: ControlTrust,
    pub connect_addr: Option<SocketAddr>,
    pub request_timeout: Duration,
    pub max_response_bytes: usize,
}

impl Default for ManagementClientConfig {
    fn default() -> Self {
        Self {
            trust: ControlTrust::System,
            connect_addr: None,
            request_timeout: DEFAULT_MANAGEMENT_REQUEST_TIMEOUT,
            max_response_bytes: MAX_MANAGEMENT_RESPONSE_BYTES,
        }
    }
}

/// HTTPS client for verified management origin discovery and device authorization requests.
///
/// Always uses [`crate::crypto::controlled_client_config_builder`] (TLS 1.3 with
/// X25519MLKEM768 only) and refuses all HTTP redirects.
#[derive(Clone, Debug)]
pub struct ManagementClient {
    config: ManagementClientConfig,
}

impl ManagementClient {
    pub fn new(config: ManagementClientConfig) -> Self {
        Self { config }
    }

    /// Fetches and verifies RFC 8414 OAuth authorization server metadata from `origin`.
    pub async fn discover_metadata(
        &self,
        origin: &ManagementOrigin,
    ) -> Result<VerifiedMetadata, ManagementClientError> {
        let body = self
            .send_https_request(
                origin,
                Method::GET,
                "/.well-known/oauth-authorization-server",
                None,
                None,
            )
            .await?;
        parse_and_verify_metadata(body.as_slice(), origin).map_err(ManagementClientError::Metadata)
    }

    /// Sends the RFC 8628 device authorization request to the verified endpoint and validates
    /// the response against `origin`.
    pub async fn request_device_authorization(
        &self,
        origin: &ManagementOrigin,
        metadata: &VerifiedMetadata,
    ) -> Result<VerifiedDeviceAuthorization, ManagementClientError> {
        let mut path_and_query = metadata.device_authorization_endpoint.path().to_owned();
        if let Some(query) = metadata.device_authorization_endpoint.query() {
            path_and_query.push('?');
            path_and_query.push_str(query);
        }
        let form_body = encode_device_authorization_request_body();
        let body = self
            .send_https_request(origin, Method::POST, &path_and_query, Some(form_body), None)
            .await?;
        parse_and_verify_device_authorization(body.as_slice(), origin)
            .map_err(ManagementClientError::DeviceAuthorization)
    }

    /// Runs verified metadata discovery followed by the RFC 8628 device authorization request.
    pub async fn start_device_authorization(
        &self,
        origin: &ManagementOrigin,
    ) -> Result<(VerifiedMetadata, VerifiedDeviceAuthorization), ManagementClientError> {
        let metadata = self.discover_metadata(origin).await?;
        let device = self.request_device_authorization(origin, &metadata).await?;
        Ok((metadata, device))
    }

    /// Sends one RFC 8628 token polling request (`POST` to the verified `token_endpoint`).
    pub async fn poll_device_token_once(
        &self,
        origin: &ManagementOrigin,
        metadata: &VerifiedMetadata,
        device_code: &DeviceCode,
    ) -> Result<DeviceTokenPollOutcome, ManagementClientError> {
        let mut path_and_query = metadata.token_endpoint.path().to_owned();
        if let Some(query) = metadata.token_endpoint.query() {
            path_and_query.push('?');
            path_and_query.push_str(query);
        }
        let form_body = encode_device_token_request_body(device_code);
        let (status, body) = self
            .send_https_request_with_status(
                origin,
                Method::POST,
                &path_and_query,
                Some(form_body),
                None,
            )
            .await?;
        match status {
            StatusCode::OK => parse_token_response(body.as_slice())
                .map(DeviceTokenPollOutcome::Authorized)
                .map_err(ManagementClientError::TokenPoll),
            StatusCode::BAD_REQUEST => parse_token_error_response(body.as_slice())
                .map_err(ManagementClientError::TokenPoll),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Polls the verified `token_endpoint` until authorization succeeds, fails terminally,
    /// expires, or `cancel` resolves.
    pub async fn poll_device_token<CancelFut>(
        &self,
        origin: &ManagementOrigin,
        metadata: &VerifiedMetadata,
        device: &VerifiedDeviceAuthorization,
        options: DevicePollOptions,
        cancel: CancelFut,
    ) -> Result<VerifiedTokenResponse, TokenPollError>
    where
        CancelFut: Future<Output = ()>,
    {
        poll_device_token_with(
            device.interval,
            device.expires_in,
            options,
            || self.poll_device_token_once(origin, metadata, &device.device_code),
            Instant::now,
            tokio::time::sleep,
            cancel,
        )
        .await
    }

    /// Queries `GET /v1/account` with bearer auth to verify live identity for `origin`.
    pub async fn get_account(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
    ) -> Result<AccountIdentity, ManagementClientError> {
        let (status, body) = self
            .send_https_request_with_status(origin, Method::GET, "/v1/account", None, Some(token))
            .await?;
        match status {
            StatusCode::OK => parse_account_response_checked(body.as_slice(), Some(token))
                .map_err(ManagementClientError::Api),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(ManagementClientError::Api(
                classify_auth_error(status, body.as_slice()),
            )),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Queries `GET /v1/sessions` with bearer auth to list active management sessions.
    pub async fn list_sessions(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
    ) -> Result<Vec<ManagementSession>, ManagementClientError> {
        let (status, body) = self
            .send_https_request_with_status(origin, Method::GET, "/v1/sessions", None, Some(token))
            .await?;
        match status {
            StatusCode::OK => parse_sessions_response_checked(body.as_slice(), Some(token))
                .map_err(ManagementClientError::Api),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(ManagementClientError::Api(
                classify_auth_error(status, body.as_slice()),
            )),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Sends `DELETE /v1/sessions/<id>` with bearer auth after validating `session_id` as a safe
    /// path segment.
    pub async fn revoke_session(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        session_id: &str,
    ) -> Result<(), ManagementClientError> {
        let valid_id = validate_session_id(session_id).map_err(ManagementClientError::Api)?;
        let path = format!("/v1/sessions/{valid_id}");
        let (status, body) = self
            .send_https_request_with_status(origin, Method::DELETE, &path, None, Some(token))
            .await?;
        match status {
            StatusCode::OK | StatusCode::NO_CONTENT => Ok(()),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(ManagementClientError::Api(
                classify_auth_error(status, body.as_slice()),
            )),
            StatusCode::NOT_FOUND => Err(ManagementClientError::Api(
                ManagementApiError::SessionNotFound,
            )),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Sends `DELETE /v1/sessions/current` with bearer auth to revoke the current session.
    pub async fn logout_current_session(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
    ) -> Result<(), ManagementClientError> {
        let (status, body) = self
            .send_https_request_with_status(
                origin,
                Method::DELETE,
                "/v1/sessions/current",
                None,
                Some(token),
            )
            .await?;
        match status {
            StatusCode::OK | StatusCode::NO_CONTENT => Ok(()),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(ManagementClientError::Api(
                classify_auth_error(status, body.as_slice()),
            )),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Sends `DELETE /v1/sessions` with bearer auth to revoke all management sessions.
    pub async fn logout_all_sessions(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
    ) -> Result<(), ManagementClientError> {
        let (status, body) = self
            .send_https_request_with_status(
                origin,
                Method::DELETE,
                "/v1/sessions",
                None,
                Some(token),
            )
            .await?;
        match status {
            StatusCode::OK | StatusCode::NO_CONTENT => Ok(()),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(ManagementClientError::Api(
                classify_auth_error(status, body.as_slice()),
            )),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Queries `GET /v1/endpoints` with bearer auth to list enrolled Endpoints.
    pub async fn list_endpoints(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
    ) -> Result<Vec<ManagedEndpoint>, ManagementClientError> {
        let (status, body) = self
            .send_https_request_with_status(origin, Method::GET, ENDPOINTS_PATH, None, Some(token))
            .await?;
        match status {
            StatusCode::OK => parse_endpoints_list_response_checked(body.as_slice(), Some(token))
                .map_err(ManagementClientError::EndpointApi),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                Err(ManagementClientError::EndpointApi(classify_endpoint_error(
                    status,
                    body.as_slice(),
                )))
            }
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Queries `GET /v1/endpoints/<id>` with bearer auth to inspect one enrolled Endpoint by
    /// immutable ID.
    pub async fn get_endpoint(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        endpoint_id: &str,
    ) -> Result<ManagedEndpoint, ManagementClientError> {
        let valid_id =
            validate_endpoint_id(endpoint_id).map_err(ManagementClientError::EndpointApi)?;
        let path = format!("{ENDPOINTS_PATH}/{valid_id}");
        let (status, body) = self
            .send_https_request_with_status(origin, Method::GET, &path, None, Some(token))
            .await?;
        match status {
            StatusCode::OK => {
                parse_endpoint_response_checked(body.as_slice(), Some(valid_id), Some(token))
                    .map_err(ManagementClientError::EndpointApi)
            }
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND => {
                Err(ManagementClientError::EndpointApi(classify_endpoint_error(
                    status,
                    body.as_slice(),
                )))
            }
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Sends `PATCH /v1/endpoints/<id>` with bearer auth to rename an enrolled Endpoint by
    /// immutable ID with an optimistic-concurrency `expected_version`.
    pub async fn rename_endpoint(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        endpoint_id: &str,
        name: &str,
        expected_version: u64,
    ) -> Result<ManagedEndpoint, ManagementClientError> {
        let valid_id =
            validate_endpoint_id(endpoint_id).map_err(ManagementClientError::EndpointApi)?;
        let valid_name = super::enrollment::validate_installation_name(name)
            .map_err(|_| ManagementClientError::EndpointApi(EndpointApiError::InvalidName))?;
        let req_body = encode_rename_endpoint_request_body(&valid_name, expected_version)
            .map_err(ManagementClientError::EndpointApi)?;
        let path = format!("{ENDPOINTS_PATH}/{valid_id}");
        let (status, body) = self
            .send_https_request_full(
                origin,
                Method::PATCH,
                &path,
                RequestBody::Json(req_body),
                Some(token),
                &[],
                None,
            )
            .await?;
        match status {
            StatusCode::OK => {
                let endpoint =
                    parse_endpoint_response_checked(body.as_slice(), Some(valid_id), Some(token))
                        .map_err(ManagementClientError::EndpointApi)?;
                if endpoint.name != valid_name {
                    return Err(ManagementClientError::EndpointApi(
                        EndpointApiError::InvalidEndpointResponse(
                            "returned Endpoint name does not match requested name",
                        ),
                    ));
                }
                Ok(endpoint)
            }
            StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::CONFLICT
            | StatusCode::PRECONDITION_FAILED => Err(ManagementClientError::EndpointApi(
                classify_endpoint_error(status, body.as_slice()),
            )),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Sends `POST /v1/endpoints/<id>/retire` with bearer auth bound to the rechecked immutable
    /// ID, expected version, exact current name, and full `rw1...` identity.
    pub async fn retire_endpoint(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        endpoint_id: &str,
        expected_version: u64,
        expected_name: &str,
        expected_identity: &EndpointIdentity,
    ) -> Result<ManagedEndpoint, ManagementClientError> {
        let valid_id =
            validate_endpoint_id(endpoint_id).map_err(ManagementClientError::EndpointApi)?;
        let req_body =
            encode_retire_endpoint_request_body(expected_version, expected_name, expected_identity)
                .map_err(ManagementClientError::EndpointApi)?;
        let path = format!("{ENDPOINTS_PATH}/{valid_id}/retire");
        let (status, body) = self
            .send_https_request_full(
                origin,
                Method::POST,
                &path,
                RequestBody::Json(req_body),
                Some(token),
                &[],
                None,
            )
            .await?;
        match status {
            StatusCode::OK | StatusCode::ACCEPTED => parse_retire_endpoint_response_checked(
                body.as_slice(),
                status,
                valid_id,
                expected_identity,
                Some(token),
            )
            .map_err(ManagementClientError::EndpointApi),
            StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::CONFLICT
            | StatusCode::PRECONDITION_FAILED => Err(ManagementClientError::EndpointApi(
                classify_endpoint_error(status, body.as_slice()),
            )),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Queries `GET /v1/gateways` with bearer auth to list persistent public ingress Gateways.
    pub async fn list_gateways(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
    ) -> Result<Vec<ManagedGateway>, ManagementClientError> {
        let (status, body) = self
            .send_https_request_with_status(origin, Method::GET, GATEWAYS_PATH, None, Some(token))
            .await?;
        match status {
            StatusCode::OK => parse_gateways_list_response_checked(body.as_slice(), Some(token))
                .map_err(ManagementClientError::GatewayApi),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(
                ManagementClientError::GatewayApi(classify_gateway_error(status, body.as_slice())),
            ),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Queries `GET /v1/gateways/<id>` with bearer auth to inspect one persistent public ingress
    /// Gateway by immutable ID.
    pub async fn get_gateway(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        gateway_id: &str,
    ) -> Result<ManagedGateway, ManagementClientError> {
        let valid_id =
            validate_gateway_id(gateway_id).map_err(ManagementClientError::GatewayApi)?;
        let path = format!("{GATEWAYS_PATH}/{valid_id}");
        let (status, body) = self
            .send_https_request_with_status(origin, Method::GET, &path, None, Some(token))
            .await?;
        match status {
            StatusCode::OK => {
                parse_gateway_response_checked(body.as_slice(), Some(valid_id), Some(token))
                    .map_err(ManagementClientError::GatewayApi)
            }
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND => Err(
                ManagementClientError::GatewayApi(classify_gateway_error(status, body.as_slice())),
            ),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Sends one `POST /v1/gateways` request bound to `request_id` (`Idempotency-Key`) and the
    /// explicitly selected enrolled Endpoint's ID, version, and full `rw1...` identity.
    async fn create_gateway_once_tracked(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        request_id: &str,
        spec: &GatewayCreateSpec<'_>,
        dispatched: Option<&AtomicBool>,
    ) -> Result<CreateGatewayResult, ManagementClientError> {
        let valid_request_id = validate_request_id(request_id)
            .map_err(|_| ManagementClientError::GatewayApi(GatewayApiError::InvalidRequestId))?;
        let req_body = encode_create_gateway_request_body(valid_request_id, spec)
            .map_err(ManagementClientError::GatewayApi)?;
        let extra_headers = [(HEADER_IDEMPOTENCY_KEY, valid_request_id.to_owned())];
        let (status, body) = self
            .send_https_request_full(
                origin,
                Method::POST,
                GATEWAYS_PATH,
                RequestBody::Json(req_body),
                Some(token),
                &extra_headers,
                dispatched,
            )
            .await?;
        match status {
            StatusCode::OK | StatusCode::CREATED | StatusCode::ACCEPTED => {
                parse_create_gateway_response_checked(
                    body.as_slice(),
                    valid_request_id,
                    spec,
                    Some(token),
                )
                .map_err(ManagementClientError::GatewayApi)
            }
            StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::CONFLICT
            | StatusCode::PRECONDITION_FAILED => Err(ManagementClientError::GatewayApi(
                classify_gateway_error(status, body.as_slice()),
            )),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Creates (or idempotently reuses) a persistent public ingress Gateway, retrying uncertain
    /// replies (transport error, timeout, or 5xx) while preserving the exact original `request_id`.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_gateway_with_recovery<CancelFut>(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        request_id: &str,
        spec: &GatewayCreateSpec<'_>,
        options: DevicePollOptions,
        cancel: CancelFut,
    ) -> Result<CreateGatewayResult, ManagementClientError>
    where
        CancelFut: Future<Output = ()>,
    {
        let valid_request_id = validate_request_id(request_id)
            .map_err(|_| ManagementClientError::GatewayApi(GatewayApiError::InvalidRequestId))?;
        let dispatched = AtomicBool::new(false);
        retry_gateway_mutation_with(
            valid_request_id,
            MAX_GATEWAY_RECOVERY_ATTEMPTS,
            options,
            || {
                self.create_gateway_once_tracked(
                    origin,
                    token,
                    valid_request_id,
                    spec,
                    Some(&dispatched),
                )
            },
            || dispatched.load(Ordering::SeqCst),
            tokio::time::sleep,
            cancel,
        )
        .await
    }

    /// Sends `PATCH /v1/gateways/<id>` with bearer auth to rename a Gateway by immutable ID with
    /// optimistic concurrency (`expected_version`), preserving its stable public address.
    pub async fn rename_gateway(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        gateway_id: &str,
        name: &str,
        expected_version: u64,
    ) -> Result<ManagedGateway, ManagementClientError> {
        let valid_id =
            validate_gateway_id(gateway_id).map_err(ManagementClientError::GatewayApi)?;
        let valid_name = super::enrollment::validate_installation_name(name)
            .map_err(|_| ManagementClientError::GatewayApi(GatewayApiError::InvalidName))?;
        let req_body = encode_rename_gateway_request_body(&valid_name, expected_version)
            .map_err(ManagementClientError::GatewayApi)?;
        let path = format!("{GATEWAYS_PATH}/{valid_id}");
        let (status, body) = self
            .send_https_request_full(
                origin,
                Method::PATCH,
                &path,
                RequestBody::Json(req_body),
                Some(token),
                &[],
                None,
            )
            .await?;
        match status {
            StatusCode::OK => {
                let gateway =
                    parse_gateway_response_checked(body.as_slice(), Some(valid_id), Some(token))
                        .map_err(ManagementClientError::GatewayApi)?;
                if gateway.name != valid_name {
                    return Err(ManagementClientError::GatewayApi(
                        GatewayApiError::InvalidGatewayResponse(
                            "returned Gateway name does not match requested name",
                        ),
                    ));
                }
                Ok(gateway)
            }
            StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::CONFLICT
            | StatusCode::PRECONDITION_FAILED => Err(ManagementClientError::GatewayApi(
                classify_gateway_error(status, body.as_slice()),
            )),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Queries `GET /v1/gateways/<id>/assignments` with bearer auth to list hostname assignments
    /// on one persistent public ingress Gateway.
    pub async fn list_gateway_assignments(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        gateway_id: &str,
    ) -> Result<Vec<GatewayAssignment>, ManagementClientError> {
        let valid_id =
            validate_gateway_id(gateway_id).map_err(ManagementClientError::GatewayApi)?;
        let path = format!("{GATEWAYS_PATH}/{valid_id}/assignments");
        let (status, body) = self
            .send_https_request_with_status(origin, Method::GET, &path, None, Some(token))
            .await?;
        match status {
            StatusCode::OK => parse_gateway_assignments_list_response_checked(
                body.as_slice(),
                valid_id,
                Some(token),
            )
            .map_err(ManagementClientError::GatewayApi),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND => Err(
                ManagementClientError::GatewayApi(classify_gateway_error(status, body.as_slice())),
            ),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    async fn publish_gateway_assignment_once_tracked(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        request_id: &str,
        spec: &PublishAssignmentSpec<'_>,
        dispatched: Option<&AtomicBool>,
    ) -> Result<PublishAssignmentResult, ManagementClientError> {
        let valid_gateway_id =
            validate_gateway_id(spec.gateway_id).map_err(ManagementClientError::GatewayApi)?;
        let valid_request_id = validate_request_id(request_id)
            .map_err(|_| ManagementClientError::GatewayApi(GatewayApiError::InvalidRequestId))?;
        let req_body = encode_publish_assignment_request_body(valid_request_id, spec)
            .map_err(ManagementClientError::GatewayApi)?;
        let path = format!("{GATEWAYS_PATH}/{valid_gateway_id}/assignments");
        let extra_headers = [(HEADER_IDEMPOTENCY_KEY, valid_request_id.to_owned())];
        let (status, body) = self
            .send_https_request_full(
                origin,
                Method::POST,
                &path,
                RequestBody::Json(req_body),
                Some(token),
                &extra_headers,
                dispatched,
            )
            .await?;
        match status {
            StatusCode::OK | StatusCode::CREATED | StatusCode::ACCEPTED => {
                parse_publish_assignment_response_checked(
                    body.as_slice(),
                    status,
                    valid_request_id,
                    spec,
                    Some(token),
                )
                .map_err(ManagementClientError::GatewayApi)
            }
            StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::CONFLICT
            | StatusCode::PRECONDITION_FAILED
            | StatusCode::UNPROCESSABLE_ENTITY => Err(ManagementClientError::GatewayApi(
                classify_gateway_error(status, body.as_slice()),
            )),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Publishes one hostname assignment on a Gateway, retrying uncertain replies (transport
    /// error, timeout, or 5xx) while preserving the exact original `request_id`.
    #[allow(clippy::too_many_arguments)]
    pub async fn publish_gateway_assignment_with_recovery<CancelFut>(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        request_id: &str,
        spec: &PublishAssignmentSpec<'_>,
        options: DevicePollOptions,
        cancel: CancelFut,
    ) -> Result<PublishAssignmentResult, ManagementClientError>
    where
        CancelFut: Future<Output = ()>,
    {
        validate_gateway_id(spec.gateway_id).map_err(ManagementClientError::GatewayApi)?;
        let valid_request_id = validate_request_id(request_id)
            .map_err(|_| ManagementClientError::GatewayApi(GatewayApiError::InvalidRequestId))?;
        let dispatched = AtomicBool::new(false);
        retry_gateway_mutation_with(
            valid_request_id,
            MAX_GATEWAY_RECOVERY_ATTEMPTS,
            options,
            || {
                self.publish_gateway_assignment_once_tracked(
                    origin,
                    token,
                    valid_request_id,
                    spec,
                    Some(&dispatched),
                )
            },
            || dispatched.load(Ordering::SeqCst),
            tokio::time::sleep,
            cancel,
        )
        .await
    }

    async fn withdraw_gateway_assignment_once_tracked(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        request_id: &str,
        spec: &WithdrawAssignmentSpec<'_>,
        dispatched: Option<&AtomicBool>,
    ) -> Result<WithdrawAssignmentResult, ManagementClientError> {
        let valid_gateway_id =
            validate_gateway_id(spec.gateway_id).map_err(ManagementClientError::GatewayApi)?;
        let valid_assignment_id = validate_assignment_id(spec.assignment_id)
            .map_err(ManagementClientError::GatewayApi)?;
        let valid_request_id = validate_request_id(request_id)
            .map_err(|_| ManagementClientError::GatewayApi(GatewayApiError::InvalidRequestId))?;
        let req_body = encode_withdraw_assignment_request_body(valid_request_id, spec)
            .map_err(ManagementClientError::GatewayApi)?;
        let path = format!(
            "{GATEWAYS_PATH}/{valid_gateway_id}/assignments/{valid_assignment_id}/withdraw"
        );
        let extra_headers = [(HEADER_IDEMPOTENCY_KEY, valid_request_id.to_owned())];
        let (status, body) = self
            .send_https_request_full(
                origin,
                Method::POST,
                &path,
                RequestBody::Json(req_body),
                Some(token),
                &extra_headers,
                dispatched,
            )
            .await?;
        match status {
            StatusCode::OK | StatusCode::ACCEPTED => parse_withdraw_assignment_response_checked(
                body.as_slice(),
                status,
                valid_request_id,
                spec,
                Some(token),
            )
            .map_err(ManagementClientError::GatewayApi),
            StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::CONFLICT
            | StatusCode::PRECONDITION_FAILED
            | StatusCode::UNPROCESSABLE_ENTITY => Err(ManagementClientError::GatewayApi(
                classify_gateway_error(status, body.as_slice()),
            )),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Withdraws one hostname assignment by immutable assignment ID, retrying uncertain replies
    /// (transport error, timeout, or 5xx) while preserving the exact original `request_id` and
    /// immutable assignment ID.
    #[allow(clippy::too_many_arguments)]
    pub async fn withdraw_gateway_assignment_with_recovery<CancelFut>(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        request_id: &str,
        spec: &WithdrawAssignmentSpec<'_>,
        options: DevicePollOptions,
        cancel: CancelFut,
    ) -> Result<WithdrawAssignmentResult, ManagementClientError>
    where
        CancelFut: Future<Output = ()>,
    {
        validate_gateway_id(spec.gateway_id).map_err(ManagementClientError::GatewayApi)?;
        validate_assignment_id(spec.assignment_id).map_err(ManagementClientError::GatewayApi)?;
        let valid_request_id = validate_request_id(request_id)
            .map_err(|_| ManagementClientError::GatewayApi(GatewayApiError::InvalidRequestId))?;
        let dispatched = AtomicBool::new(false);
        retry_gateway_mutation_with(
            valid_request_id,
            MAX_GATEWAY_RECOVERY_ATTEMPTS,
            options,
            || {
                self.withdraw_gateway_assignment_once_tracked(
                    origin,
                    token,
                    valid_request_id,
                    spec,
                    Some(&dispatched),
                )
            },
            || dispatched.load(Ordering::SeqCst),
            tokio::time::sleep,
            cancel,
        )
        .await
    }

    async fn retarget_gateway_once_tracked(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        request_id: &str,
        spec: &RetargetGatewaySpec<'_>,
        dispatched: Option<&AtomicBool>,
    ) -> Result<RetargetGatewayResult, ManagementClientError> {
        let valid_gateway_id =
            validate_gateway_id(spec.gateway_id).map_err(ManagementClientError::GatewayApi)?;
        let valid_request_id = validate_request_id(request_id)
            .map_err(|_| ManagementClientError::GatewayApi(GatewayApiError::InvalidRequestId))?;
        let req_body = encode_retarget_gateway_request_body(valid_request_id, spec)
            .map_err(ManagementClientError::GatewayApi)?;
        let path = format!("{GATEWAYS_PATH}/{valid_gateway_id}/target");
        let extra_headers = [(HEADER_IDEMPOTENCY_KEY, valid_request_id.to_owned())];
        let (status, body) = self
            .send_https_request_full(
                origin,
                Method::POST,
                &path,
                RequestBody::Json(req_body),
                Some(token),
                &extra_headers,
                dispatched,
            )
            .await?;
        match status {
            StatusCode::OK | StatusCode::ACCEPTED => parse_retarget_gateway_response_checked(
                body.as_slice(),
                status,
                valid_request_id,
                spec,
                Some(token),
            )
            .map_err(ManagementClientError::GatewayApi),
            StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::CONFLICT
            | StatusCode::PRECONDITION_FAILED
            | StatusCode::UNPROCESSABLE_ENTITY => Err(ManagementClientError::GatewayApi(
                classify_gateway_error(status, body.as_slice()),
            )),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Moves a Gateway to a new target Endpoint while keeping its stable public address,
    /// preserving `request_id` (`Idempotency-Key`) across bounded recovery retries on uncertain
    /// replies and surfacing `RequestIdConflict` and `StaleResponse` unmasked.
    #[allow(clippy::too_many_arguments)]
    pub async fn retarget_gateway_with_recovery<CancelFut>(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        request_id: &str,
        spec: &RetargetGatewaySpec<'_>,
        options: DevicePollOptions,
        cancel: CancelFut,
    ) -> Result<RetargetGatewayResult, ManagementClientError>
    where
        CancelFut: Future<Output = ()>,
    {
        validate_gateway_id(spec.gateway_id).map_err(ManagementClientError::GatewayApi)?;
        let valid_request_id = validate_request_id(request_id)
            .map_err(|_| ManagementClientError::GatewayApi(GatewayApiError::InvalidRequestId))?;
        let dispatched = AtomicBool::new(false);
        retry_gateway_mutation_with(
            valid_request_id,
            MAX_GATEWAY_RECOVERY_ATTEMPTS,
            options,
            || {
                self.retarget_gateway_once_tracked(
                    origin,
                    token,
                    valid_request_id,
                    spec,
                    Some(&dispatched),
                )
            },
            || dispatched.load(Ordering::SeqCst),
            tokio::time::sleep,
            cancel,
        )
        .await
    }

    async fn suspend_gateway_once_tracked(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        request_id: &str,
        spec: &SuspendGatewaySpec<'_>,
        dispatched: Option<&AtomicBool>,
    ) -> Result<SuspendGatewayResult, ManagementClientError> {
        let valid_gateway_id =
            validate_gateway_id(spec.gateway_id).map_err(ManagementClientError::GatewayApi)?;
        let valid_request_id = validate_request_id(request_id)
            .map_err(|_| ManagementClientError::GatewayApi(GatewayApiError::InvalidRequestId))?;
        let req_body = encode_suspend_gateway_request_body(valid_request_id, spec)
            .map_err(ManagementClientError::GatewayApi)?;
        let path = format!("{GATEWAYS_PATH}/{valid_gateway_id}/suspend");
        let extra_headers = [(HEADER_IDEMPOTENCY_KEY, valid_request_id.to_owned())];
        let (status, body) = self
            .send_https_request_full(
                origin,
                Method::POST,
                &path,
                RequestBody::Json(req_body),
                Some(token),
                &extra_headers,
                dispatched,
            )
            .await?;
        match status {
            StatusCode::OK | StatusCode::ACCEPTED => parse_suspend_gateway_response_checked(
                body.as_slice(),
                status,
                valid_request_id,
                spec,
                Some(token),
            )
            .map_err(ManagementClientError::GatewayApi),
            StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::CONFLICT
            | StatusCode::PRECONDITION_FAILED
            | StatusCode::UNPROCESSABLE_ENTITY => Err(ManagementClientError::GatewayApi(
                classify_gateway_error(status, body.as_slice()),
            )),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Suspends public ingress on a Gateway without changing private calls or private Caller
    /// grants, preserving `request_id` (`Idempotency-Key`) across bounded recovery retries.
    #[allow(clippy::too_many_arguments)]
    pub async fn suspend_gateway_with_recovery<CancelFut>(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        request_id: &str,
        spec: &SuspendGatewaySpec<'_>,
        options: DevicePollOptions,
        cancel: CancelFut,
    ) -> Result<SuspendGatewayResult, ManagementClientError>
    where
        CancelFut: Future<Output = ()>,
    {
        validate_gateway_id(spec.gateway_id).map_err(ManagementClientError::GatewayApi)?;
        let valid_request_id = validate_request_id(request_id)
            .map_err(|_| ManagementClientError::GatewayApi(GatewayApiError::InvalidRequestId))?;
        let dispatched = AtomicBool::new(false);
        retry_gateway_mutation_with(
            valid_request_id,
            MAX_GATEWAY_RECOVERY_ATTEMPTS,
            options,
            || {
                self.suspend_gateway_once_tracked(
                    origin,
                    token,
                    valid_request_id,
                    spec,
                    Some(&dispatched),
                )
            },
            || dispatched.load(Ordering::SeqCst),
            tokio::time::sleep,
            cancel,
        )
        .await
    }

    async fn resume_gateway_once_tracked(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        request_id: &str,
        spec: &ResumeGatewaySpec<'_>,
        dispatched: Option<&AtomicBool>,
    ) -> Result<ResumeGatewayResult, ManagementClientError> {
        let valid_gateway_id =
            validate_gateway_id(spec.gateway_id).map_err(ManagementClientError::GatewayApi)?;
        let valid_request_id = validate_request_id(request_id)
            .map_err(|_| ManagementClientError::GatewayApi(GatewayApiError::InvalidRequestId))?;
        let req_body = encode_resume_gateway_request_body(valid_request_id, spec)
            .map_err(ManagementClientError::GatewayApi)?;
        let path = format!("{GATEWAYS_PATH}/{valid_gateway_id}/resume");
        let extra_headers = [(HEADER_IDEMPOTENCY_KEY, valid_request_id.to_owned())];
        let (status, body) = self
            .send_https_request_full(
                origin,
                Method::POST,
                &path,
                RequestBody::Json(req_body),
                Some(token),
                &extra_headers,
                dispatched,
            )
            .await?;
        match status {
            StatusCode::OK | StatusCode::ACCEPTED => parse_resume_gateway_response_checked(
                body.as_slice(),
                status,
                valid_request_id,
                spec,
                Some(token),
            )
            .map_err(ManagementClientError::GatewayApi),
            StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::CONFLICT
            | StatusCode::PRECONDITION_FAILED
            | StatusCode::UNPROCESSABLE_ENTITY => Err(ManagementClientError::GatewayApi(
                classify_gateway_error(status, body.as_slice()),
            )),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Resumes public ingress on a suspended Gateway, preserving `request_id` (`Idempotency-Key`)
    /// across bounded recovery retries on uncertain replies and never scheduling automatic
    /// activation.
    #[allow(clippy::too_many_arguments)]
    pub async fn resume_gateway_with_recovery<CancelFut>(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        request_id: &str,
        spec: &ResumeGatewaySpec<'_>,
        options: DevicePollOptions,
        cancel: CancelFut,
    ) -> Result<ResumeGatewayResult, ManagementClientError>
    where
        CancelFut: Future<Output = ()>,
    {
        validate_gateway_id(spec.gateway_id).map_err(ManagementClientError::GatewayApi)?;
        let valid_request_id = validate_request_id(request_id)
            .map_err(|_| ManagementClientError::GatewayApi(GatewayApiError::InvalidRequestId))?;
        let dispatched = AtomicBool::new(false);
        retry_gateway_mutation_with(
            valid_request_id,
            MAX_GATEWAY_RECOVERY_ATTEMPTS,
            options,
            || {
                self.resume_gateway_once_tracked(
                    origin,
                    token,
                    valid_request_id,
                    spec,
                    Some(&dispatched),
                )
            },
            || dispatched.load(Ordering::SeqCst),
            tokio::time::sleep,
            cancel,
        )
        .await
    }

    async fn delete_gateway_once_tracked(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        request_id: &str,
        spec: &DeleteGatewaySpec<'_>,
        dispatched: Option<&AtomicBool>,
    ) -> Result<DeleteGatewayResult, ManagementClientError> {
        let valid_gateway_id =
            validate_gateway_id(spec.gateway_id).map_err(ManagementClientError::GatewayApi)?;
        let valid_request_id = validate_request_id(request_id)
            .map_err(|_| ManagementClientError::GatewayApi(GatewayApiError::InvalidRequestId))?;
        let req_body = encode_delete_gateway_request_body(valid_request_id, spec)
            .map_err(ManagementClientError::GatewayApi)?;
        let path = format!("{GATEWAYS_PATH}/{valid_gateway_id}/delete");
        let extra_headers = [(HEADER_IDEMPOTENCY_KEY, valid_request_id.to_owned())];
        let (status, body) = self
            .send_https_request_full(
                origin,
                Method::POST,
                &path,
                RequestBody::Json(req_body),
                Some(token),
                &extra_headers,
                dispatched,
            )
            .await?;
        match status {
            StatusCode::OK | StatusCode::ACCEPTED => parse_delete_gateway_response_checked(
                body.as_slice(),
                status,
                valid_request_id,
                spec,
                Some(token),
            )
            .map_err(ManagementClientError::GatewayApi),
            StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::CONFLICT
            | StatusCode::PRECONDITION_FAILED
            | StatusCode::UNPROCESSABLE_ENTITY => Err(ManagementClientError::GatewayApi(
                classify_gateway_error(status, body.as_slice()),
            )),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Deletes a Gateway bound to its immutable ID, expected version, and current display name,
    /// preserving `request_id` (`Idempotency-Key`) across bounded recovery retries on uncertain
    /// replies.
    #[allow(clippy::too_many_arguments)]
    pub async fn delete_gateway_with_recovery<CancelFut>(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        request_id: &str,
        spec: &DeleteGatewaySpec<'_>,
        options: DevicePollOptions,
        cancel: CancelFut,
    ) -> Result<DeleteGatewayResult, ManagementClientError>
    where
        CancelFut: Future<Output = ()>,
    {
        validate_gateway_id(spec.gateway_id).map_err(ManagementClientError::GatewayApi)?;
        let valid_request_id = validate_request_id(request_id)
            .map_err(|_| ManagementClientError::GatewayApi(GatewayApiError::InvalidRequestId))?;
        let dispatched = AtomicBool::new(false);
        retry_gateway_mutation_with(
            valid_request_id,
            MAX_GATEWAY_RECOVERY_ATTEMPTS,
            options,
            || {
                self.delete_gateway_once_tracked(
                    origin,
                    token,
                    valid_request_id,
                    spec,
                    Some(&dispatched),
                )
            },
            || dispatched.load(Ordering::SeqCst),
            tokio::time::sleep,
            cancel,
        )
        .await
    }

    /// Queries `GET /v1/domains` with bearer auth to list customer Domain claims.
    pub async fn list_domains(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
    ) -> Result<Vec<ManagedDomain>, ManagementClientError> {
        let (status, body) = self
            .send_https_request_with_status(origin, Method::GET, DOMAINS_PATH, None, Some(token))
            .await?;
        match status {
            StatusCode::OK => parse_domains_list_response_checked(body.as_slice(), Some(token))
                .map_err(ManagementClientError::DomainApi),
            StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND => Err(ManagementClientError::DomainApi(
                classify_domain_error(status, body.as_slice()),
            )),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Queries `GET /v1/domains/<id>` with bearer auth to inspect one customer Domain claim by
    /// immutable ID.
    pub async fn get_domain(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        domain_id: &str,
    ) -> Result<ManagedDomain, ManagementClientError> {
        let valid_id = validate_domain_id(domain_id).map_err(ManagementClientError::DomainApi)?;
        let path = format!("{DOMAINS_PATH}/{valid_id}");
        let (status, body) = self
            .send_https_request_with_status(origin, Method::GET, &path, None, Some(token))
            .await?;
        match status {
            StatusCode::OK => {
                parse_domain_response_checked(body.as_slice(), Some(valid_id), Some(token))
                    .map_err(ManagementClientError::DomainApi)
            }
            StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::LOCKED => Err(ManagementClientError::DomainApi(classify_domain_error(
                status,
                body.as_slice(),
            ))),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    async fn add_domain_once_tracked(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        request_id: &str,
        domain: &PublicHostnamePattern,
        dispatched: Option<&AtomicBool>,
    ) -> Result<AddDomainResult, ManagementClientError> {
        let valid_request_id = validate_request_id(request_id)
            .map_err(|_| ManagementClientError::DomainApi(DomainApiError::InvalidRequestId))?;
        let req_body = encode_add_domain_request_body(valid_request_id, domain)
            .map_err(ManagementClientError::DomainApi)?;
        let extra_headers = [(HEADER_IDEMPOTENCY_KEY, valid_request_id.to_owned())];
        let (status, body) = self
            .send_https_request_full(
                origin,
                Method::POST,
                DOMAINS_PATH,
                RequestBody::Json(req_body),
                Some(token),
                &extra_headers,
                dispatched,
            )
            .await?;
        match status {
            StatusCode::OK | StatusCode::CREATED => parse_add_domain_response_checked(
                body.as_slice(),
                status,
                valid_request_id,
                domain,
                Some(token),
            )
            .map_err(ManagementClientError::DomainApi),
            StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::CONFLICT
            | StatusCode::PRECONDITION_FAILED
            | StatusCode::UNPROCESSABLE_ENTITY
            | StatusCode::LOCKED => Err(ManagementClientError::DomainApi(classify_domain_error(
                status,
                body.as_slice(),
            ))),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Requests (or idempotently reuses) a customer Domain claim via `POST /v1/domains`, retrying
    /// uncertain replies (transport error, timeout, or 5xx) while preserving `request_id`.
    #[allow(clippy::too_many_arguments)]
    pub async fn add_domain_with_recovery<CancelFut>(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        request_id: &str,
        domain: &PublicHostnamePattern,
        options: DevicePollOptions,
        cancel: CancelFut,
    ) -> Result<AddDomainResult, ManagementClientError>
    where
        CancelFut: Future<Output = ()>,
    {
        let valid_request_id = validate_request_id(request_id)
            .map_err(|_| ManagementClientError::DomainApi(DomainApiError::InvalidRequestId))?;
        let dispatched = AtomicBool::new(false);
        retry_domain_mutation_with(
            valid_request_id,
            MAX_DOMAIN_RECOVERY_ATTEMPTS,
            options,
            || {
                self.add_domain_once_tracked(
                    origin,
                    token,
                    valid_request_id,
                    domain,
                    Some(&dispatched),
                )
            },
            || dispatched.load(Ordering::SeqCst),
            tokio::time::sleep,
            cancel,
        )
        .await
    }

    /// Triggers server-side DNS verification for an immutable Domain claim via
    /// `POST /v1/domains/<id>/verify`.
    pub async fn verify_domain(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        domain_id: &str,
    ) -> Result<ManagedDomain, ManagementClientError> {
        let valid_id = validate_domain_id(domain_id).map_err(ManagementClientError::DomainApi)?;
        let path = format!("{DOMAINS_PATH}/{valid_id}/verify");
        let (status, body) = self
            .send_https_request_with_status(origin, Method::POST, &path, None, Some(token))
            .await?;
        match status {
            StatusCode::OK => {
                parse_verify_domain_response_checked(body.as_slice(), valid_id, Some(token))
                    .map_err(ManagementClientError::DomainApi)
            }
            StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::CONFLICT
            | StatusCode::PRECONDITION_FAILED
            | StatusCode::UNPROCESSABLE_ENTITY
            | StatusCode::LOCKED => Err(ManagementClientError::DomainApi(classify_domain_error(
                status,
                body.as_slice(),
            ))),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    async fn release_domain_once_tracked(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        request_id: &str,
        spec: &ReleaseDomainSpec<'_>,
        dispatched: Option<&AtomicBool>,
    ) -> Result<ReleaseDomainResult, ManagementClientError> {
        let valid_id =
            validate_domain_id(spec.domain_id).map_err(ManagementClientError::DomainApi)?;
        let valid_request_id = validate_request_id(request_id)
            .map_err(|_| ManagementClientError::DomainApi(DomainApiError::InvalidRequestId))?;
        let req_body = encode_release_domain_request_body(valid_request_id, spec)
            .map_err(ManagementClientError::DomainApi)?;
        let path = format!("{DOMAINS_PATH}/{valid_id}/release");
        let extra_headers = [(HEADER_IDEMPOTENCY_KEY, valid_request_id.to_owned())];
        let (status, body) = self
            .send_https_request_full(
                origin,
                Method::POST,
                &path,
                RequestBody::Json(req_body),
                Some(token),
                &extra_headers,
                dispatched,
            )
            .await?;
        match status {
            StatusCode::OK | StatusCode::ACCEPTED => parse_release_domain_response_checked(
                body.as_slice(),
                status,
                valid_request_id,
                spec,
                Some(token),
            )
            .map_err(ManagementClientError::DomainApi),
            StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::CONFLICT
            | StatusCode::PRECONDITION_FAILED
            | StatusCode::UNPROCESSABLE_ENTITY
            | StatusCode::LOCKED => Err(ManagementClientError::DomainApi(classify_domain_error(
                status,
                body.as_slice(),
            ))),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Explicitly releases a customer Domain claim via `POST /v1/domains/<id>/release`, retrying
    /// uncertain replies (transport error, timeout, or 5xx) while preserving `request_id` and the
    /// original immutable claim ID and version.
    #[allow(clippy::too_many_arguments)]
    pub async fn release_domain_with_recovery<CancelFut>(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        request_id: &str,
        spec: &ReleaseDomainSpec<'_>,
        options: DevicePollOptions,
        cancel: CancelFut,
    ) -> Result<ReleaseDomainResult, ManagementClientError>
    where
        CancelFut: Future<Output = ()>,
    {
        validate_domain_id(spec.domain_id).map_err(ManagementClientError::DomainApi)?;
        let valid_request_id = validate_request_id(request_id)
            .map_err(|_| ManagementClientError::DomainApi(DomainApiError::InvalidRequestId))?;
        let dispatched = AtomicBool::new(false);
        retry_domain_mutation_with(
            valid_request_id,
            MAX_DOMAIN_RECOVERY_ATTEMPTS,
            options,
            || {
                self.release_domain_once_tracked(
                    origin,
                    token,
                    valid_request_id,
                    spec,
                    Some(&dispatched),
                )
            },
            || dispatched.load(Ordering::SeqCst),
            tokio::time::sleep,
            cancel,
        )
        .await
    }

    /// Queries `GET /v1/grants` with bearer auth to list directional Caller grants, optionally
    /// filtered by stable caller and/or host Endpoint ID.
    pub async fn list_grants(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        caller_endpoint_id: Option<&str>,
        host_endpoint_id: Option<&str>,
    ) -> Result<Vec<CallerGrant>, ManagementClientError> {
        let mut query_parts = Vec::new();
        if let Some(caller_id) = caller_endpoint_id {
            let valid = validate_endpoint_id(caller_id)
                .map_err(|_| ManagementClientError::GrantApi(GrantApiError::InvalidEndpointId))?;
            query_parts.push(format!("caller_endpoint_id={valid}"));
        }
        if let Some(host_id) = host_endpoint_id {
            let valid = validate_endpoint_id(host_id)
                .map_err(|_| ManagementClientError::GrantApi(GrantApiError::InvalidEndpointId))?;
            query_parts.push(format!("host_endpoint_id={valid}"));
        }
        let path = if query_parts.is_empty() {
            GRANTS_PATH.to_owned()
        } else {
            format!("{GRANTS_PATH}?{}", query_parts.join("&"))
        };
        let (status, body) = self
            .send_https_request_with_status(origin, Method::GET, &path, None, Some(token))
            .await?;
        match status {
            StatusCode::OK => {
                let grants = parse_grants_list_response_checked(body.as_slice(), Some(token))
                    .map_err(ManagementClientError::GrantApi)?;
                for grant in &grants {
                    if caller_endpoint_id.is_some_and(|expected| grant.caller.id != expected)
                        || host_endpoint_id.is_some_and(|expected| grant.host.id != expected)
                    {
                        return Err(ManagementClientError::GrantApi(
                            GrantApiError::InvalidGrantResponse(
                                "returned grant does not match requested caller/host filter",
                            ),
                        ));
                    }
                }
                Ok(grants)
            }
            StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND => Err(ManagementClientError::GrantApi(classify_grant_error(
                status,
                body.as_slice(),
            ))),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Queries `GET /v1/grants/<id>` with bearer auth to inspect one directional Caller grant by
    /// immutable ID.
    pub async fn get_grant(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        grant_id: &str,
    ) -> Result<CallerGrant, ManagementClientError> {
        let valid_id = validate_grant_id(grant_id).map_err(ManagementClientError::GrantApi)?;
        let path = format!("{GRANTS_PATH}/{valid_id}");
        let (status, body) = self
            .send_https_request_with_status(origin, Method::GET, &path, None, Some(token))
            .await?;
        match status {
            StatusCode::OK => {
                parse_grant_response_checked(body.as_slice(), Some(valid_id), Some(token))
                    .map_err(ManagementClientError::GrantApi)
            }
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND => Err(
                ManagementClientError::GrantApi(classify_grant_error(status, body.as_slice())),
            ),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Sends one `POST /v1/grants` request bound to `request_id` (`Idempotency-Key`) and the
    /// confirmed caller/host IDs, versions, and full `rw1...` identities.
    async fn create_grant_once_tracked(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        request_id: &str,
        spec: &GrantTargetSpec<'_>,
        dispatched: Option<&AtomicBool>,
    ) -> Result<CreateGrantResult, ManagementClientError> {
        let valid_request_id =
            validate_request_id(request_id).map_err(ManagementClientError::GrantApi)?;
        let req_body = encode_create_grant_request_body(valid_request_id, spec)
            .map_err(ManagementClientError::GrantApi)?;
        let extra_headers = [(HEADER_IDEMPOTENCY_KEY, valid_request_id.to_owned())];
        let (status, body) = self
            .send_https_request_full(
                origin,
                Method::POST,
                GRANTS_PATH,
                RequestBody::Json(req_body),
                Some(token),
                &extra_headers,
                dispatched,
            )
            .await?;
        match status {
            StatusCode::OK | StatusCode::CREATED | StatusCode::ACCEPTED => {
                parse_create_grant_response_checked(
                    body.as_slice(),
                    status,
                    valid_request_id,
                    spec,
                    Some(token),
                )
                .map_err(ManagementClientError::GrantApi)
            }
            StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::CONFLICT
            | StatusCode::PRECONDITION_FAILED => Err(ManagementClientError::GrantApi(
                classify_grant_error(status, body.as_slice()),
            )),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Creates (or idempotently regrants) a directional Caller grant, retrying uncertain replies
    /// (transport error, timeout, or 5xx) while preserving the exact original `request_id`.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_grant_with_recovery<CancelFut>(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        request_id: &str,
        spec: &GrantTargetSpec<'_>,
        options: DevicePollOptions,
        cancel: CancelFut,
    ) -> Result<CreateGrantResult, ManagementClientError>
    where
        CancelFut: Future<Output = ()>,
    {
        let valid_request_id =
            validate_request_id(request_id).map_err(ManagementClientError::GrantApi)?;
        let dispatched = AtomicBool::new(false);
        retry_grant_mutation_with(
            valid_request_id,
            MAX_GRANT_RECOVERY_ATTEMPTS,
            options,
            || {
                self.create_grant_once_tracked(
                    origin,
                    token,
                    valid_request_id,
                    spec,
                    Some(&dispatched),
                )
            },
            || dispatched.load(Ordering::SeqCst),
            tokio::time::sleep,
            cancel,
        )
        .await
    }

    /// Sends one `POST /v1/grants/<id>/revoke` request bound to `request_id`, `expected_version`,
    /// and the confirmed caller/host IDs, versions, and full `rw1...` identities.
    #[allow(clippy::too_many_arguments)]
    async fn revoke_grant_once_tracked(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        grant_id: &str,
        request_id: &str,
        expected_version: u64,
        spec: &GrantTargetSpec<'_>,
        dispatched: Option<&AtomicBool>,
    ) -> Result<RevokeGrantResult, ManagementClientError> {
        let valid_id = validate_grant_id(grant_id).map_err(ManagementClientError::GrantApi)?;
        let valid_request_id =
            validate_request_id(request_id).map_err(ManagementClientError::GrantApi)?;
        let req_body = encode_revoke_grant_request_body(valid_request_id, expected_version, spec)
            .map_err(ManagementClientError::GrantApi)?;
        let path = format!("{GRANTS_PATH}/{valid_id}/revoke");
        let extra_headers = [(HEADER_IDEMPOTENCY_KEY, valid_request_id.to_owned())];
        let (status, body) = self
            .send_https_request_full(
                origin,
                Method::POST,
                &path,
                RequestBody::Json(req_body),
                Some(token),
                &extra_headers,
                dispatched,
            )
            .await?;
        match status {
            StatusCode::OK | StatusCode::ACCEPTED => parse_revoke_grant_response_checked(
                body.as_slice(),
                status,
                valid_request_id,
                valid_id,
                spec,
                Some(token),
            )
            .map_err(ManagementClientError::GrantApi),
            StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::CONFLICT
            | StatusCode::PRECONDITION_FAILED => Err(ManagementClientError::GrantApi(
                classify_grant_error(status, body.as_slice()),
            )),
            _ => Err(ManagementClientError::UnexpectedStatus { status }),
        }
    }

    /// Revokes a directional Caller grant, retrying uncertain replies (transport error, timeout,
    /// or 5xx) while preserving the exact original `request_id`.
    #[allow(clippy::too_many_arguments)]
    pub async fn revoke_grant_with_recovery<CancelFut>(
        &self,
        origin: &ManagementOrigin,
        token: &AccessToken,
        grant_id: &str,
        request_id: &str,
        expected_version: u64,
        spec: &GrantTargetSpec<'_>,
        options: DevicePollOptions,
        cancel: CancelFut,
    ) -> Result<RevokeGrantResult, ManagementClientError>
    where
        CancelFut: Future<Output = ()>,
    {
        let valid_id = validate_grant_id(grant_id).map_err(ManagementClientError::GrantApi)?;
        let valid_request_id =
            validate_request_id(request_id).map_err(ManagementClientError::GrantApi)?;
        let dispatched = AtomicBool::new(false);
        retry_grant_mutation_with(
            valid_request_id,
            MAX_GRANT_RECOVERY_ATTEMPTS,
            options,
            || {
                self.revoke_grant_once_tracked(
                    origin,
                    token,
                    valid_id,
                    valid_request_id,
                    expected_version,
                    spec,
                    Some(&dispatched),
                )
            },
            || dispatched.load(Ordering::SeqCst),
            tokio::time::sleep,
            cancel,
        )
        .await
    }

    /// Requests a short-lived one-use enrollment challenge for `purpose` from the verified origin.
    ///
    /// Uses no human bearer token.
    pub async fn request_enrollment_challenge(
        &self,
        origin: &ManagementOrigin,
        purpose: EnrollmentPurpose,
        key: &IdentityKey,
    ) -> Result<EnrollmentChallenge, EnrollmentError> {
        let req_body = encode_challenge_request_body(purpose, key)?;
        let (status, body) = self
            .send_https_request_full(
                origin,
                Method::POST,
                ENROLLMENT_CHALLENGES_PATH,
                RequestBody::Json(req_body),
                None,
                &[],
                None,
            )
            .await
            .map_err(|error| EnrollmentError::Transport(Box::new(error)))?;
        match status {
            StatusCode::OK | StatusCode::CREATED => {
                parse_challenge_response(body.as_slice(), purpose, Instant::now())
            }
            _ => Err(classify_enrollment_error(status, body.as_slice())),
        }
    }

    /// Starts headless enrollment for `key` with `installation_name` using a fresh one-use proof.
    ///
    /// Uses no human bearer token.
    pub async fn start_enrollment(
        &self,
        origin: &ManagementOrigin,
        key: &IdentityKey,
        installation_name: &str,
    ) -> Result<EnrollmentStartResponse, EnrollmentError> {
        let challenge = self
            .request_enrollment_challenge(origin, EnrollmentPurpose::Start, key)
            .await?;
        let req_body = encode_start_request_body(key, installation_name)?;
        let proof = build_request_proof(
            key,
            EnrollmentPurpose::Start,
            origin,
            &Method::POST,
            ENROLLMENT_START_PATH,
            &challenge,
            req_body.as_slice(),
            Instant::now(),
        )?;
        let extra_headers = proof.to_header_pairs();
        let (status, body) = self
            .send_https_request_full(
                origin,
                Method::POST,
                ENROLLMENT_START_PATH,
                RequestBody::Json(req_body),
                None,
                &extra_headers,
                None,
            )
            .await
            .map_err(|error| EnrollmentError::Transport(Box::new(error)))?;
        match status {
            StatusCode::OK | StatusCode::CREATED => parse_start_response(body.as_slice(), origin),
            _ => Err(classify_enrollment_error(status, body.as_slice())),
        }
    }

    /// Sends one enrollment status poll using a fresh one-use proof and the private handle in the
    /// POST body (never in URLs or headers).
    pub async fn poll_enrollment_status_once(
        &self,
        origin: &ManagementOrigin,
        key: &IdentityKey,
        enrollment_id: &str,
        handle: &EnrollmentHandle,
    ) -> Result<EnrollmentPollStatus, EnrollmentError> {
        let challenge = self
            .request_enrollment_challenge(origin, EnrollmentPurpose::Poll, key)
            .await?;
        check_challenge_handle_not_reflected(&challenge, handle)?;
        let req_body = encode_status_request_body(handle)?;
        let proof = build_request_proof(
            key,
            EnrollmentPurpose::Poll,
            origin,
            &Method::POST,
            ENROLLMENT_STATUS_PATH,
            &challenge,
            req_body.as_slice(),
            Instant::now(),
        )?;
        let extra_headers = proof.to_header_pairs();
        let (status, body) = self
            .send_https_request_full(
                origin,
                Method::POST,
                ENROLLMENT_STATUS_PATH,
                RequestBody::Json(req_body),
                None,
                &extra_headers,
                None,
            )
            .await
            .map_err(|error| EnrollmentError::Transport(Box::new(error)))?;
        match status {
            StatusCode::OK => parse_poll_response(body.as_slice(), enrollment_id, handle),
            _ => Err(classify_enrollment_error(status, body.as_slice())),
        }
    }

    /// Polls enrollment status until remote approval arrives, a terminal error occurs, the
    /// start-anchored deadline elapses, or `cancel` resolves.
    pub async fn poll_enrollment_status<CancelFut>(
        &self,
        origin: &ManagementOrigin,
        key: &IdentityKey,
        started: &EnrollmentStartResponse,
        options: DevicePollOptions,
        cancel: CancelFut,
    ) -> Result<(ApprovedEnrollment, Instant), EnrollmentError>
    where
        CancelFut: Future<Output = ()>,
    {
        let deadline = started.deadline(options);
        let approved = poll_enrollment_status_with(
            started.interval,
            deadline,
            options,
            || {
                self.poll_enrollment_status_once(
                    origin,
                    key,
                    &started.enrollment_id,
                    &started.enrollment_handle,
                )
            },
            Instant::now,
            tokio::time::sleep,
            cancel,
        )
        .await?;
        Ok((approved, deadline))
    }

    /// Sends one finalize request with a fresh one-use proof, bound final consent signature, and
    /// the original private enrollment handle in the POST body.
    pub async fn finalize_enrollment_once(
        &self,
        origin: &ManagementOrigin,
        metadata: &VerifiedMetadata,
        key: &IdentityKey,
        approved: &ApprovedEnrollment,
        handle: &EnrollmentHandle,
    ) -> Result<VerifiedEnrollmentResult, EnrollmentError> {
        self.finalize_enrollment_once_tracked(
            origin,
            metadata,
            key,
            approved,
            handle,
            &[],
            None,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn finalize_enrollment_once_tracked(
        &self,
        origin: &ManagementOrigin,
        metadata: &VerifiedMetadata,
        key: &IdentityKey,
        approved: &ApprovedEnrollment,
        handle: &EnrollmentHandle,
        selected_callers: &[EnrollmentCallerCandidate],
        grant_request_id: Option<&str>,
        finalize_dispatched: Option<&AtomicBool>,
    ) -> Result<VerifiedEnrollmentResult, EnrollmentError> {
        let challenge = self
            .request_enrollment_challenge(origin, EnrollmentPurpose::Finalize, key)
            .await?;
        check_challenge_handle_not_reflected(&challenge, handle)?;
        let consent_sig = build_final_consent_signature_with_callers(
            key,
            origin,
            &metadata.runewarp_control,
            &approved.enrollment_id,
            &approved.owner,
            &approved.installation_name,
            selected_callers,
        )?;
        let req_body = encode_finalize_request_body_with_callers(
            &metadata.runewarp_control,
            key,
            approved,
            handle,
            &consent_sig,
            selected_callers,
            grant_request_id,
        )?;
        let proof = build_request_proof(
            key,
            EnrollmentPurpose::Finalize,
            origin,
            &Method::POST,
            ENROLLMENT_FINALIZE_PATH,
            &challenge,
            req_body.as_slice(),
            Instant::now(),
        )?;
        let extra_headers = proof.to_header_pairs();
        let (status, body) = self
            .send_https_request_full(
                origin,
                Method::POST,
                ENROLLMENT_FINALIZE_PATH,
                RequestBody::Json(req_body),
                None,
                &extra_headers,
                finalize_dispatched,
            )
            .await
            .map_err(|error| EnrollmentError::Transport(Box::new(error)))?;
        match status {
            StatusCode::OK | StatusCode::CREATED => parse_finalize_response_with_callers(
                body.as_slice(),
                origin,
                &metadata.runewarp_control,
                &approved.enrollment_id,
                &approved.owner,
                &approved.installation_name,
                &key.endpoint_identity(),
                handle,
                selected_callers,
            ),
            _ => Err(classify_finalize_enrollment_error(
                status,
                body.as_slice(),
                !selected_callers.is_empty(),
            )),
        }
    }

    /// Finalizes an approved enrollment, retrying uncertain replies (transport error, timeout, or
    /// 5xx) using the original private handle and a fresh challenge/proof on every retry.
    #[allow(clippy::too_many_arguments)]
    pub async fn finalize_enrollment_with_recovery<CancelFut>(
        &self,
        origin: &ManagementOrigin,
        metadata: &VerifiedMetadata,
        key: &IdentityKey,
        approved: &ApprovedEnrollment,
        handle: &EnrollmentHandle,
        deadline: Instant,
        options: DevicePollOptions,
        cancel: CancelFut,
    ) -> Result<VerifiedEnrollmentResult, EnrollmentError>
    where
        CancelFut: Future<Output = ()>,
    {
        self.finalize_enrollment_with_callers_and_recovery(
            origin,
            metadata,
            key,
            approved,
            handle,
            &[],
            None,
            deadline,
            options,
            cancel,
        )
        .await
    }

    /// Finalizes an approved enrollment with optional explicitly selected existing callers,
    /// preserving the original `grant_request_id` and private handle across recovery retries.
    #[allow(clippy::too_many_arguments)]
    pub async fn finalize_enrollment_with_callers_and_recovery<CancelFut>(
        &self,
        origin: &ManagementOrigin,
        metadata: &VerifiedMetadata,
        key: &IdentityKey,
        approved: &ApprovedEnrollment,
        handle: &EnrollmentHandle,
        selected_callers: &[EnrollmentCallerCandidate],
        grant_request_id: Option<&str>,
        deadline: Instant,
        options: DevicePollOptions,
        cancel: CancelFut,
    ) -> Result<VerifiedEnrollmentResult, EnrollmentError>
    where
        CancelFut: Future<Output = ()>,
    {
        let dispatched = AtomicBool::new(false);
        finalize_enrollment_with_recovery_with(
            deadline,
            MAX_FINALIZE_RECOVERY_ATTEMPTS,
            options,
            || {
                self.finalize_enrollment_once_tracked(
                    origin,
                    metadata,
                    key,
                    approved,
                    handle,
                    selected_callers,
                    grant_request_id,
                    Some(&dispatched),
                )
            },
            || dispatched.load(Ordering::SeqCst),
            Instant::now,
            tokio::time::sleep,
            cancel,
        )
        .await
    }

    async fn send_https_request(
        &self,
        origin: &ManagementOrigin,
        method: Method,
        path_and_query: &str,
        form_body: Option<SensitiveBytes>,
        bearer_token: Option<&AccessToken>,
    ) -> Result<SensitiveBytes, ManagementClientError> {
        let (status, body) = self
            .send_https_request_with_status(origin, method, path_and_query, form_body, bearer_token)
            .await?;
        if status != StatusCode::OK {
            return Err(ManagementClientError::UnexpectedStatus { status });
        }
        Ok(body)
    }

    async fn send_https_request_with_status(
        &self,
        origin: &ManagementOrigin,
        method: Method,
        path_and_query: &str,
        form_body: Option<SensitiveBytes>,
        bearer_token: Option<&AccessToken>,
    ) -> Result<(StatusCode, SensitiveBytes), ManagementClientError> {
        let body = match form_body {
            Some(bytes) => RequestBody::Form(bytes),
            None => RequestBody::Empty,
        };
        self.send_https_request_full(
            origin,
            method,
            path_and_query,
            body,
            bearer_token,
            &[],
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_https_request_full(
        &self,
        origin: &ManagementOrigin,
        method: Method,
        path_and_query: &str,
        request_body: RequestBody,
        bearer_token: Option<&AccessToken>,
        extra_headers: &[(&'static str, String)],
        on_before_send: Option<&AtomicBool>,
    ) -> Result<(StatusCode, SensitiveBytes), ManagementClientError> {
        let client_config = build_management_tls_config(&self.config.trust)?;
        let timeout_duration = self.config.request_timeout;
        let max_bytes = self.config.max_response_bytes;
        let connect_addr = self.config.connect_addr;

        tokio::time::timeout(timeout_duration, async move {
            let tcp = match connect_addr {
                Some(addr) => TcpStream::connect(addr)
                    .await
                    .map_err(ManagementClientError::Connect)?,
                None => {
                    let socket_addrs: Vec<_> =
                        tokio::net::lookup_host((origin.host(), origin.port()))
                            .await
                            .map_err(ManagementClientError::Dns)?
                            .collect();
                    if socket_addrs.is_empty() {
                        return Err(ManagementClientError::Dns(std::io::Error::new(
                            std::io::ErrorKind::NotFound,
                            "management hostname resolved to no addresses",
                        )));
                    }
                    TcpStream::connect(socket_addrs.as_slice())
                        .await
                        .map_err(ManagementClientError::Connect)?
                }
            };
            tcp.set_nodelay(true)
                .map_err(ManagementClientError::Connect)?;

            let server_name = ServerName::try_from(origin.host())
                .map_err(|_| ManagementClientError::ServerName(origin.host().to_owned()))?
                .to_owned();
            let connector = TlsConnector::from(client_config);
            let tls_stream = connector
                .connect(server_name, tcp)
                .await
                .map_err(ManagementClientError::Tls)?;

            let negotiated_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(ALPN_H2);
            let authority = origin.authority();
            let io = TokioIo::new(tls_stream);

            if negotiated_h2 {
                let (mut sender, conn) =
                    hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
                        .await
                        .map_err(ManagementClientError::Http)?;
                let driver = tokio::spawn(conn);
                let request = build_request(
                    method,
                    &authority,
                    path_and_query,
                    request_body,
                    bearer_token,
                    extra_headers,
                    true,
                )?;
                if let Some(flag) = on_before_send {
                    flag.store(true, Ordering::SeqCst);
                }
                let response = sender
                    .send_request(request)
                    .await
                    .map_err(ManagementClientError::Http)?;
                let body = read_checked_response(response, max_bytes).await;
                driver.abort();
                body
            } else {
                let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
                    .await
                    .map_err(ManagementClientError::Http)?;
                let driver = tokio::spawn(conn);
                let request = build_request(
                    method,
                    &authority,
                    path_and_query,
                    request_body,
                    bearer_token,
                    extra_headers,
                    false,
                )?;
                if let Some(flag) = on_before_send {
                    flag.store(true, Ordering::SeqCst);
                }
                let response = sender
                    .send_request(request)
                    .await
                    .map_err(ManagementClientError::Http)?;
                let body = read_checked_response(response, max_bytes).await;
                driver.abort();
                body
            }
        })
        .await
        .map_err(|_| ManagementClientError::Timeout)?
    }
}

enum RequestBody {
    Empty,
    Form(SensitiveBytes),
    Json(SensitiveBytes),
}

fn build_request(
    method: Method,
    authority: &str,
    path_and_query: &str,
    request_body: RequestBody,
    bearer_token: Option<&AccessToken>,
    extra_headers: &[(&'static str, String)],
    use_h2: bool,
) -> Result<Request<Full<SensitiveBuf>>, ManagementClientError> {
    let uri = if use_h2 {
        Uri::builder()
            .scheme("https")
            .authority(authority)
            .path_and_query(path_and_query)
            .build()
    } else {
        Uri::builder().path_and_query(path_and_query).build()
    }
    .map_err(|error| ManagementClientError::InvalidRequestUri(error.to_string()))?;

    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::ACCEPT, "application/json")
        .header(
            header::USER_AGENT,
            concat!("runewarp/", env!("CARGO_PKG_VERSION")),
        );

    if let Some(token) = bearer_token {
        let mut auth_bytes = SensitiveBytes::empty();
        auth_bytes.extend_from_slice(b"Bearer ");
        auth_bytes.extend_from_slice(token.expose_secret().as_bytes());
        let mut header_value = http::HeaderValue::from_maybe_shared(Bytes::from_owner(auth_bytes))
            .map_err(|_| ManagementClientError::InvalidBearerHeader)?;
        header_value.set_sensitive(true);
        builder = builder.header(header::AUTHORIZATION, header_value);
    }

    for (name, value) in extra_headers {
        builder = builder.header(*name, value.as_str());
    }

    if !use_h2 {
        builder = builder.header(header::HOST, authority);
    }

    let body = match request_body {
        RequestBody::Form(encoded) => {
            builder = builder.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
            Full::new(SensitiveBuf::new(encoded))
        }
        RequestBody::Json(encoded) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Full::new(SensitiveBuf::new(encoded))
        }
        RequestBody::Empty => Full::new(SensitiveBuf::new(SensitiveBytes::empty())),
    };

    builder
        .body(body)
        .map_err(|error| ManagementClientError::InvalidRequestUri(error.to_string()))
}

async fn read_checked_response(
    response: http::Response<Incoming>,
    max_bytes: usize,
) -> Result<(StatusCode, SensitiveBytes), ManagementClientError> {
    let status = response.status();
    if status.is_redirection() {
        return Err(ManagementClientError::RedirectNotAllowed { status });
    }

    let mut body = response.into_body();
    let mut bytes = SensitiveBytes::empty();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(ManagementClientError::Http)?;
        if let Some(chunk) = frame.data_ref() {
            if bytes.len().saturating_add(chunk.len()) > max_bytes {
                return Err(ManagementClientError::ResponseTooLarge { limit: max_bytes });
            }
            bytes.extend_from_slice(chunk);
        }
    }
    Ok((status, bytes))
}

fn build_management_tls_config(
    trust: &ControlTrust,
) -> Result<Arc<rustls::ClientConfig>, ManagementClientError> {
    let mut roots = RootCertStore::empty();
    match trust {
        ControlTrust::System => {
            let native = rustls_native_certs::load_native_certs();
            let error_count = native.errors.len();
            let mut loaded = 0;
            for cert in native.certs {
                roots
                    .add(cert)
                    .map_err(|error| ManagementClientError::Trust(error.to_string()))?;
                loaded += 1;
            }
            if loaded == 0 {
                return Err(ManagementClientError::Trust(format!(
                    "failed to load system trust store ({error_count} native cert errors)"
                )));
            }
        }
        ControlTrust::CaFile(path) => {
            let certs = load_certificate_chain(path)
                .map_err(|error| ManagementClientError::Trust(error.to_string()))?;
            if certs.is_empty() {
                return Err(ManagementClientError::Trust(format!(
                    "CA file {} contained no certificates",
                    path.display()
                )));
            }
            for cert in certs {
                roots
                    .add(cert)
                    .map_err(|error| ManagementClientError::Trust(error.to_string()))?;
            }
        }
    }

    // Native management requests are controlled links: TLS 1.3 with X25519MLKEM768 only.
    let mut client_config = crate::crypto::controlled_client_config_builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_config.alpn_protocols = vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()];
    client_config.enable_sni = true;
    Ok(Arc::new(client_config))
}

fn is_key_exchange_policy_failure(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .is_some_and(crate::crypto::is_key_exchange_policy_failure)
}

#[derive(Debug)]
pub enum ManagementClientError {
    Trust(String),
    Dns(std::io::Error),
    Connect(std::io::Error),
    ServerName(String),
    Tls(std::io::Error),
    InvalidRequestUri(String),
    InvalidBearerHeader,
    Http(hyper::Error),
    Timeout,
    RedirectNotAllowed { status: StatusCode },
    UnexpectedStatus { status: StatusCode },
    ResponseTooLarge { limit: usize },
    Metadata(MetadataValidationError),
    DeviceAuthorization(DeviceAuthorizationValidationError),
    TokenPoll(TokenPollError),
    Api(ManagementApiError),
    DomainApi(DomainApiError),
    EndpointApi(EndpointApiError),
    GatewayApi(GatewayApiError),
    GrantApi(GrantApiError),
}

impl fmt::Display for ManagementClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Trust(error) => write!(formatter, "management TLS trust error: {error}"),
            Self::Dns(error) => write!(formatter, "management DNS lookup failed: {error}"),
            Self::Connect(error) => write!(formatter, "management TCP connect failed: {error}"),
            Self::ServerName(name) => {
                write!(formatter, "invalid management server name `{name}`")
            }
            Self::Tls(error) if is_key_exchange_policy_failure(error) => write!(
                formatter,
                "management TLS handshake failed: the management server's TLS terminator {}: {error}",
                crate::crypto::HYBRID_KEY_EXCHANGE_REQUIRED
            ),
            Self::Tls(error) => write!(formatter, "management TLS handshake failed: {error}"),
            Self::InvalidRequestUri(error) => {
                write!(formatter, "invalid management request URI: {error}")
            }
            Self::InvalidBearerHeader => {
                formatter.write_str("invalid bearer authorization header value")
            }
            Self::Http(error) => write!(formatter, "management HTTP error: {error}"),
            Self::Timeout => formatter.write_str("management HTTPS request timed out"),
            Self::RedirectNotAllowed { status } => write!(
                formatter,
                "management server returned HTTP redirect {status}; redirects are refused"
            ),
            Self::UnexpectedStatus { status } => write!(
                formatter,
                "management server returned unexpected HTTP status {status}"
            ),
            Self::ResponseTooLarge { limit } => write!(
                formatter,
                "management server response exceeded the {limit}-byte limit"
            ),
            Self::Metadata(error) => write!(formatter, "{error}"),
            Self::DeviceAuthorization(error) => write!(formatter, "{error}"),
            Self::TokenPoll(error) => write!(formatter, "{error}"),
            Self::Api(error) => write!(formatter, "{error}"),
            Self::DomainApi(error) => write!(formatter, "{error}"),
            Self::EndpointApi(error) => write!(formatter, "{error}"),
            Self::GatewayApi(error) => write!(formatter, "{error}"),
            Self::GrantApi(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for ManagementClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Dns(error) | Self::Connect(error) | Self::Tls(error) => Some(error),
            Self::Http(error) => Some(error),
            Self::Metadata(error) => Some(error),
            Self::DeviceAuthorization(error) => Some(error),
            Self::TokenPoll(error) => Some(error),
            Self::Api(error) => Some(error),
            Self::DomainApi(error) => Some(error),
            Self::EndpointApi(error) => Some(error),
            Self::GatewayApi(error) => Some(error),
            Self::GrantApi(error) => Some(error),
            Self::Trust(_)
            | Self::ServerName(_)
            | Self::InvalidRequestUri(_)
            | Self::InvalidBearerHeader
            | Self::Timeout
            | Self::RedirectNotAllowed { .. }
            | Self::UnexpectedStatus { .. }
            | Self::ResponseTooLarge { .. } => None,
        }
    }
}
