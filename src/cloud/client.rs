use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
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
use super::metadata::{MetadataValidationError, VerifiedMetadata, parse_and_verify_metadata};
use super::origin::ManagementOrigin;
use super::token::{
    AccessToken, DevicePollOptions, DeviceTokenPollOutcome, TokenPollError, VerifiedTokenResponse,
    encode_device_token_request_body, parse_token_error_response, parse_token_response,
    poll_device_token_with,
};
use crate::ControlTrust;
use crate::tls_material::load_certificate_chain;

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
                    form_body,
                    bearer_token,
                    true,
                )?;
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
                    form_body,
                    bearer_token,
                    false,
                )?;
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

fn build_request(
    method: Method,
    authority: &str,
    path_and_query: &str,
    form_body: Option<SensitiveBytes>,
    bearer_token: Option<&AccessToken>,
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

    if !use_h2 {
        builder = builder.header(header::HOST, authority);
    }

    let body = match form_body {
        Some(encoded) => {
            builder = builder.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
            Full::new(SensitiveBuf::new(encoded))
        }
        None => Full::new(SensitiveBuf::new(SensitiveBytes::empty())),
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
