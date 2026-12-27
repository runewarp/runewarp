//! Integration tests for `runewarp cloud grant {list,create,revoke}` and optional enrollment
//! caller approval driving the real CLI binary against a local TLS 1.3 X25519MLKEM768 HTTPS
//! fixture server, including real Unix PTY interactive consent prompts.

#[cfg(all(debug_assertions, unix))]
mod cli_grant_fixture_tests {
    use std::collections::HashMap;
    use std::fs::OpenOptions;
    use std::io::{Read, Write as _};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command as StdCommand, ExitStatus, Stdio};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use assert_cmd::Command;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
    use base64::Engine as _;
    use bytes::Bytes;
    use http::{Request, Response, StatusCode, header};
    use http_body_util::{BodyExt as _, Full};
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use runewarp::IdentityKey;
    use runewarp::cloud::{
        AccessToken, HEADER_IDEMPOTENCY_KEY, InstallationStore, ManagementOrigin,
        SESSION_SCHEMA_VERSION, SessionStore, StoredSession,
    };
    use rustix::fs::{OFlags, fcntl_setfl};
    use rustix::io::{FdFlags, fcntl_setfd};
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
    use rustls::crypto::CryptoProvider;
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use serde_json::{Value, json};
    use tempfile::TempDir;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

    const SECRET_ACCESS_TOKEN: &str = "rw_secret_grant_mgmt_tok_1234567890";
    const KEY_LAPTOP: &str = "rw1faak775mpuxjhy0f9j99ma4yfcqjx3t83x4ummcpydzk0zdtehhsxsqd7a";
    const KEY_HOME_OLD: &str = "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md";
    const KEY_HOME_NEW: &str = "rw1y3h5f6g7h8j9k0l2m3n4p5q6r7s8t9u0v2w3x4y5z6a7b8c9d0e2f3g4h5";

    fn hybrid_provider() -> CryptoProvider {
        CryptoProvider {
            kx_groups: vec![kx_group::X25519MLKEM768],
            ..default_provider()
        }
    }

    fn valid_key_c() -> String {
        let key = IdentityKey::generate().unwrap();
        key.endpoint_identity().to_string()
    }

    #[derive(Clone, Debug)]
    struct RecordedRequest {
        method: String,
        path: String,
        query: Option<String>,
        authorization: Option<String>,
        idempotency_key: Option<String>,
        body: String,
    }

    #[derive(Clone, Debug)]
    struct FixtureEndpoint {
        id: String,
        name: String,
        version: u64,
        endpoint_identity: String,
        lifecycle: String,
        connection_state: String,
    }

    impl FixtureEndpoint {
        fn to_json(&self) -> Value {
            json!({
                "id": self.id,
                "name": self.name,
                "version": self.version,
                "endpoint_identity": self.endpoint_identity,
                "lifecycle": self.lifecycle,
                "connection": { "state": self.connection_state },
                "last_known_inventory": {
                    "services": ["ssh"],
                    "freshness": "stale"
                }
            })
        }

        fn to_ref_json(&self) -> Value {
            json!({
                "id": self.id,
                "name": self.name,
                "version": self.version,
                "endpoint_identity": self.endpoint_identity,
            })
        }
    }

    #[derive(Clone, Debug)]
    struct FixtureGrant {
        id: String,
        version: u64,
        caller: FixtureEndpoint,
        host: FixtureEndpoint,
        lifecycle: String,
        enforcement: Option<String>,
    }

    impl FixtureGrant {
        fn to_json(&self) -> Value {
            let mut obj = json!({
                "id": self.id,
                "version": self.version,
                "direction": "caller_to_host",
                "caller": self.caller.to_ref_json(),
                "host": self.host.to_ref_json(),
                "lifecycle": self.lifecycle,
                "created_at": "2026-12-27T11:00:00Z",
            });
            if let Some(ref enf) = self.enforcement {
                obj["enforcement"] = json!(enf);
            }
            if self.lifecycle == "revoked" {
                obj["revoked_at"] = json!("2026-12-27T11:05:00Z");
            }
            obj
        }
    }

    struct FixtureState {
        origin_host: String,
        origin_port: u16,
        expected_token: String,
        endpoints: HashMap<String, FixtureEndpoint>,
        grants: Vec<FixtureGrant>,
        next_grant_seq: u64,
        /// Number of `POST /v1/grants` calls to fail with 503 before succeeding.
        fail_create_with_503: usize,
        /// Number of `POST /v1/grants/<id>/revoke` calls to fail with 503 before succeeding.
        fail_revoke_with_503: usize,
        /// Whether `POST /v1/grants` returns `202 Accepted` (`pending`) vs `201 Created` (`enforced`).
        create_returns_pending: bool,
        /// Enforcement value returned on identical regrant (`pending` or `enforced`).
        regrant_enforcement: String,
        /// Deny any grant create with this `(caller_id, host_id)` pair using 403 Forbidden.
        deny_pair: Option<(String, String)>,
        /// Reflect secret token in `GET /v1/grants` response when true.
        reflect_secret_in_list: bool,
        /// Ignore caller/host query filters on `GET /v1/grants` when true (tests client-side filter enforcement).
        ignore_list_filters: bool,
        /// Fail next `POST /v1/grants` with 403 after `fail_create_with_503` finishes.
        fail_create_with_403_after_503: bool,
        /// Return malformed 201 JSON on `POST /v1/grants` when true.
        malformed_create_201: bool,
        /// Return 201 with reflected bearer token on `POST /v1/grants` when true.
        reflect_secret_in_create_201: bool,
        /// Return unexpected 204 No Content on `POST /v1/grants` when true.
        create_returns_204: bool,
        /// Reflect login bearer token in `POST /v1/enrollments` start `user_code` when true.
        reflect_token_in_enroll_start: bool,
        /// Reflect login bearer token in `POST /v1/enrollments/finalize` `owner.account_name` when true.
        reflect_token_in_enroll_finalize_owner: bool,
        /// Return 409 `proof_replayed` on `POST /v1/enrollments/finalize` when true.
        enroll_finalize_proof_replayed: bool,
        /// Return an unspecified 409 `{}` on `POST /v1/enrollments/finalize` when true.
        enroll_finalize_generic_409: bool,
        /// Optional enrollment available callers offered in `POST /v1/enrollments/status`.
        enroll_available_callers: Vec<FixtureEndpoint>,
        /// When true, `POST /v1/enrollments/finalize` with selected callers fails with 409 stale.
        enroll_stale_callers: bool,
        /// Number of `POST /v1/enrollments/finalize` calls to fail with 503 before succeeding.
        fail_enroll_finalize_with_503: usize,
        /// Count of cryptographically verified consent signatures with selected callers.
        verified_caller_consent_count: usize,
        /// Counter for enrollment challenge IDs.
        challenge_seq: u64,
        /// Active enrollment state.
        enroll_id: String,
        enroll_handle: String,
        enroll_name: String,
        enroll_identity: String,
        requests: Vec<RecordedRequest>,
    }

    impl FixtureState {
        fn new(origin_host: &str, origin_port: u16, key_c: &str) -> Self {
            let mut endpoints = HashMap::new();
            endpoints.insert(
                "inst_laptop".to_owned(),
                FixtureEndpoint {
                    id: "inst_laptop".to_owned(),
                    name: "laptop".to_owned(),
                    version: 2,
                    endpoint_identity: KEY_LAPTOP.to_owned(),
                    lifecycle: "active".to_owned(),
                    connection_state: "disconnected".to_owned(), // offline peer!
                },
            );
            endpoints.insert(
                "inst_home_old".to_owned(),
                FixtureEndpoint {
                    id: "inst_home_old".to_owned(),
                    name: "home".to_owned(),
                    version: 2,
                    endpoint_identity: KEY_HOME_OLD.to_owned(),
                    lifecycle: "active".to_owned(),
                    connection_state: "never_connected".to_owned(), // offline peer!
                },
            );
            endpoints.insert(
                "inst_home_new".to_owned(),
                FixtureEndpoint {
                    id: "inst_home_new".to_owned(),
                    name: "home".to_owned(), // reused display name!
                    version: 1,
                    endpoint_identity: key_c.to_owned(),
                    lifecycle: "active".to_owned(),
                    connection_state: "connected".to_owned(),
                },
            );
            let _ = KEY_HOME_NEW;

            Self {
                origin_host: origin_host.to_owned(),
                origin_port,
                expected_token: SECRET_ACCESS_TOKEN.to_owned(),
                endpoints,
                grants: Vec::new(),
                next_grant_seq: 1,
                fail_create_with_503: 0,
                fail_revoke_with_503: 0,
                create_returns_pending: true,
                regrant_enforcement: "pending".to_owned(),
                deny_pair: None,
                reflect_secret_in_list: false,
                ignore_list_filters: false,
                fail_create_with_403_after_503: false,
                malformed_create_201: false,
                reflect_secret_in_create_201: false,
                create_returns_204: false,
                reflect_token_in_enroll_start: false,
                reflect_token_in_enroll_finalize_owner: false,
                enroll_finalize_proof_replayed: false,
                enroll_finalize_generic_409: false,
                enroll_available_callers: Vec::new(),
                enroll_stale_callers: false,
                fail_enroll_finalize_with_503: 0,
                verified_caller_consent_count: 0,
                challenge_seq: 1,
                enroll_id: "enr_grant_01".to_owned(),
                enroll_handle: "rw_enr_handle_secret_998877".to_owned(),
                enroll_name: "edge-box".to_owned(),
                enroll_identity: String::new(),
                requests: Vec::new(),
            }
        }

        fn origin_https(&self) -> String {
            if self.origin_port == 443 {
                format!("https://{}", self.origin_host)
            } else {
                format!("https://{}:{}", self.origin_host, self.origin_port)
            }
        }

        fn control_addr(&self) -> String {
            let suffix = self
                .origin_host
                .strip_prefix("cloud.")
                .unwrap_or(&self.origin_host);
            if self.origin_port == 443 {
                format!("control.{suffix}")
            } else {
                format!("control.{suffix}:{}", self.origin_port)
            }
        }
    }

    struct TestGrantServer {
        addr: SocketAddr,
        ca_path: PathBuf,
        state: Arc<Mutex<FixtureState>>,
        _tempdir: TempDir,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for TestGrantServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl TestGrantServer {
        async fn start(host: &str, state: FixtureState) -> TestResult<Self> {
            let tempdir = tempfile::tempdir()?;
            let mut ca_params = CertificateParams::default();
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let ca_key = KeyPair::generate()?;
            let ca_cert = ca_params.self_signed(&ca_key)?;
            let issuer = Issuer::new(ca_params, ca_key);

            let leaf_params = CertificateParams::new(vec![host.to_owned()])?;
            let leaf_key = KeyPair::generate()?;
            let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer)?;

            let ca_path = tempdir.path().join("ca.pem");
            std::fs::write(&ca_path, ca_cert.pem())?;

            let cert_der = CertificateDer::pem_slice_iter(leaf_cert.pem().as_bytes())
                .collect::<Result<Vec<_>, _>>()?;
            let key_der = PrivateKeyDer::from_pem_slice(leaf_key.serialize_pem().as_bytes())?;

            let mut tls_config =
                rustls::ServerConfig::builder_with_provider(Arc::new(hybrid_provider()))
                    .with_protocol_versions(&[&rustls::version::TLS13])?
                    .with_no_client_auth()
                    .with_single_cert(cert_der, key_der)?;
            tls_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            let acceptor = TlsAcceptor::from(Arc::new(tls_config));

            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let addr = listener.local_addr()?;
            let shared = Arc::new(Mutex::new(state));
            let shared_task = Arc::clone(&shared);

            let task = tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    let state = Arc::clone(&shared_task);
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(stream).await else {
                            return;
                        };
                        let is_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
                        let io = TokioIo::new(tls);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let state = Arc::clone(&state);
                            async move { handle_request(req, state).await }
                        });
                        if is_h2 {
                            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                                .serve_connection(io, svc)
                                .await;
                        } else {
                            let _ = hyper::server::conn::http1::Builder::new()
                                .serve_connection(io, svc)
                                .await;
                        }
                    });
                }
            });

            Ok(Self {
                addr,
                ca_path,
                state: shared,
                _tempdir: tempdir,
                task,
            })
        }
    }

    fn json_response(status: StatusCode, body: Value) -> Response<Full<Bytes>> {
        Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body.to_string())))
            .unwrap()
    }

    async fn handle_request(
        req: Request<Incoming>,
        state: Arc<Mutex<FixtureState>>,
    ) -> Result<Response<Full<Bytes>>, std::convert::Infallible> {
        let method = req.method().as_str().to_owned();
        let path = req.uri().path().to_owned();
        let query = req.uri().query().map(str::to_owned);
        let authorization = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let idempotency_key = req
            .headers()
            .get(HEADER_IDEMPOTENCY_KEY)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body_bytes = req
            .into_body()
            .collect()
            .await
            .map(|c| c.to_bytes())
            .unwrap_or_default();
        let body_text = String::from_utf8_lossy(&body_bytes).into_owned();

        let mut guard = state.lock().unwrap();
        guard.requests.push(RecordedRequest {
            method: method.clone(),
            path: path.clone(),
            query: query.clone(),
            authorization: authorization.clone(),
            idempotency_key: idempotency_key.clone(),
            body: body_text.clone(),
        });

        // Public discovery + OAuth device login + proof-of-possession enrollment endpoints (no bearer auth)
        if method == "GET" && path == "/.well-known/oauth-authorization-server" {
            let issuer = guard.origin_https();
            let control = guard.control_addr();
            return Ok(json_response(
                StatusCode::OK,
                json!({
                    "issuer": issuer,
                    "device_authorization_endpoint": format!("{issuer}/oauth/device"),
                    "token_endpoint": format!("{issuer}/oauth/token"),
                    "runewarp_control": control,
                }),
            ));
        }

        if method == "POST" && path == "/oauth/device" {
            let issuer = guard.origin_https();
            return Ok(json_response(
                StatusCode::OK,
                json!({
                    "device_code": "dev_code_grant_test_01",
                    "user_code": "ABCD-EFGH",
                    "verification_uri": format!("{issuer}/verify"),
                    "expires_in": 300,
                    "interval": 1,
                }),
            ));
        }

        if method == "POST" && path == "/oauth/token" {
            return Ok(json_response(
                StatusCode::OK,
                json!({
                    "access_token": guard.expected_token,
                    "token_type": "Bearer",
                    "scope": "management:read management:write",
                }),
            ));
        }

        if method == "POST" && path == "/v1/enrollments/challenges" {
            let parsed: Value = serde_json::from_str(&body_text).unwrap_or_default();
            let purpose = parsed["purpose"].as_str().unwrap_or("enrollment.start");
            let seq = guard.challenge_seq;
            guard.challenge_seq += 1;
            return Ok(json_response(
                StatusCode::CREATED,
                json!({
                    "challenge_id": format!("chg_{seq}"),
                    "purpose": purpose,
                    "nonce": format!("nonce_value_for_test_000000{seq}"),
                    "expires_in": 120,
                }),
            ));
        }

        if method == "POST" && path == "/v1/enrollments" {
            let parsed: Value = serde_json::from_str(&body_text).unwrap_or_default();
            guard.enroll_name = parsed["installation_name"]
                .as_str()
                .unwrap_or("edge-box")
                .to_owned();
            guard.enroll_identity = parsed["endpoint_identity"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            let issuer = guard.origin_https();
            let user_code = if guard.reflect_token_in_enroll_start {
                guard.expected_token.clone()
            } else {
                "ENRL-1234".to_owned()
            };
            return Ok(json_response(
                StatusCode::CREATED,
                json!({
                    "enrollment_id": guard.enroll_id,
                    "enrollment_handle": guard.enroll_handle,
                    "user_code": user_code,
                    "verification_uri": format!("{issuer}/enroll"),
                    "installation_name": guard.enroll_name,
                    "expires_in": 300,
                    "interval": 1,
                }),
            ));
        }

        if method == "POST" && path == "/v1/enrollments/status" {
            let callers: Vec<Value> = guard
                .enroll_available_callers
                .iter()
                .map(FixtureEndpoint::to_ref_json)
                .collect();
            return Ok(json_response(
                StatusCode::OK,
                json!({
                    "status": "approved",
                    "enrollment_id": guard.enroll_id,
                    "installation_name": guard.enroll_name,
                    "owner": {
                        "account_id": "acct_01",
                        "account_name": "Acme",
                        "user_id": "usr_01",
                        "user_email": "ops@example.test",
                    },
                    "available_callers": callers,
                }),
            ));
        }

        if method == "POST" && path == "/v1/enrollments/finalize" {
            if guard.fail_enroll_finalize_with_503 > 0 {
                guard.fail_enroll_finalize_with_503 -= 1;
                return Ok(json_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({ "error": "temporarily_unavailable" }),
                ));
            }
            let parsed: Value = serde_json::from_str(&body_text).unwrap_or_default();
            let selected = parsed["selected_callers"]
                .as_array()
                .cloned()
                .unwrap_or_default();

            // Independently verify the P-256 consent_signature covers selected callers when present.
            let control = guard.control_addr();
            let origin = guard.origin_https();
            let spki_b64 = parsed["public_key_spki_b64"].as_str().unwrap_or_default();
            let consent_sig_b64 = parsed["consent_signature"].as_str().unwrap_or_default();
            let mut canonical_consent = format!(
                "runewarp-enrollment-consent-v1\norigin={origin}\ncontrol={control}\nenrollment_id={}\nowner_account_id=acct_01\nowner_user_id=usr_01\ninstallation_name={}:{}\nendpoint_identity={}\npublic_key_spki_b64={spki_b64}\n",
                guard.enroll_id,
                guard.enroll_name.len(),
                guard.enroll_name,
                guard.enroll_identity,
            );
            if !selected.is_empty() {
                use std::fmt::Write as _;
                let _ = writeln!(
                    canonical_consent,
                    "selected_caller_count={}",
                    selected.len()
                );
                for item in &selected {
                    let _ = writeln!(
                        canonical_consent,
                        "selected_caller={}:{}:{}",
                        item["endpoint_id"].as_str().unwrap_or_default(),
                        item["expected_version"].as_u64().unwrap_or(0),
                        item["expected_endpoint_identity"]
                            .as_str()
                            .unwrap_or_default(),
                    );
                }
            }
            let spki_der = base64::engine::general_purpose::STANDARD
                .decode(spki_b64)
                .unwrap_or_default();
            let consent_sig = base64::engine::general_purpose::STANDARD
                .decode(consent_sig_b64)
                .unwrap_or_default();
            if spki_der.len() < 65 {
                return Ok(json_response(
                    StatusCode::UNAUTHORIZED,
                    json!({ "error": "invalid_consent" }),
                ));
            }
            let pub_point = &spki_der[spki_der.len() - 65..];
            let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, pub_point);
            if verifier
                .verify(canonical_consent.as_bytes(), &consent_sig)
                .is_err()
            {
                return Ok(json_response(
                    StatusCode::UNAUTHORIZED,
                    json!({ "error": "invalid_consent" }),
                ));
            }
            if !selected.is_empty() {
                guard.verified_caller_consent_count += 1;
            }

            if guard.enroll_finalize_proof_replayed {
                return Ok(json_response(
                    StatusCode::CONFLICT,
                    json!({ "error": "proof_replayed" }),
                ));
            }
            if guard.enroll_finalize_generic_409 {
                return Ok(json_response(StatusCode::CONFLICT, json!({})));
            }
            if !selected.is_empty() && guard.enroll_stale_callers {
                return Ok(json_response(
                    StatusCode::CONFLICT,
                    json!({ "error": "stale_caller_selection" }),
                ));
            }
            let mut initial_grants = Vec::new();
            for item in &selected {
                let ep_id = item["endpoint_id"].as_str().unwrap_or_default();
                let exp_ver = item["expected_version"].as_u64().unwrap_or(0);
                let exp_ident = item["expected_endpoint_identity"]
                    .as_str()
                    .unwrap_or_default();
                let candidate = guard
                    .enroll_available_callers
                    .iter()
                    .find(|c| c.id == ep_id)
                    .cloned();
                let Some(c) = candidate else {
                    return Ok(json_response(
                        StatusCode::CONFLICT,
                        json!({ "error": "stale_caller_selection" }),
                    ));
                };
                if c.version != exp_ver || c.endpoint_identity != exp_ident {
                    return Ok(json_response(
                        StatusCode::CONFLICT,
                        json!({ "error": "stale_caller_selection" }),
                    ));
                }
                let gid = format!("gr_init_{}", guard.next_grant_seq);
                guard.next_grant_seq += 1;
                initial_grants.push(json!({
                    "grant_id": gid,
                    "caller_endpoint_id": c.id,
                    "caller_name": c.name,
                    "caller_version": c.version,
                    "caller_identity": c.endpoint_identity,
                    "enforcement": "pending",
                }));
            }
            let control = guard.control_addr();
            let origin = guard.origin_https();
            let account_name = if guard.reflect_token_in_enroll_finalize_owner {
                format!("Acme {}", guard.expected_token)
            } else {
                "Acme".to_owned()
            };
            return Ok(json_response(
                StatusCode::CREATED,
                json!({
                    "enrollment_id": guard.enroll_id,
                    "installation_id": "inst_enrolled_01",
                    "installation_name": guard.enroll_name,
                    "endpoint_identity": guard.enroll_identity,
                    "control": control,
                    "origin": origin,
                    "owner": {
                        "account_id": "acct_01",
                        "account_name": account_name,
                        "user_id": "usr_01",
                        "user_email": "ops@example.test",
                    },
                    "enrolled_at": "2026-12-27T11:30:00Z",
                    "initial_caller_grants": initial_grants,
                }),
            ));
        }

        // Authenticated bearer management endpoints
        let expected_auth = format!("Bearer {}", guard.expected_token);
        if authorization.as_deref() != Some(expected_auth.as_str()) {
            return Ok(json_response(
                StatusCode::UNAUTHORIZED,
                json!({ "error": "invalid_token" }),
            ));
        }

        if let Some(id) = path.strip_prefix("/v1/endpoints/")
            && method == "GET"
        {
            return match guard.endpoints.get(id) {
                Some(ep) => Ok(json_response(
                    StatusCode::OK,
                    json!({ "endpoint": ep.to_json() }),
                )),
                None => Ok(json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "not_found" }),
                )),
            };
        }

        if method == "GET" && path == "/v1/grants" {
            if guard.reflect_secret_in_list {
                let mut g = guard.grants[0].to_json();
                g["caller"]["name"] = json!(format!("leak {}", guard.expected_token));
                return Ok(json_response(StatusCode::OK, json!({ "grants": [g] })));
            }
            let mut filter_caller = None;
            let mut filter_host = None;
            if let Some(ref q) = query {
                for pair in q.split('&') {
                    if let Some(v) = pair.strip_prefix("caller_endpoint_id=") {
                        filter_caller = Some(v.to_owned());
                    } else if let Some(v) = pair.strip_prefix("host_endpoint_id=") {
                        filter_host = Some(v.to_owned());
                    }
                }
            }
            let list: Vec<Value> = guard
                .grants
                .iter()
                .filter(|g| {
                    if guard.ignore_list_filters {
                        true
                    } else {
                        filter_caller.as_deref().is_none_or(|c| g.caller.id == c)
                            && filter_host.as_deref().is_none_or(|h| g.host.id == h)
                    }
                })
                .map(FixtureGrant::to_json)
                .collect();
            return Ok(json_response(StatusCode::OK, json!({ "grants": list })));
        }

        if method == "POST" && path == "/v1/grants" {
            if guard.fail_create_with_503 > 0 {
                guard.fail_create_with_503 -= 1;
                return Ok(json_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({ "error": "temporarily_unavailable" }),
                ));
            }
            if guard.fail_create_with_403_after_503 {
                guard.fail_create_with_403_after_503 = false;
                return Ok(json_response(
                    StatusCode::FORBIDDEN,
                    json!({ "error": "access_denied" }),
                ));
            }
            if guard.malformed_create_201 {
                guard.malformed_create_201 = false;
                return Ok(Response::builder()
                    .status(StatusCode::CREATED)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from("{not-valid-json")))
                    .unwrap());
            }
            if guard.reflect_secret_in_create_201 {
                guard.reflect_secret_in_create_201 = false;
                let parsed: Value = serde_json::from_str(&body_text).unwrap_or_default();
                let req_id = parsed["request_id"].as_str().unwrap_or_default();
                return Ok(json_response(
                    StatusCode::CREATED,
                    json!({
                        "request_id": req_id,
                        "outcome": "created",
                        "grant": {
                            "id": "gr_refl",
                            "version": 1,
                            "direction": "caller_to_host",
                            "caller": {
                                "id": "inst_laptop",
                                "name": format!("laptop {}", guard.expected_token),
                                "version": 2,
                                "endpoint_identity": KEY_LAPTOP,
                            },
                            "host": {
                                "id": "inst_home_new",
                                "name": "home",
                                "version": 1,
                                "endpoint_identity": guard.endpoints["inst_home_new"].endpoint_identity,
                            },
                            "lifecycle": "active",
                            "enforcement": "enforced",
                        }
                    }),
                ));
            }
            if guard.create_returns_204 {
                guard.create_returns_204 = false;
                return Ok(Response::builder()
                    .status(StatusCode::NO_CONTENT)
                    .body(Full::new(Bytes::new()))
                    .unwrap());
            }
            let parsed: Value = serde_json::from_str(&body_text).unwrap_or_default();
            let req_id = parsed["request_id"].as_str().unwrap_or_default().to_owned();
            let caller_id = parsed["caller_endpoint_id"].as_str().unwrap_or_default();
            let caller_ver = parsed["caller_expected_version"].as_u64();
            let host_id = parsed["host_endpoint_id"].as_str().unwrap_or_default();
            let host_ver = parsed["host_expected_version"].as_u64();

            if guard
                .deny_pair
                .as_ref()
                .is_some_and(|(c, h)| c == caller_id && h == host_id)
            {
                return Ok(json_response(
                    StatusCode::FORBIDDEN,
                    json!({ "error": "access_denied" }),
                ));
            }

            let Some(caller_ep) = guard.endpoints.get(caller_id).cloned() else {
                return Ok(json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "not_found" }),
                ));
            };
            let Some(host_ep) = guard.endpoints.get(host_id).cloned() else {
                return Ok(json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "not_found" }),
                ));
            };
            if caller_ver != Some(caller_ep.version) || host_ver != Some(host_ep.version) {
                return Ok(json_response(
                    StatusCode::CONFLICT,
                    json!({ "error": "version_conflict" }),
                ));
            }

            // Identical regrant: active grant with same caller -> host already exists!
            if let Some(existing_idx) = guard.grants.iter().position(|g| {
                g.lifecycle == "active" && g.caller.id == caller_id && g.host.id == host_id
            }) {
                let regrant_enf = guard.regrant_enforcement.clone();
                guard.grants[existing_idx].enforcement = Some(regrant_enf);
                let grant_json = guard.grants[existing_idx].to_json();
                return Ok(json_response(
                    StatusCode::OK,
                    json!({
                        "request_id": req_id,
                        "outcome": "unchanged",
                        "already_exists": true,
                        "grant": grant_json,
                    }),
                ));
            }

            let gid = format!("gr_{:02}", guard.next_grant_seq);
            guard.next_grant_seq += 1;
            let pending = guard.create_returns_pending;
            let grant = FixtureGrant {
                id: gid,
                version: 1,
                caller: caller_ep,
                host: host_ep,
                lifecycle: "active".to_owned(),
                enforcement: Some(if pending { "pending" } else { "enforced" }.to_owned()),
            };
            let grant_json = grant.to_json();
            guard.grants.push(grant);
            let status = if pending {
                StatusCode::ACCEPTED
            } else {
                StatusCode::CREATED
            };
            return Ok(json_response(
                status,
                json!({
                    "request_id": req_id,
                    "outcome": "created",
                    "grant": grant_json,
                }),
            ));
        }

        if let Some(rest) = path.strip_prefix("/v1/grants/") {
            if let Some(gid) = rest.strip_suffix("/revoke")
                && method == "POST"
            {
                if guard.fail_revoke_with_503 > 0 {
                    guard.fail_revoke_with_503 -= 1;
                    return Ok(json_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        json!({ "error": "temporarily_unavailable" }),
                    ));
                }
                let parsed: Value = serde_json::from_str(&body_text).unwrap_or_default();
                let req_id = parsed["request_id"].as_str().unwrap_or_default().to_owned();
                let exp_ver = parsed["expected_version"].as_u64();
                let pending = guard.create_returns_pending;
                let Some(grant) = guard.grants.iter_mut().find(|g| g.id == gid) else {
                    return Ok(json_response(
                        StatusCode::NOT_FOUND,
                        json!({ "error": "not_found" }),
                    ));
                };
                if grant.lifecycle == "revoked" {
                    return Ok(json_response(
                        StatusCode::CONFLICT,
                        json!({ "error": "already_revoked" }),
                    ));
                }
                if exp_ver != Some(grant.version) {
                    return Ok(json_response(
                        StatusCode::CONFLICT,
                        json!({ "error": "version_conflict" }),
                    ));
                }
                grant.version += 1;
                grant.lifecycle = "revoked".to_owned();
                grant.enforcement = Some(if pending { "pending" } else { "enforced" }.to_owned());
                let status = if pending {
                    StatusCode::ACCEPTED
                } else {
                    StatusCode::OK
                };
                return Ok(json_response(
                    status,
                    json!({
                        "request_id": req_id,
                        "grant": grant.to_json(),
                    }),
                ));
            }

            if method == "GET" {
                return match guard.grants.iter().find(|g| g.id == rest) {
                    Some(grant) => Ok(json_response(
                        StatusCode::OK,
                        json!({ "grant": grant.to_json() }),
                    )),
                    None => Ok(json_response(
                        StatusCode::NOT_FOUND,
                        json!({ "error": "not_found" }),
                    )),
                };
            }
        }

        Ok(json_response(
            StatusCode::NOT_FOUND,
            json!({ "error": "not_found" }),
        ))
    }

    struct CleanMachineEnv {
        home: TempDir,
        config_dir: PathBuf,
        data_dir: PathBuf,
        state_dir: PathBuf,
    }

    impl CleanMachineEnv {
        fn new_signed_in(origin: &ManagementOrigin) -> TestResult<Self> {
            let env = Self::new_signed_out()?;
            let store = SessionStore::new(env.state_dir.join("runewarp").join("management"));
            let session = StoredSession {
                version: SESSION_SCHEMA_VERSION,
                origin: origin.authority(),
                issuer: origin.https_origin(),
                control: origin.expected_control_address().clone(),
                access_token: AccessToken::new(SECRET_ACCESS_TOKEN.to_owned())?,
                scope: Some("management:read management:write".to_owned()),
                session_id: Some("sess_grant_01".to_owned()),
                user_id: Some("usr_01".to_owned()),
                account_id: Some("acct_01".to_owned()),
                created_at: Some("2026-12-27T09:00:00Z".to_owned()),
            };
            store.save(origin, &session)?;
            Ok(env)
        }

        fn new_signed_out() -> TestResult<Self> {
            let home = tempfile::tempdir()?;
            let config_dir = home.path().join("config");
            let data_dir = home.path().join("data");
            let state_dir = home.path().join("state");
            Ok(Self {
                home,
                config_dir,
                data_dir,
                state_dir,
            })
        }

        fn create_identity_key(&self) -> TestResult<PathBuf> {
            let key_path = self.data_dir.join("runewarp").join("identity.key");
            let _ = runewarp::init_identity_key(&key_path)?;
            Ok(key_path)
        }

        fn session_store(&self) -> SessionStore {
            SessionStore::new(self.state_dir.join("runewarp").join("management"))
        }

        fn installation_store(&self) -> InstallationStore {
            InstallationStore::new(self.state_dir.join("runewarp").join("installation"))
        }

        fn cli_cmd(&self, server: &TestGrantServer, origin_arg: &str) -> Command {
            let mut cmd = Command::new(assert_cmd::cargo::cargo_bin!("runewarp"));
            cmd.env_clear()
                .env("HOME", self.home.path())
                .env("XDG_CONFIG_HOME", &self.config_dir)
                .env("XDG_DATA_HOME", &self.data_dir)
                .env("XDG_STATE_HOME", &self.state_dir)
                .env("RUNEWARP_TEST_CLOUD_CA_FILE", &server.ca_path)
                .env("RUNEWARP_TEST_CLOUD_CONNECT_ADDR", server.addr.to_string())
                .env("RUNEWARP_TEST_CLOUD_POLL_SCALE_MS", "5")
                .arg("cloud")
                .arg("--cloud")
                .arg(origin_arg);
            cmd
        }
    }

    struct StreamCapture {
        buf: Mutex<String>,
        notify: Condvar,
    }

    impl StreamCapture {
        fn spawn_reader<R: Read + Send + 'static>(
            mut reader: R,
        ) -> (Arc<Self>, std::thread::JoinHandle<()>) {
            let capture = Arc::new(Self {
                buf: Mutex::new(String::new()),
                notify: Condvar::new(),
            });
            let clone = Arc::clone(&capture);
            let handle = std::thread::spawn(move || {
                let mut chunk = [0u8; 1024];
                loop {
                    match reader.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let text = String::from_utf8_lossy(&chunk[..n]);
                            let mut guard = clone.buf.lock().unwrap();
                            guard.push_str(&text);
                            clone.notify.notify_all();
                        }
                    }
                }
            });
            (capture, handle)
        }

        fn wait_for(&self, needle: &str, timeout: Duration) -> Result<(), String> {
            let deadline = Instant::now() + timeout;
            let mut guard = self.buf.lock().unwrap();
            while !guard.contains(needle) {
                let now = Instant::now();
                if now >= deadline {
                    return Err(format!(
                        "timed out waiting for `{needle}` in stream:\n{}",
                        *guard
                    ));
                }
                let (next, _) = self
                    .notify
                    .wait_timeout(guard, deadline.saturating_duration_since(now))
                    .unwrap();
                guard = next;
            }
            Ok(())
        }

        fn text(&self) -> String {
            self.buf.lock().unwrap().clone()
        }
    }

    struct PtyChild {
        child: Child,
        master: std::fs::File,
        stdout: Arc<StreamCapture>,
        stderr: Arc<StreamCapture>,
        stdout_handle: Option<std::thread::JoinHandle<()>>,
        stderr_handle: Option<std::thread::JoinHandle<()>>,
    }

    impl PtyChild {
        fn spawn(
            env: &CleanMachineEnv,
            server: &TestGrantServer,
            origin_arg: &str,
            args: &[&str],
            pre_supplied: Option<&[u8]>,
        ) -> TestResult<Self> {
            let master_fd = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY)?;
            let _ = fcntl_setfd(&master_fd, FdFlags::CLOEXEC);
            grantpt(&master_fd)?;
            unlockpt(&master_fd)?;
            let slave_path = ptsname(&master_fd, Vec::new())?;
            let slave_path = Path::new(std::str::from_utf8(slave_path.as_bytes())?);
            let slave_file = OpenOptions::new().read(true).write(true).open(slave_path)?;
            let mut termios = tcgetattr(&slave_file)?;
            termios.local_modes.remove(LocalModes::ECHO);
            tcsetattr(&slave_file, OptionalActions::Now, &termios)?;
            let _ = fcntl_setfl(&slave_file, OFlags::RDWR);

            let mut master_file = std::fs::File::from(master_fd);
            if let Some(bytes) = pre_supplied {
                master_file.write_all(bytes)?;
                master_file.flush()?;
            }

            let mut cmd = StdCommand::new(assert_cmd::cargo::cargo_bin!("runewarp"));
            cmd.env_clear()
                .env("HOME", env.home.path())
                .env("XDG_CONFIG_HOME", &env.config_dir)
                .env("XDG_DATA_HOME", &env.data_dir)
                .env("XDG_STATE_HOME", &env.state_dir)
                .env("RUNEWARP_TEST_CLOUD_CA_FILE", &server.ca_path)
                .env("RUNEWARP_TEST_CLOUD_CONNECT_ADDR", server.addr.to_string())
                .env("RUNEWARP_TEST_CLOUD_POLL_SCALE_MS", "5")
                .arg("cloud")
                .arg("--cloud")
                .arg(origin_arg)
                .args(args)
                .stdin(Stdio::from(slave_file))
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            let mut child = cmd.spawn()?;
            let (stdout, stdout_handle) =
                StreamCapture::spawn_reader(child.stdout.take().expect("piped stdout"));
            let (stderr, stderr_handle) =
                StreamCapture::spawn_reader(child.stderr.take().expect("piped stderr"));

            Ok(Self {
                child,
                master: master_file,
                stdout,
                stderr,
                stdout_handle: Some(stdout_handle),
                stderr_handle: Some(stderr_handle),
            })
        }

        fn write_line(&mut self, line: &str) -> TestResult {
            self.master.write_all(line.as_bytes())?;
            self.master.write_all(b"\n")?;
            self.master.flush()?;
            Ok(())
        }

        fn wait(mut self) -> TestResult<(ExitStatus, String, String)> {
            let status = self.child.wait()?;
            if let Some(handle) = self.stdout_handle.take() {
                let _ = handle.join();
            }
            if let Some(handle) = self.stderr_handle.take() {
                let _ = handle.join();
            }
            Ok((status, self.stdout.text(), self.stderr.text()))
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn grant_create_list_revoke_with_offline_peers_reused_names_wildcard_warning_and_denied_reverse()
    -> TestResult {
        let origin_arg = "cloud.grant-test.example:8443";
        let origin = ManagementOrigin::parse(origin_arg)?;
        let key_c = valid_key_c();
        let mut state = FixtureState::new("cloud.grant-test.example", 8443, &key_c);
        state.deny_pair = Some(("inst_home_old".to_owned(), "inst_laptop".to_owned()));
        let server = TestGrantServer::start("cloud.grant-test.example", state).await?;
        let env = CleanMachineEnv::new_signed_in(&origin)?;

        // 1. Non-TTY stdin must be refused for grant create.
        let non_tty = env
            .cli_cmd(&server, origin_arg)
            .args([
                "grant",
                "create",
                "--caller",
                "inst_laptop",
                "--host",
                "inst_home_old",
            ])
            .write_stdin("y\n")
            .output()?;
        assert!(!non_tty.status.success());
        assert!(non_tty.stdout.is_empty(), "errors must stay off stdout");

        // 2. Stale --host-version for reused name `home` (`inst_home_old` is v2, `inst_home_new` is v1) fails cleanly.
        let stale_ver = PtyChild::spawn(
            &env,
            &server,
            origin_arg,
            &[
                "grant",
                "create",
                "--caller",
                "inst_laptop",
                "--host",
                "inst_home_old",
                "--host-version",
                "1",
                "--json",
            ],
            None,
        )?;
        let (status, stdout, stderr) = stale_ver.wait()?;
        assert!(!status.success());
        assert!(stdout.is_empty(), "error must keep stdout empty: {stdout}");
        assert!(stderr.contains("stale expected version"), "{stderr}");

        // 3. Pre-supplied PTY input before prompt flushes must be rejected.
        let pre = PtyChild::spawn(
            &env,
            &server,
            origin_arg,
            &[
                "grant",
                "create",
                "--caller",
                "inst_laptop",
                "--host",
                "inst_home_old",
            ],
            Some(b"y\n"),
        )?;
        let (status, _, stderr) = pre.wait()?;
        assert!(!status.success());
        assert!(stderr.contains("pre-supplied"), "{stderr}");

        // 4. Create directional grant between TWO OFFLINE peers (`inst_laptop` disconnected -> `inst_home_old` never_connected).
        let mut create = PtyChild::spawn(
            &env,
            &server,
            origin_arg,
            &[
                "grant",
                "create",
                "--caller",
                "inst_laptop",
                "--host",
                "inst_home_old",
                "--json",
            ],
            None,
        )?;
        create
            .stderr
            .wait_for("Confirm directional Caller grant", Duration::from_secs(5))?;
        let prompt = create.stderr.text();
        assert!(prompt.contains("inst_laptop"), "{prompt}");
        assert!(prompt.contains("inst_home_old"), "{prompt}");
        assert!(prompt.contains(KEY_LAPTOP), "{prompt}");
        assert!(prompt.contains(KEY_HOME_OLD), "{prompt}");
        assert!(prompt.contains("allow-peers = [\"*\"]"), "{prompt}");
        assert!(
            prompt.contains("present and future Relay-admitted callers"),
            "{prompt}"
        );
        assert!(prompt.contains("NEVER inferred"), "{prompt}");
        create.write_line("y")?;
        let (status, stdout, stderr) = create.wait()?;
        assert!(status.success(), "stderr: {stderr}");
        assert!(!stdout.contains(SECRET_ACCESS_TOKEN));
        assert!(!stderr.contains(SECRET_ACCESS_TOKEN));
        let created_json: Value = serde_json::from_str(&stdout)?;
        assert_eq!(created_json["outcome"], "created");
        assert_eq!(created_json["reverse_access_inferred"], false);
        assert_eq!(created_json["grant"]["direction"], "caller_to_host");
        assert_eq!(created_json["grant"]["caller"]["id"], "inst_laptop");
        assert_eq!(created_json["grant"]["host"]["id"], "inst_home_old");
        assert_eq!(created_json["grant"]["enforcement"], "pending");
        let grant_id = created_json["grant"]["id"].as_str().unwrap().to_owned();

        // 5. Machine-readable list shows directional grant with names & full fingerprints; reverse filter is empty (never inferred).
        let list_out = env
            .cli_cmd(&server, origin_arg)
            .args(["grant", "list", "--json"])
            .output()?;
        assert!(list_out.status.success());
        let list_stdout = String::from_utf8(list_out.stdout)?;
        assert!(!list_stdout.contains(SECRET_ACCESS_TOKEN));
        let list_json: Value = serde_json::from_str(&list_stdout)?;
        assert_eq!(list_json["grants"].as_array().unwrap().len(), 1);
        assert_eq!(
            list_json["grants"][0]["caller"]["endpoint_identity"],
            KEY_LAPTOP
        );
        assert_eq!(
            list_json["grants"][0]["host"]["endpoint_identity"],
            KEY_HOME_OLD
        );

        let rev_list_out = env
            .cli_cmd(&server, origin_arg)
            .args([
                "grant",
                "list",
                "--caller",
                "inst_home_old",
                "--host",
                "inst_laptop",
                "--json",
            ])
            .output()?;
        assert!(rev_list_out.status.success());
        let rev_json: Value = serde_json::from_slice(&rev_list_out.stdout)?;
        assert_eq!(rev_json["grants"].as_array().unwrap().len(), 0);
        {
            let guard = server.state.lock().unwrap();
            let filtered = guard
                .requests
                .iter()
                .rev()
                .find(|r| r.method == "GET" && r.path == "/v1/grants")
                .expect("filtered grant list request");
            assert_eq!(
                filtered.query.as_deref(),
                Some("caller_endpoint_id=inst_home_old&host_endpoint_id=inst_laptop")
            );
        }

        // 5b. If server ignores query filters and returns reverse grant A -> B for --caller B --host A, fail closed!
        server.state.lock().unwrap().ignore_list_filters = true;
        let bad_filter_out = env
            .cli_cmd(&server, origin_arg)
            .args([
                "grant",
                "list",
                "--caller",
                "inst_home_old",
                "--host",
                "inst_laptop",
                "--json",
            ])
            .output()?;
        assert!(!bad_filter_out.status.success());
        assert!(bad_filter_out.stdout.is_empty());
        let bad_filter_err = String::from_utf8(bad_filter_out.stderr)?;
        assert!(
            bad_filter_err.contains("does not match requested caller/host filter"),
            "{bad_filter_err}"
        );
        server.state.lock().unwrap().ignore_list_filters = false;

        // 6. Denied reverse grant create exits non-zero, keeps stdout empty, and never creates reverse grant.
        let mut deny_rev = PtyChild::spawn(
            &env,
            &server,
            origin_arg,
            &[
                "grant",
                "create",
                "--caller",
                "inst_home_old",
                "--host",
                "inst_laptop",
                "--json",
            ],
            None,
        )?;
        deny_rev
            .stderr
            .wait_for("Confirm directional Caller grant", Duration::from_secs(5))?;
        deny_rev.write_line("y")?;
        let (status, stdout, stderr) = deny_rev.wait()?;
        assert!(!status.success());
        assert!(stdout.is_empty(), "error must keep stdout empty: {stdout}");
        assert!(stderr.contains("access denied"), "{stderr}");

        // 7. Concurrent version change while confirming aborts at pre-commit recheck before POST /v1/grants.
        let mut drift = PtyChild::spawn(
            &env,
            &server,
            origin_arg,
            &[
                "grant",
                "create",
                "--caller",
                "inst_laptop",
                "--host",
                "inst_home_new",
            ],
            None,
        )?;
        drift
            .stdout
            .wait_for("Confirm directional Caller grant", Duration::from_secs(5))?;
        {
            let mut guard = server.state.lock().unwrap();
            guard.endpoints.get_mut("inst_home_new").unwrap().version = 9;
        }
        drift.write_line("y")?;
        let (status, _, stderr) = drift.wait()?;
        assert!(!status.success());
        assert!(stderr.contains("changed while confirming"), "{stderr}");

        // 8. Reflected bearer token in `grant list` fails closed and keeps stdout empty.
        server.state.lock().unwrap().reflect_secret_in_list = true;
        let reflected = env
            .cli_cmd(&server, origin_arg)
            .args(["grant", "list", "--json"])
            .output()?;
        assert!(!reflected.status.success());
        assert!(reflected.stdout.is_empty());
        let refl_err = String::from_utf8(reflected.stderr)?;
        assert!(!refl_err.contains(SECRET_ACCESS_TOKEN));
        assert!(refl_err.contains("reflected"), "{refl_err}");
        server.state.lock().unwrap().reflect_secret_in_list = false;

        // 8b. Name-only change during revoke confirmation aborts at pre-commit recheck before POST /revoke.
        let mut revoke_name_drift = PtyChild::spawn(
            &env,
            &server,
            origin_arg,
            &["grant", "revoke", &grant_id, "--json"],
            None,
        )?;
        revoke_name_drift.stderr.wait_for(
            "Confirm revoking directional Caller grant",
            Duration::from_secs(5),
        )?;
        {
            let mut guard = server.state.lock().unwrap();
            guard
                .grants
                .iter_mut()
                .find(|g| g.id == grant_id)
                .unwrap()
                .host
                .name = "home-renamed".to_owned();
        }
        revoke_name_drift.write_line("y")?;
        let (status, stdout, stderr) = revoke_name_drift.wait()?;
        assert!(!status.success());
        assert!(stdout.is_empty());
        assert!(stderr.contains("changed while confirming"), "{stderr}");
        {
            let guard = server.state.lock().unwrap();
            assert!(
                !guard
                    .requests
                    .iter()
                    .any(|r| r.method == "POST" && r.path.ends_with("/revoke")),
                "name-only change during revoke confirmation must abort before POST /revoke"
            );
        }

        // 9. Revoke directional grant with interactive confirmation, uncertain 503 recovery preserving request_id, and pending enforcement reporting.
        server.state.lock().unwrap().fail_revoke_with_503 = 1;
        let mut revoke = PtyChild::spawn(
            &env,
            &server,
            origin_arg,
            &[
                "grant",
                "revoke",
                &grant_id,
                "--request-id",
                "req_revoke_keep_01",
                "--json",
            ],
            None,
        )?;
        revoke.stderr.wait_for(
            "Confirm revoking directional Caller grant",
            Duration::from_secs(5),
        )?;
        revoke.write_line("yes")?;
        let (status, stdout, stderr) = revoke.wait()?;
        assert!(status.success(), "stderr: {stderr}");
        let rev_val: Value = serde_json::from_str(&stdout)?;
        assert_eq!(rev_val["request_id"], "req_revoke_keep_01");
        assert_eq!(rev_val["grant"]["lifecycle"], "revoked");
        assert_eq!(rev_val["grant"]["enforcement"], "pending");
        {
            let guard = server.state.lock().unwrap();
            let revoke_posts: Vec<&RecordedRequest> = guard
                .requests
                .iter()
                .filter(|r| r.method == "POST" && r.path == format!("/v1/grants/{grant_id}/revoke"))
                .collect();
            assert_eq!(
                revoke_posts.len(),
                2,
                "expected 1 failed 503 + 1 recovered revoke POST"
            );
            for req in revoke_posts {
                assert_eq!(req.idempotency_key.as_deref(), Some("req_revoke_keep_01"));
                let body: Value = serde_json::from_str(&req.body)?;
                assert_eq!(body["request_id"], "req_revoke_keep_01");
                assert_eq!(body["expected_version"], 1);
                assert_eq!(body["expected_caller_endpoint_id"], "inst_laptop");
                assert_eq!(body["expected_caller_version"], 2);
                assert_eq!(body["expected_caller_identity"], KEY_LAPTOP);
                assert_eq!(body["expected_host_endpoint_id"], "inst_home_old");
                assert_eq!(body["expected_host_version"], 2);
                assert_eq!(body["expected_host_identity"], KEY_HOME_OLD);
            }
        }

        // Never touches local config.toml or identity.key.
        assert!(!env.config_dir.join("runewarp").join("config.toml").exists());
        assert!(!env.data_dir.join("runewarp").join("identity.key").exists());

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn grant_uncertain_response_preserves_request_id_and_identical_regrant_distinguishes_pending_from_enforced()
    -> TestResult {
        let origin_arg = "cloud.grant-retry.example:8443";
        let origin = ManagementOrigin::parse(origin_arg)?;
        let key_c = valid_key_c();
        let mut state = FixtureState::new("cloud.grant-retry.example", 8443, &key_c);
        state.fail_create_with_503 = 2; // first 2 POST /v1/grants fail with 503, 3rd succeeds!
        state.create_returns_pending = true;
        let server = TestGrantServer::start("cloud.grant-retry.example", state).await?;
        let env = CleanMachineEnv::new_signed_in(&origin)?;

        // 1. Automatic recovery across 2 uncertain 503 replies preserves the EXACT original request_id.
        let mut create = PtyChild::spawn(
            &env,
            &server,
            origin_arg,
            &[
                "grant",
                "create",
                "--caller",
                "inst_laptop",
                "--host",
                "inst_home_old",
                "--json",
            ],
            None,
        )?;
        create
            .stderr
            .wait_for("Confirm directional Caller grant", Duration::from_secs(5))?;
        create.write_line("y")?;
        let (status, stdout, stderr) = create.wait()?;
        assert!(status.success(), "stderr: {stderr}");
        let res: Value = serde_json::from_str(&stdout)?;
        let orig_req_id = res["request_id"].as_str().unwrap().to_owned();
        assert_eq!(res["outcome"], "created");
        assert_eq!(res["grant"]["enforcement"], "pending");

        {
            let guard = server.state.lock().unwrap();
            let post_reqs: Vec<&RecordedRequest> = guard
                .requests
                .iter()
                .filter(|r| r.method == "POST" && r.path == "/v1/grants")
                .collect();
            assert_eq!(post_reqs.len(), 3, "expected 2 failed + 1 recovered POST");
            for req in post_reqs {
                assert_eq!(req.idempotency_key.as_deref(), Some(orig_req_id.as_str()));
                let body: Value = serde_json::from_str(&req.body)?;
                assert_eq!(body["request_id"], orig_req_id);
                assert_eq!(body["direction"], "caller_to_host");
                assert_eq!(body["caller_endpoint_id"], "inst_laptop");
                assert_eq!(body["caller_expected_version"], 2);
                assert_eq!(body["caller_expected_identity"], KEY_LAPTOP);
                assert_eq!(body["host_endpoint_id"], "inst_home_old");
                assert_eq!(body["host_expected_version"], 2);
                assert_eq!(body["host_expected_identity"], KEY_HOME_OLD);
            }
        }

        // 2. Identical regrant while still pending reports outcome=unchanged AND enforcement=pending.
        server.state.lock().unwrap().regrant_enforcement = "pending".to_owned();
        let mut regrant_pending = PtyChild::spawn(
            &env,
            &server,
            origin_arg,
            &[
                "grant",
                "create",
                "--caller",
                "inst_laptop",
                "--host",
                "inst_home_old",
                "--request-id",
                &orig_req_id,
                "--json",
            ],
            None,
        )?;
        regrant_pending
            .stderr
            .wait_for("Confirm directional Caller grant", Duration::from_secs(5))?;
        regrant_pending.write_line("y")?;
        let (status, stdout, stderr) = regrant_pending.wait()?;
        assert!(status.success(), "stderr: {stderr}");
        let val: Value = serde_json::from_str(&stdout)?;
        assert_eq!(val["request_id"], orig_req_id);
        assert_eq!(val["outcome"], "unchanged");
        assert_eq!(val["grant"]["enforcement"], "pending");

        // 3. Identical regrant once enforced reports outcome=unchanged AND enforcement=enforced.
        server.state.lock().unwrap().regrant_enforcement = "enforced".to_owned();
        let mut regrant_enforced = PtyChild::spawn(
            &env,
            &server,
            origin_arg,
            &[
                "grant",
                "create",
                "--caller",
                "inst_laptop",
                "--host",
                "inst_home_old",
                "--json",
            ],
            None,
        )?;
        regrant_enforced
            .stderr
            .wait_for("Confirm directional Caller grant", Duration::from_secs(5))?;
        regrant_enforced.write_line("y")?;
        let (status, stdout, stderr) = regrant_enforced.wait()?;
        assert!(status.success(), "stderr: {stderr}");
        let val: Value = serde_json::from_str(&stdout)?;
        assert_eq!(val["outcome"], "unchanged");
        assert_eq!(val["grant"]["enforcement"], "enforced");

        // 4. Exhausted uncertain replies on create fail non-zero, keep stdout empty, and print --request-id retry command.
        server.state.lock().unwrap().fail_create_with_503 = 10;
        let mut exhausted = PtyChild::spawn(
            &env,
            &server,
            origin_arg,
            &[
                "grant",
                "create",
                "--caller",
                "inst_laptop",
                "--host",
                "inst_home_new",
                "--request-id",
                "req_manual_retry_99",
                "--json",
            ],
            None,
        )?;
        exhausted
            .stderr
            .wait_for("Confirm directional Caller grant", Duration::from_secs(5))?;
        exhausted.write_line("y")?;
        let (status, stdout, stderr) = exhausted.wait()?;
        assert!(!status.success());
        assert!(
            stdout.is_empty(),
            "stdout must stay empty on uncertain error"
        );
        assert!(
            stderr.contains("--request-id req_manual_retry_99"),
            "{stderr}"
        );

        // 5. 503 followed by 403 Forbidden after dispatch still preserves uncertainty and original request_id.
        {
            let mut guard = server.state.lock().unwrap();
            guard.fail_create_with_503 = 1;
            guard.fail_create_with_403_after_503 = true;
        }
        let mut uncertain_403 = PtyChild::spawn(
            &env,
            &server,
            origin_arg,
            &[
                "grant",
                "create",
                "--caller",
                "inst_laptop",
                "--host",
                "inst_home_new",
                "--request-id",
                "req_503_then_403",
                "--json",
            ],
            None,
        )?;
        uncertain_403
            .stderr
            .wait_for("Confirm directional Caller grant", Duration::from_secs(5))?;
        uncertain_403.write_line("y")?;
        let (status, stdout, stderr) = uncertain_403.wait()?;
        assert!(!status.success());
        assert!(stdout.is_empty());
        assert!(stderr.contains("--request-id req_503_then_403"), "{stderr}");

        // 6. Dispatched POST returning malformed 201 JSON preserves uncertainty and original request_id.
        {
            let mut guard = server.state.lock().unwrap();
            guard.fail_create_with_503 = 0;
            guard.malformed_create_201 = true;
        }
        let mut malformed_201 = PtyChild::spawn(
            &env,
            &server,
            origin_arg,
            &[
                "grant",
                "create",
                "--caller",
                "inst_laptop",
                "--host",
                "inst_home_new",
                "--request-id",
                "req_malformed_201",
                "--json",
            ],
            None,
        )?;
        malformed_201
            .stderr
            .wait_for("Confirm directional Caller grant", Duration::from_secs(5))?;
        malformed_201.write_line("y")?;
        let (status, stdout, stderr) = malformed_201.wait()?;
        assert!(!status.success());
        assert!(stdout.is_empty());
        assert!(
            stderr.contains("--request-id req_malformed_201"),
            "{stderr}"
        );

        // 7. Dispatched POST returning 201 with reflected bearer token preserves uncertainty and request_id without leaking token.
        server.state.lock().unwrap().reflect_secret_in_create_201 = true;
        let mut refl_201 = PtyChild::spawn(
            &env,
            &server,
            origin_arg,
            &[
                "grant",
                "create",
                "--caller",
                "inst_laptop",
                "--host",
                "inst_home_new",
                "--request-id",
                "req_refl_201",
                "--json",
            ],
            None,
        )?;
        refl_201
            .stderr
            .wait_for("Confirm directional Caller grant", Duration::from_secs(5))?;
        refl_201.write_line("y")?;
        let (status, stdout, stderr) = refl_201.wait()?;
        assert!(!status.success());
        assert!(stdout.is_empty());
        assert!(!stderr.contains(SECRET_ACCESS_TOKEN));
        assert!(stderr.contains("--request-id req_refl_201"), "{stderr}");

        // 8. Dispatched POST returning unexpected 204 No Content preserves uncertainty and original request_id.
        server.state.lock().unwrap().create_returns_204 = true;
        let mut status_204 = PtyChild::spawn(
            &env,
            &server,
            origin_arg,
            &[
                "grant",
                "create",
                "--caller",
                "inst_laptop",
                "--host",
                "inst_home_new",
                "--request-id",
                "req_status_204",
                "--json",
            ],
            None,
        )?;
        status_204
            .stderr
            .wait_for("Confirm directional Caller grant", Duration::from_secs(5))?;
        status_204.write_line("y")?;
        let (status, stdout, stderr) = status_204.wait()?;
        assert!(!status.success());
        assert!(stdout.is_empty());
        assert!(stderr.contains("--request-id req_status_204"), "{stderr}");

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enrollment_optional_callers_offers_none_selected_requires_separate_consent_rejects_stale_and_preserves_login()
    -> TestResult {
        let origin_arg = "cloud.enroll-grant.example:8443";
        let origin = ManagementOrigin::parse(origin_arg)?;
        let key_c = valid_key_c();
        let mut state = FixtureState::new("cloud.enroll-grant.example", 8443, &key_c);
        state.enroll_available_callers = vec![
            FixtureEndpoint {
                id: "inst_laptop".to_owned(),
                name: "laptop".to_owned(),
                version: 2,
                endpoint_identity: KEY_LAPTOP.to_owned(),
                lifecycle: "active".to_owned(),
                connection_state: "disconnected".to_owned(),
            },
            FixtureEndpoint {
                id: "inst_home_old".to_owned(),
                name: "home".to_owned(),
                version: 2,
                endpoint_identity: KEY_HOME_OLD.to_owned(),
                lifecycle: "active".to_owned(),
                connection_state: "connected".to_owned(),
            },
        ];
        let server = TestGrantServer::start("cloud.enroll-grant.example", state).await?;

        // Case 1: Clean enrolling host (NO human credentials). Press Enter for [none] -> 0 callers granted, binding saved.
        {
            let env = CleanMachineEnv::new_signed_out()?;
            let key_path = env.create_identity_key()?;
            let mut enroll = PtyChild::spawn(
                &env,
                &server,
                origin_arg,
                &[
                    "enroll",
                    "--identity-key",
                    key_path.to_str().unwrap(),
                    "--name",
                    "edge-none",
                    "--json",
                ],
                None,
            )?;
            enroll
                .stderr
                .wait_for("Confirm approving identity", Duration::from_secs(5))?;
            enroll.write_line("y")?;
            enroll
                .stderr
                .wait_for("Select existing callers by number", Duration::from_secs(5))?;
            let offer_text = enroll.stderr.text();
            assert!(
                offer_text.contains("None are selected by default"),
                "{offer_text}"
            );
            assert!(offer_text.contains(KEY_LAPTOP), "{offer_text}");
            assert!(offer_text.contains(KEY_HOME_OLD), "{offer_text}");
            enroll.write_line("")?; // default: none!
            let (status, stdout, stderr) = enroll.wait()?;
            assert!(status.success(), "stderr: {stderr}");
            let val: Value = serde_json::from_str(&stdout)?;
            assert!(val.get("initial_caller_grants").is_none());
            assert!(env.installation_store().load()?.is_some());
            assert!(
                env.session_store().load(&origin)?.is_none(),
                "human credentials must stay off enrolling host"
            );
        }

        // Case 2: Select caller 1 with separate consent + uncertain 503 finalize recovery ->
        // verifies P-256 consent signature over selected callers AND stable grant_request_id across retries!
        {
            server.state.lock().unwrap().fail_enroll_finalize_with_503 = 1;
            let env = CleanMachineEnv::new_signed_out()?;
            let key_path = env.create_identity_key()?;
            let mut enroll = PtyChild::spawn(
                &env,
                &server,
                origin_arg,
                &[
                    "enroll",
                    "--identity-key",
                    key_path.to_str().unwrap(),
                    "--name",
                    "edge-one",
                    "--json",
                ],
                None,
            )?;
            enroll
                .stderr
                .wait_for("Confirm approving identity", Duration::from_secs(5))?;
            enroll.write_line("y")?;
            enroll
                .stderr
                .wait_for("Select existing callers by number", Duration::from_secs(5))?;
            enroll.write_line("1")?;
            enroll.stderr.wait_for(
                "Confirm granting directional caller access",
                Duration::from_secs(5),
            )?;
            let consent_text = enroll.stderr.text();
            assert!(
                consent_text.contains("Separate consent required"),
                "{consent_text}"
            );
            assert!(
                consent_text.contains("allow-peers = [\"*\"]"),
                "{consent_text}"
            );
            enroll.write_line("y")?;
            let (status, stdout, stderr) = enroll.wait()?;
            assert!(status.success(), "stderr: {stderr}");
            let val: Value = serde_json::from_str(&stdout)?;
            let grants = val["initial_caller_grants"].as_array().unwrap();
            assert_eq!(grants.len(), 1);
            assert_eq!(grants[0]["caller_endpoint_id"], "inst_laptop");
            assert_eq!(grants[0]["enforcement"], "pending");
            assert!(env.installation_store().load()?.is_some());
            assert!(env.session_store().load(&origin)?.is_none());

            let guard = server.state.lock().unwrap();
            assert_eq!(guard.verified_caller_consent_count, 1);
            let finalize_reqs: Vec<&RecordedRequest> = guard
                .requests
                .iter()
                .filter(|r| r.method == "POST" && r.path == "/v1/enrollments/finalize")
                .collect();
            let last_two = &finalize_reqs[finalize_reqs.len() - 2..];
            let body0: Value = serde_json::from_str(&last_two[0].body)?;
            let body1: Value = serde_json::from_str(&last_two[1].body)?;
            assert!(
                body0["grant_request_id"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty())
            );
            assert_eq!(body0["grant_request_id"], body1["grant_request_id"]);
        }

        // Case 3: Stale selection is rejected as a whole -> non-zero exit, NO binding.json saved.
        {
            server.state.lock().unwrap().enroll_stale_callers = true;
            let env = CleanMachineEnv::new_signed_out()?;
            let key_path = env.create_identity_key()?;
            let mut enroll = PtyChild::spawn(
                &env,
                &server,
                origin_arg,
                &[
                    "enroll",
                    "--identity-key",
                    key_path.to_str().unwrap(),
                    "--name",
                    "edge-stale",
                    "--json",
                ],
                None,
            )?;
            enroll
                .stderr
                .wait_for("Confirm approving identity", Duration::from_secs(5))?;
            enroll.write_line("y")?;
            enroll
                .stderr
                .wait_for("Select existing callers by number", Duration::from_secs(5))?;
            enroll.write_line("1,2")?;
            enroll.stderr.wait_for(
                "Confirm granting directional caller access",
                Duration::from_secs(5),
            )?;
            enroll.write_line("y")?;
            let (status, stdout, stderr) = enroll.wait()?;
            assert!(!status.success());
            assert!(stdout.is_empty());
            assert!(stderr.contains("rejected as a whole"), "{stderr}");
            assert!(
                env.installation_store().load()?.is_none(),
                "stale selection must not save binding.json"
            );
            server.state.lock().unwrap().enroll_stale_callers = false;
        }

        // Case 4: `cloud login --enroll` where separate caller consent is declined -> enrollment aborts, login preserved!
        {
            let env = CleanMachineEnv::new_signed_out()?;
            let key_path = env.create_identity_key()?;
            let mut login_enroll = PtyChild::spawn(
                &env,
                &server,
                origin_arg,
                &[
                    "login",
                    "--enroll",
                    "--identity-key",
                    key_path.to_str().unwrap(),
                    "--name",
                    "edge-decline",
                ],
                None,
            )?;
            login_enroll
                .stdout
                .wait_for("Confirm approving identity", Duration::from_secs(5))?;
            login_enroll.write_line("y")?;
            login_enroll
                .stdout
                .wait_for("Select existing callers by number", Duration::from_secs(5))?;
            login_enroll.write_line("1")?;
            login_enroll.stdout.wait_for(
                "Confirm granting directional caller access",
                Duration::from_secs(5),
            )?;
            login_enroll.write_line("n")?;
            let (status, _, stderr) = login_enroll.wait()?;
            assert!(!status.success());
            assert!(stderr.contains("login session preserved"), "{stderr}");
            assert!(
                env.installation_store().load()?.is_none(),
                "declined caller consent must not save binding.json"
            );
            assert!(
                env.session_store().load(&origin)?.is_some(),
                "management login session must be preserved on declined enrollment"
            );
        }

        // Case 5: `cloud login --enroll` when server reflects the newly issued login bearer token
        // in an offered caller name -> fails closed, keeps token off stdout AND stderr, preserves login!
        {
            {
                let mut guard = server.state.lock().unwrap();
                guard.enroll_available_callers[0].name = format!("laptop {SECRET_ACCESS_TOKEN}");
            }
            let env = CleanMachineEnv::new_signed_out()?;
            let key_path = env.create_identity_key()?;
            let login_enroll = PtyChild::spawn(
                &env,
                &server,
                origin_arg,
                &[
                    "login",
                    "--enroll",
                    "--identity-key",
                    key_path.to_str().unwrap(),
                    "--name",
                    "edge-reflect",
                ],
                None,
            )?;
            let (status, stdout, stderr) = login_enroll.wait()?;
            assert!(!status.success());
            assert!(
                !stdout.contains(SECRET_ACCESS_TOKEN),
                "bearer token leaked to stdout: {stdout}"
            );
            assert!(
                !stderr.contains(SECRET_ACCESS_TOKEN),
                "bearer token leaked to stderr: {stderr}"
            );
            assert!(stderr.contains("login session preserved"), "{stderr}");
            assert!(env.session_store().load(&origin)?.is_some());
            assert!(env.installation_store().load()?.is_none());
            // Restore clean caller name for subsequent cases.
            server.state.lock().unwrap().enroll_available_callers[0].name = "laptop".to_owned();
        }

        // Case 6: `cloud login --enroll` when start response reflects login token in user_code -> fails closed without printing token.
        {
            server.state.lock().unwrap().reflect_token_in_enroll_start = true;
            let env = CleanMachineEnv::new_signed_out()?;
            let key_path = env.create_identity_key()?;
            let login_enroll = PtyChild::spawn(
                &env,
                &server,
                origin_arg,
                &[
                    "login",
                    "--enroll",
                    "--identity-key",
                    key_path.to_str().unwrap(),
                    "--name",
                    "edge-refl-start",
                ],
                None,
            )?;
            let (status, stdout, stderr) = login_enroll.wait()?;
            assert!(!status.success());
            assert!(!stdout.contains(SECRET_ACCESS_TOKEN));
            assert!(!stderr.contains(SECRET_ACCESS_TOKEN));
            assert!(stderr.contains("login session preserved"), "{stderr}");
            assert!(env.session_store().load(&origin)?.is_some());
            assert!(env.installation_store().load()?.is_none());
            server.state.lock().unwrap().reflect_token_in_enroll_start = false;
        }

        // Case 7: `cloud login --enroll` when finalize response reflects login token in owner.account_name -> fails closed without printing or saving binding.
        {
            server
                .state
                .lock()
                .unwrap()
                .reflect_token_in_enroll_finalize_owner = true;
            let env = CleanMachineEnv::new_signed_out()?;
            let key_path = env.create_identity_key()?;
            let mut login_enroll = PtyChild::spawn(
                &env,
                &server,
                origin_arg,
                &[
                    "login",
                    "--enroll",
                    "--identity-key",
                    key_path.to_str().unwrap(),
                    "--name",
                    "edge-refl-fin",
                ],
                None,
            )?;
            login_enroll
                .stdout
                .wait_for("Confirm approving identity", Duration::from_secs(5))?;
            login_enroll.write_line("y")?;
            login_enroll
                .stdout
                .wait_for("Select existing callers by number", Duration::from_secs(5))?;
            login_enroll.write_line("")?;
            let (status, stdout, stderr) = login_enroll.wait()?;
            assert!(!status.success());
            assert!(!stdout.contains(SECRET_ACCESS_TOKEN));
            assert!(!stderr.contains(SECRET_ACCESS_TOKEN));
            assert!(stderr.contains("login session preserved"), "{stderr}");
            assert!(env.session_store().load(&origin)?.is_some());
            assert!(env.installation_store().load()?.is_none());
            server
                .state
                .lock()
                .unwrap()
                .reflect_token_in_enroll_finalize_owner = false;
        }

        // Case 8: Selected-caller finalize returning 409 `proof_replayed` preserves ProofReplayed (does NOT misreport stale callers).
        {
            server.state.lock().unwrap().enroll_finalize_proof_replayed = true;
            let env = CleanMachineEnv::new_signed_out()?;
            let key_path = env.create_identity_key()?;
            let mut enroll = PtyChild::spawn(
                &env,
                &server,
                origin_arg,
                &[
                    "enroll",
                    "--identity-key",
                    key_path.to_str().unwrap(),
                    "--name",
                    "edge-replay",
                    "--json",
                ],
                None,
            )?;
            enroll
                .stderr
                .wait_for("Confirm approving identity", Duration::from_secs(5))?;
            enroll.write_line("y")?;
            enroll
                .stderr
                .wait_for("Select existing callers by number", Duration::from_secs(5))?;
            enroll.write_line("1")?;
            enroll.stderr.wait_for(
                "Confirm granting directional caller access",
                Duration::from_secs(5),
            )?;
            enroll.write_line("y")?;
            let (status, stdout, stderr) = enroll.wait()?;
            assert!(!status.success());
            assert!(stdout.is_empty());
            assert!(stderr.contains("replayed"), "{stderr}");
            assert!(!stderr.contains("stale selection"), "{stderr}");
            server.state.lock().unwrap().enroll_finalize_proof_replayed = false;
        }

        // Case 9: Generic 409 `{}` maps to StaleCallerSelection when callers are selected, and NOT when none are selected.
        {
            server.state.lock().unwrap().enroll_finalize_generic_409 = true;
            // With selected caller -> rejected as stale selection.
            let env_with = CleanMachineEnv::new_signed_out()?;
            let key_with = env_with.create_identity_key()?;
            let mut enroll_with = PtyChild::spawn(
                &env_with,
                &server,
                origin_arg,
                &[
                    "enroll",
                    "--identity-key",
                    key_with.to_str().unwrap(),
                    "--name",
                    "edge-409-with",
                    "--json",
                ],
                None,
            )?;
            enroll_with
                .stderr
                .wait_for("Confirm approving identity", Duration::from_secs(5))?;
            enroll_with.write_line("y")?;
            enroll_with
                .stderr
                .wait_for("Select existing callers by number", Duration::from_secs(5))?;
            enroll_with.write_line("1")?;
            enroll_with.stderr.wait_for(
                "Confirm granting directional caller access",
                Duration::from_secs(5),
            )?;
            enroll_with.write_line("y")?;
            let (status, stdout, stderr) = enroll_with.wait()?;
            assert!(!status.success());
            assert!(stdout.is_empty());
            assert!(stderr.contains("stale selection"), "{stderr}");

            // Without selected callers -> generic 409 must NOT report stale selection.
            let env_none = CleanMachineEnv::new_signed_out()?;
            let key_none = env_none.create_identity_key()?;
            let mut enroll_none = PtyChild::spawn(
                &env_none,
                &server,
                origin_arg,
                &[
                    "enroll",
                    "--identity-key",
                    key_none.to_str().unwrap(),
                    "--name",
                    "edge-409-none",
                    "--json",
                ],
                None,
            )?;
            enroll_none
                .stderr
                .wait_for("Confirm approving identity", Duration::from_secs(5))?;
            enroll_none.write_line("y")?;
            enroll_none
                .stderr
                .wait_for("Select existing callers by number", Duration::from_secs(5))?;
            enroll_none.write_line("")?;
            let (status, stdout, stderr) = enroll_none.wait()?;
            assert!(!status.success());
            assert!(stdout.is_empty());
            assert!(!stderr.contains("stale selection"), "{stderr}");
            assert!(stderr.contains("409"), "{stderr}");

            server.state.lock().unwrap().enroll_finalize_generic_409 = false;
        }

        // Verify ZERO Authorization headers were ever sent to any /v1/enrollments* endpoint across all 4 cases.
        {
            let guard = server.state.lock().unwrap();
            for req in guard
                .requests
                .iter()
                .filter(|r| r.path.starts_with("/v1/enrollments"))
            {
                assert!(
                    req.authorization.is_none(),
                    "human bearer token must never be sent to enrollment endpoint {}",
                    req.path
                );
            }
        }

        Ok(())
    }
}
