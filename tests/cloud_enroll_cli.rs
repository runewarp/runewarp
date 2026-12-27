//! Integration tests for `runewarp cloud enroll` and `runewarp cloud login --enroll` driving the
//! real CLI binary against a local HTTPS fixture server with independent ECDSA P-256 proof and
//! final-consent verification.

#[cfg(debug_assertions)]
mod cli_enroll_fixture_tests {
    use std::collections::{HashMap, VecDeque};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use assert_cmd::Command;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
    use base64::Engine as _;
    use bech32::{Bech32m, Hrp};
    use bytes::Bytes;
    use http::{Request, Response, StatusCode, header};
    use http_body_util::{BodyExt as _, Full};
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use runewarp::IdentityKey;
    use rustls::crypto::CryptoProvider;
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use tempfile::TempDir;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;
    use x509_parser::asn1_rs::FromDer;
    use x509_parser::oid_registry::{OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY};
    use x509_parser::x509::SubjectPublicKeyInfo;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

    const SECRET_ENROLLMENT_HANDLE: &str = "rw_enr_private_handle_must_never_leak_7f6e5d4c";
    const SECRET_DEVICE_CODE: &str = "rw_dev_code_must_never_leak_9a8b7c6d";
    const SECRET_ACCESS_TOKEN: &str = "rw_access_tok_must_never_leak_1e2f3a4b";

    fn hybrid_provider() -> CryptoProvider {
        CryptoProvider {
            kx_groups: vec![kx_group::X25519MLKEM768],
            ..default_provider()
        }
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

    fn independent_rw1_from_spki(spki_der: &[u8]) -> Result<(String, Vec<u8>), String> {
        let (rem, spki) =
            SubjectPublicKeyInfo::from_der(spki_der).map_err(|_| "invalid SPKI DER".to_owned())?;
        if !rem.is_empty() {
            return Err("trailing SPKI bytes".to_owned());
        }
        let is_p256 = spki.algorithm.algorithm == OID_KEY_TYPE_EC_PUBLIC_KEY
            && spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .is_some_and(|oid| oid == OID_EC_P256);
        if !is_p256 {
            return Err("not ECDSA P-256".to_owned());
        }
        let point = spki.subject_public_key.data.as_ref();
        if point.len() != 65 || point[0] != 0x04 {
            return Err("non-canonical uncompressed P-256 point".to_owned());
        }
        let digest: [u8; 32] = Sha256::digest(spki_der).into();
        let hrp = Hrp::parse_unchecked("rw");
        let rw1 = bech32::encode_lower::<Bech32m>(hrp, &digest)
            .map_err(|_| "bech32 encode failed".to_owned())?;
        Ok((rw1, point.to_vec()))
    }

    #[derive(Clone, Debug)]
    struct IssuedChallenge {
        purpose: String,
        nonce: String,
        endpoint_identity: String,
        spki_b64: String,
        public_point: Vec<u8>,
        expires_at: Instant,
        used: bool,
    }

    #[derive(Clone, Debug)]
    struct RecordedRequest {
        method: String,
        path: String,
        uri: String,
        authorization: Option<String>,
        proof_purpose: Option<String>,
        proof_challenge_id: Option<String>,
        proof_nonce: Option<String>,
        proof_key_id: Option<String>,
        proof_body_sha256: Option<String>,
        body: String,
    }

    #[derive(Clone)]
    enum ScriptedPollReply {
        Pending,
        SlowDown,
        Approved {
            installation_name: Option<String>,
            owner: Value,
        },
        Denied,
        Expired,
        CustomError {
            status: StatusCode,
            body: String,
        },
    }

    #[derive(Clone)]
    enum ScriptedFinalizeReply {
        CommitAndReturn,
        UncertainHttp503,
        UncertainTcpDropAfterCommit,
        OwnerMismatchError,
        MismatchedOwnerIn200 { account_id: String, user_id: String },
        ProofReplayedError,
        ChallengeExpiredError,
        DeniedError,
        ExpiredError,
    }

    #[derive(Clone)]
    struct FixtureConfig {
        origin: String,
        control: String,
        user_code: String,
        challenge_ttl_secs: u64,
        enrollment_expires_in: u64,
        enrollment_interval: u64,
        poll_replies: VecDeque<ScriptedPollReply>,
        finalize_replies: VecDeque<ScriptedFinalizeReply>,
        default_owner: Value,
        device_token_ok: bool,
    }

    impl FixtureConfig {
        fn valid_for(host: &str, control_host: &str, port: u16) -> Self {
            Self {
                origin: format!("https://{host}:{port}"),
                control: format!("{control_host}:{port}"),
                user_code: "ENRL-4242".to_owned(),
                challenge_ttl_secs: 60,
                enrollment_expires_in: 600,
                enrollment_interval: 1,
                poll_replies: VecDeque::from([
                    ScriptedPollReply::Pending,
                    ScriptedPollReply::Approved {
                        installation_name: None,
                        owner: json!({
                            "account_id": "acct_test_01",
                            "account_name": "Acme Corp",
                            "user_id": "usr_test_01",
                            "user_email": "alice@example.com",
                            "user_name": "Alice"
                        }),
                    },
                ]),
                finalize_replies: VecDeque::from([ScriptedFinalizeReply::CommitAndReturn]),
                default_owner: json!({
                    "account_id": "acct_test_01",
                    "account_name": "Acme Corp",
                    "user_id": "usr_test_01",
                    "user_email": "alice@example.com",
                    "user_name": "Alice"
                }),
                device_token_ok: true,
            }
        }
    }

    struct ActiveEnrollment {
        enrollment_id: String,
        handle: String,
        endpoint_identity: String,
        spki_b64: String,
        public_point: Vec<u8>,
        installation_name: String,
        approved_name: Option<String>,
        approved_owner: Option<Value>,
        committed_installation_id: Option<String>,
    }

    struct ServerState {
        config: FixtureConfig,
        next_challenge_seq: u64,
        challenges: HashMap<String, IssuedChallenge>,
        enrollment: Option<ActiveEnrollment>,
        requests: Vec<RecordedRequest>,
        verified_proof_count: usize,
        verified_consent_count: usize,
    }

    struct EnrollmentFixtureServer {
        addr: SocketAddr,
        ca_path: PathBuf,
        _tempdir: TempDir,
        state: Arc<Mutex<ServerState>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for EnrollmentFixtureServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl EnrollmentFixtureServer {
        async fn start(
            host: &str,
            build_config: impl FnOnce(u16) -> FixtureConfig,
        ) -> TestResult<Self> {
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
            let config = build_config(addr.port());

            let state = Arc::new(Mutex::new(ServerState {
                config,
                next_challenge_seq: 0,
                challenges: HashMap::new(),
                enrollment: None,
                requests: Vec::new(),
                verified_proof_count: 0,
                verified_consent_count: 0,
            }));
            let state_clone = Arc::clone(&state);

            let task = tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let acceptor = acceptor.clone();
                    let state = Arc::clone(&state_clone);
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(stream).await else {
                            return;
                        };
                        let negotiated_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
                        let io = TokioIo::new(tls);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let state = Arc::clone(&state);
                            async move { handle_request(req, state).await }
                        });
                        if negotiated_h2 {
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
                _tempdir: tempdir,
                state,
                task,
            })
        }

        fn port(&self) -> u16 {
            self.addr.port()
        }
    }

    fn json_response(status: StatusCode, body: String) -> Response<Full<Bytes>> {
        Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap()
    }

    fn verify_request_proof(
        state: &mut ServerState,
        method: &str,
        target: &str,
        headers: &http::HeaderMap,
        raw_body: &[u8],
        expected_purpose: &str,
    ) -> Result<IssuedChallenge, Box<Response<Full<Bytes>>>> {
        if headers.contains_key(header::AUTHORIZATION) {
            return Err(Box::new(json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "unexpected_authorization_header" }).to_string(),
            )));
        }

        let get_hdr = |name: &str| -> Result<String, Box<Response<Full<Bytes>>>> {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
                .ok_or_else(|| {
                    Box::new(json_response(
                        StatusCode::UNAUTHORIZED,
                        json!({ "error": "invalid_proof" }).to_string(),
                    ))
                })
        };

        let version = get_hdr("runewarp-proof-version")?;
        let purpose = get_hdr("runewarp-proof-purpose")?;
        let challenge_id = get_hdr("runewarp-proof-challenge-id")?;
        let nonce = get_hdr("runewarp-proof-nonce")?;
        let key_id = get_hdr("runewarp-proof-key-id")?;
        let body_digest = get_hdr("runewarp-proof-body-sha256")?;
        let sig_b64 = get_hdr("runewarp-proof-signature")?;

        if version != "1" || purpose != expected_purpose {
            return Err(Box::new(json_response(
                StatusCode::UNAUTHORIZED,
                json!({ "error": "invalid_proof" }).to_string(),
            )));
        }

        let actual_digest = sha256_hex(raw_body);
        if body_digest != actual_digest {
            return Err(Box::new(json_response(
                StatusCode::UNAUTHORIZED,
                json!({ "error": "invalid_proof" }).to_string(),
            )));
        }

        let challenge = state.challenges.get_mut(&challenge_id).ok_or_else(|| {
            Box::new(json_response(
                StatusCode::UNAUTHORIZED,
                json!({ "error": "invalid_proof" }).to_string(),
            ))
        })?;
        if challenge.used {
            return Err(Box::new(json_response(
                StatusCode::CONFLICT,
                json!({ "error": "proof_replayed" }).to_string(),
            )));
        }
        if Instant::now() >= challenge.expires_at {
            return Err(Box::new(json_response(
                StatusCode::UNAUTHORIZED,
                json!({ "error": "challenge_expired" }).to_string(),
            )));
        }
        if challenge.purpose != expected_purpose
            || challenge.nonce != nonce
            || challenge.endpoint_identity != key_id
        {
            return Err(Box::new(json_response(
                StatusCode::UNAUTHORIZED,
                json!({ "error": "invalid_proof" }).to_string(),
            )));
        }
        challenge.used = true;
        let challenge_copy = challenge.clone();

        let canonical = format!(
            "runewarp-enrollment-proof-v1\npurpose={expected_purpose}\norigin={}\nmethod={method}\ntarget={target}\nchallenge_id={challenge_id}\nnonce={nonce}\nendpoint_identity={key_id}\npublic_key_spki_b64={}\nbody_sha256={actual_digest}\n",
            state.config.origin, challenge_copy.spki_b64
        );
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(&sig_b64)
            .map_err(|_| {
                Box::new(json_response(
                    StatusCode::UNAUTHORIZED,
                    json!({ "error": "invalid_proof" }).to_string(),
                ))
            })?;
        let verifier =
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &challenge_copy.public_point);
        if verifier.verify(canonical.as_bytes(), &sig_bytes).is_err() {
            return Err(Box::new(json_response(
                StatusCode::UNAUTHORIZED,
                json!({ "error": "invalid_proof" }).to_string(),
            )));
        }
        state.verified_proof_count += 1;
        Ok(challenge_copy)
    }

    async fn handle_request(
        req: Request<Incoming>,
        state: Arc<Mutex<ServerState>>,
    ) -> Result<Response<Full<Bytes>>, std::io::Error> {
        let method = req.method().as_str().to_owned();
        let path = req.uri().path().to_owned();
        let uri_full = req.uri().to_string();
        let headers = req.headers().clone();
        let raw_bytes = req
            .into_body()
            .collect()
            .await
            .map(|c| c.to_bytes())
            .unwrap_or_default();
        let body_str = String::from_utf8_lossy(&raw_bytes).into_owned();

        let mut st = state.lock().unwrap();
        st.requests.push(RecordedRequest {
            method: method.clone(),
            path: path.clone(),
            uri: uri_full,
            authorization: headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
            proof_purpose: headers
                .get("runewarp-proof-purpose")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
            proof_challenge_id: headers
                .get("runewarp-proof-challenge-id")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
            proof_nonce: headers
                .get("runewarp-proof-nonce")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
            proof_key_id: headers
                .get("runewarp-proof-key-id")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
            proof_body_sha256: headers
                .get("runewarp-proof-body-sha256")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
            body: body_str.clone(),
        });

        let resp = match (method.as_str(), path.as_str()) {
            ("GET", "/.well-known/oauth-authorization-server") => {
                let origin = st.config.origin.clone();
                let control = st.config.control.clone();
                json_response(
                    StatusCode::OK,
                    json!({
                        "issuer": origin,
                        "device_authorization_endpoint": format!("{origin}/oauth/device"),
                        "token_endpoint": format!("{origin}/oauth/token"),
                        "runewarp_control": control,
                        "grant_types_supported": ["urn:ietf:params:oauth:grant-type:device_code"]
                    })
                    .to_string(),
                )
            }
            ("POST", "/oauth/device") => {
                let origin = st.config.origin.clone();
                json_response(
                    StatusCode::OK,
                    json!({
                        "device_code": SECRET_DEVICE_CODE,
                        "user_code": "LOGN-1111",
                        "verification_uri": format!("{origin}/device"),
                        "expires_in": 600,
                        "interval": 1
                    })
                    .to_string(),
                )
            }
            ("POST", "/oauth/token") => {
                if st.config.device_token_ok {
                    json_response(
                        StatusCode::OK,
                        json!({
                            "access_token": SECRET_ACCESS_TOKEN,
                            "token_type": "Bearer",
                            "scope": "management:read management:write",
                            "session_id": "sess_login_01",
                            "user_id": "usr_test_01",
                            "account_id": "acct_test_01",
                            "created_at": "2026-12-27T02:00:00Z"
                        })
                        .to_string(),
                    )
                } else {
                    json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": "access_denied" }).to_string(),
                    )
                }
            }
            ("GET", "/v1/account") => {
                let owner = st.config.default_owner.clone();
                json_response(
                    StatusCode::OK,
                    json!({
                        "account": { "id": owner["account_id"], "name": owner["account_name"] },
                        "user": { "id": owner["user_id"], "email": owner["user_email"], "name": owner["user_name"] },
                        "session_id": "sess_login_01"
                    })
                    .to_string(),
                )
            }
            ("POST", "/v1/enrollments/challenges") => {
                if headers.contains_key(header::AUTHORIZATION) {
                    return Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": "unexpected_authorization_header" }).to_string(),
                    ));
                }
                let Ok(parsed): Result<Value, _> = serde_json::from_slice(&raw_bytes) else {
                    return Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": "invalid_json" }).to_string(),
                    ));
                };
                let purpose = parsed["purpose"].as_str().unwrap_or_default().to_owned();
                let claimed_id = parsed["endpoint_identity"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                let spki_b64 = parsed["public_key_spki_b64"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                let Ok(spki_der) = base64::engine::general_purpose::STANDARD.decode(&spki_b64)
                else {
                    return Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": "invalid_spki" }).to_string(),
                    ));
                };
                let Ok((derived_rw1, point)) = independent_rw1_from_spki(&spki_der) else {
                    return Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": "invalid_spki" }).to_string(),
                    ));
                };
                if derived_rw1 != claimed_id {
                    return Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": "key_mismatch" }).to_string(),
                    ));
                }
                st.next_challenge_seq += 1;
                let seq = st.next_challenge_seq;
                let challenge_id = format!("chg_{seq:04}");
                let nonce = format!("nonce_unique_value_{seq:012}");
                let ttl = st.config.challenge_ttl_secs;
                st.challenges.insert(
                    challenge_id.clone(),
                    IssuedChallenge {
                        purpose: purpose.clone(),
                        nonce: nonce.clone(),
                        endpoint_identity: derived_rw1,
                        spki_b64,
                        public_point: point,
                        expires_at: Instant::now() + Duration::from_secs(ttl),
                        used: false,
                    },
                );
                json_response(
                    StatusCode::OK,
                    json!({
                        "challenge_id": challenge_id,
                        "purpose": purpose,
                        "nonce": nonce,
                        "expires_in": ttl
                    })
                    .to_string(),
                )
            }
            ("POST", "/v1/enrollments") => {
                let challenge = match verify_request_proof(
                    &mut st,
                    "POST",
                    "/v1/enrollments",
                    &headers,
                    &raw_bytes,
                    "enrollment.start",
                ) {
                    Ok(c) => c,
                    Err(resp) => return Ok(*resp),
                };
                let parsed: Value = serde_json::from_slice(&raw_bytes).unwrap();
                let name = parsed["installation_name"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                let enrollment_id = "enr_test_01".to_owned();
                st.enrollment = Some(ActiveEnrollment {
                    enrollment_id: enrollment_id.clone(),
                    handle: SECRET_ENROLLMENT_HANDLE.to_owned(),
                    endpoint_identity: challenge.endpoint_identity,
                    spki_b64: challenge.spki_b64,
                    public_point: challenge.public_point,
                    installation_name: name.clone(),
                    approved_name: None,
                    approved_owner: None,
                    committed_installation_id: None,
                });
                let origin = st.config.origin.clone();
                let user_code = st.config.user_code.clone();
                let expires_in = st.config.enrollment_expires_in;
                let interval = st.config.enrollment_interval;
                json_response(
                    StatusCode::CREATED,
                    json!({
                        "enrollment_id": enrollment_id,
                        "enrollment_handle": SECRET_ENROLLMENT_HANDLE,
                        "user_code": user_code,
                        "verification_uri": format!("{origin}/enroll"),
                        "verification_uri_complete": format!("{origin}/enroll?user_code={user_code}"),
                        "installation_name": name,
                        "expires_in": expires_in,
                        "interval": interval
                    })
                    .to_string(),
                )
            }
            ("POST", "/v1/enrollments/status") => {
                let challenge = match verify_request_proof(
                    &mut st,
                    "POST",
                    "/v1/enrollments/status",
                    &headers,
                    &raw_bytes,
                    "enrollment.poll",
                ) {
                    Ok(c) => c,
                    Err(resp) => return Ok(*resp),
                };
                let parsed: Value = serde_json::from_slice(&raw_bytes).unwrap();
                let handle = parsed["enrollment_handle"].as_str().unwrap_or_default();
                let Some(enr) = st.enrollment.as_ref() else {
                    return Ok(json_response(
                        StatusCode::NOT_FOUND,
                        json!({ "error": "not_found" }).to_string(),
                    ));
                };
                if enr.handle != handle || enr.endpoint_identity != challenge.endpoint_identity {
                    return Ok(json_response(
                        StatusCode::UNAUTHORIZED,
                        json!({ "error": "invalid_proof" }).to_string(),
                    ));
                }

                let next = st
                    .config
                    .poll_replies
                    .pop_front()
                    .unwrap_or(ScriptedPollReply::Pending);
                match next {
                    ScriptedPollReply::Pending => {
                        json_response(StatusCode::OK, json!({ "status": "pending" }).to_string())
                    }
                    ScriptedPollReply::SlowDown => {
                        json_response(StatusCode::OK, json!({ "status": "slow_down" }).to_string())
                    }
                    ScriptedPollReply::Denied => {
                        json_response(StatusCode::OK, json!({ "status": "denied" }).to_string())
                    }
                    ScriptedPollReply::Expired => {
                        json_response(StatusCode::OK, json!({ "status": "expired" }).to_string())
                    }
                    ScriptedPollReply::CustomError { status, body } => json_response(status, body),
                    ScriptedPollReply::Approved {
                        installation_name,
                        owner,
                    } => {
                        let enr = st.enrollment.as_mut().unwrap();
                        let approved_name =
                            installation_name.unwrap_or_else(|| enr.installation_name.clone());
                        enr.approved_name = Some(approved_name.clone());
                        enr.approved_owner = Some(owner.clone());
                        let enrollment_id = enr.enrollment_id.clone();
                        json_response(
                            StatusCode::OK,
                            json!({
                                "status": "approved",
                                "enrollment_id": enrollment_id,
                                "installation_name": approved_name,
                                "approving_identity": owner
                            })
                            .to_string(),
                        )
                    }
                }
            }
            ("POST", "/v1/enrollments/finalize") => {
                let challenge = match verify_request_proof(
                    &mut st,
                    "POST",
                    "/v1/enrollments/finalize",
                    &headers,
                    &raw_bytes,
                    "enrollment.finalize",
                ) {
                    Ok(c) => c,
                    Err(resp) => return Ok(*resp),
                };
                let parsed: Value = serde_json::from_slice(&raw_bytes).unwrap();
                let handle = parsed["enrollment_handle"].as_str().unwrap_or_default();
                let enrollment_id = parsed["enrollment_id"].as_str().unwrap_or_default();
                let inst_name = parsed["installation_name"].as_str().unwrap_or_default();
                let owner_account_id = parsed["owner"]["account_id"].as_str().unwrap_or_default();
                let owner_user_id = parsed["owner"]["user_id"].as_str().unwrap_or_default();
                let consent_sig_b64 = parsed["consent_signature"].as_str().unwrap_or_default();

                let origin = st.config.origin.clone();
                let control = st.config.control.clone();
                let (expected_point, expected_spki_b64, expected_id, expected_handle) = {
                    let Some(enr) = st.enrollment.as_ref() else {
                        return Ok(json_response(
                            StatusCode::NOT_FOUND,
                            json!({ "error": "not_found" }).to_string(),
                        ));
                    };
                    (
                        enr.public_point.clone(),
                        enr.spki_b64.clone(),
                        enr.endpoint_identity.clone(),
                        enr.handle.clone(),
                    )
                };
                if handle != expected_handle || challenge.endpoint_identity != expected_id {
                    return Ok(json_response(
                        StatusCode::UNAUTHORIZED,
                        json!({ "error": "invalid_proof" }).to_string(),
                    ));
                }

                // Independently verify final consent signature binding request, owner, name, and full key.
                let canonical_consent = format!(
                    "runewarp-enrollment-consent-v1\norigin={origin}\ncontrol={control}\nenrollment_id={enrollment_id}\nowner_account_id={owner_account_id}\nowner_user_id={owner_user_id}\ninstallation_name={}:{inst_name}\nendpoint_identity={expected_id}\npublic_key_spki_b64={expected_spki_b64}\n",
                    inst_name.len()
                );
                let Ok(consent_sig) =
                    base64::engine::general_purpose::STANDARD.decode(consent_sig_b64)
                else {
                    return Ok(json_response(
                        StatusCode::UNAUTHORIZED,
                        json!({ "error": "invalid_consent" }).to_string(),
                    ));
                };
                let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &expected_point);
                if verifier
                    .verify(canonical_consent.as_bytes(), &consent_sig)
                    .is_err()
                {
                    return Ok(json_response(
                        StatusCode::UNAUTHORIZED,
                        json!({ "error": "invalid_consent" }).to_string(),
                    ));
                }
                st.verified_consent_count += 1;

                let action = st
                    .config
                    .finalize_replies
                    .pop_front()
                    .unwrap_or(ScriptedFinalizeReply::CommitAndReturn);
                match action {
                    ScriptedFinalizeReply::UncertainHttp503 => {
                        // Simulate server committing the installation before the reply is lost (503).
                        let enr = st.enrollment.as_mut().unwrap();
                        enr.committed_installation_id = Some("inst_test_01".to_owned());
                        json_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            json!({ "error": "temporarily_unavailable" }).to_string(),
                        )
                    }
                    ScriptedFinalizeReply::UncertainTcpDropAfterCommit => {
                        let enr = st.enrollment.as_mut().unwrap();
                        enr.committed_installation_id = Some("inst_test_01".to_owned());
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::ConnectionReset,
                            "simulated lost reply after server commit",
                        ));
                    }
                    ScriptedFinalizeReply::OwnerMismatchError => json_response(
                        StatusCode::CONFLICT,
                        json!({ "error": "owner_mismatch" }).to_string(),
                    ),
                    ScriptedFinalizeReply::MismatchedOwnerIn200 {
                        account_id,
                        user_id,
                    } => json_response(
                        StatusCode::OK,
                        json!({
                            "enrollment_id": enrollment_id,
                            "installation_id": "inst_test_01",
                            "installation_name": inst_name,
                            "endpoint_identity": expected_id,
                            "control": control,
                            "origin": origin,
                            "owner": {
                                "account_id": account_id,
                                "user_id": user_id
                            }
                        })
                        .to_string(),
                    ),
                    ScriptedFinalizeReply::ProofReplayedError => json_response(
                        StatusCode::CONFLICT,
                        json!({ "error": "proof_replayed" }).to_string(),
                    ),
                    ScriptedFinalizeReply::ChallengeExpiredError => json_response(
                        StatusCode::UNAUTHORIZED,
                        json!({ "error": "challenge_expired" }).to_string(),
                    ),
                    ScriptedFinalizeReply::DeniedError => json_response(
                        StatusCode::FORBIDDEN,
                        json!({ "error": "enrollment_denied" }).to_string(),
                    ),
                    ScriptedFinalizeReply::ExpiredError => json_response(
                        StatusCode::GONE,
                        json!({ "error": "enrollment_expired" }).to_string(),
                    ),
                    ScriptedFinalizeReply::CommitAndReturn => {
                        let enr = st.enrollment.as_mut().unwrap();
                        let inst_id = enr
                            .committed_installation_id
                            .get_or_insert_with(|| "inst_test_01".to_owned())
                            .clone();
                        let owner = enr
                            .approved_owner
                            .clone()
                            .unwrap_or_else(|| st.config.default_owner.clone());
                        json_response(
                            StatusCode::OK,
                            json!({
                                "enrollment_id": enrollment_id,
                                "installation_id": inst_id,
                                "installation_name": inst_name,
                                "endpoint_identity": expected_id,
                                "control": control,
                                "origin": origin,
                                "owner": owner,
                                "enrolled_at": "2026-12-27T02:05:00Z"
                            })
                            .to_string(),
                        )
                    }
                }
            }
            _ => json_response(
                StatusCode::NOT_FOUND,
                json!({ "error": "not_found" }).to_string(),
            ),
        };
        Ok(resp)
    }

    fn runewarp_cmd(tempdir: &Path, server: &EnrollmentFixtureServer, args: &[&str]) -> Command {
        let mut cmd = Command::cargo_bin("runewarp").unwrap();
        cmd.current_dir(tempdir)
            .env("XDG_CONFIG_HOME", tempdir.join("xdg-config"))
            .env("XDG_DATA_HOME", tempdir.join("xdg-data"))
            .env("XDG_STATE_HOME", tempdir.join("xdg-state"))
            .env("HOME", tempdir)
            .env_remove("RUNEWARP_CLOUD")
            .env_remove("RUNEWARP_CONTROL")
            .env_remove("RUNEWARP_IDENTITY_KEY")
            .env("RUNEWARP_TEST_CLOUD_CA_FILE", &server.ca_path)
            .env("RUNEWARP_TEST_CLOUD_CONNECT_ADDR", server.addr.to_string())
            .env("RUNEWARP_TEST_CLOUD_POLL_SCALE_MS", "10")
            .args(args);
        cmd
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn headless_enroll_proves_possession_displays_all_details_confirms_owner_and_stores_no_human_token()
    -> TestResult {
        let host = "cloud.example.test";
        let control_host = "control.example.test";
        let server = EnrollmentFixtureServer::start(host, |port| {
            FixtureConfig::valid_for(host, control_host, port)
        })
        .await?;

        let tempdir = tempfile::tempdir()?;
        let key_path = tempdir.path().join("endpoint.key");
        Command::cargo_bin("runewarp")?
            .current_dir(tempdir.path())
            .args([
                "identity",
                "init",
                "--identity-key",
                key_path.to_str().unwrap(),
            ])
            .assert()
            .success();
        let original_key_bytes = std::fs::read(&key_path)?;
        let identity = IdentityKey::read(&key_path)?.endpoint_identity();
        let comparison_fp = identity.comparison_fingerprint();
        let cloud_arg = format!("{host}:{}", server.port());

        // Interactive editable installation name + explicit terminal confirmation.
        let output = runewarp_cmd(
            tempdir.path(),
            &server,
            &[
                "cloud",
                "enroll",
                "--cloud",
                &cloud_arg,
                "--identity-key",
                key_path.to_str().unwrap(),
            ],
        )
        .write_stdin("edge-rack-07\ny\n")
        .assert()
        .success()
        .get_output()
        .clone();

        let stdout = String::from_utf8(output.stdout)?;
        let stderr = String::from_utf8(output.stderr)?;

        // Must display environment, approving identity, editable installation name, code,
        // comparison fingerprint, full identity, and confirmation prompt.
        assert!(
            stdout.contains(&format!("https://{host}:{}", server.port())),
            "{stdout}"
        );
        assert!(
            stdout.contains(&format!("{control_host}:{}", server.port())),
            "{stdout}"
        );
        assert!(stdout.contains("edge-rack-07"), "{stdout}");
        assert!(stdout.contains("ENRL-4242"), "{stdout}");
        assert!(stdout.contains(&comparison_fp), "{stdout}");
        assert!(stdout.contains(&identity.to_string()), "{stdout}");
        assert!(stdout.contains("acct_test_01"), "{stdout}");
        assert!(stdout.contains("Acme Corp"), "{stdout}");
        assert!(stdout.contains("usr_test_01"), "{stdout}");
        assert!(stdout.contains("alice@example.com"), "{stdout}");
        assert!(stdout.contains("inst_test_01"), "{stdout}");
        assert!(stdout.contains("Confirm"), "{stdout}");

        // Private handle must never appear in stdout, stderr, URLs, or headers.
        assert!(!stdout.contains(SECRET_ENROLLMENT_HANDLE), "{stdout}");
        assert!(!stderr.contains(SECRET_ENROLLMENT_HANDLE), "{stderr}");

        // Independent fixture server verified all proofs and consent, with zero bearer auth and
        // distinct nonces on every request.
        let st = server.state.lock().unwrap();
        assert!(
            st.verified_proof_count >= 4,
            "expected start + >=2 polls + finalize proofs, got {}",
            st.verified_proof_count
        );
        assert_eq!(st.verified_consent_count, 1);
        let mut seen_nonces = std::collections::HashSet::new();
        for req in &st.requests {
            assert!(
                req.authorization.is_none(),
                "headless enrollment must send no human bearer token: {req:?}"
            );
            assert!(
                !req.uri.contains(SECRET_ENROLLMENT_HANDLE),
                "private handle must never appear in URLs: {req:?}"
            );
            if let Some(nonce) = &req.proof_nonce {
                assert!(
                    seen_nonces.insert(nonce.clone()),
                    "reused nonce across requests: {nonce}"
                );
            }
        }
        drop(st);

        // No human token stored on host, no durable binding written, identity key untouched.
        assert!(
            !tempdir
                .path()
                .join("xdg-state/runewarp/management")
                .exists(),
            "enrollment-only operation must not create management session store"
        );
        assert_eq!(std::fs::read(&key_path)?, original_key_bytes);

        Ok(())
    }

    fn init_key(dir: &Path, name: &str) -> TestResult<PathBuf> {
        let key_path = dir.join(name);
        Command::cargo_bin("runewarp")?
            .current_dir(dir)
            .args([
                "identity",
                "init",
                "--identity-key",
                key_path.to_str().unwrap(),
            ])
            .assert()
            .success();
        Ok(key_path)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enroll_json_emits_verified_result_and_surfaces_remote_name_edit() -> TestResult {
        let host = "cloud.example.test";
        let control_host = "control.example.test";
        let server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([
                ScriptedPollReply::SlowDown,
                ScriptedPollReply::Approved {
                    installation_name: Some("prod-rack-09".to_owned()),
                    owner: cfg.default_owner.clone(),
                },
            ]);
            cfg
        })
        .await?;

        let tempdir = tempfile::tempdir()?;
        let key_path = init_key(tempdir.path(), "endpoint.key")?;
        let identity = IdentityKey::read(&key_path)?.endpoint_identity();
        let cloud_arg = format!("{host}:{}", server.port());

        let output = runewarp_cmd(
            tempdir.path(),
            &server,
            &[
                "cloud",
                "enroll",
                "--cloud",
                &cloud_arg,
                "--identity-key",
                key_path.to_str().unwrap(),
                "--name",
                "initial-box",
                "--json",
            ],
        )
        .write_stdin("yes\n")
        .assert()
        .success()
        .get_output()
        .clone();

        let stdout = String::from_utf8(output.stdout)?;
        let stderr = String::from_utf8(output.stderr)?;

        // Prompts and remote name edit notice go to stderr in --json mode.
        assert!(stderr.contains("prod-rack-09"), "{stderr}");
        assert!(
            stderr.contains("edited remotely from initial-box"),
            "{stderr}"
        );
        assert!(stderr.contains("Confirm approving identity"), "{stderr}");
        assert!(!stderr.contains(SECRET_ENROLLMENT_HANDLE), "{stderr}");

        // stdout is strictly one secret-free JSON object.
        let parsed: Value = serde_json::from_str(&stdout)?;
        assert_eq!(parsed["installation_id"].as_str(), Some("inst_test_01"));
        assert_eq!(parsed["installation_name"].as_str(), Some("prod-rack-09"));
        assert_eq!(
            parsed["endpoint_identity"].as_str(),
            Some(identity.to_string().as_str())
        );
        assert_eq!(
            parsed["comparison_fingerprint"].as_str(),
            Some(identity.comparison_fingerprint().as_str())
        );
        assert_eq!(
            parsed["control"].as_str(),
            Some(format!("{control_host}:{}", server.port()).as_str())
        );
        assert_eq!(parsed["owner"]["account_id"].as_str(), Some("acct_test_01"));
        assert_eq!(parsed["owner"]["user_id"].as_str(), Some("usr_test_01"));
        assert!(!stdout.contains(SECRET_ENROLLMENT_HANDLE), "{stdout}");
        assert!(
            !tempdir
                .path()
                .join("xdg-state/runewarp/management")
                .exists()
        );

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enroll_aborts_without_finalizing_when_terminal_confirmation_is_declined_or_eof()
    -> TestResult {
        let host = "cloud.example.test";
        let control_host = "control.example.test";
        for reply in ["n\n", "\n", ""] {
            let server = EnrollmentFixtureServer::start(host, |port| {
                let mut cfg = FixtureConfig::valid_for(host, control_host, port);
                cfg.poll_replies = VecDeque::from([ScriptedPollReply::Approved {
                    installation_name: None,
                    owner: cfg.default_owner.clone(),
                }]);
                cfg
            })
            .await?;

            let tempdir = tempfile::tempdir()?;
            let key_path = init_key(tempdir.path(), "endpoint.key")?;
            let cloud_arg = format!("{host}:{}", server.port());

            let output = runewarp_cmd(
                tempdir.path(),
                &server,
                &[
                    "cloud",
                    "enroll",
                    "--cloud",
                    &cloud_arg,
                    "--identity-key",
                    key_path.to_str().unwrap(),
                    "--name",
                    "edge-01",
                ],
            )
            .write_stdin(reply)
            .assert()
            .failure()
            .get_output()
            .clone();

            let stderr = String::from_utf8(output.stderr)?;
            assert!(
                stderr.contains("not confirmed on the originating terminal"),
                "reply={reply:?} stderr={stderr}"
            );
            assert!(!stderr.contains(SECRET_ENROLLMENT_HANDLE));

            let st = server.state.lock().unwrap();
            assert_eq!(
                st.verified_consent_count, 0,
                "must never finalize when confirmation declined"
            );
            assert!(
                !st.requests
                    .iter()
                    .any(|r| r.uri.contains("/v1/enrollments/finalize")),
                "must send zero finalize requests"
            );
        }
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enroll_handles_denial_and_expiry_without_retrying() -> TestResult {
        let host = "cloud.example.test";
        let control_host = "control.example.test";

        // 1. Denial during poll
        let deny_server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::Denied]);
            cfg
        })
        .await?;
        let tempdir = tempfile::tempdir()?;
        let key_path = init_key(tempdir.path(), "endpoint.key")?;
        let output = runewarp_cmd(
            tempdir.path(),
            &deny_server,
            &[
                "cloud",
                "enroll",
                "--cloud",
                &format!("{host}:{}", deny_server.port()),
                "--identity-key",
                key_path.to_str().unwrap(),
                "--name",
                "edge-deny",
            ],
        )
        .assert()
        .failure()
        .get_output()
        .clone();
        let stderr = String::from_utf8(output.stderr)?;
        assert!(stderr.contains("denied"), "{stderr}");
        assert!(!stderr.contains(SECRET_ENROLLMENT_HANDLE));
        assert_eq!(
            deny_server
                .state
                .lock()
                .unwrap()
                .requests
                .iter()
                .filter(|r| r.path == "/v1/enrollments/status")
                .count(),
            1
        );

        // 2. Expiry during poll
        let exp_server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::Expired]);
            cfg
        })
        .await?;
        let output = runewarp_cmd(
            tempdir.path(),
            &exp_server,
            &[
                "cloud",
                "enroll",
                "--cloud",
                &format!("{host}:{}", exp_server.port()),
                "--identity-key",
                key_path.to_str().unwrap(),
                "--name",
                "edge-exp",
            ],
        )
        .assert()
        .failure()
        .get_output()
        .clone();
        let stderr = String::from_utf8(output.stderr)?;
        assert!(stderr.contains("expired"), "{stderr}");
        assert!(!stderr.contains(SECRET_ENROLLMENT_HANDLE));

        // 3. Challenge expired on finalize (also exercises DeniedError & ExpiredError variants)
        for (reply, expected_msg) in [
            (ScriptedFinalizeReply::ChallengeExpiredError, "expired"),
            (ScriptedFinalizeReply::DeniedError, "denied"),
            (ScriptedFinalizeReply::ExpiredError, "expired"),
        ] {
            let fin_server = EnrollmentFixtureServer::start(host, |port| {
                let mut cfg = FixtureConfig::valid_for(host, control_host, port);
                cfg.poll_replies = VecDeque::from([ScriptedPollReply::Approved {
                    installation_name: None,
                    owner: cfg.default_owner.clone(),
                }]);
                cfg.finalize_replies = VecDeque::from([reply]);
                cfg
            })
            .await?;
            let output = runewarp_cmd(
                tempdir.path(),
                &fin_server,
                &[
                    "cloud",
                    "enroll",
                    "--cloud",
                    &format!("{host}:{}", fin_server.port()),
                    "--identity-key",
                    key_path.to_str().unwrap(),
                    "--name",
                    "edge-fin-err",
                ],
            )
            .write_stdin("y\n")
            .assert()
            .failure()
            .get_output()
            .clone();
            let stderr = String::from_utf8(output.stderr)?;
            assert!(stderr.contains(expected_msg), "{stderr}");
        }

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enroll_rejects_replayed_proof_on_server_and_client() -> TestResult {
        let host = "cloud.example.test";
        let control_host = "control.example.test";
        let server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::CustomError {
                status: StatusCode::CONFLICT,
                body: json!({ "error": "proof_replayed" }).to_string(),
            }]);
            cfg
        })
        .await?;

        // A. Direct replay test against fixture server: reusing a single-use challenge/proof is
        // refused with 409 proof_replayed.
        let key = IdentityKey::generate()?;
        let origin =
            runewarp::cloud::ManagementOrigin::parse(&format!("{host}:{}", server.port()))?;
        let client =
            runewarp::cloud::ManagementClient::new(runewarp::cloud::ManagementClientConfig {
                trust: runewarp::ControlTrust::CaFile(server.ca_path.clone()),
                connect_addr: Some(server.addr),
                ..Default::default()
            });
        let challenge = client
            .request_enrollment_challenge(&origin, runewarp::cloud::EnrollmentPurpose::Start, &key)
            .await?;
        let raw_body = serde_json::to_vec(&json!({
            "endpoint_identity": key.endpoint_identity().to_string(),
            "public_key_spki_b64": base64::engine::general_purpose::STANDARD.encode(key.subject_public_key_info()),
            "installation_name": "replay-probe"
        }))?;
        let proof = runewarp::cloud::build_request_proof(
            &key,
            runewarp::cloud::EnrollmentPurpose::Start,
            &origin,
            &http::Method::POST,
            runewarp::cloud::ENROLLMENT_START_PATH,
            &challenge,
            &raw_body,
            Instant::now(),
        )?;
        // First use succeeds, second use with exact same challenge/nonce must be rejected as replay.
        let replay_check = |attempt: usize| -> TestResult<StatusCode> {
            let mut st = server.state.lock().unwrap();
            let mut map = http::HeaderMap::new();
            map.insert("runewarp-proof-version", proof.version.parse().unwrap());
            map.insert(
                "runewarp-proof-purpose",
                proof.purpose.as_str().parse().unwrap(),
            );
            map.insert(
                "runewarp-proof-challenge-id",
                proof.challenge_id.parse().unwrap(),
            );
            map.insert("runewarp-proof-nonce", proof.nonce.parse().unwrap());
            map.insert("runewarp-proof-key-id", proof.key_id.parse().unwrap());
            map.insert(
                "runewarp-proof-body-sha256",
                proof.body_sha256.parse().unwrap(),
            );
            map.insert(
                "runewarp-proof-signature",
                proof.signature_b64.parse().unwrap(),
            );
            match verify_request_proof(
                &mut st,
                "POST",
                "/v1/enrollments",
                &map,
                &raw_body,
                "enrollment.start",
            ) {
                Ok(_) => Ok(StatusCode::CREATED),
                Err(resp) => {
                    assert!(attempt == 2, "first use should succeed");
                    Ok(resp.status())
                }
            }
        };
        assert_eq!(replay_check(1)?, StatusCode::CREATED);
        assert_eq!(replay_check(2)?, StatusCode::CONFLICT);

        // B. CLI stops immediately on server-reported proof_replayed (on poll and on finalize).
        let tempdir = tempfile::tempdir()?;
        let key_path = init_key(tempdir.path(), "endpoint.key")?;
        let output = runewarp_cmd(
            tempdir.path(),
            &server,
            &[
                "cloud",
                "enroll",
                "--cloud",
                &format!("{host}:{}", server.port()),
                "--identity-key",
                key_path.to_str().unwrap(),
                "--name",
                "edge-replay",
            ],
        )
        .assert()
        .failure()
        .get_output()
        .clone();
        let stderr = String::from_utf8(output.stderr)?;
        assert!(stderr.contains("replayed"), "{stderr}");
        assert!(!stderr.contains(SECRET_ENROLLMENT_HANDLE));

        let fin_replay_server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::Approved {
                installation_name: None,
                owner: cfg.default_owner.clone(),
            }]);
            cfg.finalize_replies = VecDeque::from([ScriptedFinalizeReply::ProofReplayedError]);
            cfg
        })
        .await?;
        let output = runewarp_cmd(
            tempdir.path(),
            &fin_replay_server,
            &[
                "cloud",
                "enroll",
                "--cloud",
                &format!("{host}:{}", fin_replay_server.port()),
                "--identity-key",
                key_path.to_str().unwrap(),
                "--name",
                "edge-replay-fin",
            ],
        )
        .write_stdin("y\n")
        .assert()
        .failure()
        .get_output()
        .clone();
        let stderr = String::from_utf8(output.stderr)?;
        assert!(stderr.contains("replayed"), "{stderr}");
        assert_eq!(
            fin_replay_server
                .state
                .lock()
                .unwrap()
                .requests
                .iter()
                .filter(|r| r.path == "/v1/enrollments/finalize")
                .count(),
            1,
            "must never retry on proof_replayed"
        );

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enroll_rejects_owner_mismatch_from_error_and_from_mismatched_200_response()
    -> TestResult {
        let host = "cloud.example.test";
        let control_host = "control.example.test";
        let tempdir = tempfile::tempdir()?;
        let key_path = init_key(tempdir.path(), "endpoint.key")?;

        for reply in [
            ScriptedFinalizeReply::OwnerMismatchError,
            ScriptedFinalizeReply::MismatchedOwnerIn200 {
                account_id: "acct_intruder".to_owned(),
                user_id: "usr_intruder".to_owned(),
            },
        ] {
            let server = EnrollmentFixtureServer::start(host, |port| {
                let mut cfg = FixtureConfig::valid_for(host, control_host, port);
                cfg.poll_replies = VecDeque::from([ScriptedPollReply::Approved {
                    installation_name: None,
                    owner: cfg.default_owner.clone(),
                }]);
                cfg.finalize_replies = VecDeque::from([reply]);
                cfg
            })
            .await?;

            let output = runewarp_cmd(
                tempdir.path(),
                &server,
                &[
                    "cloud",
                    "enroll",
                    "--cloud",
                    &format!("{host}:{}", server.port()),
                    "--identity-key",
                    key_path.to_str().unwrap(),
                    "--name",
                    "edge-owner",
                ],
            )
            .write_stdin("y\n")
            .assert()
            .failure()
            .get_output()
            .clone();

            let stderr = String::from_utf8(output.stderr)?;
            assert!(stderr.contains("owner"), "{stderr}");
            assert!(!stderr.contains(SECRET_ENROLLMENT_HANDLE));
            assert_eq!(
                server
                    .state
                    .lock()
                    .unwrap()
                    .requests
                    .iter()
                    .filter(|r| r.path == "/v1/enrollments/finalize")
                    .count(),
                1
            );
        }

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enroll_recovers_from_uncertain_replies_using_original_private_handle_and_fresh_proof()
    -> TestResult {
        let host = "cloud.example.test";
        let control_host = "control.example.test";
        let server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::Approved {
                installation_name: None,
                owner: cfg.default_owner.clone(),
            }]);
            // First finalize commits then drops TCP connection; second returns 503; third returns
            // the committed verified result.
            cfg.finalize_replies = VecDeque::from([
                ScriptedFinalizeReply::UncertainTcpDropAfterCommit,
                ScriptedFinalizeReply::UncertainHttp503,
                ScriptedFinalizeReply::CommitAndReturn,
            ]);
            cfg
        })
        .await?;

        let tempdir = tempfile::tempdir()?;
        let key_path = init_key(tempdir.path(), "endpoint.key")?;

        let output = runewarp_cmd(
            tempdir.path(),
            &server,
            &[
                "cloud",
                "enroll",
                "--cloud",
                &format!("{host}:{}", server.port()),
                "--identity-key",
                key_path.to_str().unwrap(),
                "--name",
                "edge-recover",
                "--json",
            ],
        )
        .write_stdin("y\n")
        .assert()
        .success()
        .get_output()
        .clone();

        let stdout = String::from_utf8(output.stdout)?;
        let parsed: Value = serde_json::from_str(&stdout)?;
        assert_eq!(parsed["installation_id"].as_str(), Some("inst_test_01"));
        assert_eq!(parsed["installation_name"].as_str(), Some("edge-recover"));

        // Verify all 3 finalize attempts sent the exact same original private handle with 3
        // strictly distinct fresh challenges/nonces, all independently verified!
        {
            let st = server.state.lock().unwrap();
            let fin_reqs: Vec<&RecordedRequest> = st
                .requests
                .iter()
                .filter(|r| r.path == "/v1/enrollments/finalize")
                .collect();
            assert_eq!(fin_reqs.len(), 3);
            let mut fin_challenges = std::collections::HashSet::new();
            let mut fin_nonces = std::collections::HashSet::new();
            for req in &fin_reqs {
                assert_eq!(req.method, "POST");
                assert_eq!(req.proof_purpose.as_deref(), Some("enrollment.finalize"));
                assert!(req.proof_key_id.is_some());
                assert!(req.proof_body_sha256.is_some());
                assert!(
                    fin_challenges.insert(req.proof_challenge_id.clone().unwrap()),
                    "each retry must use a fresh challenge_id"
                );
                assert!(
                    fin_nonces.insert(req.proof_nonce.clone().unwrap()),
                    "each retry must use a fresh nonce"
                );
                let body_json: Value = serde_json::from_str(&req.body)?;
                assert_eq!(
                    body_json["enrollment_handle"].as_str(),
                    Some(SECRET_ENROLLMENT_HANDLE),
                    "each retry must reuse the original private handle"
                );
            }
            assert_eq!(st.verified_consent_count, 3);
        }

        // Exhausted uncertain replies must exit non-zero and never claim success.
        let exhaust_server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::Approved {
                installation_name: None,
                owner: cfg.default_owner.clone(),
            }]);
            cfg.finalize_replies = VecDeque::from([
                ScriptedFinalizeReply::UncertainHttp503,
                ScriptedFinalizeReply::UncertainHttp503,
                ScriptedFinalizeReply::UncertainHttp503,
                ScriptedFinalizeReply::UncertainHttp503,
            ]);
            cfg
        })
        .await?;
        let output = runewarp_cmd(
            tempdir.path(),
            &exhaust_server,
            &[
                "cloud",
                "enroll",
                "--cloud",
                &format!("{host}:{}", exhaust_server.port()),
                "--identity-key",
                key_path.to_str().unwrap(),
                "--name",
                "edge-exhaust",
            ],
        )
        .write_stdin("y\n")
        .assert()
        .failure()
        .get_output()
        .clone();
        let stderr = String::from_utf8(output.stderr)?;
        assert!(stderr.contains("uncertain reply"), "{stderr}");

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enroll_refuses_missing_and_non_p256_keys_without_creating_or_rotating() -> TestResult {
        let host = "cloud.example.test";
        let control_host = "control.example.test";
        let server = EnrollmentFixtureServer::start(host, |port| {
            FixtureConfig::valid_for(host, control_host, port)
        })
        .await?;
        let tempdir = tempfile::tempdir()?;

        let missing_key = tempdir.path().join("missing.key");
        runewarp_cmd(
            tempdir.path(),
            &server,
            &[
                "cloud",
                "enroll",
                "--cloud",
                &format!("{host}:{}", server.port()),
                "--identity-key",
                missing_key.to_str().unwrap(),
                "--name",
                "edge-missing",
            ],
        )
        .assert()
        .failure();
        assert!(!missing_key.exists(), "enroll must never auto-create a key");

        let ed25519_key = tempdir.path().join("ed25519.key");
        let ed_pem = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)?.serialize_pem();
        std::fs::write(&ed25519_key, &ed_pem)?;
        runewarp_cmd(
            tempdir.path(),
            &server,
            &[
                "cloud",
                "enroll",
                "--cloud",
                &format!("{host}:{}", server.port()),
                "--identity-key",
                ed25519_key.to_str().unwrap(),
                "--name",
                "edge-ed25519",
            ],
        )
        .assert()
        .failure();
        assert_eq!(std::fs::read_to_string(&ed25519_key)?, ed_pem);
        assert!(
            server.state.lock().unwrap().requests.is_empty(),
            "invalid/missing key must fail before any network request"
        );

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn login_with_enroll_completes_both_and_preserves_login_when_enrollment_fails()
    -> TestResult {
        let host = "cloud.example.test";
        let control_host = "control.example.test";

        // Case 1: Login succeeds, enrollment is denied -> exits non-zero, login session preserved!
        let deny_server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::Denied]);
            cfg
        })
        .await?;
        let tempdir = tempfile::tempdir()?;
        let key_path = init_key(tempdir.path(), "endpoint.key")?;
        let cloud_arg = format!("{host}:{}", deny_server.port());

        let output = runewarp_cmd(
            tempdir.path(),
            &deny_server,
            &[
                "cloud",
                "login",
                "--cloud",
                &cloud_arg,
                "--enroll",
                "--identity-key",
                key_path.to_str().unwrap(),
                "--name",
                "laptop-01",
            ],
        )
        .assert()
        .failure()
        .get_output()
        .clone();
        let stderr = String::from_utf8(output.stderr)?;
        assert!(stderr.contains("login session preserved"), "{stderr}");
        assert!(stderr.contains("denied"), "{stderr}");
        assert!(!stderr.contains(SECRET_ACCESS_TOKEN));
        assert!(!stderr.contains(SECRET_ENROLLMENT_HANDLE));

        // Verify login session is genuinely intact and usable via `runewarp cloud status --json`.
        let status_out = runewarp_cmd(
            tempdir.path(),
            &deny_server,
            &["cloud", "status", "--cloud", &cloud_arg, "--json"],
        )
        .assert()
        .success()
        .get_output()
        .clone();
        let status_json: Value = serde_json::from_slice(&status_out.stdout)?;
        assert_eq!(status_json["status"].as_str(), Some("signed_in"));
        assert_eq!(status_json["account"]["id"].as_str(), Some("acct_test_01"));

        // Case 2: Both login and enrollment succeed.
        let ok_server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::Approved {
                installation_name: None,
                owner: cfg.default_owner.clone(),
            }]);
            cfg
        })
        .await?;
        let tempdir2 = tempfile::tempdir()?;
        let key_path2 = init_key(tempdir2.path(), "endpoint.key")?;
        let cloud_arg2 = format!("{host}:{}", ok_server.port());

        let ok_out = runewarp_cmd(
            tempdir2.path(),
            &ok_server,
            &[
                "cloud",
                "login",
                "--cloud",
                &cloud_arg2,
                "--enroll",
                "--identity-key",
                key_path2.to_str().unwrap(),
                "--name",
                "laptop-02",
            ],
        )
        .write_stdin("y\n")
        .assert()
        .success()
        .get_output()
        .clone();
        let ok_stdout = String::from_utf8(ok_out.stdout)?;
        assert!(ok_stdout.contains("Signed in to"), "{ok_stdout}");
        assert!(ok_stdout.contains("Enrollment verified:"), "{ok_stdout}");
        assert!(ok_stdout.contains("inst_test_01"), "{ok_stdout}");
        assert!(!ok_stdout.contains(SECRET_ACCESS_TOKEN));
        assert!(!ok_stdout.contains(SECRET_ENROLLMENT_HANDLE));

        // Enrollment requests sent ZERO bearer auth even during `login --enroll`.
        let st = ok_server.state.lock().unwrap();
        for req in st
            .requests
            .iter()
            .filter(|r| r.path.starts_with("/v1/enrollments"))
        {
            assert!(
                req.authorization.is_none(),
                "enrollment step must never send human bearer token: {req:?}"
            );
        }

        Ok(())
    }

    #[test]
    fn static_and_independent_control_config_resolution_remain_unchanged_with_cloud_env()
    -> TestResult {
        let tempdir = tempfile::tempdir()?;
        let key_path = init_key(tempdir.path(), "endpoint.key")?;

        // Static config stays static even with RUNEWARP_CLOUD exported.
        let static_cfg = tempdir.path().join("static.toml");
        std::fs::write(
            &static_cfg,
            format!(
                "identity-key = \"{}\"\nrelays = [\"relay.static.example\"]\n",
                key_path.display()
            ),
        )?;
        let resolved_static = runewarp::resolve_selected_endpoint_config(
            runewarp::SelectedEndpointConfig::Explicit(static_cfg),
            &runewarp::EndpointRuntimeArgs::default()
                .env("RUNEWARP_CLOUD", "cloud.example.test:8443"),
            &runewarp::EndpointConfigResolutionDefaults {
                identity_key: key_path.clone(),
            },
        )?;
        assert!(resolved_static.control.is_none());
        assert_eq!(resolved_static.relay_addresses.len(), 1);
        assert!(resolved_static.overrides.unknown_environment.is_empty());

        // Independent Control config stays pinned to its explicit Control address.
        let control_cfg = tempdir.path().join("control.toml");
        std::fs::write(
            &control_cfg,
            format!(
                "identity-key = \"{}\"\ncontrol = \"control.selfhosted.example:8443\"\n",
                key_path.display()
            ),
        )?;
        let resolved_control = runewarp::resolve_selected_endpoint_config(
            runewarp::SelectedEndpointConfig::Explicit(control_cfg),
            &runewarp::EndpointRuntimeArgs::default()
                .env("RUNEWARP_CLOUD", "cloud.example.test:8443"),
            &runewarp::EndpointConfigResolutionDefaults {
                identity_key: key_path,
            },
        )?;
        assert_eq!(
            resolved_control
                .control
                .as_ref()
                .map(|c| c.address.to_string()),
            Some("control.selfhosted.example:8443".to_owned())
        );
        assert!(resolved_control.overrides.unknown_environment.is_empty());

        Ok(())
    }
}
