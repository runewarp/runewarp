//! Integration tests for `runewarp cloud gateway {create,list,show,rename}` driving the real CLI
//! binary against a local TLS 1.3 X25519MLKEM768 HTTPS simulated management API server.

#[cfg(all(debug_assertions, unix))]
mod cli_gateway_fixture_tests {
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    use assert_cmd::Command;
    use bytes::Bytes;
    use http::{Request, Response, StatusCode, header};
    use http_body_util::{BodyExt as _, Full};
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use runewarp::IdentityKey;
    use runewarp::cloud::{
        AccessToken, HEADER_IDEMPOTENCY_KEY, InstallationBinding, InstallationStore,
        ManagementOrigin, SESSION_SCHEMA_VERSION, SessionStore, StoredSession,
    };
    use rustls::crypto::CryptoProvider;
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use serde_json::{Value, json};
    use tempfile::TempDir;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

    const SECRET_ACCESS_TOKEN: &str = "rw_secret_gateway_mgmt_tok_4455667788";
    const KEY_REMOTE: &str = "rw1faak775mpuxjhy0f9j99ma4yfcqjx3t83x4ummcpydzk0zdtehhsxsqd7a";
    const KEY_OTHER: &str = "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md";

    fn hybrid_provider() -> CryptoProvider {
        CryptoProvider {
            kx_groups: vec![kx_group::X25519MLKEM768],
            ..default_provider()
        }
    }

    #[derive(Clone, Debug)]
    struct RecordedRequest {
        method: String,
        path: String,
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
    }

    impl FixtureEndpoint {
        fn to_json(&self) -> Value {
            json!({
                "id": self.id,
                "name": self.name,
                "version": self.version,
                "endpoint_identity": self.endpoint_identity,
                "lifecycle": self.lifecycle,
                "connection": { "state": "connected" },
                "last_known_inventory": {
                    "services": ["web"],
                    "freshness": "fresh"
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
    struct FixtureGateway {
        id: String,
        name: String,
        version: u64,
        state: String,
        public_address: Option<String>,
        allocation_id: Option<String>,
        target_endpoint: FixtureEndpoint,
        published_services: Vec<String>,
        status_detail: Option<String>,
        created_at: Option<String>,
        updated_at: Option<String>,
        suspended_at: Option<String>,
    }

    impl FixtureGateway {
        fn to_json(&self) -> Value {
            let mut obj = json!({
                "id": self.id,
                "name": self.name,
                "version": self.version,
                "state": self.state,
                "target_endpoint": self.target_endpoint.to_ref_json(),
                "published_services": self.published_services,
            });
            if let Some(ref addr) = self.public_address {
                obj["public_address"] = json!(addr);
            }
            if let Some(ref alloc) = self.allocation_id {
                obj["allocation_id"] = json!(alloc);
            }
            if let Some(ref detail) = self.status_detail {
                obj["status_detail"] = json!(detail);
            }
            if let Some(ref ts) = self.created_at {
                obj["created_at"] = json!(ts);
            }
            if let Some(ref ts) = self.updated_at {
                obj["updated_at"] = json!(ts);
            }
            if let Some(ref ts) = self.suspended_at {
                obj["suspended_at"] = json!(ts);
            }
            obj
        }
    }

    #[derive(Clone)]
    enum OverrideMode {
        Normal,
        ExpiredProof,
        AccessDeniedWithSecret,
        ReflectedSecretIn200,
        Redirect302,
        CreateReturnsPublishedService,
    }

    struct FixtureState {
        expected_token: String,
        endpoints: HashMap<String, FixtureEndpoint>,
        gateways: HashMap<String, FixtureGateway>,
        gateway_order: Vec<String>,
        /// Maps `request_id` -> `(endpoint_id, optional_name, gateway_id)` for idempotent replay.
        create_requests: HashMap<String, (String, Option<String>, String)>,
        next_gw_seq: u64,
        /// Number of `POST /v1/gateways` calls to fail with 503 before succeeding.
        fail_create_with_503: usize,
        /// When true, the first create for a request_id allocates and lands in `provisioning_failed`;
        /// retrying with the same request_id reuses that allocation and transitions it to `active`.
        fail_first_provisioning: bool,
        override_mode: OverrideMode,
        requests: Vec<RecordedRequest>,
    }

    impl FixtureState {
        fn new() -> Self {
            let mut endpoints = HashMap::new();
            endpoints.insert(
                "inst_remote".to_owned(),
                FixtureEndpoint {
                    id: "inst_remote".to_owned(),
                    name: "home-server".to_owned(),
                    version: 3,
                    endpoint_identity: KEY_REMOTE.to_owned(),
                    lifecycle: "active".to_owned(),
                },
            );
            endpoints.insert(
                "inst_other".to_owned(),
                FixtureEndpoint {
                    id: "inst_other".to_owned(),
                    name: "office-box".to_owned(),
                    version: 1,
                    endpoint_identity: KEY_OTHER.to_owned(),
                    lifecycle: "active".to_owned(),
                },
            );
            endpoints.insert(
                "inst_retired".to_owned(),
                FixtureEndpoint {
                    id: "inst_retired".to_owned(),
                    name: "old-box".to_owned(),
                    version: 4,
                    endpoint_identity: KEY_OTHER.to_owned(),
                    lifecycle: "retired".to_owned(),
                },
            );
            Self {
                expected_token: SECRET_ACCESS_TOKEN.to_owned(),
                endpoints,
                gateways: HashMap::new(),
                gateway_order: Vec::new(),
                create_requests: HashMap::new(),
                next_gw_seq: 1,
                fail_create_with_503: 0,
                fail_first_provisioning: false,
                override_mode: OverrideMode::Normal,
                requests: Vec::new(),
            }
        }

        fn insert_gateway(&mut self, gw: FixtureGateway) {
            if !self.gateway_order.contains(&gw.id) {
                self.gateway_order.push(gw.id.clone());
            }
            self.gateways.insert(gw.id.clone(), gw);
        }
    }

    struct TestGatewayServer {
        addr: SocketAddr,
        ca_path: PathBuf,
        state: Arc<Mutex<FixtureState>>,
        _tempdir: TempDir,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for TestGatewayServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl TestGatewayServer {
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
            idempotency_key: idempotency_key.clone(),
            body: body_text.clone(),
        });

        if let OverrideMode::Redirect302 = guard.override_mode {
            return Ok(Response::builder()
                .status(StatusCode::FOUND)
                .header(header::LOCATION, "https://evil.example.test/v1/gateways")
                .body(Full::new(Bytes::new()))
                .unwrap());
        }

        let expected_auth = format!("Bearer {}", guard.expected_token);
        if authorization.as_deref() != Some(expected_auth.as_str()) {
            return Ok(json_response(
                StatusCode::UNAUTHORIZED,
                json!({ "error": "invalid_token" }),
            ));
        }

        match guard.override_mode {
            OverrideMode::ExpiredProof => {
                return Ok(json_response(
                    StatusCode::FORBIDDEN,
                    json!({ "error": "expired_proof" }),
                ));
            }
            OverrideMode::AccessDeniedWithSecret => {
                return Ok(json_response(
                    StatusCode::FORBIDDEN,
                    json!({ "error": "access_denied", "detail": guard.expected_token }),
                ));
            }
            OverrideMode::ReflectedSecretIn200 => {
                let ep = guard.endpoints.get("inst_remote").unwrap().to_ref_json();
                return Ok(json_response(
                    StatusCode::OK,
                    json!({
                        "gateways": [{
                            "id": "gw_01",
                            "name": "public-edge",
                            "version": 1,
                            "state": "active",
                            "public_address": format!("gw-{}.ingress.example.test", guard.expected_token),
                            "target_endpoint": ep,
                            "published_services": [],
                        }]
                    }),
                ));
            }
            OverrideMode::Redirect302
            | OverrideMode::CreateReturnsPublishedService
            | OverrideMode::Normal => {}
        }

        // Endpoint inspection used by `gateway create`.
        if method == "GET"
            && let Some(ep_id) = path.strip_prefix("/v1/endpoints/")
        {
            return Ok(match guard.endpoints.get(ep_id) {
                Some(ep) => json_response(StatusCode::OK, json!({ "endpoint": ep.to_json() })),
                None => json_response(StatusCode::NOT_FOUND, json!({ "error": "not_found" })),
            });
        }

        // List gateways.
        if method == "GET" && path == "/v1/gateways" {
            let list: Vec<Value> = guard
                .gateway_order
                .iter()
                .filter_map(|id| guard.gateways.get(id))
                .map(FixtureGateway::to_json)
                .collect();
            return Ok(json_response(StatusCode::OK, json!({ "gateways": list })));
        }

        // Create gateway (idempotent by request_id).
        if method == "POST" && path == "/v1/gateways" {
            let parsed: Value = match serde_json::from_str(&body_text) {
                Ok(v) => v,
                Err(_) => {
                    return Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": "invalid_json" }),
                    ));
                }
            };
            let req_id = parsed["request_id"]
                .as_str()
                .or(idempotency_key.as_deref())
                .unwrap_or("")
                .to_owned();
            let ep_id = parsed["endpoint_id"].as_str().unwrap_or("").to_owned();
            let req_name = parsed["name"].as_str().map(str::to_owned);

            // Simulate server-side allocation on first attempt even when reply is lost (503).
            if let Some((orig_ep, orig_name, existing_gw_id)) =
                guard.create_requests.get(&req_id).cloned()
            {
                if orig_ep != ep_id || orig_name != req_name {
                    return Ok(json_response(
                        StatusCode::CONFLICT,
                        json!({ "error": "request_id_conflict" }),
                    ));
                }
                if guard.fail_create_with_503 > 0 {
                    guard.fail_create_with_503 -= 1;
                    return Ok(json_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        json!({ "error": "temporarily_unavailable" }),
                    ));
                }
                if let Some(gw) = guard.gateways.get_mut(&existing_gw_id) {
                    if gw.state == "provisioning_failed" {
                        gw.state = "active".to_owned();
                        gw.version += 1;
                        gw.status_detail = None;
                        gw.updated_at = Some("2026-12-28T10:05:00Z".to_owned());
                    }
                    let gw_json = gw.to_json();
                    return Ok(json_response(
                        StatusCode::OK,
                        json!({
                            "request_id": req_id,
                            "outcome": "reused",
                            "gateway": gw_json,
                        }),
                    ));
                }
            }

            let Some(ep) = guard.endpoints.get(&ep_id).cloned() else {
                return Ok(json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "not_found" }),
                ));
            };
            if ep.lifecycle == "retired" {
                return Ok(json_response(
                    StatusCode::CONFLICT,
                    json!({ "error": "endpoint_retired" }),
                ));
            }

            let seq = guard.next_gw_seq;
            guard.next_gw_seq += 1;
            let gw_id = format!("gw_{seq:02}");
            let alloc_id = format!("alloc_{seq:02}");
            let public_address = format!("gw-{seq:02}.ingress.example.test");
            let name = req_name
                .clone()
                .unwrap_or_else(|| format!("gateway-{seq:02}"));

            let (state_str, detail) = if guard.fail_first_provisioning {
                guard.fail_first_provisioning = false;
                (
                    "provisioning_failed".to_owned(),
                    Some("edge capacity temporarily unavailable".to_owned()),
                )
            } else {
                ("active".to_owned(), None)
            };

            let published_services = if matches!(
                guard.override_mode,
                OverrideMode::CreateReturnsPublishedService
            ) {
                vec!["unexpected-web".to_owned()]
            } else {
                Vec::new()
            };

            let gw = FixtureGateway {
                id: gw_id.clone(),
                name,
                version: 1,
                state: state_str,
                public_address: Some(public_address),
                allocation_id: Some(alloc_id),
                target_endpoint: ep,
                published_services,
                status_detail: detail,
                created_at: Some("2026-12-28T10:00:00Z".to_owned()),
                updated_at: None,
                suspended_at: None,
            };
            guard.insert_gateway(gw.clone());
            guard
                .create_requests
                .insert(req_id.clone(), (ep_id, req_name, gw_id));

            if guard.fail_create_with_503 > 0 {
                guard.fail_create_with_503 -= 1;
                return Ok(json_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({ "error": "temporarily_unavailable" }),
                ));
            }

            return Ok(json_response(
                StatusCode::CREATED,
                json!({
                    "request_id": req_id,
                    "outcome": "created",
                    "gateway": gw.to_json(),
                }),
            ));
        }

        // Single gateway GET / PATCH.
        if let Some(gw_id) = path.strip_prefix("/v1/gateways/") {
            if method == "GET" {
                return Ok(match guard.gateways.get(gw_id) {
                    Some(gw) => json_response(StatusCode::OK, json!({ "gateway": gw.to_json() })),
                    None => json_response(StatusCode::NOT_FOUND, json!({ "error": "not_found" })),
                });
            }
            if method == "PATCH" {
                let parsed: Value = match serde_json::from_str(&body_text) {
                    Ok(v) => v,
                    Err(_) => {
                        return Ok(json_response(
                            StatusCode::BAD_REQUEST,
                            json!({ "error": "invalid_json" }),
                        ));
                    }
                };
                let Some(new_name) = parsed["name"].as_str() else {
                    return Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": "missing_name" }),
                    ));
                };
                let Some(expected_version) = parsed["expected_version"].as_u64() else {
                    return Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": "missing_expected_version" }),
                    ));
                };
                let Some(gw) = guard.gateways.get_mut(gw_id) else {
                    return Ok(json_response(
                        StatusCode::NOT_FOUND,
                        json!({ "error": "not_found" }),
                    ));
                };
                if gw.version != expected_version {
                    return Ok(json_response(
                        StatusCode::CONFLICT,
                        json!({ "error": "version_conflict" }),
                    ));
                }
                gw.name = new_name.to_owned();
                gw.version += 1;
                gw.updated_at = Some("2026-12-28T10:10:00Z".to_owned());
                let gw_json = gw.to_json();
                return Ok(json_response(StatusCode::OK, json!({ "gateway": gw_json })));
            }
        }

        Ok(json_response(
            StatusCode::NOT_FOUND,
            json!({ "error": "not_found" }),
        ))
    }

    fn seed_session(state_home: &Path, origin: &ManagementOrigin, token: &str) -> TestResult {
        let store = SessionStore::new(state_home.join("runewarp").join("management"));
        let session = StoredSession {
            version: SESSION_SCHEMA_VERSION,
            origin: origin.authority(),
            issuer: origin.https_origin(),
            control: origin.expected_control_address().clone(),
            access_token: AccessToken::new(token.to_owned())?,
            scope: Some("management:read management:write".to_owned()),
            session_id: Some("sess_gw_01".to_owned()),
            user_id: Some("usr_01".to_owned()),
            account_id: Some("acct_01".to_owned()),
            created_at: Some("2026-12-28T09:00:00Z".to_owned()),
        };
        store.save(origin, &session)?;
        Ok(())
    }

    fn runewarp_cmd(
        state_home: &Path,
        config_home: &Path,
        data_home: &Path,
        server: &TestGatewayServer,
        origin_arg: &str,
    ) -> Command {
        let mut cmd = Command::cargo_bin("runewarp").unwrap();
        cmd.env_clear();
        cmd.env("HOME", state_home);
        cmd.env("XDG_STATE_HOME", state_home);
        cmd.env("XDG_CONFIG_HOME", config_home);
        cmd.env("XDG_DATA_HOME", data_home);
        cmd.env("RUNEWARP_TEST_CLOUD_CA_FILE", &server.ca_path);
        cmd.env("RUNEWARP_TEST_CLOUD_CONNECT_ADDR", server.addr.to_string());
        cmd.env("RUNEWARP_TEST_CLOUD_POLL_SCALE_MS", "5");
        cmd.args(["cloud", "--cloud", origin_arg]);
        cmd
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn no_target_guidance_and_help_examples() -> TestResult {
        let state_home = tempfile::tempdir()?;
        let config_home = tempfile::tempdir()?;
        let data_home = tempfile::tempdir()?;
        let host = "cloud.gw-empty.test";
        let server = TestGatewayServer::start(host, FixtureState::new()).await?;
        let origin_arg = format!("{host}:{}", server.addr.port());
        let origin = ManagementOrigin::parse(&origin_arg)?;
        seed_session(state_home.path(), &origin, SECRET_ACCESS_TOKEN)?;

        // Help includes examples.
        let help_out = Command::cargo_bin("runewarp")?
            .args(["cloud", "gateway", "--help"])
            .output()?;
        assert!(help_out.status.success());
        let help_str = String::from_utf8(help_out.stdout)?;
        assert!(help_str.contains("runewarp cloud gateway create --endpoint"));
        assert!(help_str.contains("runewarp cloud gateway rename"));

        // Empty list suggests explicit creation and stops cleanly.
        let list_out = runewarp_cmd(
            state_home.path(),
            config_home.path(),
            data_home.path(),
            &server,
            &origin_arg,
        )
        .args(["gateway", "list"])
        .output()?;
        assert!(list_out.status.success());
        let stdout = String::from_utf8(list_out.stdout)?;
        assert!(stdout.contains("No Gateway targets exist"));
        assert!(stdout.contains("runewarp cloud gateway create"));
        assert!(stdout.contains("--endpoint <ENDPOINT_ID>"));
        assert!(!stdout.contains(SECRET_ACCESS_TOKEN));

        // Empty list --json emits one valid secret-free JSON object on stdout.
        let list_json_out = runewarp_cmd(
            state_home.path(),
            config_home.path(),
            data_home.path(),
            &server,
            &origin_arg,
        )
        .args(["gateway", "list", "--json"])
        .output()?;
        assert!(list_json_out.status.success());
        assert!(list_json_out.stderr.is_empty());
        let parsed: Value = serde_json::from_slice(&list_json_out.stdout)?;
        assert_eq!(parsed["origin"], origin_arg);
        assert_eq!(parsed["gateways"], json!([]));

        // Missing target on `show` suggests explicit creation on stderr and leaves stdout empty.
        let show_missing = runewarp_cmd(
            state_home.path(),
            config_home.path(),
            data_home.path(),
            &server,
            &origin_arg,
        )
        .args(["gateway", "show", "gw_missing", "--json"])
        .output()?;
        assert!(!show_missing.status.success());
        assert!(show_missing.stdout.is_empty());
        let stderr = String::from_utf8(show_missing.stderr)?;
        assert!(stderr.contains("Gateway target not found"));
        assert!(stderr.contains("runewarp cloud gateway create"));
        assert!(!stderr.contains(SECRET_ACCESS_TOKEN));

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn create_requires_explicit_endpoint_never_infers_local_machine_and_publishes_no_service()
    -> TestResult {
        let state_home = tempfile::tempdir()?;
        let config_home = tempfile::tempdir()?;
        let data_home = tempfile::tempdir()?;
        let host = "cloud.gw-explicit.test";
        let server = TestGatewayServer::start(host, FixtureState::new()).await?;
        let origin_arg = format!("{host}:{}", server.addr.port());
        let origin = ManagementOrigin::parse(&origin_arg)?;
        seed_session(state_home.path(), &origin, SECRET_ACCESS_TOKEN)?;

        // Seed a decoy local Endpoint identity key, installation binding, and config.toml
        // to prove `gateway create` never infers or modifies local machine state.
        let decoy_key_dir = data_home.path().join("runewarp");
        std::fs::create_dir_all(&decoy_key_dir)?;
        let decoy_key_path = decoy_key_dir.join("identity.key");
        let decoy_key = IdentityKey::generate()?;
        std::fs::write(&decoy_key_path, decoy_key.to_pem())?;
        let decoy_key_bytes = std::fs::read(&decoy_key_path)?;

        let decoy_config_dir = config_home.path().join("runewarp");
        std::fs::create_dir_all(&decoy_config_dir)?;
        let decoy_config_path = decoy_config_dir.join("config.toml");
        let original_config = "# local config\n[peers]\nhome = \"rw1faak775mpuxjhy0f9j99ma4yfcqjx3t83x4ummcpydzk0zdtehhsxsqd7a\"\n";
        std::fs::write(&decoy_config_path, original_config)?;

        let inst_store =
            InstallationStore::new(state_home.path().join("runewarp").join("installation"));
        let decoy_binding = InstallationBinding {
            version: runewarp::cloud::INSTALLATION_SCHEMA_VERSION,
            origin: origin.authority(),
            issuer: origin.https_origin(),
            control: origin.expected_control_address().clone(),
            installation_id: "inst_local_decoy".to_owned(),
            endpoint_identity: decoy_key.endpoint_identity(),
        };
        inst_store.save_if_unchanged(None, &decoy_binding)?;

        // Omitting --endpoint fails before any network request.
        let missing_ep = runewarp_cmd(
            state_home.path(),
            config_home.path(),
            data_home.path(),
            &server,
            &origin_arg,
        )
        .args(["gateway", "create", "--name", "public-edge"])
        .output()?;
        assert!(!missing_ep.status.success());
        assert!(server.state.lock().unwrap().requests.is_empty());

        // Creating with explicit --endpoint targets `inst_remote` and shows full rw1... identity.
        let create_out = runewarp_cmd(
            state_home.path(),
            config_home.path(),
            data_home.path(),
            &server,
            &origin_arg,
        )
        .args([
            "gateway",
            "create",
            "--endpoint",
            "inst_remote",
            "--name",
            "public-edge",
        ])
        .output()?;
        assert!(
            create_out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&create_out.stderr)
        );
        let stdout = String::from_utf8(create_out.stdout)?;
        assert!(stdout.contains("Created Gateway gw_01"));
        assert!(stdout.contains("home-server (ID: inst_remote, version: 3)"));
        assert!(stdout.contains(KEY_REMOTE));
        assert!(stdout.contains("Published Services:     none"));
        assert!(stdout.contains("Creating a Gateway publishes no Service"));
        assert!(!stdout.contains("inst_local_decoy"));
        assert!(!stdout.contains(&decoy_key.endpoint_identity().to_string()));
        assert!(!stdout.contains(SECRET_ACCESS_TOKEN));

        // Local files must remain completely untouched.
        assert_eq!(std::fs::read(&decoy_key_path)?, decoy_key_bytes);
        assert_eq!(
            std::fs::read_to_string(&decoy_config_path)?,
            original_config
        );

        // If a server unexpectedly reports a published Service on create, CLI fails closed.
        server.state.lock().unwrap().override_mode = OverrideMode::CreateReturnsPublishedService;
        let bad_create = runewarp_cmd(
            state_home.path(),
            config_home.path(),
            data_home.path(),
            &server,
            &origin_arg,
        )
        .args(["gateway", "create", "--endpoint", "inst_other"])
        .output()?;
        assert!(!bad_create.status.success());
        assert!(bad_create.stdout.is_empty());
        let bad_stderr = String::from_utf8(bad_create.stderr)?;
        assert!(
            bad_stderr.contains("uncertain reply") && bad_stderr.contains("--request-id"),
            "unexpected stderr: {bad_stderr}"
        );

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn failed_provisioning_retains_allocation_and_retry_reuses_it() -> TestResult {
        let state_home = tempfile::tempdir()?;
        let config_home = tempfile::tempdir()?;
        let data_home = tempfile::tempdir()?;
        let host = "cloud.gw-provfail.test";
        let mut fixture = FixtureState::new();
        fixture.fail_first_provisioning = true;
        let server = TestGatewayServer::start(host, fixture).await?;
        let origin_arg = format!("{host}:{}", server.addr.port());
        let origin = ManagementOrigin::parse(&origin_arg)?;
        seed_session(state_home.path(), &origin, SECRET_ACCESS_TOKEN)?;

        let req_id = "req-prov-retry-001";
        let first = runewarp_cmd(
            state_home.path(),
            config_home.path(),
            data_home.path(),
            &server,
            &origin_arg,
        )
        .args([
            "gateway",
            "create",
            "--endpoint",
            "inst_remote",
            "--name",
            "public-edge",
            "--request-id",
            req_id,
        ])
        .output()?;
        assert!(
            first.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&first.stderr)
        );
        let first_stdout = String::from_utf8(first.stdout)?;
        assert!(first_stdout.contains("failed provisioning (allocation retained for retry)"));
        assert!(first_stdout.contains("alloc_01"));
        assert!(first_stdout.contains("gw-01.ingress.example.test"));
        assert!(first_stdout.contains(&format!("--request-id {req_id}")));

        // Inspecting via `show --json` reports `provisioning_failed` with retained allocation.
        let show_json = runewarp_cmd(
            state_home.path(),
            config_home.path(),
            data_home.path(),
            &server,
            &origin_arg,
        )
        .args(["gateway", "show", "gw_01", "--json"])
        .output()?;
        assert!(show_json.status.success());
        let shown: Value = serde_json::from_slice(&show_json.stdout)?;
        assert_eq!(shown["gateway"]["state"], "provisioning_failed");
        assert_eq!(shown["gateway"]["allocation_id"], "alloc_01");
        assert_eq!(
            shown["gateway"]["public_address"],
            "gw-01.ingress.example.test"
        );
        assert_eq!(shown["gateway"]["published_services"], json!([]));

        // Retrying with the same request ID reuses the existing allocation and becomes active.
        let retry = runewarp_cmd(
            state_home.path(),
            config_home.path(),
            data_home.path(),
            &server,
            &origin_arg,
        )
        .args([
            "gateway",
            "create",
            "--endpoint",
            "inst_remote",
            "--name",
            "public-edge",
            "--request-id",
            req_id,
            "--json",
        ])
        .output()?;
        assert!(
            retry.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&retry.stderr)
        );
        assert!(retry.stderr.is_empty());
        let retried: Value = serde_json::from_slice(&retry.stdout)?;
        assert_eq!(retried["outcome"], "reused");
        assert_eq!(retried["request_id"], req_id);
        assert_eq!(retried["published_services_count"], 0);
        assert_eq!(retried["gateway"]["id"], "gw_01");
        assert_eq!(retried["gateway"]["allocation_id"], "alloc_01");
        assert_eq!(
            retried["gateway"]["public_address"],
            "gw-01.ingress.example.test"
        );
        assert_eq!(retried["gateway"]["state"], "active");
        assert_eq!(server.state.lock().unwrap().gateways.len(), 1);

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lost_reply_recovery_preserves_request_id_and_rejects_conflicting_replay() -> TestResult
    {
        let state_home = tempfile::tempdir()?;
        let config_home = tempfile::tempdir()?;
        let data_home = tempfile::tempdir()?;
        let host = "cloud.gw-uncertain.test";
        let mut fixture = FixtureState::new();
        // Fail first 2 POST /v1/gateways with 503; 3rd attempt recovers automatically.
        fixture.fail_create_with_503 = 2;
        let server = TestGatewayServer::start(host, fixture).await?;
        let origin_arg = format!("{host}:{}", server.addr.port());
        let origin = ManagementOrigin::parse(&origin_arg)?;
        seed_session(state_home.path(), &origin, SECRET_ACCESS_TOKEN)?;

        let recovered = runewarp_cmd(
            state_home.path(),
            config_home.path(),
            data_home.path(),
            &server,
            &origin_arg,
        )
        .args([
            "gateway",
            "create",
            "--endpoint",
            "inst_remote",
            "--name",
            "edge-recovered",
            "--json",
        ])
        .output()?;
        assert!(
            recovered.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&recovered.stderr)
        );
        let parsed: Value = serde_json::from_slice(&recovered.stdout)?;
        assert_eq!(parsed["outcome"], "reused");
        assert_eq!(parsed["gateway"]["id"], "gw_01");
        let used_req_id = parsed["request_id"].as_str().unwrap().to_owned();

        // All 3 POST /v1/gateways attempts carried the exact same Idempotency-Key and created only 1 Gateway.
        {
            let guard = server.state.lock().unwrap();
            let post_reqs: Vec<_> = guard
                .requests
                .iter()
                .filter(|r| r.method == "POST" && r.path == "/v1/gateways")
                .collect();
            assert_eq!(post_reqs.len(), 3);
            for req in post_reqs {
                assert_eq!(req.idempotency_key.as_deref(), Some(used_req_id.as_str()));
                let body_json: Value = serde_json::from_str(&req.body)?;
                assert_eq!(body_json["request_id"], used_req_id);
            }
            assert_eq!(guard.gateways.len(), 1);
        }

        // Reusing that request ID with different parameters fails with RequestIdConflict.
        let conflict = runewarp_cmd(
            state_home.path(),
            config_home.path(),
            data_home.path(),
            &server,
            &origin_arg,
        )
        .args([
            "gateway",
            "create",
            "--endpoint",
            "inst_other",
            "--name",
            "different",
            "--request-id",
            &used_req_id,
        ])
        .output()?;
        assert!(!conflict.status.success());
        assert!(conflict.stdout.is_empty());
        let conflict_stderr = String::from_utf8(conflict.stderr)?;
        assert!(conflict_stderr.contains("request ID was already used"));

        // Exhausting all retries prints `--request-id` for manual recovery on stderr and keeps stdout empty.
        server.state.lock().unwrap().fail_create_with_503 = 10;
        let manual_req_id = "req-manual-recover-002";
        let exhausted = runewarp_cmd(
            state_home.path(),
            config_home.path(),
            data_home.path(),
            &server,
            &origin_arg,
        )
        .args([
            "gateway",
            "create",
            "--endpoint",
            "inst_other",
            "--name",
            "edge-exhausted",
            "--request-id",
            manual_req_id,
            "--json",
        ])
        .output()?;
        assert!(!exhausted.status.success());
        assert!(exhausted.stdout.is_empty());
        let exhausted_stderr = String::from_utf8(exhausted.stderr)?;
        assert!(exhausted_stderr.contains(&format!("--request-id {manual_req_id}")));
        assert!(!exhausted_stderr.contains(SECRET_ACCESS_TOKEN));

        // Server recovers; manual retry with the printed request ID reuses the existing allocation.
        server.state.lock().unwrap().fail_create_with_503 = 0;
        let manual_retry = runewarp_cmd(
            state_home.path(),
            config_home.path(),
            data_home.path(),
            &server,
            &origin_arg,
        )
        .args([
            "gateway",
            "create",
            "--endpoint",
            "inst_other",
            "--name",
            "edge-exhausted",
            "--request-id",
            manual_req_id,
            "--json",
        ])
        .output()?;
        assert!(manual_retry.status.success());
        let manual_parsed: Value = serde_json::from_slice(&manual_retry.stdout)?;
        assert_eq!(manual_parsed["outcome"], "reused");
        assert_eq!(manual_parsed["gateway"]["id"], "gw_02");
        assert_eq!(server.state.lock().unwrap().gateways.len(), 2);

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rename_preserves_stable_address_and_rejects_stale_version_without_retargeting()
    -> TestResult {
        let state_home = tempfile::tempdir()?;
        let config_home = tempfile::tempdir()?;
        let data_home = tempfile::tempdir()?;
        let host = "cloud.gw-rename.test";
        let mut fixture = FixtureState::new();
        let ep_remote = fixture.endpoints.get("inst_remote").unwrap().clone();
        let ep_other = fixture.endpoints.get("inst_other").unwrap().clone();
        fixture.insert_gateway(FixtureGateway {
            id: "gw_01".to_owned(),
            name: "edge".to_owned(),
            version: 1,
            state: "active".to_owned(),
            public_address: Some("gw-01.ingress.example.test".to_owned()),
            allocation_id: Some("alloc_01".to_owned()),
            target_endpoint: ep_remote,
            published_services: Vec::new(),
            status_detail: None,
            created_at: Some("2026-12-28T10:00:00Z".to_owned()),
            updated_at: None,
            suspended_at: None,
        });
        fixture.insert_gateway(FixtureGateway {
            id: "gw_02".to_owned(),
            name: "edge".to_owned(),
            version: 1,
            state: "active".to_owned(),
            public_address: Some("gw-02.ingress.example.test".to_owned()),
            allocation_id: Some("alloc_02".to_owned()),
            target_endpoint: ep_other,
            published_services: Vec::new(),
            status_detail: None,
            created_at: Some("2026-12-28T10:01:00Z".to_owned()),
            updated_at: None,
            suspended_at: None,
        });
        let server = TestGatewayServer::start(host, fixture).await?;
        let origin_arg = format!("{host}:{}", server.addr.port());
        let origin = ManagementOrigin::parse(&origin_arg)?;
        seed_session(state_home.path(), &origin, SECRET_ACCESS_TOKEN)?;

        // Rename gw_01 with matching version 1 preserves stable address and does not touch gw_02.
        let rename_out = runewarp_cmd(
            state_home.path(),
            config_home.path(),
            data_home.path(),
            &server,
            &origin_arg,
        )
        .args([
            "gateway",
            "rename",
            "gw_01",
            "edge-primary",
            "--expected-version",
            "1",
        ])
        .output()?;
        assert!(
            rename_out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&rename_out.stderr)
        );
        let stdout = String::from_utf8(rename_out.stdout)?;
        assert!(stdout.contains("Renamed Gateway gw_01 to edge-primary (version 2)"));
        assert!(stdout.contains("gw-01.ingress.example.test (preserved)"));
        assert!(stdout.contains(KEY_REMOTE));

        // Stale version (1 instead of 2) fails cleanly with version conflict and leaves gw_02 untouched.
        let stale = runewarp_cmd(
            state_home.path(),
            config_home.path(),
            data_home.path(),
            &server,
            &origin_arg,
        )
        .args([
            "gateway",
            "rename",
            "gw_01",
            "edge-stale",
            "--expected-version",
            "1",
            "--json",
        ])
        .output()?;
        assert!(!stale.status.success());
        assert!(stale.stdout.is_empty());
        let stale_stderr = String::from_utf8(stale.stderr)?;
        assert!(stale_stderr.contains("stale expected version"));
        {
            let guard = server.state.lock().unwrap();
            assert_eq!(guard.gateways["gw_01"].name, "edge-primary");
            assert_eq!(guard.gateways["gw_01"].version, 2);
            assert_eq!(
                guard.gateways["gw_01"].public_address.as_deref(),
                Some("gw-01.ingress.example.test")
            );
            assert_eq!(guard.gateways["gw_02"].name, "edge");
            assert_eq!(guard.gateways["gw_02"].version, 1);
        }

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn distinguishes_all_states_and_enforces_auth_redirect_and_secret_boundaries()
    -> TestResult {
        let state_home = tempfile::tempdir()?;
        let config_home = tempfile::tempdir()?;
        let data_home = tempfile::tempdir()?;
        let host = "cloud.gw-states.test";
        let mut fixture = FixtureState::new();
        let ep = fixture.endpoints.get("inst_remote").unwrap().clone();
        for (id, name, state, detail, suspended_at) in [
            ("gw_prov", "edge-prov", "provisioning", None, None),
            (
                "gw_fail",
                "edge-fail",
                "provisioning_failed",
                Some("capacity error"),
                None,
            ),
            ("gw_active", "edge-active", "active", None, None),
            (
                "gw_susp",
                "edge-susp",
                "suspended",
                Some("operator suspended"),
                Some("2026-12-28T11:00:00Z"),
            ),
        ] {
            fixture.insert_gateway(FixtureGateway {
                id: id.to_owned(),
                name: name.to_owned(),
                version: 1,
                state: state.to_owned(),
                public_address: Some(format!("{id}.ingress.example.test")),
                allocation_id: Some(format!("alloc_{id}")),
                target_endpoint: ep.clone(),
                published_services: Vec::new(),
                status_detail: detail.map(str::to_owned),
                created_at: Some("2026-12-28T10:00:00Z".to_owned()),
                updated_at: None,
                suspended_at: suspended_at.map(str::to_owned),
            });
        }
        let server = TestGatewayServer::start(host, fixture).await?;
        let origin_arg = format!("{host}:{}", server.addr.port());
        let origin = ManagementOrigin::parse(&origin_arg)?;
        seed_session(state_home.path(), &origin, SECRET_ACCESS_TOKEN)?;

        // Human list distinguishes all four states.
        let list_human = runewarp_cmd(
            state_home.path(),
            config_home.path(),
            data_home.path(),
            &server,
            &origin_arg,
        )
        .args(["gateway", "list"])
        .output()?;
        assert!(list_human.status.success());
        let list_text = String::from_utf8(list_human.stdout)?;
        assert!(list_text.contains("gw_prov"));
        assert!(list_text.contains("provisioning"));
        assert!(list_text.contains("failed provisioning (allocation retained for retry)"));
        assert!(list_text.contains("active"));
        assert!(list_text.contains("suspended"));
        assert!(!list_text.contains(SECRET_ACCESS_TOKEN));

        // JSON list emits one secret-free JSON object with all four states.
        let list_json = runewarp_cmd(
            state_home.path(),
            config_home.path(),
            data_home.path(),
            &server,
            &origin_arg,
        )
        .args(["gateway", "list", "--json"])
        .output()?;
        assert!(list_json.status.success());
        assert!(list_json.stderr.is_empty());
        let raw_json = String::from_utf8(list_json.stdout)?;
        assert!(!raw_json.contains(SECRET_ACCESS_TOKEN));
        let parsed: Value = serde_json::from_str(&raw_json)?;
        let states: Vec<&str> = parsed["gateways"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["state"].as_str().unwrap())
            .collect();
        assert_eq!(
            states,
            vec!["provisioning", "provisioning_failed", "active", "suspended"]
        );

        // Reflected bearer token in 200 fails closed without leaking the token.
        server.state.lock().unwrap().override_mode = OverrideMode::ReflectedSecretIn200;
        let reflected = runewarp_cmd(
            state_home.path(),
            config_home.path(),
            data_home.path(),
            &server,
            &origin_arg,
        )
        .args(["gateway", "list", "--json"])
        .output()?;
        assert!(!reflected.status.success());
        assert!(reflected.stdout.is_empty());
        let reflected_err = String::from_utf8(reflected.stderr)?;
        assert!(reflected_err.contains("reflected the active bearer token"));
        assert!(!reflected_err.contains(SECRET_ACCESS_TOKEN));

        // 403 access denied with reflected secret in detail never leaks token and is distinct from 401.
        server.state.lock().unwrap().override_mode = OverrideMode::AccessDeniedWithSecret;
        let denied = runewarp_cmd(
            state_home.path(),
            config_home.path(),
            data_home.path(),
            &server,
            &origin_arg,
        )
        .args(["gateway", "show", "gw_active"])
        .output()?;
        assert!(!denied.status.success());
        assert!(denied.stdout.is_empty());
        let denied_err = String::from_utf8(denied.stderr)?;
        assert!(denied_err.contains("access denied"));
        assert!(!denied_err.contains(SECRET_ACCESS_TOKEN));

        // 403 expired_proof directs explicit login + retry without auto-retrying.
        server.state.lock().unwrap().override_mode = OverrideMode::ExpiredProof;
        let step_up = runewarp_cmd(
            state_home.path(),
            config_home.path(),
            data_home.path(),
            &server,
            &origin_arg,
        )
        .args(["gateway", "show", "gw_active"])
        .output()?;
        assert!(!step_up.status.success());
        assert!(step_up.stdout.is_empty());
        let step_up_err = String::from_utf8(step_up.stderr)?;
        assert!(step_up_err.contains("recent verification"));
        assert!(step_up_err.contains("runewarp cloud login"));

        // HTTP 302 redirect is refused.
        server.state.lock().unwrap().override_mode = OverrideMode::Redirect302;
        let redirect = runewarp_cmd(
            state_home.path(),
            config_home.path(),
            data_home.path(),
            &server,
            &origin_arg,
        )
        .args(["gateway", "list"])
        .output()?;
        assert!(!redirect.status.success());
        assert!(redirect.stdout.is_empty());
        let redirect_err = String::from_utf8(redirect.stderr)?;
        assert!(redirect_err.contains("redirect"));

        // 401 unauthorized is distinct from 403 access denied.
        server.state.lock().unwrap().override_mode = OverrideMode::Normal;
        server.state.lock().unwrap().expected_token = "rw_different_token".to_owned();
        let unauth = runewarp_cmd(
            state_home.path(),
            config_home.path(),
            data_home.path(),
            &server,
            &origin_arg,
        )
        .args(["gateway", "list"])
        .output()?;
        assert!(!unauth.status.success());
        assert!(unauth.stdout.is_empty());
        let unauth_err = String::from_utf8(unauth.stderr)?;
        assert!(unauth_err.contains("unauthorized or revoked"));
        assert!(unauth_err.contains("runewarp cloud login"));

        Ok(())
    }
}
