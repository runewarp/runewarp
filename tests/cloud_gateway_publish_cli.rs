//! Integration tests for `runewarp cloud gateway {publish,unpublish}` driving the real CLI binary
//! against a local TLS 1.3 X25519MLKEM768 HTTPS simulated management API server with real Unix PTY
//! interaction and strict stdout/stderr stream separation checks.

#[cfg(all(debug_assertions, unix))]
mod cli_gateway_publish_fixture_tests {
    use std::collections::HashMap;
    use std::fs::OpenOptions;
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command as StdCommand, ExitStatus, Stdio};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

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

    const SECRET_ACCESS_TOKEN: &str = "rw_secret_publish_mgmt_tok_9988776655";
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
    }

    #[derive(Clone, Debug)]
    struct FixtureEndpoint {
        id: String,
        name: String,
        version: u64,
        endpoint_identity: String,
        lifecycle: String,
        services: Vec<String>,
        freshness: String,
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
                    "services": self.services,
                    "freshness": self.freshness,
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
        cell_edit_version: Option<u64>,
        state: String,
        public_address: Option<String>,
        target_endpoint: FixtureEndpoint,
    }

    impl FixtureGateway {
        fn to_json(&self) -> Value {
            let mut obj = json!({
                "id": self.id,
                "name": self.name,
                "version": self.version,
                "state": self.state,
                "target_endpoint": self.target_endpoint.to_ref_json(),
                "published_services": [],
            });
            if let Some(cell_ver) = self.cell_edit_version {
                obj["cell_edit_version"] = json!(cell_ver);
            }
            if let Some(ref addr) = self.public_address {
                obj["public_address"] = json!(addr);
            }
            obj
        }
    }

    #[derive(Clone, Debug)]
    struct FixtureAssignment {
        id: String,
        gateway_id: String,
        version: u64,
        service: String,
        hostname: String,
        hostname_kind: String,
        http_redirect: bool,
        lifecycle: String,
        enforcement: Option<String>,
    }

    impl FixtureAssignment {
        fn to_json(&self) -> Value {
            let mut obj = json!({
                "id": self.id,
                "gateway_id": self.gateway_id,
                "version": self.version,
                "service": self.service,
                "hostname": self.hostname,
                "hostname_kind": self.hostname_kind,
                "http_redirect": self.http_redirect,
                "lifecycle": self.lifecycle,
            });
            if let Some(ref enf) = self.enforcement {
                obj["enforcement"] = json!(enf);
            }
            obj
        }
    }

    #[derive(Clone)]
    enum OverrideMode {
        Normal,
        RecentVerificationRequired,
        ReflectedSecretInAssignments,
        SaveFailedOnWithdraw,
    }

    struct FixtureState {
        expected_token: String,
        endpoints: HashMap<String, FixtureEndpoint>,
        gateways: HashMap<String, FixtureGateway>,
        gateway_order: Vec<String>,
        assignments: HashMap<String, Vec<FixtureAssignment>>,
        /// Maps `(gateway_id, request_id)` -> `(fingerprint_of_request, assignment_id)`
        publish_requests: HashMap<(String, String), (String, String)>,
        /// Maps `(gateway_id, assignment_id, request_id)` -> `(expected_version, assignment_snapshot)`
        withdraw_requests: HashMap<(String, String, String), (u64, FixtureAssignment)>,
        next_asgn_seq: u64,
        fail_publish_with_503: usize,
        fail_withdraw_with_503: usize,
        withdraw_returns_pending: bool,
        override_mode: OverrideMode,
        requests: Vec<RecordedRequest>,
    }

    impl FixtureState {
        fn with_sole_gateway() -> Self {
            let ep = FixtureEndpoint {
                id: "inst_remote_home".to_owned(),
                name: "home-server".to_owned(),
                version: 3,
                endpoint_identity: KEY_REMOTE.to_owned(),
                lifecycle: "active".to_owned(),
                services: vec!["apps".to_owned(), "photos".to_owned(), "web".to_owned()],
                freshness: "fresh".to_owned(),
            };
            let gw = FixtureGateway {
                id: "gw_01".to_owned(),
                name: "public-edge".to_owned(),
                version: 2,
                cell_edit_version: Some(5),
                state: "active".to_owned(),
                public_address: Some("gw-01.ingress.example.test".to_owned()),
                target_endpoint: ep.clone(),
            };
            let mut endpoints = HashMap::new();
            endpoints.insert(ep.id.clone(), ep);
            let mut gateways = HashMap::new();
            gateways.insert(gw.id.clone(), gw);
            let mut assignments = HashMap::new();
            assignments.insert("gw_01".to_owned(), Vec::new());

            Self {
                expected_token: SECRET_ACCESS_TOKEN.to_owned(),
                endpoints,
                gateways,
                gateway_order: vec!["gw_01".to_owned()],
                assignments,
                publish_requests: HashMap::new(),
                withdraw_requests: HashMap::new(),
                next_asgn_seq: 1,
                fail_publish_with_503: 0,
                fail_withdraw_with_503: 0,
                withdraw_returns_pending: false,
                override_mode: OverrideMode::Normal,
                requests: Vec::new(),
            }
        }

        fn empty_gateways() -> Self {
            let mut state = Self::with_sole_gateway();
            state.gateways.clear();
            state.gateway_order.clear();
            state.assignments.clear();
            state
        }
    }

    struct TestServer {
        addr: SocketAddr,
        ca_path: PathBuf,
        state: Arc<Mutex<FixtureState>>,
        _dir: TempDir,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    fn json_response(status: StatusCode, body: Value) -> Response<Full<Bytes>> {
        let bytes = serde_json::to_vec(&body).expect("json serialize");
        Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(bytes)))
            .expect("response")
    }

    fn check_bearer(req: &Request<Incoming>, expected: &str) -> bool {
        req.headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            == Some(&format!("Bearer {expected}"))
    }

    async fn handle_request(
        req: Request<Incoming>,
        state: Arc<Mutex<FixtureState>>,
    ) -> Result<Response<Full<Bytes>>, std::convert::Infallible> {
        let method = req.method().clone();
        let path = req.uri().path().to_owned();
        let idempotency_key = req
            .headers()
            .get(HEADER_IDEMPOTENCY_KEY)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        let authorized = {
            let guard = state.lock().expect("lock");
            check_bearer(&req, &guard.expected_token)
        };

        let body_bytes = match req.into_body().collect().await {
            Ok(c) => c.to_bytes(),
            Err(_) => {
                return Ok(json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "invalid_request" }),
                ));
            }
        };
        let mut guard = state.lock().expect("lock");
        guard.requests.push(RecordedRequest {
            method: method.to_string(),
            path: path.clone(),
            idempotency_key: idempotency_key.clone(),
        });

        if !authorized {
            return Ok(json_response(
                StatusCode::UNAUTHORIZED,
                json!({ "error": "invalid_token" }),
            ));
        }

        if path == "/v1/account" && method == http::Method::GET {
            return Ok(json_response(
                StatusCode::OK,
                json!({
                    "account_id": "acct_acme_01",
                    "account_name": "Acme Labs",
                    "user_id": "usr_alice_01",
                    "user_email": "alice@acme.example",
                    "user_name": "Alice Ops",
                    "session_id": "sess_01"
                }),
            ));
        }

        if let Some(ep_id) = path.strip_prefix("/v1/endpoints/")
            && method == http::Method::GET
        {
            return match guard.endpoints.get(ep_id) {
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

        if path == "/v1/gateways" && method == http::Method::GET {
            let list: Vec<Value> = guard
                .gateway_order
                .iter()
                .filter_map(|id| guard.gateways.get(id))
                .map(FixtureGateway::to_json)
                .collect();
            return Ok(json_response(StatusCode::OK, json!({ "gateways": list })));
        }

        if let Some(rest) = path.strip_prefix("/v1/gateways/") {
            // GET /v1/gateways/<id>
            if !rest.contains('/') && method == http::Method::GET {
                return match guard.gateways.get(rest) {
                    Some(gw) => Ok(json_response(
                        StatusCode::OK,
                        json!({ "gateway": gw.to_json() }),
                    )),
                    None => Ok(json_response(
                        StatusCode::NOT_FOUND,
                        json!({ "error": "not_found" }),
                    )),
                };
            }

            // /v1/gateways/<id>/assignments
            if let Some(gw_id) = rest.strip_suffix("/assignments") {
                if !guard.gateways.contains_key(gw_id) {
                    return Ok(json_response(
                        StatusCode::NOT_FOUND,
                        json!({ "error": "not_found" }),
                    ));
                }

                if method == http::Method::GET {
                    if matches!(
                        guard.override_mode,
                        OverrideMode::ReflectedSecretInAssignments
                    ) {
                        return Ok(json_response(
                            StatusCode::OK,
                            json!({
                                "assignments": [{
                                    "id": "asgn_bad",
                                    "gateway_id": gw_id,
                                    "version": 1,
                                    "service": "web",
                                    "hostname": "web.example.com",
                                    "hostname_kind": "custom",
                                    "http_redirect": true,
                                    "lifecycle": "active",
                                    "created_at": format!("leak-{}", guard.expected_token),
                                }]
                            }),
                        ));
                    }
                    let list: Vec<Value> = guard
                        .assignments
                        .get(gw_id)
                        .map(|v| v.iter().map(FixtureAssignment::to_json).collect())
                        .unwrap_or_default();
                    return Ok(json_response(
                        StatusCode::OK,
                        json!({ "assignments": list }),
                    ));
                }

                if method == http::Method::POST {
                    if matches!(
                        guard.override_mode,
                        OverrideMode::RecentVerificationRequired
                    ) {
                        return Ok(json_response(
                            StatusCode::FORBIDDEN,
                            json!({ "error": "recent_verification_required" }),
                        ));
                    }
                    if guard.fail_publish_with_503 > 0 {
                        guard.fail_publish_with_503 -= 1;
                        return Ok(json_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            json!({ "error": "transient_unavailable" }),
                        ));
                    }

                    let parsed: Value = match serde_json::from_slice(&body_bytes) {
                        Ok(v) => v,
                        Err(_) => {
                            return Ok(json_response(
                                StatusCode::BAD_REQUEST,
                                json!({ "error": "invalid_request" }),
                            ));
                        }
                    };
                    let req_id = parsed["request_id"].as_str().unwrap_or("").to_owned();
                    let service = parsed["service"].as_str().unwrap_or("").to_owned();
                    let hostname = parsed["hostname"].as_str().unwrap_or("").to_owned();
                    let hostname_kind = parsed["hostname_kind"]
                        .as_str()
                        .unwrap_or("custom")
                        .to_owned();
                    let http_redirect = parsed["http_redirect"].as_bool().unwrap_or(true);
                    let gw_ver = parsed["gateway_expected_version"].as_u64().unwrap_or(0);
                    let cell_ver = parsed.get("cell_edit_version").and_then(Value::as_u64);

                    let fingerprint =
                        format!("{service}|{hostname}|{hostname_kind}|{http_redirect}");
                    if let Some((prev_fp, existing_id)) = guard
                        .publish_requests
                        .get(&(gw_id.to_owned(), req_id.clone()))
                    {
                        if prev_fp != &fingerprint {
                            return Ok(json_response(
                                StatusCode::CONFLICT,
                                json!({ "error": "request_id_conflict" }),
                            ));
                        }
                        if let Some(existing) = guard
                            .assignments
                            .get(gw_id)
                            .and_then(|list| list.iter().find(|a| &a.id == existing_id))
                        {
                            return Ok(json_response(
                                StatusCode::OK,
                                json!({
                                    "request_id": req_id,
                                    "assignment": existing.to_json(),
                                }),
                            ));
                        }
                    }

                    let gw = guard.gateways.get(gw_id).expect("checked");
                    if gw.version != gw_ver || gw.cell_edit_version != cell_ver {
                        return Ok(json_response(
                            StatusCode::CONFLICT,
                            json!({ "error": "version_conflict" }),
                        ));
                    }

                    let asgn_id = format!("asgn_{:02}", guard.next_asgn_seq);
                    guard.next_asgn_seq += 1;
                    let asgn = FixtureAssignment {
                        id: asgn_id.clone(),
                        gateway_id: gw_id.to_owned(),
                        version: 1,
                        service,
                        hostname,
                        hostname_kind,
                        http_redirect,
                        lifecycle: "active".to_owned(),
                        enforcement: Some("enforced".to_owned()),
                    };
                    guard
                        .assignments
                        .entry(gw_id.to_owned())
                        .or_default()
                        .push(asgn.clone());
                    guard
                        .publish_requests
                        .insert((gw_id.to_owned(), req_id.clone()), (fingerprint, asgn_id));

                    return Ok(json_response(
                        StatusCode::CREATED,
                        json!({
                            "request_id": req_id,
                            "assignment": asgn.to_json(),
                        }),
                    ));
                }
            }

            // POST /v1/gateways/<id>/assignments/<asgn_id>/withdraw
            if let Some(inner) = rest.strip_suffix("/withdraw")
                && let Some((gw_id, asgn_id)) = inner.split_once("/assignments/")
                && method == http::Method::POST
            {
                if matches!(
                    guard.override_mode,
                    OverrideMode::RecentVerificationRequired
                ) {
                    return Ok(json_response(
                        StatusCode::FORBIDDEN,
                        json!({ "error": "expired_proof" }),
                    ));
                }
                if matches!(guard.override_mode, OverrideMode::SaveFailedOnWithdraw) {
                    return Ok(json_response(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        json!({ "error": "save_failed" }),
                    ));
                }
                if guard.fail_withdraw_with_503 > 0 {
                    guard.fail_withdraw_with_503 -= 1;
                    return Ok(json_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        json!({ "error": "transient_unavailable" }),
                    ));
                }

                let parsed: Value = match serde_json::from_slice(&body_bytes) {
                    Ok(v) => v,
                    Err(_) => {
                        return Ok(json_response(
                            StatusCode::BAD_REQUEST,
                            json!({ "error": "invalid_request" }),
                        ));
                    }
                };
                let req_id = parsed["request_id"].as_str().unwrap_or("").to_owned();
                let exp_ver = parsed["expected_version"].as_u64().unwrap_or(0);

                if let Some((prev_ver, snapshot)) = guard.withdraw_requests.get(&(
                    gw_id.to_owned(),
                    asgn_id.to_owned(),
                    req_id.clone(),
                )) {
                    if *prev_ver != exp_ver {
                        return Ok(json_response(
                            StatusCode::CONFLICT,
                            json!({ "error": "request_id_conflict" }),
                        ));
                    }
                    let status = if snapshot.enforcement.as_deref() == Some("pending") {
                        StatusCode::ACCEPTED
                    } else {
                        StatusCode::OK
                    };
                    return Ok(json_response(
                        status,
                        json!({
                            "request_id": req_id,
                            "assignment": snapshot.to_json(),
                        }),
                    ));
                }

                let pending = guard.withdraw_returns_pending;
                let Some(list) = guard.assignments.get_mut(gw_id) else {
                    return Ok(json_response(
                        StatusCode::NOT_FOUND,
                        json!({ "error": "not_found" }),
                    ));
                };
                let Some(asgn) = list.iter_mut().find(|a| a.id == asgn_id) else {
                    return Ok(json_response(
                        StatusCode::NOT_FOUND,
                        json!({ "error": "not_found" }),
                    ));
                };
                if asgn.version != exp_ver {
                    return Ok(json_response(
                        StatusCode::CONFLICT,
                        json!({ "error": "version_conflict" }),
                    ));
                }
                asgn.version += 1;
                asgn.lifecycle = "withdrawn".to_owned();
                asgn.enforcement = Some(if pending { "pending" } else { "enforced" }.to_owned());
                let snapshot = asgn.clone();
                guard.withdraw_requests.insert(
                    (gw_id.to_owned(), asgn_id.to_owned(), req_id.clone()),
                    (exp_ver, snapshot.clone()),
                );
                let status = if pending {
                    StatusCode::ACCEPTED
                } else {
                    StatusCode::OK
                };
                return Ok(json_response(
                    status,
                    json!({
                        "request_id": req_id,
                        "assignment": snapshot.to_json(),
                    }),
                ));
            }
        }

        Ok(json_response(
            StatusCode::NOT_FOUND,
            json!({ "error": "not_found" }),
        ))
    }

    async fn start_server(host: &str, state: FixtureState) -> TestResult<TestServer> {
        let dir = TempDir::new()?;

        let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate()?;
        let ca_cert = ca_params.self_signed(&ca_key)?;
        let ca_issuer = Issuer::new(ca_params, ca_key);
        let ca_path = dir.path().join("ca.pem");
        std::fs::write(&ca_path, ca_cert.pem())?;

        let leaf_params = CertificateParams::new(vec![host.to_owned()])?;
        let leaf_key = KeyPair::generate()?;
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_issuer)?;

        let certs = vec![CertificateDer::from_pem_slice(leaf_cert.pem().as_bytes())?];
        let key = PrivateKeyDer::from_pem_slice(leaf_key.serialize_pem().as_bytes())?;

        let mut tls_config =
            rustls::ServerConfig::builder_with_provider(Arc::new(hybrid_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_no_client_auth()
                .with_single_cert(certs, key)?;
        tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls_config));

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        let shared = Arc::new(Mutex::new(state));
        let shared_for_task = Arc::clone(&shared);

        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let state = Arc::clone(&shared_for_task);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let io = TokioIo::new(tls);
                    let service = service_fn(move |req| handle_request(req, Arc::clone(&state)));
                    let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                        .serve_connection(io, service)
                        .await;
                });
            }
        });

        Ok(TestServer {
            addr,
            ca_path,
            state: shared,
            _dir: dir,
            task,
        })
    }

    struct LocalDecoys {
        key_path: PathBuf,
        key_bytes: Vec<u8>,
        config_path: PathBuf,
        config_bytes: Vec<u8>,
        binding_path: PathBuf,
        binding_bytes: Vec<u8>,
    }

    struct CleanMachineEnv {
        home: TempDir,
        config_dir: PathBuf,
        data_dir: PathBuf,
        state_dir: PathBuf,
    }

    impl CleanMachineEnv {
        fn new() -> TestResult<Self> {
            let home = TempDir::new()?;
            let config_dir = home.path().join("config");
            let data_dir = home.path().join("data");
            let state_dir = home.path().join("state");
            std::fs::create_dir_all(&config_dir)?;
            std::fs::create_dir_all(&data_dir)?;
            std::fs::create_dir_all(&state_dir)?;
            Ok(Self {
                home,
                config_dir,
                data_dir,
                state_dir,
            })
        }

        fn save_session(&self, origin: &ManagementOrigin, token: &str) -> TestResult {
            let store = SessionStore::new(self.state_dir.join("runewarp").join("management"));
            let session = StoredSession {
                version: SESSION_SCHEMA_VERSION,
                origin: origin.authority(),
                issuer: origin.https_origin(),
                control: origin.expected_control_address().clone(),
                access_token: AccessToken::new(token.to_owned())?,
                scope: Some("management:read management:write".to_owned()),
                session_id: Some("sess_01".to_owned()),
                user_id: Some("usr_alice_01".to_owned()),
                account_id: Some("acct_acme_01".to_owned()),
                created_at: Some("2026-12-28T09:00:00Z".to_owned()),
            };
            store.save(origin, &session)?;
            Ok(())
        }

        fn plant_local_decoys(&self, origin: &ManagementOrigin) -> TestResult<LocalDecoys> {
            let key_path = self.data_dir.join("runewarp").join("identity.key");
            std::fs::create_dir_all(key_path.parent().expect("parent"))?;
            let local_key = IdentityKey::generate()?;
            std::fs::write(&key_path, local_key.to_pem())?;
            let key_bytes = std::fs::read(&key_path)?;

            let config_path = self.config_dir.join("runewarp").join("config.toml");
            std::fs::create_dir_all(config_path.parent().expect("parent"))?;
            let config_bytes = b"# local decoy config\n[[service]]\nname = \"local-only\"\nbackend = \"tcp://127.0.0.1:9999\"\n".to_vec();
            std::fs::write(&config_path, &config_bytes)?;

            let install_dir = self.state_dir.join("runewarp").join("installation");
            let install_store = InstallationStore::new(install_dir.clone());
            let binding = InstallationBinding {
                version: runewarp::cloud::INSTALLATION_SCHEMA_VERSION,
                origin: origin.authority(),
                issuer: origin.https_origin(),
                control: origin.expected_control_address().clone(),
                installation_id: "inst_local_decoy".to_owned(),
                endpoint_identity: local_key.endpoint_identity(),
            };
            install_store.save_if_unchanged(None, &binding)?;
            let binding_path = install_dir.join(runewarp::cloud::INSTALLATION_BINDING_FILENAME);
            let binding_bytes = std::fs::read(&binding_path)?;

            Ok(LocalDecoys {
                key_path,
                key_bytes,
                config_path,
                config_bytes,
                binding_path,
                binding_bytes,
            })
        }

        fn command(&self, server: &TestServer) -> Command {
            let mut cmd = Command::new(assert_cmd::cargo::cargo_bin!("runewarp"));
            cmd.env_clear()
                .env("HOME", self.home.path())
                .env("XDG_CONFIG_HOME", &self.config_dir)
                .env("XDG_DATA_HOME", &self.data_dir)
                .env("XDG_STATE_HOME", &self.state_dir)
                .env("RUNEWARP_TEST_CLOUD_CA_FILE", &server.ca_path)
                .env("RUNEWARP_TEST_CLOUD_CONNECT_ADDR", server.addr.to_string())
                .env("RUNEWARP_TEST_CLOUD_POLL_SCALE_MS", "5");
            cmd
        }
    }

    struct StreamCapture {
        buf: Mutex<String>,
    }

    impl StreamCapture {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                buf: Mutex::new(String::new()),
            })
        }

        fn wait_for(&self, needle: &str, timeout: Duration) -> TestResult {
            let deadline = Instant::now() + timeout;
            loop {
                {
                    let guard = self.buf.lock().expect("lock");
                    if guard.contains(needle) {
                        return Ok(());
                    }
                }
                if Instant::now() >= deadline {
                    let captured = self.text();
                    return Err(format!(
                        "timed out waiting for `{needle}` in stream; captured:\n{captured}"
                    )
                    .into());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        fn text(&self) -> String {
            self.buf.lock().expect("lock").clone()
        }
    }

    struct PtyChild {
        child: Child,
        master: Option<std::fs::File>,
        stdout: Arc<StreamCapture>,
        stderr: Arc<StreamCapture>,
        stdout_handle: Option<std::thread::JoinHandle<()>>,
        stderr_handle: Option<std::thread::JoinHandle<()>>,
    }

    impl PtyChild {
        fn spawn(
            env: &CleanMachineEnv,
            server: &TestServer,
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
            let mut child_stdout = child.stdout.take().expect("stdout piped");
            let mut child_stderr = child.stderr.take().expect("stderr piped");
            let stdout = StreamCapture::new();
            let stderr = StreamCapture::new();

            let stdout_cap = Arc::clone(&stdout);
            let stdout_handle = std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = child_stdout.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    let chunk = String::from_utf8_lossy(&buf[..n]);
                    stdout_cap.buf.lock().expect("lock").push_str(&chunk);
                }
            });

            let stderr_cap = Arc::clone(&stderr);
            let stderr_handle = std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = child_stderr.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    let chunk = String::from_utf8_lossy(&buf[..n]);
                    stderr_cap.buf.lock().expect("lock").push_str(&chunk);
                }
            });

            Ok(Self {
                child,
                master: Some(master_file),
                stdout,
                stderr,
                stdout_handle: Some(stdout_handle),
                stderr_handle: Some(stderr_handle),
            })
        }

        fn send_line(&mut self, line: &str) -> TestResult {
            let master = self.master.as_mut().expect("master open");
            master.write_all(line.as_bytes())?;
            master.write_all(b"\n")?;
            master.flush()?;
            Ok(())
        }

        fn close_stdin(&mut self) {
            self.master.take();
        }

        fn wait_finish(mut self) -> TestResult<(ExitStatus, String, String)> {
            let status = self.child.wait()?;
            self.master.take();
            if let Some(h) = self.stdout_handle.take() {
                let _ = h.join();
            }
            if let Some(h) = self.stderr_handle.take() {
                let _ = h.join();
            }
            Ok((status, self.stdout.text(), self.stderr.text()))
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn publishes_independent_names_with_preview_and_stream_separation_without_touching_local_files()
    -> TestResult {
        let host = "cloud.gw-publish.test";
        let server = start_server(host, FixtureState::with_sole_gateway()).await?;
        let origin = ManagementOrigin::parse(&format!("{host}:{}", server.addr.port()))?;
        let origin_arg = origin.authority();
        let env = CleanMachineEnv::new()?;
        env.save_session(&origin, SECRET_ACCESS_TOKEN)?;
        let decoys = env.plant_local_decoys(&origin)?;

        // 1. Publish provider name (human mode): verify full preview on stderr, ZERO prompt on stdout.
        let mut child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["gateway", "publish", "photos"],
            None,
        )?;
        child.stderr.wait_for("[y/N]: ", Duration::from_secs(10))?;
        let preview = child.stderr.text();
        assert!(
            preview.contains("Alice Ops <alice@acme.example> (usr_alice_01)"),
            "preview: {preview}"
        );
        assert!(
            preview.contains("Acme Labs (acct_acme_01)"),
            "preview: {preview}"
        );
        assert!(
            preview.contains("public-edge (gw_01, v2, cell edit v5)"),
            "preview: {preview}"
        );
        assert!(
            preview.contains("home-server (inst_remote_home, v3)"),
            "preview: {preview}"
        );
        assert!(preview.contains(KEY_REMOTE), "preview: {preview}");
        assert!(
            preview.contains("photos.gw-01.ingress.example.test (provider hostname)"),
            "preview: {preview}"
        );
        assert!(
            preview.contains("HTTP -> HTTPS redirect enabled"),
            "preview: {preview}"
        );
        assert!(
            child.stdout.text().is_empty(),
            "NO prompt may enter stdout before confirmation: {}",
            child.stdout.text()
        );

        child.send_line("y")?;
        let (status, stdout, stderr) = child.wait_finish()?;
        assert!(status.success(), "stderr: {stderr}");
        assert!(
            !stdout.contains("[y/N]"),
            "prompt leaked into stdout: {stdout}"
        );
        assert!(
            !stdout.contains("You are about to publish"),
            "preview leaked into stdout: {stdout}"
        );
        assert!(
            stdout.contains("photos.gw-01.ingress.example.test"),
            "stdout: {stdout}"
        );
        assert!(stdout.contains("asgn_01"), "stdout: {stdout}");

        // 2. Publish custom hostname with --http-redirect false and --json: stdout is pure single JSON value.
        let mut child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &[
                "gateway",
                "publish",
                "photos",
                "--hostname",
                "photos.example.com",
                "--http-redirect",
                "false",
                "--json",
            ],
            None,
        )?;
        child.stderr.wait_for("[y/N]: ", Duration::from_secs(10))?;
        assert!(
            child
                .stderr
                .text()
                .contains("HTTP -> HTTPS redirect disabled")
        );
        assert!(child.stdout.text().is_empty());
        child.send_line("y")?;
        let (status, stdout, stderr) = child.wait_finish()?;
        assert!(status.success(), "stderr: {stderr}");
        assert!(!stdout.contains(SECRET_ACCESS_TOKEN));
        let parsed: Value = serde_json::from_str(stdout.trim())?;
        assert_eq!(parsed["assignment"]["hostname"], "photos.example.com");
        assert_eq!(parsed["assignment"]["http_redirect"], false);
        assert_eq!(parsed["assignment"]["hostname_kind"], "custom");

        // 3. Publish single-label wildcard independently.
        let mut child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &[
                "gateway",
                "publish",
                "apps",
                "--hostname",
                "*.apps.example.com",
                "--json",
            ],
            None,
        )?;
        child.stderr.wait_for("[y/N]: ", Duration::from_secs(10))?;
        assert!(
            child
                .stderr
                .text()
                .contains("*.apps.example.com (single-label wildcard)")
        );
        child.send_line("yes")?;
        let (status, stdout, stderr) = child.wait_finish()?;
        assert!(status.success(), "stderr: {stderr}");
        let parsed: Value = serde_json::from_str(stdout.trim())?;
        assert_eq!(parsed["assignment"]["hostname"], "*.apps.example.com");

        // All 3 independent assignments coexist on gw_01, and local decoy files are untouched.
        {
            let guard = server.state.lock().expect("lock");
            let list = guard.assignments.get("gw_01").expect("assignments");
            assert_eq!(list.len(), 3);
        }
        assert_eq!(std::fs::read(&decoys.key_path)?, decoys.key_bytes);
        assert_eq!(std::fs::read(&decoys.config_path)?, decoys.config_bytes);
        assert_eq!(std::fs::read(&decoys.binding_path)?, decoys.binding_bytes);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn handles_absent_and_multiple_gateways_and_cancellation_and_pre_supplied_input()
    -> TestResult {
        let host = "cloud.gw-cancel.test";
        let server = start_server(host, FixtureState::empty_gateways()).await?;
        let origin = ManagementOrigin::parse(&format!("{host}:{}", server.addr.port()))?;
        let origin_arg = origin.authority();
        let env = CleanMachineEnv::new()?;
        env.save_session(&origin, SECRET_ACCESS_TOKEN)?;

        // 1. Non-TTY stdin is rejected cleanly with empty stdout.
        let non_tty = env
            .command(&server)
            .args([
                "cloud",
                "--cloud",
                &origin_arg,
                "gateway",
                "publish",
                "photos",
            ])
            .output()?;
        assert!(!non_tty.status.success());
        assert!(non_tty.stdout.is_empty());

        // 2. Absent Gateway suggests explicit creation and stops.
        let child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["gateway", "publish", "photos"],
            None,
        )?;
        let (status, stdout, stderr) = child.wait_finish()?;
        assert!(!status.success());
        assert!(stdout.is_empty());
        assert!(
            stderr.contains("runewarp cloud gateway create") && stderr.contains("--endpoint"),
            "stderr: {stderr}"
        );

        // 3. Multiple Gateways require explicit --gateway <ID>.
        {
            let mut guard = server.state.lock().expect("lock");
            let mut base = FixtureState::with_sole_gateway();
            let ep2 = FixtureEndpoint {
                id: "inst_remote_office".to_owned(),
                name: "office-server".to_owned(),
                version: 1,
                endpoint_identity: KEY_OTHER.to_owned(),
                lifecycle: "active".to_owned(),
                services: vec!["photos".to_owned()],
                freshness: "fresh".to_owned(),
            };
            let gw2 = FixtureGateway {
                id: "gw_02".to_owned(),
                name: "office-edge".to_owned(),
                version: 1,
                cell_edit_version: None,
                state: "active".to_owned(),
                public_address: Some("gw-02.ingress.example.test".to_owned()),
                target_endpoint: ep2.clone(),
            };
            base.endpoints.insert(ep2.id.clone(), ep2);
            base.gateways.insert(gw2.id.clone(), gw2);
            base.gateway_order.push("gw_02".to_owned());
            base.assignments.insert("gw_02".to_owned(), Vec::new());
            *guard = base;
        }
        let child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["gateway", "publish", "photos"],
            None,
        )?;
        let (status, stdout, stderr) = child.wait_finish()?;
        assert!(!status.success());
        assert!(stdout.is_empty());
        assert!(stderr.contains("--gateway <ID>"), "stderr: {stderr}");

        // 4. Default-no empty Enter cancels without committing.
        let mut child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["gateway", "publish", "--gateway", "gw_01", "photos"],
            None,
        )?;
        child.stderr.wait_for("[y/N]: ", Duration::from_secs(10))?;
        child.send_line("")?;
        let (status, stdout, stderr) = child.wait_finish()?;
        assert!(!status.success());
        assert!(stdout.is_empty());
        assert!(
            stderr.to_lowercase().contains("declined") || stderr.to_lowercase().contains("cancel"),
            "stderr: {stderr}"
        );

        // 5. EOF cancels without committing.
        let mut child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["gateway", "publish", "--gateway", "gw_01", "photos"],
            None,
        )?;
        child.stderr.wait_for("[y/N]: ", Duration::from_secs(10))?;
        child.close_stdin();
        let (status, stdout, _stderr) = child.wait_finish()?;
        assert!(!status.success());
        assert!(stdout.is_empty());

        // 6. Pre-supplied stdin input on PTY master is refused.
        let child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["gateway", "publish", "--gateway", "gw_01", "photos"],
            Some(b"y\n"),
        )?;
        let (status, stdout, stderr) = child.wait_finish()?;
        assert!(!status.success());
        assert!(stdout.is_empty());
        assert!(
            stderr.to_lowercase().contains("pre-supplied"),
            "stderr: {stderr}"
        );

        // No assignment was ever committed.
        let guard = server.state.lock().expect("lock");
        assert!(guard.assignments.get("gw_01").expect("gw_01").is_empty());
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stops_on_stale_inventory_stale_versions_and_target_changes() -> TestResult {
        let host = "cloud.gw-stale.test";
        let server = start_server(host, FixtureState::with_sole_gateway()).await?;
        let origin = ManagementOrigin::parse(&format!("{host}:{}", server.addr.port()))?;
        let origin_arg = origin.authority();
        let env = CleanMachineEnv::new()?;
        env.save_session(&origin, SECRET_ACCESS_TOKEN)?;

        // 1. Stale inventory rejected before prompting.
        {
            let mut guard = server.state.lock().expect("lock");
            guard
                .endpoints
                .get_mut("inst_remote_home")
                .expect("ep")
                .freshness = "stale".to_owned();
        }
        let child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["gateway", "publish", "photos"],
            None,
        )?;
        let (status, stdout, stderr) = child.wait_finish()?;
        assert!(!status.success());
        assert!(stdout.is_empty());
        assert!(stderr.to_lowercase().contains("stale"), "stderr: {stderr}");

        // Restore fresh inventory; test service not opted in.
        {
            let mut guard = server.state.lock().expect("lock");
            guard
                .endpoints
                .get_mut("inst_remote_home")
                .expect("ep")
                .freshness = "fresh".to_owned();
        }
        let child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["gateway", "publish", "not-opted-in"],
            None,
        )?;
        let (status, stdout, stderr) = child.wait_finish()?;
        assert!(!status.success());
        assert!(stdout.is_empty());
        assert!(
            stderr.contains("managed-hostnames = true"),
            "stderr: {stderr}"
        );

        // 2. Concurrent cell_edit_version / Gateway target drift while confirming stops without committing.
        let mut child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["gateway", "publish", "photos"],
            None,
        )?;
        child.stderr.wait_for("[y/N]: ", Duration::from_secs(10))?;
        {
            let mut guard = server.state.lock().expect("lock");
            guard
                .gateways
                .get_mut("gw_01")
                .expect("gw")
                .cell_edit_version = Some(6);
        }
        child.send_line("y")?;
        let (status, stdout, stderr) = child.wait_finish()?;
        assert!(!status.success());
        assert!(stdout.is_empty());
        assert!(stderr.contains("reconfirm"), "stderr: {stderr}");

        // Confirm no POST /v1/gateways/gw_01/assignments was sent.
        let guard = server.state.lock().expect("lock");
        assert!(
            !guard
                .requests
                .iter()
                .any(|r| r.method == "POST" && r.path == "/v1/gateways/gw_01/assignments")
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn withdraws_exact_and_wildcard_refuses_child_and_replacement_and_distinguishes_save_pending_enforced()
    -> TestResult {
        let host = "cloud.gw-withdraw.test";
        let mut state = FixtureState::with_sole_gateway();
        state.assignments.insert(
            "gw_01".to_owned(),
            vec![
                FixtureAssignment {
                    id: "asgn_wc".to_owned(),
                    gateway_id: "gw_01".to_owned(),
                    version: 1,
                    service: "apps".to_owned(),
                    hostname: "*.apps.example.com".to_owned(),
                    hostname_kind: "custom".to_owned(),
                    http_redirect: true,
                    lifecycle: "active".to_owned(),
                    enforcement: Some("enforced".to_owned()),
                },
                FixtureAssignment {
                    id: "asgn_exact".to_owned(),
                    gateway_id: "gw_01".to_owned(),
                    version: 1,
                    service: "photos".to_owned(),
                    hostname: "photos.example.com".to_owned(),
                    hostname_kind: "custom".to_owned(),
                    http_redirect: true,
                    lifecycle: "active".to_owned(),
                    enforcement: Some("enforced".to_owned()),
                },
                FixtureAssignment {
                    id: "asgn_keep".to_owned(),
                    gateway_id: "gw_01".to_owned(),
                    version: 1,
                    service: "web".to_owned(),
                    hostname: "web.gw-01.ingress.example.test".to_owned(),
                    hostname_kind: "provider".to_owned(),
                    http_redirect: true,
                    lifecycle: "active".to_owned(),
                    enforcement: Some("enforced".to_owned()),
                },
            ],
        );

        let server = start_server(host, state).await?;
        let origin = ManagementOrigin::parse(&format!("{host}:{}", server.addr.port()))?;
        let origin_arg = origin.authority();
        let env = CleanMachineEnv::new()?;
        env.save_session(&origin, SECRET_ACCESS_TOKEN)?;

        // 1. Refuse child name as a request to remove a wildcard.
        let child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["gateway", "unpublish", "foo.apps.example.com"],
            None,
        )?;
        let (status, stdout, stderr) = child.wait_finish()?;
        assert!(!status.success());
        assert!(stdout.is_empty());
        assert!(stderr.contains("*.apps.example.com"), "stderr: {stderr}");
        assert!(stderr.contains("asgn_wc"), "stderr: {stderr}");

        // 2. Failed save on withdraw exits non-zero, stdout empty, assignment untouched.
        server.state.lock().expect("lock").override_mode = OverrideMode::SaveFailedOnWithdraw;
        let mut child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["gateway", "unpublish", "photos.example.com"],
            None,
        )?;
        child.stderr.wait_for("[y/N]: ", Duration::from_secs(10))?;
        child.send_line("y")?;
        let (status, stdout, stderr) = child.wait_finish()?;
        assert!(!status.success());
        assert!(stdout.is_empty());
        assert!(stderr.contains("failed to save"), "stderr: {stderr}");

        // 3. Pending withdrawal (202 Accepted) reports pending separately and preserves other names.
        {
            let mut guard = server.state.lock().expect("lock");
            guard.override_mode = OverrideMode::Normal;
            guard.withdraw_returns_pending = true;
        }
        let mut child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["gateway", "unpublish", "photos.example.com", "--json"],
            None,
        )?;
        child.stderr.wait_for("[y/N]: ", Duration::from_secs(10))?;
        assert!(child.stdout.text().is_empty());
        child.send_line("y")?;
        let (status, stdout, stderr) = child.wait_finish()?;
        assert!(status.success(), "stderr: {stderr}");
        let parsed: Value = serde_json::from_str(stdout.trim())?;
        assert_eq!(parsed["status"], "pending");
        assert_eq!(parsed["assignment"]["id"], "asgn_exact");

        // 4. Confirmed completion (200 OK / enforced) for literal wildcard.
        server.state.lock().expect("lock").withdraw_returns_pending = false;
        let mut child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["gateway", "unpublish", "*.apps.example.com"],
            None,
        )?;
        child.stderr.wait_for("[y/N]: ", Duration::from_secs(10))?;
        child.send_line("y")?;
        let (status, stdout, stderr) = child.wait_finish()?;
        assert!(status.success(), "stderr: {stderr}");
        assert!(!stdout.contains("[y/N]"));
        assert!(
            stdout.contains("confirmed completion (enforced)"),
            "stdout: {stdout}"
        );

        // 5. Replacement assignment is never silently replayed against (manual --assignment-id retry).
        {
            let mut guard = server.state.lock().expect("lock");
            guard
                .assignments
                .get_mut("gw_01")
                .expect("gw")
                .push(FixtureAssignment {
                    id: "asgn_exact_replacement".to_owned(),
                    gateway_id: "gw_01".to_owned(),
                    version: 1,
                    service: "photos".to_owned(),
                    hostname: "photos.example.com".to_owned(),
                    hostname_kind: "custom".to_owned(),
                    http_redirect: true,
                    lifecycle: "active".to_owned(),
                    enforcement: Some("enforced".to_owned()),
                });
            // Remove the old withdrawn assignment from the list to simulate replacement.
            guard
                .assignments
                .get_mut("gw_01")
                .expect("gw")
                .retain(|a| a.id != "asgn_exact");
        }
        let child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &[
                "gateway",
                "unpublish",
                "photos.example.com",
                "--assignment-id",
                "asgn_exact",
                "--request-id",
                "req_old_wd",
            ],
            None,
        )?;
        let (status, stdout, stderr) = child.wait_finish()?;
        assert!(!status.success());
        assert!(stdout.is_empty());
        assert!(
            stderr.contains("replacement assignment `asgn_exact_replacement`"),
            "stderr: {stderr}"
        );

        // Unrelated `asgn_keep` remained active and untouched.
        let guard = server.state.lock().expect("lock");
        let keep = guard
            .assignments
            .get("gw_01")
            .expect("gw")
            .iter()
            .find(|a| a.id == "asgn_keep")
            .expect("asgn_keep");
        assert_eq!(keep.lifecycle, "active");
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn recovers_uncertain_replies_surfaces_request_id_conflict_and_enforces_fresh_login_and_reflected_secret()
    -> TestResult {
        let host = "cloud.gw-uncertain.test";
        let server = start_server(host, FixtureState::with_sole_gateway()).await?;
        let origin = ManagementOrigin::parse(&format!("{host}:{}", server.addr.port()))?;
        let origin_arg = origin.authority();
        let env = CleanMachineEnv::new()?;
        env.save_session(&origin, SECRET_ACCESS_TOKEN)?;

        // 1. Two 503 replies followed by success recover automatically with identical Idempotency-Key.
        server.state.lock().expect("lock").fail_publish_with_503 = 2;
        let mut child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &[
                "gateway",
                "publish",
                "photos",
                "--hostname",
                "recover.example.com",
                "--request-id",
                "req_pub_recover_1",
                "--json",
            ],
            None,
        )?;
        child.stderr.wait_for("[y/N]: ", Duration::from_secs(10))?;
        child.send_line("y")?;
        let (status, stdout, stderr) = child.wait_finish()?;
        assert!(status.success(), "stderr: {stderr}");
        let parsed: Value = serde_json::from_str(stdout.trim())?;
        assert_eq!(parsed["request_id"], "req_pub_recover_1");
        {
            let guard = server.state.lock().expect("lock");
            let post_keys: Vec<_> = guard
                .requests
                .iter()
                .filter(|r| r.method == "POST" && r.path == "/v1/gateways/gw_01/assignments")
                .map(|r| r.idempotency_key.clone())
                .collect();
            assert_eq!(
                post_keys,
                vec![
                    Some("req_pub_recover_1".to_owned()),
                    Some("req_pub_recover_1".to_owned()),
                    Some("req_pub_recover_1".to_owned()),
                ]
            );
        }

        // 2. Conflicting replay (same request_id, different hostname) surfaces RequestIdConflict directly
        // even after a transient 503!
        server.state.lock().expect("lock").fail_publish_with_503 = 1;
        let mut child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &[
                "gateway",
                "publish",
                "photos",
                "--hostname",
                "different.example.com",
                "--request-id",
                "req_pub_recover_1",
            ],
            None,
        )?;
        child.stderr.wait_for("[y/N]: ", Duration::from_secs(10))?;
        child.send_line("y")?;
        let (status, stdout, stderr) = child.wait_finish()?;
        assert!(!status.success());
        assert!(stdout.is_empty());
        assert!(
            stderr.contains("request ID was already used"),
            "must surface RequestIdConflict directly, got: {stderr}"
        );

        // 3. Exhausting retries prints --request-id for manual recovery on stderr and keeps stdout empty.
        server.state.lock().expect("lock").fail_publish_with_503 = 10;
        let mut child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &[
                "gateway",
                "publish",
                "photos",
                "--hostname",
                "exhaust.example.com",
                "--request-id",
                "req_pub_exhaust_1",
            ],
            None,
        )?;
        child.stderr.wait_for("[y/N]: ", Duration::from_secs(10))?;
        child.send_line("y")?;
        let (status, stdout, stderr) = child.wait_finish()?;
        assert!(!status.success());
        assert!(stdout.is_empty());
        assert!(
            stderr.contains("--request-id req_pub_exhaust_1"),
            "stderr: {stderr}"
        );

        // 4. Fresh-login (recent_verification_required) exits non-zero without auto-retrying and directs login.
        {
            let mut guard = server.state.lock().expect("lock");
            guard.fail_publish_with_503 = 0;
            guard.override_mode = OverrideMode::RecentVerificationRequired;
            guard.requests.clear();
        }
        let mut child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &[
                "gateway",
                "publish",
                "web",
                "--hostname",
                "fresh.example.com",
            ],
            None,
        )?;
        child.stderr.wait_for("[y/N]: ", Duration::from_secs(10))?;
        child.send_line("y")?;
        let (status, stdout, stderr) = child.wait_finish()?;
        assert!(!status.success());
        assert!(stdout.is_empty());
        assert!(stderr.contains("runewarp cloud login"), "stderr: {stderr}");
        {
            let guard = server.state.lock().expect("lock");
            let post_count = guard
                .requests
                .iter()
                .filter(|r| r.method == "POST" && r.path == "/v1/gateways/gw_01/assignments")
                .count();
            assert_eq!(post_count, 1, "must not auto-retry fresh-login challenge");
        }

        // 5. Reflected bearer token in assignments list fails closed with empty stdout.
        server.state.lock().expect("lock").override_mode =
            OverrideMode::ReflectedSecretInAssignments;
        let child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["gateway", "unpublish", "web.example.com"],
            None,
        )?;
        let (status, stdout, stderr) = child.wait_finish()?;
        assert!(!status.success());
        assert!(stdout.is_empty());
        assert!(!stderr.contains(SECRET_ACCESS_TOKEN));
        assert!(
            stderr.contains("reflected the active bearer token"),
            "stderr: {stderr}"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unpublish_recovers_uncertain_replies_aborts_on_mid_confirm_replacement_and_exposes_help()
    -> TestResult {
        let host = "cloud.gw-unpub-edge.test";
        let mut state = FixtureState::with_sole_gateway();
        state.assignments.insert(
            "gw_01".to_owned(),
            vec![
                FixtureAssignment {
                    id: "asgn_rec".to_owned(),
                    gateway_id: "gw_01".to_owned(),
                    version: 1,
                    service: "photos".to_owned(),
                    hostname: "recover-wd.example.com".to_owned(),
                    hostname_kind: "custom".to_owned(),
                    http_redirect: true,
                    lifecycle: "active".to_owned(),
                    enforcement: Some("enforced".to_owned()),
                },
                FixtureAssignment {
                    id: "asgn_exh".to_owned(),
                    gateway_id: "gw_01".to_owned(),
                    version: 1,
                    service: "web".to_owned(),
                    hostname: "exhaust-wd.example.com".to_owned(),
                    hostname_kind: "custom".to_owned(),
                    http_redirect: true,
                    lifecycle: "active".to_owned(),
                    enforcement: Some("enforced".to_owned()),
                },
                FixtureAssignment {
                    id: "asgn_mid".to_owned(),
                    gateway_id: "gw_01".to_owned(),
                    version: 1,
                    service: "apps".to_owned(),
                    hostname: "mid-confirm.example.com".to_owned(),
                    hostname_kind: "custom".to_owned(),
                    http_redirect: true,
                    lifecycle: "active".to_owned(),
                    enforcement: Some("enforced".to_owned()),
                },
            ],
        );

        let server = start_server(host, state).await?;
        let origin = ManagementOrigin::parse(&format!("{host}:{}", server.addr.port()))?;
        let origin_arg = origin.authority();
        let env = CleanMachineEnv::new()?;
        env.save_session(&origin, SECRET_ACCESS_TOKEN)?;

        // 1. Help text includes publish and unpublish examples.
        let pub_help = env
            .command(&server)
            .args(["cloud", "gateway", "publish", "--help"])
            .output()?;
        assert!(pub_help.status.success());
        let pub_help_str = String::from_utf8_lossy(&pub_help.stdout);
        assert!(pub_help_str.contains("--http-redirect"));
        assert!(pub_help_str.contains("--hostname"));

        let unpub_help = env
            .command(&server)
            .args(["cloud", "gateway", "unpublish", "--help"])
            .output()?;
        assert!(unpub_help.status.success());
        let unpub_help_str = String::from_utf8_lossy(&unpub_help.stdout);
        assert!(unpub_help_str.contains("--assignment-id"));
        assert!(unpub_help_str.contains("--request-id"));

        // 2. Unpublish recovers from two 503s preserving Idempotency-Key.
        server.state.lock().expect("lock").fail_withdraw_with_503 = 2;
        let mut child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &[
                "gateway",
                "unpublish",
                "recover-wd.example.com",
                "--request-id",
                "req_wd_recover_1",
                "--json",
            ],
            None,
        )?;
        child.stderr.wait_for("[y/N]: ", Duration::from_secs(10))?;
        child.send_line("y")?;
        let (status, stdout, stderr) = child.wait_finish()?;
        assert!(status.success(), "stderr: {stderr}");
        let parsed: Value = serde_json::from_str(stdout.trim())?;
        assert_eq!(parsed["request_id"], "req_wd_recover_1");
        assert_eq!(parsed["status"], "enforced");

        // 3. Exhausted unpublish retries print BOTH --assignment-id and --request-id on stderr,
        // and executing that manual retry after the server applied the withdrawal reports the
        // recorded enforcement state cleanly without prompting or causing RequestIdConflict.
        server.state.lock().expect("lock").fail_withdraw_with_503 = 10;
        let mut child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &[
                "gateway",
                "unpublish",
                "exhaust-wd.example.com",
                "--request-id",
                "req_wd_exhaust_1",
            ],
            None,
        )?;
        child.stderr.wait_for("[y/N]: ", Duration::from_secs(10))?;
        child.send_line("y")?;
        let (status, stdout, stderr) = child.wait_finish()?;
        assert!(!status.success());
        assert!(stdout.is_empty());
        assert!(
            stderr.contains("--assignment-id asgn_exh"),
            "stderr: {stderr}"
        );
        assert!(
            stderr.contains("--request-id req_wd_exhaust_1"),
            "stderr: {stderr}"
        );

        // Simulate that the server had actually committed `asgn_exh` (version bumped 1 -> 2,
        // lifecycle = withdrawn, enforcement = pending) when the reply was lost.
        {
            let mut guard = server.state.lock().expect("lock");
            guard.fail_withdraw_with_503 = 0;
            let asgn = guard
                .assignments
                .get_mut("gw_01")
                .expect("gw")
                .iter_mut()
                .find(|a| a.id == "asgn_exh")
                .expect("asgn_exh");
            asgn.version = 2;
            asgn.lifecycle = "withdrawn".to_owned();
            asgn.enforcement = Some("pending".to_owned());
        }

        // Running the printed manual retry command succeeds cleanly with pending status and no prompt.
        let child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &[
                "gateway",
                "unpublish",
                "--gateway",
                "gw_01",
                "--assignment-id",
                "asgn_exh",
                "--request-id",
                "req_wd_exhaust_1",
                "--json",
                "exhaust-wd.example.com",
            ],
            None,
        )?;
        let (status, stdout, stderr) = child.wait_finish()?;
        assert!(status.success(), "stderr: {stderr}");
        assert!(!stderr.contains("[y/N]"), "should not re-prompt: {stderr}");
        let parsed: Value = serde_json::from_str(stdout.trim())?;
        assert_eq!(parsed["status"], "pending");
        assert_eq!(parsed["assignment"]["id"], "asgn_exh");
        assert_eq!(parsed["request_id"], "req_wd_exhaust_1");

        // Passing --assignment-id without --request-id on an already-withdrawn assignment refuses cleanly.
        let child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &[
                "gateway",
                "unpublish",
                "--gateway",
                "gw_01",
                "--assignment-id",
                "asgn_exh",
                "exhaust-wd.example.com",
            ],
            None,
        )?;
        let (status, stdout, stderr) = child.wait_finish()?;
        assert!(!status.success());
        assert!(stdout.is_empty());
        assert!(stderr.contains("already withdrawn"), "stderr: {stderr}");

        // 4. Mid-confirmation replacement assignment aborts withdrawal without committing.
        server.state.lock().expect("lock").fail_withdraw_with_503 = 0;
        let mut child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["gateway", "unpublish", "mid-confirm.example.com"],
            None,
        )?;
        child.stderr.wait_for("[y/N]: ", Duration::from_secs(10))?;
        {
            let mut guard = server.state.lock().expect("lock");
            let list = guard.assignments.get_mut("gw_01").expect("gw");
            list.retain(|a| a.id != "asgn_mid");
            list.push(FixtureAssignment {
                id: "asgn_mid_replacement".to_owned(),
                gateway_id: "gw_01".to_owned(),
                version: 1,
                service: "apps".to_owned(),
                hostname: "mid-confirm.example.com".to_owned(),
                hostname_kind: "custom".to_owned(),
                http_redirect: true,
                lifecycle: "active".to_owned(),
                enforcement: Some("enforced".to_owned()),
            });
        }
        child.send_line("y")?;
        let (status, stdout, stderr) = child.wait_finish()?;
        assert!(!status.success());
        assert!(stdout.is_empty());
        assert!(
            stderr.contains("replacement assignment `asgn_mid_replacement`"),
            "stderr: {stderr}"
        );
        Ok(())
    }
}
