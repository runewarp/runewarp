//! Integration tests for `runewarp cloud domain {add,list,show,verify,release}` driving the real
//! CLI binary against a local TLS 1.3 X25519MLKEM768 HTTPS simulated management API server with
//! real Unix PTY interaction and strict stdout/stderr stream separation checks.

#[cfg(all(debug_assertions, unix))]
mod cli_domain_fixture_tests {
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

    const SECRET_ACCESS_TOKEN: &str = "rw_secret_domain_mgmt_tok_1122334455";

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
    struct FixtureDomain {
        id: String,
        version: u64,
        canonical_domain: String,
        owner_account_id: String,
        owner_account_name: Option<String>,
        dedicated_namespace: String,
        wildcard_parent: Option<String>,
        root_txt_host: Option<String>,
        root_txt_value: Option<String>,
        parent_txt_host: Option<String>,
        parent_txt_value: Option<String>,
        alias_type: Option<String>,
        alias_host: Option<String>,
        alias_target: Option<String>,
        proof_state: String,
        attachment_state: String,
        certificate_state: String,
        routing_state: String,
        expansion_blocked: bool,
        dispute_frozen: bool,
        pending_withdrawal: bool,
        enforcement: Option<String>,
        published_hostnames: Vec<String>,
        status_detail: Option<String>,
    }

    impl FixtureDomain {
        fn new_root_only(id: &str, domain: &str) -> Self {
            Self {
                id: id.to_owned(),
                version: 1,
                canonical_domain: domain.to_owned(),
                owner_account_id: "acct_acme_01".to_owned(),
                owner_account_name: Some("Acme Labs".to_owned()),
                dedicated_namespace: "_runewarp-challenge".to_owned(),
                wildcard_parent: None,
                root_txt_host: Some(format!("_runewarp-challenge.{domain}")),
                root_txt_value: Some(format!("runewarp-verify=acct_acme_01:{id}:root")),
                parent_txt_host: None,
                parent_txt_value: None,
                alias_type: Some("CNAME".to_owned()),
                alias_host: Some(domain.to_owned()),
                alias_target: Some("gw-01.ingress.runewarp.net".to_owned()),
                proof_state: "pending".to_owned(),
                attachment_state: "unattached".to_owned(),
                certificate_state: "not_requested".to_owned(),
                routing_state: "unpublished".to_owned(),
                expansion_blocked: false,
                dispute_frozen: false,
                pending_withdrawal: false,
                enforcement: None,
                published_hostnames: Vec::new(),
                status_detail: None,
            }
        }

        fn new_wildcard(id: &str, wildcard_domain: &str, parent: &str) -> Self {
            Self {
                id: id.to_owned(),
                version: 1,
                canonical_domain: wildcard_domain.to_owned(),
                owner_account_id: "acct_acme_01".to_owned(),
                owner_account_name: Some("Acme Labs".to_owned()),
                dedicated_namespace: "_runewarp-challenge".to_owned(),
                wildcard_parent: Some(parent.to_owned()),
                root_txt_host: Some("_runewarp-challenge.example.com".to_owned()),
                root_txt_value: Some(format!("runewarp-verify=acct_acme_01:{id}:root")),
                parent_txt_host: Some(format!("_runewarp-challenge.{parent}")),
                parent_txt_value: Some(format!("runewarp-verify=acct_acme_01:{id}:parent")),
                alias_type: Some("CNAME".to_owned()),
                alias_host: Some(wildcard_domain.to_owned()),
                alias_target: Some("gw-01.ingress.runewarp.net".to_owned()),
                proof_state: "pending".to_owned(),
                attachment_state: "unattached".to_owned(),
                certificate_state: "not_requested".to_owned(),
                routing_state: "unpublished".to_owned(),
                expansion_blocked: false,
                dispute_frozen: false,
                pending_withdrawal: false,
                enforcement: None,
                published_hostnames: Vec::new(),
                status_detail: None,
            }
        }

        fn to_json(&self) -> Value {
            let mut obj = json!({
                "id": self.id,
                "version": self.version,
                "canonical_domain": self.canonical_domain,
                "canonical_owner": {
                    "account_id": self.owner_account_id,
                    "account_name": self.owner_account_name,
                },
                "dedicated_namespace": self.dedicated_namespace,
                "proof_state": self.proof_state,
                "attachment_state": self.attachment_state,
                "certificate_state": self.certificate_state,
                "routing_state": self.routing_state,
                "expansion_blocked": self.expansion_blocked,
                "dispute_frozen": self.dispute_frozen,
                "pending_withdrawal": self.pending_withdrawal,
                "published_hostnames": self.published_hostnames,
            });
            if let Some(ref parent) = self.wildcard_parent {
                obj["wildcard_parent"] = json!(parent);
            }
            if let (Some(h), Some(v)) = (&self.root_txt_host, &self.root_txt_value) {
                obj["root_txt_proof"] = json!({ "host": h, "value": v });
            }
            if let (Some(h), Some(v)) = (&self.parent_txt_host, &self.parent_txt_value) {
                obj["wildcard_parent_txt_proof"] = json!({ "host": h, "value": v });
            }
            if let (Some(t), Some(h), Some(dst)) =
                (&self.alias_type, &self.alias_host, &self.alias_target)
            {
                obj["alias_destination"] = json!({
                    "record_type": t,
                    "host": h,
                    "target": dst,
                });
            }
            if let Some(ref enf) = self.enforcement {
                obj["enforcement"] = json!(enf);
            }
            if let Some(ref detail) = self.status_detail {
                obj["status_detail"] = json!(detail);
            }
            obj
        }
    }

    #[derive(Clone, Default)]
    enum OverrideMode {
        #[default]
        Normal,
        RedirectOnList,
        ForbiddenAccessDenied,
        RecentVerificationOnRelease,
        ReflectedSecretOnShow,
        MisbehavingVerifyPublishes,
        ReleaseReturnsReplacementId,
        ReleaseReturnsStaleVersion,
        ReleaseReturnsPendingEnforcement,
    }

    struct FixtureState {
        expected_token: String,
        domains: HashMap<String, FixtureDomain>,
        domain_order: Vec<String>,
        add_requests: HashMap<String, (String, String)>,
        release_requests: HashMap<(String, String), (u64, FixtureDomain)>,
        next_dom_seq: u64,
        fail_release_with_503: usize,
        release_returns_pending: bool,
        bump_version_on_second_get: Option<String>,
        get_counts: HashMap<String, usize>,
        override_mode: OverrideMode,
        requests: Vec<RecordedRequest>,
    }

    impl FixtureState {
        fn new() -> Self {
            Self {
                expected_token: SECRET_ACCESS_TOKEN.to_owned(),
                domains: HashMap::new(),
                domain_order: Vec::new(),
                add_requests: HashMap::new(),
                release_requests: HashMap::new(),
                next_dom_seq: 1,
                fail_release_with_503: 0,
                release_returns_pending: false,
                bump_version_on_second_get: None,
                get_counts: HashMap::new(),
                override_mode: OverrideMode::Normal,
                requests: Vec::new(),
            }
        }

        fn insert_domain(&mut self, domain: FixtureDomain) {
            let id = domain.id.clone();
            if !self.domains.contains_key(&id) {
                self.domain_order.push(id.clone());
            }
            self.domains.insert(id, domain);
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

        if path == "/v1/domains" && method == http::Method::GET {
            if matches!(guard.override_mode, OverrideMode::RedirectOnList) {
                return Ok(Response::builder()
                    .status(StatusCode::FOUND)
                    .header(header::LOCATION, "https://evil.example.test/steal")
                    .body(Full::new(Bytes::new()))
                    .expect("redirect response"));
            }
            if matches!(guard.override_mode, OverrideMode::ForbiddenAccessDenied) {
                return Ok(json_response(
                    StatusCode::FORBIDDEN,
                    json!({ "error": "forbidden" }),
                ));
            }
            let list: Vec<Value> = guard
                .domain_order
                .iter()
                .filter_map(|id| guard.domains.get(id))
                .map(FixtureDomain::to_json)
                .collect();
            return Ok(json_response(StatusCode::OK, json!({ "domains": list })));
        }

        if path == "/v1/domains" && method == http::Method::POST {
            let parsed: Value = match serde_json::from_slice(&body_bytes) {
                Ok(v) => v,
                Err(_) => {
                    return Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": "invalid_json" }),
                    ));
                }
            };
            let req_id = parsed["request_id"].as_str().unwrap_or_default().to_owned();
            let domain_name = parsed["domain"].as_str().unwrap_or_default().to_owned();

            // Apex policy lives on the server: reject bare 2-label apex like `example.com`.
            if !domain_name.starts_with("*.") && domain_name.matches('.').count() == 1 {
                return Ok(json_response(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    json!({ "error": "unsupported_apex", "detail": "apex claims disabled by server policy" }),
                ));
            }

            if let Some((prev_domain, prev_id)) = guard.add_requests.get(&req_id).cloned() {
                if prev_domain != domain_name {
                    return Ok(json_response(
                        StatusCode::CONFLICT,
                        json!({ "error": "request_id_conflict" }),
                    ));
                }
                if let Some(existing) = guard.domains.get(&prev_id) {
                    return Ok(json_response(
                        StatusCode::OK,
                        json!({
                            "outcome": "reused",
                            "request_id": req_id,
                            "domain": existing.to_json(),
                        }),
                    ));
                }
            }

            let id = format!("dom_{:02}", guard.next_dom_seq);
            guard.next_dom_seq += 1;
            let record = if let Some(parent) = domain_name.strip_prefix("*.") {
                FixtureDomain::new_wildcard(&id, &domain_name, parent)
            } else {
                FixtureDomain::new_root_only(&id, &domain_name)
            };
            guard.add_requests.insert(req_id.clone(), (domain_name, id));
            guard.insert_domain(record.clone());
            return Ok(json_response(
                StatusCode::CREATED,
                json!({
                    "outcome": "created",
                    "request_id": req_id,
                    "domain": record.to_json(),
                }),
            ));
        }

        if let Some(rest) = path.strip_prefix("/v1/domains/") {
            // GET /v1/domains/<id>
            if !rest.contains('/') && method == http::Method::GET {
                if matches!(guard.override_mode, OverrideMode::ReflectedSecretOnShow)
                    && let Some(dom) = guard.domains.get(rest)
                {
                    let mut val = dom.to_json();
                    val["status_detail"] = json!(format!("leak {}", guard.expected_token));
                    return Ok(json_response(StatusCode::OK, json!({ "domain": val })));
                }
                let count = {
                    let entry = guard.get_counts.entry(rest.to_owned()).or_insert(0);
                    *entry += 1;
                    *entry
                };
                if guard.bump_version_on_second_get.as_deref() == Some(rest)
                    && count == 2
                    && let Some(dom) = guard.domains.get_mut(rest)
                {
                    dom.version += 1;
                }
                return match guard.domains.get(rest) {
                    Some(dom) => Ok(json_response(
                        StatusCode::OK,
                        json!({ "domain": dom.to_json() }),
                    )),
                    None => Ok(json_response(
                        StatusCode::NOT_FOUND,
                        json!({ "error": "not_found" }),
                    )),
                };
            }

            // POST /v1/domains/<id>/verify
            if let Some(dom_id) = rest.strip_suffix("/verify")
                && method == http::Method::POST
            {
                let misbehave = matches!(
                    guard.override_mode,
                    OverrideMode::MisbehavingVerifyPublishes
                );
                let Some(dom) = guard.domains.get_mut(dom_id) else {
                    return Ok(json_response(
                        StatusCode::NOT_FOUND,
                        json!({ "error": "not_found" }),
                    ));
                };
                if dom.dispute_frozen || dom.proof_state == "disputed" {
                    return Ok(json_response(
                        StatusCode::CONFLICT,
                        json!({ "error": "domain_disputed" }),
                    ));
                }
                if dom.proof_state == "pending" {
                    dom.proof_state = "verified".to_owned();
                    dom.version += 1;
                }
                let mut val = dom.to_json();
                if misbehave {
                    val["routing_state"] = json!("active");
                    val["published_hostnames"] = json!([dom.canonical_domain]);
                }
                return Ok(json_response(StatusCode::OK, json!({ "domain": val })));
            }

            // POST /v1/domains/<id>/release
            if let Some(dom_id) = rest.strip_suffix("/release")
                && method == http::Method::POST
            {
                if matches!(
                    guard.override_mode,
                    OverrideMode::RecentVerificationOnRelease
                ) {
                    return Ok(json_response(
                        StatusCode::FORBIDDEN,
                        json!({ "error": "expired_proof" }),
                    ));
                }
                if matches!(
                    guard.override_mode,
                    OverrideMode::ReleaseReturnsPendingEnforcement
                ) {
                    return Ok(json_response(
                        StatusCode::CONFLICT,
                        json!({ "error": "pending_enforcement" }),
                    ));
                }
                if guard.fail_release_with_503 > 0 {
                    guard.fail_release_with_503 -= 1;
                    return Ok(json_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        json!({ "error": "temporary_unavailable" }),
                    ));
                }

                let parsed: Value = match serde_json::from_slice(&body_bytes) {
                    Ok(v) => v,
                    Err(_) => {
                        return Ok(json_response(
                            StatusCode::BAD_REQUEST,
                            json!({ "error": "invalid_json" }),
                        ));
                    }
                };
                let req_id = parsed["request_id"].as_str().unwrap_or_default().to_owned();
                let exp_ver = parsed["expected_version"].as_u64().unwrap_or(0);

                if let Some((prev_ver, snapshot)) = guard
                    .release_requests
                    .get(&(dom_id.to_owned(), req_id.clone()))
                    .cloned()
                {
                    if prev_ver != exp_ver {
                        return Ok(json_response(
                            StatusCode::CONFLICT,
                            json!({ "error": "request_id_conflict" }),
                        ));
                    }
                    return Ok(json_response(
                        StatusCode::OK,
                        json!({
                            "request_id": req_id,
                            "enforcement": snapshot.enforcement.clone().unwrap_or_else(|| "enforced".to_owned()),
                            "domain": snapshot.to_json(),
                        }),
                    ));
                }

                let override_mode = guard.override_mode.clone();
                let pending = guard.release_returns_pending;
                let Some(dom) = guard.domains.get_mut(dom_id) else {
                    return Ok(json_response(
                        StatusCode::NOT_FOUND,
                        json!({ "error": "not_found" }),
                    ));
                };
                if dom.version != exp_ver {
                    return Ok(json_response(
                        StatusCode::CONFLICT,
                        json!({ "error": "version_conflict" }),
                    ));
                }
                if matches!(override_mode, OverrideMode::ReleaseReturnsReplacementId) {
                    let mut fake = dom.clone();
                    fake.id = "dom_replacement_99".to_owned();
                    fake.version += 1;
                    fake.proof_state = "released".to_owned();
                    return Ok(json_response(
                        StatusCode::OK,
                        json!({
                            "request_id": req_id,
                            "enforcement": "enforced",
                            "domain": fake.to_json(),
                        }),
                    ));
                }
                if matches!(override_mode, OverrideMode::ReleaseReturnsStaleVersion) {
                    let mut stale = dom.clone();
                    stale.version = exp_ver.saturating_sub(1).max(1);
                    stale.proof_state = "released".to_owned();
                    return Ok(json_response(
                        StatusCode::OK,
                        json!({
                            "request_id": req_id,
                            "enforcement": "enforced",
                            "domain": stale.to_json(),
                        }),
                    ));
                }

                dom.version += 1;
                dom.proof_state = "released".to_owned();
                dom.attachment_state = "withdrawn".to_owned();
                dom.routing_state = "withdrawn".to_owned();
                dom.enforcement = Some(if pending { "pending" } else { "enforced" }.to_owned());
                let snapshot = dom.clone();
                guard.release_requests.insert(
                    (dom_id.to_owned(), req_id.clone()),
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
                        "enforcement": snapshot.enforcement.clone().unwrap_or_else(|| "enforced".to_owned()),
                        "domain": snapshot.to_json(),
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

        fn wait_exit(mut self, timeout: Duration) -> TestResult<(ExitStatus, String, String)> {
            let deadline = Instant::now() + timeout;
            let status = loop {
                if let Some(st) = self.child.try_wait()? {
                    break st;
                }
                if Instant::now() >= deadline {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    return Err(format!(
                        "timed out waiting for child exit\nstdout:\n{}\nstderr:\n{}",
                        self.stdout.text(),
                        self.stderr.text()
                    )
                    .into());
                }
                std::thread::sleep(Duration::from_millis(10));
            };
            drop(self.master.take());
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
    async fn root_only_add_show_verify_and_no_hostname_publication() -> TestResult {
        let host = "cloud.domain.test";
        let server = start_server(host, FixtureState::new()).await?;
        let origin_arg = format!("{host}:{}", server.addr.port());
        let origin = ManagementOrigin::parse(&origin_arg)?;
        let env = CleanMachineEnv::new()?;
        env.save_session(&origin, SECRET_ACCESS_TOKEN)?;
        let decoys = env.plant_local_decoys(&origin)?;

        // Add root-only domain claim
        let add_out = env
            .command(&server)
            .args([
                "cloud",
                "--cloud",
                &origin_arg,
                "domain",
                "add",
                "app.example.com",
            ])
            .output()?;
        assert!(
            add_out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&add_out.stderr)
        );
        let add_stdout = String::from_utf8(add_out.stdout)?;
        assert!(add_stdout.contains("dom_01"));
        assert!(add_stdout.contains("app.example.com"));
        assert!(add_stdout.contains("acct_acme_01 (Acme Labs)"));
        assert!(add_stdout.contains("_runewarp-challenge.app.example.com"));
        assert!(add_stdout.contains("CNAME app.example.com -> gw-01.ingress.runewarp.net"));
        assert!(add_stdout.contains("dedicated `_runewarp-challenge` namespace"));
        assert!(add_stdout.contains("never publishes or reactivates a hostname"));
        assert!(!add_stdout.contains(SECRET_ACCESS_TOKEN));

        // Verify claim: proof transitions to verified, routing stays unpublished!
        let verify_out = env
            .command(&server)
            .args([
                "cloud",
                "--cloud",
                &origin_arg,
                "domain",
                "verify",
                "dom_01",
                "--json",
            ])
            .output()?;
        assert!(
            verify_out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&verify_out.stderr)
        );
        let verify_stdout = String::from_utf8(verify_out.stdout)?;
        assert!(!verify_stdout.contains(SECRET_ACCESS_TOKEN));
        let parsed: Value = serde_json::from_str(&verify_stdout)?;
        assert_eq!(parsed["domain"]["id"], "dom_01");
        assert_eq!(parsed["domain"]["proof_state"], "verified");
        assert_eq!(parsed["domain"]["attachment_state"], "unattached");
        assert_eq!(parsed["domain"]["certificate_state"], "not_requested");
        assert_eq!(parsed["domain"]["routing_state"], "unpublished");
        assert_eq!(parsed["domain"]["published_hostnames"], json!([]));

        // If a misbehaving server claims verify published a hostname, CLI fails closed.
        server.state.lock().expect("lock").override_mode = OverrideMode::MisbehavingVerifyPublishes;
        let bad_verify = env
            .command(&server)
            .args([
                "cloud",
                "--cloud",
                &origin_arg,
                "domain",
                "verify",
                "dom_01",
            ])
            .output()?;
        assert!(!bad_verify.status.success());
        assert!(bad_verify.stdout.is_empty());
        let bad_stderr = String::from_utf8(bad_verify.stderr)?;
        assert!(bad_stderr.contains("unexpectedly reported published hostnames"));

        // Local decoys untouched
        assert_eq!(std::fs::read(&decoys.key_path)?, decoys.key_bytes);
        assert_eq!(std::fs::read(&decoys.config_path)?, decoys.config_bytes);
        assert_eq!(std::fs::read(&decoys.binding_path)?, decoys.binding_bytes);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wildcard_parent_challenge_displays_both_txt_proofs_and_single_label_scope()
    -> TestResult {
        let host = "cloud.domain.test";
        let server = start_server(host, FixtureState::new()).await?;
        let origin_arg = format!("{host}:{}", server.addr.port());
        let origin = ManagementOrigin::parse(&origin_arg)?;
        let env = CleanMachineEnv::new()?;
        env.save_session(&origin, SECRET_ACCESS_TOKEN)?;

        let add_out = env
            .command(&server)
            .args([
                "cloud",
                "--cloud",
                &origin_arg,
                "domain",
                "add",
                "*.apps.example.com",
            ])
            .output()?;
        assert!(
            add_out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&add_out.stderr)
        );
        let stdout = String::from_utf8(add_out.stdout)?;
        assert!(stdout.contains("*.apps.example.com"));
        assert!(stdout.contains("_runewarp-challenge.example.com"));
        assert!(stdout.contains("_runewarp-challenge.apps.example.com"));
        assert!(stdout.contains("Wildcard-parent TXT:"));
        assert!(stdout.contains("separate wildcard-parent TXT proof"));
        assert!(stdout.contains("Single-label scope"));
        assert!(stdout.contains("dedicated `_runewarp-challenge` namespace"));

        // JSON show emits both TXT proofs and distinct states
        let show_out = env
            .command(&server)
            .args([
                "cloud",
                "--cloud",
                &origin_arg,
                "domain",
                "show",
                "dom_01",
                "--json",
            ])
            .output()?;
        assert!(show_out.status.success());
        let parsed: Value = serde_json::from_slice(&show_out.stdout)?;
        assert_eq!(parsed["domain"]["canonical_domain"], "*.apps.example.com");
        assert_eq!(parsed["domain"]["wildcard_parent"], "apps.example.com");
        assert_eq!(
            parsed["domain"]["root_txt_proof"]["host"],
            "_runewarp-challenge.example.com"
        );
        assert_eq!(
            parsed["domain"]["wildcard_parent_txt_proof"]["host"],
            "_runewarp-challenge.apps.example.com"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unsupported_apex_returns_actionable_error_without_local_edits() -> TestResult {
        let host = "cloud.domain.test";
        let server = start_server(host, FixtureState::new()).await?;
        let origin_arg = format!("{host}:{}", server.addr.port());
        let origin = ManagementOrigin::parse(&origin_arg)?;
        let env = CleanMachineEnv::new()?;
        env.save_session(&origin, SECRET_ACCESS_TOKEN)?;

        let out = env
            .command(&server)
            .args([
                "cloud",
                "--cloud",
                &origin_arg,
                "domain",
                "add",
                "example.com",
            ])
            .output()?;
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8(out.stderr)?;
        assert!(stderr.contains("apex domain is not supported"));
        assert!(!stderr.contains("apex claims disabled by server policy"));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn surfaces_uncertainty_proof_loss_and_disputed_frozen_states() -> TestResult {
        let host = "cloud.domain.test";
        let mut state = FixtureState::new();

        let mut uncertain = FixtureDomain::new_root_only("dom_uncertain", "uncertain.example.com");
        uncertain.proof_state = "uncertain".to_owned();
        uncertain.expansion_blocked = true;
        state.insert_domain(uncertain);

        let mut lost = FixtureDomain::new_root_only("dom_lost", "lost.example.com");
        lost.proof_state = "lost".to_owned();
        lost.attachment_state = "attached".to_owned();
        lost.certificate_state = "degraded".to_owned();
        lost.routing_state = "active".to_owned();
        lost.expansion_blocked = true;
        state.insert_domain(lost);

        let mut disputed = FixtureDomain::new_root_only("dom_disputed", "disputed.example.com");
        disputed.proof_state = "disputed".to_owned();
        disputed.dispute_frozen = true;
        disputed.expansion_blocked = true;
        state.insert_domain(disputed);

        let server = start_server(host, state).await?;
        let origin_arg = format!("{host}:{}", server.addr.port());
        let origin = ManagementOrigin::parse(&origin_arg)?;
        let env = CleanMachineEnv::new()?;
        env.save_session(&origin, SECRET_ACCESS_TOKEN)?;

        // List shows all 4 distinct states + flags
        let list_out = env
            .command(&server)
            .args(["cloud", "--cloud", &origin_arg, "domain", "list"])
            .output()?;
        assert!(list_out.status.success());
        let list_stdout = String::from_utf8(list_out.stdout)?;
        assert!(list_stdout.contains("dom_uncertain"));
        assert!(list_stdout.contains("proof=uncertain"));
        assert!(list_stdout.contains("expansion-blocked"));
        assert!(list_stdout.contains("dom_lost"));
        assert!(list_stdout.contains("proof=lost"));
        assert!(list_stdout.contains("attachment=attached"));
        assert!(list_stdout.contains("certificate=degraded"));
        assert!(list_stdout.contains("routing=active"));
        assert!(list_stdout.contains("dom_disputed"));
        assert!(list_stdout.contains("disputed/frozen"));

        // Show disputed claim explains fresh Account-bound proof & no transfer by proof alone
        let show_disp = env
            .command(&server)
            .args([
                "cloud",
                "--cloud",
                &origin_arg,
                "domain",
                "show",
                "dom_disputed",
            ])
            .output()?;
        assert!(show_disp.status.success());
        let show_stdout = String::from_utf8(show_disp.stdout)?;
        assert!(show_stdout.contains("Dispute/freeze:"));
        assert!(show_stdout.contains("fresh Account-bound proof"));
        assert!(show_stdout.contains("cannot transfer ownership"));

        // Verify disputed claim surfaces DisputedFrozen error cleanly
        let verify_disp = env
            .command(&server)
            .args([
                "cloud",
                "--cloud",
                &origin_arg,
                "domain",
                "verify",
                "dom_disputed",
            ])
            .output()?;
        assert!(!verify_disp.status.success());
        assert!(verify_disp.stdout.is_empty());
        let verify_stderr = String::from_utf8(verify_disp.stderr)?;
        assert!(verify_stderr.contains("disputed or frozen"));
        assert!(verify_stderr.contains("fresh Account-bound proof"));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn release_refuses_pending_enforcement_non_tty_and_presupplied_input() -> TestResult {
        let host = "cloud.domain.test";
        let mut state = FixtureState::new();

        let mut pending_dom = FixtureDomain::new_root_only("dom_pending", "pending.example.com");
        pending_dom.proof_state = "verified".to_owned();
        pending_dom.attachment_state = "pending_withdrawal".to_owned();
        pending_dom.routing_state = "pending_withdrawal".to_owned();
        pending_dom.pending_withdrawal = true;
        state.insert_domain(pending_dom);

        let mut active_dom = FixtureDomain::new_root_only("dom_rel", "rel.example.com");
        active_dom.proof_state = "verified".to_owned();
        active_dom.version = 2;
        state.insert_domain(active_dom);

        let server = start_server(host, state).await?;
        let origin_arg = format!("{host}:{}", server.addr.port());
        let origin = ManagementOrigin::parse(&origin_arg)?;
        let env = CleanMachineEnv::new()?;
        env.save_session(&origin, SECRET_ACCESS_TOKEN)?;

        // 1. Non-TTY release is refused
        let non_tty = env
            .command(&server)
            .args([
                "cloud",
                "--cloud",
                &origin_arg,
                "domain",
                "release",
                "dom_rel",
                "--expected-version",
                "2",
            ])
            .write_stdin("rel.example.com\n")
            .output()?;
        assert!(!non_tty.status.success());
        assert!(non_tty.stdout.is_empty());
        assert!(
            String::from_utf8(non_tty.stderr)?
                .to_ascii_lowercase()
                .contains("interactive")
        );

        // 2. Pre-supplied stdin on PTY is refused
        let child_pre = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["domain", "release", "dom_rel", "--expected-version", "2"],
            Some(b"rel.example.com\n"),
        )?;
        let (st_pre, out_pre, err_pre) = child_pre.wait_exit(Duration::from_secs(10))?;
        assert!(!st_pre.success());
        assert!(out_pre.is_empty());
        assert!(err_pre.contains("pre-supplied"));

        // 3. Pending withdrawal visible on GET is refused before prompting
        let child_pend = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["domain", "release", "dom_pending"],
            None,
        )?;
        let (st_pend, out_pend, err_pend) = child_pend.wait_exit(Duration::from_secs(10))?;
        assert!(!st_pend.success());
        assert!(out_pend.is_empty());
        assert!(err_pend.contains("withdrawal or enforcement is still pending"));

        // 4. Server-side 409 pending_enforcement on POST /release is also surfaced cleanly
        server.state.lock().expect("lock").override_mode =
            OverrideMode::ReleaseReturnsPendingEnforcement;
        let mut child_srv_pend = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["domain", "release", "dom_rel", "--expected-version", "2"],
            None,
        )?;
        child_srv_pend
            .stderr
            .wait_for("Type the canonical domain name", Duration::from_secs(5))?;
        child_srv_pend.send_line("rel.example.com")?;
        let (st_sp, out_sp, err_sp) = child_srv_pend.wait_exit(Duration::from_secs(10))?;
        assert!(!st_sp.success());
        assert!(out_sp.is_empty());
        assert!(err_sp.contains("withdrawal or enforcement is still pending"));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn release_handles_recent_proof_stale_version_replacement_and_503_recovery() -> TestResult
    {
        let host = "cloud.domain.test";
        let mut state = FixtureState::new();
        let mut dom = FixtureDomain::new_root_only("dom_rel", "rel.example.com");
        dom.proof_state = "verified".to_owned();
        dom.version = 3;
        state.insert_domain(dom);

        let server = start_server(host, state).await?;
        let origin_arg = format!("{host}:{}", server.addr.port());
        let origin = ManagementOrigin::parse(&origin_arg)?;
        let env = CleanMachineEnv::new()?;
        env.save_session(&origin, SECRET_ACCESS_TOKEN)?;

        // 1. Stale --expected-version is rejected before prompting
        let child_stale_arg = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["domain", "release", "dom_rel", "--expected-version", "2"],
            None,
        )?;
        let (st, out, err) = child_stale_arg.wait_exit(Duration::from_secs(10))?;
        assert!(!st.success());
        assert!(out.is_empty());
        assert!(err.contains("stale expected version"));

        // 2. Recent-verification challenge exits non-zero without auto-retry and directs login + retry
        server.state.lock().expect("lock").override_mode =
            OverrideMode::RecentVerificationOnRelease;
        let mut child_stepup = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &[
                "domain",
                "release",
                "dom_rel",
                "--expected-version",
                "3",
                "--request-id",
                "req_rel_stepup",
            ],
            None,
        )?;
        child_stepup
            .stderr
            .wait_for("Type the canonical domain name", Duration::from_secs(5))?;
        child_stepup.send_line("rel.example.com")?;
        let (st, out, err) = child_stepup.wait_exit(Duration::from_secs(10))?;
        assert!(!st.success());
        assert!(out.is_empty());
        assert!(err.contains("recent verification"));
        assert!(err.contains("runewarp cloud login"));
        assert!(err.contains("--expected-version 3"));
        assert!(err.contains("--request-id req_rel_stepup"));
        let release_posts = server
            .state
            .lock()
            .expect("lock")
            .requests
            .iter()
            .filter(|r| r.method == "POST" && r.path == "/v1/domains/dom_rel/release")
            .count();
        assert_eq!(release_posts, 1, "must not auto-retry on step-up challenge");

        // 3. Replacement claim ID in release response is rejected
        server.state.lock().expect("lock").override_mode =
            OverrideMode::ReleaseReturnsReplacementId;
        let mut child_repl = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["domain", "release", "dom_rel", "--expected-version", "3"],
            None,
        )?;
        child_repl
            .stderr
            .wait_for("Type the canonical domain name", Duration::from_secs(5))?;
        child_repl.send_line("rel.example.com")?;
        let (st, out, err) = child_repl.wait_exit(Duration::from_secs(10))?;
        assert!(!st.success());
        assert!(out.is_empty());
        assert!(err.contains("dom_replacement_99"));
        assert!(err.contains("dom_rel"));

        // 4. Stale version in release response is rejected directly (not masked as UncertainReply)
        server.state.lock().expect("lock").override_mode = OverrideMode::ReleaseReturnsStaleVersion;
        let mut child_stale_resp = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["domain", "release", "dom_rel", "--expected-version", "3"],
            None,
        )?;
        child_stale_resp
            .stderr
            .wait_for("Type the canonical domain name", Duration::from_secs(5))?;
        child_stale_resp.send_line("rel.example.com")?;
        let (st, out, err) = child_stale_resp.wait_exit(Duration::from_secs(10))?;
        assert!(!st.success());
        assert!(out.is_empty());
        assert!(err.contains("refusing stale Domain response"));
        assert!(err.contains("older than expected_version"));

        // 5. Concurrent version drift during confirmation is rejected at pre-commit recheck
        {
            let mut g = server.state.lock().expect("lock");
            g.override_mode = OverrideMode::Normal;
            g.get_counts.clear();
            g.bump_version_on_second_get = Some("dom_rel".to_owned());
        }
        let mut child_drift = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["domain", "release", "dom_rel", "--expected-version", "3"],
            None,
        )?;
        child_drift
            .stderr
            .wait_for("Type the canonical domain name", Duration::from_secs(5))?;
        child_drift.send_line("rel.example.com")?;
        let (st, out, err) = child_drift.wait_exit(Duration::from_secs(10))?;
        assert!(!st.success());
        assert!(out.is_empty());
        assert!(err.contains("changed while confirming"));

        // 6. Successful release with 503 recovery preserving Idempotency-Key and strict stderr-only prompts + JSON stdout
        {
            let mut g = server.state.lock().expect("lock");
            g.bump_version_on_second_get = None;
            g.fail_release_with_503 = 1;
            g.requests.clear();
        }
        let mut child_ok = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &[
                "domain",
                "release",
                "dom_rel",
                "--expected-version",
                "4",
                "--request-id",
                "req_rel_ok_1",
                "--json",
            ],
            None,
        )?;
        child_ok
            .stderr
            .wait_for("Type the canonical domain name", Duration::from_secs(5))?;
        child_ok.send_line("rel.example.com")?;
        let (st, out, err) = child_ok.wait_exit(Duration::from_secs(10))?;
        assert!(st.success(), "stderr: {err}");
        // Prompts went to stderr only; stdout is strictly one secret-free JSON value
        assert!(err.contains("You are about to explicitly release"));
        assert!(!out.contains("Type the canonical domain name"));
        assert!(!out.contains(SECRET_ACCESS_TOKEN));
        let parsed: Value = serde_json::from_str(&out)?;
        assert_eq!(parsed["request_id"], "req_rel_ok_1");
        assert_eq!(parsed["enforcement"], "enforced");
        assert_eq!(parsed["domain"]["id"], "dom_rel");
        assert_eq!(parsed["domain"]["version"], 5);
        assert_eq!(parsed["domain"]["proof_state"], "released");

        // Verify both attempts carried the exact original Idempotency-Key
        let release_keys: Vec<Option<String>> = server
            .state
            .lock()
            .expect("lock")
            .requests
            .iter()
            .filter(|r| r.method == "POST" && r.path == "/v1/domains/dom_rel/release")
            .map(|r| r.idempotency_key.clone())
            .collect();
        assert_eq!(
            release_keys,
            vec![
                Some("req_rel_ok_1".to_owned()),
                Some("req_rel_ok_1".to_owned())
            ]
        );

        // 7. Manual retry with original pre-release --expected-version 4 and --request-id req_rel_ok_1
        //    after the server already committed the release (version is now 5, proof_state=released)
        //    replays POST /release and recovers cleanly instead of failing with VersionConflict.
        server.state.lock().expect("lock").requests.clear();
        let child_manual_retry = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &[
                "domain",
                "release",
                "dom_rel",
                "--expected-version",
                "4",
                "--request-id",
                "req_rel_ok_1",
                "--json",
            ],
            None,
        )?;
        let (st, out, err) = child_manual_retry.wait_exit(Duration::from_secs(10))?;
        assert!(st.success(), "stderr: {err}");
        let recovered: Value = serde_json::from_str(&out)?;
        assert_eq!(recovered["request_id"], "req_rel_ok_1");
        assert_eq!(recovered["domain"]["version"], 5);
        assert_eq!(recovered["domain"]["proof_state"], "released");
        let replayed_posts = server
            .state
            .lock()
            .expect("lock")
            .requests
            .iter()
            .filter(|r| r.method == "POST" && r.path == "/v1/domains/dom_rel/release")
            .count();
        assert_eq!(
            replayed_posts, 1,
            "manual retry must replay POST /release for server-side idempotency validation"
        );

        // 8. An unrelated --request-id against an already-released claim must NOT blindly succeed on GET.
        let child_bad_retry = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &[
                "domain",
                "release",
                "dom_rel",
                "--expected-version",
                "4",
                "--request-id",
                "req_unrelated_999",
            ],
            None,
        )?;
        let (st, out, err) = child_bad_retry.wait_exit(Duration::from_secs(10))?;
        assert!(!st.success());
        assert!(out.is_empty());
        assert!(err.contains("stale expected version") || err.contains("request ID"));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enforces_redirect_refusal_reflected_secret_and_auth_classification() -> TestResult {
        let host = "cloud.domain.test";
        let mut state = FixtureState::new();
        state.insert_domain(FixtureDomain::new_root_only("dom_01", "app.example.com"));
        let server = start_server(host, state).await?;
        let origin_arg = format!("{host}:{}", server.addr.port());
        let origin = ManagementOrigin::parse(&origin_arg)?;
        let env = CleanMachineEnv::new()?;
        env.save_session(&origin, SECRET_ACCESS_TOKEN)?;

        // Redirect refusal
        server.state.lock().expect("lock").override_mode = OverrideMode::RedirectOnList;
        let redir = env
            .command(&server)
            .args(["cloud", "--cloud", &origin_arg, "domain", "list", "--json"])
            .output()?;
        assert!(!redir.status.success());
        assert!(redir.stdout.is_empty());
        assert!(String::from_utf8(redir.stderr)?.contains("redirects are refused"));

        // 403 AccessDenied
        server.state.lock().expect("lock").override_mode = OverrideMode::ForbiddenAccessDenied;
        let forb = env
            .command(&server)
            .args(["cloud", "--cloud", &origin_arg, "domain", "list"])
            .output()?;
        assert!(!forb.status.success());
        assert!(forb.stdout.is_empty());
        assert!(String::from_utf8(forb.stderr)?.contains("access denied"));

        // Reflected secret refusal
        server.state.lock().expect("lock").override_mode = OverrideMode::ReflectedSecretOnShow;
        let refl = env
            .command(&server)
            .args([
                "cloud",
                "--cloud",
                &origin_arg,
                "domain",
                "show",
                "dom_01",
                "--json",
            ])
            .output()?;
        assert!(!refl.status.success());
        assert!(refl.stdout.is_empty());
        let refl_err = String::from_utf8(refl.stderr)?;
        assert!(refl_err.contains("reflected the active bearer token"));
        assert!(!refl_err.contains(SECRET_ACCESS_TOKEN));

        // 401 Unauthorized
        server.state.lock().expect("lock").expected_token = "different_token".to_owned();
        let unauth = env
            .command(&server)
            .args(["cloud", "--cloud", &origin_arg, "domain", "list"])
            .output()?;
        assert!(!unauth.status.success());
        assert!(unauth.stdout.is_empty());
        assert!(String::from_utf8(unauth.stderr)?.contains("unauthorized or revoked"));
        Ok(())
    }
}
