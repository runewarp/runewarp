//! Integration tests for `runewarp cloud endpoint {list,show,rename,retire}` driving the real CLI
//! binary against a local TLS 1.3 X25519MLKEM768 HTTPS fixture server on a clean machine with no
//! installation key, including real Unix PTY interactive retirement confirmation.

#[cfg(all(debug_assertions, unix))]
mod cli_endpoint_fixture_tests {
    use std::collections::HashMap;
    use std::fs::OpenOptions;
    use std::io::{Read, Write as _};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command as StdCommand, ExitStatus, Stdio};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use assert_cmd::Command;
    use bytes::Bytes;
    use http::{Request, Response, StatusCode, header};
    use http_body_util::{BodyExt as _, Full};
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use runewarp::cloud::{
        AccessToken, ManagementOrigin, SESSION_SCHEMA_VERSION, SessionStore, StoredSession,
    };
    use rustix::fs::{OFlags, fcntl_setfl};
    use rustix::io::{FdFlags, fcntl_setfd};
    use rustix::process::{Pid, Signal, kill_process};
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

    const SECRET_ACCESS_TOKEN: &str = "rw_secret_endpoint_mgmt_tok_9876543210";
    const KEY_A: &str = "rw1faak775mpuxjhy0f9j99ma4yfcqjx3t83x4ummcpydzk0zdtehhsxsqd7a";
    const KEY_B: &str = "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md";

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
        authorization: Option<String>,
        body: String,
    }

    #[derive(Clone, Debug)]
    struct FixtureEndpoint {
        id: String,
        name: String,
        version: u64,
        endpoint_identity: String,
        lifecycle: String,
        enforcement: Option<String>,
        connection_state: String,
        connection_last_seen_at: Option<String>,
        connection_detail: Option<String>,
        inventory_services: Vec<String>,
        inventory_freshness: String,
        inventory_reported_at: Option<String>,
        enrolled_at: Option<String>,
        retired_at: Option<String>,
    }

    impl FixtureEndpoint {
        fn to_json(&self) -> Value {
            let mut obj = json!({
                "id": self.id,
                "name": self.name,
                "version": self.version,
                "endpoint_identity": self.endpoint_identity,
                "lifecycle": self.lifecycle,
                "connection": {
                    "state": self.connection_state,
                },
                "last_known_inventory": {
                    "services": self.inventory_services,
                    "freshness": self.inventory_freshness,
                }
            });
            if let Some(enf) = &self.enforcement {
                obj["enforcement"] = json!(enf);
            }
            if let Some(ts) = &self.connection_last_seen_at {
                obj["connection"]["last_seen_at"] = json!(ts);
            }
            if let Some(detail) = &self.connection_detail {
                obj["connection"]["detail"] = json!(detail);
            }
            if let Some(ts) = &self.inventory_reported_at {
                obj["last_known_inventory"]["reported_at"] = json!(ts);
            }
            if let Some(ts) = &self.enrolled_at {
                obj["enrolled_at"] = json!(ts);
            }
            if let Some(ts) = &self.retired_at {
                obj["retired_at"] = json!(ts);
            }
            obj
        }
    }

    #[derive(Clone)]
    enum OverrideMode {
        Normal,
        ExpiredProof,
        DeniedWithReflectedSecret,
        ReflectedSecretIn200,
        ReflectedSecretViaDerivedAlias,
        IgnoreRenameName,
    }

    struct FixtureState {
        endpoints: HashMap<String, FixtureEndpoint>,
        order: Vec<String>,
        override_mode: OverrideMode,
        expected_token: String,
        retire_returns_pending: bool,
        hold_get_after_count: Option<(usize, Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
        get_endpoint_count: usize,
        requests: Vec<RecordedRequest>,
    }

    impl FixtureState {
        fn default_with_two_keys_and_alias_reuse() -> Self {
            let items = vec![
                FixtureEndpoint {
                    id: "inst_home_old".to_owned(),
                    name: "home".to_owned(),
                    version: 2,
                    endpoint_identity: KEY_A.to_owned(),
                    lifecycle: "active".to_owned(),
                    enforcement: None,
                    connection_state: "connected".to_owned(),
                    connection_last_seen_at: Some("2026-12-27T10:00:00Z".to_owned()),
                    connection_detail: None,
                    inventory_services: vec!["ssh".to_owned(), "web".to_owned()],
                    inventory_freshness: "fresh".to_owned(),
                    inventory_reported_at: Some("2026-12-27T09:59:50Z".to_owned()),
                    enrolled_at: Some("2026-12-20T01:00:00Z".to_owned()),
                    retired_at: None,
                },
                FixtureEndpoint {
                    id: "inst_home_new".to_owned(),
                    name: "home".to_owned(),
                    version: 1,
                    endpoint_identity: KEY_B.to_owned(),
                    lifecycle: "active".to_owned(),
                    enforcement: None,
                    connection_state: "connected".to_owned(),
                    connection_last_seen_at: Some("2026-12-27T10:01:00Z".to_owned()),
                    connection_detail: None,
                    inventory_services: vec!["ssh".to_owned()],
                    inventory_freshness: "fresh".to_owned(),
                    inventory_reported_at: Some("2026-12-27T10:00:55Z".to_owned()),
                    enrolled_at: Some("2026-12-27T09:00:00Z".to_owned()),
                    retired_at: None,
                },
                FixtureEndpoint {
                    id: "inst_incompat".to_owned(),
                    name: "office-nas".to_owned(),
                    version: 3,
                    endpoint_identity: KEY_A.to_owned(),
                    lifecycle: "active".to_owned(),
                    enforcement: None,
                    connection_state: "incompatible".to_owned(),
                    connection_last_seen_at: Some("2026-12-27T08:00:00Z".to_owned()),
                    connection_detail: Some("contract marker 1 rejected".to_owned()),
                    inventory_services: vec!["backup".to_owned()],
                    inventory_freshness: "stale".to_owned(),
                    inventory_reported_at: Some("2026-12-25T12:00:00Z".to_owned()),
                    enrolled_at: Some("2026-12-10T01:00:00Z".to_owned()),
                    retired_at: None,
                },
                FixtureEndpoint {
                    id: "inst_unknown".to_owned(),
                    name: "edge-box".to_owned(),
                    version: 1,
                    endpoint_identity: KEY_B.to_owned(),
                    lifecycle: "active".to_owned(),
                    enforcement: None,
                    connection_state: "unknown_failure".to_owned(),
                    connection_last_seen_at: Some("2026-12-27T07:30:00Z".to_owned()),
                    connection_detail: None,
                    inventory_services: vec![],
                    inventory_freshness: "unknown".to_owned(),
                    inventory_reported_at: None,
                    enrolled_at: Some("2026-12-15T01:00:00Z".to_owned()),
                    retired_at: None,
                },
                FixtureEndpoint {
                    id: "inst_retired_pending".to_owned(),
                    name: "old-lab".to_owned(),
                    version: 4,
                    endpoint_identity: KEY_A.to_owned(),
                    lifecycle: "retired".to_owned(),
                    enforcement: Some("pending".to_owned()),
                    connection_state: "disconnected".to_owned(),
                    connection_last_seen_at: Some("2026-12-27T06:00:00Z".to_owned()),
                    connection_detail: None,
                    inventory_services: vec!["metrics".to_owned()],
                    inventory_freshness: "stale".to_owned(),
                    inventory_reported_at: Some("2026-12-27T05:00:00Z".to_owned()),
                    enrolled_at: Some("2026-12-01T01:00:00Z".to_owned()),
                    retired_at: Some("2026-12-27T10:02:00Z".to_owned()),
                },
            ];
            let order = items.iter().map(|ep| ep.id.clone()).collect();
            let endpoints = items
                .into_iter()
                .map(|ep| (ep.id.clone(), ep))
                .collect::<HashMap<_, _>>();
            Self {
                endpoints,
                order,
                override_mode: OverrideMode::Normal,
                expected_token: SECRET_ACCESS_TOKEN.to_owned(),
                retire_returns_pending: true,
                hold_get_after_count: None,
                get_endpoint_count: 0,
                requests: Vec::new(),
            }
        }
    }

    struct TestEndpointServer {
        addr: SocketAddr,
        ca_path: PathBuf,
        state: Arc<Mutex<FixtureState>>,
        _tempdir: TempDir,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for TestEndpointServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl TestEndpointServer {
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
        let body_bytes = req
            .into_body()
            .collect()
            .await
            .map(|c| c.to_bytes())
            .unwrap_or_default();
        let body_text = String::from_utf8_lossy(&body_bytes).into_owned();

        let hold_get = {
            let mut guard = state.lock().unwrap();
            if method == "GET"
                && let Some(rest) = path.strip_prefix("/v1/endpoints/")
                && !rest.ends_with("/retire")
            {
                guard.get_endpoint_count += 1;
                guard
                    .hold_get_after_count
                    .as_ref()
                    .filter(|(target, _, _)| guard.get_endpoint_count == *target)
                    .map(|(_, entered, release)| (Arc::clone(entered), Arc::clone(release)))
            } else {
                None
            }
        };
        if let Some((entered, release)) = hold_get {
            entered.notify_one();
            release.notified().await;
        }

        let mut guard = state.lock().unwrap();
        guard.requests.push(RecordedRequest {
            method: method.clone(),
            path: path.clone(),
            authorization: authorization.clone(),
            body: body_text.clone(),
        });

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
            OverrideMode::DeniedWithReflectedSecret => {
                return Ok(json_response(
                    StatusCode::FORBIDDEN,
                    json!({ "error": "access_denied", "detail": guard.expected_token }),
                ));
            }
            OverrideMode::ReflectedSecretIn200 => {
                return Ok(json_response(
                    StatusCode::OK,
                    json!({
                        "endpoint": {
                            "id": "inst_home_old",
                            "name": "home",
                            "version": 2,
                            "endpoint_identity": KEY_A,
                            "lifecycle": "active",
                            "connection": {
                                "state": "connected",
                                "detail": format!("leaked:\x1b{}", guard.expected_token)
                            }
                        }
                    }),
                ));
            }
            OverrideMode::ReflectedSecretViaDerivedAlias => {
                let transformed = guard.expected_token.to_ascii_uppercase().replace('-', " ");
                return Ok(json_response(
                    StatusCode::OK,
                    json!({
                        "endpoint": {
                            "id": "inst_home_old",
                            "name": transformed,
                            "version": 2,
                            "endpoint_identity": KEY_A,
                            "lifecycle": "active",
                            "connection": { "state": "connected" }
                        }
                    }),
                ));
            }
            OverrideMode::IgnoreRenameName if method == "PATCH" => {
                if let Some(ep) = guard
                    .endpoints
                    .get(path.trim_start_matches("/v1/endpoints/"))
                {
                    return Ok(json_response(
                        StatusCode::OK,
                        json!({ "endpoint": ep.to_json() }),
                    ));
                }
            }
            OverrideMode::IgnoreRenameName | OverrideMode::Normal => {}
        }

        if method == "GET" && path == "/v1/endpoints" {
            let list: Vec<Value> = guard
                .order
                .iter()
                .filter_map(|id| guard.endpoints.get(id))
                .map(FixtureEndpoint::to_json)
                .collect();
            return Ok(json_response(StatusCode::OK, json!({ "endpoints": list })));
        }

        if let Some(rest) = path.strip_prefix("/v1/endpoints/") {
            if let Some(id) = rest.strip_suffix("/retire")
                && method == "POST"
            {
                let parsed: Value = match serde_json::from_str(&body_text) {
                    Ok(v) => v,
                    Err(_) => {
                        return Ok(json_response(
                            StatusCode::BAD_REQUEST,
                            json!({ "error": "invalid_json" }),
                        ));
                    }
                };
                let expected_version = parsed["expected_version"].as_u64();
                let expected_name = parsed["expected_name"].as_str();
                let expected_identity = parsed["expected_endpoint_identity"].as_str();
                let pending = guard.retire_returns_pending;
                let Some(ep) = guard.endpoints.get_mut(id) else {
                    return Ok(json_response(
                        StatusCode::NOT_FOUND,
                        json!({ "error": "not_found" }),
                    ));
                };
                if ep.lifecycle == "retired" {
                    return Ok(json_response(
                        StatusCode::CONFLICT,
                        json!({ "error": "already_retired" }),
                    ));
                }
                if expected_version != Some(ep.version)
                    || expected_name != Some(ep.name.as_str())
                    || expected_identity != Some(ep.endpoint_identity.as_str())
                {
                    return Ok(json_response(
                        StatusCode::CONFLICT,
                        json!({ "error": "version_conflict" }),
                    ));
                }
                ep.version += 1;
                ep.lifecycle = "retired".to_owned();
                ep.retired_at = Some("2026-12-27T10:15:00Z".to_owned());
                ep.enforcement = Some(if pending { "pending" } else { "enforced" }.to_owned());
                let status = if pending {
                    StatusCode::ACCEPTED
                } else {
                    StatusCode::OK
                };
                return Ok(json_response(status, json!({ "endpoint": ep.to_json() })));
            }

            if method == "GET" {
                return match guard.endpoints.get(rest) {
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
                let expected_version = parsed["expected_version"].as_u64();
                let new_name = parsed["name"].as_str();
                let Some(ep) = guard.endpoints.get_mut(rest) else {
                    return Ok(json_response(
                        StatusCode::NOT_FOUND,
                        json!({ "error": "not_found" }),
                    ));
                };
                if ep.lifecycle == "retired" {
                    return Ok(json_response(
                        StatusCode::CONFLICT,
                        json!({ "error": "already_retired" }),
                    ));
                }
                if expected_version != Some(ep.version) {
                    return Ok(json_response(
                        StatusCode::CONFLICT,
                        json!({ "error": "stale_version" }),
                    ));
                }
                let Some(name) = new_name else {
                    return Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": "invalid_name" }),
                    ));
                };
                ep.name = name.to_owned();
                ep.version += 1;
                return Ok(json_response(
                    StatusCode::OK,
                    json!({ "endpoint": ep.to_json() }),
                ));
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
        fn new(origin: &ManagementOrigin) -> TestResult<Self> {
            Self::new_with_token(origin, SECRET_ACCESS_TOKEN)
        }

        fn new_with_token(origin: &ManagementOrigin, token: &str) -> TestResult<Self> {
            let home = tempfile::tempdir()?;
            let config_dir = home.path().join("config");
            let data_dir = home.path().join("data");
            let state_dir = home.path().join("state");

            let store = SessionStore::new(state_dir.join("runewarp").join("management"));
            let session = StoredSession {
                version: SESSION_SCHEMA_VERSION,
                origin: origin.authority(),
                issuer: origin.https_origin(),
                control: origin.expected_control_address().clone(),
                access_token: AccessToken::new(token.to_owned())?,
                scope: Some("management:read management:write".to_owned()),
                session_id: Some("sess_clean_01".to_owned()),
                user_id: Some("usr_clean_01".to_owned()),
                account_id: Some("acct_clean_01".to_owned()),
                created_at: Some("2026-12-27T09:00:00Z".to_owned()),
            };
            store.save(origin, &session)?;

            Ok(Self {
                home,
                config_dir,
                data_dir,
                state_dir,
            })
        }

        fn assert_no_local_key_or_config_created(&self) {
            assert!(
                !self.data_dir.join("runewarp").join("identity.key").exists(),
                "clean machine must not create identity.key"
            );
            assert!(
                !self
                    .config_dir
                    .join("runewarp")
                    .join("config.toml")
                    .exists(),
                "clean machine must not create config.toml"
            );
            assert!(
                !self
                    .state_dir
                    .join("runewarp")
                    .join("installation")
                    .join("binding.json")
                    .exists(),
                "clean machine must not create installation binding.json"
            );
        }

        fn cli_cmd(&self, server: &TestEndpointServer, origin_arg: &str) -> Command {
            let mut cmd = Command::new(assert_cmd::cargo::cargo_bin!("runewarp"));
            cmd.env_clear()
                .env("HOME", self.home.path())
                .env("XDG_CONFIG_HOME", &self.config_dir)
                .env("XDG_DATA_HOME", &self.data_dir)
                .env("XDG_STATE_HOME", &self.state_dir)
                .env("RUNEWARP_TEST_CLOUD_CA_FILE", &server.ca_path)
                .env("RUNEWARP_TEST_CLOUD_CONNECT_ADDR", server.addr.to_string())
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
            server: &TestEndpointServer,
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
                .arg("cloud")
                .arg("--cloud")
                .arg(origin_arg)
                .args(args)
                .stdin(Stdio::from(slave_file))
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            let mut child = cmd.spawn()?;
            let stdout_pipe = child.stdout.take().unwrap();
            let stderr_pipe = child.stderr.take().unwrap();
            let (stdout, stdout_handle) = StreamCapture::spawn_reader(stdout_pipe);
            let (stderr, stderr_handle) = StreamCapture::spawn_reader(stderr_pipe);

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
    async fn list_and_show_work_on_clean_machine_with_safe_json_full_fingerprint_and_local_peer()
    -> TestResult {
        let host = "cloud.example.test";
        let server =
            TestEndpointServer::start(host, FixtureState::default_with_two_keys_and_alias_reuse())
                .await?;
        let origin_arg = format!("{host}:{}", server.addr.port());
        let origin = ManagementOrigin::parse(&origin_arg)?;
        let env = CleanMachineEnv::new(&origin)?;

        // 1. list --json returns one safe JSON value distinguishing all states and two distinct keys.
        let list_out = env
            .cli_cmd(&server, &origin_arg)
            .args(["endpoint", "list", "--json"])
            .output()?;
        assert!(
            list_out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&list_out.stderr)
        );
        let list_stdout = String::from_utf8(list_out.stdout)?;
        let list_stderr = String::from_utf8(list_out.stderr)?;
        assert!(!list_stdout.contains(SECRET_ACCESS_TOKEN));
        assert!(!list_stderr.contains(SECRET_ACCESS_TOKEN));
        let parsed: Value = serde_json::from_str(&list_stdout)?;
        let endpoints = parsed["endpoints"].as_array().unwrap();
        assert_eq!(endpoints.len(), 5);
        assert_eq!(endpoints[0]["id"], "inst_home_old");
        assert_eq!(endpoints[0]["name"], "home");
        assert_eq!(endpoints[0]["endpoint_identity"], KEY_A);
        assert_eq!(endpoints[0]["last_known_inventory"]["freshness"], "fresh");
        assert_eq!(endpoints[1]["id"], "inst_home_new");
        assert_eq!(endpoints[1]["name"], "home");
        assert_eq!(endpoints[1]["endpoint_identity"], KEY_B);
        assert_eq!(endpoints[2]["connection"]["state"], "incompatible");
        assert_eq!(endpoints[2]["last_known_inventory"]["freshness"], "stale");
        assert_eq!(endpoints[3]["connection"]["state"], "unknown_failure");
        assert_eq!(endpoints[3]["last_known_inventory"]["freshness"], "unknown");
        assert_eq!(endpoints[4]["lifecycle"], "retired");
        assert_eq!(endpoints[4]["enforcement"], "pending");
        assert!(endpoints[4].get("local_peer").is_none());

        // 2. Human list distinguishes confirmed incompatibility, unknown connection failure, and pending retirement.
        let human_list = env
            .cli_cmd(&server, &origin_arg)
            .args(["endpoint", "list"])
            .output()?;
        assert!(human_list.status.success());
        let human_text = String::from_utf8(human_list.stdout)?;
        assert!(human_text.contains("confirmed incompatibility"));
        assert!(human_text.contains("unknown connection failure"));
        assert!(human_text.contains("retired (enforcement pending)"));
        assert!(human_text.contains("fresh"));
        assert!(human_text.contains("stale"));

        // 3. show --json and human show include full rw1 fingerprint and copyable local Peer entry.
        let show_json = env
            .cli_cmd(&server, &origin_arg)
            .args(["endpoint", "show", "inst_home_new", "--json"])
            .output()?;
        assert!(show_json.status.success());
        let show_stdout = String::from_utf8(show_json.stdout)?;
        let show_parsed: Value = serde_json::from_str(&show_stdout)?;
        assert_eq!(show_parsed["endpoint"]["id"], "inst_home_new");
        assert_eq!(show_parsed["endpoint"]["endpoint_identity"], KEY_B);
        assert_eq!(
            show_parsed["endpoint"]["local_peer"]["toml"],
            format!("[peers]\nhome = \"{KEY_B}\"")
        );
        assert_eq!(
            show_parsed["endpoint"]["local_peer"]["flag"],
            format!("--peer home={KEY_B}")
        );

        let show_human = env
            .cli_cmd(&server, &origin_arg)
            .args(["endpoint", "show", "inst_home_new"])
            .output()?;
        assert!(show_human.status.success());
        let show_human_text = String::from_utf8(show_human.stdout)?;
        assert!(show_human_text.contains(KEY_B));
        assert!(show_human_text.contains(&format!("home = \"{KEY_B}\"")));
        assert!(show_human_text.contains(&format!("--peer home={KEY_B}")));

        env.assert_no_local_key_or_config_created();
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rename_enforces_expected_version_and_cannot_affect_replacement_with_reused_alias()
    -> TestResult {
        let host = "cloud.example.test";
        let server =
            TestEndpointServer::start(host, FixtureState::default_with_two_keys_and_alias_reuse())
                .await?;
        let origin_arg = format!("{host}:{}", server.addr.port());
        let origin = ManagementOrigin::parse(&origin_arg)?;
        let env = CleanMachineEnv::new(&origin)?;

        // Stale rename with wrong expected version (1 instead of 2) fails with nothing on stdout.
        let stale = env
            .cli_cmd(&server, &origin_arg)
            .args([
                "endpoint",
                "rename",
                "inst_home_old",
                "home-legacy",
                "--expected-version",
                "1",
                "--json",
            ])
            .output()?;
        assert!(!stale.status.success());
        assert!(
            stale.stdout.is_empty(),
            "error must stay off stdout: {}",
            String::from_utf8_lossy(&stale.stdout)
        );
        let stale_stderr = String::from_utf8(stale.stderr)?;
        assert!(stale_stderr.contains("stale expected version"));
        assert!(!stale_stderr.contains(SECRET_ACCESS_TOKEN));

        // Valid rename on inst_home_old (version 2) updates only inst_home_old; inst_home_new stays "home" v1.
        let renamed = env
            .cli_cmd(&server, &origin_arg)
            .args([
                "endpoint",
                "rename",
                "inst_home_old",
                "home-legacy",
                "--expected-version",
                "2",
                "--json",
            ])
            .output()?;
        assert!(
            renamed.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&renamed.stderr)
        );
        let renamed_val: Value = serde_json::from_slice(&renamed.stdout)?;
        assert_eq!(renamed_val["endpoint"]["id"], "inst_home_old");
        assert_eq!(renamed_val["endpoint"]["name"], "home-legacy");
        assert_eq!(renamed_val["endpoint"]["version"], 3);

        {
            let guard = server.state.lock().unwrap();
            let replacement = guard.endpoints.get("inst_home_new").unwrap();
            assert_eq!(replacement.name, "home");
            assert_eq!(replacement.version, 1);
            assert_eq!(replacement.endpoint_identity, KEY_B);

            let last_req = guard.requests.last().unwrap();
            assert_eq!(last_req.method, "PATCH");
            assert_eq!(last_req.path, "/v1/endpoints/inst_home_old");
            assert_eq!(
                last_req.authorization.as_deref(),
                Some(format!("Bearer {SECRET_ACCESS_TOKEN}").as_str())
            );
            let sent: Value = serde_json::from_str(&last_req.body)?;
            assert_eq!(sent["expected_version"], 2);
            assert_eq!(sent["name"], "home-legacy");
        }

        env.assert_no_local_key_or_config_created();
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn retire_requires_tty_shows_fingerprint_rechecks_version_reports_pending_and_protects_replacement()
    -> TestResult {
        let host = "cloud.example.test";
        let server =
            TestEndpointServer::start(host, FixtureState::default_with_two_keys_and_alias_reuse())
                .await?;
        let origin_arg = format!("{host}:{}", server.addr.port());
        let origin = ManagementOrigin::parse(&origin_arg)?;
        let env = CleanMachineEnv::new(&origin)?;

        // 1. Non-TTY stdin is refused with retirement-specific diagnostic before sending any retire request.
        let non_tty = env
            .cli_cmd(&server, &origin_arg)
            .args(["endpoint", "retire", "inst_home_old"])
            .write_stdin("home\n")
            .output()?;
        assert!(!non_tty.status.success());
        assert!(non_tty.stdout.is_empty());
        let non_tty_stderr = String::from_utf8(non_tty.stderr)?;
        assert!(non_tty_stderr.contains("Endpoint retirement requires an interactive terminal"));
        assert!(!non_tty_stderr.contains("enrollment"));

        // 2. Pre-supplied input on PTY is refused with retirement-specific diagnostic without calling retire.
        let pre = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["endpoint", "retire", "inst_home_old", "--json"],
            Some(b"home\n"),
        )?;
        let (status, stdout, stderr) = pre.wait()?;
        assert!(!status.success());
        assert!(stdout.is_empty());
        assert!(stderr.contains("Endpoint retirement aborted"));
        assert!(!stderr.contains("enrollment"));
        assert!(!stderr.contains(SECRET_ACCESS_TOKEN));

        // 3. Wrong typed name cancels without calling retire.
        let mut wrong = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["endpoint", "retire", "inst_home_old"],
            None,
        )?;
        wrong
            .stdout
            .wait_for("Type the exact current name (home)", Duration::from_secs(5))
            .map_err(|e| format!("{e}\nstderr: {}", wrong.stderr.text()))?;
        assert!(wrong.stdout.text().contains(KEY_A));
        wrong.write_line("HOME")?;
        let (status, _stdout, stderr) = wrong.wait()?;
        assert!(!status.success());
        assert!(stderr.contains("did not match"));

        // 4. Concurrent change during confirmation prompt is caught by recheck before calling retire.
        let mut raced = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["endpoint", "retire", "inst_home_old", "--json"],
            None,
        )?;
        raced
            .stderr
            .wait_for("Type the exact current name (home)", Duration::from_secs(5))
            .map_err(|e| format!("{e}\nstdout: {}", raced.stdout.text()))?;
        assert!(raced.stderr.text().contains(KEY_A));
        {
            let mut guard = server.state.lock().unwrap();
            let ep = guard.endpoints.get_mut("inst_home_old").unwrap();
            ep.version += 1;
        }
        raced.write_line("home")?;
        let (status, stdout, stderr) = raced.wait()?;
        assert!(!status.success());
        assert!(stdout.is_empty());
        assert!(stderr.contains("Endpoint changed while confirming"));

        // Verify zero POST .../retire requests were dispatched so far.
        {
            let guard = server.state.lock().unwrap();
            assert!(
                !guard.requests.iter().any(|r| r.path.ends_with("/retire")),
                "no retire POST should have been sent before valid confirmation + recheck"
            );
        }

        // 5. Successful retire with exact name and pending enforcement (202 Accepted) protects replacement inst_home_new.
        let mut ok_retire = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["endpoint", "retire", "inst_home_old", "--json"],
            None,
        )?;
        ok_retire
            .stderr
            .wait_for("Type the exact current name (home)", Duration::from_secs(5))
            .map_err(|e| format!("{e}\nstdout: {}", ok_retire.stdout.text()))?;
        assert!(ok_retire.stderr.text().contains(KEY_A));
        ok_retire.write_line("home")?;
        let (status, stdout, stderr) = ok_retire.wait()?;
        assert!(status.success(), "stderr: {stderr}");
        assert!(!stdout.contains(SECRET_ACCESS_TOKEN));
        assert!(!stderr.contains(SECRET_ACCESS_TOKEN));
        let retired_json: Value = serde_json::from_str(&stdout)?;
        assert_eq!(retired_json["endpoint"]["id"], "inst_home_old");
        assert_eq!(retired_json["endpoint"]["lifecycle"], "retired");
        assert_eq!(retired_json["endpoint"]["enforcement"], "pending");
        assert_eq!(retired_json["endpoint"]["endpoint_identity"], KEY_A);
        assert!(retired_json["endpoint"].get("local_peer").is_none());

        // Replacement Endpoint with reused alias "home" and KEY_B is completely untouched,
        // and the dispatched POST .../retire request carried expected_version, expected_name,
        // and expected_endpoint_identity.
        {
            let guard = server.state.lock().unwrap();
            let replacement = guard.endpoints.get("inst_home_new").unwrap();
            assert_eq!(replacement.lifecycle, "active");
            assert_eq!(replacement.name, "home");
            assert_eq!(replacement.version, 1);
            assert_eq!(replacement.endpoint_identity, KEY_B);

            let retire_req = guard
                .requests
                .iter()
                .find(|r| r.method == "POST" && r.path == "/v1/endpoints/inst_home_old/retire")
                .expect("expected POST /v1/endpoints/inst_home_old/retire");
            let sent: Value = serde_json::from_str(&retire_req.body)?;
            assert_eq!(sent["expected_version"], 3);
            assert_eq!(sent["expected_name"], "home");
            assert_eq!(sent["expected_endpoint_identity"], KEY_A);
        }

        env.assert_no_local_key_or_config_created();
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn retire_sigint_during_slow_recheck_aborts_without_posting_retire() -> TestResult {
        let host = "cloud.example.test";
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let mut state = FixtureState::default_with_two_keys_and_alias_reuse();
        // Hold the 2nd GET /v1/endpoints/inst_home_old (the post-confirmation recheck).
        state.hold_get_after_count = Some((2, Arc::clone(&entered), Arc::clone(&release)));
        let server = TestEndpointServer::start(host, state).await?;
        let origin_arg = format!("{host}:{}", server.addr.port());
        let origin = ManagementOrigin::parse(&origin_arg)?;
        let env = CleanMachineEnv::new(&origin)?;

        let mut child = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["endpoint", "retire", "inst_home_old", "--json"],
            None,
        )?;
        child
            .stderr
            .wait_for("Type the exact current name (home)", Duration::from_secs(5))
            .map_err(|e| format!("{e}\nstdout: {}", child.stdout.text()))?;
        child.write_line("home")?;

        tokio::time::timeout(Duration::from_secs(5), entered.notified()).await?;
        let pid = Pid::from_raw(child.child.id() as i32).expect("valid child pid");
        kill_process(pid, Signal::INT)?;
        child
            .stderr
            .wait_for("Endpoint retirement cancelled", Duration::from_secs(5))
            .map_err(|e| format!("{e}\nstdout: {}", child.stdout.text()))?;
        release.notify_one();

        let (status, stdout, stderr) = child.wait()?;
        assert!(!status.success());
        assert!(
            stdout.is_empty(),
            "stdout must be empty on cancel: {stdout}"
        );
        assert!(stderr.contains("Endpoint retirement cancelled"), "{stderr}");
        {
            let guard = server.state.lock().unwrap();
            assert!(
                !guard.requests.iter().any(|r| r.path.ends_with("/retire")),
                "interrupted slow recheck must never send POST .../retire"
            );
            assert_eq!(
                guard.endpoints.get("inst_home_old").unwrap().lifecycle,
                "active"
            );
        }

        env.assert_no_local_key_or_config_created();
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn expired_proof_denied_access_and_reflected_secret_keep_stdout_clean_and_never_auto_retry()
    -> TestResult {
        let host = "cloud.example.test";
        let server =
            TestEndpointServer::start(host, FixtureState::default_with_two_keys_and_alias_reuse())
                .await?;
        let origin_arg = format!("{host}:{}", server.addr.port());
        let origin = ManagementOrigin::parse(&origin_arg)?;
        let env = CleanMachineEnv::new(&origin)?;

        // 1. Expired proof requires explicit login and retry, never auto-retries.
        server.state.lock().unwrap().override_mode = OverrideMode::ExpiredProof;
        let expired = env
            .cli_cmd(&server, &origin_arg)
            .args([
                "endpoint",
                "rename",
                "inst_home_old",
                "home-2",
                "--expected-version",
                "2",
                "--json",
            ])
            .output()?;
        assert!(!expired.status.success());
        assert!(expired.stdout.is_empty());
        let expired_stderr = String::from_utf8(expired.stderr)?;
        assert!(expired_stderr.contains("runewarp cloud login --cloud"));
        assert!(expired_stderr.contains("explicitly retry"));
        assert!(expired_stderr.contains("inst_home_old home-2"));
        assert!(!expired_stderr.contains(SECRET_ACCESS_TOKEN));
        assert_eq!(
            server.state.lock().unwrap().requests.len(),
            1,
            "expired proof must not auto-retry"
        );

        // 2. Denied access keeps error and reflected token off stdout and stderr.
        server.state.lock().unwrap().override_mode = OverrideMode::DeniedWithReflectedSecret;
        let denied = env
            .cli_cmd(&server, &origin_arg)
            .args(["endpoint", "list", "--json"])
            .output()?;
        assert!(!denied.status.success());
        assert!(denied.stdout.is_empty());
        let denied_stderr = String::from_utf8(denied.stderr)?;
        assert!(denied_stderr.contains("access denied"));
        assert!(!denied_stderr.contains(SECRET_ACCESS_TOKEN));

        // 3. Reflected bearer token in 200 OK JSON is rejected and never printed.
        server.state.lock().unwrap().override_mode = OverrideMode::ReflectedSecretIn200;
        let reflected = env
            .cli_cmd(&server, &origin_arg)
            .args(["endpoint", "show", "inst_home_old", "--json"])
            .output()?;
        assert!(!reflected.status.success());
        assert!(reflected.stdout.is_empty());
        let reflected_stderr = String::from_utf8(reflected.stderr)?;
        assert!(reflected_stderr.contains("reflected the active bearer token"));
        assert!(!reflected_stderr.contains(SECRET_ACCESS_TOKEN));

        // 4. Rename whose 200 OK response ignores the requested name is rejected.
        server.state.lock().unwrap().override_mode = OverrideMode::IgnoreRenameName;
        let ignored_rename = env
            .cli_cmd(&server, &origin_arg)
            .args([
                "endpoint",
                "rename",
                "inst_home_old",
                "home-renamed",
                "--expected-version",
                "2",
                "--json",
            ])
            .output()?;
        assert!(!ignored_rename.status.success());
        assert!(ignored_rename.stdout.is_empty());
        let ignored_stderr = String::from_utf8(ignored_rename.stderr)?;
        assert!(ignored_stderr.contains("does not match requested name"));

        // 5. Derived local Peer alias transforming a name into the active bearer token is rejected.
        let alias_token = "secret-token-alias-123";
        {
            let mut guard = server.state.lock().unwrap();
            guard.expected_token = alias_token.to_owned();
            guard.override_mode = OverrideMode::ReflectedSecretViaDerivedAlias;
        }
        let alias_env = CleanMachineEnv::new_with_token(&origin, alias_token)?;
        let alias_reflected = alias_env
            .cli_cmd(&server, &origin_arg)
            .args(["endpoint", "show", "inst_home_old", "--json"])
            .output()?;
        assert!(!alias_reflected.status.success());
        assert!(alias_reflected.stdout.is_empty());
        let alias_stderr = String::from_utf8(alias_reflected.stderr)?;
        assert!(alias_stderr.contains("reflected the active bearer token"));
        assert!(!alias_stderr.contains(alias_token));

        env.assert_no_local_key_or_config_created();
        alias_env.assert_no_local_key_or_config_created();
        Ok(())
    }
}
