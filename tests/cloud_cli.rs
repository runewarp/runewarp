//! Integration tests for `runewarp cloud login` driving the real CLI binary against local HTTPS
//! test servers, library-level timeout enforcement, and Static/independent Control coexistence
//! when `RUNEWARP_CLOUD` is exported.

use std::io::{BufRead, BufReader};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use assert_cmd::Command;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use runewarp::ControlTrust;
use runewarp::cloud::{
    ManagementClient, ManagementClientConfig, ManagementClientError, ManagementOrigin,
};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

struct SelfSignedTlsMaterial {
    ca_path: PathBuf,
    acceptor: TlsAcceptor,
    _tempdir: TempDir,
}

impl SelfSignedTlsMaterial {
    fn generate(host: &str, provider: CryptoProvider) -> TestResult<Self> {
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

        let mut tls_config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(cert_der, key_der)?;
        tls_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls_config));

        Ok(Self {
            ca_path,
            acceptor,
            _tempdir: tempdir,
        })
    }
}

/// CLI binary tests that rely on debug-only `RUNEWARP_TEST_CLOUD_*` trust and connect overrides.
#[cfg(debug_assertions)]
mod cli_fixture_tests {
    use std::collections::VecDeque;
    use std::convert::Infallible;
    use std::net::SocketAddr;
    use std::path::Path;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::Bytes;
    use http::{Request, Response, StatusCode, header};
    use http_body_util::{BodyExt as _, Full};
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use runewarp::cloud::SessionStore;
    use rustls::crypto::aws_lc_rs::kx_group;
    use serde_json::{Value, json};

    use super::*;

    const SECRET_DEVICE_CODE: &str = "rw_secret_device_code_must_never_leak_9f8e7d6c";
    const SECRET_ACCESS_TOKEN: &str = "rw_secret_access_token_must_never_leak_1a2b3c4d";

    #[derive(Clone, Debug)]
    struct RecordedRequest {
        method: String,
        path: String,
        content_type: Option<String>,
        authorization: Option<String>,
        body: String,
    }

    #[derive(Clone)]
    struct TokenReply {
        status: StatusCode,
        location: Option<String>,
        body: String,
        delay: Option<Duration>,
    }

    impl TokenReply {
        fn ok_token(token: &str) -> Self {
            Self {
                status: StatusCode::OK,
                location: None,
                body: json!({
                    "access_token": token,
                    "token_type": "Bearer",
                    "scope": "management:read management:write",
                    "session_id": "sess_test_01",
                    "user_id": "usr_test_01",
                    "account_id": "acct_test_01",
                    "created_at": "2026-12-26T05:00:00Z"
                })
                .to_string(),
                delay: None,
            }
        }

        fn oauth_error(error: &str) -> Self {
            Self {
                status: StatusCode::BAD_REQUEST,
                location: None,
                body: json!({ "error": error }).to_string(),
                delay: None,
            }
        }
    }

    #[derive(Clone)]
    struct ServerBehavior {
        metadata_status: StatusCode,
        metadata_location: Option<String>,
        metadata_body: String,
        device_status: StatusCode,
        device_location: Option<String>,
        device_body: String,
        token_replies: VecDeque<TokenReply>,
        default_token_reply: TokenReply,
        account_reply: TokenReply,
        sessions_reply: TokenReply,
        revoke_reply: TokenReply,
        logout_current_reply: TokenReply,
        logout_all_reply: TokenReply,
        logout_current_entered: Option<Arc<tokio::sync::Notify>>,
        logout_current_release: Option<Arc<tokio::sync::Notify>>,
        classical_after_connections: Option<usize>,
    }

    impl ServerBehavior {
        fn valid_for(host: &str, control_host: &str, port: u16) -> Self {
            let origin = format!("https://{host}:{port}");
            let control = format!("{control_host}:{port}");
            Self {
                metadata_status: StatusCode::OK,
                metadata_location: None,
                metadata_body: json!({
                    "issuer": origin,
                    "device_authorization_endpoint": format!("{origin}/oauth/device"),
                    "token_endpoint": format!("{origin}/oauth/token"),
                    "runewarp_control": control,
                    "grant_types_supported": ["urn:ietf:params:oauth:grant-type:device_code"]
                })
                .to_string(),
                device_status: StatusCode::OK,
                device_location: None,
                device_body: json!({
                    "device_code": SECRET_DEVICE_CODE,
                    "user_code": "WDJB-MJHT",
                    "verification_uri": format!("{origin}/device"),
                    "verification_uri_complete": format!("{origin}/device?user_code=WDJB-MJHT"),
                    "expires_in": 600,
                    "interval": 5
                })
                .to_string(),
                token_replies: VecDeque::new(),
                default_token_reply: TokenReply::ok_token(SECRET_ACCESS_TOKEN),
                account_reply: TokenReply {
                    status: StatusCode::OK,
                    location: None,
                    body: json!({
                        "account": { "id": "acct_test_01", "name": "Acme Corp" },
                        "user": { "id": "usr_test_01", "email": "alice@example.com", "name": "Alice" },
                        "session_id": "sess_test_01"
                    })
                    .to_string(),
                    delay: None,
                },
                sessions_reply: TokenReply {
                    status: StatusCode::OK,
                    location: None,
                    body: json!({
                        "sessions": [
                            {
                                "id": "sess_test_01",
                                "created_at": "2026-12-26T05:00:00Z",
                                "last_used_at": "2026-12-26T05:30:00Z",
                                "current": true,
                                "device_label": "macbook\x1b[31m-pro"
                            },
                            {
                                "id": "sess_test_02",
                                "created_at": "2026-12-25T10:00:00Z",
                                "current": false,
                                "device_label": "workstation"
                            }
                        ]
                    })
                    .to_string(),
                    delay: None,
                },
                revoke_reply: TokenReply {
                    status: StatusCode::NO_CONTENT,
                    location: None,
                    body: String::new(),
                    delay: None,
                },
                logout_current_reply: TokenReply {
                    status: StatusCode::NO_CONTENT,
                    location: None,
                    body: String::new(),
                    delay: None,
                },
                logout_all_reply: TokenReply {
                    status: StatusCode::NO_CONTENT,
                    location: None,
                    body: String::new(),
                    delay: None,
                },
                logout_current_entered: None,
                logout_current_release: None,
                classical_after_connections: None,
            }
        }
    }

    struct TestManagementServer {
        addr: SocketAddr,
        ca_path: PathBuf,
        _tempdir: TempDir,
        requests: Arc<Mutex<Vec<RecordedRequest>>>,
        device_hits: Arc<AtomicUsize>,
        token_hits: Arc<AtomicUsize>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for TestManagementServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl TestManagementServer {
        async fn start(
            host: &str,
            provider: CryptoProvider,
            build_behavior: impl FnOnce(u16) -> ServerBehavior,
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

            let make_acceptor = |prov: CryptoProvider| -> TestResult<TlsAcceptor> {
                let mut tls_config = rustls::ServerConfig::builder_with_provider(Arc::new(prov))
                    .with_protocol_versions(&[&rustls::version::TLS13])?
                    .with_no_client_auth()
                    .with_single_cert(cert_der.clone(), key_der.clone_key())?;
                tls_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
                Ok(TlsAcceptor::from(Arc::new(tls_config)))
            };

            let primary_acceptor = make_acceptor(provider)?;
            let classical_acceptor = make_acceptor(classical_provider())?;

            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let addr = listener.local_addr()?;
            let behavior = build_behavior(addr.port());
            let classical_after = behavior.classical_after_connections;
            let token_queue = Arc::new(Mutex::new(behavior.token_replies.clone()));
            let behavior = Arc::new(behavior);
            let requests = Arc::new(Mutex::new(Vec::new()));
            let device_hits = Arc::new(AtomicUsize::new(0));
            let token_hits = Arc::new(AtomicUsize::new(0));
            let accepted_connections = Arc::new(AtomicUsize::new(0));

            let shared_requests = Arc::clone(&requests);
            let shared_device_hits = Arc::clone(&device_hits);
            let shared_token_hits = Arc::clone(&token_hits);
            let task = tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    let conn_index = accepted_connections.fetch_add(1, Ordering::SeqCst);
                    let acceptor = match classical_after {
                        Some(threshold) if conn_index >= threshold => classical_acceptor.clone(),
                        _ => primary_acceptor.clone(),
                    };
                    let behavior = Arc::clone(&behavior);
                    let token_queue = Arc::clone(&token_queue);
                    let requests = Arc::clone(&shared_requests);
                    let device_hits = Arc::clone(&shared_device_hits);
                    let token_hits = Arc::clone(&shared_token_hits);
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let is_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
                        let service = service_fn(move |request: Request<Incoming>| {
                            let behavior = Arc::clone(&behavior);
                            let token_queue = Arc::clone(&token_queue);
                            let requests = Arc::clone(&requests);
                            let device_hits = Arc::clone(&device_hits);
                            let token_hits = Arc::clone(&token_hits);
                            async move {
                                let method = request.method().to_string();
                                let path = request.uri().path().to_owned();
                                let content_type = request
                                    .headers()
                                    .get(header::CONTENT_TYPE)
                                    .and_then(|v| v.to_str().ok())
                                    .map(str::to_owned);
                                let authorization = request
                                    .headers()
                                    .get(header::AUTHORIZATION)
                                    .and_then(|v| v.to_str().ok())
                                    .map(str::to_owned);
                                let body_bytes = request
                                    .collect()
                                    .await
                                    .map(|collected| collected.to_bytes())
                                    .unwrap_or_default();
                                let body = String::from_utf8_lossy(&body_bytes).into_owned();
                                requests.lock().unwrap().push(RecordedRequest {
                                    method: method.clone(),
                                    path: path.clone(),
                                    content_type,
                                    authorization,
                                    body,
                                });

                                let response = if path == "/.well-known/oauth-authorization-server"
                                {
                                    let mut builder =
                                        Response::builder().status(behavior.metadata_status);
                                    if let Some(location) = &behavior.metadata_location {
                                        builder = builder.header(header::LOCATION, location);
                                    }
                                    builder
                                        .header(header::CONTENT_TYPE, "application/json")
                                        .body(Full::new(Bytes::from(
                                            behavior.metadata_body.clone(),
                                        )))
                                        .unwrap()
                                } else if path == "/oauth/token" {
                                    token_hits.fetch_add(1, Ordering::SeqCst);
                                    let reply =
                                        token_queue.lock().unwrap().pop_front().unwrap_or_else(
                                            || behavior.default_token_reply.clone(),
                                        );
                                    if let Some(delay) = reply.delay {
                                        tokio::time::sleep(delay).await;
                                    }
                                    let mut builder = Response::builder().status(reply.status);
                                    if let Some(location) = &reply.location {
                                        builder = builder.header(header::LOCATION, location);
                                    }
                                    builder
                                        .header(header::CONTENT_TYPE, "application/json")
                                        .body(Full::new(Bytes::from(reply.body)))
                                        .unwrap()
                                } else if path == "/v1/account" && method == "GET" {
                                    let reply = behavior.account_reply.clone();
                                    let mut builder = Response::builder().status(reply.status);
                                    if let Some(location) = &reply.location {
                                        builder = builder.header(header::LOCATION, location);
                                    }
                                    builder
                                        .header(header::CONTENT_TYPE, "application/json")
                                        .body(Full::new(Bytes::from(reply.body)))
                                        .unwrap()
                                } else if path == "/v1/sessions" && method == "GET" {
                                    let reply = behavior.sessions_reply.clone();
                                    let mut builder = Response::builder().status(reply.status);
                                    if let Some(location) = &reply.location {
                                        builder = builder.header(header::LOCATION, location);
                                    }
                                    builder
                                        .header(header::CONTENT_TYPE, "application/json")
                                        .body(Full::new(Bytes::from(reply.body)))
                                        .unwrap()
                                } else if path == "/v1/sessions/current" && method == "DELETE" {
                                    if let Some(entered) = &behavior.logout_current_entered {
                                        entered.notify_one();
                                    }
                                    if let Some(release) = &behavior.logout_current_release {
                                        let _ = tokio::time::timeout(
                                            Duration::from_secs(10),
                                            release.notified(),
                                        )
                                        .await;
                                    }
                                    let reply = behavior.logout_current_reply.clone();
                                    if let Some(delay) = reply.delay {
                                        tokio::time::sleep(delay).await;
                                    }
                                    let mut builder = Response::builder().status(reply.status);
                                    if let Some(location) = &reply.location {
                                        builder = builder.header(header::LOCATION, location);
                                    }
                                    builder
                                        .header(header::CONTENT_TYPE, "application/json")
                                        .body(Full::new(Bytes::from(reply.body)))
                                        .unwrap()
                                } else if path == "/v1/sessions" && method == "DELETE" {
                                    let reply = behavior.logout_all_reply.clone();
                                    let mut builder = Response::builder().status(reply.status);
                                    if let Some(location) = &reply.location {
                                        builder = builder.header(header::LOCATION, location);
                                    }
                                    builder
                                        .header(header::CONTENT_TYPE, "application/json")
                                        .body(Full::new(Bytes::from(reply.body)))
                                        .unwrap()
                                } else if path.starts_with("/v1/sessions/") && method == "DELETE" {
                                    let reply = behavior.revoke_reply.clone();
                                    let mut builder = Response::builder().status(reply.status);
                                    if let Some(location) = &reply.location {
                                        builder = builder.header(header::LOCATION, location);
                                    }
                                    builder
                                        .header(header::CONTENT_TYPE, "application/json")
                                        .body(Full::new(Bytes::from(reply.body)))
                                        .unwrap()
                                } else {
                                    device_hits.fetch_add(1, Ordering::SeqCst);
                                    let mut builder =
                                        Response::builder().status(behavior.device_status);
                                    if let Some(location) = &behavior.device_location {
                                        builder = builder.header(header::LOCATION, location);
                                    }
                                    builder
                                        .header(header::CONTENT_TYPE, "application/json")
                                        .body(Full::new(Bytes::from(behavior.device_body.clone())))
                                        .unwrap()
                                };

                                Ok::<_, Infallible>(response)
                            }
                        });

                        if is_h2 {
                            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                                .serve_connection(TokioIo::new(tls), service)
                                .await;
                        } else {
                            let _ = hyper::server::conn::http1::Builder::new()
                                .serve_connection(TokioIo::new(tls), service)
                                .await;
                        }
                    });
                }
            });

            Ok(Self {
                addr,
                ca_path,
                _tempdir: tempdir,
                requests,
                device_hits,
                token_hits,
                task,
            })
        }

        fn device_hits(&self) -> usize {
            self.device_hits.load(Ordering::SeqCst)
        }

        fn token_hits(&self) -> usize {
            self.token_hits.load(Ordering::SeqCst)
        }

        fn requests(&self) -> Vec<RecordedRequest> {
            self.requests.lock().unwrap().clone()
        }
    }

    fn classical_provider() -> CryptoProvider {
        CryptoProvider {
            kx_groups: vec![kx_group::X25519],
            ..default_provider()
        }
    }

    fn run_cloud_cmd_with_state(
        ca_path: &Path,
        connect_addr: SocketAddr,
        state_home: &Path,
        args: &[&str],
        env_cloud: Option<&str>,
    ) -> std::process::Output {
        let mut cmd = Command::cargo_bin("runewarp").unwrap();
        cmd.arg("cloud")
            .args(args)
            .env_remove("RUNEWARP_CLOUD")
            .env("XDG_STATE_HOME", state_home)
            .env("RUNEWARP_TEST_CLOUD_CA_FILE", ca_path)
            .env("RUNEWARP_TEST_CLOUD_CONNECT_ADDR", connect_addr.to_string())
            .env("RUNEWARP_TEST_CLOUD_POLL_SCALE_MS", "5");
        if let Some(cloud) = env_cloud {
            cmd.env("RUNEWARP_CLOUD", cloud);
        }
        cmd.output().unwrap()
    }

    fn seed_session(state_home: &Path, origin_str: &str, token: &str) -> TestResult {
        let parsed_origin = ManagementOrigin::parse(origin_str)?;
        let store = SessionStore::new(state_home.join("runewarp/management"));
        store.save(
            &parsed_origin,
            &runewarp::cloud::StoredSession {
                version: runewarp::cloud::SESSION_SCHEMA_VERSION,
                origin: parsed_origin.authority(),
                issuer: parsed_origin.https_origin(),
                control: parsed_origin.expected_control_address().clone(),
                access_token: runewarp::cloud::AccessToken::new(token.to_owned())?,
                scope: Some("management:read management:write".to_owned()),
                session_id: Some("sess_test_01".to_owned()),
                user_id: Some("usr_test_01".to_owned()),
                account_id: Some("acct_test_01".to_owned()),
                created_at: Some("2026-12-26T05:00:00Z".to_owned()),
            },
        )?;
        Ok(())
    }

    fn run_cloud_login_with_state(
        server: &TestManagementServer,
        state_home: &Path,
        args: &[&str],
        env_cloud: Option<&str>,
    ) -> std::process::Output {
        let mut full_args = vec!["login"];
        full_args.extend_from_slice(args);
        run_cloud_cmd_with_state(
            &server.ca_path,
            server.addr,
            state_home,
            &full_args,
            env_cloud,
        )
    }

    fn run_cloud_login(
        server: &TestManagementServer,
        args: &[&str],
        env_cloud: Option<&str>,
    ) -> std::process::Output {
        let state_home = tempfile::tempdir().unwrap();
        run_cloud_login_with_state(server, state_home.path(), args, env_cloud)
    }

    #[tokio::test]
    async fn cloud_login_completes_device_auth_polling_and_stores_protected_session_without_leaks()
    -> TestResult {
        let host = "cloud.example.test";
        let server = TestManagementServer::start(host, default_provider(), |port| {
            let mut behavior = ServerBehavior::valid_for(host, "control.example.test", port);
            behavior.token_replies = VecDeque::from([
                TokenReply::oauth_error("authorization_pending"),
                TokenReply::oauth_error("slow_down"),
                TokenReply::ok_token(SECRET_ACCESS_TOKEN),
                TokenReply::ok_token("rw_secret_access_token_second_run"),
            ]);
            behavior
        })
        .await?;
        let flag_origin = format!("{host}:{}", server.addr.port());
        let state_dir = tempfile::tempdir()?;
        let state_path = state_dir.path().to_path_buf();

        // Flag beats RUNEWARP_CLOUD (even when env points at an invalid/other origin).
        let flag_origin_clone = flag_origin.clone();
        let state_path_clone = state_path.clone();
        let (output, server) = tokio::task::spawn_blocking(move || {
            let output = run_cloud_login_with_state(
                &server,
                &state_path_clone,
                &["--cloud", &flag_origin_clone],
                Some("https://bad.env.invalid"),
            );
            (output, server)
        })
        .await?;

        let stdout = String::from_utf8(output.stdout)?;
        let stderr = String::from_utf8(output.stderr)?;
        assert!(
            output.status.success(),
            "cloud login should succeed: stdout={stdout:?} stderr={stderr:?}"
        );

        // User-code presentation & manual entry
        assert!(
            stdout.contains(&format!("https://{flag_origin}/device")),
            "expected verification_uri in stdout: {stdout}"
        );
        assert!(
            stdout.contains("WDJB-MJHT"),
            "expected user_code in stdout: {stdout}"
        );
        assert!(
            stdout.contains(&format!("https://{flag_origin}/device?user_code=WDJB-MJHT")),
            "expected verification_uri_complete in stdout: {stdout}"
        );

        // Never expose device_code or access_token
        for secret in [SECRET_DEVICE_CODE, SECRET_ACCESS_TOKEN] {
            assert!(
                !stdout.contains(secret) && !stderr.contains(secret),
                "secret leaked: stdout={stdout:?}, stderr={stderr:?}"
            );
        }

        // Verify request sequence: discovery + device + 3 token polls (pending, slow_down, ok)
        let requests = server.requests();
        assert_eq!(requests.len(), 5, "expected discovery + device + 3 polls");
        assert_eq!(requests[0].method, "GET");
        assert_eq!(requests[0].path, "/.well-known/oauth-authorization-server");
        assert_eq!(requests[1].method, "POST");
        assert_eq!(requests[1].path, "/oauth/device");
        assert_eq!(
            requests[1].content_type.as_deref(),
            Some("application/x-www-form-urlencoded")
        );
        assert_eq!(requests[1].body, "client_id=runewarp-cli");
        assert!(!requests[1].body.contains("client_secret"));

        for poll_req in &requests[2..5] {
            assert_eq!(poll_req.method, "POST");
            assert_eq!(poll_req.path, "/oauth/token");
            assert_eq!(
                poll_req.content_type.as_deref(),
                Some("application/x-www-form-urlencoded")
            );
            let pairs: Vec<(String, String)> =
                url::form_urlencoded::parse(poll_req.body.as_bytes())
                    .into_owned()
                    .collect();
            assert_eq!(
                pairs,
                vec![
                    (
                        "grant_type".to_owned(),
                        "urn:ietf:params:oauth:grant-type:device_code".to_owned(),
                    ),
                    ("device_code".to_owned(), SECRET_DEVICE_CODE.to_owned()),
                    ("client_id".to_owned(), "runewarp-cli".to_owned()),
                ]
            );
            assert!(!poll_req.body.contains("client_secret"));
        }

        // Verify stored session contents and Unix permissions (0700 dir, 0600 files).
        let parsed_origin = ManagementOrigin::parse(&flag_origin)?;
        let store = SessionStore::new(state_path.join("runewarp/management"));
        let stored = store.load(&parsed_origin)?.expect("stored session");
        assert_eq!(stored.origin, flag_origin);
        assert_eq!(stored.issuer, format!("https://{flag_origin}"));
        assert_eq!(
            stored.control.to_string(),
            format!("control.example.test:{}", server.addr.port())
        );
        assert_eq!(stored.access_token.expose_secret(), SECRET_ACCESS_TOKEN);
        assert_eq!(
            stored.scope.as_deref(),
            Some("management:read management:write")
        );
        assert_eq!(stored.session_id.as_deref(), Some("sess_test_01"));
        assert_eq!(stored.user_id.as_deref(), Some("usr_test_01"));
        assert_eq!(stored.account_id.as_deref(), Some("acct_test_01"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::symlink_metadata(store.root())?
                .permissions()
                .mode()
                & 0o7777;
            let file_mode = std::fs::symlink_metadata(store.session_path(&parsed_origin))?
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }

        // Also works through RUNEWARP_CLOUD when --cloud is omitted, replacing the stored session.
        let env_origin = flag_origin.clone();
        let state_path_clone = state_path.clone();
        let (output, server) = tokio::task::spawn_blocking(move || {
            let output =
                run_cloud_login_with_state(&server, &state_path_clone, &[], Some(&env_origin));
            (output, server)
        })
        .await?;
        assert!(output.status.success());
        let stderr = String::from_utf8(output.stderr)?;
        let stdout = String::from_utf8(output.stdout)?;
        assert!(!stdout.contains("rw_secret_access_token_second_run"));
        assert!(!stderr.contains("rw_secret_access_token_second_run"));
        assert!(!stderr.contains(SECRET_DEVICE_CODE));
        assert_eq!(server.device_hits(), 2);
        assert_eq!(server.token_hits(), 4);
        assert_eq!(
            store
                .load(&parsed_origin)?
                .expect("replaced session")
                .access_token
                .expose_secret(),
            "rw_secret_access_token_second_run"
        );

        Ok(())
    }

    #[tokio::test]
    async fn cloud_login_denied_replacement_preserves_prior_session() -> TestResult {
        let host = "cloud.example.test";
        let server = TestManagementServer::start(host, default_provider(), |port| {
            let mut behavior = ServerBehavior::valid_for(host, "control.example.test", port);
            behavior.token_replies = VecDeque::from([
                TokenReply::ok_token("rw_tok_original_session"),
                TokenReply::oauth_error("access_denied"),
            ]);
            behavior
        })
        .await?;
        let origin_str = format!("{host}:{}", server.addr.port());
        let state_dir = tempfile::tempdir()?;
        let state_path = state_dir.path().to_path_buf();

        // 1. Initial login succeeds and stores original session.
        let origin_clone = origin_str.clone();
        let state_clone = state_path.clone();
        let (first, server) = tokio::task::spawn_blocking(move || {
            let out = run_cloud_login_with_state(
                &server,
                &state_clone,
                &["--cloud", &origin_clone],
                None,
            );
            (out, server)
        })
        .await?;
        assert!(first.status.success());

        // 2. Replacement login is denied; prior session must remain untouched.
        let origin_clone = origin_str.clone();
        let state_clone = state_path.clone();
        let (second, _server) = tokio::task::spawn_blocking(move || {
            let out = run_cloud_login_with_state(
                &server,
                &state_clone,
                &["--cloud", &origin_clone],
                None,
            );
            (out, server)
        })
        .await?;
        assert!(!second.status.success());
        let stderr = String::from_utf8(second.stderr)?;
        assert!(stderr.contains("denied"), "{stderr}");

        let parsed_origin = ManagementOrigin::parse(&origin_str)?;
        let store = SessionStore::new(state_path.join("runewarp/management"));
        let stored = store
            .load(&parsed_origin)?
            .expect("prior session preserved");
        assert_eq!(
            stored.access_token.expose_secret(),
            "rw_tok_original_session"
        );

        Ok(())
    }

    #[tokio::test]
    async fn cloud_login_handles_expired_token_malformed_token_json_and_classical_token_tls()
    -> TestResult {
        let host = "cloud.example.test";

        // 1. Server returns expired_token
        let server = TestManagementServer::start(host, default_provider(), |port| {
            let mut behavior = ServerBehavior::valid_for(host, "control.example.test", port);
            behavior.token_replies = VecDeque::from([TokenReply::oauth_error("expired_token")]);
            behavior
        })
        .await?;
        let origin = format!("{host}:{}", server.addr.port());
        let (output, server) = tokio::task::spawn_blocking(move || {
            let out = run_cloud_login(&server, &["--cloud", &origin], None);
            (out, server)
        })
        .await?;
        assert!(!output.status.success());
        let stderr = String::from_utf8(output.stderr)?;
        assert!(stderr.contains("expired"), "{stderr}");
        assert_eq!(server.token_hits(), 1, "must not retry after expired_token");

        // 2. Malformed token JSON carrying a sentinel token must not leak it via Serde diagnostics
        let sentinel = "9876543210987654321";
        let server = TestManagementServer::start(host, default_provider(), |port| {
            let mut behavior = ServerBehavior::valid_for(host, "control.example.test", port);
            behavior.token_replies = VecDeque::from([TokenReply {
                status: StatusCode::OK,
                location: None,
                body: format!(r#"{{"access_token":{sentinel},"token_type":"Bearer"}}"#),
                delay: None,
            }]);
            behavior
        })
        .await?;
        let origin = format!("{host}:{}", server.addr.port());
        let (output, _server) = tokio::task::spawn_blocking(move || {
            let out = run_cloud_login(&server, &["--cloud", &origin], None);
            (out, server)
        })
        .await?;
        assert!(!output.status.success());
        let stdout = String::from_utf8(output.stdout)?;
        let stderr = String::from_utf8(output.stderr)?;
        assert!(stderr.contains("invalid token response JSON"), "{stderr}");
        assert!(
            !stdout.contains(sentinel) && !stderr.contains(sentinel),
            "sentinel leaked: stdout={stdout:?} stderr={stderr:?}"
        );

        // 3. Classical-only TLS peer on token endpoint (connections 0 & 1 hybrid, connection 2 classical)
        let server = TestManagementServer::start(host, default_provider(), |port| {
            let mut behavior = ServerBehavior::valid_for(host, "control.example.test", port);
            behavior.classical_after_connections = Some(2);
            behavior
        })
        .await?;
        let origin = format!("{host}:{}", server.addr.port());
        let (output, server) = tokio::task::spawn_blocking(move || {
            let out = run_cloud_login(&server, &["--cloud", &origin], None);
            (out, server)
        })
        .await?;
        assert!(!output.status.success());
        let stderr = String::from_utf8(output.stderr)?;
        assert!(
            stderr.contains("TLS 1.3") && stderr.contains("X25519MLKEM768"),
            "expected hybrid key exchange error on token endpoint, got: {stderr}"
        );
        assert_eq!(server.device_hits(), 1);
        assert_eq!(
            server.token_hits(),
            0,
            "no HTTP token request on classical TLS"
        );

        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cloud_login_cancels_cleanly_on_sigterm_and_preserves_prior_session() -> TestResult {
        let host = "cloud.example.test";
        let server = TestManagementServer::start(host, default_provider(), |port| {
            let mut behavior = ServerBehavior::valid_for(host, "control.example.test", port);
            behavior.default_token_reply = TokenReply::oauth_error("authorization_pending");
            behavior
        })
        .await?;
        let origin_str = format!("{host}:{}", server.addr.port());
        let state_dir = tempfile::tempdir()?;
        let parsed_origin = ManagementOrigin::parse(&origin_str)?;
        let store = SessionStore::new(state_dir.path().join("runewarp/management"));
        store.save(
            &parsed_origin,
            &runewarp::cloud::StoredSession {
                version: runewarp::cloud::SESSION_SCHEMA_VERSION,
                origin: parsed_origin.authority(),
                issuer: parsed_origin.https_origin(),
                control: parsed_origin.expected_control_address().clone(),
                access_token: runewarp::cloud::AccessToken::new("rw_tok_before_cancel".to_owned())?,
                scope: None,
                session_id: None,
                user_id: None,
                account_id: None,
                created_at: None,
            },
        )?;

        let bin = assert_cmd::cargo::cargo_bin("runewarp");
        let ca_path = server.ca_path.clone();
        let addr = server.addr.to_string();
        let state_path = state_dir.path().to_path_buf();

        let (status, stderr) = tokio::task::spawn_blocking(
            move || -> TestResult<(std::process::ExitStatus, String)> {
                let mut child = std::process::Command::new(bin)
                    .args(["cloud", "login", "--cloud", &origin_str])
                    .env_remove("RUNEWARP_CLOUD")
                    .env("XDG_STATE_HOME", &state_path)
                    .env("RUNEWARP_TEST_CLOUD_CA_FILE", &ca_path)
                    .env("RUNEWARP_TEST_CLOUD_CONNECT_ADDR", &addr)
                    .env("RUNEWARP_TEST_CLOUD_POLL_SCALE_MS", "200")
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()?;

                let stdout = child.stdout.take().expect("piped stdout");
                let mut reader = BufReader::new(stdout);
                let mut line = String::new();
                let mut saw_waiting = false;
                while reader.read_line(&mut line)? > 0 {
                    if line.contains("Waiting for authorization") {
                        saw_waiting = true;
                        break;
                    }
                    line.clear();
                }
                assert!(saw_waiting, "expected Waiting for authorization prompt");

                let pid = child.id().to_string();
                let kill_status = std::process::Command::new("kill")
                    .args(["-TERM", &pid])
                    .status()?;
                assert!(kill_status.success(), "kill -TERM failed");

                let output = child.wait_with_output()?;
                let stderr = String::from_utf8(output.stderr)?;
                Ok((output.status, stderr))
            },
        )
        .await??;

        assert!(!status.success(), "cancelled login must exit non-zero");
        assert!(
            stderr.contains("cancelled"),
            "expected cancellation message in stderr, got: {stderr:?}"
        );
        assert_eq!(
            store
                .load(&parsed_origin)?
                .expect("prior session preserved")
                .access_token
                .expose_secret(),
            "rw_tok_before_cancel"
        );

        Ok(())
    }

    #[tokio::test]
    async fn cloud_login_concurrent_writers_serialize_cleanly() -> TestResult {
        let host = "cloud.example.test";
        let server = Arc::new(
            TestManagementServer::start(host, default_provider(), |port| {
                let mut behavior = ServerBehavior::valid_for(host, "control.example.test", port);
                behavior.token_replies = VecDeque::from([
                    TokenReply::ok_token("rw_tok_concurrent_1"),
                    TokenReply::ok_token("rw_tok_concurrent_2"),
                    TokenReply::ok_token("rw_tok_concurrent_3"),
                    TokenReply::ok_token("rw_tok_concurrent_4"),
                ]);
                behavior
            })
            .await?,
        );
        let origin_str = format!("{host}:{}", server.addr.port());
        let state_dir = tempfile::tempdir()?;
        let state_path = state_dir.path().to_path_buf();

        let mut tasks = Vec::new();
        for _ in 0..4 {
            let server = Arc::clone(&server);
            let origin_clone = origin_str.clone();
            let state_clone = state_path.clone();
            tasks.push(tokio::task::spawn_blocking(move || {
                run_cloud_login_with_state(&server, &state_clone, &["--cloud", &origin_clone], None)
            }));
        }

        for task in tasks {
            let output = task.await?;
            assert!(
                output.status.success(),
                "concurrent login failed: stderr={}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let parsed_origin = ManagementOrigin::parse(&origin_str)?;
        let store = SessionStore::new(state_path.join("runewarp/management"));
        let stored = store.load(&parsed_origin)?.expect("stored session");
        assert!(
            stored
                .access_token
                .expose_secret()
                .starts_with("rw_tok_concurrent_"),
            "unexpected stored token"
        );

        let leftover_temps = std::fs::read_dir(store.root())?
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().contains("runewarp-tmp"))
            .count();
        assert_eq!(leftover_temps, 0);

        Ok(())
    }

    #[tokio::test]
    async fn cloud_login_rejects_reflected_device_code_in_display_fields_and_oauth_error()
    -> TestResult {
        let host = "cloud.example.test";

        // 1. Reflected device_code in verification_uri_complete
        let server = TestManagementServer::start(host, default_provider(), |port| {
            let mut behavior = ServerBehavior::valid_for(host, "control.example.test", port);
            let mut device: Value = serde_json::from_str(&behavior.device_body).unwrap();
            device["verification_uri_complete"] = json!(format!(
                "https://{host}:{port}/device?user_code={SECRET_DEVICE_CODE}"
            ));
            behavior.device_body = device.to_string();
            behavior
        })
        .await?;
        let origin = format!("{host}:{}", server.addr.port());
        let (output, server) = tokio::task::spawn_blocking(move || {
            let out = run_cloud_login(&server, &["--cloud", &origin], None);
            (out, server)
        })
        .await?;
        assert!(!output.status.success());
        let stdout = String::from_utf8(output.stdout)?;
        let stderr = String::from_utf8(output.stderr)?;
        assert!(!stdout.contains(SECRET_DEVICE_CODE) && !stderr.contains(SECRET_DEVICE_CODE));
        assert_eq!(server.token_hits(), 0);

        // 2. Reflected device_code in user_code
        let server = TestManagementServer::start(host, default_provider(), |port| {
            let mut behavior = ServerBehavior::valid_for(host, "control.example.test", port);
            let mut device: Value = serde_json::from_str(&behavior.device_body).unwrap();
            device["user_code"] = json!(format!("CODE-{SECRET_DEVICE_CODE}"));
            behavior.device_body = device.to_string();
            behavior
        })
        .await?;
        let origin = format!("{host}:{}", server.addr.port());
        let (output, server) = tokio::task::spawn_blocking(move || {
            let out = run_cloud_login(&server, &["--cloud", &origin], None);
            (out, server)
        })
        .await?;
        assert!(!output.status.success());
        let stdout = String::from_utf8(output.stdout)?;
        let stderr = String::from_utf8(output.stderr)?;
        assert!(!stdout.contains(SECRET_DEVICE_CODE) && !stderr.contains(SECRET_DEVICE_CODE));
        assert_eq!(server.token_hits(), 0);

        // 3. Reflected device_code in unknown OAuth error field on token endpoint
        let server = TestManagementServer::start(host, default_provider(), |port| {
            let mut behavior = ServerBehavior::valid_for(host, "control.example.test", port);
            behavior.token_replies = VecDeque::from([TokenReply::oauth_error(SECRET_DEVICE_CODE)]);
            behavior
        })
        .await?;
        let origin = format!("{host}:{}", server.addr.port());
        let (output, _server) = tokio::task::spawn_blocking(move || {
            let out = run_cloud_login(&server, &["--cloud", &origin], None);
            (out, server)
        })
        .await?;
        assert!(!output.status.success());
        let stdout = String::from_utf8(output.stdout)?;
        let stderr = String::from_utf8(output.stderr)?;
        assert!(stderr.contains("OAuth error"), "{stderr}");
        assert!(!stdout.contains(SECRET_DEVICE_CODE) && !stderr.contains(SECRET_DEVICE_CODE));

        Ok(())
    }

    #[tokio::test]
    async fn cloud_login_rejects_delayed_success_past_expiry_and_preserves_prior_session()
    -> TestResult {
        let host = "cloud.example.test";
        let server = TestManagementServer::start(host, default_provider(), |port| {
            let mut behavior = ServerBehavior::valid_for(host, "control.example.test", port);
            let mut device: Value = serde_json::from_str(&behavior.device_body).unwrap();
            // With poll scale = 5ms/sec, interval=5 -> 25ms and expires_in=10 -> 50ms.
            // A 120ms delayed 200 OK arrives well after the 50ms expiry deadline.
            device["expires_in"] = json!(10);
            device["interval"] = json!(5);
            behavior.device_body = device.to_string();
            let mut delayed_ok = TokenReply::ok_token("rw_tok_delayed_past_expiry");
            delayed_ok.delay = Some(Duration::from_millis(120));
            behavior.token_replies = VecDeque::from([delayed_ok]);
            behavior
        })
        .await?;
        let origin_str = format!("{host}:{}", server.addr.port());
        let state_dir = tempfile::tempdir()?;
        let parsed_origin = ManagementOrigin::parse(&origin_str)?;
        let store = SessionStore::new(state_dir.path().join("runewarp/management"));
        store.save(
            &parsed_origin,
            &runewarp::cloud::StoredSession {
                version: runewarp::cloud::SESSION_SCHEMA_VERSION,
                origin: parsed_origin.authority(),
                issuer: parsed_origin.https_origin(),
                control: parsed_origin.expected_control_address().clone(),
                access_token: runewarp::cloud::AccessToken::new("rw_tok_prior_expiry".to_owned())?,
                scope: None,
                session_id: None,
                user_id: None,
                account_id: None,
                created_at: None,
            },
        )?;

        let state_path = state_dir.path().to_path_buf();
        let origin_clone = origin_str.clone();
        let (output, _server) = tokio::task::spawn_blocking(move || {
            let out =
                run_cloud_login_with_state(&server, &state_path, &["--cloud", &origin_clone], None);
            (out, server)
        })
        .await?;

        assert!(!output.status.success());
        let stderr = String::from_utf8(output.stderr)?;
        assert!(stderr.contains("expired"), "{stderr}");
        assert_eq!(
            store
                .load(&parsed_origin)?
                .expect("prior session preserved")
                .access_token
                .expose_secret(),
            "rw_tok_prior_expiry"
        );

        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cloud_login_cancels_on_sigterm_while_waiting_for_origin_lock_and_preserves_prior_session()
    -> TestResult {
        let host = "cloud.example.test";
        let server = Arc::new(
            TestManagementServer::start(host, default_provider(), |port| {
                let mut behavior = ServerBehavior::valid_for(host, "control.example.test", port);
                behavior.token_replies = VecDeque::from([TokenReply::ok_token("rw_tok_blocked")]);
                behavior
            })
            .await?,
        );
        let origin_str = format!("{host}:{}", server.addr.port());
        let state_dir = tempfile::tempdir()?;
        let parsed_origin = ManagementOrigin::parse(&origin_str)?;
        let store = SessionStore::new(state_dir.path().join("runewarp/management"));
        store.save(
            &parsed_origin,
            &runewarp::cloud::StoredSession {
                version: runewarp::cloud::SESSION_SCHEMA_VERSION,
                origin: parsed_origin.authority(),
                issuer: parsed_origin.https_origin(),
                control: parsed_origin.expected_control_address().clone(),
                access_token: runewarp::cloud::AccessToken::new("rw_tok_lock_prior".to_owned())?,
                scope: None,
                session_id: None,
                user_id: None,
                account_id: None,
                created_at: None,
            },
        )?;

        // Hold the origin lock in this process so the child login blocks waiting to commit.
        let held_lock = store.lock_origin(&parsed_origin)?;

        let bin = assert_cmd::cargo::cargo_bin("runewarp");
        let ca_path = server.ca_path.clone();
        let addr = server.addr.to_string();
        let state_path = state_dir.path().to_path_buf();
        let server_ref = Arc::clone(&server);

        let (status, stderr) = tokio::task::spawn_blocking(
            move || -> TestResult<(std::process::ExitStatus, String)> {
                let mut child = ChildGuard(
                    std::process::Command::new(bin)
                        .args(["cloud", "login", "--cloud", &origin_str])
                        .env_remove("RUNEWARP_CLOUD")
                        .env("XDG_STATE_HOME", &state_path)
                        .env("RUNEWARP_TEST_CLOUD_CA_FILE", &ca_path)
                        .env("RUNEWARP_TEST_CLOUD_CONNECT_ADDR", &addr)
                        .env("RUNEWARP_TEST_CLOUD_POLL_SCALE_MS", "5")
                        .stdin(Stdio::null())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .spawn()?,
                );
                let child_stderr = child.0.stderr.take().expect("piped stderr");
                let stderr_thread = std::thread::spawn(move || {
                    let mut collected = String::new();
                    let mut reader = BufReader::new(child_stderr);
                    let mut line = String::new();
                    while let Ok(read) = reader.read_line(&mut line) {
                        if read == 0 {
                            break;
                        }
                        collected.push_str(&line);
                        line.clear();
                    }
                    collected
                });

                // Wait until the child has received the token response and is waiting on the held
                // origin lock (confirming it is still running after the token response was served).
                let deadline = Instant::now() + Duration::from_secs(5);
                while server_ref.token_hits() == 0 {
                    if Instant::now() >= deadline {
                        return Err("timed out waiting for token poll".into());
                    }
                    if let Some(early) = child.0.try_wait()? {
                        return Err(format!("child exited before token poll: {early}").into());
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                std::thread::sleep(Duration::from_millis(100));
                assert!(
                    child.0.try_wait()?.is_none(),
                    "child must still be waiting on the held origin lock before SIGTERM"
                );

                let pid = child.0.id().to_string();
                let kill_status = std::process::Command::new("kill")
                    .args(["-TERM", &pid])
                    .status()?;
                assert!(kill_status.success(), "kill -TERM failed");

                // Bounded wait so a cancellation regression cannot hang indefinitely while the
                // parent holds `held_lock`.
                let exit_deadline = Instant::now() + Duration::from_secs(5);
                let exit_status = loop {
                    if let Some(status) = child.0.try_wait()? {
                        break status;
                    }
                    if Instant::now() >= exit_deadline {
                        drop(child);
                        let stderr = stderr_thread.join().unwrap_or_default();
                        return Err(format!(
                            "timed out waiting for child to cancel while lock was held; stderr:\n{stderr}"
                        )
                        .into());
                    }
                    std::thread::sleep(Duration::from_millis(10));
                };

                drop(child);
                let stderr = stderr_thread.join().unwrap_or_default();
                Ok((exit_status, stderr))
            },
        )
        .await??;

        drop(held_lock);

        assert!(!status.success(), "cancelled login must exit non-zero");
        assert!(
            stderr.contains("cancelled"),
            "expected cancellation message in stderr, got: {stderr:?}"
        );
        assert_eq!(
            store
                .load(&parsed_origin)?
                .expect("prior session preserved")
                .access_token
                .expose_secret(),
            "rw_tok_lock_prior"
        );

        Ok(())
    }

    #[tokio::test]
    async fn cloud_login_succeeds_even_if_stdout_pipe_closes_before_post_commit_confirmation()
    -> TestResult {
        let host = "cloud.example.test";
        let server = TestManagementServer::start(host, default_provider(), |port| {
            let mut behavior = ServerBehavior::valid_for(host, "control.example.test", port);
            let mut delayed_ok = TokenReply::ok_token("rw_tok_closed_stdout");
            delayed_ok.delay = Some(Duration::from_millis(100));
            behavior.token_replies = VecDeque::from([delayed_ok]);
            behavior
        })
        .await?;
        let origin_str = format!("{host}:{}", server.addr.port());
        let state_dir = tempfile::tempdir()?;
        let parsed_origin = ManagementOrigin::parse(&origin_str)?;

        let bin = assert_cmd::cargo::cargo_bin("runewarp");
        let ca_path = server.ca_path.clone();
        let addr = server.addr.to_string();
        let state_path = state_dir.path().to_path_buf();

        let (status, stderr) = tokio::task::spawn_blocking(
            move || -> TestResult<(std::process::ExitStatus, String)> {
                let mut child = std::process::Command::new(bin)
                    .args(["cloud", "login", "--cloud", &origin_str])
                    .env_remove("RUNEWARP_CLOUD")
                    .env("XDG_STATE_HOME", &state_path)
                    .env("RUNEWARP_TEST_CLOUD_CA_FILE", &ca_path)
                    .env("RUNEWARP_TEST_CLOUD_CONNECT_ADDR", &addr)
                    .env("RUNEWARP_TEST_CLOUD_POLL_SCALE_MS", "5")
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()?;

                let stdout = child.stdout.take().expect("piped stdout");
                let mut reader = BufReader::new(stdout);
                let mut line = String::new();
                while reader.read_line(&mut line)? > 0 {
                    if line.contains("Waiting for authorization") {
                        break;
                    }
                    line.clear();
                }
                // Close the stdout pipe before the token response arrives and session commits.
                drop(reader);

                let output = child.wait_with_output()?;
                let stderr = String::from_utf8(output.stderr)?;
                Ok((output.status, stderr))
            },
        )
        .await??;

        assert!(
            status.success(),
            "committed login must exit 0 even with closed stdout pipe: stderr={stderr:?}"
        );
        let store = SessionStore::new(state_dir.path().join("runewarp/management"));
        assert_eq!(
            store
                .load(&parsed_origin)?
                .expect("committed session")
                .access_token
                .expose_secret(),
            "rw_tok_closed_stdout"
        );

        Ok(())
    }

    #[tokio::test]
    async fn cloud_login_rejects_substitutions_and_redirects_before_sending_device_request()
    -> TestResult {
        struct Case {
            name: &'static str,
            host: &'static str,
            expected_stderr: &'static str,
            mutate: fn(&mut ServerBehavior, u16),
        }

        let cases = [
            Case {
                name: "mismatched issuer trailing slash",
                host: "cloud.example.test",
                expected_stderr: "issuer does not match",
                mutate: |behavior, port| {
                    let mut meta: Value = serde_json::from_str(&behavior.metadata_body).unwrap();
                    meta["issuer"] = json!(format!("https://cloud.example.test:{port}/"));
                    behavior.metadata_body = meta.to_string();
                },
            },
            Case {
                name: "mismatched device_authorization_endpoint host",
                host: "cloud.example.test",
                expected_stderr: "device_authorization_endpoint",
                mutate: |behavior, port| {
                    let mut meta: Value = serde_json::from_str(&behavior.metadata_body).unwrap();
                    meta["device_authorization_endpoint"] =
                        json!(format!("https://evil.example.test:{port}/oauth/device"));
                    behavior.metadata_body = meta.to_string();
                },
            },
            Case {
                name: "mismatched token_endpoint port",
                host: "cloud.example.test",
                expected_stderr: "token_endpoint",
                mutate: |behavior, port| {
                    let mut meta: Value = serde_json::from_str(&behavior.metadata_body).unwrap();
                    let other_port = if port == 65535 { 65534 } else { port + 1 };
                    meta["token_endpoint"] = json!(format!(
                        "https://cloud.example.test:{other_port}/oauth/token"
                    ));
                    behavior.metadata_body = meta.to_string();
                },
            },
            Case {
                name: "runewarp_control swap prod to staging",
                host: "cloud.example.test",
                expected_stderr: "runewarp_control",
                mutate: |behavior, port| {
                    let mut meta: Value = serde_json::from_str(&behavior.metadata_body).unwrap();
                    meta["runewarp_control"] =
                        json!(format!("control.staging.example.test:{port}"));
                    behavior.metadata_body = meta.to_string();
                },
            },
            Case {
                name: "runewarp_control swap staging to prod",
                host: "cloud.staging.example.test",
                expected_stderr: "runewarp_control",
                mutate: |behavior, port| {
                    let mut meta: Value = serde_json::from_str(&behavior.metadata_body).unwrap();
                    meta["runewarp_control"] = json!(format!("control.example.test:{port}"));
                    behavior.metadata_body = meta.to_string();
                },
            },
            Case {
                name: "runewarp_control port swap",
                host: "cloud.example.test",
                expected_stderr: "runewarp_control",
                mutate: |behavior, port| {
                    let mut meta: Value = serde_json::from_str(&behavior.metadata_body).unwrap();
                    let other_port = if port == 65535 { 65534 } else { port + 1 };
                    meta["runewarp_control"] = json!(format!("control.example.test:{other_port}"));
                    behavior.metadata_body = meta.to_string();
                },
            },
            Case {
                name: "runewarp_control arbitrary sibling host",
                host: "cloud.example.test",
                expected_stderr: "runewarp_control",
                mutate: |behavior, port| {
                    let mut meta: Value = serde_json::from_str(&behavior.metadata_body).unwrap();
                    meta["runewarp_control"] = json!(format!("api.example.test:{port}"));
                    behavior.metadata_body = meta.to_string();
                },
            },
            Case {
                name: "metadata 302 redirect refused",
                host: "cloud.example.test",
                expected_stderr: "redirects are refused",
                mutate: |behavior, port| {
                    behavior.metadata_status = StatusCode::FOUND;
                    behavior.metadata_location =
                        Some(format!("https://evil.example.test:{port}/metadata"));
                },
            },
            Case {
                name: "metadata body exceeds 64 KiB cap",
                host: "cloud.example.test",
                expected_stderr: "exceeded the 65536-byte limit",
                mutate: |behavior, _| {
                    behavior.metadata_body = "x".repeat(65 * 1024);
                },
            },
        ];

        for case in cases {
            let control_host = format!(
                "control.{}",
                case.host.strip_prefix("cloud.").expect("cloud prefix")
            );
            let server = TestManagementServer::start(case.host, default_provider(), |port| {
                let mut behavior = ServerBehavior::valid_for(case.host, &control_host, port);
                (case.mutate)(&mut behavior, port);
                behavior
            })
            .await?;
            let origin = format!("{}:{}", case.host, server.addr.port());

            let (output, server) = tokio::task::spawn_blocking(move || {
                let output = run_cloud_login(&server, &["--cloud", &origin], None);
                (output, server)
            })
            .await?;

            assert!(!output.status.success(), "case `{}` must fail", case.name);
            assert_eq!(
                server.device_hits(),
                0,
                "case `{}` must reject metadata before calling device endpoint",
                case.name
            );
            let stdout = String::from_utf8(output.stdout)?;
            let stderr = String::from_utf8(output.stderr)?;
            assert!(
                stderr.contains(case.expected_stderr),
                "case `{}` expected {:?} in stderr, got: {stderr}",
                case.name,
                case.expected_stderr
            );
            assert!(
                !stderr.contains("not implemented yet"),
                "case `{}` should fail validation, not reach incomplete-login boundary: {stderr}",
                case.name
            );
            assert!(
                !stdout.contains(SECRET_DEVICE_CODE) && !stderr.contains(SECRET_DEVICE_CODE),
                "case `{}` leaked device_code",
                case.name
            );
        }

        Ok(())
    }

    #[tokio::test]
    async fn cloud_login_rejects_device_redirect_substituted_uri_and_malformed_json_without_leaks()
    -> TestResult {
        let host = "cloud.example.test";

        // 1. 307 redirect on device authorization endpoint
        let server = TestManagementServer::start(host, default_provider(), |port| {
            let mut behavior = ServerBehavior::valid_for(host, "control.example.test", port);
            behavior.device_status = StatusCode::TEMPORARY_REDIRECT;
            behavior.device_location =
                Some(format!("https://evil.example.test:{port}/oauth/device"));
            behavior
        })
        .await?;
        let origin = format!("{host}:{}", server.addr.port());
        let (output, _server) = tokio::task::spawn_blocking(move || {
            let output = run_cloud_login(&server, &["--cloud", &origin], None);
            (output, server)
        })
        .await?;
        assert!(!output.status.success());
        let stderr = String::from_utf8(output.stderr)?;
        assert!(stderr.contains("redirects are refused"), "{stderr}");

        // 2. Substituted verification_uri in device response
        let server = TestManagementServer::start(host, default_provider(), |port| {
            let mut behavior = ServerBehavior::valid_for(host, "control.example.test", port);
            let mut device: Value = serde_json::from_str(&behavior.device_body).unwrap();
            device["verification_uri"] = json!(format!("https://evil.example.test:{port}/device"));
            behavior.device_body = device.to_string();
            behavior
        })
        .await?;
        let origin = format!("{host}:{}", server.addr.port());
        let (output, _server) = tokio::task::spawn_blocking(move || {
            let output = run_cloud_login(&server, &["--cloud", &origin], None);
            (output, server)
        })
        .await?;
        assert!(!output.status.success());
        let stdout = String::from_utf8(output.stdout)?;
        let stderr = String::from_utf8(output.stderr)?;
        assert!(stderr.contains("verification_uri"), "{stderr}");
        assert!(!stdout.contains("evil.example.test") && !stderr.contains("evil.example.test"));
        assert!(!stdout.contains(SECRET_DEVICE_CODE) && !stderr.contains(SECRET_DEVICE_CODE));

        // 3. Malformed device JSON carrying a sentinel value must not leak it via Serde errors
        let sentinel = "9876543210987654321";
        let server = TestManagementServer::start(host, default_provider(), |port| {
            let mut behavior = ServerBehavior::valid_for(host, "control.example.test", port);
            behavior.device_body =
                format!(r#"{{"device_code":{sentinel},"user_code":"WDJB-MJHT"}}"#);
            behavior
        })
        .await?;
        let origin = format!("{host}:{}", server.addr.port());
        let (output, _server) = tokio::task::spawn_blocking(move || {
            let output = run_cloud_login(&server, &["--cloud", &origin], None);
            (output, server)
        })
        .await?;
        assert!(!output.status.success());
        let stdout = String::from_utf8(output.stdout)?;
        let stderr = String::from_utf8(output.stderr)?;
        assert!(
            stderr.contains("invalid device authorization response JSON"),
            "{stderr}"
        );
        assert!(
            !stdout.contains(sentinel) && !stderr.contains(sentinel),
            "malformed device response sentinel leaked: stdout={stdout:?}, stderr={stderr:?}"
        );

        Ok(())
    }

    #[tokio::test]
    async fn cloud_login_requires_tls13_with_x25519mlkem768_and_rejects_classical_only_peer()
    -> TestResult {
        let host = "cloud.example.test";
        let server = TestManagementServer::start(host, classical_provider(), |port| {
            ServerBehavior::valid_for(host, "control.example.test", port)
        })
        .await?;
        let origin = format!("{host}:{}", server.addr.port());

        let (output, server) = tokio::task::spawn_blocking(move || {
            let output = run_cloud_login(&server, &["--cloud", &origin], None);
            (output, server)
        })
        .await?;

        assert!(
            !output.status.success(),
            "classical-only management server must be rejected"
        );
        let stderr = String::from_utf8(output.stderr)?;
        assert!(
            stderr.contains("TLS 1.3") && stderr.contains("X25519MLKEM768"),
            "expected error naming TLS 1.3 and X25519MLKEM768, got: {stderr}"
        );
        assert_eq!(server.requests().len(), 0, "no HTTP request may be sent");

        Ok(())
    }

    #[tokio::test]
    async fn cloud_status_and_account_show_distinguish_signed_out_signed_in_unauthorized_and_unreachable()
    -> TestResult {
        let host = "cloud.example.test";
        let server = TestManagementServer::start(host, default_provider(), |port| {
            ServerBehavior::valid_for(host, "control.example.test", port)
        })
        .await?;
        let origin = format!("{host}:{}", server.addr.port());
        let state_dir = tempfile::tempdir()?;
        let state_path = state_dir.path().to_path_buf();
        let ca_path = server.ca_path.clone();
        let addr = server.addr;

        // 1. Signed out (no local session)
        let (status_human, status_json, acct_human, acct_json) = {
            let ca = ca_path.clone();
            let st = state_path.clone();
            let orig = origin.clone();
            tokio::task::spawn_blocking(move || {
                (
                    run_cloud_cmd_with_state(&ca, addr, &st, &["status", "--cloud", &orig], None),
                    run_cloud_cmd_with_state(
                        &ca,
                        addr,
                        &st,
                        &["status", "--json", "--cloud", &orig],
                        None,
                    ),
                    run_cloud_cmd_with_state(
                        &ca,
                        addr,
                        &st,
                        &["account", "show", "--cloud", &orig],
                        None,
                    ),
                    run_cloud_cmd_with_state(
                        &ca,
                        addr,
                        &st,
                        &["account", "show", "--json", "--cloud", &orig],
                        None,
                    ),
                )
            })
            .await?
        };
        assert!(status_human.status.success());
        assert!(String::from_utf8(status_human.stdout)?.contains("signed out"));
        assert!(status_json.status.success());
        let parsed: Value = serde_json::from_str(&String::from_utf8(status_json.stdout)?)?;
        assert_eq!(parsed["status"], "signed_out");
        assert_eq!(parsed["origin"], origin);
        assert!(status_json.stderr.is_empty());

        assert!(!acct_human.status.success());
        assert!(String::from_utf8(acct_human.stderr)?.contains("not signed in"));
        assert!(!acct_json.status.success());
        let parsed_acct: Value = serde_json::from_str(&String::from_utf8(acct_json.stdout)?)?;
        assert_eq!(parsed_acct["status"], "signed_out");
        assert!(!String::from_utf8(acct_json.stderr)?.is_empty());
        assert_eq!(server.requests().len(), 0);

        // 2. Signed in
        seed_session(&state_path, &origin, SECRET_ACCESS_TOKEN)?;
        let (status_human, status_json, acct_human, acct_json) = {
            let ca = ca_path.clone();
            let st = state_path.clone();
            let orig = origin.clone();
            tokio::task::spawn_blocking(move || {
                (
                    run_cloud_cmd_with_state(&ca, addr, &st, &["status", "--cloud", &orig], None),
                    run_cloud_cmd_with_state(
                        &ca,
                        addr,
                        &st,
                        &["status", "--json", "--cloud", &orig],
                        None,
                    ),
                    run_cloud_cmd_with_state(
                        &ca,
                        addr,
                        &st,
                        &["account", "show", "--cloud", &orig],
                        None,
                    ),
                    run_cloud_cmd_with_state(
                        &ca,
                        addr,
                        &st,
                        &["account", "show", "--json", "--cloud", &orig],
                        None,
                    ),
                )
            })
            .await?
        };
        assert!(status_human.status.success());
        let sh_out = String::from_utf8(status_human.stdout)?;
        assert!(sh_out.contains("signed in") && sh_out.contains("acct_test_01"));
        assert!(!sh_out.contains(SECRET_ACCESS_TOKEN));

        assert!(status_json.status.success());
        let sj_out = String::from_utf8(status_json.stdout)?;
        assert!(!sj_out.contains(SECRET_ACCESS_TOKEN));
        let sj_val: Value = serde_json::from_str(&sj_out)?;
        assert_eq!(sj_val["status"], "signed_in");
        assert_eq!(sj_val["account"]["id"], "acct_test_01");
        assert_eq!(sj_val["user"]["id"], "usr_test_01");
        assert_eq!(sj_val["user"]["email"], "alice@example.com");

        assert!(acct_human.status.success());
        let ah_out = String::from_utf8(acct_human.stdout)?;
        assert!(ah_out.contains("acct_test_01") && ah_out.contains("alice@example.com"));
        assert!(!ah_out.contains(SECRET_ACCESS_TOKEN));

        assert!(acct_json.status.success());
        let aj_out = String::from_utf8(acct_json.stdout)?;
        assert!(!aj_out.contains(SECRET_ACCESS_TOKEN));
        let aj_val: Value = serde_json::from_str(&aj_out)?;
        assert_eq!(aj_val["status"], "signed_in");
        assert_eq!(aj_val["account"]["id"], "acct_test_01");

        let reqs = server.requests();
        assert_eq!(reqs.len(), 4);
        for req in &reqs {
            assert_eq!(req.method, "GET");
            assert_eq!(req.path, "/v1/account");
            assert_eq!(
                req.authorization.as_deref(),
                Some(format!("Bearer {SECRET_ACCESS_TOKEN}").as_str())
            );
        }

        // 3. Unauthorized / revoked (HTTP 401)
        let revoked_server = TestManagementServer::start(host, default_provider(), |port| {
            let mut behavior = ServerBehavior::valid_for(host, "control.example.test", port);
            behavior.account_reply = TokenReply {
                status: StatusCode::UNAUTHORIZED,
                location: None,
                body: json!({ "error": "invalid_token" }).to_string(),
                delay: None,
            };
            behavior
        })
        .await?;
        let revoked_origin = format!("{host}:{}", revoked_server.addr.port());
        seed_session(&state_path, &revoked_origin, SECRET_ACCESS_TOKEN)?;
        let (st_rev_json, acct_rev_json) = {
            let ca = revoked_server.ca_path.clone();
            let raddr = revoked_server.addr;
            let st = state_path.clone();
            let orig = revoked_origin.clone();
            tokio::task::spawn_blocking(move || {
                (
                    run_cloud_cmd_with_state(
                        &ca,
                        raddr,
                        &st,
                        &["status", "--json", "--cloud", &orig],
                        None,
                    ),
                    run_cloud_cmd_with_state(
                        &ca,
                        raddr,
                        &st,
                        &["account", "show", "--json", "--cloud", &orig],
                        None,
                    ),
                )
            })
            .await?
        };
        assert!(!st_rev_json.status.success());
        let rev_stdout = String::from_utf8(st_rev_json.stdout)?;
        let rev_stderr = String::from_utf8(st_rev_json.stderr)?;
        assert!(
            !rev_stdout.contains(SECRET_ACCESS_TOKEN) && !rev_stderr.contains(SECRET_ACCESS_TOKEN)
        );
        let rev_val: Value = serde_json::from_str(&rev_stdout)?;
        assert_eq!(rev_val["status"], "unauthorized");
        assert!(rev_stderr.contains("unauthorized or revoked"));

        assert!(!acct_rev_json.status.success());
        let acct_rev_val: Value = serde_json::from_str(&String::from_utf8(acct_rev_json.stdout)?)?;
        assert_eq!(acct_rev_val["status"], "unauthorized");

        // 4. Unreachable (closed TCP port)
        let closed_listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let closed_addr = closed_listener.local_addr()?;
        drop(closed_listener);
        let unreachable_origin = format!("{host}:{}", closed_addr.port());
        seed_session(&state_path, &unreachable_origin, SECRET_ACCESS_TOKEN)?;
        let (st_unreach_human, st_unreach_json, acct_unreach_json) = {
            let ca = ca_path.clone();
            let st = state_path.clone();
            let orig = unreachable_origin.clone();
            tokio::task::spawn_blocking(move || {
                (
                    run_cloud_cmd_with_state(
                        &ca,
                        closed_addr,
                        &st,
                        &["status", "--cloud", &orig],
                        None,
                    ),
                    run_cloud_cmd_with_state(
                        &ca,
                        closed_addr,
                        &st,
                        &["status", "--json", "--cloud", &orig],
                        None,
                    ),
                    run_cloud_cmd_with_state(
                        &ca,
                        closed_addr,
                        &st,
                        &["account", "show", "--json", "--cloud", &orig],
                        None,
                    ),
                )
            })
            .await?
        };
        assert!(!st_unreach_human.status.success());
        assert!(String::from_utf8(st_unreach_human.stdout)?.contains("unreachable"));
        assert!(!st_unreach_json.status.success());
        let unreach_stdout = String::from_utf8(st_unreach_json.stdout)?;
        let unreach_stderr = String::from_utf8(st_unreach_json.stderr)?;
        assert!(
            !unreach_stdout.contains(SECRET_ACCESS_TOKEN)
                && !unreach_stderr.contains(SECRET_ACCESS_TOKEN)
        );
        let unreach_val: Value = serde_json::from_str(&unreach_stdout)?;
        assert_eq!(unreach_val["status"], "unreachable");
        assert_eq!(unreach_val["origin"], unreachable_origin);
        assert_eq!(
            unreach_val["control"],
            format!("control.example.test:{}", closed_addr.port())
        );
        assert!(unreach_stderr.contains("unreachable"));

        assert!(!acct_unreach_json.status.success());
        let acct_unreach_val: Value =
            serde_json::from_str(&String::from_utf8(acct_unreach_json.stdout)?)?;
        assert_eq!(acct_unreach_val["status"], "unreachable");

        Ok(())
    }

    #[tokio::test]
    async fn cloud_session_list_emits_human_and_secret_free_json_with_sanitized_labels()
    -> TestResult {
        let host = "cloud.example.test";
        let server = TestManagementServer::start(host, default_provider(), |port| {
            ServerBehavior::valid_for(host, "control.example.test", port)
        })
        .await?;
        let origin = format!("{host}:{}", server.addr.port());
        let state_dir = tempfile::tempdir()?;
        seed_session(state_dir.path(), &origin, SECRET_ACCESS_TOKEN)?;

        let ca = server.ca_path.clone();
        let addr = server.addr;
        let st = state_dir.path().to_path_buf();
        let orig = origin.clone();
        let (human, json_out) = tokio::task::spawn_blocking(move || {
            (
                run_cloud_cmd_with_state(
                    &ca,
                    addr,
                    &st,
                    &["session", "list", "--cloud", &orig],
                    None,
                ),
                run_cloud_cmd_with_state(
                    &ca,
                    addr,
                    &st,
                    &["session", "list", "--json", "--cloud", &orig],
                    None,
                ),
            )
        })
        .await?;

        assert!(human.status.success());
        let h_stdout = String::from_utf8(human.stdout)?;
        assert!(h_stdout.contains("sess_test_01"));
        assert!(h_stdout.contains("sess_test_02"));
        assert!(h_stdout.contains("2026-12-26T05:00:00Z"));
        assert!(h_stdout.contains("2026-12-26T05:30:00Z"));
        assert!(h_stdout.contains('*'));
        assert!(
            !h_stdout.contains('\x1b'),
            "control chars must be sanitized"
        );
        assert!(!h_stdout.contains(SECRET_ACCESS_TOKEN));

        assert!(json_out.status.success());
        assert!(json_out.stderr.is_empty());
        let j_stdout = String::from_utf8(json_out.stdout)?;
        assert!(!j_stdout.contains(SECRET_ACCESS_TOKEN));
        let val: Value = serde_json::from_str(&j_stdout)?;
        assert_eq!(val["origin"], origin);
        let list = val["sessions"].as_array().expect("sessions array");
        assert_eq!(list.len(), 2);
        assert_eq!(list[0]["id"], "sess_test_01");
        assert_eq!(list[0]["current"], true);
        assert_eq!(list[0]["created_at"], "2026-12-26T05:00:00Z");
        assert_eq!(list[0]["last_used_at"], "2026-12-26T05:30:00Z");
        assert_eq!(list[0]["device_label"], "macbook[31m-pro");
        assert_eq!(list[1]["id"], "sess_test_02");
        assert_eq!(list[1]["current"], false);

        Ok(())
    }

    #[tokio::test]
    async fn cloud_session_revoke_handles_invalid_id_recent_verification_and_success() -> TestResult
    {
        let host = "cloud.example.test";
        let server = TestManagementServer::start(host, default_provider(), |port| {
            ServerBehavior::valid_for(host, "control.example.test", port)
        })
        .await?;
        let origin = format!("{host}:{}", server.addr.port());
        let state_dir = tempfile::tempdir()?;
        seed_session(state_dir.path(), &origin, SECRET_ACCESS_TOKEN)?;

        // 1. Invalid session IDs (traversal, `current`, shell metacharacters, and the locally
        //    known current session ID) are rejected locally before any HTTP call.
        let addr = server.addr;
        for (bad_id, expected_substr) in [
            ("../other", "invalid session ID"),
            ("current", "runewarp cloud logout"),
            ("CURRENT", "runewarp cloud logout"),
            ("sess;whoami", "invalid session ID"),
            ("sess_test_01", "runewarp cloud logout"),
        ] {
            let ca = server.ca_path.clone();
            let st = state_dir.path().to_path_buf();
            let orig = origin.clone();
            let id_owned = bad_id.to_owned();
            let bad = tokio::task::spawn_blocking(move || {
                run_cloud_cmd_with_state(
                    &ca,
                    addr,
                    &st,
                    &["session", "revoke", &id_owned, "--cloud", &orig],
                    None,
                )
            })
            .await?;
            assert!(!bad.status.success(), "expected failure for id={bad_id}");
            let stderr = String::from_utf8(bad.stderr)?;
            assert!(
                stderr.contains(expected_substr),
                "expected {expected_substr:?} for id={bad_id}, got: {stderr}"
            );
        }
        assert_eq!(server.requests().len(), 0);

        // 2. Valid session ID succeeds
        let ca = server.ca_path.clone();
        let st = state_dir.path().to_path_buf();
        let orig = origin.clone();
        let ok = tokio::task::spawn_blocking(move || {
            run_cloud_cmd_with_state(
                &ca,
                addr,
                &st,
                &["session", "revoke", "sess_test_02", "--cloud", &orig],
                None,
            )
        })
        .await?;
        assert!(ok.status.success());
        let reqs = server.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "DELETE");
        assert_eq!(reqs[0].path, "/v1/sessions/sess_test_02");

        // 3. Structured recent-verification challenge directs explicit `runewarp cloud login` + retry
        let step_up_server = TestManagementServer::start(host, default_provider(), |port| {
            let mut behavior = ServerBehavior::valid_for(host, "control.example.test", port);
            behavior.revoke_reply = TokenReply {
                status: StatusCode::FORBIDDEN,
                location: None,
                body: json!({ "error": "recent_verification_required" }).to_string(),
                delay: None,
            };
            behavior
        })
        .await?;
        let step_up_origin = format!("{host}:{}", step_up_server.addr.port());
        seed_session(state_dir.path(), &step_up_origin, SECRET_ACCESS_TOKEN)?;
        let ca = step_up_server.ca_path.clone();
        let saddr = step_up_server.addr;
        let st = state_dir.path().to_path_buf();
        let orig = step_up_origin.clone();
        let step_up = tokio::task::spawn_blocking(move || {
            run_cloud_cmd_with_state(
                &ca,
                saddr,
                &st,
                &["session", "revoke", "sess_test_02", "--cloud", &orig],
                None,
            )
        })
        .await?;
        assert!(!step_up.status.success());
        let stderr = String::from_utf8(step_up.stderr)?;
        assert!(
            stderr.contains("recent verification") && stderr.contains("runewarp cloud login"),
            "expected step-up guidance, got: {stderr}"
        );
        assert_eq!(
            step_up_server.requests().len(),
            1,
            "must never auto-retry on recent verification challenge"
        );

        // 4. Explicit `--cloud cloud.runewarp.com` is preserved in step-up guidance even when
        //    RUNEWARP_CLOUD points elsewhere.
        let default_host_server =
            TestManagementServer::start("cloud.runewarp.com", default_provider(), |port| {
                let mut behavior =
                    ServerBehavior::valid_for("cloud.runewarp.com", "control.runewarp.com", port);
                behavior.revoke_reply = TokenReply {
                    status: StatusCode::FORBIDDEN,
                    location: None,
                    body: json!({ "error": "recent_verification_required" }).to_string(),
                    delay: None,
                };
                behavior
            })
            .await?;
        seed_session(state_dir.path(), "cloud.runewarp.com", SECRET_ACCESS_TOKEN)?;
        let ca = default_host_server.ca_path.clone();
        let daddr = default_host_server.addr;
        let st = state_dir.path().to_path_buf();
        let explicit_default = tokio::task::spawn_blocking(move || {
            run_cloud_cmd_with_state(
                &ca,
                daddr,
                &st,
                &[
                    "session",
                    "revoke",
                    "sess_test_02",
                    "--cloud",
                    "cloud.runewarp.com",
                ],
                Some("cloud.other.example:8443"),
            )
        })
        .await?;
        assert!(!explicit_default.status.success());
        let stderr = String::from_utf8(explicit_default.stderr)?;
        assert!(
            stderr.contains("runewarp cloud login --cloud cloud.runewarp.com")
                && stderr.contains(
                    "runewarp cloud session revoke --cloud cloud.runewarp.com sess_test_02"
                ),
            "explicit --cloud cloud.runewarp.com must be preserved in guidance: {stderr}"
        );

        Ok(())
    }

    #[tokio::test]
    async fn cloud_reads_reject_reflected_bearer_token_in_human_and_json_output() -> TestResult {
        let host = "cloud.example.test";
        let server = TestManagementServer::start(host, default_provider(), |port| {
            let mut behavior = ServerBehavior::valid_for(host, "control.example.test", port);
            behavior.account_reply = TokenReply {
                status: StatusCode::OK,
                location: None,
                body: json!({
                    "account": { "id": "acct_01", "name": format!("leaked {SECRET_ACCESS_TOKEN}") },
                    "user": { "id": "usr_01" }
                })
                .to_string(),
                delay: None,
            };
            behavior.sessions_reply = TokenReply {
                status: StatusCode::OK,
                location: None,
                body: json!({
                    "sessions": [{
                        "id": "sess_01",
                        "created_at": "2026-12-26T05:00:00Z",
                        "current": true,
                        "device_label": format!("dev-{SECRET_ACCESS_TOKEN}")
                    }]
                })
                .to_string(),
                delay: None,
            };
            behavior
        })
        .await?;
        let origin = format!("{host}:{}", server.addr.port());
        let state_dir = tempfile::tempdir()?;
        seed_session(state_dir.path(), &origin, SECRET_ACCESS_TOKEN)?;

        let ca = server.ca_path.clone();
        let addr = server.addr;
        let st = state_dir.path().to_path_buf();
        let orig = origin.clone();
        let outputs = tokio::task::spawn_blocking(move || {
            vec![
                run_cloud_cmd_with_state(&ca, addr, &st, &["status", "--cloud", &orig], None),
                run_cloud_cmd_with_state(
                    &ca,
                    addr,
                    &st,
                    &["status", "--json", "--cloud", &orig],
                    None,
                ),
                run_cloud_cmd_with_state(
                    &ca,
                    addr,
                    &st,
                    &["account", "show", "--cloud", &orig],
                    None,
                ),
                run_cloud_cmd_with_state(
                    &ca,
                    addr,
                    &st,
                    &["account", "show", "--json", "--cloud", &orig],
                    None,
                ),
                run_cloud_cmd_with_state(
                    &ca,
                    addr,
                    &st,
                    &["session", "list", "--cloud", &orig],
                    None,
                ),
                run_cloud_cmd_with_state(
                    &ca,
                    addr,
                    &st,
                    &["session", "list", "--json", "--cloud", &orig],
                    None,
                ),
            ]
        })
        .await?;

        for output in outputs {
            assert!(!output.status.success(), "reflected bearer token must fail");
            let stdout = String::from_utf8(output.stdout)?;
            let stderr = String::from_utf8(output.stderr)?;
            assert!(
                !stdout.contains(SECRET_ACCESS_TOKEN) && !stderr.contains(SECRET_ACCESS_TOKEN),
                "bearer token leaked: stdout={stdout:?} stderr={stderr:?}"
            );
            assert!(
                stderr.contains("reflected the active bearer token"),
                "expected reflected-secret error, got: {stderr}"
            );
        }

        // Also verify a stored session_id equal to the active bearer token is omitted on both
        // online reads (when `/v1/account` omits session_id) and offline/unreachable reads.
        let clean_server = TestManagementServer::start(host, default_provider(), |port| {
            let mut behavior = ServerBehavior::valid_for(host, "control.example.test", port);
            behavior.account_reply = TokenReply {
                status: StatusCode::OK,
                location: None,
                body: json!({
                    "account": { "id": "acct_01", "name": "Acme" },
                    "user": { "id": "usr_01" }
                })
                .to_string(),
                delay: None,
            };
            behavior
        })
        .await?;
        let clean_origin = format!("{host}:{}", clean_server.addr.port());
        let parsed_clean = runewarp::cloud::ManagementOrigin::parse(&clean_origin)?;
        let store =
            runewarp::cloud::SessionStore::new(state_dir.path().join("runewarp/management"));
        store.save(
            &parsed_clean,
            &runewarp::cloud::StoredSession {
                version: runewarp::cloud::SESSION_SCHEMA_VERSION,
                origin: parsed_clean.authority(),
                issuer: parsed_clean.https_origin(),
                control: parsed_clean.expected_control_address().clone(),
                access_token: runewarp::cloud::AccessToken::new(SECRET_ACCESS_TOKEN.to_owned())?,
                scope: None,
                session_id: Some(SECRET_ACCESS_TOKEN.to_owned()),
                user_id: None,
                account_id: None,
                created_at: None,
            },
        )?;

        let ca_online = clean_server.ca_path.clone();
        let addr_online = clean_server.addr;
        let closed_port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
            .local_addr()?
            .port();
        let addr_offline = SocketAddr::from((Ipv4Addr::LOCALHOST, closed_port));
        let st2 = state_dir.path().to_path_buf();
        let orig2 = clean_origin.clone();
        let stored_outputs = tokio::task::spawn_blocking(move || {
            vec![
                run_cloud_cmd_with_state(
                    &ca_online,
                    addr_online,
                    &st2,
                    &["status", "--json", "--cloud", &orig2],
                    None,
                ),
                run_cloud_cmd_with_state(
                    &ca_online,
                    addr_online,
                    &st2,
                    &["status", "--cloud", &orig2],
                    None,
                ),
                run_cloud_cmd_with_state(
                    &ca_online,
                    addr_offline,
                    &st2,
                    &["status", "--json", "--cloud", &orig2],
                    None,
                ),
            ]
        })
        .await?;
        assert!(stored_outputs[0].status.success());
        assert!(stored_outputs[1].status.success());
        assert!(!stored_outputs[2].status.success());
        for out in &stored_outputs {
            let stdout = String::from_utf8(out.stdout.clone())?;
            let stderr = String::from_utf8(out.stderr.clone())?;
            assert!(
                !stdout.contains(SECRET_ACCESS_TOKEN) && !stderr.contains(SECRET_ACCESS_TOKEN),
                "stored session_id containing bearer token leaked:\nstdout={stdout}\nstderr={stderr}"
            );
        }

        Ok(())
    }

    #[tokio::test]
    async fn cloud_logout_online_offline_no_resurrection_and_leaves_identity_key_untouched()
    -> TestResult {
        let host = "cloud.example.test";
        let server = TestManagementServer::start(host, default_provider(), |port| {
            ServerBehavior::valid_for(host, "control.example.test", port)
        })
        .await?;
        let origin = format!("{host}:{}", server.addr.port());
        let state_dir = tempfile::tempdir()?;
        let data_dir = tempfile::tempdir()?;
        let config_dir = tempfile::tempdir()?;
        let identity_key = data_dir.path().join("runewarp/identity.key");
        let config_file = config_dir.path().join("runewarp/config.toml");
        std::fs::create_dir_all(identity_key.parent().unwrap())?;
        std::fs::create_dir_all(config_file.parent().unwrap())?;
        std::fs::write(&identity_key, "sentinel-endpoint-identity-key")?;
        std::fs::write(&config_file, "control = \"control.example.test\"\n")?;

        let run_logout_with_xdg = |ca_path: &Path,
                                   connect_addr: SocketAddr,
                                   state_home: &Path,
                                   data_home: &Path,
                                   config_home: &Path,
                                   args: &[&str]| {
            let mut cmd = Command::cargo_bin("runewarp").unwrap();
            cmd.arg("cloud")
                .args(args)
                .env_remove("RUNEWARP_CLOUD")
                .env("XDG_STATE_HOME", state_home)
                .env("XDG_DATA_HOME", data_home)
                .env("XDG_CONFIG_HOME", config_home)
                .env("RUNEWARP_TEST_CLOUD_CA_FILE", ca_path)
                .env("RUNEWARP_TEST_CLOUD_CONNECT_ADDR", connect_addr.to_string());
            cmd.output().unwrap()
        };

        // 1. Already signed out
        let ca = server.ca_path.clone();
        let addr = server.addr;
        let st = state_dir.path().to_path_buf();
        let dh = data_dir.path().to_path_buf();
        let ch = config_dir.path().to_path_buf();
        let orig = origin.clone();
        let already = tokio::task::spawn_blocking(move || {
            run_logout_with_xdg(&ca, addr, &st, &dh, &ch, &["logout", "--cloud", &orig])
        })
        .await?;
        assert!(already.status.success());
        assert!(String::from_utf8(already.stdout)?.contains("Already signed out"));

        // 2. Online logout
        seed_session(state_dir.path(), &origin, SECRET_ACCESS_TOKEN)?;
        let ca = server.ca_path.clone();
        let st = state_dir.path().to_path_buf();
        let dh = data_dir.path().to_path_buf();
        let ch = config_dir.path().to_path_buf();
        let orig = origin.clone();
        let online = tokio::task::spawn_blocking(move || {
            run_logout_with_xdg(&ca, addr, &st, &dh, &ch, &["logout", "--cloud", &orig])
        })
        .await?;
        assert!(online.status.success());
        let reqs = server.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "DELETE");
        assert_eq!(reqs[0].path, "/v1/sessions/current");

        // Reload / status must never resurrect deleted session, and machine files stay untouched
        let parsed_origin = ManagementOrigin::parse(&origin)?;
        let store = SessionStore::new(state_dir.path().join("runewarp/management"));
        assert!(store.load(&parsed_origin)?.is_none());
        assert_eq!(
            std::fs::read_to_string(&identity_key)?,
            "sentinel-endpoint-identity-key"
        );
        assert_eq!(
            std::fs::read_to_string(&config_file)?,
            "control = \"control.example.test\"\n"
        );

        // 3. Offline logout still deletes local session and reports uncertain remote revocation
        let closed_listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let closed_addr = closed_listener.local_addr()?;
        drop(closed_listener);
        let offline_origin = format!("{host}:{}", closed_addr.port());
        seed_session(state_dir.path(), &offline_origin, SECRET_ACCESS_TOKEN)?;

        let ca = server.ca_path.clone();
        let st = state_dir.path().to_path_buf();
        let dh = data_dir.path().to_path_buf();
        let ch = config_dir.path().to_path_buf();
        let orig = offline_origin.clone();
        let offline = tokio::task::spawn_blocking(move || {
            run_logout_with_xdg(
                &ca,
                closed_addr,
                &st,
                &dh,
                &ch,
                &["logout", "--cloud", &orig],
            )
        })
        .await?;
        assert!(offline.status.success());
        let stderr = String::from_utf8(offline.stderr)?;
        assert!(
            stderr.contains("uncertain"),
            "expected uncertain remote revocation warning on stderr, got: {stderr}"
        );
        assert!(!stderr.contains(SECRET_ACCESS_TOKEN));
        assert!(
            store
                .load(&ManagementOrigin::parse(&offline_origin)?)?
                .is_none(),
            "local session must still be deleted on offline logout"
        );
        // Verify no resurrection via a fresh `runewarp cloud status --json` subprocess.
        let ca = server.ca_path.clone();
        let st = state_dir.path().to_path_buf();
        let orig = offline_origin.clone();
        let status_after_offline = tokio::task::spawn_blocking(move || {
            run_cloud_cmd_with_state(
                &ca,
                closed_addr,
                &st,
                &["status", "--json", "--cloud", &orig],
                None,
            )
        })
        .await?;
        assert!(status_after_offline.status.success());
        let status_val: Value =
            serde_json::from_str(&String::from_utf8(status_after_offline.stdout)?)?;
        assert_eq!(status_val["status"], "signed_out");
        assert_eq!(
            std::fs::read_to_string(&identity_key)?,
            "sentinel-endpoint-identity-key"
        );
        assert_eq!(
            std::fs::read_to_string(&config_file)?,
            "control = \"control.example.test\"\n"
        );

        Ok(())
    }

    #[tokio::test]
    async fn cloud_logout_all_handles_online_recent_verification_and_offline_uncertainty()
    -> TestResult {
        let host = "cloud.example.test";
        let state_dir = tempfile::tempdir()?;
        let store = SessionStore::new(state_dir.path().join("runewarp/management"));

        // 1. Online logout --all
        let server = TestManagementServer::start(host, default_provider(), |port| {
            ServerBehavior::valid_for(host, "control.example.test", port)
        })
        .await?;
        let origin = format!("{host}:{}", server.addr.port());
        seed_session(state_dir.path(), &origin, SECRET_ACCESS_TOKEN)?;
        let ca = server.ca_path.clone();
        let addr = server.addr;
        let st = state_dir.path().to_path_buf();
        let orig = origin.clone();
        let online = tokio::task::spawn_blocking(move || {
            run_cloud_cmd_with_state(&ca, addr, &st, &["logout", "--all", "--cloud", &orig], None)
        })
        .await?;
        assert!(online.status.success());
        assert_eq!(server.requests()[0].method, "DELETE");
        assert_eq!(server.requests()[0].path, "/v1/sessions");
        assert!(store.load(&ManagementOrigin::parse(&origin)?)?.is_none());

        // 2. Recent-verification challenge preserves local session and exits non-zero
        let step_up_server = TestManagementServer::start(host, default_provider(), |port| {
            let mut behavior = ServerBehavior::valid_for(host, "control.example.test", port);
            behavior.logout_all_reply = TokenReply {
                status: StatusCode::FORBIDDEN,
                location: None,
                body: json!({ "code": "fresh_verification_required" }).to_string(),
                delay: None,
            };
            behavior
        })
        .await?;
        let step_up_origin = format!("{host}:{}", step_up_server.addr.port());
        seed_session(state_dir.path(), &step_up_origin, SECRET_ACCESS_TOKEN)?;
        let ca = step_up_server.ca_path.clone();
        let saddr = step_up_server.addr;
        let st = state_dir.path().to_path_buf();
        let orig = step_up_origin.clone();
        let refused = tokio::task::spawn_blocking(move || {
            run_cloud_cmd_with_state(
                &ca,
                saddr,
                &st,
                &["logout", "--all", "--cloud", &orig],
                None,
            )
        })
        .await?;
        assert!(!refused.status.success());
        let stderr = String::from_utf8(refused.stderr)?;
        assert!(
            stderr.contains("recent verification") && stderr.contains("runewarp cloud login"),
            "expected step-up guidance, got: {stderr}"
        );
        assert!(
            store
                .load(&ManagementOrigin::parse(&step_up_origin)?)?
                .is_some(),
            "local session must be preserved when logout --all is refused for recent verification"
        );

        // 3. Offline logout --all removes local session, reports uncertain remote revocation, exits non-zero
        let closed_listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let closed_addr = closed_listener.local_addr()?;
        drop(closed_listener);
        let offline_origin = format!("{host}:{}", closed_addr.port());
        seed_session(state_dir.path(), &offline_origin, SECRET_ACCESS_TOKEN)?;
        let ca = server.ca_path.clone();
        let st = state_dir.path().to_path_buf();
        let orig = offline_origin.clone();
        let offline = tokio::task::spawn_blocking(move || {
            run_cloud_cmd_with_state(
                &ca,
                closed_addr,
                &st,
                &["logout", "--all", "--cloud", &orig],
                None,
            )
        })
        .await?;
        assert!(!offline.status.success());
        let stderr = String::from_utf8(offline.stderr)?;
        assert!(
            stderr.contains("uncertain"),
            "expected uncertain remote revocation on stderr, got: {stderr}"
        );
        assert!(
            store
                .load(&ManagementOrigin::parse(&offline_origin)?)?
                .is_none(),
            "local session must be removed on offline logout --all"
        );

        Ok(())
    }

    #[tokio::test]
    async fn cloud_logout_racing_concurrent_login_preserves_newer_session() -> TestResult {
        let host = "cloud.example.test";
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let entered_for_server = Arc::clone(&entered);
        let release_for_server = Arc::clone(&release);

        let server = TestManagementServer::start(host, default_provider(), |port| {
            let mut behavior = ServerBehavior::valid_for(host, "control.example.test", port);
            behavior.default_token_reply = TokenReply::ok_token("rw_tok_newer_login_session");
            behavior.logout_current_entered = Some(entered_for_server);
            behavior.logout_current_release = Some(release_for_server);
            behavior
        })
        .await?;
        let origin = format!("{host}:{}", server.addr.port());
        let state_dir = tempfile::tempdir()?;
        seed_session(state_dir.path(), &origin, "rw_tok_older_logout_session")?;

        // Start `cloud logout` in the background; it will pause inside DELETE /v1/sessions/current
        // without holding the origin file lock.
        let ca = server.ca_path.clone();
        let addr = server.addr;
        let st_logout = state_dir.path().to_path_buf();
        let orig_logout = origin.clone();
        let logout_task = tokio::task::spawn_blocking(move || {
            run_cloud_cmd_with_state(
                &ca,
                addr,
                &st_logout,
                &["logout", "--cloud", &orig_logout],
                None,
            )
        });

        // Wait until logout's HTTP request reaches the server (bounded timeout).
        tokio::time::timeout(Duration::from_secs(5), entered.notified())
            .await
            .expect("timed out waiting for DELETE /v1/sessions/current");

        // Complete a concurrent `cloud login` that replaces the stored session with the newer token.
        let ca_login = server.ca_path.clone();
        let st_login = state_dir.path().to_path_buf();
        let orig_login = origin.clone();
        let login_out = tokio::task::spawn_blocking(move || {
            run_cloud_cmd_with_state(
                &ca_login,
                addr,
                &st_login,
                &["login", "--cloud", &orig_login],
                None,
            )
        })
        .await?;
        assert!(login_out.status.success());

        // Release the older logout request; it must confirm remote success and NOT delete the
        // newer login session.
        release.notify_one();
        let logout_out = tokio::time::timeout(Duration::from_secs(5), logout_task)
            .await
            .expect("timed out waiting for cloud logout to finish")?;
        assert!(logout_out.status.success());
        let logout_stdout = String::from_utf8(logout_out.stdout)?;
        let logout_stderr = String::from_utf8(logout_out.stderr)?;
        assert!(
            logout_stderr.is_empty(),
            "expected confirmed remote revocation without stderr warnings, got: {logout_stderr:?}"
        );
        assert!(
            logout_stdout.contains("Revoked prior session")
                && logout_stdout.contains("kept newer local session"),
            "expected confirmed remote revocation preserving newer session, got: {logout_stdout:?}"
        );

        let store = SessionStore::new(state_dir.path().join("runewarp/management"));
        let surviving = store
            .load(&ManagementOrigin::parse(&origin)?)?
            .expect("newer session from concurrent login must survive");
        assert_eq!(
            surviving.access_token.expose_secret(),
            "rw_tok_newer_login_session"
        );

        Ok(())
    }

    #[tokio::test]
    async fn cloud_authenticated_endpoints_reject_classical_only_tls_peer() -> TestResult {
        let host = "cloud.example.test";
        let server = TestManagementServer::start(host, classical_provider(), |port| {
            ServerBehavior::valid_for(host, "control.example.test", port)
        })
        .await?;
        let origin = format!("{host}:{}", server.addr.port());
        let state_dir = tempfile::tempdir()?;
        seed_session(state_dir.path(), &origin, SECRET_ACCESS_TOKEN)?;

        let ca = server.ca_path.clone();
        let addr = server.addr;
        let st = state_dir.path().to_path_buf();
        let orig = origin.clone();
        let (status_out, sessions_out) = tokio::task::spawn_blocking(move || {
            (
                run_cloud_cmd_with_state(&ca, addr, &st, &["status", "--cloud", &orig], None),
                run_cloud_cmd_with_state(
                    &ca,
                    addr,
                    &st,
                    &["session", "list", "--cloud", &orig],
                    None,
                ),
            )
        })
        .await?;

        for output in [status_out, sessions_out] {
            assert!(!output.status.success());
            let stderr = String::from_utf8(output.stderr)?;
            assert!(
                stderr.contains("TLS 1.3") && stderr.contains("X25519MLKEM768"),
                "expected hybrid key exchange error, got: {stderr}"
            );
        }
        assert_eq!(server.requests().len(), 0);

        Ok(())
    }
}

#[tokio::test]
async fn management_client_enforces_request_timeout_against_stalled_server() -> TestResult {
    let host = "cloud.example.test";
    let material = SelfSignedTlsMaterial::generate(host, default_provider())?;
    let acceptor = material.acceptor;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;

    let stalled = tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await
            && let Ok(_tls) = acceptor.accept(tcp).await
        {
            // Keep the TLS stream open without answering the HTTP request.
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });

    let origin = ManagementOrigin::parse(&format!("{host}:{}", addr.port()))?;
    let client = ManagementClient::new(ManagementClientConfig {
        trust: ControlTrust::CaFile(material.ca_path),
        connect_addr: Some(addr),
        request_timeout: Duration::from_millis(150),
        ..ManagementClientConfig::default()
    });

    let err = client.discover_metadata(&origin).await.unwrap_err();
    stalled.abort();
    assert!(
        matches!(err, ManagementClientError::Timeout),
        "expected Timeout, got: {err}"
    );
    Ok(())
}

#[test]
fn cloud_login_rejects_malformed_overrides_via_flag_and_env() {
    for bad in [
        "https://cloud.example.test",
        "user@cloud.example.test",
        "cloud.example.test/path",
        "cloud.example.test?q=1",
        "cloud.example.test#frag",
        "cloud.example.test..",
        "127.0.0.1:443",
        "[::1]:443",
        "cloud.com",
        "api.runewarp.com",
        "cloud.example.test:0",
    ] {
        let flag_assert = Command::cargo_bin("runewarp")
            .unwrap()
            .args(["cloud", "login", "--cloud", bad])
            .env_remove("RUNEWARP_CLOUD")
            .assert()
            .failure();
        let flag_stderr = String::from_utf8(flag_assert.get_output().stderr.clone()).unwrap();
        assert!(flag_stderr.contains("--cloud"), "{bad}: {flag_stderr}");

        let env_assert = Command::cargo_bin("runewarp")
            .unwrap()
            .args(["cloud", "login"])
            .env("RUNEWARP_CLOUD", bad)
            .assert()
            .failure();
        let env_stderr = String::from_utf8(env_assert.get_output().stderr.clone()).unwrap();
        assert!(env_stderr.contains("RUNEWARP_CLOUD"), "{bad}: {env_stderr}");
    }
}

struct ChildGuard(std::process::Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Spawns `runewarp run` with a valid config, waits until it emits a runtime startup log line
/// (proving config preparation succeeded), terminates it, and returns collected stderr lines.
fn spawn_run_until_started(
    config_path: &std::path::Path,
    expected_marker: &str,
    configure_env: impl FnOnce(&mut std::process::Command),
) -> TestResult<String> {
    let bin = assert_cmd::cargo::cargo_bin("runewarp");
    let mut cmd = std::process::Command::new(bin);
    cmd.args(["run", "--config"])
        .arg(config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    configure_env(&mut cmd);

    let mut child = ChildGuard(cmd.spawn()?);
    let stderr = child.0.stderr.take().expect("piped stderr");
    let (tx, rx) = std::sync::mpsc::channel::<std::io::Result<String>>();
    let reader_handle = std::thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    if tx.send(Ok(line)).is_err() {
                        break;
                    }
                }
                Err(error) => {
                    let _ = tx.send(Err(error));
                    break;
                }
            }
        }
    });

    let mut collected = String::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match rx.recv_timeout(remaining) {
            Ok(Ok(line)) => {
                collected.push_str(&line);
                if collected.contains(expected_marker) {
                    break;
                }
            }
            Ok(Err(error)) => {
                drop(child);
                let _ = reader_handle.join();
                return Err(error.into());
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    drop(child);
    let _ = reader_handle.join();
    assert!(
        collected.contains(expected_marker),
        "expected `{expected_marker}` in startup stderr, got:\n{collected}"
    );
    Ok(collected)
}

/// Spawns `runewarp connect` with a valid config and target, waits for an observable runtime
/// connection attempt (via `wait_for_attempt`, proving `resolve()` and `config_overrides()` both
/// succeeded and `run_connect` actually dialed), terminates it, and returns collected stderr.
fn run_connect_until_attempt(
    config_path: &std::path::Path,
    target: &str,
    configure_env: impl FnOnce(&mut std::process::Command),
    wait_for_attempt: impl FnOnce() -> TestResult,
) -> TestResult<String> {
    let bin = assert_cmd::cargo::cargo_bin("runewarp");
    let mut cmd = std::process::Command::new(bin);
    cmd.args(["connect", "--config"])
        .arg(config_path)
        .arg(target)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    configure_env(&mut cmd);

    let mut child = ChildGuard(cmd.spawn()?);
    let stderr = child.0.stderr.take().expect("piped stderr");
    let reader_handle = std::thread::spawn(move || {
        let mut collected = String::new();
        let mut reader = BufReader::new(stderr);
        let mut line = String::new();
        while let Ok(read) = reader.read_line(&mut line) {
            if read == 0 {
                break;
            }
            collected.push_str(&line);
            line.clear();
        }
        collected
    });

    let attempt_result = wait_for_attempt();
    drop(child);
    let collected = reader_handle.join().unwrap_or_default();
    attempt_result.map_err(|error| {
        format!("connect did not reach runtime dial ({error}); stderr:\n{collected}")
    })?;
    Ok(collected)
}

#[test]
fn run_and_connect_ignore_exported_runewarp_cloud_including_non_utf8() -> TestResult {
    let tempdir = tempfile::tempdir()?;
    let identity_path = tempdir.path().join("identity.key");
    let identity_key = runewarp::IdentityKey::generate()?;
    let fingerprint = identity_key.endpoint_identity().to_string();
    std::fs::write(&identity_path, identity_key.to_pem())?;

    // Bind and drop a local port so Static/Control dials fail fast after full config preparation.
    let closed_port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
        .local_addr()?
        .port();

    // Valid Static config
    let static_config = tempdir.path().join("static.toml");
    std::fs::write(
        &static_config,
        format!(
            "relays = [\"localhost:{closed_port}\"]\nidentity-key = \"{}\"\n",
            identity_path.display()
        ),
    )?;
    let static_resolved = runewarp::resolve_selected_endpoint_config(
        runewarp::SelectedEndpointConfig::Explicit(static_config.clone()),
        &runewarp::EndpointRuntimeArgs::default().env("RUNEWARP_CLOUD", "cloud.example.test:8443"),
        &runewarp::EndpointConfigResolutionDefaults {
            identity_key: identity_path.clone(),
        },
    )?;
    assert!(static_resolved.overrides.unknown_environment.is_empty());

    // Valid independent Control config
    let control_config = tempdir.path().join("control.toml");
    std::fs::write(
        &control_config,
        format!(
            "control = \"localhost:{closed_port}\"\nidentity-key = \"{}\"\n",
            identity_path.display()
        ),
    )?;
    let control_resolved = runewarp::resolve_selected_endpoint_config(
        runewarp::SelectedEndpointConfig::Explicit(control_config.clone()),
        &runewarp::EndpointRuntimeArgs::default().env("RUNEWARP_CLOUD", "cloud.example.test:8443"),
        &runewarp::EndpointConfigResolutionDefaults {
            identity_key: identity_path.clone(),
        },
    )?;
    assert!(control_resolved.overrides.unknown_environment.is_empty());

    // Real CLI: `runewarp run` in Static mode starts cleanly with RUNEWARP_CLOUD exported.
    let static_run_stderr = spawn_run_until_started(&static_config, "Endpoint is idle", |cmd| {
        cmd.env("RUNEWARP_CLOUD", "cloud.example.test:8443");
    })?;
    assert!(
        !static_run_stderr.contains("RUNEWARP_CLOUD")
            && !static_run_stderr.contains("unknown environment"),
        "Static runewarp run must ignore RUNEWARP_CLOUD:\n{static_run_stderr}"
    );

    // Real CLI: `runewarp run` with independent Control starts cleanly with RUNEWARP_CLOUD exported.
    let control_run_stderr = spawn_run_until_started(&control_config, "Endpoint is idle", |cmd| {
        cmd.env("RUNEWARP_CLOUD", "cloud.example.test:8443");
    })?;
    assert!(
        !control_run_stderr.contains("RUNEWARP_CLOUD")
            && !control_run_stderr.contains("unknown environment"),
        "Control runewarp run must ignore RUNEWARP_CLOUD:\n{control_run_stderr}"
    );

    // Bind real local UDP (Static Relay) and TCP (independent Control) sockets so `connect`
    // uses the valid identity key, completes `from_process`, `resolve`, and `config_overrides`,
    // and proves it entered `run_connect` by sending a real datagram / TCP connection attempt.
    let static_udp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    static_udp.set_read_timeout(Some(Duration::from_secs(5)))?;
    let static_udp_port = static_udp.local_addr()?.port();
    let static_connect_config = tempdir.path().join("static-connect.toml");
    std::fs::write(
        &static_connect_config,
        format!(
            "relays = [\"localhost:{static_udp_port}\"]\nidentity-key = \"{}\"\n",
            identity_path.display()
        ),
    )?;

    let control_tcp = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    control_tcp.set_nonblocking(true)?;
    let control_tcp_port = control_tcp.local_addr()?.port();
    let control_connect_config = tempdir.path().join("control-connect.toml");
    std::fs::write(
        &control_connect_config,
        format!(
            "control = \"localhost:{control_tcp_port}\"\nidentity-key = \"{}\"\n",
            identity_path.display()
        ),
    )?;

    let wait_for_udp_datagram = |socket: &std::net::UdpSocket| -> TestResult {
        let mut buf = [0u8; 2048];
        let (n, _) = socket.recv_from(&mut buf)?;
        assert!(n > 0, "expected non-empty QUIC Initial datagram");
        Ok(())
    };
    let wait_for_tcp_accept = |listener: &std::net::TcpListener| -> TestResult {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    drop(stream);
                    return Ok(());
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err("timed out waiting for Control TCP connection".into());
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => return Err(error.into()),
            }
        }
    };

    let connect_target = format!("{fingerprint}/ssh");

    // Real CLI: `runewarp connect` in Static mode completes config/env resolution and dials UDP.
    let static_connect_stderr = run_connect_until_attempt(
        &static_connect_config,
        &connect_target,
        |cmd| {
            cmd.env("RUNEWARP_CLOUD", "cloud.example.test:8443");
        },
        || wait_for_udp_datagram(&static_udp),
    )?;
    assert!(
        !static_connect_stderr.contains("RUNEWARP_CLOUD")
            && !static_connect_stderr.contains("unknown environment")
            && !static_connect_stderr.contains("invalid endpoint config"),
        "Static runewarp connect must ignore RUNEWARP_CLOUD:\n{static_connect_stderr}"
    );

    // Real CLI: `runewarp connect` with independent Control completes resolution and dials TCP.
    let control_connect_stderr = run_connect_until_attempt(
        &control_connect_config,
        &connect_target,
        |cmd| {
            cmd.env("RUNEWARP_CLOUD", "cloud.example.test:8443");
        },
        || wait_for_tcp_accept(&control_tcp),
    )?;
    assert!(
        !control_connect_stderr.contains("RUNEWARP_CLOUD")
            && !control_connect_stderr.contains("unknown environment")
            && !control_connect_stderr.contains("invalid endpoint config"),
        "Control runewarp connect must ignore RUNEWARP_CLOUD:\n{control_connect_stderr}"
    );

    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let non_utf8 = OsString::from_vec(vec![0xff, 0xfe]);

        let static_non_utf8 = spawn_run_until_started(&static_config, "Endpoint is idle", |cmd| {
            cmd.env("RUNEWARP_CLOUD", &non_utf8);
        })?;
        assert!(
            !static_non_utf8.contains("RUNEWARP_CLOUD") && !static_non_utf8.contains("UTF-8"),
            "Static runewarp run must skip non-UTF-8 RUNEWARP_CLOUD:\n{static_non_utf8}"
        );

        let control_non_utf8 =
            spawn_run_until_started(&control_config, "Endpoint is idle", |cmd| {
                cmd.env("RUNEWARP_CLOUD", &non_utf8);
            })?;
        assert!(
            !control_non_utf8.contains("RUNEWARP_CLOUD") && !control_non_utf8.contains("UTF-8"),
            "Control runewarp run must skip non-UTF-8 RUNEWARP_CLOUD:\n{control_non_utf8}"
        );

        let static_connect_non_utf8 = run_connect_until_attempt(
            &static_connect_config,
            &connect_target,
            |cmd| {
                cmd.env("RUNEWARP_CLOUD", &non_utf8);
            },
            || wait_for_udp_datagram(&static_udp),
        )?;
        assert!(
            !static_connect_non_utf8.contains("RUNEWARP_CLOUD")
                && !static_connect_non_utf8.contains("UTF-8")
                && !static_connect_non_utf8.contains("invalid endpoint config"),
            "Static runewarp connect must skip non-UTF-8 RUNEWARP_CLOUD:\n{static_connect_non_utf8}"
        );

        let control_connect_non_utf8 = run_connect_until_attempt(
            &control_connect_config,
            &connect_target,
            |cmd| {
                cmd.env("RUNEWARP_CLOUD", &non_utf8);
            },
            || wait_for_tcp_accept(&control_tcp),
        )?;
        assert!(
            !control_connect_non_utf8.contains("RUNEWARP_CLOUD")
                && !control_connect_non_utf8.contains("UTF-8")
                && !control_connect_non_utf8.contains("invalid endpoint config"),
            "Control runewarp connect must skip non-UTF-8 RUNEWARP_CLOUD:\n{control_connect_non_utf8}"
        );
    }

    Ok(())
}
