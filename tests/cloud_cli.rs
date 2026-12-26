//! Integration tests for `runewarp cloud login` driving the real CLI binary against local HTTPS
//! test servers, plus Static and independent Control coexistence when `RUNEWARP_CLOUD` is set.

use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use assert_cmd::Command;
use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const SECRET_DEVICE_CODE: &str = "rw_secret_device_code_must_never_leak_9f8e7d6c";

#[derive(Clone, Debug)]
struct RecordedRequest {
    method: String,
    path: String,
    content_type: Option<String>,
    body: String,
}

#[derive(Clone)]
struct ServerBehavior {
    metadata_status: StatusCode,
    metadata_location: Option<String>,
    metadata_body: String,
    device_status: StatusCode,
    device_location: Option<String>,
    device_body: String,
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
        }
    }
}

struct TestManagementServer {
    addr: SocketAddr,
    ca_path: PathBuf,
    _tempdir: TempDir,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    device_hits: Arc<AtomicUsize>,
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

        let mut tls_config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(cert_der, key_der)?;
        tls_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls_config));

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        let behavior = Arc::new(build_behavior(addr.port()));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let device_hits = Arc::new(AtomicUsize::new(0));

        let shared_requests = Arc::clone(&requests);
        let shared_device_hits = Arc::clone(&device_hits);
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let behavior = Arc::clone(&behavior);
                let requests = Arc::clone(&shared_requests);
                let device_hits = Arc::clone(&shared_device_hits);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let is_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
                    let service = service_fn(move |request: Request<Incoming>| {
                        let behavior = Arc::clone(&behavior);
                        let requests = Arc::clone(&requests);
                        let device_hits = Arc::clone(&device_hits);
                        async move {
                            let method = request.method().to_string();
                            let path = request.uri().path().to_owned();
                            let content_type = request
                                .headers()
                                .get(header::CONTENT_TYPE)
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned);
                            let body_bytes = request
                                .collect()
                                .await
                                .map(|collected| collected.to_bytes())
                                .unwrap_or_default();
                            let body = String::from_utf8_lossy(&body_bytes).into_owned();
                            requests.lock().unwrap().push(RecordedRequest {
                                method,
                                path: path.clone(),
                                content_type,
                                body,
                            });

                            let response = if path == "/.well-known/oauth-authorization-server" {
                                let mut builder =
                                    Response::builder().status(behavior.metadata_status);
                                if let Some(location) = &behavior.metadata_location {
                                    builder = builder.header(header::LOCATION, location);
                                }
                                builder
                                    .header(header::CONTENT_TYPE, "application/json")
                                    .body(Full::new(Bytes::from(behavior.metadata_body.clone())))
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
            task,
        })
    }

    fn device_hits(&self) -> usize {
        self.device_hits.load(Ordering::SeqCst)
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

fn run_cloud_login(
    server: &TestManagementServer,
    args: &[&str],
    env_cloud: Option<&str>,
) -> std::process::Output {
    let mut cmd = Command::cargo_bin("runewarp").unwrap();
    cmd.args(["cloud", "login"])
        .args(args)
        .env_remove("RUNEWARP_CLOUD")
        .env("RUNEWARP_TEST_CLOUD_CA_FILE", &server.ca_path)
        .env("RUNEWARP_TEST_CLOUD_CONNECT_ADDR", server.addr.to_string());
    if let Some(cloud) = env_cloud {
        cmd.env("RUNEWARP_CLOUD", cloud);
    }
    cmd.output().unwrap()
}

#[tokio::test]
async fn cloud_login_verifies_origin_and_starts_device_request_without_leaking_device_code()
-> TestResult {
    let host = "cloud.example.test";
    let server = TestManagementServer::start(host, default_provider(), |port| {
        ServerBehavior::valid_for(host, "control.example.test", port)
    })
    .await?;
    let flag_origin = format!("{host}:{}", server.addr.port());

    // Flag beats RUNEWARP_CLOUD (even when env points at an invalid/other origin).
    let output = tokio::task::spawn_blocking(move || {
        let output = run_cloud_login(
            &server,
            &["--cloud", &flag_origin],
            Some("https://bad.env.invalid"),
        );
        (output, server)
    })
    .await?;
    let (output, server) = output;

    assert!(
        !output.status.success(),
        "cloud login must exit non-zero until polling and session storage land"
    );
    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;

    assert!(
        !stdout.contains(SECRET_DEVICE_CODE) && !stderr.contains(SECRET_DEVICE_CODE),
        "device_code leaked: stdout={stdout:?}, stderr={stderr:?}"
    );
    assert!(
        stderr.contains("not implemented yet"),
        "expected incomplete-login boundary message, got stderr={stderr:?}"
    );

    let requests = server.requests();
    assert_eq!(requests.len(), 2, "expected discovery + device request");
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

    // Also works through RUNEWARP_CLOUD when --cloud is omitted.
    let env_origin = format!("{host}:{}", server.addr.port());
    let output = tokio::task::spawn_blocking(move || {
        let output = run_cloud_login(&server, &[], Some(&env_origin));
        (output, server)
    })
    .await?;
    let (output, server) = output;
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr)?;
    assert!(stderr.contains("not implemented yet"), "{stderr}");
    assert!(!stderr.contains(SECRET_DEVICE_CODE), "{stderr}");
    assert_eq!(server.device_hits(), 2);

    Ok(())
}

#[tokio::test]
async fn cloud_login_rejects_substitutions_and_redirects_before_sending_device_request()
-> TestResult {
    struct Case {
        name: &'static str,
        host: &'static str,
        mutate: fn(&mut ServerBehavior, u16),
    }

    let cases = [
        Case {
            name: "mismatched issuer trailing slash",
            host: "cloud.example.test",
            mutate: |behavior, port| {
                let mut meta: Value = serde_json::from_str(&behavior.metadata_body).unwrap();
                meta["issuer"] = json!(format!("https://cloud.example.test:{port}/"));
                behavior.metadata_body = meta.to_string();
            },
        },
        Case {
            name: "mismatched device_authorization_endpoint host",
            host: "cloud.example.test",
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
            mutate: |behavior, port| {
                let mut meta: Value = serde_json::from_str(&behavior.metadata_body).unwrap();
                meta["runewarp_control"] = json!(format!("control.staging.example.test:{port}"));
                behavior.metadata_body = meta.to_string();
            },
        },
        Case {
            name: "runewarp_control swap staging to prod",
            host: "cloud.staging.example.test",
            mutate: |behavior, port| {
                let mut meta: Value = serde_json::from_str(&behavior.metadata_body).unwrap();
                meta["runewarp_control"] = json!(format!("control.example.test:{port}"));
                behavior.metadata_body = meta.to_string();
            },
        },
        Case {
            name: "runewarp_control port swap",
            host: "cloud.example.test",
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
            mutate: |behavior, port| {
                let mut meta: Value = serde_json::from_str(&behavior.metadata_body).unwrap();
                meta["runewarp_control"] = json!(format!("api.example.test:{port}"));
                behavior.metadata_body = meta.to_string();
            },
        },
        Case {
            name: "metadata 302 redirect refused",
            host: "cloud.example.test",
            mutate: |behavior, port| {
                behavior.metadata_status = StatusCode::FOUND;
                behavior.metadata_location =
                    Some(format!("https://evil.example.test:{port}/metadata"));
            },
        },
        Case {
            name: "metadata body exceeds 64 KiB cap",
            host: "cloud.example.test",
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
async fn cloud_login_rejects_device_redirect_and_substituted_verification_uri() -> TestResult {
    let host = "cloud.example.test";

    // 1. 307 redirect on device authorization endpoint
    let server = TestManagementServer::start(host, default_provider(), |port| {
        let mut behavior = ServerBehavior::valid_for(host, "control.example.test", port);
        behavior.device_status = StatusCode::TEMPORARY_REDIRECT;
        behavior.device_location = Some(format!("https://evil.example.test:{port}/oauth/device"));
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
    assert!(stderr.contains("redirect"), "{stderr}");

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

#[test]
fn run_and_connect_ignore_exported_runewarp_cloud_including_non_utf8() -> TestResult {
    let tempdir = tempfile::tempdir()?;
    let identity_path = tempdir.path().join("identity.key");
    let identity_key = runewarp::IdentityKey::generate()?;
    let fingerprint = identity_key.endpoint_identity().to_string();
    std::fs::write(&identity_path, identity_key.to_pem())?;

    // Bind and immediately drop a TCP/UDP port so `connect` gets a fast connection refusal
    // after full config preparation and warning emission.
    let closed_port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
        .local_addr()?
        .port();

    // Valid Static config: resolves cleanly with RUNEWARP_CLOUD set and produces zero unknown warnings.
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

    // Valid independent Control config: resolves cleanly with RUNEWARP_CLOUD set.
    let control_config = tempdir.path().join("control.toml");
    std::fs::write(
        &control_config,
        format!(
            "control = \"control.other.test:9443\"\nidentity-key = \"{}\"\n",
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

    // Real CLI binary: `runewarp connect` in Static mode with RUNEWARP_CLOUD set.
    let connect_out = Command::cargo_bin("runewarp")?
        .args(["connect", "--config"])
        .arg(&static_config)
        .arg(format!("{fingerprint}/ssh"))
        .env("RUNEWARP_CLOUD", "cloud.example.test:8443")
        .output()?;
    let connect_stderr = String::from_utf8(connect_out.stderr)?;
    assert!(
        !connect_stderr.contains("RUNEWARP_CLOUD")
            && !connect_stderr.contains("unknown environment"),
        "runewarp connect must ignore RUNEWARP_CLOUD: {connect_stderr}"
    );

    // Real CLI binary: `runewarp run` with an invalid relay after env load, verifying no UTF-8
    // error or unknown-variable warning for RUNEWARP_CLOUD (including non-UTF-8 on Unix).
    let bad_static = tempdir.path().join("bad-static.toml");
    std::fs::write(
        &bad_static,
        format!(
            "relays = [\"127.0.0.1\"]\nidentity-key = \"{}\"\n",
            identity_path.display()
        ),
    )?;
    let run_out = Command::cargo_bin("runewarp")?
        .args(["run", "--config"])
        .arg(&bad_static)
        .env("RUNEWARP_CLOUD", "cloud.example.test:8443")
        .output()?;
    let run_stderr = String::from_utf8(run_out.stderr)?;
    assert!(
        !run_stderr.contains("RUNEWARP_CLOUD"),
        "runewarp run must ignore RUNEWARP_CLOUD: {run_stderr}"
    );

    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let non_utf8 = OsString::from_vec(vec![0xff, 0xfe]);
        let out = Command::cargo_bin("runewarp")?
            .args(["run", "--config"])
            .arg(&bad_static)
            .env("RUNEWARP_CLOUD", &non_utf8)
            .output()?;
        let stderr = String::from_utf8(out.stderr)?;
        assert!(
            !stderr.contains("RUNEWARP_CLOUD") && !stderr.contains("UTF-8"),
            "runewarp run must skip RUNEWARP_CLOUD before UTF-8 decoding: {stderr}"
        );

        let out = Command::cargo_bin("runewarp")?
            .args(["connect", "--config"])
            .arg(&control_config)
            .arg("not-a-valid-target")
            .env("RUNEWARP_CLOUD", &non_utf8)
            .output()?;
        let stderr = String::from_utf8(out.stderr)?;
        assert!(
            !stderr.contains("RUNEWARP_CLOUD") && !stderr.contains("UTF-8"),
            "runewarp connect must skip RUNEWARP_CLOUD before UTF-8 decoding: {stderr}"
        );
    }

    Ok(())
}
