//! Integration tests for `runewarp cloud gateway {target,suspend,resume,delete}` driving the real
//! CLI binary against a local TLS 1.3 X25519MLKEM768 HTTPS simulated management API server with
//! real Unix PTY interaction and strict stdout/stderr stream separation checks.

#[cfg(all(debug_assertions, unix))]
mod cli_gateway_lifecycle_fixture_tests {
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

    const SECRET_ACCESS_TOKEN: &str = "rw_secret_lifecycle_mgmt_tok_4455667788";
    const KEY_OLD: &str = "rw1faak775mpuxjhy0f9j99ma4yfcqjx3t83x4ummcpydzk0zdtehhsxsqd7a";
    const KEY_NEW: &str = "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md";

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
        connection_state: String,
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
                "connection": { "state": self.connection_state },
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
        enforcement: Option<String>,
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
            if let Some(ref enf) = self.enforcement {
                obj["enforcement"] = json!(enf);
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
    }

    impl FixtureAssignment {
        fn to_json(&self) -> Value {
            json!({
                "id": self.id,
                "gateway_id": self.gateway_id,
                "version": self.version,
                "service": self.service,
                "hostname": self.hostname,
                "hostname_kind": self.hostname_kind,
                "http_redirect": self.http_redirect,
                "lifecycle": self.lifecycle,
            })
        }
    }

    #[derive(Clone, Default)]
    struct MutationBehavior {
        fail_with_503: usize,
        apply_before_503: bool,
        return_pending: bool,
        keep_previous_target_on_pending: bool,
        recent_verification_code: Option<String>,
    }

    struct FixtureState {
        expected_token: String,
        endpoints: HashMap<String, FixtureEndpoint>,
        gateways: HashMap<String, FixtureGateway>,
        gateway_order: Vec<String>,
        assignments: HashMap<String, Vec<FixtureAssignment>>,
        /// Maps `(action, gateway_id, request_id)` -> `(fingerprint, saved_response_body, status)`
        idempotency_store: HashMap<(String, String, String), (String, Value, StatusCode)>,
        retarget: MutationBehavior,
        suspend: MutationBehavior,
        resume: MutationBehavior,
        delete: MutationBehavior,
        requests: Vec<RecordedRequest>,
    }

    impl FixtureState {
        fn standard() -> Self {
            let old_ep = FixtureEndpoint {
                id: "inst_old_home".to_owned(),
                name: "home-old".to_owned(),
                version: 2,
                endpoint_identity: KEY_OLD.to_owned(),
                lifecycle: "active".to_owned(),
                connection_state: "connected".to_owned(),
                services: vec!["web".to_owned(), "photos".to_owned()],
                freshness: "fresh".to_owned(),
            };
            let new_ep = FixtureEndpoint {
                id: "inst_new_edge".to_owned(),
                name: "edge-new".to_owned(),
                version: 4,
                endpoint_identity: KEY_NEW.to_owned(),
                lifecycle: "active".to_owned(),
                connection_state: "connected".to_owned(),
                services: vec!["web".to_owned(), "photos".to_owned()],
                freshness: "fresh".to_owned(),
            };
            let gw = FixtureGateway {
                id: "gw_01".to_owned(),
                name: "public-edge".to_owned(),
                version: 3,
                cell_edit_version: Some(7),
                state: "active".to_owned(),
                enforcement: None,
                public_address: Some("gw-01.ingress.example.test".to_owned()),
                target_endpoint: old_ep.clone(),
            };
            let mut endpoints = HashMap::new();
            endpoints.insert(old_ep.id.clone(), old_ep);
            endpoints.insert(new_ep.id.clone(), new_ep);

            let mut gateways = HashMap::new();
            gateways.insert(gw.id.clone(), gw);

            let mut assignments = HashMap::new();
            assignments.insert(
                "gw_01".to_owned(),
                vec![
                    FixtureAssignment {
                        id: "asgn_web".to_owned(),
                        gateway_id: "gw_01".to_owned(),
                        version: 1,
                        service: "web".to_owned(),
                        hostname: "web.example.com".to_owned(),
                        hostname_kind: "custom".to_owned(),
                        http_redirect: true,
                        lifecycle: "active".to_owned(),
                    },
                    FixtureAssignment {
                        id: "asgn_photos".to_owned(),
                        gateway_id: "gw_01".to_owned(),
                        version: 1,
                        service: "photos".to_owned(),
                        hostname: "photos.example.com".to_owned(),
                        hostname_kind: "custom".to_owned(),
                        http_redirect: false,
                        lifecycle: "active".to_owned(),
                    },
                ],
            );

            Self {
                expected_token: SECRET_ACCESS_TOKEN.to_owned(),
                endpoints,
                gateways,
                gateway_order: vec!["gw_01".to_owned()],
                assignments,
                idempotency_store: HashMap::new(),
                retarget: MutationBehavior::default(),
                suspend: MutationBehavior::default(),
                resume: MutationBehavior::default(),
                delete: MutationBehavior::default(),
                requests: Vec::new(),
            }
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
        let body_text = String::from_utf8_lossy(&body_bytes).into_owned();

        let mut guard = state.lock().expect("lock");
        guard.requests.push(RecordedRequest {
            method: method.to_string(),
            path: path.clone(),
            idempotency_key: idempotency_key.clone(),
            body: body_text,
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

            if let Some(gw_id) = rest.strip_suffix("/assignments")
                && method == http::Method::GET
            {
                if !guard.gateways.contains_key(gw_id) {
                    return Ok(json_response(
                        StatusCode::NOT_FOUND,
                        json!({ "error": "not_found" }),
                    ));
                }
                let list: Vec<Value> = guard
                    .assignments
                    .get(gw_id)
                    .map(|items| items.iter().map(FixtureAssignment::to_json).collect())
                    .unwrap_or_default();
                return Ok(json_response(
                    StatusCode::OK,
                    json!({ "assignments": list }),
                ));
            }

            // POST /v1/gateways/<id>/target
            if let Some(gw_id) = rest.strip_suffix("/target")
                && method == http::Method::POST
            {
                if let Some(ref code) = guard.retarget.recent_verification_code {
                    return Ok(json_response(
                        StatusCode::FORBIDDEN,
                        json!({ "error": code }),
                    ));
                }
                let Ok(parsed) = serde_json::from_slice::<Value>(&body_bytes) else {
                    return Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": "invalid_json" }),
                    ));
                };
                let req_id = idempotency_key
                    .or_else(|| parsed["request_id"].as_str().map(str::to_owned))
                    .unwrap_or_default();
                let target_ep_id = parsed["target_endpoint_id"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                let exp_ver = parsed["gateway_expected_version"].as_u64().unwrap_or(0);
                let fingerprint = format!("{gw_id}:{target_ep_id}");

                if let Some((prev_fp, prev_body, prev_status)) = guard
                    .idempotency_store
                    .get(&("target".to_owned(), gw_id.to_owned(), req_id.clone()))
                    .cloned()
                {
                    if prev_fp != fingerprint {
                        return Ok(json_response(
                            StatusCode::CONFLICT,
                            json!({ "error": "request_id_conflict" }),
                        ));
                    }
                    if guard.retarget.fail_with_503 > 0 {
                        guard.retarget.fail_with_503 -= 1;
                        return Ok(json_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            json!({ "error": "temporary_unavailable" }),
                        ));
                    }
                    return Ok(json_response(prev_status, prev_body));
                }

                if guard.retarget.fail_with_503 > 0 && !guard.retarget.apply_before_503 {
                    guard.retarget.fail_with_503 -= 1;
                    return Ok(json_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        json!({ "error": "temporary_unavailable" }),
                    ));
                }

                let Some(new_ep) = guard.endpoints.get(&target_ep_id).cloned() else {
                    return Ok(json_response(
                        StatusCode::NOT_FOUND,
                        json!({ "error": "not_found" }),
                    ));
                };
                let active_assignments = guard.assignments.get(gw_id).cloned().unwrap_or_default();
                let inactive_assignments: Vec<String> = active_assignments
                    .iter()
                    .filter(|a| {
                        a.lifecycle == "active"
                            && !new_ep.services.iter().any(|svc| svc == &a.service)
                    })
                    .map(|a| a.hostname.clone())
                    .collect();

                let pending = guard.retarget.return_pending;
                let keep_previous = guard.retarget.keep_previous_target_on_pending;
                let Some(gw) = guard.gateways.get_mut(gw_id) else {
                    return Ok(json_response(
                        StatusCode::NOT_FOUND,
                        json!({ "error": "not_found" }),
                    ));
                };
                if gw.version != exp_ver {
                    return Ok(json_response(
                        StatusCode::CONFLICT,
                        json!({ "error": "version_conflict" }),
                    ));
                }
                gw.version += 1;
                if !(pending && keep_previous) {
                    gw.target_endpoint = new_ep;
                }
                gw.enforcement = Some(if pending { "pending" } else { "enforced" }.to_owned());
                let snapshot = gw.to_json();
                let status = if pending {
                    StatusCode::ACCEPTED
                } else {
                    StatusCode::OK
                };
                let resp_body = json!({
                    "request_id": req_id,
                    "enforcement": if pending { "pending" } else { "enforced" },
                    "gateway": snapshot,
                    "inactive_assignments": inactive_assignments,
                });
                guard.idempotency_store.insert(
                    ("target".to_owned(), gw_id.to_owned(), req_id),
                    (fingerprint, resp_body.clone(), status),
                );
                if guard.retarget.fail_with_503 > 0 {
                    guard.retarget.fail_with_503 -= 1;
                    return Ok(json_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        json!({ "error": "temporary_unavailable" }),
                    ));
                }
                return Ok(json_response(status, resp_body));
            }

            // POST /v1/gateways/<id>/suspend
            if let Some(gw_id) = rest.strip_suffix("/suspend")
                && method == http::Method::POST
            {
                if let Some(ref code) = guard.suspend.recent_verification_code {
                    return Ok(json_response(
                        StatusCode::FORBIDDEN,
                        json!({ "error": code }),
                    ));
                }
                let Ok(parsed) = serde_json::from_slice::<Value>(&body_bytes) else {
                    return Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": "invalid_json" }),
                    ));
                };
                let req_id = idempotency_key
                    .or_else(|| parsed["request_id"].as_str().map(str::to_owned))
                    .unwrap_or_default();
                let exp_ver = parsed["expected_version"].as_u64().unwrap_or(0);
                let fingerprint = format!("{gw_id}:suspend");

                if let Some((prev_fp, prev_body, prev_status)) = guard
                    .idempotency_store
                    .get(&("suspend".to_owned(), gw_id.to_owned(), req_id.clone()))
                    .cloned()
                {
                    if prev_fp != fingerprint {
                        return Ok(json_response(
                            StatusCode::CONFLICT,
                            json!({ "error": "request_id_conflict" }),
                        ));
                    }
                    if guard.suspend.fail_with_503 > 0 {
                        guard.suspend.fail_with_503 -= 1;
                        return Ok(json_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            json!({ "error": "temporary_unavailable" }),
                        ));
                    }
                    return Ok(json_response(prev_status, prev_body));
                }

                if guard.suspend.fail_with_503 > 0 && !guard.suspend.apply_before_503 {
                    guard.suspend.fail_with_503 -= 1;
                    return Ok(json_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        json!({ "error": "temporary_unavailable" }),
                    ));
                }

                let pending = guard.suspend.return_pending;
                let Some(gw) = guard.gateways.get_mut(gw_id) else {
                    return Ok(json_response(
                        StatusCode::NOT_FOUND,
                        json!({ "error": "not_found" }),
                    ));
                };
                if gw.version != exp_ver {
                    return Ok(json_response(
                        StatusCode::CONFLICT,
                        json!({ "error": "version_conflict" }),
                    ));
                }
                gw.version += 1;
                gw.state = "suspended".to_owned();
                gw.enforcement = Some(if pending { "pending" } else { "enforced" }.to_owned());
                let snapshot = gw.to_json();
                let status = if pending {
                    StatusCode::ACCEPTED
                } else {
                    StatusCode::OK
                };
                let resp_body = json!({
                    "request_id": req_id,
                    "enforcement": if pending { "pending" } else { "enforced" },
                    "gateway": snapshot,
                });
                guard.idempotency_store.insert(
                    ("suspend".to_owned(), gw_id.to_owned(), req_id),
                    (fingerprint, resp_body.clone(), status),
                );
                return Ok(json_response(status, resp_body));
            }

            // POST /v1/gateways/<id>/resume
            if let Some(gw_id) = rest.strip_suffix("/resume")
                && method == http::Method::POST
            {
                if let Some(ref code) = guard.resume.recent_verification_code {
                    return Ok(json_response(
                        StatusCode::FORBIDDEN,
                        json!({ "error": code }),
                    ));
                }
                let Ok(parsed) = serde_json::from_slice::<Value>(&body_bytes) else {
                    return Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": "invalid_json" }),
                    ));
                };
                let req_id = idempotency_key
                    .or_else(|| parsed["request_id"].as_str().map(str::to_owned))
                    .unwrap_or_default();
                let exp_ver = parsed["expected_version"].as_u64().unwrap_or(0);
                let fingerprint = format!("{gw_id}:resume");

                if let Some((prev_fp, prev_body, prev_status)) = guard
                    .idempotency_store
                    .get(&("resume".to_owned(), gw_id.to_owned(), req_id.clone()))
                    .cloned()
                {
                    if prev_fp != fingerprint {
                        return Ok(json_response(
                            StatusCode::CONFLICT,
                            json!({ "error": "request_id_conflict" }),
                        ));
                    }
                    if guard.resume.fail_with_503 > 0 {
                        guard.resume.fail_with_503 -= 1;
                        return Ok(json_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            json!({ "error": "temporary_unavailable" }),
                        ));
                    }
                    return Ok(json_response(prev_status, prev_body));
                }

                if guard.resume.fail_with_503 > 0 && !guard.resume.apply_before_503 {
                    guard.resume.fail_with_503 -= 1;
                    return Ok(json_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        json!({ "error": "temporary_unavailable" }),
                    ));
                }

                let pending = guard.resume.return_pending;
                let Some(gw) = guard.gateways.get_mut(gw_id) else {
                    return Ok(json_response(
                        StatusCode::NOT_FOUND,
                        json!({ "error": "not_found" }),
                    ));
                };
                if gw.version != exp_ver {
                    return Ok(json_response(
                        StatusCode::CONFLICT,
                        json!({ "error": "version_conflict" }),
                    ));
                }
                gw.version += 1;
                if pending {
                    // Interrupted / pending resume keeps state suspended with pending enforcement.
                    gw.state = "suspended".to_owned();
                    gw.enforcement = Some("pending".to_owned());
                } else {
                    gw.state = "active".to_owned();
                    gw.enforcement = Some("enforced".to_owned());
                }
                let snapshot = gw.to_json();
                let status = if pending {
                    StatusCode::ACCEPTED
                } else {
                    StatusCode::OK
                };
                let resp_body = json!({
                    "request_id": req_id,
                    "enforcement": if pending { "pending" } else { "enforced" },
                    "gateway": snapshot,
                });
                guard.idempotency_store.insert(
                    ("resume".to_owned(), gw_id.to_owned(), req_id),
                    (fingerprint, resp_body.clone(), status),
                );
                if guard.resume.fail_with_503 > 0 {
                    guard.resume.fail_with_503 -= 1;
                    return Ok(json_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        json!({ "error": "temporary_unavailable" }),
                    ));
                }
                return Ok(json_response(status, resp_body));
            }

            // POST /v1/gateways/<id>/delete
            if let Some(gw_id) = rest.strip_suffix("/delete")
                && method == http::Method::POST
            {
                if let Some(ref code) = guard.delete.recent_verification_code {
                    return Ok(json_response(
                        StatusCode::FORBIDDEN,
                        json!({ "error": code }),
                    ));
                }
                let Ok(parsed) = serde_json::from_slice::<Value>(&body_bytes) else {
                    return Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": "invalid_json" }),
                    ));
                };
                let req_id = idempotency_key
                    .or_else(|| parsed["request_id"].as_str().map(str::to_owned))
                    .unwrap_or_default();
                let exp_ver = parsed["expected_version"].as_u64().unwrap_or(0);
                let exp_name = parsed["expected_name"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                let fingerprint = format!("{gw_id}:delete:{exp_name}");

                if let Some((prev_fp, prev_body, prev_status)) = guard
                    .idempotency_store
                    .get(&("delete".to_owned(), gw_id.to_owned(), req_id.clone()))
                    .cloned()
                {
                    if prev_fp != fingerprint {
                        return Ok(json_response(
                            StatusCode::CONFLICT,
                            json!({ "error": "request_id_conflict" }),
                        ));
                    }
                    if guard.delete.fail_with_503 > 0 {
                        guard.delete.fail_with_503 -= 1;
                        return Ok(json_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            json!({ "error": "temporary_unavailable" }),
                        ));
                    }
                    return Ok(json_response(prev_status, prev_body));
                }

                if guard.delete.fail_with_503 > 0 && !guard.delete.apply_before_503 {
                    guard.delete.fail_with_503 -= 1;
                    return Ok(json_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        json!({ "error": "temporary_unavailable" }),
                    ));
                }

                let pending = guard.delete.return_pending;
                let Some(gw) = guard.gateways.get_mut(gw_id) else {
                    return Ok(json_response(
                        StatusCode::NOT_FOUND,
                        json!({ "error": "not_found" }),
                    ));
                };
                if gw.version != exp_ver || gw.name != exp_name {
                    return Ok(json_response(
                        StatusCode::CONFLICT,
                        json!({ "error": "version_conflict" }),
                    ));
                }
                gw.version += 1;
                gw.state = "deleted".to_owned();
                gw.enforcement = Some(if pending { "pending" } else { "enforced" }.to_owned());
                let snapshot = gw.to_json();
                let status = if pending {
                    StatusCode::ACCEPTED
                } else {
                    StatusCode::OK
                };
                let resp_body = json!({
                    "request_id": req_id,
                    "enforcement": if pending { "pending" } else { "enforced" },
                    "gateway": snapshot,
                });
                guard.idempotency_store.insert(
                    ("delete".to_owned(), gw_id.to_owned(), req_id),
                    (fingerprint, resp_body.clone(), status),
                );
                return Ok(json_response(status, resp_body));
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

    impl LocalDecoys {
        fn assert_untouched(&self) -> TestResult {
            assert_eq!(std::fs::read(&self.key_path)?, self.key_bytes);
            assert_eq!(std::fs::read(&self.config_path)?, self.config_bytes);
            assert_eq!(std::fs::read(&self.binding_path)?, self.binding_bytes);
            Ok(())
        }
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

        fn wait_for_exit(mut self, timeout: Duration) -> TestResult<(ExitStatus, String, String)> {
            let deadline = Instant::now() + timeout;
            let status = loop {
                if let Some(status) = self.child.try_wait()? {
                    break status;
                }
                if Instant::now() >= deadline {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    return Err(format!(
                        "timed out waiting for child exit; stdout:\n{}\nstderr:\n{}",
                        self.stdout.text(),
                        self.stderr.text()
                    )
                    .into());
                }
                std::thread::sleep(Duration::from_millis(10));
            };
            drop(self.master.take());
            if let Some(handle) = self.stdout_handle.take() {
                let _ = handle.join();
            }
            if let Some(handle) = self.stderr_handle.take() {
                let _ = handle.join();
            }
            Ok((status, self.stdout.text(), self.stderr.text()))
        }
    }

    fn assert_no_grant_mutations(state: &Arc<Mutex<FixtureState>>) {
        let guard = state.lock().expect("lock");
        for req in &guard.requests {
            assert!(
                !req.path.starts_with("/v1/grants"),
                "unexpected /v1/grants request: {} {}",
                req.method,
                req.path
            );
            assert!(
                !req.body.contains("BEGIN PRIVATE KEY"),
                "request body must never contain private key material"
            );
        }
    }

    fn assert_no_key_or_token_leak(stdout: &str, stderr: &str, decoys: &LocalDecoys) {
        assert!(!stdout.contains(SECRET_ACCESS_TOKEN));
        assert!(!stderr.contains(SECRET_ACCESS_TOKEN));
        let key_text = String::from_utf8_lossy(&decoys.key_bytes);
        assert!(!stdout.contains("BEGIN PRIVATE KEY"));
        assert!(!stderr.contains("BEGIN PRIVATE KEY"));
        assert!(!stdout.contains(key_text.as_ref()));
        assert!(!stderr.contains(key_text.as_ref()));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn move_with_offline_old_target_partial_eligibility_and_stream_purity() -> TestResult {
        let mut state = FixtureState::standard();
        state
            .endpoints
            .get_mut("inst_old_home")
            .unwrap()
            .connection_state = "disconnected".to_owned();
        let new_ep = state.endpoints.get_mut("inst_new_edge").unwrap();
        new_ep.freshness = "stale".to_owned();
        new_ep.services = vec!["web".to_owned()]; // `photos` missing/unopted

        let host = "cloud.lifecycle-move.example.test";
        let server = start_server(host, state).await?;
        let origin_arg = format!("{host}:{}", server.addr.port());
        let origin = ManagementOrigin::parse(&origin_arg)?;

        let env = CleanMachineEnv::new()?;
        env.save_session(&origin, SECRET_ACCESS_TOKEN)?;
        let decoys = env.plant_local_decoys(&origin)?;

        let mut pty = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &[
                "gateway",
                "target",
                "gw_01",
                "--endpoint",
                "inst_new_edge",
                "--json",
            ],
            None,
        )?;
        pty.stderr
            .wait_for("Confirm moving Gateway public-edge", Duration::from_secs(5))?;
        let preview = pty.stderr.text();
        assert!(preview.contains(KEY_OLD), "preview missing old rw1 key");
        assert!(preview.contains(KEY_NEW), "preview missing new rw1 key");
        assert!(
            preview.contains("offline"),
            "preview should highlight offline old target: {preview}"
        );
        assert!(
            preview.contains("stale"),
            "preview should warn about stale inventory: {preview}"
        );
        assert!(
            preview.contains("photos.example.com") && preview.contains("will remain inactive"),
            "preview should highlight partial Service eligibility gap: {preview}"
        );
        assert!(
            preview.contains("gw-01.ingress.example.test (preserved across move)"),
            "preview should show preserved stable public address: {preview}"
        );
        assert!(
            preview.contains("downtime"),
            "preview should warn about potential downtime: {preview}"
        );
        assert!(
            pty.stdout.text().is_empty(),
            "stdout must stay empty while prompting"
        );

        pty.send_line("y")?;
        let (status, stdout, stderr) = pty.wait_for_exit(Duration::from_secs(5))?;
        assert!(status.success(), "stderr: {stderr}");

        let parsed: Value = serde_json::from_str(stdout.trim())?;
        assert_eq!(parsed["enforcement"], "enforced");
        assert_eq!(
            parsed["preserved_public_address"],
            "gw-01.ingress.example.test"
        );
        assert_eq!(parsed["gateway"]["target_endpoint"]["id"], "inst_new_edge");
        assert_eq!(
            parsed["inactive_assignments"],
            json!(["photos.example.com"])
        );

        assert_no_grant_mutations(&server.state);
        assert_no_key_or_token_leak(&stdout, &stderr, &decoys);
        decoys.assert_untouched()?;

        // Verify non-interactive data commands (`list` and `show --json`) remain preserved.
        let show_out = env
            .command(&server)
            .args([
                "cloud",
                "--cloud",
                &origin_arg,
                "gateway",
                "show",
                "gw_01",
                "--json",
            ])
            .output()?;
        assert!(show_out.status.success());
        let show_json: Value = serde_json::from_slice(&show_out.stdout)?;
        assert_eq!(
            show_json["gateway"]["target_endpoint"]["id"],
            "inst_new_edge"
        );

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn move_refuses_stale_confirmation_non_tty_and_presupplied_input() -> TestResult {
        let host = "cloud.lifecycle-stale.example.test";
        let server = start_server(host, FixtureState::standard()).await?;
        let origin_arg = format!("{host}:{}", server.addr.port());
        let origin = ManagementOrigin::parse(&origin_arg)?;

        let env = CleanMachineEnv::new()?;
        env.save_session(&origin, SECRET_ACCESS_TOKEN)?;

        // 1. Non-TTY stdin refused.
        let non_tty = env
            .command(&server)
            .args([
                "cloud",
                "--cloud",
                &origin_arg,
                "gateway",
                "target",
                "gw_01",
                "--endpoint",
                "inst_new_edge",
            ])
            .write_stdin("y\n")
            .output()?;
        assert!(!non_tty.status.success());
        assert!(non_tty.stdout.is_empty());

        // 2. Pre-supplied PTY stdin refused.
        let pre = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["gateway", "target", "gw_01", "--endpoint", "inst_new_edge"],
            Some(b"y\n"),
        )?;
        let (pre_status, pre_stdout, _pre_stderr) = pre.wait_for_exit(Duration::from_secs(5))?;
        assert!(!pre_status.success());
        assert!(pre_stdout.is_empty());

        // 3. Mid-confirmation Gateway version drift aborts before committing.
        let mut pty = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["gateway", "target", "gw_01", "--endpoint", "inst_new_edge"],
            None,
        )?;
        pty.stderr
            .wait_for("Confirm moving Gateway public-edge", Duration::from_secs(5))?;
        {
            let mut guard = server.state.lock().expect("lock");
            guard.gateways.get_mut("gw_01").unwrap().version += 1;
        }
        pty.send_line("y")?;
        let (status, stdout, stderr) = pty.wait_for_exit(Duration::from_secs(5))?;
        assert!(!status.success());
        assert!(stdout.is_empty());
        assert!(stderr.contains("aborted"), "stderr: {stderr}");

        // Verify no POST /v1/gateways/gw_01/target was ever dispatched.
        let guard = server.state.lock().expect("lock");
        assert!(
            !guard
                .requests
                .iter()
                .any(|r| r.method == "POST" && r.path.ends_with("/target")),
            "stale confirmation must not dispatch POST /target"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn move_lost_reply_recovery_pending_no_auto_activation_and_conflict() -> TestResult {
        let mut state = FixtureState::standard();
        state.retarget.fail_with_503 = 2;
        state.retarget.return_pending = true;

        let host = "cloud.lifecycle-retry.example.test";
        let server = start_server(host, state).await?;
        let origin_arg = format!("{host}:{}", server.addr.port());
        let origin = ManagementOrigin::parse(&origin_arg)?;

        let env = CleanMachineEnv::new()?;
        env.save_session(&origin, SECRET_ACCESS_TOKEN)?;

        let mut pty = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &[
                "gateway",
                "target",
                "gw_01",
                "--endpoint",
                "inst_new_edge",
                "--request-id",
                "req_move_fixed_1",
                "--json",
            ],
            None,
        )?;
        pty.stderr
            .wait_for("Confirm moving Gateway public-edge", Duration::from_secs(5))?;
        pty.send_line("y")?;
        let (status, stdout, stderr) = pty.wait_for_exit(Duration::from_secs(5))?;
        assert!(status.success(), "stderr: {stderr}");

        let parsed: Value = serde_json::from_str(stdout.trim())?;
        assert_eq!(parsed["request_id"], "req_move_fixed_1");
        assert_eq!(parsed["enforcement"], "pending");

        // All 3 POST /target attempts must carry the exact same Idempotency-Key and no
        // automatic activation request follows.
        {
            let guard = server.state.lock().expect("lock");
            let target_posts: Vec<&RecordedRequest> = guard
                .requests
                .iter()
                .filter(|r| r.method == "POST" && r.path == "/v1/gateways/gw_01/target")
                .collect();
            assert_eq!(target_posts.len(), 3);
            for post in target_posts {
                assert_eq!(post.idempotency_key.as_deref(), Some("req_move_fixed_1"));
            }
        }

        // `gateway list` distinguishes pending enforcement in human output.
        let list_out = env
            .command(&server)
            .args(["cloud", "--cloud", &origin_arg, "gateway", "list"])
            .output()?;
        assert!(list_out.status.success());
        let list_text = String::from_utf8_lossy(&list_out.stdout);
        assert!(
            list_text.contains("(enforcement pending)"),
            "gateway list should show pending enforcement: {list_text}"
        );

        // Fresh explicit retry of the pending move to `inst_new_edge` WITH a fresh `--request-id`
        // must STILL preview pending enforcement and require `[y/N]` confirmation (never bypass).
        server.state.lock().expect("lock").retarget.return_pending = false;
        let mut fresh_move = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &[
                "gateway",
                "target",
                "gw_01",
                "--endpoint",
                "inst_new_edge",
                "--request-id",
                "req_move_fresh_retry_1",
                "--json",
            ],
            None,
        )?;
        fresh_move
            .stderr
            .wait_for("Confirm moving Gateway public-edge", Duration::from_secs(5))?;
        assert!(
            fresh_move
                .stderr
                .text()
                .contains("Pending enforcement:    pending"),
            "fresh explicit retry of pending move must preview pending enforcement"
        );
        fresh_move.send_line("y")?;
        let (fm_status, fm_stdout, fm_stderr) = fresh_move.wait_for_exit(Duration::from_secs(5))?;
        assert!(fm_status.success(), "stderr: {fm_stderr}");
        let fm_json: Value = serde_json::from_str(fm_stdout.trim())?;
        assert_eq!(fm_json["enforcement"], "enforced");
        assert_eq!(fm_json["gateway"]["target_endpoint"]["id"], "inst_new_edge");

        // Now test exhausted 503 after server applied `202 Pending` keeping the PREVIOUS target
        // Endpoint -> manual retry with `--expected-version` + `--request-id` confirms cleanly,
        // and conflicting replay with same --request-id against another target surfaces
        // RequestIdConflict unmasked.
        {
            let mut guard = server.state.lock().expect("lock");
            guard.endpoints.insert(
                "inst_third".to_owned(),
                FixtureEndpoint {
                    id: "inst_third".to_owned(),
                    name: "third".to_owned(),
                    version: 1,
                    endpoint_identity: KEY_OLD.to_owned(),
                    lifecycle: "active".to_owned(),
                    connection_state: "connected".to_owned(),
                    services: vec!["web".to_owned()],
                    freshness: "fresh".to_owned(),
                },
            );
            guard.retarget.fail_with_503 = 10;
            guard.retarget.apply_before_503 = true;
            guard.retarget.return_pending = true;
            guard.retarget.keep_previous_target_on_pending = true;
        }

        let mut pty2 = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &[
                "gateway",
                "target",
                "gw_01",
                "--endpoint",
                "inst_third",
                "--request-id",
                "req_move_lost_2",
            ],
            None,
        )?;
        pty2.stderr
            .wait_for("Confirm moving Gateway public-edge", Duration::from_secs(5))?;
        pty2.send_line("y")?;
        let (status2, stdout2, stderr2) = pty2.wait_for_exit(Duration::from_secs(5))?;
        assert!(!status2.success());
        assert!(stdout2.is_empty());
        assert!(
            stderr2.contains("req_move_lost_2"),
            "uncertain reply must print request ID for manual retry: {stderr2}"
        );

        // Clear 503s and manually retry with the preserved --expected-version + --request-id
        // while Gateway still shows previous target (`inst_new_edge`) + `enforcement: pending`.
        server.state.lock().expect("lock").retarget.fail_with_503 = 0;
        let manual_retry = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &[
                "gateway",
                "target",
                "gw_01",
                "--endpoint",
                "inst_third",
                "--expected-version",
                "5",
                "--request-id",
                "req_move_lost_2",
                "--json",
            ],
            None,
        )?;
        let (retry_status, retry_stdout, retry_stderr) =
            manual_retry.wait_for_exit(Duration::from_secs(5))?;
        assert!(retry_status.success(), "stderr: {retry_stderr}");
        let retry_json: Value = serde_json::from_str(retry_stdout.trim())?;
        assert_eq!(retry_json["request_id"], "req_move_lost_2");
        assert_eq!(retry_json["enforcement"], "pending");

        // Reusing req_move_lost_2 for a different target must surface RequestIdConflict unmasked.
        let mut conflict_pty = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &[
                "gateway",
                "target",
                "gw_01",
                "--endpoint",
                "inst_old_home",
                "--request-id",
                "req_move_lost_2",
            ],
            None,
        )?;
        conflict_pty
            .stderr
            .wait_for("Confirm moving Gateway public-edge", Duration::from_secs(5))?;
        conflict_pty.send_line("y")?;
        let (conf_status, conf_stdout, conf_stderr) =
            conflict_pty.wait_for_exit(Duration::from_secs(5))?;
        assert!(!conf_status.success());
        assert!(conf_stdout.is_empty());
        assert!(
            conf_stderr.contains("already used for a different Gateway request"),
            "expected RequestIdConflict unmasked: {conf_stderr}"
        );

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn move_recent_proof_challenge_exits_nonzero_without_auto_retry() -> TestResult {
        let mut state = FixtureState::standard();
        state.retarget.recent_verification_code = Some("recent_verification_required".to_owned());

        let host = "cloud.lifecycle-proof.example.test";
        let server = start_server(host, state).await?;
        let origin_arg = format!("{host}:{}", server.addr.port());
        let origin = ManagementOrigin::parse(&origin_arg)?;

        let env = CleanMachineEnv::new()?;
        env.save_session(&origin, SECRET_ACCESS_TOKEN)?;

        let mut pty = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["gateway", "target", "gw_01", "--endpoint", "inst_new_edge"],
            None,
        )?;
        pty.stderr
            .wait_for("Confirm moving Gateway public-edge", Duration::from_secs(5))?;
        pty.send_line("y")?;
        let (status, stdout, stderr) = pty.wait_for_exit(Duration::from_secs(5))?;
        assert!(!status.success());
        assert!(stdout.is_empty());
        assert!(
            stderr.contains("runewarp cloud login"),
            "expected login guidance: {stderr}"
        );
        let target_posts = server
            .state
            .lock()
            .expect("lock")
            .requests
            .iter()
            .filter(|r| r.method == "POST" && r.path == "/v1/gateways/gw_01/target")
            .count();
        assert_eq!(
            target_posts, 1,
            "must not auto-retry recent-proof challenge"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn suspend_ordinary_session_and_resume_recent_proof_and_pending() -> TestResult {
        let mut state = FixtureState::standard();
        state.suspend.return_pending = false;

        let host = "cloud.lifecycle-suspend.example.test";
        let server = start_server(host, state).await?;
        let origin_arg = format!("{host}:{}", server.addr.port());
        let origin = ManagementOrigin::parse(&origin_arg)?;

        let env = CleanMachineEnv::new()?;
        env.save_session(&origin, SECRET_ACCESS_TOKEN)?;
        let decoys = env.plant_local_decoys(&origin)?;

        // 1. Suspend with ordinary session -> succeeds, notes private calls continue unaffected.
        let mut sus_pty = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["gateway", "suspend", "gw_01", "--json"],
            None,
        )?;
        sus_pty.stderr.wait_for(
            "Confirm suspending Gateway public-edge",
            Duration::from_secs(5),
        )?;
        let sus_preview = sus_pty.stderr.text();
        assert!(
            sus_preview.contains(
                "Private calls, private Caller grants, and local files continue unaffected"
            ),
            "suspend preview must state private calls continue unaffected: {sus_preview}"
        );
        sus_pty.send_line("y")?;
        let (sus_status, sus_stdout, sus_stderr) = sus_pty.wait_for_exit(Duration::from_secs(5))?;
        assert!(sus_status.success(), "stderr: {sus_stderr}");
        let sus_json: Value = serde_json::from_str(sus_stdout.trim())?;
        assert_eq!(sus_json["enforcement"], "enforced");
        assert_eq!(sus_json["gateway"]["state"], "suspended");

        // 2. Resume with recent-proof challenge -> exits non-zero without auto-retry.
        server
            .state
            .lock()
            .expect("lock")
            .resume
            .recent_verification_code = Some("expired_proof".to_owned());
        let mut res_challenge = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["gateway", "resume", "gw_01"],
            None,
        )?;
        res_challenge.stderr.wait_for(
            "Confirm resuming Gateway public-edge",
            Duration::from_secs(5),
        )?;
        res_challenge.send_line("y")?;
        let (rc_status, rc_stdout, rc_stderr) =
            res_challenge.wait_for_exit(Duration::from_secs(5))?;
        assert!(!rc_status.success());
        assert!(rc_stdout.is_empty());
        assert!(rc_stderr.contains("runewarp cloud login"));
        assert_eq!(
            server
                .state
                .lock()
                .expect("lock")
                .requests
                .iter()
                .filter(|r| r.method == "POST" && r.path == "/v1/gateways/gw_01/resume")
                .count(),
            1
        );

        // 3. Resume applies pending (202 Accepted), then reply is lost (exhausted 503) ->
        //    manual `--request-id` recovery succeeds without VersionConflict and reports pending
        //    enforcement with no automatic activation.
        {
            let mut guard = server.state.lock().expect("lock");
            guard.resume.recent_verification_code = None;
            guard.resume.return_pending = true;
            guard.resume.fail_with_503 = 10;
            guard.resume.apply_before_503 = true;
        }
        let mut res_lost = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &[
                "gateway",
                "resume",
                "gw_01",
                "--request-id",
                "req_resume_pending_1",
            ],
            None,
        )?;
        res_lost.stderr.wait_for(
            "Confirm resuming Gateway public-edge",
            Duration::from_secs(5),
        )?;
        assert!(
            !res_lost
                .stderr
                .text()
                .contains("Pending enforcement:    enforced"),
            "preview must never label enforced state as Pending enforcement"
        );
        res_lost.send_line("y")?;
        let (rl_status, rl_stdout, rl_stderr) = res_lost.wait_for_exit(Duration::from_secs(5))?;
        assert!(!rl_status.success());
        assert!(rl_stdout.is_empty());
        assert!(rl_stderr.contains("req_resume_pending_1"));

        // Clear 503s and manually recover with the exact printed `--expected-version` + `--request-id`
        // (human output must report pending enforcement, never "is active").
        server.state.lock().expect("lock").resume.fail_with_503 = 0;
        let res_recover = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &[
                "gateway",
                "resume",
                "gw_01",
                "--expected-version",
                "4",
                "--request-id",
                "req_resume_pending_1",
            ],
            None,
        )?;
        let (rp_status, rp_stdout, rp_stderr) =
            res_recover.wait_for_exit(Duration::from_secs(5))?;
        assert!(rp_status.success(), "stderr: {rp_stderr}");
        assert!(
            rp_stdout.contains("Resume saved; enforcement is pending"),
            "human output of pending resume recovery must report pending: {rp_stdout}"
        );
        assert!(
            !rp_stdout.contains("is active"),
            "pending resume recovery must never claim Gateway is active: {rp_stdout}"
        );

        // 4. Fresh explicit retry WITH a fresh `--request-id` still previews pending enforcement
        //    and requires `[y/N]` confirmation (never bypassing confirmation), then completes.
        server.state.lock().expect("lock").resume.return_pending = false;
        let mut res_enforced = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &[
                "gateway",
                "resume",
                "gw_01",
                "--request-id",
                "req_resume_fresh_2",
                "--json",
            ],
            None,
        )?;
        res_enforced.stderr.wait_for(
            "Confirm resuming Gateway public-edge",
            Duration::from_secs(5),
        )?;
        assert!(
            res_enforced
                .stderr
                .text()
                .contains("Pending enforcement:    pending"),
            "fresh explicit retry must preview pending enforcement"
        );
        res_enforced.send_line("y")?;
        let (re_status, re_stdout, re_stderr) =
            res_enforced.wait_for_exit(Duration::from_secs(5))?;
        assert!(re_status.success(), "stderr: {re_stderr}");
        let re_json: Value = serde_json::from_str(re_stdout.trim())?;
        assert_eq!(re_json["enforcement"], "enforced");
        assert_eq!(re_json["gateway"]["state"], "active");

        assert_no_grant_mutations(&server.state);
        assert_no_key_or_token_leak(&re_stdout, &re_stderr, &decoys);
        decoys.assert_untouched()?;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn delete_requires_exact_name_checks_recent_proof_and_refuses_replacement() -> TestResult
    {
        let host = "cloud.lifecycle-delete.example.test";
        let server = start_server(host, FixtureState::standard()).await?;
        let origin_arg = format!("{host}:{}", server.addr.port());
        let origin = ManagementOrigin::parse(&origin_arg)?;

        let env = CleanMachineEnv::new()?;
        env.save_session(&origin, SECRET_ACCESS_TOKEN)?;
        let decoys = env.plant_local_decoys(&origin)?;

        // 1. Typing wrong display name is refused without calling POST /delete.
        let mut wrong_name = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["gateway", "delete", "gw_01", "--expected-version", "3"],
            None,
        )?;
        wrong_name.stderr.wait_for(
            "Type the current Gateway display name (public-edge)",
            Duration::from_secs(5),
        )?;
        wrong_name.send_line("wrong-name")?;
        let (wn_status, wn_stdout, _wn_stderr) =
            wrong_name.wait_for_exit(Duration::from_secs(5))?;
        assert!(!wn_status.success());
        assert!(wn_stdout.is_empty());
        assert_eq!(
            server
                .state
                .lock()
                .expect("lock")
                .requests
                .iter()
                .filter(|r| r.method == "POST" && r.path.ends_with("/delete"))
                .count(),
            0
        );

        // 2. Recent-proof challenge exits non-zero without auto-retry.
        server
            .state
            .lock()
            .expect("lock")
            .delete
            .recent_verification_code = Some("step_up_required".to_owned());
        let mut step_up = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["gateway", "delete", "gw_01", "--expected-version", "3"],
            None,
        )?;
        step_up.stderr.wait_for(
            "Type the current Gateway display name (public-edge)",
            Duration::from_secs(5),
        )?;
        step_up.send_line("public-edge")?;
        let (su_status, su_stdout, su_stderr) = step_up.wait_for_exit(Duration::from_secs(5))?;
        assert!(!su_status.success());
        assert!(su_stdout.is_empty());
        assert!(su_stderr.contains("runewarp cloud login"));
        assert_eq!(
            server
                .state
                .lock()
                .expect("lock")
                .requests
                .iter()
                .filter(|r| r.method == "POST" && r.path == "/v1/gateways/gw_01/delete")
                .count(),
            1
        );

        // 3. Exact name confirmation with pending enforcement (202 Accepted) succeeds for gw_01.
        {
            let mut guard = server.state.lock().expect("lock");
            guard.delete.recent_verification_code = None;
            guard.delete.return_pending = true;
        }
        let mut del_pty = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &[
                "gateway",
                "delete",
                "gw_01",
                "--expected-version",
                "3",
                "--json",
            ],
            None,
        )?;
        del_pty.stderr.wait_for(
            "Type the current Gateway display name (public-edge)",
            Duration::from_secs(5),
        )?;
        del_pty.send_line("public-edge")?;
        let (del_status, del_stdout, del_stderr) = del_pty.wait_for_exit(Duration::from_secs(5))?;
        assert!(del_status.success(), "stderr: {del_stderr}");
        let del_json: Value = serde_json::from_str(del_stdout.trim())?;
        assert_eq!(del_json["enforcement"], "pending");
        assert_eq!(del_json["gateway"]["id"], "gw_01");
        assert_eq!(del_json["gateway"]["state"], "deleted");

        // 4. Replacement Gateway with the same display name (`public-edge`) under new ID `gw_02`
        //    cannot be deleted by an old request bound to `gw_01` or stale `--expected-version 3`.
        {
            let mut guard = server.state.lock().expect("lock");
            let ep = guard.endpoints.get("inst_old_home").unwrap().clone();
            guard.gateways.insert(
                "gw_02".to_owned(),
                FixtureGateway {
                    id: "gw_02".to_owned(),
                    name: "public-edge".to_owned(),
                    version: 1,
                    cell_edit_version: Some(1),
                    state: "active".to_owned(),
                    enforcement: None,
                    public_address: Some("gw-02.ingress.example.test".to_owned()),
                    target_endpoint: ep,
                },
            );
            guard.gateway_order.push("gw_02".to_owned());
        }

        // Old request bound to gw_01 is refused (AlreadyDeleted) and never touches gw_02.
        let old_id_retry = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["gateway", "delete", "gw_01", "--expected-version", "3"],
            None,
        )?;
        let (oi_status, oi_stdout, _oi_stderr) =
            old_id_retry.wait_for_exit(Duration::from_secs(5))?;
        assert!(!oi_status.success());
        assert!(oi_stdout.is_empty());

        // Stale expected-version 3 against replacement gw_02 (version 1) is rejected cleanly.
        let stale_ver_repl = PtyChild::spawn(
            &env,
            &server,
            &origin_arg,
            &["gateway", "delete", "gw_02", "--expected-version", "3"],
            None,
        )?;
        let (sv_status, sv_stdout, _sv_stderr) =
            stale_ver_repl.wait_for_exit(Duration::from_secs(5))?;
        assert!(!sv_status.success());
        assert!(sv_stdout.is_empty());
        assert_eq!(
            server.state.lock().expect("lock").gateways["gw_02"].state,
            "active",
            "replacement Gateway with same display name must remain active"
        );

        assert_no_grant_mutations(&server.state);
        assert_no_key_or_token_leak(&del_stdout, &del_stderr, &decoys);
        decoys.assert_untouched()?;
        Ok(())
    }
}
