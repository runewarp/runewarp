//! Integration tests for `runewarp cloud enroll` and `runewarp cloud login --enroll` driving the
//! real CLI binary against a local HTTPS fixture server with independent ECDSA P-256 proof and
//! stored-approval final-consent verification over a real Unix pseudo-terminal.

#[cfg(all(debug_assertions, unix))]
mod cli_enroll_fixture_tests {
    use std::collections::{HashMap, VecDeque};
    use std::fs::{File, OpenOptions};
    use std::io::{Read, Write as _};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::os::fd::AsFd as _;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command as StdCommand, ExitStatus, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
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

    struct StreamCapture {
        buf: Mutex<String>,
        notify: Condvar,
    }

    impl StreamCapture {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                buf: Mutex::new(String::new()),
                notify: Condvar::new(),
            })
        }

        fn spawn_reader<R: Read + Send + 'static>(
            mut reader: R,
        ) -> (Arc<Self>, std::thread::JoinHandle<()>) {
            let capture = Self::new();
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

        fn snapshot(&self) -> String {
            self.buf.lock().unwrap().clone()
        }
    }

    /// Drives the real `runewarp` binary with a real Unix pseudo-terminal on stdin while keeping
    /// stdout and stderr cleanly separated on pipes for prompt-synchronized interaction.
    struct PtyProcess {
        child: Child,
        master: Option<File>,
        stdout: Arc<StreamCapture>,
        stderr: Arc<StreamCapture>,
        stdout_thread: Option<std::thread::JoinHandle<()>>,
        stderr_thread: Option<std::thread::JoinHandle<()>>,
    }

    impl PtyProcess {
        fn spawn(
            tempdir: &Path,
            server: &EnrollmentFixtureServer,
            args: &[&str],
            extra_envs: &[(&str, &str)],
        ) -> TestResult<Self> {
            let master_fd = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY)?;
            fcntl_setfd(&master_fd, FdFlags::CLOEXEC)?;
            grantpt(&master_fd)?;
            unlockpt(&master_fd)?;
            let slave_path = ptsname(&master_fd, Vec::new())?;
            let slave_path_str = slave_path.to_str()?;
            let slave_file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(slave_path_str)?;

            if let Ok(mut termios) = tcgetattr(slave_file.as_fd()) {
                termios.local_modes.remove(LocalModes::ECHO);
                let _ = tcsetattr(slave_file.as_fd(), OptionalActions::Now, &termios);
            }

            let master_file = File::from(master_fd);
            let bin = assert_cmd::cargo::cargo_bin("runewarp");
            let mut cmd = StdCommand::new(bin);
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
                .stdin(Stdio::from(slave_file))
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .args(args);
            for (key, value) in extra_envs {
                cmd.env(key, value);
            }

            let mut child = cmd.spawn()?;
            let (stdout, stdout_thread) = StreamCapture::spawn_reader(child.stdout.take().unwrap());
            let (stderr, stderr_thread) = StreamCapture::spawn_reader(child.stderr.take().unwrap());

            Ok(Self {
                child,
                master: Some(master_file),
                stdout,
                stderr,
                stdout_thread: Some(stdout_thread),
                stderr_thread: Some(stderr_thread),
            })
        }

        fn wait_for_stdout(&self, needle: &str, timeout: Duration) -> Result<(), String> {
            self.stdout.wait_for(needle, timeout)
        }

        fn wait_for_stderr(&self, needle: &str, timeout: Duration) -> Result<(), String> {
            self.stderr.wait_for(needle, timeout)
        }

        fn write_tty(&mut self, text: &str) -> TestResult {
            let master = self.master.as_mut().ok_or("PTY master already closed")?;
            master.write_all(text.as_bytes())?;
            master.flush()?;
            Ok(())
        }

        fn close_tty(&mut self) {
            self.master.take();
        }

        fn send_sigint(&self) -> TestResult {
            let raw_pid = i32::try_from(self.child.id())?;
            let pid = Pid::from_raw(raw_pid).ok_or("invalid child pid")?;
            kill_process(pid, Signal::INT)?;
            Ok(())
        }

        fn wait_exit(mut self, timeout: Duration) -> TestResult<(ExitStatus, String, String)> {
            let deadline = Instant::now() + timeout;
            let status = loop {
                if let Some(status) = self.child.try_wait()? {
                    break status;
                }
                if Instant::now() >= deadline {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    return Err(format!(
                        "child process timed out\nstdout:\n{}\nstderr:\n{}",
                        self.stdout.snapshot(),
                        self.stderr.snapshot()
                    )
                    .into());
                }
                std::thread::sleep(Duration::from_millis(10));
            };
            if let Some(handle) = self.stdout_thread.take() {
                let _ = handle.join();
            }
            if let Some(handle) = self.stderr_thread.take() {
                let _ = handle.join();
            }
            Ok((status, self.stdout.snapshot(), self.stderr.snapshot()))
        }
    }

    impl Drop for PtyProcess {
        fn drop(&mut self) {
            if self.child.try_wait().ok().flatten().is_none() {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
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
        Delayed(Duration),
        WaitThenApprove {
            gate: Arc<AtomicBool>,
            installation_name: Option<String>,
            owner: Value,
        },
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
        StallAfterCommit(Duration),
        OwnerMismatchError,
        MismatchedOwnerIn200 { account_id: String, user_id: String },
        MismatchedKeyIn200 { endpoint_identity: String },
        IdentityRetiredError,
        ProofReplayedError,
        ChallengeExpiredError,
        DeniedError,
        ExpiredError,
    }

    #[derive(Clone, Copy)]
    enum ChallengeReflection {
        ChallengeId,
        Nonce,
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
        reflect_handle_in_challenge: Option<(String, ChallengeReflection)>,
        discovery_delay: Option<Duration>,
        start_delay: Option<Duration>,
        stall_tls_after_finalize_challenge: Option<Duration>,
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
                reflect_handle_in_challenge: None,
                discovery_delay: None,
                start_delay: None,
                stall_tls_after_finalize_challenge: None,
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

    #[derive(Clone, Debug)]
    struct CommittedInstallation {
        installation_id: String,
        endpoint_identity: String,
        owner_account_id: String,
        owner_user_id: String,
        retired: bool,
    }

    struct ServerState {
        config: FixtureConfig,
        next_challenge_seq: u64,
        challenges: HashMap<String, IssuedChallenge>,
        enrollment: Option<ActiveEnrollment>,
        committed_installation: Option<CommittedInstallation>,
        enforce_stateful_installation: bool,
        requests: Vec<RecordedRequest>,
        verified_proof_count: usize,
        verified_consent_count: usize,
        finalize_challenge_issued: bool,
        tls_stall_entered: bool,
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
                committed_installation: None,
                enforce_stateful_installation: false,
                requests: Vec::new(),
                verified_proof_count: 0,
                verified_consent_count: 0,
                finalize_challenge_issued: false,
                tls_stall_entered: false,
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
                        let tls_stall = {
                            let mut st = state.lock().unwrap();
                            if st.finalize_challenge_issued {
                                if st.config.stall_tls_after_finalize_challenge.is_some() {
                                    st.tls_stall_entered = true;
                                }
                                st.config.stall_tls_after_finalize_challenge
                            } else {
                                None
                            }
                        };
                        if let Some(delay) = tls_stall {
                            tokio::time::sleep(delay).await;
                        }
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

        async fn stop(mut self) {
            self.task.abort();
            let _ = (&mut self.task).await;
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

        let pre_delay = {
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
            match (method.as_str(), path.as_str()) {
                ("GET", "/.well-known/oauth-authorization-server") => st.config.discovery_delay,
                ("POST", "/v1/enrollments") => st.config.start_delay,
                _ => None,
            }
        };
        if let Some(delay) = pre_delay {
            tokio::time::sleep(delay).await;
        }

        let mut post_delay: Option<Duration> = None;
        let resp = {
            let mut st = state.lock().unwrap();
            match (method.as_str(), path.as_str()) {
                ("GET", "/.well-known/oauth-authorization-server") => {
                    let origin = st.config.origin.clone();
                    let control = st.config.control.clone();
                    Ok(json_response(
                        StatusCode::OK,
                        json!({
                            "issuer": origin,
                            "device_authorization_endpoint": format!("{origin}/oauth/device"),
                            "token_endpoint": format!("{origin}/oauth/token"),
                            "runewarp_control": control,
                            "grant_types_supported": ["urn:ietf:params:oauth:grant-type:device_code"]
                        })
                        .to_string(),
                    ))
                }
                ("POST", "/oauth/device") => {
                    let origin = st.config.origin.clone();
                    Ok(json_response(
                        StatusCode::OK,
                        json!({
                            "device_code": SECRET_DEVICE_CODE,
                            "user_code": "LOGN-1111",
                            "verification_uri": format!("{origin}/device"),
                            "expires_in": 600,
                            "interval": 1
                        })
                        .to_string(),
                    ))
                }
                ("POST", "/oauth/token") => {
                    if st.config.device_token_ok {
                        Ok(json_response(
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
                        ))
                    } else {
                        Ok(json_response(
                            StatusCode::BAD_REQUEST,
                            json!({ "error": "access_denied" }).to_string(),
                        ))
                    }
                }
                ("GET", "/v1/account") => {
                    let expected_auth = format!("Bearer {SECRET_ACCESS_TOKEN}");
                    let provided = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok());
                    if provided != Some(expected_auth.as_str()) {
                        Ok(json_response(
                            StatusCode::UNAUTHORIZED,
                            json!({ "error": "invalid_token" }).to_string(),
                        ))
                    } else {
                        let owner = st.config.default_owner.clone();
                        Ok(json_response(
                            StatusCode::OK,
                            json!({
                                "account": { "id": owner["account_id"], "name": owner["account_name"] },
                                "user": { "id": owner["user_id"], "email": owner["user_email"], "name": owner["user_name"] },
                                "session_id": "sess_login_01"
                            })
                            .to_string(),
                        ))
                    }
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
                    let mut challenge_id = format!("chg_{seq:04}");
                    let mut nonce = format!("nonce_unique_value_{seq:012}");
                    if let Some((target_purpose, field)) = &st.config.reflect_handle_in_challenge
                        && target_purpose == &purpose
                    {
                        match field {
                            ChallengeReflection::ChallengeId => {
                                challenge_id = SECRET_ENROLLMENT_HANDLE.to_owned();
                            }
                            ChallengeReflection::Nonce => {
                                nonce = SECRET_ENROLLMENT_HANDLE.to_owned();
                            }
                        }
                    }
                    if purpose == "enrollment.finalize" {
                        st.finalize_challenge_issued = true;
                    }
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
                    Ok(json_response(
                        StatusCode::OK,
                        json!({
                            "challenge_id": challenge_id,
                            "purpose": purpose,
                            "nonce": nonce,
                            "expires_in": ttl
                        })
                        .to_string(),
                    ))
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
                    Ok(json_response(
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
                    ))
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
                    if enr.handle != handle || enr.endpoint_identity != challenge.endpoint_identity
                    {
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
                        ScriptedPollReply::Pending => Ok(json_response(
                            StatusCode::OK,
                            json!({ "status": "pending" }).to_string(),
                        )),
                        ScriptedPollReply::SlowDown => Ok(json_response(
                            StatusCode::OK,
                            json!({ "status": "slow_down" }).to_string(),
                        )),
                        ScriptedPollReply::Delayed(delay) => {
                            post_delay = Some(delay);
                            Ok(json_response(
                                StatusCode::OK,
                                json!({ "status": "pending" }).to_string(),
                            ))
                        }
                        ScriptedPollReply::WaitThenApprove {
                            gate,
                            installation_name,
                            owner,
                        } => {
                            if !gate.load(Ordering::SeqCst) {
                                st.config.poll_replies.push_front(
                                    ScriptedPollReply::WaitThenApprove {
                                        gate,
                                        installation_name,
                                        owner,
                                    },
                                );
                                Ok(json_response(
                                    StatusCode::OK,
                                    json!({ "status": "pending" }).to_string(),
                                ))
                            } else {
                                let enr = st.enrollment.as_mut().unwrap();
                                let approved_name = installation_name
                                    .unwrap_or_else(|| enr.installation_name.clone());
                                enr.approved_name = Some(approved_name.clone());
                                enr.approved_owner = Some(owner.clone());
                                let enrollment_id = enr.enrollment_id.clone();
                                Ok(json_response(
                                    StatusCode::OK,
                                    json!({
                                        "status": "approved",
                                        "enrollment_id": enrollment_id,
                                        "installation_name": approved_name,
                                        "approving_identity": owner
                                    })
                                    .to_string(),
                                ))
                            }
                        }
                        ScriptedPollReply::Denied => Ok(json_response(
                            StatusCode::OK,
                            json!({ "status": "denied" }).to_string(),
                        )),
                        ScriptedPollReply::Expired => Ok(json_response(
                            StatusCode::OK,
                            json!({ "status": "expired" }).to_string(),
                        )),
                        ScriptedPollReply::CustomError { status, body } => {
                            Ok(json_response(status, body))
                        }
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
                            Ok(json_response(
                                StatusCode::OK,
                                json!({
                                    "status": "approved",
                                    "enrollment_id": enrollment_id,
                                    "installation_name": approved_name,
                                    "approving_identity": owner
                                })
                                .to_string(),
                            ))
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
                    let submitted_enrollment_id =
                        parsed["enrollment_id"].as_str().unwrap_or_default();
                    let submitted_name = parsed["installation_name"].as_str().unwrap_or_default();
                    let submitted_owner_account =
                        parsed["owner"]["account_id"].as_str().unwrap_or_default();
                    let submitted_owner_user =
                        parsed["owner"]["user_id"].as_str().unwrap_or_default();
                    let submitted_identity =
                        parsed["endpoint_identity"].as_str().unwrap_or_default();
                    let submitted_spki = parsed["public_key_spki_b64"].as_str().unwrap_or_default();
                    let submitted_control = parsed["control"].as_str().unwrap_or_default();
                    let consent_sig_b64 = parsed["consent_signature"].as_str().unwrap_or_default();

                    let origin = st.config.origin.clone();
                    let control = st.config.control.clone();
                    let (
                        expected_enrollment_id,
                        expected_name,
                        expected_owner_account,
                        expected_owner_user,
                        expected_point,
                        expected_spki_b64,
                        expected_id,
                        expected_handle,
                    ) = {
                        let Some(enr) = st.enrollment.as_ref() else {
                            return Ok(json_response(
                                StatusCode::NOT_FOUND,
                                json!({ "error": "not_found" }).to_string(),
                            ));
                        };
                        let (Some(approved_name), Some(approved_owner)) =
                            (enr.approved_name.as_ref(), enr.approved_owner.as_ref())
                        else {
                            return Ok(json_response(
                                StatusCode::CONFLICT,
                                json!({ "error": "not_approved" }).to_string(),
                            ));
                        };
                        (
                            enr.enrollment_id.clone(),
                            approved_name.clone(),
                            approved_owner["account_id"]
                                .as_str()
                                .unwrap_or_default()
                                .to_owned(),
                            approved_owner["user_id"]
                                .as_str()
                                .unwrap_or_default()
                                .to_owned(),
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

                    // Independently compare submitted fields against stored approval before
                    // verifying the consent signature over the stored approval values.
                    if submitted_owner_account != expected_owner_account
                        || submitted_owner_user != expected_owner_user
                    {
                        return Ok(json_response(
                            StatusCode::CONFLICT,
                            json!({ "error": "owner_mismatch" }).to_string(),
                        ));
                    }
                    if submitted_enrollment_id != expected_enrollment_id
                        || submitted_name != expected_name
                        || submitted_identity != expected_id
                        || submitted_spki != expected_spki_b64
                        || submitted_control != control
                    {
                        return Ok(json_response(
                            StatusCode::BAD_REQUEST,
                            json!({ "error": "enrollment_mismatch" }).to_string(),
                        ));
                    }

                    let canonical_consent = format!(
                        "runewarp-enrollment-consent-v1\norigin={origin}\ncontrol={control}\nenrollment_id={expected_enrollment_id}\nowner_account_id={expected_owner_account}\nowner_user_id={expected_owner_user}\ninstallation_name={}:{expected_name}\nendpoint_identity={expected_id}\npublic_key_spki_b64={expected_spki_b64}\n",
                        expected_name.len()
                    );
                    let Ok(consent_sig) =
                        base64::engine::general_purpose::STANDARD.decode(consent_sig_b64)
                    else {
                        return Ok(json_response(
                            StatusCode::UNAUTHORIZED,
                            json!({ "error": "invalid_consent" }).to_string(),
                        ));
                    };
                    let verifier =
                        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &expected_point);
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

                    let action = if st.enforce_stateful_installation
                        && st.config.finalize_replies.is_empty()
                    {
                        if let Some(existing) = st.committed_installation.as_ref() {
                            if existing.retired {
                                ScriptedFinalizeReply::IdentityRetiredError
                            } else if expected_id != existing.endpoint_identity {
                                ScriptedFinalizeReply::DeniedError
                            } else if expected_owner_account != existing.owner_account_id
                                || expected_owner_user != existing.owner_user_id
                            {
                                ScriptedFinalizeReply::OwnerMismatchError
                            } else {
                                let recovered_id = existing.installation_id.clone();
                                st.enrollment.as_mut().unwrap().committed_installation_id =
                                    Some(recovered_id);
                                ScriptedFinalizeReply::CommitAndReturn
                            }
                        } else {
                            let minted_id = "inst_stateful_7c9a".to_owned();
                            st.committed_installation = Some(CommittedInstallation {
                                installation_id: minted_id.clone(),
                                endpoint_identity: expected_id.clone(),
                                owner_account_id: expected_owner_account.clone(),
                                owner_user_id: expected_owner_user.clone(),
                                retired: false,
                            });
                            st.enrollment.as_mut().unwrap().committed_installation_id =
                                Some(minted_id);
                            ScriptedFinalizeReply::CommitAndReturn
                        }
                    } else {
                        st.config
                            .finalize_replies
                            .pop_front()
                            .unwrap_or(ScriptedFinalizeReply::CommitAndReturn)
                    };
                    match action {
                        ScriptedFinalizeReply::UncertainHttp503 => {
                            let enr = st.enrollment.as_mut().unwrap();
                            enr.committed_installation_id = Some("inst_test_01".to_owned());
                            Ok(json_response(
                                StatusCode::SERVICE_UNAVAILABLE,
                                json!({ "error": "temporarily_unavailable" }).to_string(),
                            ))
                        }
                        ScriptedFinalizeReply::UncertainTcpDropAfterCommit => {
                            let enr = st.enrollment.as_mut().unwrap();
                            enr.committed_installation_id = Some("inst_test_01".to_owned());
                            Err(std::io::Error::new(
                                std::io::ErrorKind::ConnectionReset,
                                "simulated lost reply after server commit",
                            ))
                        }
                        ScriptedFinalizeReply::StallAfterCommit(delay) => {
                            let enr = st.enrollment.as_mut().unwrap();
                            enr.committed_installation_id = Some("inst_test_01".to_owned());
                            post_delay = Some(delay);
                            let owner = enr
                                .approved_owner
                                .clone()
                                .unwrap_or_else(|| st.config.default_owner.clone());
                            Ok(json_response(
                                StatusCode::OK,
                                json!({
                                    "enrollment_id": expected_enrollment_id,
                                    "installation_id": "inst_test_01",
                                    "installation_name": expected_name,
                                    "endpoint_identity": expected_id,
                                    "control": control,
                                    "origin": origin,
                                    "owner": owner,
                                    "enrolled_at": "2026-12-27T02:05:00Z"
                                })
                                .to_string(),
                            ))
                        }
                        ScriptedFinalizeReply::OwnerMismatchError => Ok(json_response(
                            StatusCode::CONFLICT,
                            json!({ "error": "owner_mismatch" }).to_string(),
                        )),
                        ScriptedFinalizeReply::MismatchedOwnerIn200 {
                            account_id,
                            user_id,
                        } => Ok(json_response(
                            StatusCode::OK,
                            json!({
                                "enrollment_id": expected_enrollment_id,
                                "installation_id": "inst_test_01",
                                "installation_name": expected_name,
                                "endpoint_identity": expected_id,
                                "control": control,
                                "origin": origin,
                                "owner": {
                                    "account_id": account_id,
                                    "user_id": user_id
                                }
                            })
                            .to_string(),
                        )),
                        ScriptedFinalizeReply::MismatchedKeyIn200 { endpoint_identity } => {
                            let owner = st
                                .enrollment
                                .as_ref()
                                .and_then(|e| e.approved_owner.clone())
                                .unwrap_or_else(|| st.config.default_owner.clone());
                            Ok(json_response(
                                StatusCode::OK,
                                json!({
                                    "enrollment_id": expected_enrollment_id,
                                    "installation_id": "inst_test_01",
                                    "installation_name": expected_name,
                                    "endpoint_identity": endpoint_identity,
                                    "control": control,
                                    "origin": origin,
                                    "owner": owner
                                })
                                .to_string(),
                            ))
                        }
                        ScriptedFinalizeReply::IdentityRetiredError => Ok(json_response(
                            StatusCode::FORBIDDEN,
                            json!({ "error": "identity_retired" }).to_string(),
                        )),
                        ScriptedFinalizeReply::ProofReplayedError => Ok(json_response(
                            StatusCode::CONFLICT,
                            json!({ "error": "proof_replayed" }).to_string(),
                        )),
                        ScriptedFinalizeReply::ChallengeExpiredError => Ok(json_response(
                            StatusCode::UNAUTHORIZED,
                            json!({ "error": "challenge_expired" }).to_string(),
                        )),
                        ScriptedFinalizeReply::DeniedError => Ok(json_response(
                            StatusCode::FORBIDDEN,
                            json!({ "error": "enrollment_denied" }).to_string(),
                        )),
                        ScriptedFinalizeReply::ExpiredError => Ok(json_response(
                            StatusCode::GONE,
                            json!({ "error": "enrollment_expired" }).to_string(),
                        )),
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
                            Ok(json_response(
                                StatusCode::OK,
                                json!({
                                    "enrollment_id": expected_enrollment_id,
                                    "installation_id": inst_id,
                                    "installation_name": expected_name,
                                    "endpoint_identity": expected_id,
                                    "control": control,
                                    "origin": origin,
                                    "owner": owner,
                                    "enrolled_at": "2026-12-27T02:05:00Z"
                                })
                                .to_string(),
                            ))
                        }
                    }
                }
                _ => Ok(json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "not_found" }).to_string(),
                )),
            }
        };

        if let Some(delay) = post_delay {
            tokio::time::sleep(delay).await;
        }
        resp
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
    async fn headless_enroll_proves_possession_displays_all_details_confirms_owner_and_stores_no_human_token()
    -> TestResult {
        let host = "cloud.example.test";
        let control_host = "control.example.test";
        let server = EnrollmentFixtureServer::start(host, |port| {
            FixtureConfig::valid_for(host, control_host, port)
        })
        .await?;

        let tempdir = tempfile::tempdir()?;
        let key_path = init_key(tempdir.path(), "endpoint.key")?;
        let original_key_bytes = std::fs::read(&key_path)?;
        let identity = IdentityKey::read(&key_path)?.endpoint_identity();
        let comparison_fp = identity.comparison_fingerprint();
        let cloud_arg = format!("{host}:{}", server.port());

        let mut proc = PtyProcess::spawn(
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
            &[],
        )?;

        // Wait for editable installation name prompt, then type name.
        proc.wait_for_stdout("Installation name [", Duration::from_secs(5))?;
        proc.write_tty("edge-rack-07\n")?;

        // Wait until approval details and confirmation prompt are displayed before confirming.
        proc.wait_for_stdout(
            "Confirm approving identity and complete enrollment? [y/N]: ",
            Duration::from_secs(5),
        )?;
        assert_eq!(
            server.state.lock().unwrap().verified_consent_count,
            0,
            "finalize must not run before interactive confirmation"
        );
        proc.write_tty("y\n")?;

        let (status, stdout, stderr) = proc.wait_exit(Duration::from_secs(5))?;
        assert!(
            status.success(),
            "enroll failed: status={status} stderr={stderr}"
        );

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

        assert!(!stdout.contains(SECRET_ENROLLMENT_HANDLE), "{stdout}");
        assert!(!stderr.contains(SECRET_ENROLLMENT_HANDLE), "{stderr}");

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

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enroll_rejects_non_tty_piped_stdin_and_pre_supplied_tty_input_without_finalizing()
    -> TestResult {
        let host = "cloud.example.test";
        let control_host = "control.example.test";
        let tempdir = tempfile::tempdir()?;
        let key_path = init_key(tempdir.path(), "endpoint.key")?;

        // Case 1: Piped non-TTY stdin is refused before any network request.
        let pipe_server = EnrollmentFixtureServer::start(host, |port| {
            FixtureConfig::valid_for(host, control_host, port)
        })
        .await?;
        let pipe_out = runewarp_cmd(
            tempdir.path(),
            &pipe_server,
            &[
                "cloud",
                "enroll",
                "--cloud",
                &format!("{host}:{}", pipe_server.port()),
                "--identity-key",
                key_path.to_str().unwrap(),
                "--name",
                "edge-piped",
            ],
        )
        .write_stdin("y\n")
        .assert()
        .failure()
        .get_output()
        .clone();
        let pipe_stderr = String::from_utf8(pipe_out.stderr)?;
        assert!(
            pipe_stderr.contains("interactive terminal"),
            "{pipe_stderr}"
        );
        assert!(
            pipe_server.state.lock().unwrap().requests.is_empty(),
            "non-TTY stdin must abort before any network request"
        );

        // Case 2: Preloaded second line (`name\ny\n`) on a real PTY is rejected before finalizing.
        let preload_server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::Approved {
                installation_name: None,
                owner: cfg.default_owner.clone(),
            }]);
            cfg
        })
        .await?;
        let mut proc = PtyProcess::spawn(
            tempdir.path(),
            &preload_server,
            &[
                "cloud",
                "enroll",
                "--cloud",
                &format!("{host}:{}", preload_server.port()),
                "--identity-key",
                key_path.to_str().unwrap(),
            ],
            &[],
        )?;
        proc.wait_for_stdout("Installation name [", Duration::from_secs(5))?;
        proc.write_tty("edge-preloaded\ny\n")?;
        let (status, _, stderr) = proc.wait_exit(Duration::from_secs(5))?;
        assert!(!status.success());
        assert!(stderr.contains("pre-supplied"), "{stderr}");
        assert!(
            !preload_server
                .state
                .lock()
                .unwrap()
                .requests
                .iter()
                .any(|r| r.path == "/v1/enrollments/finalize"),
            "pre-supplied second line must send zero finalize requests"
        );

        // Case 3: Type-ahead `y\n` sent while waiting for approval is rejected before finalizing.
        let typeahead_server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([
                ScriptedPollReply::Delayed(Duration::from_millis(150)),
                ScriptedPollReply::Approved {
                    installation_name: None,
                    owner: cfg.default_owner.clone(),
                },
            ]);
            cfg
        })
        .await?;
        let mut proc = PtyProcess::spawn(
            tempdir.path(),
            &typeahead_server,
            &[
                "cloud",
                "enroll",
                "--cloud",
                &format!("{host}:{}", typeahead_server.port()),
                "--identity-key",
                key_path.to_str().unwrap(),
                "--name",
                "edge-typeahead",
            ],
            &[],
        )?;
        proc.wait_for_stdout("Waiting for approval", Duration::from_secs(5))?;
        proc.write_tty("y\n")?;
        let (status, _, stderr) = proc.wait_exit(Duration::from_secs(5))?;
        assert!(!status.success());
        assert!(stderr.contains("pre-supplied"), "{stderr}");
        assert!(
            !typeahead_server
                .state
                .lock()
                .unwrap()
                .requests
                .iter()
                .any(|r| r.path == "/v1/enrollments/finalize"),
            "type-ahead during polling must send zero finalize requests"
        );

        // Case 4: Blocked stdout pipe during approval display + `y\n` typed while blocked must
        // still be rejected after approval details flush and before confirmation prompt.
        let approve_gate = Arc::new(AtomicBool::new(false));
        let approve_gate_server = Arc::clone(&approve_gate);
        let blocked_server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::WaitThenApprove {
                gate: approve_gate_server,
                installation_name: None,
                owner: cfg.default_owner.clone(),
            }]);
            cfg
        })
        .await?;
        let master_fd = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY)?;
        fcntl_setfd(&master_fd, FdFlags::CLOEXEC)?;
        grantpt(&master_fd)?;
        unlockpt(&master_fd)?;
        let slave_path = ptsname(&master_fd, Vec::new())?;
        let slave_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(slave_path.to_str()?)?;
        if let Ok(mut termios) = tcgetattr(slave_file.as_fd()) {
            termios.local_modes.remove(LocalModes::ECHO);
            let _ = tcsetattr(slave_file.as_fd(), OptionalActions::Now, &termios);
        }
        let mut master_file = File::from(master_fd);

        let (mut pipe_reader, mut pipe_writer) = std::io::pipe()?;
        let child_stdout_writer = pipe_writer.try_clone()?;
        let bin = assert_cmd::cargo::cargo_bin("runewarp");
        let mut cmd = StdCommand::new(bin);
        cmd.current_dir(tempdir.path())
            .env("XDG_CONFIG_HOME", tempdir.path().join("xdg-config"))
            .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
            .env("XDG_STATE_HOME", tempdir.path().join("xdg-state"))
            .env("HOME", tempdir.path())
            .env_remove("RUNEWARP_CLOUD")
            .env_remove("RUNEWARP_CONTROL")
            .env_remove("RUNEWARP_IDENTITY_KEY")
            .env("RUNEWARP_TEST_CLOUD_CA_FILE", &blocked_server.ca_path)
            .env(
                "RUNEWARP_TEST_CLOUD_CONNECT_ADDR",
                blocked_server.addr.to_string(),
            )
            .env("RUNEWARP_TEST_CLOUD_POLL_SCALE_MS", "10")
            .stdin(Stdio::from(slave_file))
            .stdout(Stdio::from(child_stdout_writer))
            .stderr(Stdio::piped())
            .args([
                "cloud",
                "enroll",
                "--cloud",
                &format!("{host}:{}", blocked_server.port()),
                "--identity-key",
                key_path.to_str().unwrap(),
                "--name",
                "edge-blocked-out",
            ]);
        let mut child = cmd.spawn()?;
        drop(cmd);
        let (stderr_cap, stderr_thread) = StreamCapture::spawn_reader(child.stderr.take().unwrap());

        // Read initial prompt up to "Waiting for approval" without blocking forever if child exits,
        // then fill the stdout pipe completely so the child blocks while writing approval details.
        fcntl_setfl(&pipe_reader, OFlags::NONBLOCK)?;
        let mut initial_out = String::new();
        let mut buf = [0u8; 256];
        let wait_init_deadline = Instant::now() + Duration::from_secs(5);
        while !initial_out.contains("Waiting for approval") {
            assert!(
                Instant::now() < wait_init_deadline,
                "initial prompt never arrived; stdout={initial_out:?} stderr={:?}",
                stderr_cap.snapshot()
            );
            match pipe_reader.read(&mut buf) {
                Ok(0) => {
                    return Err(format!(
                        "stdout closed before initial prompt; stderr={:?}",
                        stderr_cap.snapshot()
                    )
                    .into());
                }
                Ok(n) => initial_out.push_str(&String::from_utf8_lossy(&buf[..n])),
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(err) => return Err(err.into()),
            }
        }
        fcntl_setfl(&pipe_reader, OFlags::empty())?;

        fcntl_setfl(&pipe_writer, OFlags::NONBLOCK)?;
        let filler_big = [b' '; 4096];
        loop {
            match pipe_writer.write(&filler_big) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(err) => return Err(err.into()),
            }
        }
        let filler_one = [b' '; 1];
        loop {
            match pipe_writer.write(&filler_one) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(err) => return Err(err.into()),
            }
        }
        fcntl_setfl(&pipe_writer, OFlags::empty())?;
        drop(pipe_writer);

        // Only release server approval AFTER the stdout pipe is full and blocking mode is restored.
        approve_gate.store(true, Ordering::SeqCst);

        // Wait until the server delivers approval so the child blocks writing approval details.
        let wait_approved = Instant::now() + Duration::from_secs(5);
        while blocked_server
            .state
            .lock()
            .unwrap()
            .enrollment
            .as_ref()
            .and_then(|e| e.approved_owner.as_ref())
            .is_none()
        {
            assert!(Instant::now() < wait_approved, "approval never delivered");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;

        // Send `y\n` while stdout is blocked writing approval details, then drain and capture stdout.
        master_file.write_all(b"y\n")?;
        master_file.flush()?;
        tokio::time::sleep(Duration::from_millis(30)).await;
        let drain_thread = std::thread::spawn(move || -> String {
            let mut sink = [0u8; 4096];
            let mut captured = Vec::new();
            while let Ok(n) = pipe_reader.read(&mut sink) {
                if n == 0 {
                    break;
                }
                captured.extend_from_slice(&sink[..n]);
            }
            String::from_utf8_lossy(&captured).into_owned()
        });

        let wait_exit = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            assert!(Instant::now() < wait_exit, "blocked-output child timed out");
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        let drained_stdout = drain_thread.join().unwrap();
        let _ = stderr_thread.join();
        let blocked_stderr = stderr_cap.snapshot();
        assert!(!status.success());
        assert!(blocked_stderr.contains("pre-supplied"), "{blocked_stderr}");
        assert!(
            drained_stdout.contains("Approving account:")
                && drained_stdout.contains("acct_test_01")
                && drained_stdout.contains("Endpoint identity:"),
            "complete approval details must have flushed before rejecting queued input"
        );
        assert!(
            !drained_stdout.contains("Confirm approving identity"),
            "confirmation prompt must not be printed when queued input is rejected"
        );
        assert!(
            !blocked_server
                .state
                .lock()
                .unwrap()
                .requests
                .iter()
                .any(|r| r.path == "/v1/enrollments/finalize"),
            "input entered during blocked approval output must send zero finalize requests"
        );

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enroll_aborts_before_network_on_name_prompt_eof_and_accepts_explicit_blank_line()
    -> TestResult {
        let host = "cloud.example.test";
        let control_host = "control.example.test";
        let tempdir = tempfile::tempdir()?;
        let key_path = init_key(tempdir.path(), "endpoint.key")?;

        // Case 1: EOF at name prompt aborts with zero network requests.
        let eof_server = EnrollmentFixtureServer::start(host, |port| {
            FixtureConfig::valid_for(host, control_host, port)
        })
        .await?;
        let mut proc = PtyProcess::spawn(
            tempdir.path(),
            &eof_server,
            &[
                "cloud",
                "enroll",
                "--cloud",
                &format!("{host}:{}", eof_server.port()),
                "--identity-key",
                key_path.to_str().unwrap(),
            ],
            &[],
        )?;
        proc.wait_for_stdout("Installation name [", Duration::from_secs(5))?;
        proc.close_tty();
        let (status, _, stderr) = proc.wait_exit(Duration::from_secs(5))?;
        assert!(!status.success());
        assert!(stderr.contains("terminal input closed"), "{stderr}");
        assert!(
            eof_server.state.lock().unwrap().requests.is_empty(),
            "EOF at name prompt must make zero network requests"
        );

        // Case 1b: Partial name followed by Ctrl-D / EOF without newline must NOT start enrollment.
        let partial_name_server = EnrollmentFixtureServer::start(host, |port| {
            FixtureConfig::valid_for(host, control_host, port)
        })
        .await?;
        let mut proc = PtyProcess::spawn(
            tempdir.path(),
            &partial_name_server,
            &[
                "cloud",
                "enroll",
                "--cloud",
                &format!("{host}:{}", partial_name_server.port()),
                "--identity-key",
                key_path.to_str().unwrap(),
            ],
            &[],
        )?;
        proc.wait_for_stdout("Installation name [", Duration::from_secs(5))?;
        // Send partial text + Ctrl-D twice (flushes partial text, then EOF) keeping PTY master
        // open so Darwin does not discard buffered partial input before the child reads it.
        proc.write_tty("partial-edge\x04\x04")?;
        let (status, _, stderr) = proc.wait_exit(Duration::from_secs(5))?;
        assert!(!status.success());
        assert!(stderr.contains("terminal input closed"), "{stderr}");
        assert!(
            partial_name_server
                .state
                .lock()
                .unwrap()
                .requests
                .is_empty(),
            "partial name followed by EOF must make zero network requests"
        );

        // Case 2: Explicit blank line (`\n`) chooses default hostname and succeeds after confirm.
        let blank_server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::Approved {
                installation_name: None,
                owner: cfg.default_owner.clone(),
            }]);
            cfg
        })
        .await?;
        let mut proc = PtyProcess::spawn(
            tempdir.path(),
            &blank_server,
            &[
                "cloud",
                "enroll",
                "--cloud",
                &format!("{host}:{}", blank_server.port()),
                "--identity-key",
                key_path.to_str().unwrap(),
            ],
            &[("HOSTNAME", "default-box-01")],
        )?;
        proc.wait_for_stdout(
            "Installation name [default-box-01]: ",
            Duration::from_secs(5),
        )?;
        proc.write_tty("\n")?;
        proc.wait_for_stdout(
            "Confirm approving identity and complete enrollment? [y/N]: ",
            Duration::from_secs(5),
        )?;
        proc.write_tty("y\n")?;
        let (status, stdout, stderr) = proc.wait_exit(Duration::from_secs(5))?;
        assert!(status.success(), "stderr={stderr}");
        assert!(stdout.contains("default-box-01"), "{stdout}");

        Ok(())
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

        let mut proc = PtyProcess::spawn(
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
            &[],
        )?;
        proc.wait_for_stderr(
            "Confirm approving identity and complete enrollment? [y/N]: ",
            Duration::from_secs(5),
        )?;
        proc.write_tty("yes\n")?;

        let (status, stdout, stderr) = proc.wait_exit(Duration::from_secs(5))?;
        assert!(status.success(), "stderr={stderr}");

        assert!(stderr.contains("prod-rack-09"), "{stderr}");
        assert!(
            stderr.contains("edited remotely from initial-box"),
            "{stderr}"
        );
        assert!(stderr.contains("Confirm approving identity"), "{stderr}");
        assert!(!stderr.contains(SECRET_ENROLLMENT_HANDLE), "{stderr}");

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
        for reply in [Some("n\n"), Some("\n"), None] {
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

            let mut proc = PtyProcess::spawn(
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
                &[],
            )?;
            proc.wait_for_stdout(
                "Confirm approving identity and complete enrollment? [y/N]: ",
                Duration::from_secs(5),
            )?;
            match reply {
                Some(input) => proc.write_tty(input)?,
                None => proc.close_tty(),
            }
            let (status, _, stderr) = proc.wait_exit(Duration::from_secs(5))?;
            assert!(!status.success());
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

        // Partial affirmative input ("y" + Ctrl-D / EOF without newline) must never confirm.
        let partial_server = EnrollmentFixtureServer::start(host, |port| {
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
        let mut proc = PtyProcess::spawn(
            tempdir.path(),
            &partial_server,
            &[
                "cloud",
                "enroll",
                "--cloud",
                &format!("{host}:{}", partial_server.port()),
                "--identity-key",
                key_path.to_str().unwrap(),
                "--name",
                "edge-partial-confirm",
            ],
            &[],
        )?;
        proc.wait_for_stdout(
            "Confirm approving identity and complete enrollment? [y/N]: ",
            Duration::from_secs(5),
        )?;
        // Keep PTY master open so Ctrl-D delivers partial `y` followed by EOF without discarding.
        proc.write_tty("y\x04\x04")?;
        let (status, _, stderr) = proc.wait_exit(Duration::from_secs(5))?;
        assert!(!status.success());
        assert!(
            stderr.contains("not confirmed on the originating terminal"),
            "{stderr}"
        );
        assert!(
            !partial_server
                .state
                .lock()
                .unwrap()
                .requests
                .iter()
                .any(|r| r.path == "/v1/enrollments/finalize"),
            "partial `y` followed by EOF without newline must send zero finalize requests"
        );

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enroll_expires_during_idle_confirmation_without_sending_finalize() -> TestResult {
        let host = "cloud.example.test";
        let control_host = "control.example.test";
        let server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            // With POLL_SCALE_MS=10, expires_in=25 means 250ms total deadline from start.
            cfg.enrollment_expires_in = 25;
            cfg.enrollment_interval = 1;
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::Approved {
                installation_name: None,
                owner: cfg.default_owner.clone(),
            }]);
            cfg
        })
        .await?;

        let tempdir = tempfile::tempdir()?;
        let key_path = init_key(tempdir.path(), "endpoint.key")?;
        let proc = PtyProcess::spawn(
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
                "edge-idle",
            ],
            &[],
        )?;
        proc.wait_for_stdout(
            "Confirm approving identity and complete enrollment? [y/N]: ",
            Duration::from_secs(5),
        )?;
        // Stay completely idle at the confirmation prompt until enrollment expires.
        let (status, _, stderr) = proc.wait_exit(Duration::from_secs(5))?;
        assert!(!status.success());
        assert!(stderr.contains("expired"), "{stderr}");
        assert!(
            !server
                .state
                .lock()
                .unwrap()
                .requests
                .iter()
                .any(|r| r.path == "/v1/enrollments/finalize"),
            "idle expiry during confirmation must send zero finalize requests"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enroll_honors_sigint_during_stalled_discovery_and_start() -> TestResult {
        let host = "cloud.example.test";
        let control_host = "control.example.test";
        let tempdir = tempfile::tempdir()?;
        let key_path = init_key(tempdir.path(), "endpoint.key")?;

        // Case 1: Stalled discovery is cancelled promptly by SIGINT before starting enrollment.
        let disc_server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.discovery_delay = Some(Duration::from_secs(10));
            cfg
        })
        .await?;
        let proc = PtyProcess::spawn(
            tempdir.path(),
            &disc_server,
            &[
                "cloud",
                "enroll",
                "--cloud",
                &format!("{host}:{}", disc_server.port()),
                "--identity-key",
                key_path.to_str().unwrap(),
                "--name",
                "edge-cancel-disc",
            ],
            &[],
        )?;
        // Wait until the discovery request reaches the fixture server.
        let wait_deadline = Instant::now() + Duration::from_secs(5);
        while !disc_server
            .state
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|r| r.path == "/.well-known/oauth-authorization-server")
        {
            assert!(
                Instant::now() < wait_deadline,
                "discovery request never arrived"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let started = Instant::now();
        proc.send_sigint()?;
        let (status, _, stderr) = proc.wait_exit(Duration::from_secs(3))?;
        assert!(!status.success());
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "SIGINT must interrupt stalled discovery promptly"
        );
        assert!(stderr.contains("cancelled"), "{stderr}");
        assert!(
            !disc_server
                .state
                .lock()
                .unwrap()
                .requests
                .iter()
                .any(|r| r.path == "/v1/enrollments"),
            "cancelled discovery must never send enrollment start"
        );

        // Case 2: Stalled start is cancelled promptly by SIGINT before polling.
        let start_server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.start_delay = Some(Duration::from_secs(10));
            cfg
        })
        .await?;
        let proc = PtyProcess::spawn(
            tempdir.path(),
            &start_server,
            &[
                "cloud",
                "enroll",
                "--cloud",
                &format!("{host}:{}", start_server.port()),
                "--identity-key",
                key_path.to_str().unwrap(),
                "--name",
                "edge-cancel-start",
            ],
            &[],
        )?;
        let wait_deadline = Instant::now() + Duration::from_secs(5);
        while !start_server
            .state
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|r| r.path == "/v1/enrollments")
        {
            assert!(
                Instant::now() < wait_deadline,
                "start request never arrived"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let started = Instant::now();
        proc.send_sigint()?;
        let (status, _, stderr) = proc.wait_exit(Duration::from_secs(3))?;
        assert!(!status.success());
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "SIGINT must interrupt stalled start promptly"
        );
        assert!(stderr.contains("cancelled"), "{stderr}");
        assert!(
            !start_server
                .state
                .lock()
                .unwrap()
                .requests
                .iter()
                .any(|r| r.path == "/v1/enrollments/status"),
            "cancelled start must never send poll requests"
        );

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enroll_rejects_reflected_handle_in_poll_and_finalize_challenges_before_signing()
    -> TestResult {
        let host = "cloud.example.test";
        let control_host = "control.example.test";
        let tempdir = tempfile::tempdir()?;
        let key_path = init_key(tempdir.path(), "endpoint.key")?;

        for (purpose, field, forbidden_path) in [
            (
                "enrollment.poll",
                ChallengeReflection::ChallengeId,
                "/v1/enrollments/status",
            ),
            (
                "enrollment.poll",
                ChallengeReflection::Nonce,
                "/v1/enrollments/status",
            ),
            (
                "enrollment.finalize",
                ChallengeReflection::ChallengeId,
                "/v1/enrollments/finalize",
            ),
            (
                "enrollment.finalize",
                ChallengeReflection::Nonce,
                "/v1/enrollments/finalize",
            ),
        ] {
            let server = EnrollmentFixtureServer::start(host, |port| {
                let mut cfg = FixtureConfig::valid_for(host, control_host, port);
                cfg.poll_replies = VecDeque::from([ScriptedPollReply::Approved {
                    installation_name: None,
                    owner: cfg.default_owner.clone(),
                }]);
                cfg.reflect_handle_in_challenge = Some((purpose.to_owned(), field));
                cfg
            })
            .await?;

            let mut proc = PtyProcess::spawn(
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
                    "edge-reflect",
                ],
                &[],
            )?;
            if purpose == "enrollment.finalize" {
                proc.wait_for_stdout(
                    "Confirm approving identity and complete enrollment? [y/N]: ",
                    Duration::from_secs(5),
                )?;
                proc.write_tty("y\n")?;
            }
            let (status, stdout, stderr) = proc.wait_exit(Duration::from_secs(5))?;
            assert!(!status.success(), "purpose={purpose} should fail");
            assert!(
                stderr.contains("reflected the private enrollment handle"),
                "purpose={purpose} stderr={stderr}"
            );
            assert!(!stdout.contains(SECRET_ENROLLMENT_HANDLE));
            assert!(!stderr.contains(SECRET_ENROLLMENT_HANDLE));

            let st = server.state.lock().unwrap();
            assert!(
                !st.requests.iter().any(|r| r.path == forbidden_path),
                "reflected challenge for {purpose} must never send signed request to {forbidden_path}"
            );
            for req in &st.requests {
                assert_ne!(
                    req.proof_challenge_id.as_deref(),
                    Some(SECRET_ENROLLMENT_HANDLE)
                );
                assert_ne!(req.proof_nonce.as_deref(), Some(SECRET_ENROLLMENT_HANDLE));
            }
        }

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enroll_handles_denial_and_expiry_without_retrying() -> TestResult {
        let host = "cloud.example.test";
        let control_host = "control.example.test";
        let tempdir = tempfile::tempdir()?;
        let key_path = init_key(tempdir.path(), "endpoint.key")?;

        // 1. Denial during poll
        let deny_server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::Denied]);
            cfg
        })
        .await?;
        let proc = PtyProcess::spawn(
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
            &[],
        )?;
        let (status, _, stderr) = proc.wait_exit(Duration::from_secs(5))?;
        assert!(!status.success());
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
        let proc = PtyProcess::spawn(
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
            &[],
        )?;
        let (status, _, stderr) = proc.wait_exit(Duration::from_secs(5))?;
        assert!(!status.success());
        assert!(stderr.contains("expired"), "{stderr}");
        assert!(!stderr.contains(SECRET_ENROLLMENT_HANDLE));

        // 3. Terminal errors during finalize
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
            let mut proc = PtyProcess::spawn(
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
                &[],
            )?;
            proc.wait_for_stdout(
                "Confirm approving identity and complete enrollment? [y/N]: ",
                Duration::from_secs(5),
            )?;
            proc.write_tty("y\n")?;
            let (status, _, stderr) = proc.wait_exit(Duration::from_secs(5))?;
            assert!(!status.success());
            assert!(stderr.contains(expected_msg), "{stderr}");
            assert_eq!(
                fin_server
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

        // A. Direct replay check against fixture server verifier: second use returns 409.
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
        let proc = PtyProcess::spawn(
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
            &[],
        )?;
        let (status, _, stderr) = proc.wait_exit(Duration::from_secs(5))?;
        assert!(!status.success());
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
        let mut proc = PtyProcess::spawn(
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
            &[],
        )?;
        proc.wait_for_stdout(
            "Confirm approving identity and complete enrollment? [y/N]: ",
            Duration::from_secs(5),
        )?;
        proc.write_tty("y\n")?;
        let (status, _, stderr) = proc.wait_exit(Duration::from_secs(5))?;
        assert!(!status.success());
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
    async fn enroll_rejects_owner_mismatch_and_fixture_rejects_unapproved_consent_fields()
    -> TestResult {
        let host = "cloud.example.test";
        let control_host = "control.example.test";
        let tempdir = tempfile::tempdir()?;
        let key_path = init_key(tempdir.path(), "endpoint.key")?;

        // 1. CLI rejects owner_mismatch error and mismatched owner in 200 response.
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

            let mut proc = PtyProcess::spawn(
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
                &[],
            )?;
            proc.wait_for_stdout(
                "Confirm approving identity and complete enrollment? [y/N]: ",
                Duration::from_secs(5),
            )?;
            proc.write_tty("y\n")?;
            let (status, _, stderr) = proc.wait_exit(Duration::from_secs(5))?;
            assert!(!status.success());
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

        // 2. Fixture independently rejects validly signed finalize requests whose owner, name,
        //    or enrollment_id deviate from the stored approval.
        let server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::Approved {
                installation_name: Some("approved-name".to_owned()),
                owner: cfg.default_owner.clone(),
            }]);
            cfg
        })
        .await?;
        let key = IdentityKey::read(&key_path)?;
        let origin =
            runewarp::cloud::ManagementOrigin::parse(&format!("{host}:{}", server.port()))?;
        let client =
            runewarp::cloud::ManagementClient::new(runewarp::cloud::ManagementClientConfig {
                trust: runewarp::ControlTrust::CaFile(server.ca_path.clone()),
                connect_addr: Some(server.addr),
                ..Default::default()
            });
        let metadata = client.discover_metadata(&origin).await?;
        let started = client
            .start_enrollment(&origin, &key, "initial-name")
            .await?;
        let poll_options = runewarp::cloud::DevicePollOptions {
            second_unit: Duration::from_millis(10),
        };
        let (approved, _) = client
            .poll_enrollment_status(
                &origin,
                &key,
                &started,
                poll_options,
                std::future::pending(),
            )
            .await?;

        // Tampered owner (validly signed by the key, but disagrees with stored approval) -> rejected.
        let mut wrong_owner = approved.clone();
        wrong_owner.owner.account_id = "acct_spoofed".to_owned();
        let err = client
            .finalize_enrollment_once(
                &origin,
                &metadata,
                &key,
                &wrong_owner,
                &started.enrollment_handle,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            runewarp::cloud::EnrollmentError::OwnerMismatch
        ));

        // Tampered installation name -> rejected with 400 enrollment_mismatch.
        let mut wrong_name = approved.clone();
        wrong_name.installation_name = "spoofed-name".to_owned();
        let err = client
            .finalize_enrollment_once(
                &origin,
                &metadata,
                &key,
                &wrong_name,
                &started.enrollment_handle,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            runewarp::cloud::EnrollmentError::Transport(_)
        ));

        // Tampered enrollment_id -> rejected with 400 enrollment_mismatch.
        let mut wrong_id = approved.clone();
        wrong_id.enrollment_id = "enr_spoofed".to_owned();
        let err = client
            .finalize_enrollment_once(
                &origin,
                &metadata,
                &key,
                &wrong_id,
                &started.enrollment_handle,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            runewarp::cloud::EnrollmentError::Transport(_)
        ));

        // Tampered Control address -> rejected with 400 enrollment_mismatch.
        let mut wrong_meta = metadata.clone();
        wrong_meta.runewarp_control = runewarp::ControlAddress::parse("control.wrong.test:8443")?;
        let err = client
            .finalize_enrollment_once(
                &origin,
                &wrong_meta,
                &key,
                &approved,
                &started.enrollment_handle,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            runewarp::cloud::EnrollmentError::Transport(_)
        ));

        // Wrong signing key -> rejected with 401 invalid_proof.
        let other_key = IdentityKey::generate()?;
        let err = client
            .finalize_enrollment_once(
                &origin,
                &metadata,
                &other_key,
                &approved,
                &started.enrollment_handle,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            runewarp::cloud::EnrollmentError::InvalidProof
        ));

        assert_eq!(server.state.lock().unwrap().verified_consent_count, 0);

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

        let mut proc = PtyProcess::spawn(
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
            &[],
        )?;
        proc.wait_for_stderr(
            "Confirm approving identity and complete enrollment? [y/N]: ",
            Duration::from_secs(5),
        )?;
        proc.write_tty("y\n")?;
        let (status, stdout, stderr) = proc.wait_exit(Duration::from_secs(5))?;
        assert!(status.success(), "stderr={stderr}");

        let parsed: Value = serde_json::from_str(&stdout)?;
        assert_eq!(parsed["installation_id"].as_str(), Some("inst_test_01"));
        assert_eq!(parsed["installation_name"].as_str(), Some("edge-recover"));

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

        // Exhausted uncertain replies must exit non-zero and preserve uncertainty.
        let exhaust_tempdir = TempDir::new()?;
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
        let mut proc = PtyProcess::spawn(
            exhaust_tempdir.path(),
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
            &[],
        )?;
        proc.wait_for_stdout(
            "Confirm approving identity and complete enrollment? [y/N]: ",
            Duration::from_secs(5),
        )?;
        proc.write_tty("y\n")?;
        let (status, _, stderr) = proc.wait_exit(Duration::from_secs(5))?;
        assert!(!status.success());
        assert!(stderr.contains("uncertain reply"), "{stderr}");

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn finalize_recovery_preserves_uncertain_outcome_near_deadline_and_distinguishes_pre_send_expiry()
    -> TestResult {
        let host = "cloud.example.test";
        let control_host = "control.example.test";
        let key = IdentityKey::generate()?;
        let poll_options = runewarp::cloud::DevicePollOptions {
            second_unit: Duration::from_millis(20),
        };

        // Case 1: Pre-send expiry (deadline already elapsed before finalize) -> Expired, 0 requests.
        let pre_server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::Approved {
                installation_name: None,
                owner: cfg.default_owner.clone(),
            }]);
            cfg
        })
        .await?;
        let origin =
            runewarp::cloud::ManagementOrigin::parse(&format!("{host}:{}", pre_server.port()))?;
        let client =
            runewarp::cloud::ManagementClient::new(runewarp::cloud::ManagementClientConfig {
                trust: runewarp::ControlTrust::CaFile(pre_server.ca_path.clone()),
                connect_addr: Some(pre_server.addr),
                ..Default::default()
            });
        let metadata = client.discover_metadata(&origin).await?;
        let started = client.start_enrollment(&origin, &key, "edge-pre").await?;
        let (approved, _) = client
            .poll_enrollment_status(
                &origin,
                &key,
                &started,
                poll_options,
                std::future::pending(),
            )
            .await?;
        let err = client
            .finalize_enrollment_with_recovery(
                &origin,
                &metadata,
                &key,
                &approved,
                &started.enrollment_handle,
                Instant::now() - Duration::from_millis(1),
                poll_options,
                std::future::pending(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, runewarp::cloud::EnrollmentError::Expired));
        assert!(
            !pre_server
                .state
                .lock()
                .unwrap()
                .requests
                .iter()
                .any(|r| r.path == "/v1/enrollments/finalize")
        );

        // Case 2: In-flight finalize commits on server then stalls past deadline -> UncertainReply.
        let stall_server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::Approved {
                installation_name: None,
                owner: cfg.default_owner.clone(),
            }]);
            cfg.finalize_replies = VecDeque::from([ScriptedFinalizeReply::StallAfterCommit(
                Duration::from_millis(600),
            )]);
            cfg
        })
        .await?;
        let origin =
            runewarp::cloud::ManagementOrigin::parse(&format!("{host}:{}", stall_server.port()))?;
        let client =
            runewarp::cloud::ManagementClient::new(runewarp::cloud::ManagementClientConfig {
                trust: runewarp::ControlTrust::CaFile(stall_server.ca_path.clone()),
                connect_addr: Some(stall_server.addr),
                ..Default::default()
            });
        let metadata = client.discover_metadata(&origin).await?;
        let started = client.start_enrollment(&origin, &key, "edge-stall").await?;
        let (approved, _) = client
            .poll_enrollment_status(
                &origin,
                &key,
                &started,
                poll_options,
                std::future::pending(),
            )
            .await?;
        let err = client
            .finalize_enrollment_with_recovery(
                &origin,
                &metadata,
                &key,
                &approved,
                &started.enrollment_handle,
                Instant::now() + Duration::from_millis(150),
                poll_options,
                std::future::pending(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, runewarp::cloud::EnrollmentError::UncertainReply),
            "expected UncertainReply after committed stall hit deadline, got {err:?}"
        );
        assert!(
            stall_server
                .state
                .lock()
                .unwrap()
                .enrollment
                .as_ref()
                .and_then(|e| e.committed_installation_id.as_ref())
                .is_some(),
            "server must have committed before deadline fired"
        );

        // Case 3: 503 after commit with insufficient deadline remaining for retry backoff -> UncertainReply.
        let tight_server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::Approved {
                installation_name: None,
                owner: cfg.default_owner.clone(),
            }]);
            cfg.finalize_replies = VecDeque::from([ScriptedFinalizeReply::UncertainHttp503]);
            cfg
        })
        .await?;
        let origin =
            runewarp::cloud::ManagementOrigin::parse(&format!("{host}:{}", tight_server.port()))?;
        let client =
            runewarp::cloud::ManagementClient::new(runewarp::cloud::ManagementClientConfig {
                trust: runewarp::ControlTrust::CaFile(tight_server.ca_path.clone()),
                connect_addr: Some(tight_server.addr),
                ..Default::default()
            });
        let metadata = client.discover_metadata(&origin).await?;
        let started = client.start_enrollment(&origin, &key, "edge-tight").await?;
        let (approved, _) = client
            .poll_enrollment_status(
                &origin,
                &key,
                &started,
                poll_options,
                std::future::pending(),
            )
            .await?;
        // Backoff is 1 * 2000ms = 2s, exceeding the 500ms deadline after the 503 arrives.
        let slow_options = runewarp::cloud::DevicePollOptions {
            second_unit: Duration::from_secs(2),
        };
        let err = client
            .finalize_enrollment_with_recovery(
                &origin,
                &metadata,
                &key,
                &approved,
                &started.enrollment_handle,
                Instant::now() + Duration::from_millis(500),
                slow_options,
                std::future::pending(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, runewarp::cloud::EnrollmentError::UncertainReply),
            "expected UncertainReply when retry backoff exceeds deadline after 503, got {err:?}"
        );

        // Case 4: Connection stalls during TLS handshake after finalize challenge acquisition
        // until deadline expires -> Expired (no finalize HTTP request was dispatched).
        let tls_stall_server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::Approved {
                installation_name: None,
                owner: cfg.default_owner.clone(),
            }]);
            cfg.stall_tls_after_finalize_challenge = Some(Duration::from_millis(900));
            cfg
        })
        .await?;
        let origin = runewarp::cloud::ManagementOrigin::parse(&format!(
            "{host}:{}",
            tls_stall_server.port()
        ))?;
        let client =
            runewarp::cloud::ManagementClient::new(runewarp::cloud::ManagementClientConfig {
                trust: runewarp::ControlTrust::CaFile(tls_stall_server.ca_path.clone()),
                connect_addr: Some(tls_stall_server.addr),
                ..Default::default()
            });
        let metadata = client.discover_metadata(&origin).await?;
        let started = client
            .start_enrollment(&origin, &key, "edge-tls-stall")
            .await?;
        let (approved, _) = client
            .poll_enrollment_status(
                &origin,
                &key,
                &started,
                poll_options,
                std::future::pending(),
            )
            .await?;
        let err = client
            .finalize_enrollment_with_recovery(
                &origin,
                &metadata,
                &key,
                &approved,
                &started.enrollment_handle,
                Instant::now() + Duration::from_millis(350),
                poll_options,
                std::future::pending(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, runewarp::cloud::EnrollmentError::Expired),
            "expected Expired when TLS handshake stalled before finalize HTTP dispatch, got {err:?}"
        );
        assert!(
            tls_stall_server.state.lock().unwrap().tls_stall_entered,
            "fixture must have entered the post-challenge TLS stall before deadline expiry"
        );
        assert!(
            !tls_stall_server
                .state
                .lock()
                .unwrap()
                .requests
                .iter()
                .any(|r| r.path == "/v1/enrollments/finalize"),
            "no finalize HTTP request should have reached the server"
        );

        // Case 5a: Cancellation while a dispatched finalize request is stalled after server commit
        // preserves uncertainty (`CancelledUncertain`).
        let cancel_stall_server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::Approved {
                installation_name: None,
                owner: cfg.default_owner.clone(),
            }]);
            cfg.finalize_replies = VecDeque::from([ScriptedFinalizeReply::StallAfterCommit(
                Duration::from_secs(5),
            )]);
            cfg
        })
        .await?;
        let origin = runewarp::cloud::ManagementOrigin::parse(&format!(
            "{host}:{}",
            cancel_stall_server.port()
        ))?;
        let client =
            runewarp::cloud::ManagementClient::new(runewarp::cloud::ManagementClientConfig {
                trust: runewarp::ControlTrust::CaFile(cancel_stall_server.ca_path.clone()),
                connect_addr: Some(cancel_stall_server.addr),
                ..Default::default()
            });
        let metadata = client.discover_metadata(&origin).await?;
        let started = client
            .start_enrollment(&origin, &key, "edge-cancel-stall")
            .await?;
        let (approved, _) = client
            .poll_enrollment_status(
                &origin,
                &key,
                &started,
                poll_options,
                std::future::pending(),
            )
            .await?;
        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
        let state_ref = Arc::clone(&cancel_stall_server.state);
        tokio::spawn(async move {
            while state_ref
                .lock()
                .unwrap()
                .enrollment
                .as_ref()
                .and_then(|e| e.committed_installation_id.as_ref())
                .is_none()
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let _ = cancel_tx.send(());
        });
        let err = client
            .finalize_enrollment_with_recovery(
                &origin,
                &metadata,
                &key,
                &approved,
                &started.enrollment_handle,
                Instant::now() + Duration::from_secs(10),
                poll_options,
                async move {
                    let _ = cancel_rx.await;
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, runewarp::cloud::EnrollmentError::CancelledUncertain),
            "expected CancelledUncertain when cancelled during committed finalize stall, got {err:?}"
        );

        // Case 5b: Cancellation during retry backoff after a 503 following commit also preserves
        // uncertainty (`CancelledUncertain`).
        let cancel_backoff_server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::Approved {
                installation_name: None,
                owner: cfg.default_owner.clone(),
            }]);
            cfg.finalize_replies = VecDeque::from([ScriptedFinalizeReply::UncertainHttp503]);
            cfg
        })
        .await?;
        let origin = runewarp::cloud::ManagementOrigin::parse(&format!(
            "{host}:{}",
            cancel_backoff_server.port()
        ))?;
        let client =
            runewarp::cloud::ManagementClient::new(runewarp::cloud::ManagementClientConfig {
                trust: runewarp::ControlTrust::CaFile(cancel_backoff_server.ca_path.clone()),
                connect_addr: Some(cancel_backoff_server.addr),
                ..Default::default()
            });
        let metadata = client.discover_metadata(&origin).await?;
        let started = client
            .start_enrollment(&origin, &key, "edge-cancel-backoff")
            .await?;
        let (approved, _) = client
            .poll_enrollment_status(
                &origin,
                &key,
                &started,
                poll_options,
                std::future::pending(),
            )
            .await?;
        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
        let state_ref = Arc::clone(&cancel_backoff_server.state);
        tokio::spawn(async move {
            while state_ref
                .lock()
                .unwrap()
                .enrollment
                .as_ref()
                .and_then(|e| e.committed_installation_id.as_ref())
                .is_none()
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // Wait well past local 503 response delivery so the client is inside the 5s retry
            // backoff sleep (and verify below that only 1 finalize request was sent and cancel
            // returns far sooner than the 5s backoff).
            tokio::time::sleep(Duration::from_millis(150)).await;
            let _ = cancel_tx.send(());
        });
        let long_backoff = runewarp::cloud::DevicePollOptions {
            second_unit: Duration::from_secs(5),
        };
        let cancel_started = Instant::now();
        let err = client
            .finalize_enrollment_with_recovery(
                &origin,
                &metadata,
                &key,
                &approved,
                &started.enrollment_handle,
                Instant::now() + Duration::from_secs(20),
                long_backoff,
                async move {
                    let _ = cancel_rx.await;
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, runewarp::cloud::EnrollmentError::CancelledUncertain),
            "expected CancelledUncertain when cancelled during retry backoff after 503, got {err:?}"
        );
        assert!(
            cancel_started.elapsed() < Duration::from_secs(2),
            "cancellation must interrupt retry backoff promptly"
        );
        assert_eq!(
            cancel_backoff_server
                .state
                .lock()
                .unwrap()
                .requests
                .iter()
                .filter(|r| r.path == "/v1/enrollments/finalize")
                .count(),
            1,
            "second finalize attempt must not have started during backoff"
        );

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
    async fn login_with_enroll_completes_both_and_preserves_authenticated_login_on_denial_and_decline()
    -> TestResult {
        let host = "cloud.example.test";
        let control_host = "control.example.test";

        // Case 1: Login succeeds, remote enrollment denied -> fails, authenticated login preserved!
        let deny_server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::Denied]);
            cfg
        })
        .await?;
        let tempdir = tempfile::tempdir()?;
        let key_path = init_key(tempdir.path(), "endpoint.key")?;
        let cloud_arg = format!("{host}:{}", deny_server.port());

        let proc = PtyProcess::spawn(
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
            &[],
        )?;
        let (status, _, stderr) = proc.wait_exit(Duration::from_secs(5))?;
        assert!(!status.success());
        assert!(stderr.contains("login session preserved"), "{stderr}");
        assert!(stderr.contains("denied"), "{stderr}");
        assert!(!stderr.contains(SECRET_ACCESS_TOKEN));
        assert!(!stderr.contains(SECRET_ENROLLMENT_HANDLE));

        // `/v1/account` requires the exact issued SECRET_ACCESS_TOKEN bearer header.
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

        // Case 2: Login succeeds, local confirmation declined -> fails, authenticated login preserved!
        let decline_server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::Approved {
                installation_name: None,
                owner: cfg.default_owner.clone(),
            }]);
            cfg
        })
        .await?;
        let tempdir_decline = tempfile::tempdir()?;
        let key_path_decline = init_key(tempdir_decline.path(), "endpoint.key")?;
        let cloud_arg_decline = format!("{host}:{}", decline_server.port());

        let mut proc = PtyProcess::spawn(
            tempdir_decline.path(),
            &decline_server,
            &[
                "cloud",
                "login",
                "--cloud",
                &cloud_arg_decline,
                "--enroll",
                "--identity-key",
                key_path_decline.to_str().unwrap(),
                "--name",
                "laptop-decline",
            ],
            &[],
        )?;
        proc.wait_for_stdout(
            "Confirm approving identity and complete enrollment? [y/N]: ",
            Duration::from_secs(5),
        )?;
        proc.write_tty("n\n")?;
        let (status, _, stderr) = proc.wait_exit(Duration::from_secs(5))?;
        assert!(!status.success());
        assert!(stderr.contains("login session preserved"), "{stderr}");
        assert!(
            stderr.contains("not confirmed on the originating terminal"),
            "{stderr}"
        );
        let status_out = runewarp_cmd(
            tempdir_decline.path(),
            &decline_server,
            &["cloud", "status", "--cloud", &cloud_arg_decline, "--json"],
        )
        .assert()
        .success()
        .get_output()
        .clone();
        let status_json: Value = serde_json::from_slice(&status_out.stdout)?;
        assert_eq!(status_json["status"].as_str(), Some("signed_in"));

        // Case 3: Both login and PTY-confirmed enrollment succeed.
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

        let mut proc = PtyProcess::spawn(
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
            &[],
        )?;
        proc.wait_for_stdout(
            "Confirm approving identity and complete enrollment? [y/N]: ",
            Duration::from_secs(5),
        )?;
        proc.write_tty("y\n")?;
        let (status, ok_stdout, ok_stderr) = proc.wait_exit(Duration::from_secs(5))?;
        assert!(status.success(), "stderr={ok_stderr}");
        assert!(ok_stdout.contains("Signed in to"), "{ok_stdout}");
        assert!(ok_stdout.contains("Enrollment verified:"), "{ok_stdout}");
        assert!(ok_stdout.contains("inst_test_01"), "{ok_stdout}");
        assert!(!ok_stdout.contains(SECRET_ACCESS_TOKEN));
        assert!(!ok_stdout.contains(SECRET_ENROLLMENT_HANDLE));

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

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn static_and_independent_control_enroll_selected_key_without_altering_configs()
    -> TestResult {
        let host = "cloud.example.test";
        let control_host = "control.example.test";
        let tempdir = tempfile::tempdir()?;
        let static_key_path = init_key(tempdir.path(), "static.key")?;
        let control_key_path = init_key(tempdir.path(), "control.key")?;
        let static_identity = IdentityKey::read(&static_key_path)?.endpoint_identity();
        let control_identity = IdentityKey::read(&control_key_path)?.endpoint_identity();

        let static_cfg_path = tempdir.path().join("static.toml");
        let static_cfg_text = format!(
            "identity-key = \"{}\"\nrelays = [\"relay.static.example\"]\n",
            static_key_path.display()
        );
        std::fs::write(&static_cfg_path, &static_cfg_text)?;

        let control_cfg_path = tempdir.path().join("control.toml");
        let control_cfg_text = format!(
            "identity-key = \"{}\"\ncontrol = \"control.selfhosted.example:8443\"\n",
            control_key_path.display()
        );
        std::fs::write(&control_cfg_path, &control_cfg_text)?;

        // 1. Run `cloud enroll` with `--config static.toml` and `RUNEWARP_CLOUD` set.
        let static_server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::Approved {
                installation_name: None,
                owner: cfg.default_owner.clone(),
            }]);
            cfg
        })
        .await?;
        let cloud_env_static = format!("{host}:{}", static_server.port());
        let mut proc = PtyProcess::spawn(
            tempdir.path(),
            &static_server,
            &[
                "--config",
                static_cfg_path.to_str().unwrap(),
                "cloud",
                "enroll",
                "--name",
                "static-node",
                "--json",
            ],
            &[("RUNEWARP_CLOUD", &cloud_env_static)],
        )?;
        proc.wait_for_stderr(
            "Confirm approving identity and complete enrollment? [y/N]: ",
            Duration::from_secs(5),
        )?;
        proc.write_tty("y\n")?;
        let (status, stdout, stderr) = proc.wait_exit(Duration::from_secs(5))?;
        assert!(status.success(), "stderr={stderr}");
        let parsed: Value = serde_json::from_str(&stdout)?;
        assert_eq!(
            parsed["endpoint_identity"].as_str(),
            Some(static_identity.to_string().as_str())
        );

        // 2. Run `cloud enroll` with `--config control.toml` and `RUNEWARP_CLOUD` set (in a fresh
        // state home because an existing binding is never silently replaced).
        let control_tempdir = TempDir::new()?;
        let control_server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::Approved {
                installation_name: None,
                owner: cfg.default_owner.clone(),
            }]);
            cfg
        })
        .await?;
        let cloud_env_control = format!("{host}:{}", control_server.port());
        let mut proc = PtyProcess::spawn(
            control_tempdir.path(),
            &control_server,
            &[
                "--config",
                control_cfg_path.to_str().unwrap(),
                "cloud",
                "enroll",
                "--name",
                "control-node",
                "--json",
            ],
            &[("RUNEWARP_CLOUD", &cloud_env_control)],
        )?;
        proc.wait_for_stderr(
            "Confirm approving identity and complete enrollment? [y/N]: ",
            Duration::from_secs(5),
        )?;
        proc.write_tty("y\n")?;
        let (status, stdout, stderr) = proc.wait_exit(Duration::from_secs(5))?;
        assert!(status.success(), "stderr={stderr}");
        let parsed: Value = serde_json::from_str(&stdout)?;
        assert_eq!(
            parsed["endpoint_identity"].as_str(),
            Some(control_identity.to_string().as_str())
        );

        // Config files are byte-for-byte unchanged, no human token stored, and runtime config
        // resolution stays strictly Static and independent Control respectively.
        assert_eq!(std::fs::read_to_string(&static_cfg_path)?, static_cfg_text);
        assert_eq!(
            std::fs::read_to_string(&control_cfg_path)?,
            control_cfg_text
        );
        assert!(
            !tempdir
                .path()
                .join("xdg-state/runewarp/management")
                .exists()
        );

        let resolved_static = runewarp::resolve_selected_endpoint_config(
            runewarp::SelectedEndpointConfig::Explicit(static_cfg_path),
            &runewarp::EndpointRuntimeArgs::default().env("RUNEWARP_CLOUD", &cloud_env_static),
            &runewarp::EndpointConfigResolutionDefaults {
                identity_key: static_key_path,
            },
        )?;
        assert!(resolved_static.control.is_none());
        assert_eq!(resolved_static.relay_addresses.len(), 1);
        assert!(resolved_static.overrides.unknown_environment.is_empty());

        let resolved_control = runewarp::resolve_selected_endpoint_config(
            runewarp::SelectedEndpointConfig::Explicit(control_cfg_path),
            &runewarp::EndpointRuntimeArgs::default().env("RUNEWARP_CLOUD", &cloud_env_control),
            &runewarp::EndpointConfigResolutionDefaults {
                identity_key: control_key_path,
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

    fn create_p256_identity_key(path: &Path) -> TestResult<runewarp::EndpointIdentity> {
        runewarp::init_identity_key(path)?;
        Ok(IdentityKey::read(path)?.endpoint_identity())
    }

    #[derive(Debug)]
    struct ControlObservation {
        roles_seen: Vec<String>,
        identities_seen: Vec<String>,
        state_puts: usize,
        saw_authorization_header: bool,
    }

    /// Minimal mTLS HTTP/2 Managed Control server on a chosen port (the exact port recorded in
    /// `binding.json`), proving `runewarp run` and `runewarp connect` dial the recorded Control
    /// address directly with the bound P-256 key, without management origin rediscovery or a human
    /// bearer token.
    struct DisposableControlServer {
        ca_pem: String,
        obs: Arc<Mutex<ControlObservation>>,
        shutdown: Option<tokio::sync::oneshot::Sender<()>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl DisposableControlServer {
        async fn start_on_port(control_host: &str, port: u16) -> TestResult<Self> {
            let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let ca_key = KeyPair::generate()?;
            let ca_cert = ca_params.self_signed(&ca_key)?;
            let ca_pem = ca_cert.pem();
            let issuer = Issuer::from_params(&ca_params, &ca_key);

            let leaf_params = CertificateParams::new(vec![control_host.to_owned()])?;
            let leaf_key = KeyPair::generate()?;
            let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer)?;

            let cert_chain = vec![CertificateDer::from(leaf_cert.der().to_vec())];
            let private_key = PrivateKeyDer::from_pem_slice(leaf_key.serialize_pem().as_bytes())?;

            #[derive(Debug)]
            struct AcceptAnyClientCert;
            impl rustls::server::danger::ClientCertVerifier for AcceptAnyClientCert {
                fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
                    &[]
                }
                fn verify_client_cert(
                    &self,
                    _end_entity: &CertificateDer<'_>,
                    _intermediates: &[CertificateDer<'_>],
                    _now: rustls::pki_types::UnixTime,
                ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error>
                {
                    Ok(rustls::server::danger::ClientCertVerified::assertion())
                }
                fn verify_tls12_signature(
                    &self,
                    _message: &[u8],
                    _cert: &CertificateDer<'_>,
                    _dss: &rustls::DigitallySignedStruct,
                ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
                {
                    Err(rustls::Error::General("TLS 1.3 only".to_owned()))
                }
                fn verify_tls13_signature(
                    &self,
                    message: &[u8],
                    cert: &CertificateDer<'_>,
                    dss: &rustls::DigitallySignedStruct,
                ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
                {
                    rustls::crypto::verify_tls13_signature(
                        message,
                        cert,
                        dss,
                        &hybrid_provider().signature_verification_algorithms,
                    )
                }
                fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                    vec![rustls::SignatureScheme::ECDSA_NISTP256_SHA256]
                }
                fn client_auth_mandatory(&self) -> bool {
                    true
                }
            }

            let mut tls_config =
                rustls::ServerConfig::builder_with_provider(Arc::new(hybrid_provider()))
                    .with_protocol_versions(&[&rustls::version::TLS13])?
                    .with_client_cert_verifier(Arc::new(AcceptAnyClientCert))
                    .with_single_cert(cert_chain, private_key)?;
            tls_config.alpn_protocols = vec![b"h2".to_vec()];
            let acceptor = TlsAcceptor::from(Arc::new(tls_config));

            let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).await?;
            let obs = Arc::new(Mutex::new(ControlObservation {
                roles_seen: Vec::new(),
                identities_seen: Vec::new(),
                state_puts: 0,
                saw_authorization_header: false,
            }));
            let obs_clone = Arc::clone(&obs);
            let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

            let task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = &mut shutdown_rx => break,
                        accepted = listener.accept() => {
                            let Ok((stream, _)) = accepted else { break };
                            let acceptor = acceptor.clone();
                            let obs = Arc::clone(&obs_clone);
                            tokio::spawn(async move {
                                let Ok(tls) = acceptor.accept(stream).await else { return };
                                let client_identity = tls
                                    .get_ref()
                                    .1
                                    .peer_certificates()
                                    .and_then(|certs| certs.first())
                                    .and_then(|cert| {
                                        runewarp::endpoint_identity_from_certificate_der(cert.as_ref()).ok()
                                    })
                                    .map(|id| id.to_string())
                                    .unwrap_or_default();
                                let io = TokioIo::new(tls);
                                let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                                builder.keep_alive_interval(None);
                                let _ = builder
                                    .serve_connection(
                                        io,
                                        service_fn(move |req: Request<Incoming>| {
                                            let obs = Arc::clone(&obs);
                                            let client_identity = client_identity.clone();
                                            async move {
                                                let has_auth = req.headers().contains_key(header::AUTHORIZATION);
                                                let role = req
                                                    .headers()
                                                    .get("runewarp-endpoint-role")
                                                    .and_then(|v| v.to_str().ok())
                                                    .map(str::to_owned);
                                                {
                                                    let mut guard = obs.lock().unwrap();
                                                    if has_auth {
                                                        guard.saw_authorization_header = true;
                                                    }
                                                    if !client_identity.is_empty() {
                                                        guard.identities_seen.push(client_identity);
                                                    }
                                                }
                                                match (req.method().as_str(), req.uri().path()) {
                                                    ("GET", "/v1/endpoint/events") => {
                                                        if let Some(role) = role {
                                                            obs.lock().unwrap().roles_seen.push(role);
                                                        }
                                                        let session_id = uuid::Uuid::now_v7().hyphenated().to_string();
                                                        let body = "event: snapshot\ndata: {\"revision\":\"rev-1\",\"input\":{\"routing\":{\"policy\":\"local\"},\"relays\":[],\"peers\":{}}}\n\n";
                                                        let (tx, rx) = tokio::sync::mpsc::channel::<Result<hyper::body::Frame<Bytes>, std::convert::Infallible>>(4);
                                                        let _ = tx.try_send(Ok(hyper::body::Frame::data(Bytes::from(body))));
                                                        tokio::spawn(async move {
                                                            tokio::time::sleep(Duration::from_secs(10)).await;
                                                            drop(tx);
                                                        });
                                                        let body_stream = futures_util::stream::unfold(rx, |mut rx| async move {
                                                            rx.recv().await.map(|item| (item, rx))
                                                        });
                                                        let resp = Response::builder()
                                                            .status(StatusCode::OK)
                                                            .header(header::CONTENT_TYPE, "text/event-stream")
                                                            .header("runewarp-contract", "2")
                                                            .header("runewarp-session-id", session_id)
                                                            .body(http_body_util::StreamBody::new(body_stream).boxed())
                                                            .unwrap();
                                                        Ok::<_, std::convert::Infallible>(resp)
                                                    }
                                                    ("PUT", "/v1/endpoint/state") => {
                                                        let _ = req.into_body().collect().await;
                                                        obs.lock().unwrap().state_puts += 1;
                                                        let resp = Response::builder()
                                                            .status(StatusCode::NO_CONTENT)
                                                            .body(http_body_util::Empty::<Bytes>::new().boxed())
                                                            .unwrap();
                                                        Ok::<_, std::convert::Infallible>(resp)
                                                    }
                                                    _ => {
                                                        let resp = Response::builder()
                                                            .status(StatusCode::NOT_FOUND)
                                                            .body(http_body_util::Empty::<Bytes>::new().boxed())
                                                            .unwrap();
                                                        Ok::<_, std::convert::Infallible>(resp)
                                                    }
                                                }
                                            }
                                        }),
                                    )
                                    .await;
                            });
                        }
                    }
                }
            });

            Ok(Self {
                ca_pem,
                obs,
                shutdown: Some(shutdown_tx),
                task,
            })
        }

        async fn stop(mut self) {
            if let Some(tx) = self.shutdown.take() {
                let _ = tx.send(());
            }
            let _ = self.task.await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enroll_persists_binding_and_run_and_connect_use_recorded_control_without_rediscovery_or_bearer_across_logout_and_restart()
    -> TestResult {
        use std::os::unix::fs::PermissionsExt;

        let host = "cloud.example.test";
        let control_host = "control.example.test";
        let server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::Approved {
                installation_name: None,
                owner: cfg.default_owner.clone(),
            }]);
            cfg
        })
        .await?;
        let recorded_port = server.port();

        let tempdir = TempDir::new()?;
        let default_key_path = tempdir.path().join("xdg-data/runewarp/identity.key");
        let enrolled_identity = create_p256_identity_key(&default_key_path)?;

        // 1. Complete `login --enroll`, persisting both human session and installation binding
        //    in separate owner-only directories.
        let mut proc = PtyProcess::spawn(
            tempdir.path(),
            &server,
            &[
                "cloud",
                "login",
                "--cloud",
                &format!("{host}:{recorded_port}"),
                "--enroll",
                "--name",
                "laptop-main",
            ],
            &[],
        )?;
        proc.wait_for_stdout(
            "Confirm approving identity and complete enrollment? [y/N]: ",
            Duration::from_secs(5),
        )?;
        proc.write_tty("y\n")?;
        let (status, stdout, stderr) = proc.wait_exit(Duration::from_secs(5))?;
        assert!(status.success(), "stdout={stdout}\nstderr={stderr}");
        assert!(stdout.contains("Binding saved:"), "{stdout}");

        let binding_dir = tempdir.path().join("xdg-state/runewarp/installation");
        let binding_path = binding_dir.join("binding.json");
        let session_dir = tempdir.path().join("xdg-state/runewarp/management");
        assert!(binding_path.is_file(), "binding.json must be persisted");
        assert!(session_dir.is_dir(), "human session dir must exist");
        assert_eq!(
            std::fs::metadata(&binding_dir)?.permissions().mode() & 0o7777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&binding_path)?.permissions().mode() & 0o7777,
            0o600
        );

        let binding_raw = std::fs::read_to_string(&binding_path)?;
        assert!(
            !binding_raw.contains(SECRET_ACCESS_TOKEN)
                && !binding_raw.contains(SECRET_ENROLLMENT_HANDLE),
            "binding must never contain bearer token or private handle: {binding_raw}"
        );
        let binding_json: Value = serde_json::from_str(&binding_raw)?;
        assert_eq!(binding_json["version"], 1);
        assert_eq!(binding_json["origin"], format!("{host}:{recorded_port}"));
        assert_eq!(
            binding_json["issuer"],
            format!("https://{host}:{recorded_port}")
        );
        assert_eq!(
            binding_json["control"],
            format!("{control_host}:{recorded_port}")
        );
        assert_eq!(binding_json["installation_id"], "inst_test_01");
        assert_eq!(
            binding_json["endpoint_identity"],
            enrolled_identity.to_string()
        );

        // 2. Sign out of the human session: logout removes the human session while preserving
        //    the installation binding and identity key intact.
        let logout_out = Command::new(assert_cmd::cargo::cargo_bin!("runewarp"))
            .env("HOME", tempdir.path())
            .env("XDG_CONFIG_HOME", tempdir.path().join("xdg-config"))
            .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
            .env("XDG_STATE_HOME", tempdir.path().join("xdg-state"))
            .env("RUNEWARP_TEST_CLOUD_CA_FILE", &server.ca_path)
            .env("RUNEWARP_TEST_CLOUD_CONNECT_ADDR", server.addr.to_string())
            .args([
                "cloud",
                "logout",
                "--cloud",
                &format!("{host}:{recorded_port}"),
            ])
            .output()?;
        assert!(
            logout_out.status.success(),
            "logout failed: {}",
            String::from_utf8_lossy(&logout_out.stderr)
        );
        assert!(
            binding_path.is_file(),
            "logout must preserve installation binding"
        );
        assert!(
            default_key_path.is_file(),
            "logout must preserve Endpoint identity key"
        );
        assert!(
            !session_dir
                .join(format!("{host}_{recorded_port}.json"))
                .exists(),
            "logout must remove human session file"
        );

        // Stop the management server and await listener release before binding a pure mTLS Control
        // server on the exact recorded port: zero discovery endpoints exist on this server.
        server.stop().await;
        let control_server =
            DisposableControlServer::start_on_port(control_host, recorded_port).await?;
        let control_ca_path = tempdir.path().join("control-ca.pem");
        std::fs::write(&control_ca_path, &control_server.ca_pem)?;

        // 3. Start `runewarp run` twice (proving restart preservation) with NO `--control`,
        //    NO `--relays`, NO `RUNEWARP_CLOUD`, and NO human session.
        for expected_runs in 1..=2 {
            let mut child = StdCommand::new(assert_cmd::cargo::cargo_bin!("runewarp"))
                .env("HOME", tempdir.path())
                .env("XDG_CONFIG_HOME", tempdir.path().join("xdg-config"))
                .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
                .env("XDG_STATE_HOME", tempdir.path().join("xdg-state"))
                .env("RUNEWARP_TEST_CONTROL_CONNECT_IP", "127.0.0.1")
                .args(["run", "--ca-file", control_ca_path.to_str().unwrap()])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;

            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if control_server.obs.lock().unwrap().state_puts >= expected_runs {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for enrolled `runewarp run` #{expected_runs} to report state to recorded Control"
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
            }

            let pid = Pid::from_raw(child.id() as i32).expect("valid child pid");
            let _ = kill_process(pid, Signal::TERM);
            let _ = child.wait()?;
        }

        // 4. Run `runewarp connect peer/ssh` with NO `--control`, NO `--relays`, NO `RUNEWARP_CLOUD`,
        //    and NO human session: it must dial the recorded Control as `caller` without rediscovery.
        let connect_out = Command::new(assert_cmd::cargo::cargo_bin!("runewarp"))
            .env("HOME", tempdir.path())
            .env("XDG_CONFIG_HOME", tempdir.path().join("xdg-config"))
            .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
            .env("XDG_STATE_HOME", tempdir.path().join("xdg-state"))
            .env("RUNEWARP_TEST_CONTROL_CONNECT_IP", "127.0.0.1")
            .args([
                "connect",
                "--ca-file",
                control_ca_path.to_str().unwrap(),
                "peer/ssh",
            ])
            .output()?;
        // Peer is not in empty directory, so connect exits non-zero after receiving the Control snapshot.
        assert!(!connect_out.status.success());

        {
            let obs = control_server.obs.lock().unwrap();
            assert!(
                !obs.saw_authorization_header,
                "Control sessions must never carry a human bearer token"
            );
            assert!(
                obs.roles_seen
                    .iter()
                    .filter(|r| r.as_str() == "hosting")
                    .count()
                    >= 2,
                "expected hosting role across restart, got {:?}",
                obs.roles_seen
            );
            assert!(
                obs.roles_seen.iter().any(|r| r.as_str() == "caller"),
                "expected caller role from `runewarp connect`, got {:?}",
                obs.roles_seen
            );
            assert!(
                obs.identities_seen
                    .iter()
                    .all(|id| id == &enrolled_identity.to_string()),
                "every Control mTLS session must use the enrolled identity"
            );
        }

        // 5. Selected-key validation on both `run` and `connect`:
        //    (a) Different key must be refused.
        let other_key_path = tempdir.path().join("other-identity.key");
        let _other_identity = create_p256_identity_key(&other_key_path)?;
        for subcommand in [
            vec![
                "run",
                "--ca-file",
                control_ca_path.to_str().unwrap(),
                "--identity-key",
                other_key_path.to_str().unwrap(),
            ],
            vec![
                "connect",
                "--ca-file",
                control_ca_path.to_str().unwrap(),
                "--identity-key",
                other_key_path.to_str().unwrap(),
                "peer/ssh",
            ],
        ] {
            let out = Command::new(assert_cmd::cargo::cargo_bin!("runewarp"))
                .env("HOME", tempdir.path())
                .env("XDG_CONFIG_HOME", tempdir.path().join("xdg-config"))
                .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
                .env("XDG_STATE_HOME", tempdir.path().join("xdg-state"))
                .args(&subcommand)
                .output()?;
            assert!(!out.status.success(), "mismatched key must be refused");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("does not match enrolled installation binding"),
                "unexpected stderr for {subcommand:?}: {stderr}"
            );
        }

        //    (b) Missing default identity key must be refused WITHOUT auto-creating a new key.
        let backup_key = std::fs::read(&default_key_path)?;
        std::fs::remove_file(&default_key_path)?;
        let missing_out = Command::new(assert_cmd::cargo::cargo_bin!("runewarp"))
            .env("HOME", tempdir.path())
            .env("XDG_CONFIG_HOME", tempdir.path().join("xdg-config"))
            .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
            .env("XDG_STATE_HOME", tempdir.path().join("xdg-state"))
            .args(["run", "--ca-file", control_ca_path.to_str().unwrap()])
            .output()?;
        assert!(!missing_out.status.success());
        assert!(
            !default_key_path.exists(),
            "enrolled `runewarp run` must never auto-create a missing identity key"
        );
        std::fs::write(&default_key_path, &backup_key)?;
        std::fs::set_permissions(&default_key_path, std::fs::Permissions::from_mode(0o600))?;

        // 6. Independent Static (`--relays`) and independent Control (`--control`) still work
        //    through real CLI subprocesses even while `binding.json` exists in `XDG_STATE_HOME`
        //    for a different key.
        let ind_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
        let ind_port = ind_listener.local_addr()?.port();
        drop(ind_listener);
        let ind_control_host = "control.selfhosted.test";
        let ind_control =
            DisposableControlServer::start_on_port(ind_control_host, ind_port).await?;
        let ind_ca_path = tempdir.path().join("ind-control-ca.pem");
        std::fs::write(&ind_ca_path, &ind_control.ca_pem)?;

        let mut ind_child = StdCommand::new(assert_cmd::cargo::cargo_bin!("runewarp"))
            .env("HOME", tempdir.path())
            .env("XDG_CONFIG_HOME", tempdir.path().join("xdg-config"))
            .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
            .env("XDG_STATE_HOME", tempdir.path().join("xdg-state"))
            .env("RUNEWARP_TEST_CONTROL_CONNECT_IP", "127.0.0.1")
            .args([
                "run",
                "--control",
                &format!("{ind_control_host}:{ind_port}"),
                "--ca-file",
                ind_ca_path.to_str().unwrap(),
                "--identity-key",
                other_key_path.to_str().unwrap(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if ind_control.obs.lock().unwrap().state_puts >= 1 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "independent `--control` CLI subprocess must bypass enrolled binding and connect with other key"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let ind_pid = Pid::from_raw(ind_child.id() as i32).expect("valid child pid");
        let _ = kill_process(ind_pid, Signal::TERM);
        let _ = ind_child.wait()?;
        {
            let obs = ind_control.obs.lock().unwrap();
            assert!(
                obs.identities_seen.iter().any(|id| {
                    id == &IdentityKey::read(&other_key_path)
                        .unwrap()
                        .endpoint_identity()
                        .to_string()
                }),
                "independent Control must authenticate with the explicitly selected key"
            );
        }
        ind_control.stop().await;

        // Explicit Static (`--relays`) CLI subprocess with the enrolled XDG_STATE_HOME and
        // `other_key_path` must start in Static mode and emit its Static Relay dial event (never
        // consulting or failing on `binding.json`).
        let mut static_child = StdCommand::new(assert_cmd::cargo::cargo_bin!("runewarp"))
            .env("HOME", tempdir.path())
            .env("XDG_CONFIG_HOME", tempdir.path().join("xdg-config"))
            .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
            .env("XDG_STATE_HOME", tempdir.path().join("xdg-state"))
            .args([
                "run",
                "--log-level",
                "debug",
                "--relays",
                "127.0.0.1.invalid:443",
                "--identity-key",
                other_key_path.to_str().unwrap(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let (static_stderr_cap, static_stderr_reader) =
            StreamCapture::spawn_reader(static_child.stderr.take().expect("piped stderr"));
        let wait_result = static_stderr_cap.wait_for(
            "relay-address=127.0.0.1.invalid:443",
            Duration::from_secs(5),
        );
        let static_pid = Pid::from_raw(static_child.id() as i32).expect("valid child pid");
        let _ = kill_process(static_pid, Signal::TERM);
        let _ = static_child.wait()?;
        let _ = static_stderr_reader.join();
        wait_result?;
        let static_stderr = static_stderr_cap.snapshot();
        assert!(
            !static_stderr.contains("installation binding")
                && !static_stderr.contains(control_host),
            "Static mode must dial its configured Relay without consulting enrolled Control: {static_stderr}"
        );

        control_server.stop().await;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enroll_metadata_loss_recovery_requires_fresh_same_key_approval_and_refuses_different_key_owner_or_retired_identity()
    -> TestResult {
        let host = "cloud.example.test";
        let control_host = "control.example.test";

        let tempdir = TempDir::new()?;
        let key_path = tempdir.path().join("xdg-data/runewarp/identity.key");
        let active_identity = create_p256_identity_key(&key_path)?;
        let other_key_path = tempdir.path().join("other.key");
        let other_identity = create_p256_identity_key(&other_key_path)?;

        // 1. Initial independent `cloud enroll` (no human token stored) against a stateful
        //    fixture server that retains the committed installation record across recovery.
        let server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::Approved {
                installation_name: None,
                owner: cfg.default_owner.clone(),
            }]);
            cfg
        })
        .await?;
        {
            let mut st = server.state.lock().unwrap();
            st.enforce_stateful_installation = true;
            st.config.finalize_replies.clear();
        }
        let mut proc = PtyProcess::spawn(
            tempdir.path(),
            &server,
            &[
                "cloud",
                "enroll",
                "--cloud",
                &format!("{host}:{}", server.port()),
                "--name",
                "host-a",
            ],
            &[],
        )?;
        proc.wait_for_stdout(
            "Confirm approving identity and complete enrollment? [y/N]: ",
            Duration::from_secs(5),
        )?;
        proc.write_tty("y\n")?;
        let (status, _, stderr) = proc.wait_exit(Duration::from_secs(5))?;
        assert!(status.success(), "stderr={stderr}");
        assert!(
            !tempdir
                .path()
                .join("xdg-state/runewarp/management")
                .exists(),
            "independent enroll must store no human token"
        );
        let binding_path = tempdir
            .path()
            .join("xdg-state/runewarp/installation/binding.json");
        assert!(binding_path.is_file());

        // 2. While binding exists, refuse silent replacement (different key, different origin, or
        //    same key/origin) BEFORE making any network requests.
        let reqs_before = server.state.lock().unwrap().requests.len();
        for extra_args in [
            vec![
                "cloud",
                "enroll",
                "--cloud",
                &format!("{host}:{}", server.port()),
                "--identity-key",
                other_key_path.to_str().unwrap(),
                "--name",
                "host-other-key",
            ],
            vec![
                "cloud",
                "enroll",
                "--cloud",
                "cloud.other.test:8443",
                "--name",
                "host-move",
            ],
            vec![
                "cloud",
                "enroll",
                "--cloud",
                &format!("{host}:{}", server.port()),
                "--name",
                "host-dup",
            ],
        ] {
            let out = Command::new(assert_cmd::cargo::cargo_bin!("runewarp"))
                .env("HOME", tempdir.path())
                .env("XDG_CONFIG_HOME", tempdir.path().join("xdg-config"))
                .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
                .env("XDG_STATE_HOME", tempdir.path().join("xdg-state"))
                .env("RUNEWARP_TEST_CLOUD_CA_FILE", &server.ca_path)
                .env("RUNEWARP_TEST_CLOUD_CONNECT_ADDR", server.addr.to_string())
                .args(&extra_args)
                .output()?;
            assert!(
                !out.status.success(),
                "existing binding must refuse {extra_args:?}"
            );
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(
                err.contains("refusing to"),
                "unexpected stderr for {extra_args:?}: {err}"
            );
        }
        assert_eq!(
            server.state.lock().unwrap().requests.len(),
            reqs_before,
            "existing-binding refusals must happen before any network request"
        );

        // 3. Record the initially persisted installation ID, then remove ONLY the metadata file
        //    (`binding.json`), leaving `identity.key` intact.
        let initial_binding: Value =
            serde_json::from_str(&std::fs::read_to_string(&binding_path)?)?;
        let original_binding_id = initial_binding["installation_id"]
            .as_str()
            .expect("initial installation_id")
            .to_owned();
        assert_eq!(original_binding_id, "inst_stateful_7c9a");
        std::fs::remove_file(&binding_path)?;
        assert!(key_path.is_file());
        let run_without_meta = Command::new(assert_cmd::cargo::cargo_bin!("runewarp"))
            .env("HOME", tempdir.path())
            .env("XDG_CONFIG_HOME", tempdir.path().join("xdg-config"))
            .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
            .env("XDG_STATE_HOME", tempdir.path().join("xdg-state"))
            .args(["run"])
            .output()?;
        assert!(!run_without_meta.status.success());
        assert!(!binding_path.exists());

        // 4. Recovery refusal cases derived from the stateful server's retained
        //    `CommittedInstallation` record (NO scripted finalize errors for the three server-side
        //    policy checks):
        //    (a) Different key (`other_key_path`) -> server rejects against committed key.
        //    (b) Same key approved by a different owner -> server rejects with `owner_mismatch`.
        //    (c) Same key when marked retired on the committed record -> server rejects with
        //        `identity_retired`.
        //    (d) Malicious server returning a different key in finalize 200 -> client rejects.
        let original_port = server.port();
        let different_owner = json!({
            "account_id": "acc_other_999",
            "account_name": "Other Org",
            "user_id": "usr_other_999",
            "user_email": "other@example.test",
            "user_name": "Other"
        });
        let orig_owner = server.state.lock().unwrap().config.default_owner.clone();

        let recovery_rejections = [
            (
                other_key_path.as_path(),
                orig_owner.clone(),
                false,
                None,
                "denied",
                other_identity.to_string(),
            ),
            (
                key_path.as_path(),
                different_owner,
                false,
                None,
                "owner",
                active_identity.to_string(),
            ),
            (
                key_path.as_path(),
                orig_owner.clone(),
                true,
                None,
                "retired",
                active_identity.to_string(),
            ),
            (
                key_path.as_path(),
                orig_owner.clone(),
                false,
                Some(ScriptedFinalizeReply::MismatchedKeyIn200 {
                    endpoint_identity: other_identity.to_string(),
                }),
                "endpoint_identity",
                active_identity.to_string(),
            ),
        ];

        for (
            selected_key,
            poll_owner,
            mark_retired,
            scripted_override,
            expected_err,
            expected_submitted_key,
        ) in recovery_rejections
        {
            let req_start = {
                let mut st = server.state.lock().unwrap();
                st.enrollment = None;
                st.committed_installation.as_mut().unwrap().retired = mark_retired;
                st.config.poll_replies = VecDeque::from([ScriptedPollReply::Approved {
                    installation_name: None,
                    owner: poll_owner,
                }]);
                st.config.finalize_replies = scripted_override.into_iter().collect();
                st.requests.len()
            };
            let mut proc = PtyProcess::spawn(
                tempdir.path(),
                &server,
                &[
                    "cloud",
                    "enroll",
                    "--cloud",
                    &format!("{host}:{original_port}"),
                    "--identity-key",
                    selected_key.to_str().unwrap(),
                    "--name",
                    "host-recover-fail",
                ],
                &[],
            )?;
            proc.wait_for_stdout(
                "Confirm approving identity and complete enrollment? [y/N]: ",
                Duration::from_secs(5),
            )?;
            proc.write_tty("y\n")?;
            let (status, _, stderr) = proc.wait_exit(Duration::from_secs(5))?;
            assert!(
                !status.success(),
                "expected rejection containing `{expected_err}`"
            );
            assert!(
                stderr.to_ascii_lowercase().contains(expected_err),
                "expected `{expected_err}` in stderr: {stderr}"
            );
            assert!(
                !binding_path.exists(),
                "failed recovery must never write binding.json"
            );
            let st = server.state.lock().unwrap();
            assert!(
                st.requests[req_start..]
                    .iter()
                    .any(|r| r.proof_key_id.as_deref() == Some(expected_submitted_key.as_str())),
                "expected stateful server to receive proof from {expected_submitted_key}"
            );
        }

        // 5. Fresh same-active-key approval with the original owner against the SAME stateful
        //    server (with retirement cleared and no scripted finalize override) recovers
        //    `binding.json` with the exact initially persisted installation ID, origin, and
        //    Control address.
        {
            let mut st = server.state.lock().unwrap();
            st.enrollment = None;
            st.committed_installation.as_mut().unwrap().retired = false;
            st.config.poll_replies = VecDeque::from([ScriptedPollReply::Approved {
                installation_name: None,
                owner: orig_owner,
            }]);
            st.config.finalize_replies.clear();
        }
        let mut proc = PtyProcess::spawn(
            tempdir.path(),
            &server,
            &[
                "cloud",
                "enroll",
                "--cloud",
                &format!("{host}:{original_port}"),
                "--name",
                "host-a",
            ],
            &[],
        )?;
        proc.wait_for_stdout(
            "Confirm approving identity and complete enrollment? [y/N]: ",
            Duration::from_secs(5),
        )?;
        proc.write_tty("y\n")?;
        let (status, _, stderr) = proc.wait_exit(Duration::from_secs(5))?;
        assert!(status.success(), "recovery failed: {stderr}");
        assert!(binding_path.is_file());
        let recovered: Value = serde_json::from_str(&std::fs::read_to_string(&binding_path)?)?;
        assert_eq!(recovered["installation_id"], original_binding_id);
        assert_eq!(recovered["origin"], format!("{host}:{original_port}"));
        assert_eq!(recovered["endpoint_identity"], active_identity.to_string());
        assert_eq!(
            recovered["control"],
            format!("{control_host}:{original_port}")
        );

        server.stop().await;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enroll_and_runtime_refuse_unsafe_paths_insecure_permissions_and_stale_replacement()
    -> TestResult {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let host = "cloud.example.test";
        let control_host = "control.example.test";
        let server = EnrollmentFixtureServer::start(host, |port| {
            let mut cfg = FixtureConfig::valid_for(host, control_host, port);
            cfg.poll_replies = VecDeque::from([ScriptedPollReply::Approved {
                installation_name: None,
                owner: cfg.default_owner.clone(),
            }]);
            cfg
        })
        .await?;

        let tempdir = TempDir::new()?;
        let key_path = tempdir.path().join("xdg-data/runewarp/identity.key");
        let identity = create_p256_identity_key(&key_path)?;
        let inst_dir = tempdir.path().join("xdg-state/runewarp/installation");
        let binding_path = inst_dir.join("binding.json");

        // 1. Stale replacement race: enroll starts with no binding, another writer commits a
        //    binding before confirmation completes; enroll must refuse to overwrite it.
        let mut proc = PtyProcess::spawn(
            tempdir.path(),
            &server,
            &[
                "cloud",
                "enroll",
                "--cloud",
                &format!("{host}:{}", server.port()),
                "--name",
                "race-host",
            ],
            &[],
        )?;
        proc.wait_for_stdout(
            "Confirm approving identity and complete enrollment? [y/N]: ",
            Duration::from_secs(5),
        )?;

        let store = runewarp::cloud::InstallationStore::new(inst_dir.clone());
        let concurrent_binding = runewarp::cloud::InstallationBinding {
            version: runewarp::cloud::INSTALLATION_SCHEMA_VERSION,
            origin: format!("{host}:{}", server.port()),
            issuer: format!("https://{host}:{}", server.port()),
            control: runewarp::ControlAddress::parse(&format!("{control_host}:{}", server.port()))?,
            installation_id: "inst_winner_concurrent".to_owned(),
            endpoint_identity: identity.clone(),
        };
        store.save_if_unchanged(None, &concurrent_binding)?;

        proc.write_tty("y\n")?;
        let (status, _, stderr) = proc.wait_exit(Duration::from_secs(5))?;
        assert!(
            !status.success(),
            "stale concurrent enroll must fail without overwriting"
        );
        assert!(
            stderr.contains("stale installation binding replacement"),
            "stderr={stderr}"
        );
        assert_eq!(store.load()?, Some(concurrent_binding.clone()));

        // 2. Loose permissions on binding.json (0644) -> refused by run and connect without
        //    auto-chmod.
        std::fs::set_permissions(&binding_path, std::fs::Permissions::from_mode(0o644))?;
        for args in [vec!["run"], vec!["connect", "peer/ssh"]] {
            let out = Command::new(assert_cmd::cargo::cargo_bin!("runewarp"))
                .env("HOME", tempdir.path())
                .env("XDG_CONFIG_HOME", tempdir.path().join("xdg-config"))
                .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
                .env("XDG_STATE_HOME", tempdir.path().join("xdg-state"))
                .args(&args)
                .output()?;
            assert!(!out.status.success());
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(
                err.contains("chmod 600"),
                "expected chmod guidance for {args:?}: {err}"
            );
        }
        assert_eq!(
            std::fs::metadata(&binding_path)?.permissions().mode() & 0o7777,
            0o644
        );

        // 3. Symlink at binding.json -> refused by run and enroll.
        std::fs::remove_file(&binding_path)?;
        let decoy = tempdir.path().join("decoy.json");
        std::fs::write(&decoy, "{}")?;
        std::fs::set_permissions(&decoy, std::fs::Permissions::from_mode(0o600))?;
        symlink(&decoy, &binding_path)?;
        let run_symlink = Command::new(assert_cmd::cargo::cargo_bin!("runewarp"))
            .env("HOME", tempdir.path())
            .env("XDG_CONFIG_HOME", tempdir.path().join("xdg-config"))
            .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
            .env("XDG_STATE_HOME", tempdir.path().join("xdg-state"))
            .args(["run"])
            .output()?;
        assert!(!run_symlink.status.success());
        assert!(
            String::from_utf8_lossy(&run_symlink.stderr).contains("symlink"),
            "{}",
            String::from_utf8_lossy(&run_symlink.stderr)
        );
        std::fs::remove_file(&binding_path)?;

        // 4. Read-only owner-only binding (0500 dir, 0400 file, no lock file) loads cleanly
        //    for run without creating a lock sidecar.
        store.save_if_unchanged(None, &concurrent_binding)?;
        std::fs::remove_file(store.lock_path())?;
        std::fs::set_permissions(&binding_path, std::fs::Permissions::from_mode(0o400))?;
        std::fs::set_permissions(&inst_dir, std::fs::Permissions::from_mode(0o500))?;

        let port = server.port();
        server.stop().await;
        let control_server = DisposableControlServer::start_on_port(control_host, port).await?;
        let control_ca_path = tempdir.path().join("control-ca.pem");
        std::fs::write(&control_ca_path, &control_server.ca_pem)?;

        let mut child = StdCommand::new(assert_cmd::cargo::cargo_bin!("runewarp"))
            .env("HOME", tempdir.path())
            .env("XDG_CONFIG_HOME", tempdir.path().join("xdg-config"))
            .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
            .env("XDG_STATE_HOME", tempdir.path().join("xdg-state"))
            .env("RUNEWARP_TEST_CONTROL_CONNECT_IP", "127.0.0.1")
            .args(["run", "--ca-file", control_ca_path.to_str().unwrap()])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if control_server.obs.lock().unwrap().state_puts >= 1 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "read-only 0500/0400 binding must allow `runewarp run` to connect to Control"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let pid = Pid::from_raw(child.id() as i32).expect("valid child pid");
        let _ = kill_process(pid, Signal::TERM);
        let _ = child.wait()?;
        assert!(
            !store.lock_path().exists(),
            "read-only binding load must not create a lock sidecar"
        );

        // Restore permissions for tempdir cleanup.
        std::fs::set_permissions(&inst_dir, std::fs::Permissions::from_mode(0o700))?;
        std::fs::set_permissions(&binding_path, std::fs::Permissions::from_mode(0o600))?;
        control_server.stop().await;
        Ok(())
    }
}
