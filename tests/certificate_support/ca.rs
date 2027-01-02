//! Local TLS ACME fixture. It verifies CSR signatures and observes the real challenge
//! listener, but deliberately does not implement public-CA policy or JWS authentication.
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, IsCa, Issuer, KeyPair,
};
use rustls::pki_types::{CertificateDer, CertificateSigningRequestDer, ServerName, UnixTime};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::{TlsAcceptor, TlsConnector};

pub struct Authority {
    pub issuer: Issuer<'static, KeyPair>,
    pub pem: String,
}
impl Authority {
    pub fn new() -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let certificate = params.self_signed(&key).unwrap();
        Self {
            issuer: Issuer::new(params, key),
            pem: certificate.pem(),
        }
    }
    pub fn leaf(&self, hostname: &str, due: bool) -> (String, KeyPair) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![hostname.to_owned()]).unwrap();
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::days(if due { 85 } else { 1 });
        params.not_after = now + time::Duration::days(if due { 2 } else { 90 });
        let certificate = params.signed_by(&key, &self.issuer).unwrap();
        (format!("{}{}", certificate.pem(), self.pem), key)
    }
}

pub struct Ingress {
    pub address: SocketAddr,
    pub target: Arc<Mutex<Option<SocketAddr>>>,
    task: JoinHandle<()>,
}
impl Ingress {
    pub async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let target = Arc::new(Mutex::new(None::<SocketAddr>));
        let targets = target.clone();
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    accept = listener.accept() => {
                        let (mut downstream, _) = accept.unwrap();
                        let target = *targets.lock().unwrap();
                        connections.spawn(async move {
                            if let Some(target) = target
                                && let Ok(mut upstream) = TcpStream::connect(target).await {
                                let _ = tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await;
                            }
                        });
                    }
                    _ = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        });
        Self {
            address,
            target,
            task,
        }
    }
}
impl Drop for Ingress {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Clone, Debug, Default)]
pub enum CertPolicy {
    #[default]
    Normal,
    ValidityOffset {
        not_before_secs: i64,
        not_after_secs: i64,
    },
    WrongKey,
    InjectedPrivateKey,
    ExtraSan(String),
    WildcardSan(String),
    CaLeaf,
    ClientOnlyEku,
    UntrustedIssuer,
}

type FinalizeBarrier = (
    tokio::sync::oneshot::Sender<String>,
    tokio::sync::oneshot::Receiver<()>,
);

#[derive(Default)]
struct Order {
    /// The DNS identifier the order asked for, which its challenge is sent to as SNI.
    hostname: String,
    authorized: bool,
    invalid: bool,
    certificate: Option<String>,
}
struct State {
    base: String,
    ca: Authority,
    untrusted_ca: Authority,
    orders: Mutex<HashMap<usize, Order>>,
    order_hostnames: Mutex<Vec<String>>,
    count: AtomicUsize,
    requests: AtomicUsize,
    challenges: AtomicUsize,
    challenge_failures: AtomicUsize,
    fail_orders: AtomicBool,
    block_challenges: AtomicBool,
    stall_first_order: AtomicBool,
    cert_policy: Mutex<CertPolicy>,
    cert_policies_by_host: Mutex<HashMap<String, CertPolicy>>,
    cert_policy_queues_by_host: Mutex<HashMap<String, std::collections::VecDeque<CertPolicy>>>,
    blocked_hosts: Mutex<std::collections::HashSet<String>>,
    finalize_barrier: Mutex<Option<(Option<String>, FinalizeBarrier)>>,
    challenge_barrier: Mutex<Option<(Option<String>, FinalizeBarrier)>>,
    cert_downloads_by_host: Mutex<HashMap<String, usize>>,
    accounts: Mutex<Vec<Value>>,
    target: SocketAddr,
}
pub struct FakeCa {
    pub directory: String,
    state: Arc<State>,
    task: JoinHandle<()>,
}
impl FakeCa {
    pub async fn new(ca: Authority, target: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let base = format!("https://localhost:{}", address.port());
        let (pem, key) = ca.leaf("localhost", false);
        use rustls::pki_types::pem::PemObject;
        let certificates = CertificateDer::pem_slice_iter(pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                certificates,
                rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let state = Arc::new(State {
            base: base.clone(),
            ca,
            untrusted_ca: Authority::new(),
            orders: Mutex::new(HashMap::new()),
            order_hostnames: Mutex::new(Vec::new()),
            count: AtomicUsize::new(0),
            requests: AtomicUsize::new(0),
            challenges: AtomicUsize::new(0),
            challenge_failures: AtomicUsize::new(0),
            fail_orders: AtomicBool::new(false),
            block_challenges: AtomicBool::new(false),
            stall_first_order: AtomicBool::new(true),
            cert_policy: Mutex::new(CertPolicy::Normal),
            cert_policies_by_host: Mutex::new(HashMap::new()),
            cert_policy_queues_by_host: Mutex::new(HashMap::new()),
            blocked_hosts: Mutex::new(std::collections::HashSet::new()),
            finalize_barrier: Mutex::new(None),
            challenge_barrier: Mutex::new(None),
            cert_downloads_by_host: Mutex::new(HashMap::new()),
            accounts: Mutex::new(Vec::new()),
            target,
        });
        let relay = state.clone();
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    accept = listener.accept() => {
                        let (stream, _) = accept.unwrap();
                        let acceptor = acceptor.clone(); let state = relay.clone();
                        connections.spawn(async move {
                            let Ok(tls) = acceptor.accept(stream).await else { return };
                            let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(tls), service_fn(move |request| handle(state.clone(), request))).await;
                        });
                    }
                    _ = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        });
        Self {
            directory: format!("{base}/directory"),
            state,
            task,
        }
    }
    pub fn orders(&self) -> usize {
        self.state.count.load(Ordering::SeqCst)
    }
    pub fn challenges(&self) -> usize {
        self.state.challenges.load(Ordering::SeqCst)
    }
    pub fn challenge_failures(&self) -> usize {
        self.state.challenge_failures.load(Ordering::SeqCst)
    }
    pub fn order_hostnames(&self) -> Vec<String> {
        self.state.order_hostnames.lock().unwrap().clone()
    }
    pub fn requests(&self) -> usize {
        self.state.requests.load(Ordering::SeqCst)
    }
    pub fn fail_orders(&self, fail: bool) {
        self.state.fail_orders.store(fail, Ordering::SeqCst);
    }
    pub fn block_challenges(&self, block: bool) {
        self.state.block_challenges.store(block, Ordering::SeqCst);
    }
    pub fn set_host_blocked(&self, hostname: &str, blocked: bool) {
        let mut set = self.state.blocked_hosts.lock().unwrap();
        if blocked {
            set.insert(hostname.to_owned());
        } else {
            set.remove(hostname);
        }
    }
    pub fn set_cert_policy(&self, policy: CertPolicy) {
        *self.state.cert_policy.lock().unwrap() = policy;
    }
    pub fn set_host_cert_policy(&self, hostname: &str, policy: Option<CertPolicy>) {
        self.state
            .cert_policy_queues_by_host
            .lock()
            .unwrap()
            .remove(hostname);
        let mut map = self.state.cert_policies_by_host.lock().unwrap();
        match policy {
            Some(policy) => {
                map.insert(hostname.to_owned(), policy);
            }
            None => {
                map.remove(hostname);
            }
        }
    }
    /// Configure an ordered sequence of policies for `hostname`: each `/finalize/` pops the front
    /// entry until only the last policy remains (which then sticks for subsequent orders).
    pub fn set_host_cert_policy_sequence(&self, hostname: &str, policies: Vec<CertPolicy>) {
        let mut queues = self.state.cert_policy_queues_by_host.lock().unwrap();
        if policies.is_empty() {
            queues.remove(hostname);
        } else {
            queues.insert(hostname.to_owned(), policies.into());
        }
    }
    pub fn cert_downloads_for(&self, hostname: &str) -> usize {
        self.state
            .cert_downloads_by_host
            .lock()
            .unwrap()
            .get(hostname)
            .copied()
            .unwrap_or(0)
    }
    /// Pause the next `/finalize` request after receiving it, returning `(arrived_hostname_rx, release_tx)`.
    pub fn arm_finalize_barrier(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<String>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (arrived_tx, arrived_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *self.state.finalize_barrier.lock().unwrap() = Some((None, (arrived_tx, release_rx)));
        (arrived_rx, release_tx)
    }
    /// Pause the next `/finalize` request for `hostname`, returning `(arrived_hostname_rx, release_tx)`.
    pub fn arm_finalize_barrier_for(
        &self,
        hostname: &str,
    ) -> (
        tokio::sync::oneshot::Receiver<String>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (arrived_tx, arrived_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *self.state.finalize_barrier.lock().unwrap() =
            Some((Some(hostname.to_owned()), (arrived_tx, release_rx)));
        (arrived_rx, release_tx)
    }
    /// Pause the next `/challenge/` request for `hostname` BEFORE validating, while `rustls_acme`
    /// holds live `acme-tls/1` challenge data on its resolver.
    pub fn arm_challenge_barrier_for(
        &self,
        hostname: &str,
    ) -> (
        tokio::sync::oneshot::Receiver<String>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (arrived_tx, arrived_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *self.state.challenge_barrier.lock().unwrap() =
            Some((Some(hostname.to_owned()), (arrived_tx, release_rx)));
        (arrived_rx, release_tx)
    }
    /// Whether the first order stalls for 30 seconds (the default, for takeover tests).
    pub fn stall_first_order(&self, stall: bool) {
        self.state.stall_first_order.store(stall, Ordering::SeqCst);
    }
    /// Decoded `newAccount` request payloads, oldest first.
    pub fn account_payloads(&self) -> Vec<Value> {
        self.state.accounts.lock().unwrap().clone()
    }
    /// Sign a leaf certificate with this fixture's CA issuer (for seeding cache fixtures).
    pub fn sign_leaf(&self, key: &KeyPair, params: CertificateParams) -> String {
        let cert = params.signed_by(key, &self.state.ca.issuer).unwrap();
        format!("{}{}", cert.pem(), self.state.ca.pem)
    }
}
impl Drop for FakeCa {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn handle(
    state: Arc<State>,
    request: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    state.requests.fetch_add(1, Ordering::SeqCst);
    let path = request.uri().path().to_owned();
    let body = request.into_body().collect().await.unwrap().to_bytes();
    let jws: Value = if body.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&body).unwrap()
    };
    let payload: Value = jws
        .get("payload")
        .and_then(Value::as_str)
        .filter(|p| !p.is_empty())
        .map(|payload| serde_json::from_slice(&decode(payload)).unwrap())
        .unwrap_or_else(|| json!({}));
    let mut location = None;
    let response = if path == "/directory" {
        json!({"newNonce":format!("{}/nonce",state.base),"newAccount":format!("{}/account",state.base),"newOrder":format!("{}/orders",state.base)}).to_string()
    } else if path == "/nonce" {
        String::new()
    } else if path == "/account" {
        state.accounts.lock().unwrap().push(payload.clone());
        location = Some(format!("{}/account/1", state.base));
        json!({"status":"valid"}).to_string()
    } else if path == "/orders" {
        let id = state.count.fetch_add(1, Ordering::SeqCst) + 1;
        let hostname = payload["identifiers"][0]["value"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        state.order_hostnames.lock().unwrap().push(hostname.clone());
        state.orders.lock().unwrap().insert(
            id,
            Order {
                hostname,
                ..Order::default()
            },
        );
        if state.fail_orders.load(Ordering::SeqCst) {
            return Ok(Response::builder()
                .status(503)
                .header("replay-nonce", "local-nonce")
                .header("content-type", "application/problem+json")
                .body(Full::new(Bytes::from(
                    json!({"type":"urn:ietf:params:acme:error:serverInternal","detail":"controlled order failure","status":503}).to_string(),
                )))
                .unwrap());
        }
        // The first real newOrder remains pending until the old process is killed.
        // A finite fixture deadline bounds an abandoned remote request.
        if id == 1 && state.stall_first_order.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
        location = Some(format!("{}/order/{id}", state.base));
        order_json(&state, id)
    } else {
        let id: usize = path.rsplit('/').next().unwrap().parse().unwrap();
        if path.starts_with("/auth/") {
            let (authorized, invalid, hostname) = {
                let orders = state.orders.lock().unwrap();
                let order = orders.get(&id).unwrap();
                (order.authorized, order.invalid, order.hostname.clone())
            };
            let status = if invalid {
                "invalid"
            } else if authorized {
                "valid"
            } else {
                "pending"
            };
            json!({"status":status,"identifier":{"type":"dns","value":hostname},"challenges":[{"type":"tls-alpn-01","url":format!("{}/challenge/{id}",state.base),"token":format!("local-token-{id}"),"status":status}]}).to_string()
        } else if path.starts_with("/challenge/") {
            let hostname = state
                .orders
                .lock()
                .unwrap()
                .get(&id)
                .unwrap()
                .hostname
                .clone();
            let challenge_barrier = {
                let mut slot = state.challenge_barrier.lock().unwrap();
                match slot.as_ref() {
                    Some((None, _)) => slot.take().map(|(_, b)| b),
                    Some((Some(target), _)) if target == &hostname => slot.take().map(|(_, b)| b),
                    _ => None,
                }
            };
            if let Some((arrived_tx, release_rx)) = challenge_barrier {
                let _ = arrived_tx.send(hostname.clone());
                let _ = release_rx.await;
            }
            let blocked = state.block_challenges.load(Ordering::SeqCst)
                || state.blocked_hosts.lock().unwrap().contains(&hostname);
            let outcome = if blocked {
                Err(io::Error::other("controlled challenge validation blocked"))
            } else {
                observe_acme_challenge_for(state.target, &hostname).await
            };
            match outcome {
                Ok(()) => {
                    state.challenges.fetch_add(1, Ordering::SeqCst);
                    state
                        .orders
                        .lock()
                        .unwrap()
                        .get_mut(&id)
                        .unwrap()
                        .authorized = true;
                }
                Err(_) => {
                    state.challenge_failures.fetch_add(1, Ordering::SeqCst);
                    state.orders.lock().unwrap().get_mut(&id).unwrap().invalid = true;
                }
            }
            json!({}).to_string()
        } else if path.starts_with("/finalize/") {
            let hostname = state
                .orders
                .lock()
                .unwrap()
                .get(&id)
                .unwrap()
                .hostname
                .clone();
            let barrier = {
                let mut slot = state.finalize_barrier.lock().unwrap();
                match slot.as_ref() {
                    Some((None, _)) => slot.take().map(|(_, b)| b),
                    Some((Some(target), _)) if target == &hostname => slot.take().map(|(_, b)| b),
                    _ => None,
                }
            };
            if let Some((arrived_tx, release_rx)) = barrier {
                let _ = arrived_tx.send(hostname.clone());
                let _ = release_rx.await;
            }
            let policy = {
                let mut queues = state.cert_policy_queues_by_host.lock().unwrap();
                if let Some(queue) = queues.get_mut(&hostname) {
                    if queue.len() > 1 {
                        queue.pop_front()
                    } else {
                        queue.front().cloned()
                    }
                } else {
                    None
                }
            }
            .or_else(|| {
                state
                    .cert_policies_by_host
                    .lock()
                    .unwrap()
                    .get(&hostname)
                    .cloned()
            })
            .unwrap_or_else(|| state.cert_policy.lock().unwrap().clone());
            let csr = CertificateSigningRequestDer::from(decode(payload["csr"].as_str().unwrap()));
            let mut csr = CertificateSigningRequestParams::from_der(&csr).unwrap();
            let now = time::OffsetDateTime::now_utc();
            csr.params.not_before = now - time::Duration::minutes(1);
            csr.params.not_after = now + time::Duration::days(90);
            let issued_pem = match policy {
                CertPolicy::Normal => {
                    let certificate = csr.signed_by(&state.ca.issuer).unwrap();
                    format!("{}{}", certificate.pem(), state.ca.pem)
                }
                CertPolicy::ValidityOffset {
                    not_before_secs,
                    not_after_secs,
                } => {
                    csr.params.not_before = now + time::Duration::seconds(not_before_secs);
                    csr.params.not_after = now + time::Duration::seconds(not_after_secs);
                    let certificate = csr.signed_by(&state.ca.issuer).unwrap();
                    format!("{}{}", certificate.pem(), state.ca.pem)
                }
                CertPolicy::WrongKey => {
                    let wrong_key = KeyPair::generate().unwrap();
                    let certificate = csr.params.signed_by(&wrong_key, &state.ca.issuer).unwrap();
                    format!("{}{}", certificate.pem(), state.ca.pem)
                }
                CertPolicy::InjectedPrivateKey => {
                    // Place the injected private key AFTER the certificate chain so rustls-acme's
                    // parser passes it through and GatedEndpointAcmeCache::store_cert rejects it
                    // via `UnexpectedPrivateKeyCount(2)`.
                    let extra_key = KeyPair::generate().unwrap();
                    let certificate = csr.signed_by(&state.ca.issuer).unwrap();
                    format!(
                        "{}{}{}",
                        certificate.pem(),
                        state.ca.pem,
                        extra_key.serialize_pem(),
                    )
                }
                CertPolicy::ExtraSan(extra) => {
                    csr.params
                        .subject_alt_names
                        .push(rcgen::SanType::DnsName(extra.try_into().unwrap()));
                    let certificate = csr.signed_by(&state.ca.issuer).unwrap();
                    format!("{}{}", certificate.pem(), state.ca.pem)
                }
                CertPolicy::WildcardSan(wild) => {
                    csr.params.subject_alt_names =
                        vec![rcgen::SanType::DnsName(wild.try_into().unwrap())];
                    let certificate = csr.signed_by(&state.ca.issuer).unwrap();
                    format!("{}{}", certificate.pem(), state.ca.pem)
                }
                CertPolicy::CaLeaf => {
                    csr.params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
                    let certificate = csr.signed_by(&state.ca.issuer).unwrap();
                    format!("{}{}", certificate.pem(), state.ca.pem)
                }
                CertPolicy::ClientOnlyEku => {
                    csr.params.extended_key_usages =
                        vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
                    let certificate = csr.signed_by(&state.ca.issuer).unwrap();
                    format!("{}{}", certificate.pem(), state.ca.pem)
                }
                CertPolicy::UntrustedIssuer => {
                    let certificate = csr.signed_by(&state.untrusted_ca.issuer).unwrap();
                    format!("{}{}", certificate.pem(), state.untrusted_ca.pem)
                }
            };
            state
                .orders
                .lock()
                .unwrap()
                .get_mut(&id)
                .unwrap()
                .certificate = Some(issued_pem);
            order_json(&state, id)
        } else if path.starts_with("/certificate/") {
            let (hostname, pem) = {
                let orders = state.orders.lock().unwrap();
                let order = orders.get(&id).unwrap();
                (order.hostname.clone(), order.certificate.clone().unwrap())
            };
            *state
                .cert_downloads_by_host
                .lock()
                .unwrap()
                .entry(hostname)
                .or_insert(0) += 1;
            pem
        } else {
            order_json(&state, id)
        }
    };
    let mut builder = Response::builder()
        .header("replay-nonce", "local-nonce")
        .header("content-type", "application/json");
    if let Some(location) = location {
        builder = builder.status(201).header("location", location);
    }
    Ok(builder.body(Full::new(Bytes::from(response))).unwrap())
}
fn order_json(state: &State, id: usize) -> String {
    let orders = state.orders.lock().unwrap();
    let order = orders.get(&id).unwrap();
    let status = if order.invalid {
        "invalid"
    } else if order.certificate.is_some() {
        "valid"
    } else if order.authorized {
        "ready"
    } else {
        "pending"
    };
    json!({"status":status,"authorizations":[format!("{}/auth/{id}",state.base)],"finalize":format!("{}/finalize/{id}",state.base),"certificate":format!("{}/certificate/{id}",state.base)}).to_string()
}
fn decode(value: &str) -> Vec<u8> {
    let mut accumulator = 0u32;
    let mut bits = 0;
    let mut result = Vec::new();
    for byte in value.bytes() {
        let n = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            b'=' => break,
            _ => panic!("invalid fixture base64"),
        };
        accumulator = (accumulator << 6) | u32::from(n);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            result.push((accumulator >> bits) as u8);
        }
    }
    result
}

#[derive(Debug)]
struct ChallengeVerifier;
impl rustls::client::danger::ServerCertVerifier for ChallengeVerifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let (_, parsed) = x509_parser::parse_x509_certificate(leaf.as_ref())
            .map_err(|_| rustls::Error::General("invalid challenge".to_owned()))?;
        let challenge = parsed.extensions().iter().any(|extension| {
            extension.oid.to_id_string() == "1.3.6.1.5.5.7.1.31"
                && extension.critical
                && extension.value.len() == 34
        });
        if !challenge {
            return Err(rustls::Error::General(
                "ordinary snapshot cannot answer a challenge".to_owned(),
            ));
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            certificate,
            signature,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        {
            let (_, parsed) =
                x509_parser::parse_x509_certificate(certificate.as_ref()).map_err(|_| {
                    rustls::Error::General("invalid fixture challenge certificate".to_owned())
                })?;
            rustls::crypto::verify_tls13_signature_with_raw_key(
                message,
                &rustls::pki_types::SubjectPublicKeyInfoDer::from(parsed.public_key().raw),
                signature,
                &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
            )
        }
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
pub async fn observe_acme_challenge(target: SocketAddr) -> io::Result<()> {
    observe_acme_challenge_for(target, "edge.example.test").await
}
/// Complete a TLS-ALPN-01 handshake with `target` for `hostname`.
pub async fn observe_acme_challenge_for(target: SocketAddr, hostname: &str) -> io::Result<()> {
    let mut config =
        rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ChallengeVerifier))
            .with_no_client_auth();
    config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    let tls = TlsConnector::from(Arc::new(config));
    let stream = TcpStream::connect(target).await?;
    tokio::time::timeout(
        Duration::from_secs(2),
        tls.connect(ServerName::try_from(hostname.to_owned()).unwrap(), stream),
    )
    .await
    .map_err(io::Error::other)??;
    Ok(())
}
