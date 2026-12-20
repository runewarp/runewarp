mod common;

use common::generate_endpoint_identity;
use futures_util::future::BoxFuture;
#[path = "common/relay_config.rs"]
mod relay_config;
use relay_config::load_relay_config;
use runewarp::relay_certificate::{
    CertificateValidation, ChallengeRouteObserver, ChallengeRouteRequest, ConsumedChallengeRoute,
    RelayAcmeOptions, RelayCertificateSnapshot, TcpChallengeRoute,
};
use runewarp::{PreparedEndpoint, PreparedRelay, load_endpoint_config};
use std::fs;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio::time::timeout;
mod certificate_support;

struct Route(Mutex<Option<std::net::SocketAddr>>);
impl ChallengeRouteObserver for Route {
    fn observe<'a>(
        &'a self,
        request: ChallengeRouteRequest,
    ) -> BoxFuture<'a, std::io::Result<ConsumedChallengeRoute>> {
        let target = *self.0.lock().unwrap();
        Box::pin(async move {
            let target = target.ok_or_else(|| std::io::Error::other("route not consumed"))?;
            TcpChallengeRoute::at(target, "ingress-v1")?
                .observe(request)
                .await
        })
    }
}

struct Clock(std::sync::atomic::AtomicU64);
impl runewarp::relay_certificate::CertificateClock for Clock {
    fn now(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH
            + Duration::from_secs(self.0.load(std::sync::atomic::Ordering::SeqCst))
    }
}
struct SlowRead {
    started: std::sync::atomic::AtomicBool,
    used: std::sync::atomic::AtomicBool,
}
impl runewarp::relay_certificate::CertificateStoreIo for SlowRead {
    fn read_file(&self, path: &std::path::Path, limit: u64) -> std::io::Result<Vec<u8>> {
        if !self.used.swap(true, std::sync::atomic::Ordering::SeqCst) {
            self.started
                .store(true, std::sync::atomic::Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(600));
            return Err(std::io::Error::other("controlled slow cache read failure"));
        }
        runewarp::relay_certificate::LocalCertificateStoreIo.read_file(path, limit)
    }
    fn sync_file(
        &self,
        file: &std::fs::File,
        _: runewarp::relay_certificate::StoreOperation,
    ) -> std::io::Result<()> {
        file.sync_all()
    }
    fn rename(
        &self,
        from: &std::path::Path,
        to: &std::path::Path,
        _: runewarp::relay_certificate::StoreOperation,
    ) -> std::io::Result<()> {
        fs::rename(from, to)
    }
    fn sync_directory(
        &self,
        path: &std::path::Path,
        _: runewarp::relay_certificate::StoreOperation,
    ) -> std::io::Result<()> {
        std::fs::File::open(path)?.sync_all()
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn passive_tunnel_handshakes_survive_failed_activation_without_rebinding() {
    runtime_case(false).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn certificate_clock_safety_deadline_stops_new_admissions_and_cannot_resume() {
    runtime_case(true).await;
}
async fn runtime_case(expire: bool) {
    let clock = Arc::new(Clock(std::sync::atomic::AtomicU64::new(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )));
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let (pem, roots) =
        certificate_support::material("edge.example.test", 1_789_900_000, 1_990_100_000);
    let policy = CertificateValidation::new(
        "edge.example.test".try_into().unwrap(),
        Arc::new(roots),
        Duration::from_secs(3600),
        Duration::from_secs(60),
    )
    .unwrap()
    .with_clock(clock.clone());
    let snapshot = RelayCertificateSnapshot::validate(&pem, &policy, SystemTime::now()).unwrap();
    let text = std::str::from_utf8(&pem).unwrap();
    fs::write(
        path.join("relay-ca.pem"),
        &text[text.find("-----BEGIN CERTIFICATE-----").unwrap()..],
    )
    .unwrap();
    let identity = generate_endpoint_identity().unwrap();
    fs::write(path.join("endpoint.key"), identity.private_key_pem).unwrap();
    fs::create_dir(path.join("acme")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path.join("acme"), fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::write(
        path.join("relay.toml"),
        format!(
            r#"
hostname = "edge.example.test"
readiness-listeners = ["127.0.0.1:0"]

[acme]
email = "admin@example.test"
state-dir = "acme"

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["{}"]
"#,
            identity.endpoint_identity
        ),
    )
    .unwrap();
    fs::write(
        path.join("config.toml"),
        r#"
relays = ["edge.example.test"]
ca-file = "relay-ca.pem"
identity-key = "endpoint.key"

[[service]]
name = "svc-1"
visitor-hostnames = ["*"]
backend = "tcp://127.0.0.1:1"
"#,
    )
    .unwrap();
    let route = Arc::new(Route(Mutex::new(None)));
    let ca_tls = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
    );
    let mut options = RelayAcmeOptions::new(
        policy,
        "https://localhost:1/directory",
        ca_tls,
        route.clone(),
    )
    .unwrap();
    let slow = Arc::new(SlowRead {
        started: std::sync::atomic::AtomicBool::new(false),
        used: std::sync::atomic::AtomicBool::new(false),
    });
    options.storage_io = slow.clone();
    options.recovery_timeout = Duration::from_secs(2);
    options.retry_interval = Duration::from_millis(20);
    let relay = PreparedRelay::bind_listeners_with_acme(
        &load_relay_config(&path.join("relay.toml")).unwrap(),
        vec!["127.0.0.1:0".parse().unwrap()],
        vec!["127.0.0.1:0".parse().unwrap()],
        options,
        runewarp::RelayRuntimeGeneration::generate(),
    )
    .await
    .unwrap();
    let controller = relay.certificate_controller().unwrap();
    assert!(
        tokio::net::TcpStream::connect(relay.readiness_addr().unwrap())
            .await
            .is_err(),
        "first boot without a certificate cannot be traffic ready"
    );
    controller.install_snapshot(snapshot.clone()).unwrap();
    let public = relay.visitor_addr().unwrap();
    let tunnel = relay.tunnel_addr().unwrap();
    let settings = load_endpoint_config(&path.join("config.toml")).unwrap();
    let relay = tokio::spawn(relay.run());
    for _ in 0..3 {
        let endpoint = timeout(
            Duration::from_secs(2),
            PreparedEndpoint::connect_to(&settings, "127.0.0.1:0".parse().unwrap(), tunnel),
        )
        .await
        .unwrap()
        .unwrap();
        drop(endpoint);
    }
    assert!(
        !path.join("acme/owner.lock").exists(),
        "passive startup performs no owner-store writes"
    );
    assert!(!controller.status().owns_acme);
    assert!(
        controller
            .export_snapshot(Duration::from_secs(7200))
            .is_err()
    );
    assert!(
        controller.status().serving,
        "failed pre-drain export leaves the old serving certificate usable"
    );
    if expire {
        clock
            .0
            .store(1_990_099_970, std::sync::atomic::Ordering::SeqCst);
        assert!(
            timeout(
                Duration::from_secs(2),
                PreparedEndpoint::connect_to(&settings, "127.0.0.1:0".parse().unwrap(), tunnel)
            )
            .await
            .unwrap()
            .is_err()
        );
    } else {
        // A symlinked lock could redirect writes, so it is refused.
        #[cfg(unix)]
        std::os::unix::fs::symlink(path.join("relay.toml"), path.join("acme/owner.lock")).unwrap();
        controller.request_ownership();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !controller.status().owns_acme,
            "an unusable lock cannot grant ownership"
        );
        #[cfg(unix)]
        fs::remove_file(path.join("acme/owner.lock")).unwrap();
        fs::write(path.join("acme/committed"), b"blocked storage").unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            controller.status().serving,
            "storage failure retains the snapshot"
        );
        fs::remove_file(path.join("acme/committed")).unwrap();
        timeout(Duration::from_secs(1), async {
            while !slow.started.load(std::sync::atomic::Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        for _ in 0..8 {
            let endpoint = timeout(
                Duration::from_secs(2),
                PreparedEndpoint::connect_to(&settings, "127.0.0.1:0".parse().unwrap(), tunnel),
            )
            .await
            .unwrap()
            .unwrap();
            drop(endpoint);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            !controller.status().driving_acme,
            "an unconsumed route cannot start ACME"
        );
        *route.0.lock().unwrap() = Some(public);
        let endpoint = timeout(
            Duration::from_secs(2),
            PreparedEndpoint::connect_to(&settings, "127.0.0.1:0".parse().unwrap(), tunnel),
        )
        .await
        .unwrap()
        .unwrap();
        drop(endpoint);
        assert!(controller.status().serving);
    }
    assert!(
        timeout(Duration::from_secs(3), relay)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    assert!(controller.status().maintenance);
    assert!(
        tokio::net::TcpStream::connect(public).await.is_err(),
        "maintenance stops new ingress"
    );
    assert!(!controller.status().serving);
    controller.request_ownership();
    assert!(controller.install_snapshot(snapshot).is_err());
    assert!(controller.status().maintenance, "maintenance is terminal");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_acme_route_observer_proves_ownership_over_ipv6()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path();
    let (_, roots) =
        certificate_support::material("edge.example.test", 1_789_900_000, 1_990_100_000);
    let policy = CertificateValidation::new(
        "edge.example.test".try_into().expect("literal hostname"),
        Arc::new(roots),
        Duration::from_secs(3600),
        Duration::from_secs(60),
    )?;
    let identity = generate_endpoint_identity()?;
    fs::create_dir(path.join("acme"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path.join("acme"), fs::Permissions::from_mode(0o700))?;
    }
    fs::write(
        path.join("relay.toml"),
        format!(
            r#"
hostname = "edge.example.test"

[acme]
email = "admin@example.test"
state-dir = "acme"

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["{}"]
"#,
            identity.endpoint_identity
        ),
    )?;

    let route = Arc::new(Route(Mutex::new(None)));
    let ca_tls = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
    );
    let mut options = RelayAcmeOptions::new(
        policy,
        "https://localhost:1/directory",
        ca_tls,
        route.clone(),
    )?;
    options.request_ownership_on_start = false;
    options.retry_interval = Duration::from_millis(20);

    let relay = PreparedRelay::bind_listeners_with_acme(
        &load_relay_config(&path.join("relay.toml"))?,
        vec!["[::1]:0".parse()?],
        vec!["[::1]:0".parse()?],
        options,
        runewarp::RelayRuntimeGeneration::generate(),
    )
    .await?;
    let visitor_addr = relay.visitor_addr()?;
    assert!(visitor_addr.is_ipv6(), "expected IPv6 visitor listener");
    let controller = relay.certificate_controller().expect("ACME controller");
    let relay_task = tokio::spawn(relay.run());

    *route.0.lock().unwrap() = Some(visitor_addr);
    controller.request_ownership();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let status = controller.status();
        if status.owns_acme
            && status.driving_acme
            && status.route_version.as_deref() == Some("ingress-v1")
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for IPv6 ACME route proof; status={status:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    relay_task.abort();
    Ok(())
}
