//! Real role-runtime Visitor capacity regressions, isolated from process-global test counters.
use crate::capacity_benchmark::{GUARD_RESETS, address, client_hello, connect_visitor, setup};
use std::error::Error;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type TestResult = Result<(), Box<dyn Error>>;

/// Run `scenario` in a child test process so process-global counters see only its Visitors.
fn isolated<F, Fut>(name: &str, scenario: F) -> TestResult
where
    F: FnOnce(SocketAddr) -> Fut,
    Fut: Future<Output = TestResult>,
{
    const CHILD: &str = "RUNEWARP_CAPACITY_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                &format!("runtime_capacity_tests::{name}"),
                "--nocapture",
            ])
            .env(CHILD, "1")
            .status()?;
        assert!(status.success(), "isolated capacity runtime regression");
        return Ok(());
    }
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?
        .block_on(with_runtimes(scenario))
}

#[test]
fn configured_budget_waits_for_credit_through_real_runtimes() -> TestResult {
    isolated(
        "configured_budget_waits_for_credit_through_real_runtimes",
        |public| async move {
            let mut sockets = fill(public).await?;
            let pending = connect_visitor(public, client_hello()?, 256);
            tokio::pin!(pending);
            assert!(
                tokio::time::timeout(Duration::from_millis(100), &mut pending)
                    .await
                    .is_err(),
                "257th Visitor must wait at configured capacity"
            );
            // Keep all admitted Visitors held through the Relay's real five-second open deadline.
            // This checks admission, continued forwarding and the actual guard counter.
            let elapsed = Instant::now();
            let excess = tokio::time::timeout(Duration::from_secs(6), pending).await?;
            assert!(excess.is_err(), "excess Visitor reaches the open deadline");
            assert!(elapsed.elapsed() >= Duration::from_secs(4));
            assert_eq!(GUARD_RESETS.load(Ordering::Relaxed), 0);
            let mut first = sockets.pop().expect("256 byte-validated Visitors");
            first.write_all(b"still working").await?;
            let mut bytes = [0; 13];
            first.read_exact(&mut bytes).await?;
            assert_eq!(&bytes, b"still working");
            assert_eq!(GUARD_RESETS.load(Ordering::Relaxed), 0);
            Ok(())
        },
    )
}

#[test]
fn one_completion_at_the_configured_budget_admits_the_next_visitor() -> TestResult {
    isolated(
        "one_completion_at_the_configured_budget_admits_the_next_visitor",
        |public| async move {
            let mut sockets = fill(public).await?;
            let pending = connect_visitor(public, client_hello()?, 256);
            tokio::pin!(pending);
            assert!(
                tokio::time::timeout(Duration::from_millis(100), &mut pending)
                    .await
                    .is_err(),
                "257th Visitor must wait at configured capacity"
            );
            // Complete one Visitor cleanly: our FIN ends the backend echo, which FINs back.
            let mut done = sockets.pop().expect("256 byte-validated Visitors");
            done.shutdown().await?;
            let mut tail = Vec::new();
            done.read_to_end(&mut tail).await?;
            assert!(tail.is_empty());
            drop(done);
            let completed = Instant::now();
            // Well inside the Relay's five-second open deadline.
            tokio::time::timeout(Duration::from_secs(2), pending).await??;
            assert!(completed.elapsed() < Duration::from_secs(2));
            assert_eq!(GUARD_RESETS.load(Ordering::Relaxed), 0);
            Ok(())
        },
    )
}

/// Admit 256 Visitors, the configured budget, and keep them open.
async fn fill(public: SocketAddr) -> Result<Vec<TcpStream>, Box<dyn Error>> {
    let mut sockets = Vec::new();
    // The first successful full echo is readiness, not a guessed sleep or an attempted socket.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(Ok((socket, _, _))) = tokio::time::timeout(
            Duration::from_millis(500),
            connect_visitor(public, client_hello()?, 0),
        )
        .await
        {
            sockets.push(socket);
            break;
        }
        if Instant::now() > deadline {
            return Err("runtime readiness deadline".into());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for index in 1..256 {
        sockets.push(
            tokio::time::timeout(
                Duration::from_secs(5),
                connect_visitor(public, client_hello()?, index),
            )
            .await??
            .0,
        );
    }
    Ok(sockets)
}

/// Run `scenario` against a real Relay and an Endpoint with `max-visitor-streams = 256` and an
/// echo backend, then shut both down.
async fn with_runtimes<F, Fut>(scenario: F) -> TestResult
where
    F: FnOnce(SocketAddr) -> Fut,
    Fut: Future<Output = TestResult>,
{
    assert_eq!(
        GUARD_RESETS.load(Ordering::Relaxed),
        0,
        "child runs only this regression"
    );
    let directory = tempfile::tempdir()?;
    setup(directory.path())?;
    let listener = TcpListener::bind("[::1]:0").await?;
    let backend_address = listener.local_addr()?;
    let backend = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (mut socket, _) = accepted.expect("backend accept");
                    tasks.spawn(async move {
                        let (mut read, mut write) = socket.split();
                        let _ = tokio::io::copy(&mut read, &mut write).await;
                    });
                }
                _ = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
    });
    let tunnel_bind = tokio::net::lookup_host(("localhost", 0))
        .await?
        .next()
        .ok_or("localhost has no address")?;
    let mut relay_settings = crate::load_relay_config(&directory.path().join("relay.toml"))?;
    relay_settings.transport_key_file = directory.path().join("relay-transport.key");
    let relay = crate::RelayRuntime::prepare(
        &relay_settings,
        address(0),
        tunnel_bind,
        crate::RelayRuntimeGeneration::generate(),
    )
    .await?;
    let public = relay.visitor_addr()?;
    let port = relay.tunnel_addr()?.port();
    let shutdown = relay.shutdown();
    let relay = tokio::spawn(relay.run());
    let config_path = directory.path().join("config.toml");
    std::fs::write(
        &config_path,
        format!(
            "relays = [\"localhost:{port}\"]\nmax-visitor-streams = 256\nca-file = \"cert/relay.crt\"\nidentity-key = \"identity.key\"\n\n[[service]]\nname = \"default\"\nvisitor-hostnames = [\"*\"]\nbackend = \"tcp://{backend_address}\"\n"
        ),
    )?;
    let settings = crate::load_endpoint_config(&config_path)?;
    let runtime = crate::EndpointRuntime::prepare(&settings, tunnel_bind).await?;
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let endpoint = runtime.run(async {
        let _ = stopped.await;
        Ok(crate::ShutdownMode::Fast)
    });
    tokio::pin!(endpoint);
    let work = scenario(public);
    tokio::pin!(work);
    let (work, endpoint_finished) = tokio::select! {
        result = &mut work => (result, false),
        result = &mut endpoint => (Err(format!("Endpoint exited early: {result:?}").into()), true),
    };
    let _ = stop.send(());
    shutdown.begin_fast();
    if !endpoint_finished {
        tokio::time::timeout(Duration::from_secs(5), endpoint).await??;
    }
    tokio::time::timeout(Duration::from_secs(5), relay).await???;
    backend.abort();
    let _ = backend.await;
    work
}
