
// ---- #552: hostname revocation with the API Service as the shared Tunnel's heavy user ----

/// A TLS backend that answers `ping` with 4 bytes of `pong` and then, for `bulk`, endless bytes.
async fn research552_backend(
    certificate: &CertificateDer<'static>,
    key: &[u8],
    bulk: bool,
) -> SocketAddr {
    let listener = TcpListener::bind(localhost(0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(
        RustlsServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], private_key_from_der(key))
            .unwrap(),
    ));
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                let mut request = [0_u8; 4];
                while tls.read_exact(&mut request).await.is_ok() {
                    if tls.write_all(b"pong").await.is_err() || tls.flush().await.is_err() {
                        return;
                    }
                    while bulk && tls.write_all(&[7; 16384]).await.is_ok() {}
                }
            });
        }
    });
    address
}

/// One open TLS session pinged repeatedly: milliseconds per answer, `None` when it took over 1 s.
async fn research552_ping<S: AsyncRead + AsyncWrite + Unpin>(session: &mut S) -> Option<f64> {
    let begun = std::time::Instant::now();
    let answered = timeout(Duration::from_secs(1), async {
        session.write_all(b"ping").await.unwrap();
        session.flush().await.unwrap();
        let mut answer = [0; 4];
        session.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"pong");
    })
    .await;
    answered.ok().map(|()| begun.elapsed().as_secs_f64() * 1e3)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn research552_tcp_revocation() {
    for (trial, stalled) in [(0, false), (1, false), (2, false), (0, true), (1, true), (2, true)] {
        let mut harness = ManagedRelayHarness::start().await;
        let app = research552_backend(&harness.app_backend_cert, &harness.app_backend_key, false).await;
        let api = research552_backend(&harness.api_backend_cert, &harness.api_backend_key, true).await;
        let identity = harness.trusted_endpoint.endpoint_identity.to_string();
        let policy = |hosts: &str| {
            format!(r#"{{"tunnels":[{{"id":"t1","visitor_hostnames":[{hosts}],"allow_hosts":["{identity}"],"http_redirect":true}}]}}"#)
        };
        harness.push_authorization("both", &policy(&format!(r#""{APP_HOSTNAME}","{API_HOSTNAME}""#)));
        wait_for_applied(&mut harness.event_rx, "both").await;
        wait_for_readiness_open(harness.readiness_addr).await;
        harness.spawn_dual_hostname_endpoint("endpoint-one", app, api).await.unwrap();
        sleep(Duration::from_millis(50)).await;

        let (mut app_session, _) =
            connect_recorded_tls(harness.visitor_addr, &harness.app_backend_cert, APP_HOSTNAME)
                .await
                .unwrap();
        let quiet = research552_ping(&mut app_session).await;
        // API Visitors download endlessly. Stalled ones never read past the first answer.
        let mut ended = Vec::new();
        let count: usize = std::env::var("RW552_STALLED").map_or(6, |count| count.parse().unwrap());
        for _ in 0..if stalled { count } else { 1 } {
            let (mut session, _) =
                connect_recorded_tls(harness.visitor_addr, &harness.api_backend_cert, API_HOSTNAME)
                    .await
                    .unwrap();
            session.write_all(b"ping").await.unwrap();
            session.read_exact(&mut [0; 4]).await.unwrap();
            let (resume, resumed) = oneshot::channel::<()>();
            ended.push((
                resume,
                tokio::spawn(async move {
                    if stalled {
                        let _ = resumed.await;
                    }
                    let mut buffer = vec![0; 65536];
                    while let Ok(1..) = session.read(&mut buffer).await {}
                    std::time::Instant::now()
                }),
            ));
        }
        sleep(Duration::from_millis(1000)).await;
        // A ping that times out may still be answered later, so a blocked session is replaced.
        let loaded = research552_ping(&mut app_session).await;

        assert!(ended.iter().all(|(_, task)| !task.is_finished()), "API Visitors outlive the load");
        let committed = std::time::Instant::now();
        harness.push_authorization("app-only", &policy(&format!(r#""{APP_HOSTNAME}""#)));
        wait_for_applied(&mut harness.event_rx, "app-only").await;
        let applied = committed.elapsed();
        let recovered = if loaded.is_some() {
            research552_ping(&mut app_session).await
        } else {
            timeout(Duration::from_secs(5), app_session.read_exact(&mut [0; 4])).await.ok().map(|read| {
                read.unwrap();
                committed.elapsed().as_secs_f64() * 1e3
            })
        };
        let again = research552_ping(&mut app_session).await;
        let mut closed_us: Vec<u128> = Vec::new();
        for (resume, task) in ended {
            let _ = resume.send(());
            let at = timeout(Duration::from_secs(5), task).await.expect("revoked Visitor closes").unwrap();
            closed_us.push(at.duration_since(committed).as_micros());
        }
        wait_for_unrecognized_name(harness.visitor_addr, API_HOSTNAME).await.unwrap();
        let fresh = visitor_ping_once(&harness).await;
        println!(
            "\nTCP-REVOKE trial={trial} api={} unaffected_quiet_ms={quiet:?} unaffected_loaded_ms={loaded:?} applied_us={} unaffected_after_ms={recovered:?} then_ms={again:?} affected_closed_by_us={:?} fresh_unaffected={fresh}",
            if stalled { "stalled" } else { "busy" }, applied.as_micros(), closed_us.iter().max()
        );
        harness.shutdown().await;
    }
}

async fn visitor_ping_once(harness: &ManagedRelayHarness) -> bool {
    let Ok((mut session, _)) =
        connect_recorded_tls(harness.visitor_addr, &harness.app_backend_cert, APP_HOSTNAME).await
    else {
        return false;
    };
    research552_ping(&mut session).await.is_some()
}
