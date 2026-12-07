//! WebTransport lifecycle alongside ordinary signaling and Visitor streams.

use super::*;

#[tokio::test]
async fn session_opens_only_after_the_gate_and_establishment_waits_for_connect() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let mut relay = raw_relay(relay_connection).await;
    let endpoint = tokio::spawn(async move {
        EndpointTunnel::establish_with_timing(
            endpoint_connection,
            &relay_hostname(),
            no_credit(),
            fast_timing(),
        )
        .await
    });
    let (request, mut events) = accept_raw_request(&mut relay).await;
    assert_eq!(request.method(), Method::GET);
    assert_eq!(events.id().into_inner(), 0);
    respond_events(&mut events, b": keepalive\n\n").await;
    assert!(
        timeout(Duration::from_millis(50), relay.accept())
            .await
            .is_err()
    );
    assert!(!endpoint.is_finished(), "comments do not pass the gate");

    events
        .send_data(TunnelEventState::current(RelayRuntimeGeneration::generate()).encode_sse())
        .await
        .expect("valid state");
    let (request, mut session) = accept_raw_request(&mut relay).await;
    assert_eq!(request.method(), Method::CONNECT);
    assert_eq!(request.uri().path(), "/v1/tunnel/session");
    assert_eq!(
        request.uri().authority().expect("authority").host(),
        RELAY_NAME
    );
    assert_eq!(
        request.extensions().get::<h3::ext::Protocol>(),
        Some(&h3::ext::Protocol::WEB_TRANSPORT)
    );
    assert_eq!(
        session.id().into_inner(),
        4,
        "session uses the full CONNECT ID"
    );
    assert!(
        !endpoint.is_finished(),
        "CONNECT response is part of establishment"
    );
    session
        .send_response(
            Response::builder()
                .status(StatusCode::OK)
                .body(())
                .expect("response"),
        )
        .await
        .expect("accept session");
    let endpoint = timeout(STEP, endpoint)
        .await
        .expect("established")
        .expect("task")
        .expect("session established");
    drop(endpoint);
}

async fn session_request(sender: &mut RawSendRequest, path: &str) -> RawClientStream {
    let mut request = Request::builder()
        .method(Method::CONNECT)
        .uri(format!("https://{RELAY_NAME}{path}"))
        .body(())
        .expect("session request");
    request
        .extensions_mut()
        .insert(h3::ext::Protocol::WEB_TRANSPORT);
    sender.send_request(request).await.expect("CONNECT opens")
}

#[tokio::test]
async fn relay_accepts_session_four_rejects_duplicate_and_wrong_path_and_keeps_serving() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let relay = RelayTunnel::establish_with_timing(
        relay_connection,
        relay_hostname(),
        RelayRuntimeGeneration::generate(),
        fast_timing(),
    )
    .await
    .expect("Relay");
    let (mut sender, driver) = raw_endpoint(endpoint_connection).await;
    let (_, mut events) = raw_request(
        &mut sender,
        Method::GET,
        &format!("https://{RELAY_NAME}{TUNNEL_EVENTS_PATH}"),
    )
    .await;
    assert!(read_event_block(&mut events).await.is_some());
    let mut session = session_request(&mut sender, "/v1/tunnel/session").await;
    assert_eq!(session.id().into_inner(), 4);
    assert_eq!(
        session
            .recv_response()
            .await
            .expect("session response")
            .status(),
        StatusCode::OK
    );
    for (path, status) in [
        ("/v1/tunnel/session", StatusCode::TOO_MANY_REQUESTS),
        ("/wrong", StatusCode::NOT_FOUND),
    ] {
        let mut rejected = session_request(&mut sender, path).await;
        assert_eq!(
            rejected.recv_response().await.expect("rejection").status(),
            status
        );
        assert!(
            rejected
                .recv_data()
                .await
                .expect("bodyless response")
                .is_none()
        );
        let (response, _) = raw_request(
            &mut sender,
            Method::GET,
            &format!("https://{RELAY_NAME}/unknown"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
    relay.close(b"test complete");
    driver.abort();
}

// Draft07 CLOSE_WEBTRANSPORT_SESSION, a four-byte application code and an empty reason.
const CLOSE_CAPSULE: &[u8] = &[0x68, 0x43, 0x04, 0, 0, 0, 0];

#[tokio::test]
async fn endpoint_session_close_capsule_closes_tunnel_even_if_fin_is_withheld() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let _relay = RelayTunnel::establish_with_timing(
        relay_connection,
        relay_hostname(),
        RelayRuntimeGeneration::generate(),
        fast_timing(),
    )
    .await
    .expect("Relay");
    let (mut sender, driver) = raw_endpoint(endpoint_connection.clone()).await;
    let mut session = session_request(&mut sender, "/v1/tunnel/session").await;
    assert_eq!(
        session.recv_response().await.expect("accepted").status(),
        StatusCode::OK
    );
    session
        .send_data(Bytes::from_static(CLOSE_CAPSULE))
        .await
        .expect("close capsule");
    let error = timeout(STEP, endpoint_connection.closed())
        .await
        .expect("Relay observes session close");
    assert_eq!(
        application_close_code(&error),
        Some(Code::H3_NO_ERROR.value())
    );
    driver.abort();
}

#[tokio::test]
async fn relay_session_close_capsule_closes_tunnel_even_if_fin_is_withheld() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let mut relay = raw_relay(relay_connection.clone()).await;
    let endpoint = tokio::spawn(async move {
        EndpointTunnel::establish_with_timing(
            endpoint_connection,
            &relay_hostname(),
            no_credit(),
            fast_timing(),
        )
        .await
    });
    let (_, mut events) = accept_raw_request(&mut relay).await;
    respond_events(
        &mut events,
        &TunnelEventState::current(RelayRuntimeGeneration::generate()).encode_sse(),
    )
    .await;
    let mut session = accept_raw_session(&mut relay).await;
    let _endpoint = timeout(STEP, endpoint)
        .await
        .expect("established")
        .expect("task")
        .expect("Endpoint");
    session
        .send_data(Bytes::from_static(CLOSE_CAPSULE))
        .await
        .expect("close capsule");
    let error = timeout(STEP, relay_connection.closed())
        .await
        .expect("Endpoint observes session close");
    assert_eq!(
        application_close_code(&error),
        Some(Code::H3_NO_ERROR.value())
    );
}

#[tokio::test]
async fn stalled_classifiers_are_evicted_at_the_signaling_deadline_and_connection_keeps_serving() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let _relay = RelayTunnel::establish_with_timing(
        relay_connection,
        relay_hostname(),
        RelayRuntimeGeneration::generate(),
        fast_timing(),
    )
    .await
    .expect("Relay");
    let (mut sender, driver) = raw_endpoint(endpoint_connection.clone()).await;
    // One byte of a two-byte frame type is enough to leave a classifier waiting.
    let (mut send, mut recv) = endpoint_connection.open_bi().await.expect("raw stream");
    send.write_all(&[0x40]).await.expect("incomplete prefix");
    assert!(
        timeout(STEP, send.stopped())
            .await
            .expect("prefix deadline")
            .expect("stop")
            .is_some()
    );
    assert!(
        timeout(STEP, recv.read_chunk(1, false))
            .await
            .expect("receive reset")
            .is_err()
    );
    let (response, _) = raw_request(
        &mut sender,
        Method::GET,
        &format!("https://{RELAY_NAME}/unknown"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    driver.abort();
}

#[tokio::test]
async fn a_request_below_goaway_can_finish_headers_after_a_classifier_gap() {
    use h3::proto::varint::VarInt;
    use h3::qpack::{HeaderField, encode_stateless};
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let relay = Arc::new(
        RelayTunnel::establish_with_timing(
            relay_connection,
            relay_hostname(),
            RelayRuntimeGeneration::generate(),
            fast_timing(),
        )
        .await
        .expect("Relay"),
    );
    let (mut sender, driver) = raw_endpoint(endpoint_connection.clone()).await;
    let (response, _) = raw_request(
        &mut sender,
        Method::GET,
        &format!("https://{RELAY_NAME}/unknown"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let (mut stalled, _stalled_recv) = endpoint_connection.open_bi().await.expect("stream four");
    stalled
        .write_all(&[0x40])
        .await
        .expect("incomplete classifier");
    let (mut second_stalled, _second_recv) =
        endpoint_connection.open_bi().await.expect("stream eight");
    second_stalled
        .write_all(&[0x40])
        .await
        .expect("second incomplete classifier");
    let (mut send, mut recv) = endpoint_connection.open_bi().await.expect("request twelve");
    assert_eq!(send.id().index(), 3);
    let mut block = Vec::new();
    encode_stateless(
        &mut block,
        [
            HeaderField::new(":method", "GET"),
            HeaderField::new(":scheme", "https"),
            HeaderField::new(":authority", RELAY_NAME),
            HeaderField::new(":path", "/unknown"),
        ],
    )
    .expect("QPACK");
    let mut prefix = vec![1];
    VarInt::from_u32(u32::try_from(block.len()).expect("short headers")).encode(&mut prefix);
    prefix.extend_from_slice(&block[..block.len() - 1]);
    send.write_all(&prefix)
        .await
        .expect("HEADERS except final byte");
    // A later completed request proves intake progressed beyond stream twelve.
    let (response, _) = raw_request(
        &mut sender,
        Method::GET,
        &format!("https://{RELAY_NAME}/unknown"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let shutdown = tokio::spawn({
        let relay = relay.clone();
        async move { relay.shutdown(STEP).await }
    });
    // Eviction observes shutdown without depending on a timer or task scheduling.
    timeout(STEP, stalled.stopped())
        .await
        .expect("shutdown eviction")
        .expect("stopped");
    send.write_all(&block[block.len() - 1..])
        .await
        .expect("finish HEADERS");
    send.finish().expect("request FIN");
    assert_eq!(
        timeout(STEP, read_varint(&mut recv))
            .await
            .expect("accepted request gets response HEADERS"),
        1
    );
    shutdown.await.expect("shutdown");
    driver.abort();
}

type ClientSession =
    h3_webtransport::client::WebTransportSession<h3_quinn::BidiStream<Bytes>, Bytes>;

async fn session_endpoint(
    connection: quinn::Connection,
) -> (RawSendRequest, ClientSession, JoinHandle<()>) {
    let (core, sender) = h3::client::builder()
        .enable_webtransport(true)
        .enable_extended_connect(true)
        .enable_datagram(true)
        .max_webtransport_sessions(1)
        .webtransport_drafts([h3::ext::WebTransportDraft::Draft07])
        .build(h3_quinn::Connection::new(connection))
        .await
        .expect("H3 Endpoint");
    let (mut driver, mut endpoint) = h3_webtransport::client::new(
        core,
        sender,
        h3_webtransport::client::Limits {
            sessions: std::num::NonZeroUsize::MIN,
            ..Default::default()
        },
    );
    let task = tokio::spawn(async move {
        let _ = driver.wait_idle().await;
    });
    let mut sender = endpoint.send_request();
    let (_, mut events) = raw_request(
        &mut sender,
        Method::GET,
        &format!("https://{RELAY_NAME}{TUNNEL_EVENTS_PATH}"),
    )
    .await;
    read_event_block(&mut events).await.expect("gate");
    let session = endpoint
        .connect(
            Request::builder()
                .method(Method::CONNECT)
                .uri(format!("https://{RELAY_NAME}/v1/tunnel/session"))
                .body(())
                .expect("CONNECT"),
        )
        .await
        .expect("session");
    assert_eq!(
        session.session_id(),
        h3_webtransport::SessionId::try_from(4_u64).expect("session four")
    );
    assert_eq!(session.draft(), h3::ext::WebTransportDraft::Draft07);
    (sender, session, task)
}

#[tokio::test]
async fn authorization_revocation_ends_the_session_and_connection() {
    use crate::RoleAdapter;
    let fixture = Fixture::new().expect("fixture");
    let relay = crate::Relay::bind(crate::RelayBindConfig {
        visitor_bind_addrs: vec![localhost(0)],
        tunnel_connection_bind_addrs: vec![localhost(0)],
        readiness_bind_addrs: Vec::new(),
        metrics_bind_addrs: Vec::new(),
        relay_hostname: relay_hostname(),
        authorization: crate::RelayAuthorization::empty_managed(),
        visitor_tls_config: None,
        quic_server_config: fixture.server_config.clone(),
        admission: crate::RelayAdmission::Managed,
    })
    .await
    .expect("bind Relay");
    let address = relay.tunnel_addr().expect("Tunnel address");
    let mut authorization = relay.authorization_adapter();
    authorization
        .apply(crate::RelayManagedInput {
            tunnels: vec![crate::RelayTunnelConfig {
                id: Some(crate::TunnelId::parse("test").expect("Tunnel ID")),
                public_hostnames: vec![
                    crate::PublicHostname::try_from("app.example.test")
                        .expect("hostname")
                        .into(),
                ],
                authorized_endpoint_identities: vec![fixture.endpoint_identity.clone()],
                http_redirect: true,
                visitor_networks: None,
            }],
            replacement_generation: None,
            drain: false,
        })
        .await
        .expect("authorize Endpoint");
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let relay = tokio::spawn(relay.run_until_shutdown(async {
        let _ = stopped.await;
        crate::ShutdownMode::Fast
    }));
    let connection = fixture
        .endpoint_quic
        .connect(address, RELAY_NAME)
        .expect("connect")
        .await
        .expect("mTLS");
    let (_sender, session, driver) = session_endpoint(connection.clone()).await;
    authorization
        .apply(crate::RelayManagedInput {
            tunnels: vec![],
            replacement_generation: None,
            drain: false,
        })
        .await
        .expect("revoke Endpoint");
    let error = timeout(STEP, connection.closed())
        .await
        .expect("revocation closes connection");
    assert_eq!(
        application_close_code(&error),
        Some(Code::H3_NO_ERROR.value())
    );
    assert!(
        timeout(STEP, session.closed())
            .await
            .expect("revocation ends session")
            .is_err()
    );
    stop.send(()).expect("shutdown");
    timeout(STEP, relay)
        .await
        .expect("Relay shutdown")
        .expect("task")
        .expect("Relay");
    driver.abort();
}

type ServerSession = h3_webtransport::server::Session<h3_quinn::Connection, Bytes>;

async fn session_relay(connection: quinn::Connection) -> (ServerSession, JoinHandle<()>) {
    let core = raw_relay(connection).await;
    let (mut driver, acceptor) = h3_webtransport::server::new(core, Default::default());
    let (send, received) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let mut send = Some(send);
        let mut events = Vec::new();
        while let Ok(Some(resolver)) = driver.accept().await {
            let (request, mut stream) = resolver.resolve_request().await.expect("request");
            if request.method() == Method::GET {
                respond_events(
                    &mut stream,
                    &TunnelEventState::current(RelayRuntimeGeneration::generate()).encode_sse(),
                )
                .await;
                events.push(stream);
            } else {
                let session = acceptor.accept(request, stream).await.expect("session");
                send.take().expect("one session").send(session).ok();
            }
        }
    });
    (received.await.expect("Relay session"), task)
}

#[tokio::test]
async fn connection_loss_ends_the_session_on_both_runewarp_peers() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let relay = RelayTunnel::establish(
        relay_connection.clone(),
        relay_hostname(),
        RelayRuntimeGeneration::generate(),
    )
    .await
    .expect("Relay");
    let (_sender, session, driver) = session_endpoint(endpoint_connection.clone()).await;
    let shared = relay.shared_state_for_test();
    endpoint_connection.close(0x100_u32.into(), b"connection loss");
    timeout(STEP, relay.closed())
        .await
        .expect("Relay connection ends");
    assert!(
        timeout(STEP, session.closed())
            .await
            .expect("Endpoint session ends")
            .is_err()
    );
    timeout(STEP, async {
        // The retained handle is the sole owner once the driver and session handler exit.
        while shared.strong_count() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("Relay driver and WebTransport session observer release connection state");
    driver.abort();

    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let hostname = relay_hostname();
    let (session, endpoint) = tokio::join!(
        session_relay(relay_connection.clone()),
        EndpointTunnel::establish(endpoint_connection.clone(), &hostname, no_credit()),
    );
    let (session, driver) = session;
    let mut endpoint = endpoint.expect("Endpoint");
    relay_connection.close(0x100_u32.into(), b"connection loss");
    timeout(STEP, endpoint.closed())
        .await
        .expect("Endpoint connection ends");
    assert!(
        timeout(STEP, session.closed())
            .await
            .expect("Relay session ends")
            .is_err()
    );
    timeout(STEP, endpoint.session_observer_stopped_for_test())
        .await
        .expect("Endpoint WebTransport session observer exits while its handle is retained");
    driver.abort();
}

#[tokio::test]
async fn production_address_worker_reconnects_after_session_close_or_connect_fin() {
    use crate::endpoint::{
        AddressController, EndpointTunnelAttempt, FixedBackoff, SilentAddressWorkerHooks,
        run_address_worker,
    };
    for capsule in [true, false] {
        timeout(Duration::from_secs(8), async {
            let fixture = Fixture::new().expect("fixture");
            // Match the production resolver's first localhost address, including its family.
            let bind = tokio::net::lookup_host(("localhost", 0))
                .await
                .expect("localhost resolves")
                .next()
                .expect("localhost address");
            let endpoint = Endpoint::server(fixture.server_config.clone(), bind)
                .expect("runtime Relay endpoint");
            let target = format!(
                "localhost:{}",
                endpoint.local_addr().expect("address").port()
            );
            let directory = tempfile::tempdir().expect("material directory");
            for (name, contents) in [
                ("ca.pem", fixture.relay_certificate_pem.as_str()),
                ("endpoint.key", fixture.endpoint_key_pem.as_str()),
            ] {
                std::fs::write(directory.path().join(name), contents).expect("test material");
            }
            std::fs::write(
                directory.path().join("config.toml"),
                format!(
                    r#"
relays = ["{target}"]
ca-file = "ca.pem"
identity-key = "endpoint.key"

[[service]]
backend = "tls://127.0.0.1:443"
"#
                ),
            )
            .expect("Endpoint config");
            let settings = Arc::new(
                crate::load_endpoint_config(&directory.path().join("config.toml")).expect("config"),
            );
            let instance = crate::EndpointInstancePrep::prepare(&settings)
                .await
                .expect("Endpoint preparation");
            let dial = Arc::new(EndpointTunnelAttempt::new(settings, instance, bind));
            let mut controller = AddressController::new();
            controller.add(
                crate::RelayAddress::parse(&target).expect("Relay address"),
                move |address, control| {
                    run_address_worker(
                        address,
                        control,
                        dial,
                        Arc::new(SilentAddressWorkerHooks),
                        FixedBackoff(Duration::from_millis(10)),
                    )
                },
            );
            let connection = endpoint
                .accept()
                .await
                .expect("first dial")
                .await
                .expect("mTLS");
            let mut core = raw_relay(connection.clone()).await;
            let (_, mut events) = accept_raw_request(&mut core).await;
            respond_events(
                &mut events,
                &TunnelEventState::current(RelayRuntimeGeneration::generate()).encode_sse(),
            )
            .await;
            let mut session = accept_raw_session(&mut core).await;
            // Relay bidi credit is granted only after production session establishment.
            let (mut visitor_send, mut visitor_recv) =
                connection.open_bi().await.expect("Visitor credit");
            visitor_send
                .write_all(&[0x40, 0x41, 4])
                .await
                .expect("session four prefix");
            if capsule {
                session
                    .send_data(Bytes::from_static(CLOSE_CAPSULE))
                    .await
                    .expect("session close");
            } else {
                session.finish().await.expect("CONNECT FIN");
            }
            let error = connection.closed().await;
            assert_eq!(
                application_close_code(&error),
                Some(Code::H3_NO_ERROR.value())
            );
            assert!(
                visitor_recv.read_chunk(1, false).await.is_err(),
                "session close resets active Visitor"
            );
            let replacement = endpoint
                .accept()
                .await
                .expect("normal worker redials")
                .await
                .expect("replacement mTLS");
            let replacement = RelayTunnel::establish(
                replacement,
                crate::RelayHostname::try_from("localhost").expect("hostname"),
                RelayRuntimeGeneration::generate(),
            )
            .await
            .expect("replacement H3");
            let _visitor = replacement
                .open_tunnel_stream(STEP)
                .await
                .expect("replacement session establishes and offers Visitor credit");
            controller.request_shutdown();
            controller
                .run_until_idle()
                .await
                .expect("worker shuts down");
        })
        .await
        .expect("session close reconnects through production attempt and worker");
    }
}

#[tokio::test]
async fn rejected_session_fails_establishment_without_offering_visitor_credit() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let mut relay = raw_relay(relay_connection.clone()).await;
    let endpoint = tokio::spawn(async move {
        EndpointTunnel::establish_with_timing(
            endpoint_connection,
            &relay_hostname(),
            Arc::new(Semaphore::new(1)),
            fast_timing(),
        )
        .await
    });
    let (_, mut events) = accept_raw_request(&mut relay).await;
    respond_events(
        &mut events,
        &TunnelEventState::current(RelayRuntimeGeneration::generate()).encode_sse(),
    )
    .await;
    let (request, mut session) = accept_raw_request(&mut relay).await;
    assert_eq!(request.uri().path(), "/v1/tunnel/session");
    session
        .send_response(
            Response::builder()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .body(())
                .expect("rejection"),
        )
        .await
        .expect("response");
    session.finish().await.expect("bodyless");
    let result = timeout(STEP, endpoint)
        .await
        .expect("attempt fails")
        .expect("task");
    assert!(matches!(
        result,
        Err(TunnelError::SessionConnect(
            h3_webtransport::client::ConnectError::Rejected(StatusCode::TOO_MANY_REQUESTS)
        ))
    ));
    let error = timeout(STEP, relay_connection.closed())
        .await
        .expect("attempt closes connection");
    assert_eq!(
        application_close_code(&error),
        Some(Code::H3_NO_ERROR.value())
    );
    assert!(
        relay.accept().await.unwrap_or(None).is_none(),
        "failed establishment offers no Visitor credit"
    );
}

#[tokio::test]
async fn transport_close_during_session_connect_preserves_the_peer_reason() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let mut relay = raw_relay(relay_connection.clone()).await;
    let endpoint = tokio::spawn(async move {
        EndpointTunnel::establish_with_timing(
            endpoint_connection,
            &relay_hostname(),
            no_credit(),
            fast_timing(),
        )
        .await
    });
    let (_, mut events) = accept_raw_request(&mut relay).await;
    respond_events(
        &mut events,
        &TunnelEventState::current(RelayRuntimeGeneration::generate()).encode_sse(),
    )
    .await;
    let (request, _session) = accept_raw_request(&mut relay).await;
    assert_eq!(request.uri().path(), "/v1/tunnel/session");
    relay_connection.close(0x1234_u32.into(), b"peer transport close during CONNECT");
    let result = timeout(STEP, endpoint)
        .await
        .expect("attempt ends")
        .expect("task");
    match result {
        Err(TunnelError::Transport(ConnectionError::ApplicationClosed(close))) => {
            assert_eq!(close.error_code.into_inner(), 0x1234);
            assert_eq!(&close.reason[..], b"peer transport close during CONNECT");
        }
        Err(error) => panic!("expected the original transport close, got {error:?}"),
        Ok(_) => panic!("transport close must fail establishment"),
    }
}

#[tokio::test]
async fn both_peers_advertise_only_draft07_and_one_session() {
    fn assert_profile(settings: std::collections::BTreeMap<u64, u64>) {
        for (id, value) in [(0x8, 1), (0x33, 1), (0xc671706a, 1), (0x6, 16_384)] {
            assert_eq!(settings.get(&id), Some(&value), "setting {id:#x}");
        }
        for other_draft in [0x2b603742, 0x2b603743, 0x14e9cd29, 0x2c7cf000] {
            assert!(
                !settings.contains_key(&other_draft),
                "other draft {other_draft:#x}"
            );
        }
    }
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let relay = RelayTunnel::establish(
        relay_connection,
        relay_hostname(),
        RelayRuntimeGeneration::generate(),
    )
    .await
    .expect("Relay");
    assert_profile(advertised_settings(&endpoint_connection).await);
    drop(relay);
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let endpoint = tokio::spawn(async move {
        EndpointTunnel::establish(endpoint_connection, &relay_hostname(), no_credit()).await
    });
    assert_profile(advertised_settings(&relay_connection).await);
    endpoint.abort();
}

#[tokio::test]
async fn invalid_session_requests_are_bodyless_and_do_not_reserve_a_session() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let _relay = RelayTunnel::establish(
        relay_connection,
        relay_hostname(),
        RelayRuntimeGeneration::generate(),
    )
    .await
    .expect("Relay");
    let (mut sender, driver) = raw_endpoint(endpoint_connection).await;
    for (uri, subprotocol, status) in [
        (
            format!("https://{RELAY_NAME}/wrong"),
            false,
            StatusCode::NOT_FOUND,
        ),
        (
            "https://other.example.test/v1/tunnel/session".to_owned(),
            false,
            StatusCode::MISDIRECTED_REQUEST,
        ),
        (
            format!("https://{RELAY_NAME}/v1/tunnel/session"),
            true,
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let mut request = Request::builder()
            .method(Method::CONNECT)
            .uri(uri)
            .body(())
            .expect("CONNECT");
        request
            .extensions_mut()
            .insert(h3::ext::Protocol::WEB_TRANSPORT);
        if subprotocol {
            request.headers_mut().insert(
                "sec-webtransport-protocol",
                "unsupported".parse().expect("header"),
            );
        }
        let mut stream = sender.send_request(request).await.expect("open request");
        assert_eq!(
            stream.recv_response().await.expect("response").status(),
            status
        );
        assert!(stream.recv_data().await.expect("bodyless").is_none());
    }
    let mut session = session_request(&mut sender, "/v1/tunnel/session").await;
    assert_eq!(
        session
            .recv_response()
            .await
            .expect("session still available")
            .status(),
        StatusCode::OK
    );
    driver.abort();
}

#[tokio::test]
async fn endpoint_connect_fin_closes_the_whole_tunnel_without_error() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let _relay = RelayTunnel::establish(
        relay_connection,
        relay_hostname(),
        RelayRuntimeGeneration::generate(),
    )
    .await
    .expect("Relay");
    let (mut sender, driver) = raw_endpoint(endpoint_connection.clone()).await;
    let mut session = session_request(&mut sender, "/v1/tunnel/session").await;
    assert_eq!(
        session.recv_response().await.expect("accepted").status(),
        StatusCode::OK
    );
    session.finish().await.expect("Endpoint CONNECT FIN");
    let error = timeout(STEP, endpoint_connection.closed())
        .await
        .expect("Relay observes CONNECT end");
    assert_eq!(
        application_close_code(&error),
        Some(Code::H3_NO_ERROR.value())
    );
    driver.abort();
}

#[tokio::test]
async fn endpoint_session_close_resets_an_active_visitor_and_closes_the_tunnel() {
    use h3::quic::{BidiStream, RecvStream};
    use tokio::io::AsyncReadExt;
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let relay = RelayTunnel::establish(
        relay_connection,
        relay_hostname(),
        RelayRuntimeGeneration::generate(),
    )
    .await
    .expect("Relay");
    let (_sender, session, driver) = session_endpoint(endpoint_connection.clone()).await;
    endpoint_connection.set_max_concurrent_bi_streams(1_u8.into());
    let mut visitor = relay
        .open_tunnel_stream(STEP)
        .await
        .expect("active Visitor");
    let stream = timeout(STEP, session.accept_bi())
        .await
        .expect("Visitor delivered")
        .expect("session live");
    let (_send, mut recv) = stream.split();
    session
        .close(0, "test")
        .await
        .expect("Endpoint closes session");
    let error = timeout(STEP, endpoint_connection.closed())
        .await
        .expect("Relay closes Tunnel");
    assert_eq!(
        application_close_code(&error),
        Some(Code::H3_NO_ERROR.value())
    );
    assert!(
        timeout(STEP, visitor.read_u8())
            .await
            .expect("Relay Visitor resets")
            .is_err()
    );
    assert!(
        std::future::poll_fn(|cx| recv.poll_data(cx)).await.is_err(),
        "Endpoint Visitor terminates"
    );
    driver.abort();
}
