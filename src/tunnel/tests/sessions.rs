//! WebTransport session lifecycle: CONNECT, the control stream, closes, and wire compatibility.

use super::*;

#[tokio::test]
async fn connect_uses_session_zero_and_the_first_snapshot_gates_credit() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let budget = Arc::new(Semaphore::new(1));
    let endpoint = tokio::spawn({
        let budget = budget.clone();
        async move {
            EndpointTunnel::establish_with_timing(
                endpoint_connection,
                &relay_hostname(),
                budget,
                fast_timing(),
            )
            .await
        }
    });
    let (mut relay, request) = RawH3::accept(relay_connection.clone(), &crate_settings()).await;
    assert_eq!(relay.connect_recv.id().index(), 0, "CONNECT is stream 0");
    assert_eq!(request.url.host_str(), Some(RELAY_NAME));
    assert_eq!(request.url.path(), TUNNEL_PATH);
    relay.respond(&response_frame(http::StatusCode::OK)).await;
    let (mut control_send, mut control_recv, kind) = relay.accept_stream().await;
    assert_eq!(kind, KIND_CONTROL);
    assert_eq!(
        control_recv.get_ref().id().index(),
        1,
        "control is stream 4"
    );

    // No Visitor credit before the first snapshot.
    assert!(
        timeout(Duration::from_millis(100), relay_connection.open_bi())
            .await
            .is_err()
    );
    assert!(
        !endpoint.is_finished(),
        "establishment waits for a snapshot"
    );

    let generation = RelayRuntimeGeneration::generate();
    control_send
        .write_all(&current(generation).encode())
        .await
        .expect("snapshot");
    raw_answer_join(&mut control_send, &mut control_recv).await;
    let endpoint = timeout(STEP, endpoint)
        .await
        .expect("established")
        .expect("task")
        .expect("gate passes");
    assert_eq!(endpoint.relay_generation(), generation);
    let (_visitor, _) = timeout(STEP, relay.open(super::super::control::KIND_VISITOR_TCP))
        .await
        .expect("credit after the snapshot");
    let mut line = Vec::new();
    assert!(
        timeout(
            Duration::from_millis(100),
            raw_control_line(&mut control_recv, &mut line)
        )
        .await
        .is_err(),
        "the Endpoint sends nothing on control unless it withdraws"
    );
}

#[tokio::test]
async fn connect_routes_by_host_and_path_and_ignores_the_port() {
    let fixture = Fixture::new().expect("fixture");
    for (authority, path, accepted) in [
        ("other.example.test", TUNNEL_PATH, false),
        (RELAY_NAME, "/v1/tunnel/session", false),
        (RELAY_NAME, "/v1/tunnel/events", false),
        ("tunnel.example.test:8443", TUNNEL_PATH, true),
    ] {
        let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
        let relay = tokio::spawn(RelayTunnel::establish_with_timing(
            relay_connection,
            relay_hostname(),
            RelayRuntimeGeneration::generate(),
            fast_timing(),
        ));
        let request =
            ConnectRequest::new(tunnel_url(authority, path)).with_protocol(TUNNEL_CONTRACT);
        let connected = timeout(
            STEP,
            web_transport_quinn::Session::connect(endpoint_connection.clone(), request),
        )
        .await
        .expect("CONNECT answered");
        if accepted {
            let session = connected.expect("an unusual port is accepted");
            RawEndpoint::open(session).await.join_first().await;
            timeout(STEP, relay)
                .await
                .expect("Relay establishes")
                .expect("task")
                .expect("Relay");
        } else {
            match connected {
                Err(web_transport_quinn::ClientError::HttpError(
                    web_transport_quinn::ConnectError::ErrorStatus(response),
                )) => assert_eq!(
                    response.status,
                    http::StatusCode::NOT_FOUND,
                    "{authority}{path}"
                ),
                Err(other) => panic!("{authority}{path}: expected 404, got {other:?}"),
                Ok(_) => panic!("{authority}{path}: must not get a session"),
            }
            assert!(matches!(
                timeout(STEP, relay)
                    .await
                    .expect("Relay ends")
                    .expect("task"),
                Err(TunnelError::WrongResource)
            ));
        }
    }
}

#[tokio::test]
async fn endpoint_session_close_capsule_closes_the_tunnel() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let (relay, (endpoint, _)) = tokio::join!(
        RelayTunnel::establish_with_timing(
            relay_connection,
            relay_hostname(),
            RelayRuntimeGeneration::generate(),
            fast_timing(),
        ),
        RawEndpoint::joined(endpoint_connection),
    );
    let relay = relay.expect("Relay");
    endpoint.session.close(0, b"done");
    let closed = timeout(STEP, relay.closed())
        .await
        .expect("Relay observes the session close");
    assert!(clean_close(&closed), "{closed:?}");
    assert!(!relay.accepts_visitors());
}

#[tokio::test]
async fn relay_session_close_capsule_closes_the_tunnel() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let (relay, endpoint) = endpoint_against_raw_relay(
        relay_connection,
        endpoint_connection,
        &current(RelayRuntimeGeneration::generate()),
    )
    .await;
    relay.session.close(0, b"done");
    let closed = timeout(STEP, endpoint.closed())
        .await
        .expect("Endpoint observes the session close");
    assert!(clean_close(&closed), "{closed:?}");
}

#[tokio::test]
async fn endpoint_connect_fin_closes_the_whole_tunnel_without_error() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let (relay, mut endpoint) = tokio::join!(
        RelayTunnel::establish_with_timing(
            relay_connection,
            relay_hostname(),
            RelayRuntimeGeneration::generate(),
            fast_timing(),
        ),
        async {
            let mut endpoint = RawH3::connect(
                endpoint_connection,
                &crate_settings(),
                &connect_frame(tunnel_url(RELAY_NAME, TUNNEL_PATH)),
            )
            .await;
            assert_eq!(
                endpoint.response().await.expect("accepted").status,
                http::StatusCode::OK
            );
            let (mut send, recv) = endpoint.open(KIND_CONTROL).await;
            let mut recv = BufReader::new(recv);
            raw_join(&mut send, &mut recv).await;
            (endpoint, (send, recv))
        },
    );
    let relay = relay.expect("Relay");
    endpoint.0.connect_send.finish().expect("CONNECT FIN");
    let closed = timeout(STEP, relay.closed())
        .await
        .expect("Relay observes CONNECT end");
    assert!(clean_close(&closed), "{closed:?}");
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
        transport_keys: crate::RelayTransportKeys::generate(),
    })
    .await
    .expect("bind Relay");
    let address = relay.tunnel_addr().expect("Tunnel address");
    let mut authorization = relay.authorization_adapter();
    authorization
        .apply(crate::RelayManagedInput {
            tunnels: vec![(
                crate::RelayTunnelConfig {
                    id: Some(crate::TunnelId::parse("test").expect("Tunnel ID")),
                    public_hostnames: vec![
                        crate::PublicHostname::try_from("app.example.test")
                            .expect("hostname")
                            .into(),
                    ],
                    authorized_endpoint_identities: vec![fixture.endpoint_identity.clone()],
                    http_redirect: true,
                    visitor_networks: None,
                },
                None,
            )],
            replacement_generation: None,
            drain: false,
            change_seq: None,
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
    let (endpoint, _) = RawEndpoint::joined(connection).await;
    authorization
        .apply(crate::RelayManagedInput {
            tunnels: vec![],
            replacement_generation: None,
            drain: false,
            change_seq: None,
        })
        .await
        .expect("revoke Endpoint");
    let closed = timeout(STEP, endpoint.session.closed())
        .await
        .expect("revocation ends the session");
    assert_eq!(session_code(&closed), Some(0), "{closed:?}");
    stop.send(()).expect("shutdown");
    timeout(STEP, relay)
        .await
        .expect("Relay shutdown")
        .expect("task")
        .expect("Relay");
}

#[tokio::test]
async fn connection_loss_ends_the_session_on_both_runewarp_peers() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let (relay, (endpoint, _)) = tokio::join!(
        RelayTunnel::establish(
            relay_connection,
            relay_hostname(),
            RelayRuntimeGeneration::generate(),
        ),
        RawEndpoint::joined(endpoint_connection.clone()),
    );
    let relay = relay.expect("Relay");
    let shared = relay.shared_state_for_test();
    endpoint_connection.close(0x100_u32.into(), b"connection loss");
    timeout(STEP, relay.closed())
        .await
        .expect("Relay connection ends");
    timeout(STEP, async {
        // The retained handle is the sole owner once the connection task exits.
        while shared.strong_count() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("Relay connection task releases connection state");
    drop(endpoint);

    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let (relay, mut endpoint) = endpoint_against_raw_relay(
        relay_connection.clone(),
        endpoint_connection,
        &current(RelayRuntimeGeneration::generate()),
    )
    .await;
    relay_connection.close(0x100_u32.into(), b"connection loss");
    timeout(STEP, endpoint.closed())
        .await
        .expect("Endpoint connection ends");
    timeout(STEP, endpoint.session_observer_stopped_for_test())
        .await
        .expect("Endpoint session observer exits while its handle is retained");
    drop(relay);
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
name = "default"
visitor-hostnames = ["*"]
backend = "tcp://127.0.0.1:443"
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
            let (mut relay, _) = RawH3::accept(connection.clone(), &crate_settings()).await;
            relay.respond(&response_frame(http::StatusCode::OK)).await;
            let (mut control, mut control_recv, kind) = relay.accept_stream().await;
            assert_eq!(kind, KIND_CONTROL);
            control
                .write_all(&current(RelayRuntimeGeneration::generate()).encode())
                .await
                .expect("snapshot");
            raw_answer_join(&mut control, &mut control_recv).await;
            // Relay bidi credit is granted only after the join is acknowledged.
            let (_visitor_send, mut visitor_recv) =
                relay.open(super::super::control::KIND_VISITOR_TCP).await;
            if capsule {
                // CLOSE_WEBTRANSPORT_SESSION in a DATA frame: code 0, empty reason.
                relay
                    .connect_send
                    .write_all(&[0x00, 0x07, 0x68, 0x43, 0x04, 0, 0, 0, 0])
                    .await
                    .expect("session close");
            } else {
                relay.connect_send.finish().expect("CONNECT FIN");
            }
            let error = connection.closed().await;
            assert_eq!(connection_code(&error), Some(0), "{error:?}");
            assert!(
                visitor_recv.read_chunk(1, false).await.is_err(),
                "session close resets the active Visitor"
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
            .expect("replacement session");
            let _visitor = replacement
                .open_tunnel_stream(STEP)
                .await
                .expect("replacement session offers Visitor credit");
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
async fn rejected_connect_fails_establishment_without_offering_visitor_credit() {
    // 404 is also what a Relay without this protocol answers (R14).
    for status in [
        http::StatusCode::NOT_FOUND,
        http::StatusCode::TOO_MANY_REQUESTS,
    ] {
        let fixture = Fixture::new().expect("fixture");
        let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
        let budget = Arc::new(Semaphore::new(1));
        let endpoint = tokio::spawn({
            let budget = budget.clone();
            async move {
                EndpointTunnel::establish(endpoint_connection, &relay_hostname(), budget).await
            }
        });
        let (mut relay, _) = RawH3::accept(relay_connection.clone(), &crate_settings()).await;
        relay.respond(&response_frame(status)).await;
        relay.connect_send.finish().expect("bodyless");
        let result = timeout(STEP, endpoint)
            .await
            .expect("rejection fails at once, not at the deadline")
            .expect("task");
        assert!(
            matches!(result, Err(TunnelError::Rejected(actual)) if actual == status.as_u16()),
            "{status}: {:?}",
            result.err()
        );
        let error = timeout(STEP, relay_connection.closed())
            .await
            .expect("attempt closes connection");
        assert_eq!(connection_code(&error), Some(0), "{error:?}");
        assert_eq!(
            budget.available_permits(),
            1,
            "no Visitor credit was offered"
        );
    }
}

#[tokio::test]
async fn transport_close_during_connect_preserves_the_peer_reason() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let endpoint = tokio::spawn(async move {
        EndpointTunnel::establish_with_timing(
            endpoint_connection,
            &relay_hostname(),
            no_credit(),
            fast_timing(),
        )
        .await
    });
    let (_relay, request) = RawH3::accept(relay_connection.clone(), &crate_settings()).await;
    assert_eq!(request.url.path(), TUNNEL_PATH);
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
async fn endpoint_session_close_resets_an_active_visitor_and_closes_the_tunnel() {
    use tokio::io::AsyncReadExt;
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let (relay, (endpoint, _)) = tokio::join!(
        RelayTunnel::establish(
            relay_connection,
            relay_hostname(),
            RelayRuntimeGeneration::generate(),
        ),
        RawEndpoint::joined(endpoint_connection.clone()),
    );
    let relay = relay.expect("Relay");
    endpoint_connection.set_max_concurrent_bi_streams(1_u8.into());
    let mut visitor = relay
        .open_tunnel_stream(STEP)
        .await
        .expect("active Visitor");
    let (_send, mut recv) = timeout(STEP, endpoint.session.accept_bi())
        .await
        .expect("Visitor delivered")
        .expect("session live");
    assert_eq!(
        read_varint(&mut recv).await.expect("kind"),
        super::super::control::KIND_VISITOR_TCP
    );
    endpoint.session.close(0, b"test");
    let closed = timeout(STEP, relay.closed())
        .await
        .expect("Relay closes the Tunnel");
    assert!(clean_close(&closed), "{closed:?}");
    assert!(
        timeout(STEP, visitor.read_u8())
            .await
            .expect("Relay Visitor ends")
            .is_err()
    );
    assert!(
        timeout(STEP, recv.read_u8())
            .await
            .expect("Endpoint Visitor ends")
            .is_err()
    );
}

#[tokio::test]
async fn relay_admits_only_connect_and_control_from_the_endpoint() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let (relay, (endpoint, _)) = tokio::join!(
        RelayTunnel::establish(
            relay_connection,
            relay_hostname(),
            RelayRuntimeGeneration::generate(),
        ),
        RawEndpoint::joined(endpoint_connection),
    );
    let _relay = relay.expect("Relay");
    assert!(
        timeout(Duration::from_millis(200), endpoint.session.open_bi())
            .await
            .is_err(),
        "a third bidirectional stream gets no credit"
    );
}

#[tokio::test]
async fn a_late_stall_before_the_control_kind_is_closed_at_the_deadline() {
    // Relay side: a valid WebTransport stream header with no kind.
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let relay = tokio::spawn(RelayTunnel::establish_with_timing(
        relay_connection,
        relay_hostname(),
        RelayRuntimeGeneration::generate(),
        fast_timing(),
    ));
    let mut endpoint = RawH3::connect(
        endpoint_connection.clone(),
        &crate_settings(),
        &connect_frame(tunnel_url(RELAY_NAME, TUNNEL_PATH)),
    )
    .await;
    assert_eq!(
        endpoint.response().await.expect("accepted").status,
        http::StatusCode::OK
    );
    let (mut stalled, _recv) = endpoint_connection.open_bi().await.expect("stream");
    stalled.write_all(&SESSION_ZERO_BIDI).await.expect("header");
    assert!(matches!(
        timeout(STEP, relay).await.expect("deadline").expect("task"),
        Err(TunnelError::InitialStateTimeout)
    ));
    let closed = timeout(STEP, endpoint_connection.closed())
        .await
        .expect("Relay closes");
    assert_eq!(connection_code(&closed), Some(0), "{closed:?}");

    // Endpoint side: an accepted session whose Relay never sends a snapshot.
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let budget = Arc::new(Semaphore::new(1));
    let endpoint = tokio::spawn({
        let budget = budget.clone();
        async move {
            EndpointTunnel::establish_with_timing(
                endpoint_connection,
                &relay_hostname(),
                budget,
                fast_timing(),
            )
            .await
        }
    });
    let relay = RawRelay::accept(relay_connection).await;
    assert!(matches!(
        timeout(STEP, endpoint)
            .await
            .expect("deadline")
            .expect("task"),
        Err(TunnelError::InitialStateTimeout)
    ));
    assert_eq!(
        session_code(&timeout(STEP, relay.session.closed()).await.expect("closed")),
        Some(0)
    );
    assert_eq!(
        budget.available_permits(),
        1,
        "no Visitor credit was offered"
    );
}

#[tokio::test]
async fn draft02_only_peers_get_a_session() {
    // A draft-02 Endpoint against a production Relay.
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let generation = RelayRuntimeGeneration::generate();
    let (relay, _endpoint) = tokio::join!(
        RelayTunnel::establish(relay_connection, relay_hostname(), generation),
        async {
            let mut endpoint = RawH3::connect(
                endpoint_connection,
                &draft02_settings(),
                &connect_frame(tunnel_url(RELAY_NAME, TUNNEL_PATH)),
            )
            .await;
            assert_eq!(
                endpoint.response().await.expect("accepted").status,
                http::StatusCode::OK
            );
            let (mut send, recv) = endpoint.open(KIND_CONTROL).await;
            let mut recv = BufReader::new(recv);
            let state = raw_join(&mut send, &mut recv).await;
            assert_eq!(state.relay_generation, generation);
            (endpoint, send, recv)
        },
    );
    let _relay = relay.expect("Relay accepts a draft-02 peer");

    // A production Endpoint against a draft-02 Relay.
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let endpoint = tokio::spawn(async move {
        EndpointTunnel::establish_with_timing(
            endpoint_connection,
            &relay_hostname(),
            no_credit(),
            fast_timing(),
        )
        .await
    });
    let (mut relay, _) = RawH3::accept(relay_connection, &draft02_settings()).await;
    relay.respond(&response_frame(http::StatusCode::OK)).await;
    let (mut control, mut recv, kind) = relay.accept_stream().await;
    assert_eq!(kind, KIND_CONTROL);
    control
        .write_all(&current(generation).encode())
        .await
        .expect("snapshot");
    raw_answer_join(&mut control, &mut recv).await;
    timeout(STEP, endpoint)
        .await
        .expect("established")
        .expect("task")
        .expect("Endpoint accepts a draft-02 Relay");
}

#[tokio::test]
async fn connect_header_sections_are_bounded_at_16_kib_both_ways() {
    let fixture = Fixture::new().expect("fixture");
    // Both production peers advertise the bound.
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let relay = tokio::spawn(RelayTunnel::establish_with_timing(
        relay_connection,
        relay_hostname(),
        RelayRuntimeGeneration::generate(),
        fast_timing(),
    ));
    let mut settings = timeout(STEP, endpoint_connection.accept_uni())
        .await
        .expect("Relay SETTINGS")
        .expect("stream");
    let settings = Settings::read(&mut settings).await.expect("SETTINGS");
    assert_eq!(
        settings.get(&Setting::MAX_FIELD_SECTION_SIZE),
        Some(&ProtoVarInt::from_u32(16_384))
    );

    // The Relay rejects an oversized CONNECT without creating a session.
    let _endpoint = RawH3::connect(
        endpoint_connection.clone(),
        &crate_settings(),
        &oversized_headers_frame(),
    )
    .await;
    assert!(
        timeout(STEP, relay)
            .await
            .expect("fails at once")
            .expect("task")
            .is_err()
    );
    timeout(STEP, endpoint_connection.closed())
        .await
        .expect("Relay closes the connection");

    // The Endpoint rejects an oversized CONNECT response without offering credit.
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let budget = Arc::new(Semaphore::new(1));
    let endpoint = tokio::spawn({
        let budget = budget.clone();
        async move {
            EndpointTunnel::establish_with_timing(
                endpoint_connection,
                &relay_hostname(),
                budget,
                fast_timing(),
            )
            .await
        }
    });
    let mut settings = timeout(STEP, relay_connection.accept_uni())
        .await
        .expect("Endpoint SETTINGS")
        .expect("stream");
    let settings = Settings::read(&mut settings).await.expect("SETTINGS");
    assert_eq!(
        settings.get(&Setting::MAX_FIELD_SECTION_SIZE),
        Some(&ProtoVarInt::from_u32(16_384))
    );
    let (mut relay, _) = RawH3::accept(relay_connection, &crate_settings()).await;
    relay.respond(&oversized_headers_frame()).await;
    let result = timeout(STEP, endpoint)
        .await
        .expect("fails at once")
        .expect("task");
    assert!(
        result.is_err() && !matches!(result, Err(TunnelError::InitialStateTimeout)),
        "{:?}",
        result.err()
    );
    assert_eq!(
        budget.available_permits(),
        1,
        "no Visitor credit was offered"
    );
}

#[tokio::test]
async fn a_relay_rejects_a_previous_version_endpoint_request() {
    // A previous-version Endpoint's first request is an ordinary GET, not a CONNECT.
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let relay = tokio::spawn(RelayTunnel::establish(
        relay_connection,
        relay_hostname(),
        RelayRuntimeGeneration::generate(),
    ));
    let mut get = connect_frame(tunnel_url(RELAY_NAME, "/v1/tunnel/events"));
    // The QPACK field section starts after the frame type, a one- or two-byte length and the
    // two-byte prefix. Its first line is the static-table `:method: CONNECT` (index 15); GET is
    // index 17.
    let method = get
        .iter()
        .skip(3)
        .position(|byte| *byte == 0xc0 | 15)
        .expect("indexed :method")
        + 3;
    get[method] = 0xc0 | 17;
    let _endpoint = RawH3::connect(endpoint_connection.clone(), &crate_settings(), &get).await;
    assert!(
        timeout(STEP, relay)
            .await
            .expect("rejected at once, not at the deadline")
            .expect("task")
            .is_err()
    );
    timeout(STEP, endpoint_connection.closed())
        .await
        .expect("Relay closes the connection");
}
