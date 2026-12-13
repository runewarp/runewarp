//! The exact Tunnel contract on CONNECT, and the acknowledged join that gates every kind of work.

use super::*;
use crate::tunnel::RelayTunnelEvents;
use crate::tunnel::join::{Availability, JoiningTunnel};

// Spelled out here, so a change to what goes on the wire fails these tests.
const TUNNEL_CONTRACT: &str = "runewarp-tunnel.1";

const VISITOR: Availability = Availability {
    visitor: true,
    peer: false,
};
const PEER: Availability = Availability {
    visitor: false,
    peer: true,
};
const BOTH: Availability = Availability {
    visitor: true,
    peer: true,
};
const NONE: Availability = Availability {
    visitor: false,
    peer: false,
};

/// One Endpoint attempt under the new contract, as its own task.
fn attempt(
    connection: quinn::Connection,
    offer: Availability,
    expected: Option<RelayRuntimeGeneration>,
    budget: Arc<Semaphore>,
    timing: TunnelTiming,
) -> tokio::task::JoinHandle<Result<EndpointTunnel, TunnelError>> {
    tokio::spawn(async move {
        EndpointTunnel::join_with_timing(
            connection,
            &relay_hostname(),
            budget,
            offer,
            expected,
            timing,
        )
        .await
    })
}

async fn finish<T>(task: tokio::task::JoinHandle<T>) -> T {
    timeout(STEP, task)
        .await
        .expect("attempt finishes")
        .expect("task")
}

async fn joining(
    connection: quinn::Connection,
    events: impl Into<RelayTunnelEvents>,
) -> JoiningTunnel {
    timeout(
        STEP,
        RelayTunnel::accept_join_with_timing(
            connection,
            relay_hostname(),
            events,
            TunnelTiming::default(),
        ),
    )
    .await
    .expect("join arrives")
    .expect("valid join")
}

/// Both peers under the new contract, with the Relay acknowledging `effective`.
async fn joined_pair(
    fixture: &Fixture,
    offer: Availability,
    effective: Availability,
    budget: Arc<Semaphore>,
) -> (quinn::Connection, RelayTunnel, EndpointTunnel) {
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let endpoint = attempt(
        endpoint_connection,
        offer,
        None,
        budget,
        TunnelTiming::default(),
    );
    let relay = joining(relay_connection.clone(), RelayRuntimeGeneration::generate()).await;
    assert_eq!(relay.offered, offer);
    relay.tunnel.admit(effective);
    relay.joined().await.expect("joined is written");
    let endpoint = finish(endpoint).await.expect("joins");
    (relay_connection, relay.tunnel, endpoint)
}

/// The raw CONNECT answer to an Endpoint offering `protocols`.
async fn connect_offering(
    connection: quinn::Connection,
    protocols: &[&str],
) -> Result<web_transport_quinn::Session, web_transport_quinn::ClientError> {
    let request = ConnectRequest::new(tunnel_url(RELAY_NAME, TUNNEL_PATH))
        .with_protocols(protocols.iter().map(|protocol| (*protocol).to_owned()));
    timeout(
        STEP,
        web_transport_quinn::Session::connect(connection, request),
    )
    .await
    .expect("CONNECT answered")
}

#[tokio::test]
async fn a_relay_requires_exactly_the_tunnel_contract_before_the_control_stream() {
    for protocols in [
        &[][..],
        &["runewarp-tunnel.2"],
        &[TUNNEL_CONTRACT, TUNNEL_CONTRACT],
        &[TUNNEL_CONTRACT, "runewarp-tunnel.2"],
        &["runewarp-tunnel.2", TUNNEL_CONTRACT],
    ] {
        let fixture = Fixture::new().expect("fixture");
        let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
        let relay = tokio::spawn(RelayTunnel::accept_join_with_timing(
            relay_connection,
            relay_hostname(),
            RelayRuntimeGeneration::generate(),
            TunnelTiming::default(),
        ));
        let refused = connect_offering(endpoint_connection, protocols).await;
        assert!(
            matches!(
                &refused,
                Err(web_transport_quinn::ClientError::HttpError(
                    web_transport_quinn::ConnectError::ErrorStatus(response)
                )) if response.status == http::StatusCode::BAD_REQUEST
            ),
            "{protocols:?} must be refused at CONNECT: {refused:?}"
        );
        assert!(finish(relay).await.is_err(), "{protocols:?}");
    }
}

#[tokio::test]
async fn an_old_endpoint_is_refused_by_a_new_relay_without_fallback() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let hostname = relay_hostname();
    let (relay, endpoint) = timeout(STEP, async {
        tokio::join!(
            RelayTunnel::accept_join_with_timing(
                relay_connection.clone(),
                relay_hostname(),
                RelayRuntimeGeneration::generate(),
                TunnelTiming::default(),
            ),
            EndpointTunnel::establish(endpoint_connection, &hostname, no_credit()),
        )
    })
    .await
    .expect("both peers finish");
    assert!(relay.is_err());
    assert!(
        matches!(endpoint, Err(TunnelError::Rejected(400))),
        "the shipped Endpoint reads an ordinary rejection"
    );
    assert!(
        relay_connection.close_reason().is_some(),
        "no retry is left"
    );
}

#[tokio::test]
async fn a_new_endpoint_refuses_an_old_relay_before_opening_the_control_stream() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let hostname = relay_hostname();
    let (relay, endpoint) = timeout(STEP, async {
        tokio::join!(
            RelayTunnel::establish(
                relay_connection,
                relay_hostname(),
                RelayRuntimeGeneration::generate()
            ),
            EndpointTunnel::join_with_timing(
                endpoint_connection,
                &hostname,
                no_credit(),
                BOTH,
                None,
                TunnelTiming::default(),
            ),
        )
    })
    .await
    .expect("both peers finish");
    assert!(matches!(
        endpoint,
        Err(TunnelError::Incompatible("tunnel-contract"))
    ));
    assert!(relay.is_err(), "the shipped Relay sees no control stream");
}

/// A `200` CONNECT response carrying each of `selections` as its own `wt-protocol` line. Written
/// by hand because the crate refuses to encode an invalid selection.
fn selecting(selections: &[&str]) -> Vec<u8> {
    // An empty QPACK prefix, then static entry 25, `:status: 200`.
    let mut section = vec![0x00, 0x00, 0xd9];
    for selection in selections {
        // A literal name with a 3-bit length prefix (7, then the 4 left), then a literal value.
        section.extend([0x27, 4]);
        section.extend(b"wt-protocol");
        let value = format!("\"{selection}\"");
        section.push(value.len() as u8);
        section.extend(value.as_bytes());
    }
    let mut frame = vec![0x01];
    ProtoVarInt::from_u32(section.len() as u32).encode(&mut frame);
    frame.extend(section);
    frame
}

#[tokio::test]
async fn a_new_endpoint_offers_only_the_contract_and_requires_one_exact_selection() {
    for (selections, accepted) in [
        (&[TUNNEL_CONTRACT][..], true),
        (&[], false),
        (&["runewarp-tunnel.2"], false),
        (&[TUNNEL_CONTRACT, TUNNEL_CONTRACT], false),
        (&[TUNNEL_CONTRACT, "runewarp-tunnel.2"], false),
    ] {
        let fixture = Fixture::new().expect("fixture");
        let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
        let endpoint = attempt(
            endpoint_connection,
            BOTH,
            None,
            no_credit(),
            TunnelTiming::default(),
        );
        let (mut relay, request) = RawH3::accept(relay_connection.clone(), &crate_settings()).await;
        assert_eq!(request.protocols, [TUNNEL_CONTRACT]);
        assert_eq!(request.url.path(), "/v1/tunnel");
        relay.respond(&selecting(selections)).await;
        if accepted {
            let (_send, _recv, kind) = relay.accept_stream().await;
            assert_eq!(kind, KIND_CONTROL);
            endpoint.abort();
            continue;
        }
        assert!(
            timeout(STEP, relay_connection.accept_bi())
                .await
                .expect("the Endpoint gives up")
                .is_err(),
            "{selections:?}: no control stream and no second CONNECT"
        );
        assert!(finish(endpoint).await.is_err(), "{selections:?}");
    }
}

#[tokio::test]
async fn work_starts_only_once_the_relay_acknowledges_the_join() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let endpoint = attempt(
        endpoint_connection,
        BOTH,
        None,
        Arc::new(Semaphore::new(4)),
        TunnelTiming::default(),
    );
    let relay = joining(relay_connection, RelayRuntimeGeneration::generate()).await;

    // Offered but unacknowledged: not counted, not placeable, and the Endpoint is not ready.
    assert!(!relay.tunnel.has_open_session());
    assert!(!relay.tunnel.accepts_visitors());
    assert!(!relay.tunnel.accepts_peers());
    assert!(
        relay
            .tunnel
            .open_tunnel_stream(Duration::from_millis(50))
            .await
            .is_err()
    );
    assert!(!endpoint.is_finished(), "the Endpoint waits for `joined`");

    relay.tunnel.admit(BOTH);
    relay.joined().await.expect("joined is written");
    let endpoint = finish(endpoint).await.expect("joins");
    assert!(relay.tunnel.has_open_session());
    assert_eq!(endpoint.availability(), BOTH);
    let _visitor = relay
        .tunnel
        .open_tunnel_stream(STEP)
        .await
        .expect("a joined Visitor host offers credit");
    let _context = contexts::context(&relay.tunnel, &endpoint).await;
}

#[tokio::test]
async fn the_join_acknowledgement_precedes_work_on_the_wire() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let generation = RelayRuntimeGeneration::generate();
    let relay = tokio::spawn(joining(relay_connection, generation));
    let mut endpoint = raw_joining(endpoint_connection).await;
    assert_eq!(endpoint.control.read_message().await, current(generation));
    endpoint
        .control
        .write(join_line(generation, BOTH).as_bytes())
        .await;
    let relay = finish(relay).await;

    // Work queued early must wait behind the acknowledgement.
    let contexts = relay.tunnel.contexts();
    let opening = tokio::spawn(async move { contexts.open(STEP).await });
    sleep(Duration::from_millis(50)).await;
    relay.tunnel.admit(PEER);
    assert_eq!(
        endpoint.control.read_message().await,
        ControlMessage::Joined(PEER)
    );
    assert!(matches!(
        endpoint.control.read_message().await,
        ControlMessage::Context(_)
    ));
    opening.abort();
}

#[tokio::test]
async fn only_grants_that_are_news_to_the_endpoint_are_written() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let generation = RelayRuntimeGeneration::generate();
    let relay = tokio::spawn(joining(relay_connection, generation));
    let mut endpoint = raw_joining(endpoint_connection).await;
    assert_eq!(endpoint.control.read_message().await, current(generation));
    endpoint
        .control
        .write(join_line(generation, BOTH).as_bytes())
        .await;
    let relay = finish(relay).await;
    relay.tunnel.admit(BOTH);
    assert_eq!(
        endpoint.control.read_message().await,
        ControlMessage::Joined(BOTH)
    );
    relay.joined().await.expect("joined");

    assert_eq!(relay.tunnel.restrict(BOTH), Some(BOTH));
    assert_eq!(relay.tunnel.restrict(VISITOR), Some(VISITOR));
    assert_eq!(
        endpoint.control.read_message().await,
        ControlMessage::Grants(VISITOR),
        "unchanged grants say nothing"
    );
    // Granted again, the role waits for the offer that this invites.
    assert_eq!(relay.tunnel.restrict(BOTH), Some(VISITOR));
    assert_eq!(
        endpoint.control.read_message().await,
        ControlMessage::Grants(BOTH)
    );
    // Nor does an Endpoint miss a role that went and came back before any of it was written.
    assert_eq!(relay.tunnel.restrict(PEER), Some(NONE));
    assert_eq!(relay.tunnel.restrict(BOTH), Some(NONE));
    for grants in [PEER, BOTH] {
        assert_eq!(
            endpoint.control.read_message().await,
            ControlMessage::Grants(grants)
        );
    }
    assert_eq!(
        ControlMessage::Grants(VISITOR).encode(),
        b"{\"type\":\"grants\",\"visitor\":true,\"peer\":false}\n"
    );
}

#[tokio::test]
async fn only_an_effective_visitor_host_offers_visitor_credit() {
    for (offer, effective) in [(PEER, PEER), (NONE, NONE), (BOTH, PEER), (VISITOR, NONE)] {
        let fixture = Fixture::new().expect("fixture");
        let budget = Arc::new(Semaphore::new(4));
        let (connection, relay, endpoint) =
            joined_pair(&fixture, offer, effective, budget.clone()).await;
        assert!(!relay.accepts_visitors());
        assert_eq!(relay.accepts_peers(), effective.peer);
        // Bypass the Relay's own gate: the Endpoint advertised no stream credit at all.
        assert!(
            timeout(Duration::from_millis(150), connection.open_bi())
                .await
                .is_err(),
            "{offer:?} acknowledged as {effective:?} offers no Visitor credit"
        );
        assert_eq!(budget.available_permits(), 4);
        assert_eq!(endpoint.availability(), effective);
    }
}

#[tokio::test]
async fn a_candidate_joins_only_the_expected_generation() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let relay = tokio::spawn(RelayTunnel::accept_join_with_timing(
        relay_connection,
        relay_hostname(),
        RelayRuntimeGeneration::generate(),
        TunnelTiming::default(),
    ));
    let budget = Arc::new(Semaphore::new(4));
    let endpoint = attempt(
        endpoint_connection,
        BOTH,
        Some(RelayRuntimeGeneration::generate()),
        budget.clone(),
        TunnelTiming::default(),
    );
    let error = finish(endpoint).await.err().expect("wrong generation");
    assert!(error.is_wrong_generation(), "{error:?}");
    assert!(
        finish(relay).await.is_err(),
        "no join ever reached the Relay"
    );
    assert_eq!(budget.available_permits(), 4);
}

#[tokio::test]
async fn an_attempt_abandoned_before_the_snapshot_never_joins() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let budget = Arc::new(Semaphore::new(4));
    let endpoint = attempt(
        endpoint_connection,
        BOTH,
        None,
        budget.clone(),
        TunnelTiming::default(),
    );
    let mut relay = raw_contract_relay(relay_connection).await;
    // A withdrawn hint drops its candidate like this.
    endpoint.abort();
    assert!(matches!(
        relay.control.read().await,
        ControlRead::Ended | ControlRead::Failed
    ));
    timeout(STEP, relay.session.closed())
        .await
        .expect("the connection ends");
    assert_eq!(budget.available_permits(), 4);
}

#[tokio::test]
async fn a_joined_candidate_holds_credit_until_released() {
    let fixture = Fixture::new().expect("fixture");
    let generation = RelayRuntimeGeneration::generate();
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let endpoint = attempt(
        endpoint_connection,
        VISITOR,
        Some(generation),
        Arc::new(Semaphore::new(4)),
        TunnelTiming::default(),
    );
    let relay = joining(relay_connection, generation).await;
    relay.tunnel.admit(VISITOR);
    relay.joined().await.expect("joined is written");
    let mut endpoint = finish(endpoint).await.expect("joins");
    assert!(
        relay
            .tunnel
            .open_tunnel_stream(Duration::from_millis(100))
            .await
            .is_err()
    );
    endpoint.release_credit();
    relay
        .tunnel
        .open_tunnel_stream(STEP)
        .await
        .expect("released credit admits a Visitor");
}

fn join_line(generation: RelayRuntimeGeneration, offer: Availability) -> String {
    format!(
        "{{\"type\":\"join\",\"generation\":\"{generation}\",\"visitor\":{},\"peer\":{}}}\n",
        offer.visitor, offer.peer
    )
}

/// A raw Endpoint whose contract CONNECT succeeded and whose control stream is open.
async fn raw_joining(connection: quinn::Connection) -> RawEndpoint {
    let session = connect_offering(connection, &[TUNNEL_CONTRACT])
        .await
        .expect("contract selected");
    assert_eq!(session.protocol(), Some(TUNNEL_CONTRACT));
    let (mut send, recv) = session.open_bi().await.expect("control stream");
    send.write_all(&kind_prefix(KIND_CONTROL))
        .await
        .expect("control kind");
    RawEndpoint {
        session,
        control: RawControl::new(send, recv),
    }
}

#[tokio::test]
async fn an_invalid_join_closes_the_connection_unjoined() {
    let generation = RelayRuntimeGeneration::generate();
    let other = RelayRuntimeGeneration::generate();
    for line in [
        // Another runtime than the one that received it.
        join_line(other, BOTH),
        "{\"type\":\"join\",\"visitor\":true,\"peer\":true}\n".to_owned(),
        format!("{{\"type\":\"join\",\"generation\":\"{generation}\",\"visitor\":true}}\n"),
        format!("{{\"type\":\"join\",\"generation\":\"{generation}\",\"visitor\":1,\"peer\":0}}\n"),
        "{\"type\":\"joined\",\"visitor\":true,\"peer\":true}\n".to_owned(),
        "{\"type\":\"withdraw\"}\n".to_owned(),
    ] {
        let fixture = Fixture::new().expect("fixture");
        let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
        let relay = tokio::spawn(RelayTunnel::accept_join_with_timing(
            relay_connection,
            relay_hostname(),
            generation,
            TunnelTiming::default(),
        ));
        let mut endpoint = raw_joining(endpoint_connection).await;
        endpoint.control.write(line.as_bytes()).await;
        assert!(finish(relay).await.is_err(), "{line}");
        let closed = timeout(STEP, endpoint.session.closed())
            .await
            .expect("Relay closes");
        assert_eq!(session_code(&closed), Some(1), "{line}: {closed:?}");
    }
}

/// A later `join` offers again once the last one is acknowledged. One sooner is a duplicate.
#[tokio::test]
async fn a_join_before_the_last_is_acknowledged_breaks_the_protocol() {
    let fixture = Fixture::new().expect("fixture");
    let generation = RelayRuntimeGeneration::generate();
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let relay = tokio::spawn(joining(relay_connection, generation));
    let mut endpoint = raw_joining(endpoint_connection).await;
    endpoint
        .control
        .write(join_line(generation, PEER).as_bytes())
        .await;
    let relay = finish(relay).await;
    endpoint
        .control
        .write(join_line(generation, BOTH).as_bytes())
        .await;
    let closed = timeout(STEP, endpoint.session.closed())
        .await
        .expect("Relay closes");
    assert_eq!(session_code(&closed), Some(1), "{closed:?}");
    relay.tunnel.admit(PEER);
    assert!(!relay.tunnel.accepts_peers());
}

#[tokio::test]
async fn an_invalid_acknowledgement_fails_the_endpoint_without_credit() {
    let generation = RelayRuntimeGeneration::generate();
    for (line, code) in [
        // Wider than the offer.
        ("{\"type\":\"joined\",\"visitor\":true,\"peer\":true}\n", 1),
        ("{\"type\":\"joined\",\"peer\":true}\n", 1),
        ("{\"type\":\"joined\",\"visitor\":false,\"peer\":null}\n", 1),
        ("{\"type\":\"close\",\"context\":1}\n", 1),
        ("{\"type\":\"drain\"}\n", 0),
    ] {
        let fixture = Fixture::new().expect("fixture");
        let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
        let budget = Arc::new(Semaphore::new(4));
        let endpoint = attempt(
            endpoint_connection,
            PEER,
            None,
            budget.clone(),
            TunnelTiming::default(),
        );
        let mut relay = raw_contract_relay(relay_connection).await;
        relay.control.send(&current(generation)).await;
        assert_eq!(
            relay.control.read_message().await,
            ControlMessage::Join {
                generation,
                offer: PEER
            }
        );
        relay.control.write(line.as_bytes()).await;
        assert!(finish(endpoint).await.is_err(), "{line}");
        let closed = timeout(STEP, relay.session.closed())
            .await
            .expect("Endpoint closes");
        assert_eq!(session_code(&closed), Some(code), "{line}: {closed:?}");
        assert_eq!(budget.available_permits(), 4);
    }
}

async fn raw_contract_relay(connection: quinn::Connection) -> RawRelay {
    let request = timeout(STEP, web_transport_quinn::Request::accept(connection))
        .await
        .expect("CONNECT arrives")
        .expect("valid CONNECT");
    let session = request
        .respond(ConnectResponse::default().with_protocol(TUNNEL_CONTRACT))
        .await
        .expect("session accepted");
    let (send, mut recv) = timeout(STEP, session.accept_bi())
        .await
        .expect("control stream arrives")
        .expect("control stream");
    assert_eq!(read_varint(&mut recv).await.expect("kind"), KIND_CONTROL);
    RawRelay {
        session,
        control: RawControl::new(send, recv),
    }
}

#[tokio::test]
async fn a_hint_published_during_the_join_survives_into_the_joined_connection() {
    let fixture = Fixture::new().expect("fixture");
    let events = RelayTunnelEvents::new(RelayRuntimeGeneration::generate());
    let replacement = RelayRuntimeGeneration::generate();
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let endpoint = attempt(
        endpoint_connection,
        PEER,
        None,
        no_credit(),
        TunnelTiming::default(),
    );
    let relay = joining(relay_connection, events.clone()).await;
    let written = relay.tunnel.control_writes();
    events.set_replacement_generation(Some(replacement));
    timeout(STEP, async {
        while relay.tunnel.control_writes() == written {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the new snapshot goes out before `joined`");
    relay.tunnel.admit(PEER);
    let endpoint = finish(endpoint).await.expect("joins");
    assert_eq!(
        endpoint.replacement_hint().borrow().generation,
        Some(replacement)
    );
}

#[tokio::test]
async fn one_deadline_covers_every_stage_of_the_join() {
    // A Relay that never acknowledges.
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let budget = Arc::new(Semaphore::new(4));
    let endpoint = attempt(
        endpoint_connection,
        BOTH,
        None,
        budget.clone(),
        fast_timing(),
    );
    let relay = joining(relay_connection, RelayRuntimeGeneration::generate()).await;
    assert!(matches!(
        finish(endpoint).await,
        Err(TunnelError::InitialStateTimeout)
    ));
    assert_eq!(budget.available_permits(), 4);
    timeout(STEP, relay.tunnel.closed()).await.expect("closed");
    assert!(!relay.tunnel.has_open_session());

    // An Endpoint that never joins.
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let relay = tokio::spawn(RelayTunnel::accept_join_with_timing(
        relay_connection,
        relay_hostname(),
        RelayRuntimeGeneration::generate(),
        fast_timing(),
    ));
    let endpoint = raw_joining(endpoint_connection).await;
    assert!(matches!(
        finish(relay).await,
        Err(TunnelError::InitialStateTimeout)
    ));
    timeout(STEP, endpoint.session.closed())
        .await
        .expect("Relay closes");
}

#[test]
fn the_default_deadline_is_sixty_seconds() {
    assert_eq!(
        TunnelTiming::default().initial_state_deadline,
        Duration::from_secs(60)
    );
}

#[tokio::test]
async fn a_withdrawal_waits_for_a_new_offer_the_relay_has_half_of() {
    let fixture = Fixture::new().expect("fixture");
    let generation = RelayRuntimeGeneration::generate();
    // Less than one `join`, so a Relay that does not read leaves the rest of it unsent.
    let mut transport = crate::tunnel::config::server_transport_config();
    transport.stream_receive_window(48_u32.into());
    let mut config = fixture.server_config.clone();
    config.transport_config(Arc::new(transport));
    fixture.relay_endpoint.set_server_config(Some(config));
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let endpoint = attempt(
        endpoint_connection,
        PEER,
        None,
        no_credit(),
        TunnelTiming::default(),
    );
    let mut relay = raw_contract_relay(relay_connection).await;
    relay.control.send(&current(generation)).await;
    let join = |offer| ControlMessage::Join { generation, offer };
    assert_eq!(relay.control.read_message().await, join(PEER));
    let joined = b"{\"type\":\"joined\",\"visitor\":false,\"peer\":true}\n";
    relay.control.write(joined).await;
    let endpoint = finish(endpoint).await.expect("joins");
    let hosted = tokio::sync::watch::Sender::new(BOTH);
    let following = tokio::spawn({
        let (hosting, hosted) = (endpoint.hosting(), hosted.subscribe());
        async move { hosting.follow(hosted).await }
    });
    sleep(Duration::from_millis(100)).await;

    let withdrawal = tokio::spawn(endpoint.withdrawal());
    sleep(Duration::from_millis(100)).await;

    assert_eq!(relay.control.read_message().await, join(BOTH));
    assert_eq!(relay.control.read_message().await, ControlMessage::Withdraw);
    finish(following).await;
    relay.control.send(&ControlMessage::Drain).await;
    let outcome = finish(withdrawal).await;
    assert_eq!(outcome, crate::tunnel::WithdrawalOutcome::Confirmed);
}
