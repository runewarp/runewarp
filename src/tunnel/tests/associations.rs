//! Visitor associations over Tunnel datagrams.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::super::association::{AssociationLimits, decode_datagram, encode_datagram};
use super::super::control::{AssociationCloseReason, AssociationRejectReason, ControlMessage};
use super::super::relay_association::{
    AssociationEnd, OpenAssociationError, RelayAssociationEvents,
};
use super::*;
use crate::PublicHostname;

fn hostname(value: &str) -> PublicHostname {
    PublicHostname::try_from(value).expect("hostname")
}

/// Records what a Relay association hears from its connection.
struct Recorder {
    datagrams: mpsc::UnboundedSender<Bytes>,
    ended: mpsc::UnboundedSender<AssociationEnd>,
}

struct Heard {
    datagrams: mpsc::UnboundedReceiver<Bytes>,
    ended: mpsc::UnboundedReceiver<AssociationEnd>,
}

impl RelayAssociationEvents for Recorder {
    fn datagram(&self, payload: Bytes) {
        let _ = self.datagrams.send(payload);
    }

    fn ended(&self, end: AssociationEnd) {
        let _ = self.ended.send(end);
    }
}

fn recorder() -> (Arc<Recorder>, Heard) {
    let (datagrams, heard_datagrams) = mpsc::unbounded_channel();
    let (ended, heard_ended) = mpsc::unbounded_channel();
    (
        Arc::new(Recorder { datagrams, ended }),
        Heard {
            datagrams: heard_datagrams,
            ended: heard_ended,
        },
    )
}

impl Heard {
    async fn datagram(&mut self) -> Bytes {
        timeout(STEP, self.datagrams.recv())
            .await
            .expect("datagram arrives")
            .expect("datagram")
    }

    async fn end(&mut self) -> AssociationEnd {
        timeout(STEP, self.ended.recv())
            .await
            .expect("association ends")
            .expect("end")
    }
}

/// Production peers. The fixture comes back too: its QUIC endpoints must outlive the connections.
async fn production_pair(limits: AssociationLimits) -> (Fixture, RelayTunnel, EndpointTunnel) {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let hostname = relay_hostname();
    let (relay, endpoint) = timeout(STEP, async {
        tokio::join!(
            RelayTunnel::establish_with(
                relay_connection,
                relay_hostname(),
                RelayRuntimeGeneration::generate(),
                fast_timing(),
                limits,
            ),
            EndpointTunnel::establish_with_association_limits(
                endpoint_connection,
                &hostname,
                no_credit(),
                fast_timing(),
                limits,
            ),
        )
    })
    .await
    .expect("establishment finishes");
    (fixture, relay.expect("Relay"), endpoint.expect("Endpoint"))
}

async fn accept(endpoint: &mut EndpointTunnel) -> super::super::EndpointAssociation {
    match timeout(STEP, endpoint.accept_visitor())
        .await
        .expect("association arrives")
    {
        Some(super::super::EndpointVisitor::Association(association)) => association,
        _ => panic!("expected an association"),
    }
}

/// Session 0's datagrams start with its ID, `0x00`, then the context ID and one Visitor payload.
#[tokio::test]
async fn datagrams_use_session_zero_and_a_varint_context() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let endpoint_raw = endpoint_connection.clone();
    let (relay, _endpoint) = tokio::join!(
        RawRelay::accept(relay_connection),
        RawEndpoint::connect(endpoint_connection)
    );

    relay
        .session
        .send_datagram(encode_datagram(7, b"visitor"))
        .expect("send");
    let wire = timeout(STEP, endpoint_raw.read_datagram())
        .await
        .expect("datagram arrives")
        .expect("datagram");
    assert_eq!(&wire[..], b"\x00\x07visitor");

    endpoint_raw
        .send_datagram(Bytes::from_static(b"\x00\x80\x00\x40\x00backend"))
        .expect("send");
    let payload = timeout(STEP, relay.session.read_datagram())
        .await
        .expect("datagram arrives")
        .expect("datagram");
    assert_eq!(
        decode_datagram(payload),
        Some((0x4000, Bytes::from_static(b"backend")))
    );
}

#[tokio::test]
async fn the_relay_opens_associations_in_order_and_datagrams_flow_both_ways() {
    let (_fixture, relay, mut endpoint) = production_pair(AssociationLimits::default()).await;
    let (first_events, mut first) = recorder();
    let (second_events, mut second) = recorder();
    let first_association = relay
        .open_association(hostname("one.example.test"), first_events)
        .expect("first opens");
    let second_association = relay
        .open_association(hostname("two.example.test"), second_events)
        .expect("second opens");
    assert_eq!(
        (first_association.context(), second_association.context()),
        (1, 2)
    );
    assert_eq!(relay.association_count(), 2);

    // Datagrams follow `open` at once, with no accept.
    first_association.send(b"to-one").expect("send");
    second_association.send(b"to-two").expect("send");
    let mut one = accept(&mut endpoint).await;
    let mut two = accept(&mut endpoint).await;
    assert_eq!(one.hostname().as_str(), "one.example.test");
    assert_eq!(two.hostname().as_str(), "two.example.test");
    assert_eq!(
        timeout(STEP, one.recv()).await.expect("recv"),
        Some(Bytes::from_static(b"to-one"))
    );
    assert_eq!(
        timeout(STEP, two.recv()).await.expect("recv"),
        Some(Bytes::from_static(b"to-two"))
    );

    two.send(b"from-two").expect("send");
    one.send(b"from-one").expect("send");
    assert_eq!(&second.datagram().await[..], b"from-two");
    assert_eq!(&first.datagram().await[..], b"from-one");
}

#[tokio::test]
async fn an_endpoint_reject_ends_only_its_live_association() {
    let (_fixture, relay, mut endpoint) = production_pair(AssociationLimits::default()).await;
    let (events, mut heard) = recorder();
    let _association = relay
        .open_association(hostname("app.example.test"), events)
        .expect("opens");
    accept(&mut endpoint)
        .await
        .reject(AssociationRejectReason::NoService);
    assert_eq!(
        heard.end().await,
        AssociationEnd::Rejected(AssociationRejectReason::NoService)
    );
    assert_eq!(relay.association_count(), 0);
    assert!(relay.accepts_associations());
}

#[tokio::test]
async fn a_late_reject_is_ignored_and_a_live_one_on_another_context_is_not_touched() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let (relay, (mut raw, _)) = tokio::join!(
        RelayTunnel::establish_with_timing(
            relay_connection,
            relay_hostname(),
            RelayRuntimeGeneration::generate(),
            fast_timing(),
        ),
        RawEndpoint::joined(endpoint_connection),
    );
    let relay = relay.expect("Relay");
    let (retired_events, mut retired) = recorder();
    let (live_events, mut live) = recorder();
    let first = relay
        .open_association(hostname("a.example.test"), retired_events)
        .expect("opens");
    let _second = relay
        .open_association(hostname("b.example.test"), live_events)
        .expect("opens");
    first.close(AssociationCloseReason::Idle);
    for expected in [
        ControlMessage::AssociationOpen {
            context: 1,
            hostname: hostname("a.example.test"),
        },
        ControlMessage::AssociationOpen {
            context: 2,
            hostname: hostname("b.example.test"),
        },
        ControlMessage::AssociationClose {
            context: 1,
            reason: AssociationCloseReason::Idle,
        },
    ] {
        assert_eq!(raw.control.read_message().await, expected);
    }
    // The Endpoint's reject for context 1 crossed the Relay's close: ignored.
    raw.control
        .send(&ControlMessage::AssociationReject {
            context: 1,
            reason: AssociationRejectReason::NoService,
        })
        .await;
    // A reject for a context the Relay never issued is ignored too.
    raw.control
        .send(&ControlMessage::AssociationReject {
            context: 9,
            reason: AssociationRejectReason::Unavailable,
        })
        .await;
    raw.session
        .send_datagram(encode_datagram(2, b"still-live"))
        .expect("send");
    assert_eq!(&live.datagram().await[..], b"still-live");
    assert!(retired.ended.try_recv().is_err());
    assert_eq!(relay.association_count(), 1);
    assert!(relay.accepts_associations());
}

#[tokio::test]
async fn a_close_in_either_direction_ends_the_association_on_both_peers() {
    let (_fixture, relay, mut endpoint) = production_pair(AssociationLimits::default()).await;
    let (events, mut heard) = recorder();
    let from_relay = relay
        .open_association(hostname("a.example.test"), events)
        .expect("opens");
    let mut at_endpoint = accept(&mut endpoint).await;
    from_relay.close(AssociationCloseReason::Idle);
    assert_eq!(timeout(STEP, at_endpoint.recv()).await.expect("recv"), None);
    assert_eq!(relay.association_count(), 0);

    let (events, mut closing) = recorder();
    let _second = relay
        .open_association(hostname("b.example.test"), events)
        .expect("opens");
    accept(&mut endpoint)
        .await
        .close(AssociationCloseReason::Backend);
    assert_eq!(closing.end().await, AssociationEnd::Closed);
    assert_eq!(relay.association_count(), 0);
    assert!(
        heard.ended.try_recv().is_err(),
        "a local close is not echoed"
    );
}

#[tokio::test]
async fn datagrams_that_overtake_their_open_are_held_briefly() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let (mut raw, mut endpoint) = endpoint_against_raw_relay(
        relay_connection,
        endpoint_connection,
        &current(RelayRuntimeGeneration::generate()),
    )
    .await;
    for index in 0..10_u8 {
        raw.session
            .send_datagram(encode_datagram(1, &[index]))
            .expect("send");
    }
    raw.session
        .send_datagram(encode_datagram(2, b"expires"))
        .expect("send");
    let held = timeout(STEP, async {
        while endpoint.held_early_datagrams() < 9 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(held.is_ok(), "eight for context 1 and one for context 2");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(endpoint.held_early_datagrams(), 9);

    raw.control
        .send(&ControlMessage::AssociationOpen {
            context: 1,
            hostname: hostname("a.example.test"),
        })
        .await;
    let mut association = accept(&mut endpoint).await;
    for index in 0..8_u8 {
        assert_eq!(
            timeout(STEP, association.recv()).await.expect("recv"),
            Some(Bytes::copy_from_slice(&[index]))
        );
    }
    assert!(
        timeout(Duration::from_millis(100), association.recv())
            .await
            .is_err(),
        "no more than eight are held"
    );

    // Context 2's datagram waited over a second: its open finds nothing.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    raw.control
        .send(&ControlMessage::AssociationOpen {
            context: 2,
            hostname: hostname("b.example.test"),
        })
        .await;
    let mut late = accept(&mut endpoint).await;
    assert!(
        timeout(Duration::from_millis(100), late.recv())
            .await
            .is_err()
    );
    assert_eq!(endpoint.held_early_datagrams(), 0);
}

#[tokio::test]
async fn a_rejected_association_discards_its_held_datagrams() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let (mut raw, mut endpoint) = endpoint_against_raw_relay(
        relay_connection,
        endpoint_connection,
        &current(RelayRuntimeGeneration::generate()),
    )
    .await;
    raw.session
        .send_datagram(encode_datagram(1, b"early"))
        .expect("send");
    timeout(STEP, async {
        while endpoint.held_early_datagrams() < 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("held");
    raw.control
        .send(&ControlMessage::AssociationOpen {
            context: 1,
            hostname: hostname("a.example.test"),
        })
        .await;
    accept(&mut endpoint)
        .await
        .reject(AssociationRejectReason::Unavailable);
    assert_eq!(
        raw.control.read_message().await,
        ControlMessage::AssociationReject {
            context: 1,
            reason: AssociationRejectReason::Unavailable,
        }
    );
    // Datagrams for a context below the high-water mark that is not live drop.
    raw.session
        .send_datagram(encode_datagram(1, b"late"))
        .expect("send");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(endpoint.held_early_datagrams(), 0);
}

#[tokio::test]
async fn an_open_out_of_order_is_a_protocol_error() {
    let fixture = Fixture::new().expect("fixture");
    for (opens, closes) in [(&[2][..], &[][..]), (&[1, 1], &[]), (&[1], &[2])] {
        let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
        let (mut raw, endpoint) = endpoint_against_raw_relay(
            relay_connection,
            endpoint_connection,
            &current(RelayRuntimeGeneration::generate()),
        )
        .await;
        for &context in opens {
            raw.control
                .send(&ControlMessage::AssociationOpen {
                    context,
                    hostname: hostname("a.example.test"),
                })
                .await;
        }
        for &context in closes {
            raw.control
                .send(&ControlMessage::AssociationClose {
                    context,
                    reason: AssociationCloseReason::Idle,
                })
                .await;
        }
        let closed = timeout(STEP, raw.session.closed())
            .await
            .expect("Endpoint closes");
        assert_eq!(session_code(&closed), Some(1), "{opens:?} {closes:?}");
        drop(endpoint);
    }
}

#[tokio::test]
async fn connection_loss_ends_every_association_on_both_peers() {
    let (_fixture, relay, mut endpoint) = production_pair(AssociationLimits::default()).await;
    let (events, mut heard) = recorder();
    let _association = relay
        .open_association(hostname("a.example.test"), events)
        .expect("opens");
    let mut at_endpoint = accept(&mut endpoint).await;
    relay.close(b"lost");
    assert_eq!(heard.end().await, AssociationEnd::ConnectionLost);
    assert_eq!(timeout(STEP, at_endpoint.recv()).await.expect("recv"), None);
    assert_eq!(relay.association_count(), 0);
    let (events, _heard) = recorder();
    assert_eq!(
        relay
            .open_association(hostname("b.example.test"), events)
            .err(),
        Some(OpenAssociationError::Closed)
    );
}

#[tokio::test]
async fn an_exhausted_connection_opens_no_more_associations_but_keeps_its_live_ones() {
    let limits = AssociationLimits { max_context: 2 };
    let (_fixture, relay, mut endpoint) = production_pair(limits).await;
    let mut hint = endpoint.replacement_hint();
    let (first_events, mut first) = recorder();
    let (second_events, _second) = recorder();
    let (third_events, _third) = recorder();
    let _one = relay
        .open_association(hostname("a.example.test"), first_events)
        .expect("opens");
    assert!(!hint.borrow().exhausted);
    let _two = relay
        .open_association(hostname("b.example.test"), second_events)
        .expect("opens");
    assert!(!relay.accepts_associations());
    assert_eq!(
        relay
            .open_association(hostname("c.example.test"), third_events)
            .err(),
        Some(OpenAssociationError::Exhausted)
    );
    let at_endpoint = accept(&mut endpoint).await;
    timeout(STEP, hint.wait_for(|hint| hint.exhausted))
        .await
        .expect("Endpoint sees the last context")
        .expect("watch");
    at_endpoint.send(b"still-running").expect("send");
    assert_eq!(&first.datagram().await[..], b"still-running");
}

#[tokio::test]
async fn a_withdrawn_or_sealed_connection_opens_no_associations() {
    let (_fixture, relay, endpoint) = production_pair(AssociationLimits::default()).await;
    let _withdrawal = tokio::spawn(endpoint.withdrawal());
    timeout(STEP, async {
        while relay.accepts_visitors() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("withdrawal commits");
    let (events, _heard) = recorder();
    assert!(!relay.accepts_associations());
    assert_eq!(
        relay
            .open_association(hostname("a.example.test"), events)
            .err(),
        Some(OpenAssociationError::Closed)
    );
}

#[tokio::test]
async fn oversized_payloads_are_refused_before_sending() {
    let (_fixture, relay, mut endpoint) = production_pair(AssociationLimits::default()).await;
    let (events, _heard) = recorder();
    let association = relay
        .open_association(hostname("a.example.test"), events)
        .expect("opens");
    let at_endpoint = accept(&mut endpoint).await;
    let too_large = vec![0; relay.max_association_payload() + 1];
    assert_eq!(
        association.send(&too_large),
        Err(super::super::AssociationSendError::TooLarge)
    );
    let too_large = vec![0; at_endpoint.max_payload() + 1];
    assert_eq!(
        at_endpoint.send(&too_large),
        Err(super::super::AssociationSendError::TooLarge)
    );
    association
        .send(&vec![0; relay.max_association_payload()])
        .expect("fits");
}

/// Withdrawal, as after exhaustion, lets live associations run on: `drain` waits for them.
#[tokio::test]
async fn a_withdrawn_connection_drains_only_after_its_associations_end() {
    let (_fixture, relay, mut endpoint) = production_pair(AssociationLimits::default()).await;
    let (events, mut heard) = recorder();
    let association = relay
        .open_association(hostname("a.example.test"), events)
        .expect("opens");
    let at_endpoint = accept(&mut endpoint).await;
    let mut withdrawal = tokio::spawn(endpoint.withdrawal());
    timeout(STEP, async {
        while relay.accepts_visitors() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("withdrawal commits");
    at_endpoint.send(b"still-running").expect("send");
    assert_eq!(&heard.datagram().await[..], b"still-running");
    assert!(
        timeout(Duration::from_millis(100), &mut withdrawal)
            .await
            .is_err(),
        "drain waits for the live association"
    );

    association.close(AssociationCloseReason::Idle);
    assert_eq!(
        timeout(STEP, withdrawal)
            .await
            .expect("withdrawal finishes")
            .expect("withdrawal task"),
        super::super::WithdrawalOutcome::Confirmed
    );
}
