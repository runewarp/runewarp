//! Link setup and teardown as raw Endpoints see it on the control stream and in datagrams.

use super::*;

/// A caller and a host that both speak the wire themselves.
struct Wire {
    harness: Harness,
    caller_key: GeneratedEndpointIdentity,
    host_key: GeneratedEndpointIdentity,
    caller: RawPeer,
    host: RawPeer,
}

fn policy(
    caller: &GeneratedEndpointIdentity,
    host: &GeneratedEndpointIdentity,
) -> [(RelayTunnelConfig, PeerPolicy); 1] {
    [tunnel("home", None, &[host], Some(&[caller]))]
}

impl Wire {
    async fn new() -> Self {
        let (caller_key, host_key) = (key(), key());
        let harness = Harness::new(&policy(&caller_key, &host_key));
        let caller = harness.join_raw(&caller_key, NONE).await;
        let host = harness.join_raw(&host_key, PEER).await;
        Self {
            harness,
            caller_key,
            host_key,
            caller,
            host,
        }
    }

    fn open(&self, request: u64) -> String {
        open_line(request, &self.host_key, 5_000)
    }

    fn offer(&self, context: u64) -> String {
        format!(
            r#"{{"type":"offer","context":{context},"caller":"{}"}}"#,
            self.caller_key.endpoint_identity
        )
    }

    /// Open `request` up to the point where the host has read its offer.
    async fn offered(&mut self, request: u64, context: u64) {
        self.caller.wire.send(&self.open(request)).await;
        assert_eq!(self.host.wire.line().await, self.offer(context));
    }

    async fn accept(&mut self, context: u64) {
        self.host.wire.send(&accept_line(context)).await;
    }

    async fn link(&mut self, request: u64, called: u64, hosted: u64) {
        self.offered(request, hosted).await;
        self.accept(hosted).await;
        assert_eq!(
            self.caller.wire.line().await,
            format!(r#"{{"type":"opened","request":{request},"context":{called}}}"#)
        );
    }
}

pub(super) fn open_line(
    request: u64,
    target: &GeneratedEndpointIdentity,
    timeout_ms: u64,
) -> String {
    format!(
        "{{\"type\":\"open\",\"request\":{request},\"target\":\"{}\",\"timeout_ms\":{timeout_ms}}}\n",
        target.endpoint_identity
    )
}

pub(super) fn accept_line(context: u64) -> String {
    format!("{{\"type\":\"accept\",\"context\":{context}}}\n")
}

pub(super) fn cancel_line(request: u64) -> String {
    format!("{{\"type\":\"cancel\",\"request\":{request}}}\n")
}

pub(super) fn close_line(context: u64) -> String {
    format!("{{\"type\":\"close\",\"context\":{context}}}\n")
}

pub(super) fn closed(context: u64) -> String {
    close_line(context).trim_end().to_owned()
}

pub(super) fn failed(request: u64, reason: &str) -> String {
    format!(r#"{{"type":"failed","request":{request},"reason":"{reason}"}}"#)
}

async fn closes_with(peer: &RawPeer, reason: &str) {
    use web_transport_quinn::{SessionError, WebTransportError};
    match peer.wire.closed().await {
        SessionError::WebTransportError(WebTransportError::Closed(code, text)) => {
            assert_eq!((code, text.as_str()), (1, reason));
        }
        error => panic!("expected a protocol close, got {error:?}"),
    }
}

#[tokio::test]
async fn the_relay_joins_two_contexts_and_rewrites_nothing_else() {
    let mut wire = Wire::new().await;
    // Let the two sides number the same link differently, the host at the widest encoding.
    wire.host.relay_side.spend_ids_through((1 << 14) - 1);
    wire.link(7, 1, 1 << 14).await;

    let packet: Vec<u8> = (0..LINK_PACKET).map(|byte| byte as u8).collect();
    let called = [&[1][..], &packet].concat();
    let hosted = [&[0x80, 0, 0x40, 0][..], &packet].concat();
    wire.caller.wire.send_datagram(&called);
    assert_eq!(
        wire.host.wire.datagram(STEP).await.as_deref(),
        Some(&hosted[..])
    );
    wire.host.wire.send_datagram(&hosted);
    assert_eq!(
        wire.caller.wire.datagram(STEP).await.as_deref(),
        Some(&called[..])
    );
    // Once each.
    assert_eq!(wire.host.wire.datagram(BRIEF).await, None);
    assert_eq!(wire.caller.wire.datagram(BRIEF).await, None);
}

#[tokio::test]
async fn concurrent_requests_are_answered_in_any_order() {
    let mut wire = Wire::new().await;
    let opens: String = (1..=3).map(|request| wire.open(request)).collect();
    wire.caller.wire.send(&opens).await;
    for context in 1..=3 {
        assert_eq!(wire.host.wire.line().await, wire.offer(context));
    }
    wire.accept(3).await;
    assert_eq!(
        wire.caller.wire.line().await,
        r#"{"type":"opened","request":3,"context":1}"#
    );
    wire.host
        .wire
        .send("{\"type\":\"reject\",\"context\":1,\"reason\":\"busy\"}\n")
        .await;
    assert_eq!(wire.caller.wire.line().await, failed(1, "busy"));
    wire.accept(2).await;
    assert_eq!(
        wire.caller.wire.line().await,
        r#"{"type":"opened","request":2,"context":2}"#
    );
    // Each caller context leads to its own host context.
    wire.caller.wire.send_datagram(b"\x01for three");
    wire.caller.wire.send_datagram(b"\x02for two");
    let mut arrived = [
        wire.host.wire.datagram(STEP).await.expect("arrives"),
        wire.host.wire.datagram(STEP).await.expect("arrives"),
    ];
    arrived.sort();
    assert_eq!(arrived, [&b"\x02for two"[..], b"\x03for three"]);
}

#[tokio::test]
async fn nothing_passes_before_the_link_is_open() {
    let mut wire = Wire::new().await;
    wire.offered(1, 1).await;
    wire.host.wire.send_datagram(b"\x01early");
    wire.caller.wire.send_datagram(b"\x01early");
    assert_eq!(wire.caller.wire.datagram(BRIEF).await, None);
    assert_eq!(wire.host.wire.datagram(BRIEF).await, None);
    wire.accept(1).await;
    wire.caller.wire.line().await;
    wire.caller.wire.send_datagram(b"\x01now");
    assert_eq!(
        wire.host.wire.datagram(STEP).await.as_deref(),
        Some(&b"\x01now"[..])
    );
}

#[tokio::test]
async fn a_cancelled_request_fails_once_and_its_late_acceptance_changes_nothing() {
    let mut wire = Wire::new().await;
    wire.offered(1, 1).await;
    wire.caller
        .wire
        .send(&[cancel_line(1), cancel_line(1)].concat())
        .await;
    assert_eq!(wire.caller.wire.line().await, failed(1, "cancelled"));
    assert_eq!(wire.host.wire.line().await, closed(1));
    // The acceptance was already on its way.
    wire.accept(1).await;
    wire.host.wire.send_datagram(b"\x01late");
    assert_eq!(wire.caller.wire.datagram(BRIEF).await, None);
    wire.link(2, 1, 2).await;
}

#[tokio::test]
async fn a_cancel_that_crosses_opened_leaves_the_caller_to_close_the_link() {
    let mut wire = Wire::new().await;
    wire.link(1, 1, 1).await;
    wire.caller.wire.send(&cancel_line(1)).await;
    // Ignored: the link is there until somebody closes it.
    wire.caller.wire.send_datagram(b"\x01still");
    assert!(wire.host.wire.datagram(STEP).await.is_some());
    wire.caller.wire.send(&close_line(1)).await;
    assert_eq!(wire.host.wire.line().await, closed(1));
    wire.link(2, 2, 2).await;
}

#[tokio::test]
async fn either_side_retires_both_and_nothing_passes_afterwards() {
    let mut wire = Wire::new().await;
    wire.link(1, 1, 1).await;
    wire.link(2, 2, 2).await;

    // The caller closes the first link, twice, and keeps sending.
    wire.caller
        .wire
        .send(&[close_line(1), close_line(1)].concat())
        .await;
    assert_eq!(wire.host.wire.line().await, closed(1));
    wire.caller.wire.send_datagram(b"\x01stale");
    wire.host.wire.send_datagram(b"\x01stale");
    // Both close at once: the host's own close may cross the Relay's.
    wire.host.wire.send(&close_line(1)).await;

    // The host closes the second one.
    wire.host.wire.send(&close_line(2)).await;
    assert_eq!(wire.caller.wire.line().await, closed(2));
    wire.caller.wire.send_datagram(b"\x02stale");
    wire.host.wire.send_datagram(b"\x02stale");
    assert_eq!(wire.host.wire.datagram(BRIEF).await, None);
    assert_eq!(wire.caller.wire.datagram(BRIEF).await, None);

    // Neither ID comes back.
    wire.link(3, 3, 3).await;
    wire.caller.wire.send_datagram(b"\x03fresh");
    assert_eq!(
        wire.host.wire.datagram(STEP).await.as_deref(),
        Some(&b"\x03fresh"[..])
    );
}

#[tokio::test]
async fn losing_one_connection_closes_the_link_on_the_other() {
    let mut wire = Wire::new().await;
    wire.link(1, 1, 1).await;
    wire.offered(2, 2).await;
    let Wire {
        caller, mut host, ..
    } = wire;
    drop(caller);
    let mut lines = [host.wire.line().await, host.wire.line().await];
    lines.sort();
    assert_eq!(lines, [closed(1), closed(2)]);
}

#[tokio::test]
async fn one_connection_can_call_its_own_key() {
    let dual = key();
    let harness = Harness::new(&policy(&dual, &dual));
    let mut peer = harness.join_raw(&dual, PEER).await;
    peer.wire.send(&open_line(1, &dual, 5_000)).await;
    assert!(peer.wire.line().await.starts_with(r#"{"type":"offer","#));
    peer.wire.send(&accept_line(1)).await;
    assert_eq!(
        peer.wire.line().await,
        r#"{"type":"opened","request":1,"context":2}"#
    );
    peer.wire.send_datagram(b"\x02there");
    assert_eq!(
        peer.wire.datagram(STEP).await.as_deref(),
        Some(&b"\x01there"[..])
    );
    peer.wire.send(&close_line(2)).await;
    assert_eq!(peer.wire.line().await, closed(1));
}

#[tokio::test]
async fn a_caller_that_breaks_the_protocol_loses_its_connection_and_links() {
    let target = key();
    let open = |request| open_line(request, &target, 5_000);
    let offer = format!(
        "{{\"type\":\"offer\",\"context\":9,\"caller\":\"{}\"}}\n",
        target.endpoint_identity
    );
    for (lines, reason) in [
        (open(1), "request-reused"),
        ([open(3), open(2)].concat(), "request-reused"),
        (cancel_line(9), "unknown-request"),
        (close_line(9), "unknown-context"),
        // Only the Relay says these.
        (
            "{\"type\":\"opened\",\"request\":1,\"context\":1}\n".to_owned(),
            "unexpected-control-message",
        ),
        (
            format!("{}\n", failed(1, "busy")),
            "unexpected-control-message",
        ),
        (offer, "unexpected-control-message"),
    ] {
        let mut wire = Wire::new().await;
        wire.link(1, 1, 1).await;
        wire.caller.wire.send(&lines).await;
        closes_with(&wire.caller, reason).await;
        assert_eq!(wire.host.wire.line().await, closed(1), "{lines}");
    }
}

#[tokio::test]
async fn a_request_before_the_join_breaks_the_protocol() {
    let (caller, host) = (key(), key());
    let harness = Harness::new(&policy(&caller, &host));
    let (_quic, connection) = harness.dial(&caller, None).await.expect("handshake");
    let mut early = RawJoin::connect(connection, &relay_hostname()).await;
    early.send(&open_line(1, &host, 5_000)).await;
    early.closed().await;
    assert!(matches!(harness.refusal().await, JoinRefusal::Failed(_)));
}

/// Something that ends a link's eligibility while its offer waits for the host.
enum Change {
    Revoked,
    HostingWithdrawn,
    CallerWithdrawn,
    CallerPathShrank,
    HostPathShrank,
    CallerSpent,
    RelayStopping,
}

#[tokio::test]
async fn everything_is_checked_again_when_the_host_accepts() {
    for (change, reason) in [
        (Change::Revoked, "unavailable"),
        (Change::HostingWithdrawn, "unavailable"),
        (Change::CallerWithdrawn, "unavailable"),
        (Change::CallerPathShrank, "too_small"),
        (Change::HostPathShrank, "too_small"),
        (Change::CallerSpent, "unavailable"),
        (Change::RelayStopping, "unavailable"),
    ] {
        let mut wire = Wire::new().await;
        wire.offered(1, 1).await;
        match change {
            Change::Revoked => {
                // Another Tunnel still names the caller, so only this grant goes.
                let (other, dead) = (key(), key());
                wire.harness
                    .replace(&[
                        tunnel("home", None, &[&wire.host_key], Some(&[&other])),
                        tunnel("else", None, &[&dead], Some(&[&wire.caller_key])),
                    ])
                    .await;
            }
            Change::HostingWithdrawn => wire.host.wire.send("{\"type\":\"withdraw\"}\n").await,
            Change::CallerWithdrawn => wire.caller.wire.send("{\"type\":\"withdraw\"}\n").await,
            Change::CallerPathShrank => wire.caller.relay_side.limit_packets(LINK_PACKET - 1),
            Change::HostPathShrank => wire.host.relay_side.limit_packets(LINK_PACKET - 1),
            Change::CallerSpent => wire.caller.relay_side.spend_ids_through((1 << 30) - 1),
            Change::RelayStopping => wire.harness.router.stop_accepting_new_work(),
        }
        wire.accept(1).await;
        assert_eq!(wire.caller.wire.line().await, failed(1, reason));
        // A withdrawing host needs no telling: its own connection refused the offer already.
        assert_eq!(wire.host.wire.line().await, closed(1), "{reason}");
        wire.host.wire.send_datagram(b"\x01late");
        assert_eq!(wire.caller.wire.datagram(BRIEF).await, None);
    }
}

#[tokio::test]
async fn the_last_context_of_a_connection_still_carries_a_link() {
    let mut wire = Wire::new().await;
    let last = (1 << 30) - 1;
    wire.caller.relay_side.spend_ids_through(last - 1);
    wire.link(1, last, 1).await;
    wire.caller.wire.send_datagram(b"\xbf\xff\xff\xfflast");
    assert_eq!(
        wire.host.wire.datagram(STEP).await.as_deref(),
        Some(&b"\x01last"[..])
    );
    wire.caller.wire.send(&wire.open(2)).await;
    assert_eq!(wire.host.wire.line().await, wire.offer(2));
    wire.accept(2).await;
    assert_eq!(wire.caller.wire.line().await, failed(2, "unavailable"));

    // A host without a context left is as good as offline.
    let mut wire = Wire::new().await;
    wire.host.relay_side.spend_ids_through(last);
    wire.caller.wire.send(&wire.open(1)).await;
    assert_eq!(wire.caller.wire.line().await, failed(1, "unavailable"));
}

#[tokio::test]
async fn a_packet_too_large_for_the_other_leg_is_dropped_whole() {
    let mut wire = Wire::new().await;
    wire.link(1, 1, 1).await;
    wire.host.relay_side.limit_packets(100);
    let packet = [7; 101];
    wire.caller
        .wire
        .send_datagram(&[&[1][..], &packet].concat());
    wire.caller
        .wire
        .send_datagram(&[&[1][..], &packet[..100]].concat());
    assert_eq!(
        wire.host.wire.datagram(STEP).await.map(|whole| whole.len()),
        Some(101),
        "only the one that fits"
    );
    assert_eq!(wire.host.wire.datagram(BRIEF).await, None);
    assert_eq!(wire.host.relay_side.dropped(DatagramDrop::Oversized), 1);
}

pub(super) fn too_small(context: u64) -> String {
    format!(r#"{{"type":"too_small","context":{context}}}"#)
}

#[tokio::test]
async fn a_sender_hears_at_most_once_a_second_that_its_packets_no_longer_fit() {
    let mut wire = Wire::new().await;
    wire.link(1, 1, 1).await;
    wire.host.relay_side.limit_packets(100);
    let oversized = [&[1][..], &[7; 101]].concat();
    wire.caller.wire.send_datagram(&oversized);
    assert_eq!(wire.caller.wire.line().await, too_small(1));

    // More drops within the second say nothing more: the next line is the answer to a request.
    for _ in 0..3 {
        wire.caller.wire.send_datagram(&oversized);
    }
    timeout(STEP, async {
        while wire.host.relay_side.dropped(DatagramDrop::Oversized) < 4 {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("every packet arrives at the Relay");
    let stranger = key();
    wire.caller.wire.send(&open_line(2, &stranger, 5_000)).await;
    assert_eq!(wire.caller.wire.line().await, failed(2, "unavailable"));
    // The host hears nothing: the notice goes to the sender only.
    assert_eq!(wire.host.wire.datagram(BRIEF).await, None);

    sleep(Duration::from_secs(1)).await;
    wire.caller.wire.send_datagram(&oversized);
    assert_eq!(wire.caller.wire.line().await, too_small(1));
}

#[tokio::test]
async fn only_a_link_sized_packet_that_no_longer_fits_is_worth_a_notice() {
    let mut wire = Wire::new().await;
    wire.link(1, 1, 1).await;
    // A larger packet is a discovery probe that the other leg is not required to carry.
    wire.host.relay_side.limit_packets(LINK_PACKET);
    wire.caller
        .wire
        .send_datagram(&[&[1][..], &[7; LINK_PACKET + 1]].concat());
    let stranger = key();
    wire.caller.wire.send(&open_line(2, &stranger, 5_000)).await;
    assert_eq!(wire.caller.wire.line().await, failed(2, "unavailable"));
    assert_eq!(wire.host.relay_side.dropped(DatagramDrop::Oversized), 1);

    wire.host.relay_side.limit_packets(LINK_PACKET - 1);
    wire.caller
        .wire
        .send_datagram(&[&[1][..], &[7; LINK_PACKET][..]].concat());
    assert_eq!(wire.caller.wire.line().await, too_small(1));
}

#[tokio::test]
async fn a_caller_that_stops_reading_has_at_most_one_notice_waiting_per_link() {
    let (caller_key, host_key) = (key(), key());
    let harness = Harness::new(&policy(&caller_key, &host_key));
    let mut caller = harness
        .join_raw_with(&caller_key, NONE, Some(narrow_window()))
        .await;
    let mut host = harness.join_raw(&host_key, PEER).await;
    caller.wire.send(&open_line(1, &host_key, 5_000)).await;
    host.wire.line().await;
    host.wire.send(&accept_line(1)).await;
    assert_eq!(
        caller.wire.line().await,
        r#"{"type":"opened","request":1,"context":1}"#
    );
    // Answers the caller does not read fill its window.
    for request in 2..=41 {
        caller
            .wire
            .send(&open_line(request, &host_key, 5_000))
            .await;
        host.wire.line().await;
        host.wire
            .send(&format!(
                "{{\"type\":\"reject\",\"context\":{request},\"reason\":\"busy\"}}\n"
            ))
            .await;
    }

    // A notice is due each second, but one is already waiting.
    host.relay_side.limit_packets(100);
    for sent in 1..=3 {
        caller.wire.send_datagram(&[&[1][..], &[7; 101]].concat());
        timeout(STEP, async {
            while host.relay_side.dropped(DatagramDrop::Oversized) < sent {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("dropped");
        sleep(Duration::from_millis(1_100)).await;
    }
    // The Relay may take the last rejects after the first notice.
    let mut lines = Vec::new();
    for _ in 2..=42 {
        lines.push(caller.wire.line().await);
    }
    lines.sort();
    let mut expected: Vec<_> = (2..=41).map(|request| failed(request, "busy")).collect();
    expected.push(too_small(1));
    expected.sort();
    assert_eq!(lines, expected);
    let stranger = key();
    caller.wire.send(&open_line(42, &stranger, 5_000)).await;
    assert_eq!(caller.wire.line().await, failed(42, "unavailable"));
}

/// A window that takes the snapshot and `joined`, and then only part of what follows.
fn narrow_window() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window(400_u32.into());
    transport
}

#[tokio::test]
async fn answers_wait_for_a_caller_that_stops_reading() {
    let (caller_key, host_key) = (key(), key());
    let harness = Harness::new(&policy(&caller_key, &host_key));
    let mut caller = harness
        .join_raw_with(&caller_key, NONE, Some(narrow_window()))
        .await;
    let mut host = harness.join_raw(&host_key, PEER).await;
    // Far more lines than the window takes, with one of them cut in the middle.
    for request in 1..=40 {
        caller
            .wire
            .send(&open_line(request, &host_key, 5_000))
            .await;
        host.wire.line().await;
        host.wire
            .send(&format!(
                "{{\"type\":\"reject\",\"context\":{request},\"reason\":\"busy\"}}\n"
            ))
            .await;
    }
    // The blocked answers hold up neither the host nor the caller's own lines.
    caller.wire.send(&open_line(41, &host_key, 5_000)).await;
    host.wire.line().await;
    host.wire.send(&accept_line(41)).await;
    // The link is there before the cancel, though its answer is not.
    while host.wire.datagram(Duration::from_millis(5)).await.is_none() {
        caller.wire.send_datagram(b"\x01there");
    }
    caller.wire.send(&cancel_line(41)).await;
    caller.wire.send(&open_line(42, &host_key, 5_000)).await;
    assert!(host.wire.line().await.contains("\"context\":42"));

    // Every answer comes out whole and in order once the caller reads.
    for request in 1..=40 {
        assert_eq!(caller.wire.line().await, failed(request, "busy"));
    }
    assert_eq!(
        caller.wire.line().await,
        r#"{"type":"opened","request":41,"context":1}"#
    );
}

#[tokio::test]
async fn a_link_revoked_before_its_answer_leaves_still_answers_and_then_closes() {
    let (caller_key, host_key, stranger) = (key(), key(), key());
    let harness = Harness::new(&policy(&caller_key, &host_key));
    let mut caller = harness
        .join_raw_with(&caller_key, NONE, Some(narrow_window()))
        .await;
    let mut host = harness.join_raw(&host_key, PEER).await;
    // The caller stops reading, so the answer to its last request stays with the Relay.
    for request in 1..=20 {
        let open = open_line(request, &stranger, 5_000);
        caller.wire.send(&open).await;
    }
    caller.wire.send(&open_line(21, &host_key, 5_000)).await;
    host.wire.line().await;
    host.wire.send(&accept_line(1)).await;
    while host.wire.datagram(Duration::from_millis(5)).await.is_none() {
        caller.wire.send_datagram(b"\x01there");
    }

    let mut revoked = policy(&caller_key, &host_key);
    revoked[0].1 = Some(vec![stranger.endpoint_identity.clone()]);
    let mut elsewhere = tunnel("other", None, &[&stranger], Some(&[&caller_key]));
    elsewhere.0.public_hostnames.clear();
    harness.replace(&[revoked[0].clone(), elsewhere]).await;

    assert_eq!(host.wire.line().await, closed(1));
    let mut answers = Vec::new();
    for _ in 1..=20 {
        answers.push(caller.wire.line().await);
    }
    answers.sort();
    let mut expected: Vec<_> = (1..=20)
        .map(|request| failed(request, "unavailable"))
        .collect();
    expected.sort();
    assert_eq!(answers, expected);
    // A caller takes a `close` only for a context it was told of.
    assert_eq!(
        caller.wire.line().await,
        r#"{"type":"opened","request":21,"context":1}"#
    );
    assert_eq!(caller.wire.line().await, closed(1));
}

#[tokio::test]
async fn a_host_that_stops_reading_times_out_without_piling_up_offers() {
    let (caller_key, host_key) = (key(), key());
    let harness = Harness::new(&policy(&caller_key, &host_key));
    let mut caller = harness.join_raw(&caller_key, NONE).await;
    let mut host = harness
        .join_raw_with(&host_key, PEER, Some(narrow_window()))
        .await;
    for round in 0..4 {
        let opens: String = (1..=16)
            .map(|request| open_line(round * 16 + request, &host_key, 50))
            .collect();
        caller.wire.send(&opens).await;
        let mut answers: Vec<_> = Vec::new();
        for _ in 0..16 {
            answers.push(caller.wire.line().await);
        }
        answers.sort();
        let mut expected: Vec<_> = (1..=16)
            .map(|request| failed(round * 16 + request, "timeout"))
            .collect();
        expected.sort();
        assert_eq!(answers, expected);
    }
    // What the window did not take was never sent: each offer that was comes with its close, and
    // the next link opens at once.
    caller.wire.send(&open_line(65, &host_key, 5_000)).await;
    let mut stale = 0;
    loop {
        let line = host.wire.line().await;
        if line.contains("\"context\":65") {
            break;
        }
        stale += 1;
    }
    assert!(stale < 20, "{stale} lines for expired offers");
    host.wire.send(&accept_line(65)).await;
    assert_eq!(
        caller.wire.line().await,
        r#"{"type":"opened","request":65,"context":1}"#
    );
}
