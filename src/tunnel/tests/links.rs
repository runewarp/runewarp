//! The caller's side of link requests against a raw Relay.

use tokio::time::Instant;

use super::*;
use crate::tunnel::context::ContextMessage;
use crate::tunnel::{Contexts, DatagramContext, LinkRefusal, OpenContextError};

/// An Endpoint whose Relay side a test speaks itself.
async fn caller() -> (Fixture, RawRelay, EndpointTunnel, Arc<Contexts>) {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let (relay, endpoint) = endpoint_against_raw_relay(
        relay_connection,
        endpoint_connection,
        &current(RelayRuntimeGeneration::generate()),
    )
    .await;
    let contexts = endpoint.contexts();
    (fixture, relay, endpoint, contexts)
}

fn target() -> EndpointIdentity {
    EndpointIdentity::from_subject_public_key_info(b"target")
}

type Opening = tokio::task::JoinHandle<Result<DatagramContext, OpenContextError>>;

fn open(contexts: &Arc<Contexts>, budget: Duration) -> Opening {
    let contexts = contexts.clone();
    tokio::spawn(async move { contexts.open_link(&target(), Instant::now() + budget).await })
}

async fn outcome(opening: Opening) -> Result<DatagramContext, OpenContextError> {
    timeout(STEP, opening)
        .await
        .expect("answered")
        .expect("task")
}

impl RawRelay {
    async fn says(&mut self, message: ContextMessage) {
        self.control.send(&ControlMessage::Context(message)).await;
    }

    async fn hears(&mut self) -> ContextMessage {
        match self.control.read_message().await {
            ControlMessage::Context(message) => message,
            other => panic!("expected a link message, got {other:?}"),
        }
    }

    /// Read an `open` and return its request and remaining time.
    async fn asked(&mut self) -> (u64, u64) {
        match self.hears().await {
            ContextMessage::Open {
                request,
                target: wanted,
                timeout_ms,
            } => {
                assert_eq!(wanted, target());
                (request, timeout_ms)
            }
            other => panic!("expected an open, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn an_open_names_its_remaining_time_and_returns_the_context_it_was_given() {
    let (_fixture, mut relay, _endpoint, contexts) = caller().await;
    let first = open(&contexts, Duration::from_millis(1_500));
    let (request, remaining) = relay.asked().await;
    assert_eq!(request, 1);
    assert!((1..=1_500).contains(&remaining), "{remaining}");
    let second = open(&contexts, STEP);
    assert_eq!(relay.asked().await.0, 2);

    // Answered out of order, on whatever contexts the Relay picks.
    relay
        .says(ContextMessage::Opened {
            request: 2,
            context: 70,
        })
        .await;
    let mut link = outcome(second).await.expect("opened");
    assert_eq!(link.id(), 70);
    link.send(b"hello").expect("sent");
    let sent = relay.session.read_datagram().await.expect("datagram");
    assert_eq!(&sent[..], b"\x40\x46hello");
    relay
        .session
        .send_datagram(bytes::Bytes::from_static(b"\x40\x46back"))
        .expect("datagram");
    assert_eq!(link.recv().await.as_deref(), Some(&b"back"[..]));

    relay
        .says(ContextMessage::Failed {
            request: 1,
            reason: LinkRefusal::TooSmall,
        })
        .await;
    assert_eq!(
        outcome(first).await.err(),
        Some(OpenContextError::Rejected(LinkRefusal::TooSmall))
    );
    drop(link);
    assert_eq!(relay.hears().await, ContextMessage::Close { context: 70 });
}

#[tokio::test]
async fn an_answer_that_crosses_the_cancel_is_closed_unused() {
    let (_fixture, mut relay, _endpoint, contexts) = caller().await;
    let expired = open(&contexts, Duration::from_millis(50));
    relay.asked().await;
    assert_eq!(
        outcome(expired).await.err(),
        Some(OpenContextError::TimedOut)
    );
    assert_eq!(relay.hears().await, ContextMessage::Cancel { request: 1 });
    let dropped = open(&contexts, STEP);
    relay.asked().await;
    dropped.abort();
    assert_eq!(relay.hears().await, ContextMessage::Cancel { request: 2 });

    relay
        .says(ContextMessage::Opened {
            request: 1,
            context: 1,
        })
        .await;
    assert_eq!(relay.hears().await, ContextMessage::Close { context: 1 });
    relay
        .says(ContextMessage::Failed {
            request: 2,
            reason: LinkRefusal::Cancelled,
        })
        .await;
    // Neither answer disturbed the connection.
    let next = open(&contexts, STEP);
    assert_eq!(relay.asked().await.0, 3);
    relay
        .says(ContextMessage::Opened {
            request: 3,
            context: 2,
        })
        .await;
    assert!(outcome(next).await.is_ok());
}

#[tokio::test]
async fn a_caller_keeps_a_place_until_the_relay_answers() {
    let (_fixture, mut relay, _endpoint, contexts) = caller().await;
    let opens: Vec<_> = (0..64)
        .map(|_| open(&contexts, Duration::from_millis(200)))
        .collect();
    for _ in 0..64 {
        relay.asked().await;
    }
    for opening in opens {
        assert_eq!(
            outcome(opening).await.err(),
            Some(OpenContextError::TimedOut)
        );
    }
    // All given up, none answered.
    assert_eq!(
        outcome(open(&contexts, STEP)).await.err(),
        Some(OpenContextError::Busy)
    );
    for _ in 0..64 {
        assert!(matches!(relay.hears().await, ContextMessage::Cancel { .. }));
    }
    relay
        .says(ContextMessage::Failed {
            request: 9,
            reason: LinkRefusal::Cancelled,
        })
        .await;
    timeout(STEP, async {
        // The place is back once the answer is read.
        while outcome(open(&contexts, Duration::from_millis(20)))
            .await
            .is_err_and(|error| error == OpenContextError::Busy)
        {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("a place comes back");
    assert_eq!(relay.asked().await.0, 65);
}

#[tokio::test]
async fn an_answer_to_no_request_breaks_the_protocol() {
    for answer in [
        ContextMessage::Opened {
            request: 1,
            context: 1,
        },
        ContextMessage::Failed {
            request: 1,
            reason: LinkRefusal::Busy,
        },
        ContextMessage::Open {
            request: 1,
            target: target(),
            timeout_ms: 1,
        },
        ContextMessage::Cancel { request: 1 },
    ] {
        let (_fixture, mut relay, _endpoint, _contexts) = caller().await;
        relay.says(answer).await;
        wait_for_code(&relay.session, 1).await;
    }
}

#[tokio::test]
async fn a_second_answer_breaks_the_protocol() {
    let (_fixture, mut relay, _endpoint, contexts) = caller().await;
    let opening = open(&contexts, STEP);
    relay.asked().await;
    for context in 1..=2 {
        relay
            .says(ContextMessage::Opened {
                request: 1,
                context,
            })
            .await;
    }
    wait_for_code(&relay.session, 1).await;
    drop(opening);
}

#[tokio::test]
async fn the_last_request_asks_for_a_replacement() {
    let (_fixture, mut relay, _endpoint, contexts) = caller().await;
    let last = (1 << 53) - 1;
    contexts.spend_requests_through(last - 1);
    assert!(contexts.accepts_links());
    let opening = open(&contexts, STEP);
    assert_eq!(relay.asked().await.0, last);
    timeout(STEP, contexts.exhausted())
        .await
        .expect("exhausted");
    assert!(!contexts.accepts_links());
    assert_eq!(
        outcome(open(&contexts, STEP)).await.err(),
        Some(OpenContextError::Exhausted)
    );
    // The last one still works.
    relay
        .says(ContextMessage::Opened {
            request: last,
            context: 1,
        })
        .await;
    assert!(outcome(opening).await.is_ok());
}

#[tokio::test]
async fn withdrawal_gives_up_unanswered_requests_and_keeps_open_links() {
    let (_fixture, mut relay, endpoint, contexts) = caller().await;
    let opening = open(&contexts, STEP);
    relay.asked().await;
    relay
        .says(ContextMessage::Opened {
            request: 1,
            context: 1,
        })
        .await;
    let link = outcome(opening).await.expect("opened");
    let waiting = open(&contexts, STEP);
    relay.asked().await;

    let withdrawal = tokio::spawn(endpoint.withdrawal());
    assert_eq!(outcome(waiting).await.err(), Some(OpenContextError::Closed));
    assert_eq!(
        outcome(open(&contexts, STEP)).await.err(),
        Some(OpenContextError::Closed)
    );
    assert!(link.is_open());
    let mut heard = [
        relay.control.read_message().await,
        relay.control.read_message().await,
    ];
    heard.sort_by_key(|message| *message == ControlMessage::Withdraw);
    assert_eq!(
        heard,
        [
            ControlMessage::Context(ContextMessage::Cancel { request: 2 }),
            ControlMessage::Withdraw
        ]
    );
    withdrawal.abort();
}

#[tokio::test]
async fn a_lost_connection_ends_requests_and_links() {
    let (_fixture, mut relay, _endpoint, contexts) = caller().await;
    let opening = open(&contexts, STEP);
    relay.asked().await;
    relay
        .says(ContextMessage::Opened {
            request: 1,
            context: 1,
        })
        .await;
    let mut link = outcome(opening).await.expect("opened");
    let waiting = open(&contexts, STEP);
    relay.asked().await;
    relay.session.close(0, b"gone");
    assert_eq!(outcome(waiting).await.err(), Some(OpenContextError::Closed));
    assert_eq!(link.recv().await, None);
    assert!(!link.is_open());
}

#[tokio::test]
async fn a_leg_that_ended_before_the_commit_is_never_joined() {
    let (caller, host) = (
        Fixture::new().expect("fixture"),
        Fixture::new().expect("fixture"),
    );
    let generation = RelayRuntimeGeneration::generate();
    let (caller_relay, caller_endpoint) = establish_pair(&caller, generation, no_credit()).await;
    let (host_relay, host_endpoint) = establish_pair(&host, generation, no_credit()).await;
    let (caller_legs, host_legs) = (caller_relay.contexts(), host_relay.contexts());
    for legs in [&caller_legs, &host_legs] {
        timeout(STEP, async {
            while legs.check_packets().is_err() {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the path carries links");
    }
    let opening = open(&caller_endpoint.contexts(), STEP);
    let request = timeout(STEP, caller_legs.next_request())
        .await
        .expect("asked")
        .expect("connected");
    let deadline = Instant::now() + STEP;
    let host_contexts = host_endpoint.contexts();
    let (leg, accepted) = tokio::join!(
        host_legs.offer(&caller.endpoint_identity, deadline),
        async { host_contexts.next_offer().await?.accept() }
    );
    // The host changes its mind after it accepted.
    drop(accepted.expect("wanted"));
    sleep(Duration::from_millis(100)).await;
    let outcome_of_commit = request.commit(
        &caller.endpoint_identity,
        leg.expect("accepted"),
        Arc::new(()),
        [Box::new(()), Box::new(())],
    );
    assert_eq!(outcome_of_commit, Err(LinkRefusal::Unavailable));
    request.fail(LinkRefusal::Unavailable);
    assert_eq!(
        outcome(opening).await.err(),
        Some(OpenContextError::Rejected(LinkRefusal::Unavailable))
    );
}

#[tokio::test]
async fn a_drained_connection_takes_no_request_while_final_bytes_are_read() {
    let fixture = Fixture::new().expect("fixture");
    let (relay, mut endpoint) = establish_pair(
        &fixture,
        RelayRuntimeGeneration::generate(),
        Arc::new(Semaphore::new(1)),
    )
    .await;
    let visitor = relay.open_tunnel_stream(STEP).await.expect("credit");
    let _unread = endpoint.accept_tunnel_stream().await.expect("Visitor");
    drop(visitor);
    let contexts = endpoint.contexts();
    let shutdown = tokio::spawn(async move { relay.shutdown(Duration::from_secs(60)).await });
    // The Relay writes nothing after `drain`, so an answer would never come.
    let mut drained = endpoint.drained();
    timeout(STEP, drained.wait_for(|drained| *drained))
        .await
        .expect("drains")
        .expect("connected");
    assert_eq!(
        outcome(open(&contexts, Duration::from_secs(60)))
            .await
            .err(),
        Some(OpenContextError::Closed)
    );
    shutdown.abort();
}

#[tokio::test]
async fn a_request_after_the_seal_is_refused_without_becoming_work() {
    let fixture = Fixture::new().expect("fixture");
    let (relay_connection, endpoint_connection) = fixture.connect().await.expect("handshake");
    let (relay, _endpoint) = tokio::join!(
        async {
            let request = web_transport_quinn::Request::accept(relay_connection.clone()).await;
            request.expect("CONNECT").ok().await.expect("session")
        },
        RawEndpoint::connect(endpoint_connection)
    );
    let placed_work = Arc::new(tokio::sync::watch::Sender::new(0));
    let contexts = Contexts::relay(relay_connection, relay, placed_work.clone());
    let ask = |request| ContextMessage::Open {
        request,
        target: target(),
        timeout_ms: 5_000,
    };
    contexts.receive(ask(1)).expect("valid");
    assert_eq!(*placed_work.borrow(), 1, "drain waits for this one");
    contexts.seal();
    let refused = |request| ContextMessage::Failed {
        request,
        reason: LinkRefusal::Unavailable,
    };
    assert_eq!(contexts.next_line().await, refused(1));
    assert_eq!(*placed_work.borrow(), 0, "drained");

    contexts.receive(ask(2)).expect("valid");
    assert_eq!(*placed_work.borrow(), 0, "still drained");
    assert_eq!(contexts.next_line().await, refused(2));
}
