//! Dual-stack Relay candidate ordering, QUIC handshake racing, and family-specific sockets.

use std::collections::HashSet;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

use futures_util::stream::{FuturesUnordered, StreamExt};
use tokio::time::{Instant, Sleep};

/// Create a UDP socket bound to an ephemeral port of `target`'s address family.
///
/// IPv6 sockets explicitly enable `IPV6_V6ONLY` so Endpoint sockets are never dual-stack and
/// never dial or accept IPv4-mapped peers.
pub(crate) fn bind_endpoint_udp_socket(target: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let bind_addr = match target {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    bind_explicit_udp_socket(bind_addr)
}

/// Create a UDP socket bound to `local_bind_addr` with `IPV6_V6ONLY` enabled for IPv6.
pub(crate) fn bind_explicit_udp_socket(
    local_bind_addr: SocketAddr,
) -> io::Result<std::net::UdpSocket> {
    let domain = match local_bind_addr {
        SocketAddr::V4(_) => socket2::Domain::IPV4,
        SocketAddr::V6(_) => socket2::Domain::IPV6,
    };
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    if local_bind_addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.bind(&socket2::SockAddr::from(local_bind_addr))?;
    Ok(socket.into())
}

/// Maximum concurrent QUIC handshake attempts per Relay address.
pub(crate) const MAX_IN_FLIGHT_ATTEMPTS: usize = 2;

/// Delay before starting the second concurrent attempt while the first is still handshaking.
pub(crate) const STAGGER_DELAY: Duration = Duration::from_millis(250);

/// Precedence among retryable per-address failures when every candidate fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum DialFailurePrecedence {
    Transport = 0,
    WrongGeneration = 1,
    Unauthorized = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FailureClass {
    Fatal,
    Retryable(DialFailurePrecedence),
}

#[derive(Debug)]
pub(crate) struct RaceSuccess<T> {
    pub(crate) addr: SocketAddr,
    pub(crate) value: T,
    pub(crate) tried: Vec<SocketAddr>,
}

#[derive(Debug)]
pub(crate) struct RaceFailure<E> {
    pub(crate) error: E,
    pub(crate) tried: Vec<SocketAddr>,
}

fn record_best_error<E>(
    best: &mut Option<(DialFailurePrecedence, E)>,
    precedence: DialFailurePrecedence,
    error: E,
) {
    let replace = match best {
        None => true,
        Some((current, _)) => precedence > *current,
    };
    if replace {
        *best = Some((precedence, error));
    }
}

async fn tagged_attempt<T, E, Fut>(addr: SocketAddr, fut: Fut) -> (SocketAddr, Result<T, E>)
where
    Fut: Future<Output = Result<T, E>>,
{
    (addr, fut.await)
}

/// Race QUIC handshakes across `candidates` with at most [`MAX_IN_FLIGHT_ATTEMPTS`] in flight,
/// staggering the second slot by `stagger`, bounded by overall `budget`.
pub(crate) async fn race_candidates<T, E, Fut, Dial, Classify, OnTimeout>(
    candidates: Vec<SocketAddr>,
    budget: Duration,
    stagger: Duration,
    mut dial: Dial,
    classify: Classify,
    on_timeout: OnTimeout,
) -> Result<RaceSuccess<T>, RaceFailure<E>>
where
    Dial: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = Result<T, E>>,
    Classify: Fn(&E) -> FailureClass,
    OnTimeout: Fn() -> E,
{
    let mut remaining = candidates.into_iter();
    let mut tried = Vec::new();
    let mut in_flight = FuturesUnordered::new();

    let Some(first) = remaining.next() else {
        return Err(RaceFailure {
            error: on_timeout(),
            tried,
        });
    };

    let deadline = Instant::now() + budget;
    let budget_sleep = tokio::time::sleep_until(deadline);
    tokio::pin!(budget_sleep);

    tried.push(first);
    in_flight.push(tagged_attempt(first, dial(first)));

    let mut stagger_sleep: Option<Pin<Box<Sleep>>> =
        (remaining.len() > 0).then(|| Box::pin(tokio::time::sleep(stagger)));

    let mut best_error: Option<(DialFailurePrecedence, E)> = None;

    loop {
        tokio::select! {
            biased;
            () = &mut budget_sleep => {
                drop(in_flight);
                let timeout_error = on_timeout();
                let timeout_precedence = match classify(&timeout_error) {
                    FailureClass::Fatal => DialFailurePrecedence::Transport,
                    FailureClass::Retryable(precedence) => precedence,
                };
                record_best_error(&mut best_error, timeout_precedence, timeout_error);
                let error = best_error
                    .map(|(_, error)| error)
                    .unwrap_or_else(&on_timeout);
                return Err(RaceFailure { error, tried });
            }
            completed = in_flight.next(), if !in_flight.is_empty() => {
                let Some((addr, outcome)) = completed else {
                    continue;
                };
                match outcome {
                    Ok(value) => {
                        drop(in_flight);
                        return Ok(RaceSuccess { addr, value, tried });
                    }
                    Err(error) => {
                        match classify(&error) {
                            FailureClass::Fatal => {
                                drop(in_flight);
                                return Err(RaceFailure { error, tried });
                            }
                            FailureClass::Retryable(precedence) => {
                                record_best_error(&mut best_error, precedence, error);
                            }
                        }
                        if in_flight.len() < MAX_IN_FLIGHT_ATTEMPTS
                            && let Some(next_addr) = remaining.next()
                        {
                            tried.push(next_addr);
                            in_flight.push(tagged_attempt(next_addr, dial(next_addr)));
                            if in_flight.len() < MAX_IN_FLIGHT_ATTEMPTS && remaining.len() > 0 {
                                stagger_sleep = Some(Box::pin(tokio::time::sleep(stagger)));
                            } else {
                                stagger_sleep = None;
                            }
                        } else if in_flight.is_empty() {
                            let error = best_error
                                .map(|(_, error)| error)
                                .unwrap_or_else(&on_timeout);
                            return Err(RaceFailure { error, tried });
                        }
                    }
                }
            }
            _ = async {
                if let Some(sleep) = stagger_sleep.as_mut() {
                    sleep.await;
                }
            }, if stagger_sleep.is_some() => {
                stagger_sleep = None;
                if in_flight.len() < MAX_IN_FLIGHT_ATTEMPTS
                    && let Some(next_addr) = remaining.next()
                {
                    tried.push(next_addr);
                    in_flight.push(tagged_attempt(next_addr, dial(next_addr)));
                    if in_flight.len() < MAX_IN_FLIGHT_ATTEMPTS && remaining.len() > 0 {
                        stagger_sleep = Some(Box::pin(tokio::time::sleep(stagger)));
                    }
                }
            }
        }
    }
}

/// Walk `candidates` sequentially in order (used for Managed replacement candidates so a faster
/// old-generation Relay cannot strand a replacement).
pub(crate) async fn walk_candidates<T, E, Fut, Dial, Classify>(
    candidates: Vec<SocketAddr>,
    mut dial: Dial,
    classify: Classify,
) -> Result<RaceSuccess<T>, RaceFailure<E>>
where
    Dial: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = Result<T, E>>,
    Classify: Fn(&E) -> FailureClass,
{
    let mut tried = Vec::with_capacity(candidates.len());
    let mut best_error: Option<(DialFailurePrecedence, E)> = None;

    for addr in candidates {
        tried.push(addr);
        match dial(addr).await {
            Ok(value) => return Ok(RaceSuccess { addr, value, tried }),
            Err(error) => match classify(&error) {
                FailureClass::Fatal => return Err(RaceFailure { error, tried }),
                FailureClass::Retryable(precedence) => {
                    record_best_error(&mut best_error, precedence, error);
                }
            },
        }
    }

    let (_, error) = best_error.expect("walk_candidates requires at least one candidate");
    Err(RaceFailure { error, tried })
}

/// Deduplicate `resolved` preserving OS order, rotate the start position within each address
/// family by `rotation`, and interleave families starting with the first answer's family.
pub(crate) fn order_candidates(resolved: Vec<SocketAddr>, rotation: usize) -> Vec<SocketAddr> {
    let mut seen = HashSet::with_capacity(resolved.len());
    let mut primary_family = Vec::new();
    let mut other_family = Vec::new();
    let mut first_is_v6 = None;

    for addr in resolved {
        if !seen.insert(addr) {
            continue;
        }
        let is_v6 = addr.is_ipv6();
        let first = *first_is_v6.get_or_insert(is_v6);
        if is_v6 == first {
            primary_family.push(addr);
        } else {
            other_family.push(addr);
        }
    }

    if !primary_family.is_empty() {
        let shift = rotation % primary_family.len();
        primary_family.rotate_left(shift);
    }
    if !other_family.is_empty() {
        let shift = rotation % other_family.len();
        other_family.rotate_left(shift);
    }

    let total = primary_family.len() + other_family.len();
    let mut ordered = Vec::with_capacity(total);
    let mut primary = primary_family.into_iter();
    let mut other = other_family.into_iter();
    loop {
        match (primary.next(), other.next()) {
            (Some(a), Some(b)) => {
                ordered.push(a);
                ordered.push(b);
            }
            (Some(a), None) => ordered.push(a),
            (None, Some(b)) => ordered.push(b),
            (None, None) => break,
        }
    }
    ordered
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().expect("valid socket address")
    }

    #[test]
    fn order_candidates_deduplicates_preserving_first_seen_order() {
        let v6_a = addr("[2001:db8::1]:443");
        let v6_b = addr("[2001:db8::2]:443");
        let v4_a = addr("203.0.113.1:443");

        let ordered = order_candidates(vec![v6_a, v4_a, v6_a, v6_b, v4_a], 0);

        assert_eq!(ordered, vec![v6_a, v4_a, v6_b]);
    }

    #[test]
    fn order_candidates_interleaves_starting_with_first_answers_family() {
        let v6_1 = addr("[2001:db8::1]:443");
        let v6_2 = addr("[2001:db8::2]:443");
        let v4_1 = addr("203.0.113.1:443");
        let v4_2 = addr("203.0.113.2:443");

        // IPv6 first -> v6, v4, v6, v4
        assert_eq!(
            order_candidates(vec![v6_1, v6_2, v4_1, v4_2], 0),
            vec![v6_1, v4_1, v6_2, v4_2]
        );

        // IPv4 first -> v4, v6, v4, v6
        assert_eq!(
            order_candidates(vec![v4_1, v4_2, v6_1, v6_2], 0),
            vec![v4_1, v6_1, v4_2, v6_2]
        );
    }

    #[test]
    fn order_candidates_rotates_start_position_within_each_family_per_retry() {
        let v6_1 = addr("[2001:db8::1]:443");
        let v6_2 = addr("[2001:db8::2]:443");
        let v6_3 = addr("[2001:db8::3]:443");
        let v4_1 = addr("203.0.113.1:443");
        let v4_2 = addr("203.0.113.2:443");
        let input = vec![v6_1, v6_2, v6_3, v4_1, v4_2];

        assert_eq!(
            order_candidates(input.clone(), 0),
            vec![v6_1, v4_1, v6_2, v4_2, v6_3]
        );
        assert_eq!(
            order_candidates(input.clone(), 1),
            vec![v6_2, v4_2, v6_3, v4_1, v6_1]
        );
        assert_eq!(
            order_candidates(input.clone(), 2),
            vec![v6_3, v4_1, v6_1, v4_2, v6_2]
        );
        assert_eq!(
            order_candidates(input, 3),
            vec![v6_1, v4_2, v6_2, v4_1, v6_3]
        );
    }

    #[test]
    fn order_candidates_handles_empty_and_single_family_inputs() {
        assert!(order_candidates(Vec::new(), 0).is_empty());
        assert!(order_candidates(Vec::new(), 3).is_empty());

        let v4_1 = addr("203.0.113.1:443");
        let v4_2 = addr("203.0.113.2:443");
        assert_eq!(order_candidates(vec![v4_1, v4_2], 0), vec![v4_1, v4_2]);
        assert_eq!(order_candidates(vec![v4_1, v4_2], 1), vec![v4_2, v4_1]);
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum FakeError {
        Transport(&'static str),
        WrongGeneration,
        Unauthorized,
        Fatal(&'static str),
        TimedOut,
    }

    fn classify_fake(error: &FakeError) -> FailureClass {
        match error {
            FakeError::Fatal(_) => FailureClass::Fatal,
            FakeError::Unauthorized => FailureClass::Retryable(DialFailurePrecedence::Unauthorized),
            FakeError::WrongGeneration => {
                FailureClass::Retryable(DialFailurePrecedence::WrongGeneration)
            }
            FakeError::Transport(_) | FakeError::TimedOut => {
                FailureClass::Retryable(DialFailurePrecedence::Transport)
            }
        }
    }

    struct DropFlag(std::sync::Arc<std::sync::atomic::AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn race_staggers_second_attempt_by_250ms_and_closes_loser_on_win() {
        use std::sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        };

        let a = addr("[2001:db8::1]:443");
        let b = addr("203.0.113.1:443");
        let starts: Arc<Mutex<Vec<(SocketAddr, Duration)>>> = Arc::new(Mutex::new(Vec::new()));
        let a_dropped = Arc::new(AtomicBool::new(false));
        let epoch = tokio::time::Instant::now();

        let starts_for_dial = Arc::clone(&starts);
        let a_dropped_for_dial = Arc::clone(&a_dropped);
        let result = race_candidates(
            vec![a, b],
            Duration::from_secs(10),
            STAGGER_DELAY,
            move |target| {
                let starts = Arc::clone(&starts_for_dial);
                let a_dropped = Arc::clone(&a_dropped_for_dial);
                async move {
                    starts
                        .lock()
                        .unwrap()
                        .push((target, tokio::time::Instant::now() - epoch));
                    if target == a {
                        let _guard = DropFlag(a_dropped);
                        std::future::pending::<Result<&'static str, FakeError>>().await
                    } else {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        Ok("connected-b")
                    }
                }
            },
            classify_fake,
            || FakeError::TimedOut,
        )
        .await
        .expect("b wins");

        assert_eq!(result.addr, b);
        assert_eq!(result.value, "connected-b");
        assert_eq!(result.tried, vec![a, b]);
        assert!(
            a_dropped.load(Ordering::SeqCst),
            "losing in-flight attempt must be closed/dropped before returning"
        );
        let recorded = starts.lock().unwrap().clone();
        assert_eq!(
            recorded,
            vec![(a, Duration::ZERO), (b, Duration::from_millis(250))]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn race_advances_immediately_when_first_attempt_fails() {
        use std::sync::{Arc, Mutex};

        let a = addr("[2001:db8::1]:443");
        let b = addr("203.0.113.1:443");
        let c = addr("[2001:db8::2]:443");
        let starts: Arc<Mutex<Vec<(SocketAddr, Duration)>>> = Arc::new(Mutex::new(Vec::new()));
        let epoch = tokio::time::Instant::now();

        let starts_for_dial = Arc::clone(&starts);
        let result = race_candidates(
            vec![a, b, c],
            Duration::from_secs(10),
            STAGGER_DELAY,
            move |target| {
                let starts = Arc::clone(&starts_for_dial);
                async move {
                    starts
                        .lock()
                        .unwrap()
                        .push((target, tokio::time::Instant::now() - epoch));
                    if target == a {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        Err(FakeError::Transport("refused"))
                    } else if target == b {
                        std::future::pending::<Result<&'static str, FakeError>>().await
                    } else {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        Ok("connected-c")
                    }
                }
            },
            classify_fake,
            || FakeError::TimedOut,
        )
        .await
        .expect("c wins");

        assert_eq!(result.addr, c);
        assert_eq!(result.tried, vec![a, b, c]);
        let recorded = starts.lock().unwrap().clone();
        assert_eq!(
            recorded,
            vec![
                (a, Duration::ZERO),
                (b, Duration::from_millis(10)),
                (c, Duration::from_millis(260)),
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn race_caps_in_flight_attempts_at_two() {
        use std::sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        };

        let a = addr("[2001:db8::1]:443");
        let b = addr("203.0.113.1:443");
        let c = addr("[2001:db8::2]:443");
        let d = addr("203.0.113.2:443");
        let current = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));
        let starts: Arc<Mutex<Vec<(SocketAddr, Duration)>>> = Arc::new(Mutex::new(Vec::new()));
        let epoch = tokio::time::Instant::now();

        struct CounterGuard(Arc<AtomicUsize>);
        impl Drop for CounterGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }

        let current_for_dial = Arc::clone(&current);
        let max_for_dial = Arc::clone(&max_seen);
        let starts_for_dial = Arc::clone(&starts);
        let result = race_candidates(
            vec![a, b, c, d],
            Duration::from_secs(10),
            STAGGER_DELAY,
            move |target| {
                let current = Arc::clone(&current_for_dial);
                let max_seen = Arc::clone(&max_for_dial);
                let starts = Arc::clone(&starts_for_dial);
                async move {
                    let in_flight = current.fetch_add(1, Ordering::SeqCst) + 1;
                    max_seen.fetch_max(in_flight, Ordering::SeqCst);
                    let _guard = CounterGuard(current);
                    starts
                        .lock()
                        .unwrap()
                        .push((target, tokio::time::Instant::now() - epoch));
                    if target == a {
                        // Stalls for 600ms then fails, freeing a slot for c.
                        tokio::time::sleep(Duration::from_millis(600)).await;
                        Err(FakeError::Transport("a-failed"))
                    } else if target == b {
                        // Stalls forever.
                        std::future::pending::<Result<&'static str, FakeError>>().await
                    } else if target == c {
                        // Fails at 700ms, freeing a slot for d.
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        Err(FakeError::Transport("c-failed"))
                    } else {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        Ok("connected-d")
                    }
                }
            },
            classify_fake,
            || FakeError::TimedOut,
        )
        .await
        .expect("d wins");

        assert_eq!(result.addr, d);
        assert_eq!(result.tried, vec![a, b, c, d]);
        assert_eq!(max_seen.load(Ordering::SeqCst), 2);
        let recorded = starts.lock().unwrap().clone();
        assert_eq!(
            recorded,
            vec![
                (a, Duration::ZERO),
                (b, Duration::from_millis(250)),
                (c, Duration::from_millis(600)),
                (d, Duration::from_millis(700)),
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn race_enforces_overall_budget_and_prefers_authorization_over_transport() {
        let a = addr("[2001:db8::1]:443");
        let b = addr("203.0.113.1:443");
        let epoch = tokio::time::Instant::now();

        let failure = race_candidates(
            vec![a, b],
            Duration::from_secs(10),
            STAGGER_DELAY,
            move |target| async move {
                if target == a {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    Err::<(), _>(FakeError::Unauthorized)
                } else {
                    std::future::pending::<Result<(), FakeError>>().await
                }
            },
            classify_fake,
            || FakeError::TimedOut,
        )
        .await
        .expect_err("all candidates fail");

        assert_eq!(tokio::time::Instant::now() - epoch, Duration::from_secs(10));
        assert_eq!(failure.error, FakeError::Unauthorized);
        assert_eq!(failure.tried, vec![a, b]);
    }

    #[tokio::test(start_paused = true)]
    async fn race_short_circuits_on_fatal_error() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        let a = addr("[2001:db8::1]:443");
        let b = addr("203.0.113.1:443");
        let c = addr("[2001:db8::2]:443");
        let a_dropped = Arc::new(AtomicBool::new(false));
        let a_dropped_for_dial = Arc::clone(&a_dropped);

        let failure = race_candidates(
            vec![a, b, c],
            Duration::from_secs(10),
            STAGGER_DELAY,
            move |target| {
                let a_dropped = Arc::clone(&a_dropped_for_dial);
                async move {
                    if target == a {
                        let _guard = DropFlag(a_dropped);
                        std::future::pending::<Result<(), FakeError>>().await
                    } else {
                        Err(FakeError::Fatal("bad local material"))
                    }
                }
            },
            classify_fake,
            || FakeError::TimedOut,
        )
        .await
        .expect_err("fatal error short-circuits");

        assert_eq!(failure.error, FakeError::Fatal("bad local material"));
        assert_eq!(failure.tried, vec![a, b]);
        assert!(a_dropped.load(Ordering::SeqCst));
    }

    #[tokio::test(start_paused = true)]
    async fn race_budget_expiry_takes_priority_over_simultaneous_stagger_and_completion() {
        let a = addr("[2001:db8::1]:443");
        let b = addr("203.0.113.1:443");
        let budget = Duration::from_millis(250);

        let failure = race_candidates(
            vec![a, b],
            budget,
            STAGGER_DELAY,
            move |_| async move {
                tokio::time::sleep(budget).await;
                Ok::<_, FakeError>("too-late")
            },
            classify_fake,
            || FakeError::TimedOut,
        )
        .await
        .expect_err("budget expiry must win over simultaneous completion and stagger");

        assert_eq!(failure.error, FakeError::TimedOut);
        assert_eq!(failure.tried, vec![a]);
    }

    #[tokio::test(start_paused = true)]
    async fn walk_candidates_runs_sequentially_and_prefers_wrong_generation_over_transport() {
        use std::sync::{Arc, Mutex};

        let a = addr("[2001:db8::1]:443");
        let b = addr("203.0.113.1:443");
        let starts: Arc<Mutex<Vec<(SocketAddr, Duration)>>> = Arc::new(Mutex::new(Vec::new()));
        let epoch = tokio::time::Instant::now();

        let starts_for_dial = Arc::clone(&starts);
        let failure = walk_candidates(
            vec![a, b],
            move |target| {
                let starts = Arc::clone(&starts_for_dial);
                async move {
                    starts
                        .lock()
                        .unwrap()
                        .push((target, tokio::time::Instant::now() - epoch));
                    if target == a {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        Err::<(), _>(FakeError::WrongGeneration)
                    } else {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        Err(FakeError::Transport("timed out"))
                    }
                }
            },
            classify_fake,
        )
        .await
        .expect_err("all fail");

        assert_eq!(failure.error, FakeError::WrongGeneration);
        assert_eq!(failure.tried, vec![a, b]);
        assert_eq!(
            *starts.lock().unwrap(),
            vec![(a, Duration::ZERO), (b, Duration::from_millis(50))]
        );
    }

    #[test]
    fn bind_endpoint_udp_socket_matches_target_family_and_sets_v6only() {
        let v4 = bind_endpoint_udp_socket(addr("127.0.0.1:443")).expect("bind ipv4 socket");
        let v4_local = v4.local_addr().expect("ipv4 local addr");
        assert!(v4_local.is_ipv4());
        assert_ne!(v4_local.port(), 0);

        let v6 = bind_endpoint_udp_socket(addr("[::1]:443")).expect("bind ipv6 socket");
        let v6_local = v6.local_addr().expect("ipv6 local addr");
        assert!(v6_local.is_ipv6());
        assert_ne!(v6_local.port(), 0);
        let sock2 = socket2::Socket::from(v6);
        assert!(
            sock2.only_v6().expect("read IPV6_V6ONLY"),
            "IPv6 Endpoint socket must set IPV6_V6ONLY"
        );
    }
}
