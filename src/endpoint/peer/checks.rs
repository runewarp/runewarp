//! Size checks: proof that full-size packets cross a link in each direction.
//!
//! Each end sends a challenge of exactly [`LINK_PACKET`] bytes, the largest packet the link's QUIC
//! ever sends, sealed with a key only the other end of its TLS session derives. The other answers
//! with the nonce and whether its own direction is proven, in a small QUIC datagram under flow ID
//! zero. A response is never answered. A link takes flows once this end's challenge came back and
//! the other end said it is ready too. Smaller packets, such as keepalives, prove nothing.
//!
//! On an active link each end checks again at most [`CheckTiming::interval`] after its last
//! proof. A challenge left unanswered for [`CheckTiming::unanswered`], a packet too large to send
//! or a Relay notice starts one recovery deadline. A recovering end names its recovery in its
//! challenges, so the other end proves its own direction again too. Until fresh proof arrives
//! both ways no new flow starts, and at the deadline the link is retired.

use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use tokio::time::Instant;

use super::{FLOW_ID, encode_flow_id};
use crate::tunnel::LINK_PACKET;

const RESPONSE: u8 = 2;
const NONCE: usize = 16;
/// The bytes of a challenge's tag.
pub(super) const TAG: usize = 16;
/// The first byte of a challenge. Every QUIC packet has `QUIC_FIXED_BIT` set in its first byte.
const CHALLENGE_MARK: u8 = 0;
const QUIC_FIXED_BIT: u8 = 0x40;
const RESPONSE_LENGTH: usize = FLOW_ID + 1 + NONCE + 1;

/// How often a link checks, and how long it waits.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CheckTiming {
    /// The longest time between two proofs in one direction of an active link.
    pub(crate) interval: Duration,
    /// How long a challenge may stay unanswered before the link recovers.
    pub(crate) unanswered: Duration,
    /// How long a recovering link has to prove itself again before it is retired.
    pub(crate) recovery: Duration,
    /// How long to wait before asking again when the other end was not ready yet.
    pub(crate) reprobe: Duration,
}

impl Default for CheckTiming {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(5),
            unanswered: Duration::from_secs(1),
            recovery: Duration::from_secs(5),
            reprobe: Duration::from_millis(100),
        }
    }
}

/// Whether a link takes new flows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Health {
    /// Not proven yet, or proven too long ago to reuse.
    Proving,
    Ready,
    /// A check failed. No new flows until fresh proof both ways, or retirement at the deadline.
    Recovering,
    /// Closed, and every flow with it.
    Retired,
}

/// Seals a challenge's body for the other end, or opens one from it: a tag from the link's TLS
/// session, or `None` if there is none.
pub(super) type Tagger<'a> = &'a dyn Fn(&[u8]) -> Option<[u8; TAG]>;

/// A challenge: exactly a link packet that only the other end could have sealed, sent on the
/// link's context beside QUIC rather than inside it. QUIC cannot fill a packet exactly with a
/// datagram, and resends stream data in packets of any size. Its first byte has QUIC's fixed bit
/// clear, which no inner QUIC packet has, so the receiving carriage tells it apart.
pub(super) fn challenge(nonce: [u8; NONCE], recovery: u64, seal: Tagger<'_>) -> Option<Bytes> {
    let mut packet = BytesMut::with_capacity(LINK_PACKET);
    packet.put_u8(CHALLENGE_MARK);
    packet.put_slice(&nonce);
    packet.put_u64(recovery);
    packet.resize(LINK_PACKET - TAG, 0);
    let tag = seal(&packet)?;
    packet.put_slice(&tag);
    Some(packet.freeze())
}

/// The nonce and recovery of a challenge the other end sealed, if `packet` is exactly one.
pub(super) fn open_challenge(packet: &[u8], open: Tagger<'_>) -> Option<([u8; NONCE], u64)> {
    if packet.len() != LINK_PACKET || packet.first() != Some(&CHALLENGE_MARK) {
        return None;
    }
    let (body, tag) = packet.split_at(LINK_PACKET - TAG);
    let expected = open(body)?;
    // Compared in full whatever differs, so timing tells nothing about the tag.
    let differs = expected
        .iter()
        .zip(tag)
        .fold(0, |differs, (a, b)| differs | (a ^ b));
    if differs != 0 {
        return None;
    }
    let nonce = body.get(1..1 + NONCE)?.try_into().ok()?;
    let recovery = body.get(1 + NONCE..1 + NONCE + 8)?.try_into().ok()?;
    Some((nonce, u64::from_be_bytes(recovery)))
}

/// Whether a packet on a link's context is a challenge rather than QUIC.
pub(super) fn is_challenge(packet: &[u8]) -> bool {
    packet
        .first()
        .is_some_and(|first| first & QUIC_FIXED_BIT == 0)
}

/// An answer, as a QUIC datagram under flow ID zero: small, so it proves nothing about size.
pub(super) fn response(nonce: [u8; NONCE], ready: bool) -> Bytes {
    let mut message = BytesMut::with_capacity(RESPONSE_LENGTH);
    message.put_slice(&encode_flow_id(0));
    message.put_u8(RESPONSE);
    message.put_slice(&nonce);
    message.put_u8(u8::from(ready));
    message.freeze()
}

/// The nonce and readiness of a whole datagram whose flow ID is zero, if it is exactly a response.
pub(super) fn decode_response(
    datagram: &[u8],
    flow_id_length: usize,
) -> Option<([u8; NONCE], bool)> {
    if datagram.len() != flow_id_length + 1 + NONCE + 1 {
        return None;
    }
    let body = datagram.get(flow_id_length..)?;
    let (&RESPONSE, rest) = body.split_first()? else {
        return None;
    };
    let nonce = rest.get(..NONCE)?.try_into().ok()?;
    match rest[NONCE] {
        0 => Some((nonce, false)),
        1 => Some((nonce, true)),
        _ => None,
    }
}

/// What a link should do after a check event.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum Step {
    Nothing,
    Challenge([u8; NONCE]),
    Retire,
}

/// One end's checks of a link.
pub(super) struct Checks {
    timing: CheckTiming,
    health: Health,
    outstanding: Option<([u8; NONCE], Instant)>,
    /// When this end's direction was last proven, and when the next check is due after it.
    proven: Option<(Instant, Instant)>,
    peer_ready: bool,
    /// The recovery deadline and the moment recovery started. Proof older than that is stale.
    recovery: Option<(Instant, Instant)>,
    /// No challenge goes out before this, after the other end said it was not ready.
    hold_until: Option<Instant>,
    /// How many times this end's direction was proven.
    proofs: u64,
    /// Both directions were proven at least once.
    proven_both: bool,
    /// Names this end's current recovery to the other end, or is zero.
    recovery_id: u64,
    /// The other end's latest recovery, or zero.
    peer_recovery: u64,
    /// Proofs up to this count came before a recovery, here or at the other end, and no longer
    /// make this end ready.
    stale_proofs: u64,
    /// This end takes flows rather than opens them.
    hosts: bool,
    /// How many challenges this end sent, and how many recoveries it started.
    challenges: u64,
    recoveries: u64,
}

impl Checks {
    /// Checks for the end that opens flows.
    pub(super) fn calling(timing: CheckTiming) -> Self {
        Self::new(timing, false)
    }

    /// Checks for the end that takes flows.
    pub(super) fn hosting(timing: CheckTiming) -> Self {
        Self::new(timing, true)
    }

    fn new(timing: CheckTiming, hosts: bool) -> Self {
        Self {
            timing,
            hosts,
            challenges: 0,
            recoveries: 0,
            health: Health::Proving,
            outstanding: None,
            proven: None,
            peer_ready: false,
            recovery: None,
            hold_until: None,
            proofs: 0,
            proven_both: false,
            recovery_id: 0,
            peer_recovery: 0,
            stale_proofs: 0,
        }
    }

    pub(super) fn proven_count(&self) -> u64 {
        self.proofs
    }

    pub(super) fn health(&self) -> Health {
        self.health
    }

    pub(super) fn recovery_started(&self) -> Option<Instant> {
        self.recovery.map(|(_, started)| started)
    }

    /// What this end's challenges name as its recovery: zero unless recovering.
    pub(super) fn recovery_id(&self) -> u64 {
        self.recovery_id
    }

    /// Whether this end's own direction is proven recently enough to tell the other end so: within
    /// one check and its wait, and since any recovery started, here or at the other end.
    fn ready(&self, now: Instant) -> bool {
        self.proofs > self.stale_proofs
            && self.proven.is_some_and(|(at, _)| {
                now.duration_since(at) <= self.timing.interval + self.timing.unanswered
            })
    }

    /// Whether an idle link must check again before a new flow.
    fn stale(&self, now: Instant) -> bool {
        self.proven
            .is_none_or(|(at, _)| now.duration_since(at) > self.timing.interval)
    }

    /// Whether the host may start a flow the caller opened: once both directions were proven,
    /// and not while recovering or after hearing of a recovery at the other end. Its caller
    /// starts one only on fresh proof, which a host rechecking its own idle direction does not yet
    /// have.
    pub(super) fn accepts_flows(&self) -> bool {
        self.proven_both && matches!(self.health, Health::Ready | Health::Proving)
    }

    /// How many challenges this end sent, and how many recoveries it started.
    pub(super) fn tally(&self) -> (u64, u64) {
        (self.challenges, self.recoveries)
    }

    fn challenge(&mut self, now: Instant) -> Step {
        self.challenges += 1;
        let nonce = rand::random();
        self.outstanding = Some((nonce, now));
        self.hold_until = None;
        Step::Challenge(nonce)
    }

    /// Something said full-size packets do not get through now. The first such signal starts the
    /// only deadline; later ones change nothing.
    pub(super) fn undersized(&mut self, now: Instant) -> Step {
        match self.health {
            Health::Retired | Health::Recovering => Step::Nothing,
            Health::Proving if self.proven.is_none() => Step::Nothing,
            Health::Proving | Health::Ready => {
                self.recover(now);
                // Whatever is in flight was sent before the signal and proves nothing now.
                self.challenge(now)
            }
        }
    }

    fn recover(&mut self, now: Instant) {
        if self.recovery.is_none() {
            self.recovery = Some((now + self.timing.recovery, now));
            self.recovery_id = rand::random_range(1..=u64::MAX);
            self.stale_proofs = self.proofs;
            self.recoveries += 1;
            self.health = Health::Recovering;
        }
    }

    /// Answer a challenge from the other end with whether this end is ready, which for a host also
    /// means it takes flows: its caller opens them as soon as it hears so. A challenge that names
    /// a new recovery, or arrives while this end's proof is stale, makes it check its own
    /// direction too.
    pub(super) fn challenged(&mut self, now: Instant, recovery: u64) -> (bool, Step) {
        if self.health == Health::Retired {
            return (false, Step::Nothing);
        }
        if recovery != 0 && recovery != self.peer_recovery {
            self.peer_recovery = recovery;
            self.stale_proofs = self.proofs;
            self.proven_both = false;
            if self.health == Health::Ready {
                self.health = Health::Proving;
            }
            // Whatever is in flight was sent before and proves nothing now.
            return (false, self.challenge(now));
        }
        let ready = self.ready(now) && (!self.hosts || self.accepts_flows());
        let step = if self.health == Health::Ready && self.stale(now) && self.outstanding.is_none()
        {
            self.health = Health::Proving;
            self.challenge(now)
        } else {
            Step::Nothing
        };
        (ready, step)
    }

    /// The other end answered. Only the outstanding challenge counts.
    pub(super) fn answered(&mut self, now: Instant, nonce: [u8; NONCE], ready: bool) {
        let Some((outstanding, sent)) = self.outstanding else {
            return;
        };
        if outstanding != nonce || self.health == Health::Retired {
            return;
        }
        self.outstanding = None;
        if self
            .recovery_started()
            .is_some_and(|started| sent < started)
        {
            return;
        }
        if !ready && self.health == Health::Ready {
            // The other end lost its proof: no new flows here either. This answer still proves
            // this direction now.
            self.recover(now);
        }
        let period = self.timing.interval.mul_f64(rand::random_range(0.8..=1.0));
        self.proven = Some((now, now + period));
        self.proofs += 1;
        self.peer_ready = ready;
        if ready {
            self.health = Health::Ready;
            self.recovery = None;
            self.recovery_id = 0;
            self.proven_both = true;
        } else {
            self.hold_until = Some(now + self.timing.reprobe);
        }
    }

    /// Advance to `now`. `active` says whether the link carries flows, which keeps it checking.
    pub(super) fn poll(&mut self, now: Instant, active: bool) -> Step {
        if self.health == Health::Retired {
            return Step::Nothing;
        }
        if self.recovery.is_some_and(|(deadline, _)| now >= deadline) {
            self.health = Health::Retired;
            return Step::Retire;
        }
        if let Some((_, sent)) = self.outstanding {
            if now.duration_since(sent) < self.timing.unanswered {
                return Step::Nothing;
            }
            // A link that was proven before recovers; a new one just keeps asking until its setup
            // budget runs out.
            if self.proven.is_some() {
                self.recover(now);
            }
            return self.challenge(now);
        }
        if self.hold_until.is_some_and(|until| now < until) {
            return Step::Nothing;
        }
        let due = match self.health {
            Health::Proving | Health::Recovering => true,
            Health::Ready => active && self.proven.is_none_or(|(_, due)| now >= due),
            Health::Retired => false,
        };
        if due {
            return self.challenge(now);
        }
        Step::Nothing
    }

    /// Recheck a link that sat idle before it takes a new flow.
    pub(super) fn reuse(&mut self, now: Instant) -> Step {
        if self.health == Health::Ready && self.stale(now) {
            self.health = Health::Proving;
            if self.outstanding.is_none() {
                return self.challenge(now);
            }
        }
        Step::Nothing
    }

    /// When [`Self::poll`] next has something to do.
    pub(super) fn next_wake(&self, active: bool) -> Option<Instant> {
        let mut wake = self.recovery.map(|(deadline, _)| deadline);
        let mut consider = |at: Instant| wake = Some(wake.map_or(at, |wake| wake.min(at)));
        if let Some((_, sent)) = self.outstanding {
            consider(sent + self.timing.unanswered);
        } else if let Some(until) = self.hold_until {
            consider(until);
        } else if self.health == Health::Ready
            && active
            && let Some((_, due)) = self.proven
        {
            consider(due);
        }
        wake
    }

    pub(super) fn retire(&mut self) {
        self.health = Health::Retired;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIMING: CheckTiming = CheckTiming {
        interval: Duration::from_secs(5),
        unanswered: Duration::from_secs(1),
        recovery: Duration::from_secs(5),
        reprobe: Duration::from_millis(100),
    };

    fn nonce(step: Step) -> [u8; NONCE] {
        match step {
            Step::Challenge(nonce) => nonce,
            other => panic!("expected a challenge, got {other:?}"),
        }
    }

    /// A link proven both ways at `start`.
    fn ready(start: Instant) -> Checks {
        let mut checks = Checks::calling(TIMING);
        let first = nonce(checks.poll(start, true));
        checks.answered(start, first, true);
        assert_eq!(checks.health(), Health::Ready);
        checks
    }

    /// A stand-in for one direction's key from the link's TLS session.
    fn key(direction: u8) -> impl Fn(&[u8]) -> Option<[u8; TAG]> {
        move |body| {
            use sha2::Digest;
            let digest = sha2::Sha256::new()
                .chain_update([direction])
                .chain_update(body)
                .finalize();
            digest[..TAG].try_into().ok()
        }
    }

    #[test]
    fn a_challenge_fills_a_link_packet_that_only_its_key_opens() {
        let (nonce, mine, theirs) = ([7; NONCE], key(1), key(2));
        let sent = challenge(nonce, 5, &mine).expect("sealed");
        assert_eq!(sent.len(), LINK_PACKET);
        assert!(is_challenge(&sent));
        assert_eq!(&sent[1..17], &nonce);
        assert_eq!(&sent[17..25], &5_u64.to_be_bytes());
        assert_eq!(open_challenge(&sent, &mine), Some((nonce, 5)));
        // Another key, a changed byte, or one byte short or long is no challenge.
        assert_eq!(open_challenge(&sent, &theirs), None);
        let mut changed = sent.to_vec();
        changed[100] ^= 1;
        assert_eq!(open_challenge(&changed, &mine), None);
        assert_eq!(open_challenge(&sent[..LINK_PACKET - 1], &mine), None);
        assert_eq!(open_challenge(&[&sent[..], &[0]].concat(), &mine), None);
        // Without a key there is nothing to send or open.
        assert_eq!(challenge(nonce, 5, &|_| None), None);
        assert_eq!(open_challenge(&sent, &|_| None), None);
        // Every QUIC packet has the fixed bit set.
        assert!(!is_challenge(&[0x40]));
        assert!(!is_challenge(&[0xc3]));
    }

    #[test]
    fn a_response_is_exactly_its_nonce_and_readiness() {
        let nonce = [7; NONCE];
        let answer = response(nonce, true);
        assert_eq!(answer.len(), 26);
        assert_eq!(decode_response(&answer, 8), Some((nonce, true)));
        assert_eq!(
            decode_response(&response(nonce, false), 8),
            Some((nonce, false))
        );
        // A padded or unknown response is not one.
        let mut padded = answer.to_vec();
        padded.resize(1_208, 0);
        assert_eq!(decode_response(&padded, 8), None);
        assert_eq!(decode_response(&[&answer[..25], &[2]].concat(), 8), None);
        let mut kind = answer.to_vec();
        kind[8] = 1;
        assert_eq!(decode_response(&kind, 8), None);
    }

    #[test]
    fn a_link_is_ready_once_its_own_challenge_returns_and_the_other_end_is_ready() {
        let start = Instant::now();
        let mut checks = Checks::calling(TIMING);
        let first = nonce(checks.poll(start, false));
        // Only one challenge at a time.
        assert_eq!(checks.poll(start, false), Step::Nothing);
        checks.answered(start, first, false);
        assert_eq!(checks.health(), Health::Proving);
        // The other end is asked again, but not at once.
        assert_eq!(checks.poll(start, false), Step::Nothing);
        let later = start + TIMING.reprobe;
        let second = nonce(checks.poll(later, false));
        // A stale answer is ignored.
        checks.answered(later, first, true);
        assert_eq!(checks.health(), Health::Proving);
        checks.answered(later, second, true);
        assert_eq!(checks.health(), Health::Ready);
    }

    #[test]
    fn an_active_link_checks_within_the_interval_and_an_idle_one_does_not() {
        let start = Instant::now();
        let mut checks = ready(start);
        let due = checks.next_wake(true).expect("a check is due");
        assert!(due > start + TIMING.interval.mul_f64(0.79) && due <= start + TIMING.interval);
        assert_eq!(checks.next_wake(false), None);
        assert_eq!(checks.poll(start + TIMING.interval, false), Step::Nothing);
        nonce(checks.poll(due, true));
    }

    #[test]
    fn silent_shrink_is_detected_within_six_seconds_and_retired_five_seconds_later() {
        let start = Instant::now();
        let mut checks = ready(start);
        let due = checks.next_wake(true).expect("due");
        nonce(checks.poll(due, true));
        let detected = checks.next_wake(true).expect("unanswered");
        assert!(matches!(checks.poll(detected, true), Step::Challenge(_)));
        assert_eq!(checks.health(), Health::Recovering);
        assert!(detected <= start + Duration::from_secs(6));
        // Reprobes go out once a second, and duplicates do not extend the deadline.
        let mut now = detected;
        loop {
            checks.undersized(now);
            let wake = checks.next_wake(true).expect("a deadline");
            now = wake;
            match checks.poll(now, true) {
                Step::Retire => break,
                Step::Challenge(_) => {}
                Step::Nothing => {}
            }
        }
        assert_eq!(checks.health(), Health::Retired);
        assert_eq!(now, detected + TIMING.recovery);
    }

    #[test]
    fn only_proof_sent_after_recovery_started_ends_it_before_the_deadline() {
        let start = Instant::now();
        let mut checks = ready(start);
        let due = checks.next_wake(true).expect("due");
        let in_flight = nonce(checks.poll(due, true));
        let signal = due + Duration::from_millis(10);
        let fresh = nonce(checks.undersized(signal));
        assert_eq!(checks.health(), Health::Recovering);
        // The answer to what was in flight before the signal is late and proves nothing.
        checks.answered(signal, in_flight, true);
        assert_eq!(checks.health(), Health::Recovering);
        // Fresh proof this way, but the other end is not ready yet: still no flows.
        let later = signal + Duration::from_millis(50);
        checks.answered(later, fresh, false);
        assert_eq!(checks.health(), Health::Recovering);
        assert!(!checks.accepts_flows());
        let again = nonce(checks.poll(later + TIMING.reprobe, true));
        let both = later + TIMING.reprobe + Duration::from_millis(50);
        checks.answered(both, again, true);
        assert_eq!(checks.health(), Health::Ready);
        assert!(checks.recovery_started().is_none());
        // The old deadline is gone.
        assert_ne!(checks.poll(signal + TIMING.recovery, true), Step::Retire);
        assert_eq!(checks.health(), Health::Ready);
    }

    #[test]
    fn a_peer_that_lost_its_proof_stops_new_flows_here_too() {
        let start = Instant::now();
        let mut checks = ready(start);
        let due = checks.next_wake(true).expect("due");
        let next = nonce(checks.poll(due, true));
        checks.answered(due, next, false);
        assert_eq!(checks.health(), Health::Recovering);
        // Its own direction is still fresh, so it tells the other end it is ready.
        assert!(checks.challenged(due, 0).0);
    }

    #[test]
    fn a_host_takes_flows_only_once_both_directions_were_proven() {
        let start = Instant::now();
        let mut checks = Checks::hosting(TIMING);
        let first = nonce(checks.poll(start, false));
        // Its own direction is proven, but the caller's is not.
        checks.answered(start, first, false);
        assert!(!checks.accepts_flows());
        let second = nonce(checks.poll(start + TIMING.reprobe, false));
        checks.answered(start + TIMING.reprobe, second, true);
        assert!(checks.accepts_flows());
    }

    #[test]
    fn a_host_tells_its_caller_it_is_ready_only_while_it_takes_flows() {
        let start = Instant::now();
        let mut host = Checks::hosting(TIMING);
        let first = nonce(host.poll(start, false));
        // Its own direction is proven, but it takes no flows until the caller's is too.
        host.answered(start, first, false);
        assert!(!host.challenged(start, 0).0);
        let second = nonce(host.poll(start + TIMING.reprobe, false));
        let both = start + TIMING.reprobe;
        host.answered(both, second, true);
        assert!(host.challenged(both, 0).0);

        // Recovering, with fresh proof this way but not the other: still no flows.
        let signal = both + Duration::from_millis(10);
        let fresh = nonce(host.undersized(signal));
        host.answered(signal, fresh, false);
        assert!(!host.accepts_flows());
        assert!(!host.challenged(signal, 0).0);
    }

    #[test]
    fn a_host_takes_no_flows_once_its_caller_starts_a_recovery() {
        let start = Instant::now();
        let mut host = Checks::hosting(TIMING);
        let first = nonce(host.poll(start, true));
        host.answered(start, first, true);
        assert!(host.accepts_flows());
        let signal = start + Duration::from_millis(100);
        let fresh = nonce(host.challenged(signal, 9).1);
        assert!(!host.accepts_flows());
        host.answered(signal + Duration::from_millis(10), fresh, true);
        assert!(host.accepts_flows());
    }

    #[test]
    fn a_peer_that_recovers_needs_fresh_proof_this_way_too() {
        let start = Instant::now();
        let mut checks = ready(start);
        let signal = start + Duration::from_millis(100);
        // Its proof is recent, but the other end started a recovery after it.
        let (ready_now, step) = checks.challenged(signal, 9);
        assert!(!ready_now);
        let fresh = nonce(step);
        assert_eq!(checks.health(), Health::Proving);
        // The same recovery asks again: still not ready, and no second challenge.
        assert_eq!(checks.challenged(signal, 9), (false, Step::Nothing));
        let proven = signal + Duration::from_millis(10);
        checks.answered(proven, fresh, true);
        assert_eq!(checks.health(), Health::Ready);
        assert_eq!(checks.challenged(proven, 9), (true, Step::Nothing));
    }

    #[test]
    fn proof_from_the_moment_a_recovery_starts_is_not_fresh() {
        let start = Instant::now();
        // Heard from the other end, on the same clock tick as the last proof.
        let mut checks = ready(start);
        nonce(checks.challenged(start, 9).1);
        assert!(!checks.challenged(start, 9).0);
        // Started here.
        let mut checks = ready(start);
        nonce(checks.undersized(start));
        assert!(!checks.challenged(start, 0).0);
    }

    #[test]
    fn a_recovering_end_names_its_recovery_in_its_challenges() {
        let start = Instant::now();
        let mut checks = ready(start);
        assert_eq!(checks.recovery_id(), 0);
        nonce(checks.undersized(start));
        let recovery = checks.recovery_id();
        assert_ne!(recovery, 0);
        // Asking again during the same recovery names the same one.
        let again = start + TIMING.unanswered;
        nonce(checks.poll(again, true));
        assert_eq!(checks.recovery_id(), recovery);
    }
}
