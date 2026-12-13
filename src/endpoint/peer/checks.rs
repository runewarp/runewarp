//! Size checks: proof that full-size packets cross a link in each direction.
//!
//! Each end sends a challenge, a full-size session datagram under flow ID zero, inside the link's
//! QUIC like any other datagram, so it is encrypted, authenticated, congestion controlled and never
//! replayed. Its packet always crosses as exactly a [`LINK_PACKET`] (see the carriage's wire form),
//! and the other end answers it with its nonce and whether its own direction is proven, in a small
//! datagram. A response is never answered. A link takes flows once this end's challenge came back
//! and the other end said it is ready too. Smaller packets, such as keepalives, prove nothing.
//!
//! On an active link each end checks again a random 80–95% of [`CheckTiming::interval`] after its
//! last proof. A challenge left unanswered for [`CheckTiming::unanswered`], a packet too large to
//! send or a Relay notice starts one recovery deadline. A recovering end sends a small notice
//! beside each challenge, which crosses even where its challenges do not, and names its recovery in
//! both, so the other end stops new flows at once and proves its own direction again too. Until
//! fresh proof arrives both ways no new flow starts, and at the deadline the link is retired. An
//! answer that arrives once its wait or the deadline has run out counts for nothing.
//!
//! Each end numbers its challenges and recoveries in order. A challenge numbered no higher than
//! one already seen, or a recovery already heard of, changes nothing and is not answered, so
//! datagrams that QUIC delivers out of order cannot undo newer state. A new recovery from the other
//! end voids any proof here, but the challenge it asks for goes out no sooner than one
//! [`CheckTiming::reprobe`] after the last, so a peer naming new recoveries quickly cannot make
//! this end send a burst, put off its next check or move its deadline.

use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use tokio::time::Instant;

#[cfg(doc)]
use crate::tunnel::LINK_PACKET;

use super::{FLOW_ID, SESSION_PAYLOAD, encode_flow_id};
use crate::metrics::{LabelledCounter, label_enum};

const CHALLENGE: u8 = 1;
const RESPONSE: u8 = 2;
const RECOVERING: u8 = 3;
pub(super) const NONCE: usize = 16;

/// When an active link checks again after a proof, as a fraction of [`CheckTiming::interval`]:
/// staggered, and early enough that an unanswered check is found within six seconds of the last
/// proof at production timings, with a quarter second to spare.
const NEXT_CHECK: std::ops::RangeInclusive<f64> = 0.8..=0.95;

/// Challenges one end answers in a burst. Beyond it, one more every half [`CheckTiming::reprobe`]:
/// twice what an honest peer sends while it waits for the other end to be ready.
const ANSWER_BURST: u32 = 4;

/// How many times in a row an end asks again at once after the other end answered that it was not
/// ready. Two new ends always find each other not ready, and each turns ready on what the other's
/// next challenge or answer brings, so a wait in between only delays the link. The first challenge
/// and these stay within [`ANSWER_BURST`].
const PROMPT_REPEATS: u32 = 2;

/// How often a link checks, and how long it waits.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CheckTiming {
    /// The longest time between two proofs in one direction of an active link.
    pub(crate) interval: Duration,
    /// How long a challenge may stay unanswered before the link recovers.
    pub(crate) unanswered: Duration,
    /// How long a recovering link has to prove itself again before it is retired.
    pub(crate) recovery: Duration,
    /// How long to wait before asking again when the other end was still not ready after the
    /// prompt repeats.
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
    /// A check failed, here or at the other end. No new flows until fresh proof both ways, or
    /// retirement at the deadline.
    Recovering,
    /// Closed, and every flow with it.
    Retired,
}

/// A size check message, after its flow ID.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum CheckMessage {
    /// `sequence` numbers the sender's challenges from one, and `recovery` its latest recovery,
    /// or zero.
    Challenge {
        nonce: [u8; NONCE],
        sequence: u64,
        recovery: u64,
    },
    Response {
        nonce: [u8; NONCE],
        ready: bool,
    },
    /// The sender is recovering: small, so it crosses where a challenge may not.
    Recovering {
        recovery: u64,
    },
}

/// A challenge: exactly a full-size session datagram, zero after its fields.
pub(super) fn challenge(nonce: [u8; NONCE], sequence: u64, recovery: u64) -> Bytes {
    let mut message = BytesMut::with_capacity(SESSION_PAYLOAD);
    message.put_slice(&encode_flow_id(0));
    message.put_u8(CHALLENGE);
    message.put_slice(&nonce);
    message.put_u64(sequence);
    message.put_u64(recovery);
    message.resize(SESSION_PAYLOAD, 0);
    message.freeze()
}

/// An answer: small, so it proves nothing about size.
pub(super) fn response(nonce: [u8; NONCE], ready: bool) -> Bytes {
    let mut message = BytesMut::with_capacity(FLOW_ID + 1 + NONCE + 1);
    message.put_slice(&encode_flow_id(0));
    message.put_u8(RESPONSE);
    message.put_slice(&nonce);
    message.put_u8(u8::from(ready));
    message.freeze()
}

pub(super) fn recovering(recovery: u64) -> Bytes {
    let mut message = BytesMut::with_capacity(FLOW_ID + 1 + 8);
    message.put_slice(&encode_flow_id(0));
    message.put_u8(RECOVERING);
    message.put_u64(recovery);
    message.freeze()
}

/// Decode a whole datagram whose flow ID is zero. Anything but exactly one of the messages above
/// is `None`.
pub(super) fn decode(datagram: &[u8], flow_id_length: usize) -> Option<CheckMessage> {
    let body = datagram.get(flow_id_length..)?;
    let (&kind, rest) = body.split_first()?;
    let u64_at = |at: usize| -> Option<u64> {
        Some(u64::from_be_bytes(rest.get(at..at + 8)?.try_into().ok()?))
    };
    match kind {
        CHALLENGE if datagram.len() == SESSION_PAYLOAD => {
            let fields = NONCE + 8 + 8;
            if rest.get(fields..)?.iter().any(|&byte| byte != 0) {
                return None;
            }
            Some(CheckMessage::Challenge {
                nonce: rest.get(..NONCE)?.try_into().ok()?,
                sequence: u64_at(NONCE)?,
                recovery: u64_at(NONCE + 8)?,
            })
        }
        RESPONSE if rest.len() == NONCE + 1 => Some(CheckMessage::Response {
            nonce: rest.get(..NONCE)?.try_into().ok()?,
            ready: match rest[NONCE] {
                0 => false,
                1 => true,
                _ => return None,
            },
        }),
        RECOVERING if rest.len() == 8 => Some(CheckMessage::Recovering {
            recovery: u64_at(0)?,
        }),
        _ => None,
    }
}

label_enum!(
/// Why a check message did nothing.
CheckDrop, "reason", {
    /// Received: a challenge older than one already seen, a response to no outstanding
    /// challenge, or anything that came once the wait for it or the recovery deadline ran out.
    Stale => "stale",
    /// Received: a challenge beyond what this end answers in a burst, or a notice naming a new
    /// recovery within one reprobe of the last, whose check waits for the next reprobe.
    Excess => "excess",
    /// Sending: QUIC would not take it, as the link was closing.
    Unsent => "unsent",
});

label_enum!(
/// What one end's checks did.
CheckEvent, "event", {
    /// A challenge went out, repeats included.
    Sent => "sent",
    /// A challenge got no answer in time.
    Unanswered => "unanswered",
    /// This end found that full-size packets do not get through, and started a recovery.
    Recovering => "recovering",
    /// The recovery deadline passed without fresh proof, which retires the link.
    Retired => "retired",
});

/// What a link should do after a check event.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum Step {
    Nothing,
    Challenge([u8; NONCE]),
    Retire,
}

/// What one end of a link did so far.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct CheckTally {
    /// Challenges sent.
    pub(crate) challenges: u64,
    /// Challenges from the other end answered.
    pub(crate) answered: u64,
    /// Recoveries started here, rather than heard of.
    pub(crate) recoveries: u64,
    /// The latest challenge is still unanswered.
    pub(crate) outstanding: bool,
}

/// A recovery deadline, and the moment recovery started: proof older than that is stale.
#[derive(Clone, Copy)]
struct Recovery {
    deadline: Instant,
    started: Instant,
    /// This end found the failure, rather than heard of it, so it tells the other end.
    own: bool,
}

/// One end's checks of a link.
pub(super) struct Checks {
    timing: CheckTiming,
    events: LabelledCounter<CheckEvent>,
    health: Health,
    outstanding: Option<([u8; NONCE], Instant)>,
    /// When this end last sent a challenge, which paces those the other end asks for.
    last_challenge: Option<Instant>,
    /// When the other end last named a new recovery.
    heard_recovery: Option<Instant>,
    /// When this end's direction was last proven, and when the next check is due after it.
    proven: Option<(Instant, Instant)>,
    recovery: Option<Recovery>,
    /// No challenge goes out before this, after the other end said it was not ready.
    hold_until: Option<Instant>,
    /// How many answers in a row said that the other end was not ready.
    not_ready: u32,
    /// How many times this end's direction was proven.
    proofs: u64,
    /// Both directions were proven at least once.
    proven_both: bool,
    /// How many challenges this end sent, which numbers the latest one.
    challenges: u64,
    /// How many recoveries this end started, which numbers the latest one.
    recoveries: u64,
    /// The highest challenge and recovery numbers heard from the other end.
    peer_challenge: u64,
    peer_recovery: u64,
    /// When the next challenge from the other end can be answered without dipping into the burst.
    answer_at: Option<Instant>,
    /// Proofs up to this count came before a recovery, here or at the other end, and no longer
    /// make this end ready.
    stale_proofs: u64,
    /// This end takes flows rather than opens them.
    hosts: bool,
    /// How many challenges this end answered.
    answers: u64,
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
            events: LabelledCounter::default(),
            hosts,
            health: Health::Proving,
            outstanding: None,
            last_challenge: None,
            heard_recovery: None,
            proven: None,
            recovery: None,
            hold_until: None,
            not_ready: 0,
            proofs: 0,
            proven_both: false,
            challenges: 0,
            recoveries: 0,
            peer_challenge: 0,
            peer_recovery: 0,
            answer_at: None,
            stale_proofs: 0,
            answers: 0,
        }
    }

    /// Count what these checks do in `events`.
    pub(super) fn counting(mut self, events: LabelledCounter<CheckEvent>) -> Self {
        self.events = events;
        self
    }

    pub(super) fn health(&self) -> Health {
        self.health
    }

    pub(super) fn recovery_started(&self) -> Option<Instant> {
        self.recovery.map(|recovery| recovery.started)
    }

    /// The number of this end's latest challenge, and of its latest recovery or zero, which its
    /// challenges carry.
    pub(super) fn numbers(&self) -> (u64, u64) {
        (self.challenges, self.recoveries)
    }

    /// The recovery this end found and must tell the other end of, if any.
    pub(super) fn own_recovery(&self) -> Option<u64> {
        self.recovery
            .is_some_and(|recovery| recovery.own)
            .then_some(self.recoveries)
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

    #[cfg(test)]
    pub(super) fn tally(&self) -> CheckTally {
        CheckTally {
            challenges: self.challenges,
            answered: self.answers,
            recoveries: self.recoveries,
            outstanding: self.outstanding.is_some(),
        }
    }

    fn challenge(&mut self, now: Instant) -> Step {
        self.events.inc(CheckEvent::Sent);
        self.challenges += 1;
        let nonce = rand::random();
        self.outstanding = Some((nonce, now));
        self.last_challenge = Some(now);
        self.hold_until = None;
        Step::Challenge(nonce)
    }

    /// Something said full-size packets do not get through now. The first such signal starts the
    /// only deadline; later ones change nothing.
    pub(super) fn undersized(&mut self, now: Instant) -> Step {
        if self.expired(now) {
            return Step::Nothing;
        }
        match self.health {
            Health::Retired | Health::Recovering => Step::Nothing,
            Health::Proving if self.proven.is_none() => Step::Nothing,
            Health::Proving | Health::Ready => {
                self.recover(now, true);
                // Whatever is in flight was sent before the signal and proves nothing now.
                self.challenge(now)
            }
        }
    }

    /// Retired, or past the recovery deadline: whatever arrives now, the next poll retires the link.
    fn expired(&self, now: Instant) -> bool {
        self.health == Health::Retired
            || self
                .recovery
                .is_some_and(|recovery| now >= recovery.deadline)
    }

    /// Start the only deadline, unless one runs already. Proof from before it no longer counts.
    fn recover(&mut self, now: Instant, own: bool) {
        if self.recovery.is_none() {
            self.recovery = Some(Recovery {
                deadline: now + self.timing.recovery,
                started: now,
                own,
            });
            if own {
                self.events.inc(CheckEvent::Recovering);
                self.recoveries += 1;
            }
            self.stale_proofs = self.proofs;
            self.proven_both = false;
            self.health = Health::Recovering;
        }
    }

    /// The other end named recovery `recovery`. A new one stops new flows here too, at once, and
    /// makes this end prove its own direction again: at the next [`Self::poll`], but no sooner
    /// than one reprobe after its last challenge. One heard of before changes nothing. A new one
    /// within one reprobe of the last is counted as excess.
    pub(super) fn peer_recovering(&mut self, now: Instant, recovery: u64) -> Option<CheckDrop> {
        if recovery <= self.peer_recovery || self.expired(now) {
            return None;
        }
        self.peer_recovery = recovery;
        self.stale_proofs = self.proofs;
        self.proven_both = false;
        match self.proven {
            // A link that was proven shares the other end's deadline, as it was heard.
            Some(_) => self.recover(now, false),
            None => self.health = Health::Proving,
        }
        // Whatever is in flight was sent before and proves nothing now.
        self.outstanding = None;
        self.hold_until = self
            .last_challenge
            .map(|sent| sent + self.timing.reprobe)
            .filter(|at| *at > now);
        let excess = self
            .heard_recovery
            .is_some_and(|heard| now < heard + self.timing.reprobe);
        self.heard_recovery = Some(now);
        excess.then_some(CheckDrop::Excess)
    }

    /// Answer challenge `sequence` from the other end, which names its recovery `recovery`: with
    /// whether this end is ready, which for a host also means it takes flows, as its caller opens
    /// them as soon as it hears so. A challenge older than one already answered, or beyond the
    /// burst, gets no answer. One that names a new recovery stops new flows here, answered or not,
    /// and makes this end check its own direction as [`Self::peer_recovering`] does. One that
    /// arrives while this end's proof is stale makes it check at once.
    pub(super) fn challenged(
        &mut self,
        now: Instant,
        sequence: u64,
        recovery: u64,
    ) -> Result<(bool, Step), CheckDrop> {
        if sequence <= self.peer_challenge || self.expired(now) {
            return Err(CheckDrop::Stale);
        }
        self.peer_challenge = sequence;
        // Its pace is the answer rate's to bound, not counted twice.
        let _ = self.peer_recovering(now, recovery);
        let gap = self.timing.reprobe / 2;
        let earliest = self.answer_at.map_or(now, |at| at.max(now));
        if earliest > now + gap * (ANSWER_BURST - 1) {
            return Err(CheckDrop::Excess);
        }
        self.answer_at = Some(earliest + gap);
        self.answers += 1;
        let ready = self.ready(now) && (!self.hosts || self.accepts_flows());
        let step = if self.health == Health::Ready && self.stale(now) && self.outstanding.is_none()
        {
            self.health = Health::Proving;
            self.challenge(now)
        } else {
            Step::Nothing
        };
        Ok((ready, step))
    }

    /// The other end answered. Only the outstanding challenge counts, and only within its wait and
    /// before the deadline: a later answer leaves both for the next [`Self::poll`].
    pub(super) fn answered(
        &mut self,
        now: Instant,
        nonce: [u8; NONCE],
        ready: bool,
    ) -> Result<(), CheckDrop> {
        let Some((outstanding, sent)) = self.outstanding else {
            return Err(CheckDrop::Stale);
        };
        if outstanding != nonce
            || self.expired(now)
            || now.duration_since(sent) >= self.timing.unanswered
        {
            return Err(CheckDrop::Stale);
        }
        self.outstanding = None;
        if self
            .recovery_started()
            .is_some_and(|started| sent < started)
        {
            return Err(CheckDrop::Stale);
        }
        if !ready && self.health == Health::Ready {
            // The other end lost its proof, perhaps before its notice arrived: no new flows here
            // either, under a deadline of its own. The recovery is the other end's, so this end
            // neither counts nor names one. This answer still proves this direction now.
            self.recover(now, false);
        }
        let period = self.timing.interval.mul_f64(rand::random_range(NEXT_CHECK));
        self.proven = Some((now, now + period));
        self.proofs += 1;
        if ready {
            self.health = Health::Ready;
            self.recovery = None;
            self.proven_both = true;
            self.not_ready = 0;
        } else {
            self.not_ready += 1;
            self.hold_until = (self.not_ready > PROMPT_REPEATS).then(|| now + self.timing.reprobe);
        }
        Ok(())
    }

    /// Advance to `now`. `active` says whether the link carries flows, which keeps it checking.
    pub(super) fn poll(&mut self, now: Instant, active: bool) -> Step {
        if self.health == Health::Retired {
            return Step::Nothing;
        }
        if self
            .recovery
            .is_some_and(|recovery| now >= recovery.deadline)
        {
            self.health = Health::Retired;
            self.events.inc(CheckEvent::Retired);
            return Step::Retire;
        }
        if let Some((_, sent)) = self.outstanding {
            if now.duration_since(sent) < self.timing.unanswered {
                return Step::Nothing;
            }
            self.events.inc(CheckEvent::Unanswered);
            // A link that was proven before recovers; a new one just keeps asking until its setup
            // budget runs out.
            if self.proven.is_some() {
                self.recover(now, true);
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
        let mut wake = self.recovery.map(|recovery| recovery.deadline);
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
        checks.answered(start, first, true).expect("answered");
        assert_eq!(checks.health(), Health::Ready);
        checks
    }

    /// How long two new ends with nothing between them but `delay` each way take until the caller
    /// may open flows, and how many challenges that took together.
    fn setup(delay: Duration) -> (Duration, u64) {
        let start = Instant::now();
        let mut ends = [Checks::calling(TIMING), Checks::hosting(TIMING)];
        // What is on the way: when it arrives, at which end, and what it is.
        let mut sent: Vec<(Instant, usize, CheckMessage)> = Vec::new();
        let mut now = start;
        while ends[0].health() != Health::Ready {
            for (end, checks) in ends.iter_mut().enumerate() {
                if let Step::Challenge(nonce) = checks.poll(now, false) {
                    let (sequence, recovery) = checks.numbers();
                    let message = CheckMessage::Challenge {
                        nonce,
                        sequence,
                        recovery,
                    };
                    sent.push((now + delay, 1 - end, message));
                }
            }
            let arrivals = sent.iter().map(|(at, ..)| *at);
            let wakes = ends.iter().filter_map(|checks| checks.next_wake(false));
            now = arrivals.chain(wakes).min().expect("something happens");
            assert!(now < start + Duration::from_secs(5), "never ready");
            let arrived = sent.extract_if(.., |(at, ..)| *at <= now);
            for (_, end, message) in arrived.collect::<Vec<_>>() {
                match message {
                    CheckMessage::Challenge {
                        nonce,
                        sequence,
                        recovery,
                    } => {
                        let (ready, _) = ends[end]
                            .challenged(now, sequence, recovery)
                            .expect("within the burst");
                        let answer = CheckMessage::Response { nonce, ready };
                        sent.push((now + delay, 1 - end, answer));
                    }
                    CheckMessage::Response { nonce, ready } => {
                        ends[end].answered(now, nonce, ready).expect("in time");
                    }
                    CheckMessage::Recovering { .. } => unreachable!("nothing shrank"),
                }
            }
        }
        let challenges = ends.iter().map(|checks| checks.tally().challenges).sum();
        (now - start, challenges)
    }

    #[test]
    fn a_new_link_is_ready_after_round_trips_not_waits() {
        for delay in [0, 1, 40, 150] {
            let delay = Duration::from_millis(delay);
            let (taken, challenges) = setup(delay);
            assert!(taken <= 6 * delay, "{delay:?} each way took {taken:?}");
            assert!(challenges <= 6, "{challenges}");
        }
    }

    #[test]
    fn a_challenge_is_exactly_a_full_session_datagram_and_nothing_else_decodes_as_one() {
        let nonce = [7; NONCE];
        let sent = challenge(nonce, 3, 5);
        assert_eq!(sent.len(), SESSION_PAYLOAD);
        let decoded = Some(CheckMessage::Challenge {
            nonce,
            sequence: 3,
            recovery: 5,
        });
        assert_eq!(decode(&sent, 8), decoded);
        // One byte short or long, or anything but zero after its fields, is no challenge.
        assert_eq!(decode(&sent[..SESSION_PAYLOAD - 1], 8), None);
        assert_eq!(decode(&[&sent[..], &[0]].concat(), 8), None);
        let mut filled = sent.to_vec();
        filled[SESSION_PAYLOAD - 1] = 1;
        assert_eq!(decode(&filled, 8), None);
        // The flow ID may come in any encoding, but the datagram stays full-size.
        let narrow = [&[0][..], &sent[8..], &[0; 7]].concat();
        assert_eq!(decode(&narrow, 1), decoded);
    }

    #[test]
    fn a_response_and_a_recovery_notice_are_exactly_their_fields() {
        let nonce = [7; NONCE];
        let answer = response(nonce, true);
        assert_eq!(answer.len(), 26);
        assert_eq!(
            decode(&answer, 8),
            Some(CheckMessage::Response { nonce, ready: true })
        );
        assert_eq!(
            decode(&response(nonce, false), 8),
            Some(CheckMessage::Response {
                nonce,
                ready: false
            })
        );
        let notice = recovering(9);
        assert_eq!(notice.len(), 17);
        assert_eq!(
            decode(&notice, 8),
            Some(CheckMessage::Recovering { recovery: 9 })
        );
        // A padded or unknown message is none of them.
        let mut padded = answer.to_vec();
        padded.resize(SESSION_PAYLOAD, 0);
        assert_eq!(decode(&padded, 8), None);
        assert_eq!(decode(&[&answer[..25], &[2]].concat(), 8), None);
        assert_eq!(decode(&notice[..16], 8), None);
        let mut kind = answer.to_vec();
        kind[8] = 9;
        assert_eq!(decode(&kind, 8), None);
    }

    #[test]
    fn a_link_is_ready_once_its_own_challenge_returns_and_the_other_end_is_ready() {
        let start = Instant::now();
        let mut checks = Checks::calling(TIMING);
        let first = nonce(checks.poll(start, false));
        // Only one challenge at a time.
        assert_eq!(checks.poll(start, false), Step::Nothing);
        checks.answered(start, first, false).expect("answered");
        assert_eq!(checks.health(), Health::Proving);
        // The other end is asked again: at once at first, and then no more often than it answers.
        for _ in 0..PROMPT_REPEATS {
            let repeat = nonce(checks.poll(start, false));
            checks.answered(start, repeat, false).expect("answered");
        }
        assert_eq!(checks.poll(start, false), Step::Nothing);
        let later = start + TIMING.reprobe;
        let last = nonce(checks.poll(later, false));
        // A stale answer is ignored, and counted.
        assert_eq!(checks.answered(later, first, true), Err(CheckDrop::Stale));
        assert_eq!(checks.health(), Health::Proving);
        checks.answered(later, last, true).expect("answered");
        assert_eq!(checks.health(), Health::Ready);
        // The same answer again counts for nothing.
        assert_eq!(checks.answered(later, last, true), Err(CheckDrop::Stale));
        assert_eq!(checks.numbers(), (4, 0));
    }

    #[test]
    fn an_active_link_checks_within_the_interval_and_an_idle_one_does_not() {
        let start = Instant::now();
        // Staggered, and early enough that an unanswered check is found well within six seconds.
        let dues: Vec<Duration> = (0..200)
            .map(|_| ready(start).next_wake(true).expect("a check is due") - start)
            .collect();
        let (earliest, latest) = (TIMING.interval.mul_f64(0.8), TIMING.interval.mul_f64(0.95));
        assert!(dues.iter().all(|due| (earliest..=latest).contains(due)));
        assert!(dues.iter().any(|due| *due < TIMING.interval.mul_f64(0.85)));
        assert!(dues.iter().any(|due| *due > TIMING.interval.mul_f64(0.9)));
        let mut checks = ready(start);
        let due = checks.next_wake(true).expect("a check is due");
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
        // A quarter second within six, for scheduling and for the notice to cross.
        assert!(detected <= start + Duration::from_millis(5_750));
        // Reprobes go out once a second, and duplicates do not extend the deadline.
        let mut now = detected;
        loop {
            checks.undersized(now);
            checks.peer_recovering(now, 1);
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
        assert_eq!(
            checks.answered(signal, in_flight, true),
            Err(CheckDrop::Stale)
        );
        assert_eq!(checks.health(), Health::Recovering);
        // Fresh proof this way, but the other end is not ready yet: still no flows.
        let later = signal + Duration::from_millis(50);
        checks.answered(later, fresh, false).expect("answered");
        assert_eq!(checks.health(), Health::Recovering);
        assert!(!checks.accepts_flows());
        let again = nonce(checks.poll(later + TIMING.reprobe, true));
        let both = later + TIMING.reprobe + Duration::from_millis(50);
        checks.answered(both, again, true).expect("answered");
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
        checks.answered(due, next, false).expect("answered");
        assert_eq!(checks.health(), Health::Recovering);
        // Its own direction is still fresh, so it tells the other end it is ready.
        assert!(checks.challenged(due, 1, 0).expect("answered").0);
    }

    #[test]
    fn a_host_takes_flows_only_once_both_directions_were_proven() {
        let start = Instant::now();
        let mut checks = Checks::hosting(TIMING);
        let first = nonce(checks.poll(start, false));
        // Its own direction is proven, but the caller's is not.
        checks.answered(start, first, false).expect("answered");
        assert!(!checks.accepts_flows());
        let second = nonce(checks.poll(start + TIMING.reprobe, false));
        checks
            .answered(start + TIMING.reprobe, second, true)
            .expect("answered");
        assert!(checks.accepts_flows());
    }

    #[test]
    fn a_host_tells_its_caller_it_is_ready_only_while_it_takes_flows() {
        let start = Instant::now();
        let mut host = Checks::hosting(TIMING);
        let first = nonce(host.poll(start, false));
        // Its own direction is proven, but it takes no flows until the caller's is too.
        host.answered(start, first, false).expect("answered");
        assert!(!host.challenged(start, 1, 0).expect("answered").0);
        let second = nonce(host.poll(start + TIMING.reprobe, false));
        let both = start + TIMING.reprobe;
        host.answered(both, second, true).expect("answered");
        assert!(host.challenged(both, 2, 0).expect("answered").0);

        // Recovering, with fresh proof this way but not the other: still no flows.
        let signal = both + Duration::from_millis(10);
        let fresh = nonce(host.undersized(signal));
        host.answered(signal, fresh, false).expect("answered");
        assert!(!host.accepts_flows());
        assert!(!host.challenged(signal, 3, 0).expect("answered").0);
    }

    #[test]
    fn hearing_of_a_recovery_stops_new_flows_at_once_and_shares_its_deadline() {
        let start = Instant::now();
        let mut host = Checks::hosting(TIMING);
        let first = nonce(host.poll(start, true));
        host.answered(start, first, true).expect("answered");
        assert!(host.accepts_flows());
        // A small notice crosses where the caller's challenges may not.
        let heard = start + Duration::from_millis(100);
        assert_eq!(host.peer_recovering(heard, 1), None);
        assert!(!host.accepts_flows());
        let fresh = nonce(host.poll(heard, true));
        assert_eq!(host.health(), Health::Recovering);
        // Heard of, not found here: nothing to tell the other end.
        assert_eq!(host.own_recovery(), None);
        // The same recovery again, by notice or challenge, changes nothing.
        assert_eq!(host.peer_recovering(heard, 1), None);
        assert_eq!(host.poll(heard, true), Step::Nothing);
        assert_eq!(host.challenged(heard, 1, 1), Ok((false, Step::Nothing)));
        host.answered(heard + Duration::from_millis(10), fresh, true)
            .expect("answered");
        assert!(host.accepts_flows());

        // Without fresh proof both ways, it retires with the other end.
        let again = start + Duration::from_secs(1);
        host.peer_recovering(again, 2);
        nonce(host.poll(again, true));
        let retired = loop {
            let now = host.next_wake(true).expect("a deadline");
            if host.poll(now, true) == Step::Retire {
                break now;
            }
        };
        assert_eq!(retired, again + TIMING.recovery);
    }

    #[test]
    fn a_peer_that_recovers_needs_fresh_proof_this_way_too() {
        let start = Instant::now();
        let mut checks = ready(start);
        let signal = start + Duration::from_millis(100);
        // Its proof is recent, but the other end started a recovery after it.
        assert_eq!(checks.challenged(signal, 1, 1), Ok((false, Step::Nothing)));
        let fresh = nonce(checks.poll(signal, true));
        assert_eq!(checks.health(), Health::Recovering);
        // The same recovery asks again: still not ready, and no second challenge.
        assert_eq!(checks.challenged(signal, 2, 1), Ok((false, Step::Nothing)));
        assert_eq!(checks.poll(signal, true), Step::Nothing);
        let proven = signal + Duration::from_millis(10);
        checks.answered(proven, fresh, true).expect("answered");
        assert_eq!(checks.health(), Health::Ready);
        assert_eq!(checks.challenged(proven, 3, 1), Ok((true, Step::Nothing)));
    }

    #[test]
    fn a_challenge_out_of_order_is_neither_answered_nor_acted_on() {
        let start = Instant::now();
        let mut checks = ready(start);
        assert!(checks.challenged(start, 5, 0).expect("answered").0);
        // An older challenge, or one delivered again, gets no answer, even naming a recovery the
        // newer one did not.
        let later = start + Duration::from_millis(100);
        assert_eq!(checks.challenged(later, 4, 3), Err(CheckDrop::Stale));
        assert_eq!(checks.challenged(later, 5, 0), Err(CheckDrop::Stale));
        assert_eq!(checks.health(), Health::Ready);
        // A newer one naming an older recovery than one already heard starts nothing either.
        checks.peer_recovering(later, 3);
        nonce(checks.poll(later, true));
        assert_eq!(checks.challenged(later, 6, 2), Ok((false, Step::Nothing)));
        assert_eq!(checks.health(), Health::Recovering);
    }

    #[test]
    fn challenges_beyond_a_short_burst_wait_for_the_rate_to_answer() {
        let start = Instant::now();
        let mut checks = ready(start);
        for sequence in 1..=u64::from(ANSWER_BURST) {
            assert!(checks.challenged(start, sequence, 0).is_ok(), "{sequence}");
        }
        let next = u64::from(ANSWER_BURST) + 1;
        assert_eq!(checks.challenged(start, next, 0), Err(CheckDrop::Excess));
        // One more fits every half reprobe interval.
        let later = start + TIMING.reprobe / 2;
        assert!(checks.challenged(later, next + 1, 0).is_ok());
        assert_eq!(
            checks.challenged(later, next + 2, 0),
            Err(CheckDrop::Excess)
        );
        assert_eq!(checks.tally().answered, u64::from(ANSWER_BURST) + 1);
    }

    #[test]
    fn proof_from_the_moment_a_recovery_starts_is_not_fresh() {
        let start = Instant::now();
        // Heard from the other end, on the same clock tick as the last proof.
        let mut checks = ready(start);
        checks.peer_recovering(start, 1);
        assert!(!checks.challenged(start, 1, 1).expect("answered").0);
        // Started here.
        let mut checks = ready(start);
        nonce(checks.undersized(start));
        assert!(!checks.challenged(start, 1, 0).expect("answered").0);
    }

    #[test]
    fn a_recovering_end_numbers_its_recoveries_in_order_and_tells_of_its_own() {
        let start = Instant::now();
        let mut checks = ready(start);
        assert_eq!(checks.own_recovery(), None);
        nonce(checks.undersized(start));
        assert_eq!(checks.own_recovery(), Some(1));
        // Asking again during the same recovery names the same one.
        let again = start + TIMING.unanswered;
        nonce(checks.poll(again, true));
        assert_eq!(checks.numbers().1, 1);
        let fresh = nonce(checks.poll(again + TIMING.unanswered, true));
        checks
            .answered(again + TIMING.unanswered, fresh, true)
            .expect("answered");
        assert_eq!(checks.own_recovery(), None);
        // The next one has the next number, which every challenge carries from then on.
        nonce(checks.undersized(again + TIMING.unanswered * 3));
        assert_eq!(checks.own_recovery(), Some(2));
    }

    #[test]
    fn new_recoveries_named_quickly_stop_flows_at_once_and_get_one_challenge_per_reprobe() {
        let start = Instant::now();
        let mut checks = ready(start);
        let before = checks.tally().challenges;
        // For a second, a notice or a challenge naming a new recovery every millisecond, each
        // followed by what the link does next.
        let mut sequence = 0;
        for at in 1..=1_000 {
            let now = start + Duration::from_millis(at);
            match at % 2 {
                0 => {
                    let _ = checks.peer_recovering(now, at);
                }
                _ => {
                    sequence += 1;
                    let _ = checks.challenged(now, sequence, at);
                }
            }
            assert!(!checks.accepts_flows(), "{at}");
            assert_eq!(checks.health(), Health::Recovering, "{at}");
            assert_ne!(checks.poll(now, true), Step::Retire);
        }
        // One challenge every reprobe after the last, never more, and never put off.
        let sent = checks.tally().challenges - before;
        assert_eq!(sent, 10);
    }

    #[test]
    fn new_recoveries_named_until_the_deadline_never_move_it() {
        let start = Instant::now();
        let mut checks = ready(start);
        let first = start + Duration::from_millis(10);
        let mut recovery = 0;
        let retired = loop {
            recovery += 1;
            let now = start + Duration::from_millis(10 * recovery);
            let _ = checks.peer_recovering(now, recovery);
            if checks.poll(now, true) == Step::Retire {
                break now;
            }
        };
        assert_eq!(retired, first + TIMING.recovery);
    }

    #[test]
    fn an_answer_to_a_challenge_sent_before_a_new_recovery_proves_nothing() {
        let start = Instant::now();
        let mut checks = ready(start);
        let due = checks.next_wake(true).expect("due");
        let in_flight = nonce(checks.poll(due, true));
        let heard = due + Duration::from_millis(10);
        let _ = checks.peer_recovering(heard, 1);
        assert_eq!(checks.health(), Health::Recovering);
        assert_eq!(
            checks.answered(heard + Duration::from_millis(1), in_flight, true),
            Err(CheckDrop::Stale)
        );
        assert_eq!(checks.health(), Health::Recovering);
        // Another new recovery before the next reprobe neither sends one nor puts it off.
        let again = heard + Duration::from_millis(50);
        assert_eq!(checks.peer_recovering(again, 2), Some(CheckDrop::Excess));
        assert_eq!(checks.poll(again, true), Step::Nothing);
        let reprobe = due + TIMING.reprobe;
        assert_eq!(checks.next_wake(true), Some(reprobe));
        let fresh = nonce(checks.poll(reprobe, true));
        checks
            .answered(reprobe + Duration::from_millis(1), fresh, true)
            .expect("answered");
        assert_eq!(checks.health(), Health::Ready);
    }

    #[test]
    fn a_peer_not_ready_before_its_notice_stops_flows_here_without_a_recovery_of_its_own() {
        let start = Instant::now();
        let mut checks = ready(start);
        let due = checks.next_wake(true).expect("due");
        let next = nonce(checks.poll(due, true));
        checks.answered(due, next, false).expect("answered");
        assert_eq!(checks.health(), Health::Recovering);
        assert!(!checks.accepts_flows());
        // Not found here: nothing to tell the other end, and nothing counted.
        assert_eq!(checks.own_recovery(), None);
        assert_eq!(checks.tally().recoveries, 0);
        // Its notice comes after. This end proves itself again for it, naming no recovery.
        let heard = due + Duration::from_millis(10);
        let _ = checks.peer_recovering(heard, 1);
        assert!(!checks.challenged(heard, 1, 1).expect("answered").0);
        let reprobe = due + TIMING.reprobe;
        let fresh = nonce(checks.poll(reprobe, true));
        assert_eq!(checks.numbers().1, 0);
        let proven = reprobe + Duration::from_millis(1);
        checks.answered(proven, fresh, true).expect("answered");
        assert_eq!(checks.health(), Health::Ready);
        assert_eq!(checks.challenged(proven, 2, 1), Ok((true, Step::Nothing)));
        assert_eq!(checks.tally().recoveries, 0);
    }

    #[test]
    fn a_peer_not_ready_without_a_notice_resumes_on_fresh_proof_both_ways() {
        let start = Instant::now();
        let mut checks = ready(start);
        let due = checks.next_wake(true).expect("due");
        let next = nonce(checks.poll(due, true));
        checks.answered(due, next, false).expect("answered");
        // This direction was just proven, so the other end hears this end is ready.
        assert_eq!(checks.challenged(due, 1, 0), Ok((true, Step::Nothing)));
        let reprobe = due + TIMING.reprobe;
        let again = nonce(checks.poll(reprobe, true));
        assert_eq!(checks.numbers().1, 0);
        checks.answered(reprobe, again, true).expect("answered");
        assert_eq!(checks.health(), Health::Ready);
        assert_eq!(checks.own_recovery(), None);
        assert_eq!(checks.tally().recoveries, 0);
    }

    #[test]
    fn proof_at_or_after_the_deadline_is_too_late_even_before_the_link_is_polled() {
        // A long wait, so only the deadline decides.
        let timing = CheckTiming {
            unanswered: Duration::from_secs(10),
            ..TIMING
        };
        let start = Instant::now();
        for (after, in_time) in [(-1, true), (0, false), (1, false)] {
            let mut checks = Checks::calling(timing);
            let first = nonce(checks.poll(start, true));
            checks.answered(start, first, true).expect("answered");
            let signal = start + Duration::from_millis(10);
            let fresh = nonce(checks.undersized(signal));
            let deadline = signal + timing.recovery;
            let at = match after {
                -1 => deadline - Duration::from_millis(1),
                0 => deadline,
                _ => deadline + Duration::from_millis(1),
            };
            match in_time {
                true => {
                    checks.answered(at, fresh, true).expect("answered");
                    assert_eq!(checks.health(), Health::Ready);
                    assert_ne!(checks.poll(at, true), Step::Retire);
                }
                false => {
                    assert_eq!(
                        checks.answered(at, fresh, true),
                        Err(CheckDrop::Stale),
                        "{after}"
                    );
                    assert_eq!(checks.health(), Health::Recovering);
                    assert_eq!(checks.poll(at, true), Step::Retire);
                    assert_eq!(checks.health(), Health::Retired);
                }
            }
        }
    }

    #[test]
    fn an_answer_after_the_wait_does_not_count_even_before_the_link_is_polled() {
        let start = Instant::now();
        for (after, in_time) in [(-1, true), (0, false), (1, false)] {
            let mut checks = ready(start);
            let due = checks.next_wake(true).expect("due");
            let sent = nonce(checks.poll(due, true));
            let waited = due + TIMING.unanswered;
            let at = match after {
                -1 => waited - Duration::from_millis(1),
                0 => waited,
                _ => waited + Duration::from_millis(1),
            };
            match in_time {
                true => {
                    checks.answered(at, sent, true).expect("answered");
                    assert_eq!(checks.health(), Health::Ready);
                }
                false => {
                    assert_eq!(
                        checks.answered(at, sent, true),
                        Err(CheckDrop::Stale),
                        "{after}"
                    );
                    // The wait ran out: the link recovers and asks again.
                    nonce(checks.poll(at, true));
                    assert_eq!(checks.health(), Health::Recovering);
                }
            }
        }
    }
}
