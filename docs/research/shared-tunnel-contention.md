# Resource isolation on a shared Tunnel

Evidence for [#552](https://github.com/runewarp/runewarp/issues/552), measured on 12 December 2026. It asks whether unrelated Visitors, Endpoint link flows and Tunnel control keep moving when one traffic class fills a shared Tunnel connection. No production code changed.

## Answer

Not in two cases.

1. **Datagrams can starve every stream.** Quinn writes queued datagrams before stream data, so datagrams that fill each packet and arrive faster than the path drains leave no room for TCP Visitors or the control stream. Forward mode adds datagrams, so it needs a limit on them first. So does the parked Public QUIC carrier. Core on main sends none and is not affected.
2. **Unread streams can block the rest of a direction.** This is Core's [documented shared-window limit](https://github.com/runewarp/runewarp/blob/c9d7448e43965a53ebbf405d9c7ab15e25cd51b3/docs/security.md#tunnel-http3-boundary). It also blocks the control stream, so it can hold back `withdraw`, `drain` and, later, link control. Existing datagram traffic keeps flowing.

Outside those cases the existing design held in these tests. A busy stream, a stalled stream below the window, datagrams below path capacity and an unread association each left the others working.

## What was tested

| Result set | Source | What it is |
| --- | --- | --- |
| Core TCP Visitors | main `c9d7448e43965a53ebbf405d9c7ab15e25cd51b3` | Real Tunnel peers, and real Relay and Endpoint roles for revocation |
| Isolated associations | parked `e25527fa5eaca6ba5aef6059fb43c7732ed61ddb` ([#550](https://github.com/runewarp/runewarp/pull/550)) | The parked carrier's own Tunnel peers. No operator setting enables it |
| Simulated link | the same parked carrier | A real inner QUIC connection over one association, standing in for an encrypted Endpoint link. One Tunnel hop. This is not the [#464 prototype](https://github.com/runewarp/runewarp/issues/464#issuecomment-7514546104), whose results are cited separately |

Both revisions lock quinn 0.11.12, quinn-proto 0.11.19, web-transport-quinn 0.14.0 and tokio 1.54.1. Limits were production values unless a row says otherwise: 64 MiB connection window, 1,250,000-byte stream window and, on the parked carrier, a 64 KiB datagram send buffer. Reduced runs used 32 KiB and 16 KiB windows.

Path tests ran over an in-process UDP shaper on loopback: 20 Mbit/s, 5 ms each way and a 40 ms drop-tail queue in each direction, with optional seeded 1% loss. Each trial ran an independent TCP Visitor echo, 20 ms after each reply, and one new association per probe, which needs a control line each way. At Tunnel level a "TCP Visitor" is the Relay-opened stream that carries one. It has no public socket or TLS here. Every configuration had three trials in each direction. Measurement lasted 3 s, or until a control probe had been stuck for 5 s.

In the loaded direction, Quinn's lost-packet count matched the shaper's own drops to within one packet in every trial. In the starved trials the sender's 64 KiB datagram buffer was full or nearly full. Waits beyond the shaper's queue are therefore local send order, not path loss.

## Datagrams against streams

Ranges cover three trials in each direction. A quiet Visitor echo had a p95 of 16 ms.

| Load on a 20 Mbit/s path | Visitor echoes in 3 s or more | Visitor worst wait | Control lines |
| --- | --- | --- | --- |
| Quiet | 82 | 18 ms | Normal |
| One busy TCP stream | 45 to 47 | 54 ms | Normal, 56 ms worst |
| Full-size datagrams at 50% or 90% of capacity | 80 to 84 | 26 ms | Normal |
| 500-byte datagrams offered at 150% | 45 to 48 | 55 ms | Normal, 55 ms worst |
| **Full-size datagrams offered at 150%** | **0** | No reply | **None for 5 s** |
| **The same with 1% loss** | **0** | No reply | **None for 5 s** |
| **Pairs of 702-byte datagrams at 150%, with and without loss** | **0, except 1 in one trial of 12** | 4.2 s or no reply | **None for 5 s in 11 of 12** |

"Full size" is the 1,409-byte payload ceiling on a settled 1,452-byte Tunnel packet. About 50 ms under load is the shaper's own 40 ms queue, which any busy flow causes.

During an Endpoint-to-Relay flood, `withdraw` had not reached the Relay after 3 s in any of 15 trials, and the Relay stayed open to new work. With the flood in the other direction it arrived in about 10 ms. Once the load stopped, every withdrawal was confirmed, so the capacity recovered. `drain` itself does not compete with a live load: the Relay sends it only after every association has ended, so a continuing flood holds it back until the graceful deadline.

### Does a congestion-controlled link avoid this?

Only partly. The inner connection backs off, but if its packets fill the ceiling it can still keep the Tunnel's datagram queue occupied.

| Inner link carrying one bulk stream | Path loss | Visitor echoes in 3 s or more | Worst completed Visitor wait | Control lines |
| --- | --- | --- | --- | --- |
| Cubic, 1,200-byte packets | None | 46 to 48 | 54 ms | 56 ms worst |
| Cubic, 1,200-byte packets | 1% | 80 to 83 | 56 ms | 42 ms worst |
| Cubic, packets at the ceiling | None | **9** to 46 | **2.2 s** | **2.2 s worst** |
| Cubic, packets at the ceiling | 1% | 72 to 83 | 294 ms | 294 ms worst |
| BBR, 1,200-byte packets | None | 45 to 72 | 102 ms | 56 ms worst |
| BBR, 1,200-byte packets | 1% | 75 to 80 | 37 ms | 48 ms worst |
| BBR, packets at the ceiling | None | **11 to 16** | **507 ms** | 638 ms worst |
| BBR, packets at the ceiling | 1% | **1 to 3** | **4.7 s** | **0 to 2 completed, stuck for 5 s in 2 of 6 trials** |

Probes still waiting when a trial ended are not in the wait column, so it understates the worst rows. BBR at the ceiling with loss was close to total starvation.

The #464 prototype's link also sized itself to the Tunnel ceiling. Its measurements covered flows inside the link, not a TCP Visitor beside it, so it did not show this.

A Relay also cannot rely on the sender's controller. In Forward mode, a modified or faulty authorized peer can send at any rate, and the Relay would forward that onto another Endpoint's Tunnel, next to its public Visitors. On the parked Public QUIC carrier the sender need not be authorized at all: see [Separate issues](#separate-issues).

### What fixes it

These were tried in the fixture only.

| Trial | Result |
| --- | --- |
| Leave 32 or 128 bytes free in each datagram | Worked for full-size datagrams. Two smaller ones that together fill a packet still starve streams, so this is not a guarantee |
| Shrink the datagram send buffer to 4 KiB | Streams worked, but datagram goodput fell from 19.6 to about 9 Mbit/s |
| **Pace all datagrams to 80% of the connection's `cwnd / RTT`, with an 8 KiB burst, and drop the excess** | Visitor and control moved in all 36 trials, including both flood shapes, BBR at the ceiling and 1% loss. Worst Visitor wait was 52 ms without loss and 211 ms with it. Flood goodput stayed within 1.5 Mbit/s of the unpaced run |

80% and 8 KiB were the only values tried. They show the approach works and are not tuned settings. Pacing also held the BBR link's own echo p95 to 35 to 107 ms, from 190 to 493 ms.

## Streams against streams and control

Production limits, over loopback, with 50 probes per trial.

| Load | Unrelated Visitor | Relay hears `withdraw` |
| --- | --- | --- |
| Quiet | p95 0.3 to 0.4 ms | 0.4 to 2.4 ms |
| One busy stream | p95 3 to 13 ms, worst 35 ms | 0.8 to 5.5 ms |
| One Visitor not reading | p95 0.1 to 0.4 ms | 0.4 to 2.5 ms |
| **54 Visitors not reading, Relay to Endpoint** | **No reply in 1 s** | 1.3 to 3.1 ms |
| **54 Visitors not reading, Endpoint to Relay** | **No reply in 1 s** | **Not within 1 s. The Relay still opened a new stream** |

54 streams of 1,250,000 bytes exceed the 64 MiB window. When the stalled streams were dropped, the blocked probe finished within 19 ms, the withdrawal committed within 16 ms, and it was later confirmed. Reduced windows gave the same pattern.

These probes time one-way delivery, not an echo.

With the window spent toward the Endpoint and no Visitor work left on the Relay:

- `drain` did not arrive, and the Relay's fixed close backstop ended the connection. The existing test timing uses 300 ms for that backstop instead of production's 5 s.
- The Endpoint reported a protocol failure, not the documented unconfirmed drain. See [Separate issues](#separate-issues).

With the window spent in either direction, a live association still delivered 100 of 100 datagrams each way. A new `association_open` (Relay to Endpoint) or `association_close` (Endpoint to Relay) did not arrive within 1 s in the blocked direction, and arrived once credit returned. Planned link control uses the same stream, so a new link would wait too.

An association nobody read held its 64-datagram queue and dropped the rest. A second association and a TCP Visitor each completed 200 of 200 exchanges beside it.

## Revocation

| Case | Affected Service | Unaffected Service |
| --- | --- | --- |
| Core with reduced windows, hostname removed while its download is busy | Closed within 0.5 ms | Answered before and after in under 1 ms. A new Visitor connected |
| Core with reduced windows, hostname removed while its 6 unread downloads fill the connection window | Closed when next read, by 11 ms | Blocked for 1 s before, answered 2 to 4 ms after |
| Parked carrier, hostname removed from a live association | **Still echoing 2 s later**. New placement was refused | Not tested. This case ran without load |

So Core's TCP revocation works under contention and gives the capacity back. The parked result is unfinished work, not a surprise: [Live retirement and drain](https://github.com/runewarp/runewarp/issues/545) already requires it. Forward mode must not assume the carrier does it.

## What Forward mode can rely on

| Guarantee | Status |
| --- | --- |
| TCP Visitors and control move beside a busy stream, one stalled stream or datagrams below path capacity | **Inherit** |
| An unread association costs only its own 64-datagram queue | **Inherit** if the parked carrier's queue is kept |
| Datagrams waiting to send stay within 64 KiB per connection | **Inherit** if the parked setting is kept |
| Existing link traffic continues while TCP Visitors hold the window | **Inherit** |
| TCP revocation is prompt and returns capacity | **Inherit** |
| TCP Visitors, `withdraw`, snapshots and link control move under any datagram load | **Needs work.** Pace datagrams first |
| `drain` is sent while live links keep running | **Not provided.** It waits for every link to end, up to the graceful deadline |
| Revoking access ends live links | **Needs work.** Not in the carrier |
| A new link opens, or a withdrawal commits, while unread Visitors hold the window | **Not provided.** Core's existing limit |
| Fairness between several links, or between flows in one link | **Unproven** |

## Recommendation

**Before Forward mode carries link traffic, pace datagrams on each Tunnel connection.** One pacer per connection and sender covers every link and association on it, keeps datagrams below the connection's measured rate and drops the excess. It belongs on the Relay as well as the Endpoint, because the Relay must protect one Endpoint's Visitors from other peers and, if Public QUIC resumes, from public Visitors. It needs only packet sizes and the Relay's own connection state, so the Relay stays blind to payload. Nothing changes on the wire. A fixed datagram size reserve is simpler but does not hold against smaller datagrams.

The behavioral proof, on a rate-limited path. These fail on the carrier without pacing unless noted:

- Offer more than the path's capacity in full-size datagrams, then in pairs that fill a packet, in each direction. A TCP Visitor keeps completing exchanges.
- Under the Endpoint-to-Relay load, the Relay commits `withdraw` within a stated bound, such as 1 s. The protocol sets no bound of its own today. `withdraw` already arrives promptly under the opposite load.
- Under the Relay-to-Endpoint load, a control line toward the Endpoint arrives within the same bound.
- Repeat with a bulk flow on a link sized to the ceiling, with 1% loss.
- Send the load from one Endpoint through the Relay to another, and check the second Endpoint's Visitors. This path was not measured here.

**Accept the shared-window limit for Forward mode and state it.** Link payload travels in datagrams and spends no stream credit, so Forward mode adds only small control lines to that window. Opening a link needs its own deadline and a clear failure. If the maintainer wants links to open or withdrawals to commit regardless of unread Visitors, that is separate Core work that changes how slow TCP Visitors are treated. No fix for it was tested here.

**Specify link revocation explicitly**, with a test that a live link ends and an unrelated one continues.

## Separate issues

**Public QUIC on the parked carrier has the same starvation.** The Relay [forwards each Visitor datagram](https://github.com/runewarp/runewarp/blob/e25527fa5eaca6ba5aef6059fb43c7732ed61ddb/src/relay/visitor_quic.rs#L254) on a live association without a rate limit, through the send path the flood fixture drives. A public Visitor picks the size and rate of its datagrams, so it could stop TCP Visitors and control toward that Endpoint. Large backend replies could do the same toward the Relay. This follows from the source and the measured mechanism. No public listener was flooded. Nothing enables this carrier today.

**A blocked close is reported as a Relay protocol failure on main.** When the window toward the Endpoint is spent, the Relay's close backstop makes the Endpoint report `ProtocolFailure("control-stream-ended")`. [The protocol](https://github.com/runewarp/runewarp/blob/c9d7448e43965a53ebbf405d9c7ab15e25cd51b3/docs/protocol.md#placement-withdrawal) calls a connection that closes first an unconfirmed drain, a warning. A protocol failure is an error and makes the process exit nonzero. The source explains it:

1. The close message is stream data, so it waits for credit, for at least 100 ms, before the QUIC connection closes.
2. The Relay's connection task [has already returned](https://github.com/runewarp/runewarp/blob/c9d7448e43965a53ebbf405d9c7ab15e25cd51b3/src/tunnel/relay.rs#L475-L482) and dropped its control writer. Quinn then ends that stream, which needs no credit.
3. The Endpoint sees the control stream end while the session still looks open, and reports a protocol failure.

It happened each time this fixture ran at production limits, at Tunnel level with the 300 ms test backstop. The 5 s backstop should reach the same state. That and the process exit were not run.

## Limits of this evidence

- Everything ran in one process on one macOS machine. There was no real network, and the shaper's rate, delay and queue are one choice. [#252](https://github.com/runewarp/runewarp/issues/252) and [#464](https://github.com/runewarp/runewarp/issues/464#issuecomment-7514546104) have wider path results for older prototypes.
- The simulated link had one Tunnel hop, one link and one bulk flow. Two hops, several links, UDP flows inside a link and link control messages were not tested. Link control is inferred from association control on the same stream.
- Trials were short and few. They show that starvation happens and what stops it, not how often or at what rate it would occur in use.
- Pacing was tested against one datagram load at a time, on paths with a stable RTT.
- No second association was measured under the path flood, only beside an unread one. Parked revocation was not tested under load or beside an unaffected Service.
- Process memory was not measured. The 64 MiB window and queue limits are configured bounds. The [capacity benchmark](https://github.com/runewarp/runewarp/blob/c9d7448e43965a53ebbf405d9c7ab15e25cd51b3/docs/research/visitor-capacity-benchmark.md) covers memory with slow readers.
- Managed and Static reload of an Endpoint's Services was not exercised under load.
- When Quinn's black-hole detector cuts the Tunnel's packet size, larger datagrams cannot be sent until discovery recovers. This happened in one recorded trial (BBR, 1,200-byte packets, no loss), where the link's own echo p95 reached 2.0 s. #464 covers the sizing rules.

## Reproduce

[`run`](shared-tunnel-contention/run) builds both revisions in an empty directory, adds the [fixtures](shared-tunnel-contention/fixtures) and writes the [results](shared-tunnel-contention/results). It takes about 25 minutes and needs both commits. The parked one is the head of #550: `git fetch origin pull/550/head`. [`summarize`](shared-tunnel-contention/summarize) prints the path results by configuration. [`sources.md`](shared-tunnel-contention/sources.md) holds the source review behind the fixtures. Recorded with rustc 1.96.0 in debug test builds.

Earlier partial runs of the same fixture showed some full-size floods that did not starve streams. Those trials had fixed their payload at 1,377 bytes before packet-size discovery finished, or lost the ceiling to the black-hole detector. The fixture now waits for discovery. The 32-byte reserve row reproduces the first effect.
