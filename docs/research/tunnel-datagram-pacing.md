# Pacing datagrams on a shared Tunnel

Evidence for [#564](https://github.com/runewarp/runewarp/issues/564), measured on 13 December 2026 and again, with the pacer described here, on 14 December 2026 for [#569](https://github.com/runewarp/runewarp/issues/569). It asks whether one pacer per sending connection keeps TCP Visitors and the Tunnel control stream moving while datagrams offer more than the path carries, and whether a bulk flow inside a link still gets the path's rate. It runs in the test harness. [Measurements through the shipping binary](forward-cutover-paths.md) are separate.

## Answer

Yes on the paths tested. All 36 paced trials kept a TCP Visitor and a control probe moving beside a load that never backs off. The worst wait was 381 ms against a one-second bound, and placement sealed within 178 ms of a withdrawal under full load.

One bulk TCP flow through a link reached 47 of 50 Mbit/s within three seconds on a 40 ms path between Endpoints, and 80 of 100 Mbit/s on a 100 ms one. Random loss still holds it down: about 4.5 Mbit/s at 0.1% and 0.8 Mbit/s at 1%.

Pacing does nothing for the other way a Tunnel can stall. When unread streams fill the shared receive window, control waits for the readers.

## The pacer

Each Endpoint and Relay has one pacer per Tunnel connection, shared by every datagram context on it.

| Setting | Value |
| --- | --- |
| Rate | 80% of `cwnd / RTT`, read from Quinn at each send |
| Burst | One congestion window, from 13 KiB (also the startup allowance) to 64 KiB |
| Quinn datagram send buffer | 64 KiB |
| Queue rule | Once a full burst waits in Quinn, admit nothing until that queue is empty |
| Congestion window | Cubic, which also grows while the connection uses half of its window |

A datagram over any limit drops at once and is counted. Nothing waits for the pacer.

### Why the queue rule is needed

Quinn writes queued datagrams before stream data. `cwnd / RTT` overstates what the path drains when both directions are busy and packets are lost, so a pacer that trusts only the estimate can admit more than leaves. The surplus stays in Quinn's queue, and streams wait behind it. Without any queue rule, 10 of 16 trials with both directions loaded and 1% loss broke the one-second bound.

Waiting for an empty queue gives streams a turn after every burst. Refusing only while a full burst waits does not, and it left waits above a second once the burst could be larger than 8 KiB.

### Why the window needs help

The first version allowed 8 KiB bursts and used Quinn's own Cubic. It passed every trial below, which offer datagrams at a steady rate. A real link did badly with it: one bulk flow stayed at 0.9 Mbit/s on the 50 Mbit/s path and 0.4 on the 100 Mbit/s one. Two causes added up.

- The QUIC inside a link sends up to ten packets together and takes each refused one for congestion. 8 KiB holds six.
- Quinn counts a connection that has nothing left to send as application limited, and then does not grow its window. Paced datagrams never fill the window, so it stayed at what the handshake left.

[RFC 9002, section 7.8](https://www.rfc-editor.org/rfc/rfc9002.html#section-7.8) says not to treat a sender held back by pacing as application limited. The controller therefore counts a round trip that sent half the window as using it, the share Linux TCP asks for in slow start. With the new burst alone, the flow took 25 seconds to grow and reached 16 of 100 Mbit/s.

These settings were compared in a few trials each, with one or both directions loaded at 0% and 1% loss.

| Burst | Queue rule | Worst Visitor wait |
| --- | --- | --- |
| 8 KiB | Refuse while a burst waits | 346 ms |
| **Window, 13 to 64 KiB** | Refuse from a full burst until empty | 321 ms |
| Half the window, at least 13 KiB | Refuse while a burst waits | 1,032 ms |
| Three quarters of the window | Refuse while a burst waits | 1,335 ms |
| 32 KiB | Refuse while a burst waits | 2,898 ms |

### Full-size packets after congestion

Quinn falls back to 1,200-byte packets when it loses several bursts of larger ones, and by default tries larger ones again after a minute. A queue that overflows looks the same, and a link needs more than 1,200 bytes, so congestion could end every link on a connection. Tunnel connections ask again after half a second, and a refused link packet wakes the search. A search in vain repeats after ten seconds instead of ten minutes, so peers can link again soon after a path that was narrow for longer widens. One test narrows a busy path until Quinn gives the size up, widens it at once and expects the link to survive. Another keeps it narrow for three seconds and expects a new flow to work within 25.

## How it was measured

Each trial runs a real Relay and Endpoint Tunnel pair through an in-process UDP path: 20 Mbit/s and 5 ms each way, a 40 ms drop-tail queue, and optional seeded 1% loss. This is the path from [#552](https://github.com/runewarp/runewarp/issues/552).

- **Load.** Two contexts per loaded direction offer 30 Mbit/s, 150% of the path, either as packets of the largest size or as pairs that together fill one Tunnel packet.
- **Visitor.** One TCP Visitor sends 32 bytes through both peers' production proxy to an echo backend, again 20 ms after each reply.
- **Control.** A probe offers a new context and waits for the Endpoint's answer, again 20 ms after each one. It needs a control line each way.
- **Withdrawal.** The Endpoint withdraws while the load still runs. The seal is timed on its own. The load and the Visitor then end, and the drain is timed from there.

Measurement lasted 3 s per trial. A wait still open at the end counts toward the worst wait.

## Results under load

Ranges cover three trials each of full packets and pairs. "Over 3,000" is a seal that had not happened when the test stopped waiting.

| Pacing | Loss | Load from | Visitor echoes | Worst Visitor wait, ms | Worst control wait, ms | Seal, ms | Drain, ms | Delivered, Mbit/s |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| None | 0% | Relay | 0 | No reply | No reply | 8 to 10 | 82 to 88 | 19.5 to 19.6 |
| None | 0% | Endpoint | 0 to 3 | 2,552 to no reply | 2,549 to no reply | Over 3,000 | 60 to 82 | 19.5 to 19.6 |
| None | 0% | Both | 0 to 3 | 1,971 to no reply | 1,971 to no reply | 1,616 to over 3,000 | 67 to 83 | 18.1 to 19.4 |
| None | 1% | Relay | 0 | No reply | No reply | 7 to 13 | 100 to 139 | 8.0 to 8.2 |
| None | 1% | Endpoint | 0 | No reply | No reply | Over 3,000 | 67 to 100 | 8.7 to 8.9 |
| None | 1% | Both | 0 to 2 | 1,515 to no reply | 1,515 to no reply | 47 to 725 | 107 to 202 | 6.6 to 7.6 |
| Paced | 0% | Relay | 46 to 49 | 49 to 57 | 49 to 57 | 8 to 9 | 57 to 62 | 19.5 |
| Paced | 0% | Endpoint | 46 to 48 | 49 to 55 | 48 to 54 | 42 to 49 | 47 to 59 | 19.4 to 19.5 |
| Paced | 0% | Both | 36 to 43 | 85 to 207 | 86 to 207 | 10 to 36 | 33 to 61 | 18.2 to 19.3 |
| Paced | 1% | Relay | 68 to 72 | 62 to 148 | 66 to 152 | 8 to 11 | 22 to 35 | 7.4 to 7.8 |
| Paced | 1% | Endpoint | 65 to 76 | 46 to 247 | 54 to 247 | 10 to 28 | 22 to 56 | 8.0 to 8.6 |
| Paced | 1% | Both | 31 to 53 | 179 to 381 | 179 to 381 | 23 to 178 | 24 to 107 | 7.2 to 8.2 |

Loss cuts throughput with or without pacing, because Quinn's congestion control shrinks the window.

### Queues, drops and memory

| Measure | Unpaced | Paced |
| --- | --- | --- |
| Peak of Quinn's datagram queue, bytes | 64,967 to 65,536 | 13,019 to 65,536 |
| Peak of one context's reader queue, of 64 packets | 9 | 11 |
| Datagrams dropped by the sender, per direction | 3,057 to 14,199 | 3,107 to 13,922 |
| Packets dropped by the full path queue, per direction | 0 to 337 | 0 to 331 |
| Datagrams dropped by the receiver | 0 | 0 |

The whole process, with both peers, the path and the load, peaked at 35 MiB of resident memory. All trials shared that process, so the figure does not separate paced from unpaced memory.

## One bulk flow inside a link

A host sends TCP through a Forward as fast as it can for 25 seconds. The host and the caller each reach one Relay over a path of this shape with a 50 ms queue, so the round trip between them is twice the one shown. One run each.

| Path to the Relay | Random loss each way | Delivered after three seconds, Mbit/s | Packets lost to a full queue |
| --- | --- | --- | --- |
| 50 Mbit/s, 20 ms | 0% | 46.9 to 47.6 | 413 |
| 50 Mbit/s, 20 ms | 0.1% | 2.7 to 5.8 | 0 |
| 20 Mbit/s, 40 ms | 1% | 0.5 to 1.3 | 0 |
| 100 Mbit/s, 50 ms | 0% | 80.1 to 81.7 | 0 |

Loss hits twice here. It shrinks the window of the Tunnel connection it happens on, and the QUIC inside the link sees the loss of both connections and shrinks its own.

## Readers that stop

Here Visitors stop reading until their bytes fill one direction's shared receive window, with no datagram load. This part dates from 13 December and the first version of the pacer, which plays no part in it. Three trials per direction ran at the production limits, a 64 MiB connection window and 1,250,000 bytes per stream, with 56 Visitors. Reduced windows of 64 KiB and 16 KiB gave the same pattern and run in the test suite.

| While the window is full | Toward the Endpoint | Toward the Relay |
| --- | --- | --- |
| New context, 200 ms deadline | Timed out | Timed out |
| New Visitor stream, 200 ms deadline | Timed out | Opened |
| Longest open | 210 ms | 211 ms |
| Packets on live contexts | Delivered both ways | Delivered both ways |
| Withdrawal to seal | 3 to 4 ms | **Not within 500 ms** |

| After the readers resume | Toward the Endpoint | Toward the Relay |
| --- | --- | --- |
| New context opens | 89 to 154 ms | 81 to 691 ms |
| Placement seals | Already sealed | 63 to 100 ms |
| Withdrawal confirmed | 1.0 to 1.1 s | 1.0 to 1.1 s |

Confirmation includes reading the unread bytes, finishing every Visitor and closing the contexts. An open that gives up spends its ID. If its offer never reached the control stream, the Endpoint sees only a gap in the IDs.

## Limits

- Everything ran in one debug build on one 10-CPU macOS machine over loopback. The contention trials are results for one path shape, not a latency guarantee.
- Each trial had one Visitor and two contexts per loaded direction. Contexts share the rate with no fairness between them.
- The contention load never backs off. The bulk flows do, but ran without a Visitor beside them.
- The comparison of bursts used few trials, so small differences between its rows mean nothing.
- A full receive window still stalls the control stream in that direction, including `withdraw`. Opens end at their deadline, but placement cannot seal until credit returns or the connection closes. [Security](../security.md#tunnel-http3-boundary) describes the shared window.
- Each peer paces what it sends and does not check the rate of what it receives. A modified peer can skip its own pacer.

## Run it again

```sh
cargo test --lib records_contention -- --ignored --nocapture
cargo test --lib records_bulk_on_long_paths -- --ignored --nocapture
cargo test --lib records_stalled_readers -- --ignored --nocapture
```

The first takes about six minutes and the second two. Run them one at a time on an idle machine. `cargo test` runs the paced trials with both directions loaded and the reduced stalled-reader tests every time.
