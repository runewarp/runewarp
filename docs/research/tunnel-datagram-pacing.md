# Pacing datagrams on a shared Tunnel

Evidence for [#564](https://github.com/runewarp/runewarp/issues/564), measured on 13 December 2026. It asks whether one pacer per sending connection keeps TCP Visitors and the Tunnel control stream moving while datagrams offer more than the path carries. The carrier it measures exists only in test builds. Production still sends no datagrams.

## Answer

Yes on the path tested, with one rule added to the starting values. All 36 paced trials kept a TCP Visitor and a control probe moving. The worst wait was 299 ms against a one-second bound, and placement sealed within 199 ms of a withdrawal under full load.

The starting values alone were not enough. With both directions loaded and 1% loss, they broke the bound in 4 of 6 trials. Refusing datagrams while a full burst is still queued fixed it.

Pacing does nothing for the other way a Tunnel can stall. When unread streams fill the shared receive window, control waits for the readers.

## The pacer

Each Endpoint and Relay has one pacer per Tunnel connection, shared by every datagram context on it.

| Setting | Value |
| --- | --- |
| Rate | 80% of `cwnd / RTT`, read from Quinn at each send |
| Burst, also the startup allowance | 8 KiB |
| Quinn datagram send buffer | 64 KiB |
| Added here | Admit nothing while 8 KiB or more is still queued in Quinn |

A datagram over any limit drops at once and is counted. Nothing waits for the pacer.

### Why the queue rule is needed

Quinn writes queued datagrams before stream data. `cwnd / RTT` overstates what the path drains when both directions are busy and packets are lost, so a pacer that trusts only the estimate can admit more than leaves. The surplus stays in Quinn's queue, and streams wait behind it. In the failing trials that queue reached its 64 KiB limit.

A follow-up compared four versions, with both directions loaded, 1% loss and 16 trials each.

| Version | Trials over one second | Worst Visitor wait | Delivered each way |
| --- | --- | --- | --- |
| Starting values | 10 | 3,003 ms, unfinished | 6.4 to 7.9 Mbit/s |
| **Cap the queue at one burst** | 0 | 284 ms | 6.8 to 8.3 Mbit/s |
| Stop at one burst, resume when empty | 0 | 152 ms | 7.0 to 8.4 Mbit/s |
| 60% rate, no queue rule | 0 | 70 ms | 3.5 to 5.0 Mbit/s |

The cap is the version kept. The follow-up counted the next packet toward the 8 KiB. The kept rule does not, so one packet can end just above it. Every result below uses the kept rule.

It needs no state, and the bound has room to spare. The version that waits for an empty queue had shorter waits, so try it first if a later measurement needs them. The lower rate cost almost half the throughput.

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
| None | 0% | Relay | 0 | No reply | No reply | 9 to 12 | 69 to 79 | 19.5 to 19.6 |
| None | 0% | Endpoint | 0 | No reply | No reply | Over 3,000 | 68 to 71 | 19.5 to 19.6 |
| None | 0% | Both | 0 to 2 | 2,270 to no reply | 2,270 to no reply | 2,309 to over 3,000 | 64 to 77 | 17.6 to 19.5 |
| None | 1% | Relay | 0 | No reply | No reply | 9 to 56 | 95 to 219 | 8.0 to 8.2 |
| None | 1% | Endpoint | 0 | No reply | No reply | Over 3,000 | 68 to 112 | 8.7 to 8.9 |
| None | 1% | Both | 0 to 1 | 2,106 to no reply | 2,106 to no reply | 251 to 1,062 | 108 to 311 | 6.8 to 7.7 |
| Paced | 0% | Relay | 41 to 55 | 35 to 59 | 35 to 59 | 8 to 10 | 44 to 56 | 19.5 to 19.6 |
| Paced | 0% | Endpoint | 46 to 53 | 41 to 48 | 43 to 48 | 33 to 39 | 34 to 41 | 19.5 |
| Paced | 0% | Both | 40 to 50 | 43 to 135 | 43 to 133 | 10 to 42 | 41 to 58 | 16.4 to 19.4 |
| Paced | 1% | Relay | 69 to 73 | 59 to 131 | 51 to 114 | 8 to 10 | 22 to 42 | 7.5 to 8.3 |
| Paced | 1% | Endpoint | 69 to 75 | 54 to 130 | 58 to 155 | 9 to 100 | 19 to 39 | 7.9 to 8.5 |
| Paced | 1% | Both | 47 to 58 | 110 to 299 | 110 to 299 | 8 to 199 | 27 to 46 | 7.2 to 8.0 |

Loss cuts throughput with or without pacing, because Quinn's congestion control shrinks the window.

### Queues, drops and memory

| Measure | Unpaced | Paced |
| --- | --- | --- |
| Peak of Quinn's datagram queue, bytes | 64,967 to 65,536 | 7,247 to 8,864 |
| Peak of one context's reader queue, of 64 packets | 15 | 18 |
| Datagrams dropped by the sender, per direction | 3,091 to 14,125 | 3,311 to 14,010 |
| Packets dropped by the full path queue, per direction | 0 to 272 | 0 to 76 |
| Datagrams dropped by the receiver | 0 | 0 |

The whole process, with both peers, the path and the load, peaked at 32 MiB of resident memory. All trials shared that process, so the figure does not separate paced from unpaced memory.

## Readers that stop

Here Visitors stop reading until their bytes fill one direction's shared receive window, with no datagram load. Three trials per direction ran at the production limits, a 64 MiB connection window and 1,250,000 bytes per stream, with 56 Visitors. Reduced windows of 64 KiB and 16 KiB gave the same pattern and run in the test suite.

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

- Everything ran in one debug build on one 10-CPU macOS machine over loopback. These are results for one path shape, not a latency guarantee. Other rates, delays, loss patterns and shared bottlenecks were not tested.
- Each trial had one Visitor and two contexts per loaded direction. Contexts share the rate with no fairness between them.
- The load never backs off. A congestion-controlled sender, such as QUIC inside a context, was not measured here.
- A full receive window still stalls the control stream in that direction, including `withdraw`. Opens end at their deadline, but placement cannot seal until credit returns or the connection closes. [Security](../security.md#tunnel-http3-boundary) describes the shared window.
- Each peer paces what it sends and does not check the rate of what it receives. A modified peer can skip its own pacer.

## Run it again

```sh
cargo test --lib records_contention -- --ignored --nocapture
cargo test --lib records_stalled_readers -- --ignored --nocapture
```

The first takes about six minutes. Run them one at a time on an idle machine. `cargo test` runs the paced trials with both directions loaded and the reduced stalled-reader tests every time.
