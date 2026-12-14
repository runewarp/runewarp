# What a Relay restart does to Forward traffic

Evidence for [#568](https://github.com/runewarp/runewarp/issues/568), measured on 14 December 2026. One of two Relays restarts with 256 Endpoints connected and Forward flows running. This note records how the Endpoints come back, what the flows see and which losses the restart itself causes. It also records how long a withdrawal takes to stop new flows, and how long to complete. It ran in the test harness, before links shipped. [Measurements through the shipping binary](forward-cutover-paths.md) are separate.

## Answer

- There was no retry storm. When the Relay was back at once, each of the 256 Endpoints dialled once, spread over the first second by the existing jitter. No run had more than 40 dials in 100 ms. After five seconds of downtime no Endpoint dialled more than twice.
- With the production handshake limit, half the Endpoints were back 0.7 seconds after the Relay returned, and 95% within 1.3 seconds. After five seconds of downtime, half were back 2.7 seconds after it returned, and 95% within 3.9.
- Flows with a second Relay moved to it in about a second, at most 4.7 seconds. Flows whose only Relay restarted waited for both Endpoints to rejoin.
- Nothing was sent twice, and no connection to the other Relay ended.
- With 1% loss, 10 Endpoints missed the Relay's close across nine runs. They noticed only when their connection idled out after 60 seconds. If that Relay was a pair's only one, its flow waited about a minute. This is a reliability limit that exists today, not a retry storm.
- On loopback, a withdrawal stopped new flows within 5 ms. On a far path that loses 1%, it took about 30 ms, and at most 104.

## Method

### Endpoints and traffic

Each run starts two Relays, A and B, and 320 whole Endpoints: Managed assignments, address workers, reconnect backoff, links, local TCP Forwards and all. They form 160 pairs of one host and one caller:

| Pairs | Relays, in order |
| --- | --- |
| 96 | A, then B |
| 32 | A only |
| 32 | B only |

Each Relay therefore holds 256 connections, the limit for pending handshakes in production. Every caller keeps one TCP connection open through its Forward. It sends a numbered 512-byte chunk, waits for the echo, pauses 250 ms and repeats. When the connection ends, it opens another 250 ms later. The host's backend checks every chunk's flow and number, so it notices anything that arrives twice.

### The path

All Endpoints reach one Relay through one shared line, as they would a Relay with a narrow uplink. Each direction carries 20 Mbit/s, holds up to 25 ms in its queue and adds 5 ms. In the lossy runs it also drops 1% of packets at random, with a fixed seed.

### The restart

Relay A runs on two threads of its own. After 15 seconds of load it does what a Relay does when its grace has run out:

1. It stops accepting and ends its pending handshakes.
2. It closes every connection.
3. It waits 100 ms for the closes to leave, then exits.

It returns with the same address and certificate, either at once or five seconds after the stop began. "At once" still includes the 100 ms. The run watches for at least 30 seconds, and up to 100 until everyone is back.

The last scenario starts the new Relay with a limit of 32 pending handshakes instead of 256, to see what happens when far more Endpoints return than the Relay admits.

### What counts as what

- **Expected disconnects** are flows over Relay A that ended within one second of the stop. A restart ends them by design.
- **Losses on the line** are packets its queue or its random loss dropped. The line counts them itself.
- **Losses before the line** are packets the operating system dropped because a socket buffer was full. They come from the test machine, not the modelled path. A run reads the system's own counter before and after.
- **Machine pauses** are times a thread that only sleeps woke late.

## Restart results

Every scenario ran three times. Lists give each run in order, and ranges cover all three.

### Endpoints

| | No loss, at once | No loss, 5 s down | 1% loss, at once | 1% loss, 5 s down | 1% loss, at once, 32 handshakes |
| --- | --- | --- | --- | --- | --- |
| Dials by 256 Endpoints | 256, 256, 256 | 264, 259, 262 | 256, 256, 256 | 269, 260, 261 | 299, 288, 286 |
| Most dials by one Endpoint | 1 | 2 | 1 | 2 | 3, 2, 2 |
| Most dials in 100 ms | 40, 33, 38 | 38, 35, 37 | 38, 36, 32 | 40, 38, 36 | 39, 35, 36 |
| Most dials in a second | 255–256 | 255–256 | 251–255 | 255–256 | 258–259 |
| Most attempts open at once | 98, 93, 85 | 256, 256, 256 | 89, 91, 85 | 256, 255, 256 | 62, 71, 67 |
| Failed attempts | 0 | 8, 3, 6 | 0 | 13, 4, 5 | 43, 32, 30 |
| Missed the close | 0 | 0 | 1, 1, 4 | 0, 1, 0 | 1, 1, 1 |
| Back, median | 0.68–0.71 s | 2.67–2.72 s | 0.69–0.71 s | 2.70–2.78 s | 0.66–0.70 s |
| Back, 95% | 1.13–1.16 s | 3.14–3.79 s | 1.12–1.24 s | 3.21–3.88 s | 1.80–2.16 s |
| Last one back that heard the close | 3.04–3.06 s | 7.19–7.94 s | 1.86–3.06 s | 7.18–7.58 s | 2.81–3.04 s |
| Last one back | 3.04–3.06 s | 7.19–7.94 s | 76.5, 61.7, 79.4 s | 7.3, 72.0, 7.2 s | 79.8, 77.8, 60.3 s |

"Back" counts from when the Relay returned. All 256 were back at the end of every run, and none lost its new connection.

- **After five seconds of downtime** every Endpoint that heard the close already had an attempt open when the Relay returned, so its handshake went on with QUIC's next retransmission. That is why the median is near 2.7 seconds. QUIC doubles its wait each time. The few failures ran into the Tunnel's 10-second handshake timeout. They rejoined on their next dial.
- **With 32 handshakes** the Relay refused 45, 36 and 31 attempts as saturated. The refused Endpoints followed the ordinary backoff and were back within about three seconds. Limiting handshakes also kept the line's queue shorter: it dropped 11–28 packets over the run, against 168–198 with the limit of 256.

### Flows

| | No loss, at once | No loss, 5 s down | 1% loss, at once | 1% loss, 5 s down | 1% loss, at once, 32 handshakes |
| --- | --- | --- | --- | --- | --- |
| Ended by the restart | 102, 98, 103 | 105, 101, 102 | 108, 104, 97 | 102, 104, 99 | 99, 99, 109 |
| Ended later | 0 | 0 | 0 | 0 | 0 |
| Gap with both Relays, median | 0.91–0.97 s | 0.93–1.07 s | 0.89–1.01 s | 0.91–0.92 s | 0.90–1.05 s |
| Gap with both Relays, longest | 2.1, 2.3, 2.1 s | 1.3, 2.0, 2.3 s | 2.7, 3.7, 4.7 s | 3.3, 3.4, 3.2 s | 4.1, 3.1, 3.5 s |
| Gap with only A, median | 1.74–1.81 s | 8.76–8.83 s | 1.85–1.89 s | 8.70–9.02 s | 1.81–1.96 s |
| Gap with only A, longest | 3.9, 2.7, 4.0 s | 12.1, 13.1, 11.2 s | 2.9, 62.3, 63.0 s | 13.5, 13.3, 13.3 s | 3.8, 3.9, 60.9 s |
| Longest stall on B, before | 0.30 s | 0.30 s | 0.46–0.53 s | 0.50–0.55 s | 0.40–0.52 s |
| Longest stall on B, after | 0.32–0.34 s | 0.33–0.42 s | 0.73–0.79 s | 0.51–0.58 s | 0.53–0.62 s |
| Link ends retired by size checks | 0 | 0 | 0, 1, 1 | 0 | 0, 0, 1 |

A gap is the time between the last echo before the restart and the first one after it. It includes the 250 ms the application waits before it reconnects. Some pairs with both Relays already ran over B, so fewer than 128 flows ended.

- **Ended later** would count any flow that ended more than a second after the stop, on either Relay. There were none, so the burst of returning Endpoints cost no flow its life.
- **Size checks** retired three link ends in fifteen runs. Each time it was in a run where an Endpoint missed the close and an A-only pair waited a minute. They fit a host that missed the close and kept a link to a caller already gone. They don't fit congestion: nothing was retired in any run where every Endpoint heard the close.

### The line and the machine

| | No loss, at once | No loss, 5 s down | 1% loss, at once | 1% loss, 5 s down | 1% loss, at once, 32 handshakes |
| --- | --- | --- | --- | --- | --- |
| Line A before, up and down | 4.1–4.4 Mbit/s | 4.3–4.4 Mbit/s | 4.3–4.8 Mbit/s | 4.4–4.6 Mbit/s | 4.4–4.8 Mbit/s |
| Line A up, just after | 6.2–6.4 Mbit/s | 4.1–4.2 Mbit/s | 6.2–6.4 Mbit/s | 4.1–4.2 Mbit/s | 6.1–6.3 Mbit/s |
| Line A down, just after | 5.4–5.6 Mbit/s | 2.4 Mbit/s | 5.4–5.5 Mbit/s | 2.3–2.4 Mbit/s | 5.3–5.4 Mbit/s |
| Dropped by line A's queue | 203, 269, 169 | 153, 190, 106 | 198, 168, 171 | 233, 152, 160 | 11, 28, 14 |
| Dropped by the operating system | 0 | 0 | 0 | 0 | 0 |
| CPU before, whole process | 146–173% | 162–176% | 177–193% | 181–195% | 159–185% |
| CPU just after, whole process | 203–209% | 175–179% | 210–215% | 158–183% | 211–214% |
| Relay A's own CPU, before | 23–26% | 25–28% | 29–32% | 28–31% | 27–28% |
| Relay A's own CPU, just after | 27–29% | 24–25% | 28–30% | 20–25% | 29–30% |

"Just after" averages from the stop until five seconds after the Relay's planned return. With five seconds of downtime, that is ten seconds, half of them with nobody answering. Relay A's own CPU starts with the new process. Percent is of one core.

The line's average stayed below a third of its rate, yet its queue still filled for moments. The drops are counted from the stop to the end of the run. Line B, which nothing restarted, dropped at most 65 in the same time without loss and none with it, so most of line A's drops are congestion the restart caused. QUIC resent what was lost, and no link was retired for it.

Memory of the whole process was 220–244 MiB across all runs and rose by at most 6 MiB within one. The longest machine pause was 0.11 seconds, so pauses explain none of the gaps.

## Endpoints that miss the close

A Relay says goodbye once. At 1% loss some of those packets don't arrive, and by then the process that would repeat them is gone. The Endpoint's keepalives go to a new process that doesn't know the connection. After 60 seconds without an answer the connection idles out, the Endpoint dials and it is back.

Until then, two things limit the harm:

- A flow over the dead link stops within the size checks' eleven-second bound. The link is retired, and the pair's next flow takes another Relay if it has one.
- An Endpoint with a second Relay stays reachable through that one.

A pair whose only Relay restarted has nothing else. In three of nine lossy runs, the slowest such pair waited 61–63 seconds. Today's Tunnel connections for Visitors idle out the same way. [The later measurements](forward-cutover-paths.md) repeat the restart through the binary.

## Withdrawal

A withdrawal has two moments that matter: when the Relay stops placing new flows on the connection, and when the last admitted flow has ended and the drain is confirmed. An Endpoint with one link it opened and one it hosts withdraws, with no flow or with eight TCP flows held for 500 ms. Each row is 20 withdrawals, and all 80 were confirmed. The far path carries 20 Mbit/s with 25 ms each way and loses 1%. Times are median, 95% and longest.

| Path | Flows held | Relay stopped placement | Empty link closed | Completed |
| --- | --- | --- | --- | --- |
| Loopback | 0 | 2.2, 3.2, 3.5 ms | 2.3, 3.3, 3.6 ms | 2.5, 3.7, 3.8 ms |
| Loopback | 8 | 2.8, 3.5, 4.6 ms | 2.7, 3.5, 4.6 ms | 5.2, 7.1, 7.5 ms |
| Far | 0 | 29.8, 31.4, 103.6 ms | 3.3, 4.5, 4.5 ms | 58.8, 133.9, 240.9 ms |
| Far | 8 | 29.6, 30.8, 30.8 ms | 2.8, 4.3, 4.5 ms | 126.0, 265.2, 539.1 ms |

- **Relay stopped placement** and **Empty link closed** count from the start of the withdrawal. The test looks every millisecond.
- **Completed** counts from the moment the last flow was closed, or from the start when there was none.
- The withdrawing Endpoint closes its own empty link without asking anyone, so distance doesn't matter there. Placement stops one trip later. The longest far times are lost packets being resent.

## Estimates

These were not measured.

- **A full Relay.** A Relay admits up to 4,096 connections and 256 pending handshakes. First dials spread evenly over a second, and an attempt here took about 0.35 seconds, from 85–98 open at once among some 256 a second. 4,096 Endpoints would then have about 1,400 attempts open, more than five times the limit. The 32-handshake runs had eight Endpoints for every handshake slot, and a full Relay has sixteen. Expect more refusals and a third or later dial for some, spread by the same backoff.
- **A crash.** A Relay that dies without closing its connections leaves every Endpoint where the ones that missed the close were: 60 seconds until it idles out, plus a dial. Flows with a second Relay would move once size checks retire the link, within eleven seconds.

## Limits

- **Environment.** Every run used one debug build in one process, on one Apple M5 Pro virtual machine with 10 CPUs and macOS 27.2.1. The load average, with the measurement itself, was 2.2–3.2. Only the Relays had threads of their own. Release builds, other systems and real paths were not measured. [The later measurements](forward-cutover-paths.md) use the shipping binary in network namespaces.
- **Repeats.** Three runs per scenario show the shape, not rare events. Missed closes in particular depend on which packets are lost.
- **One line per Relay.** Every Endpoint shares the same delay and loss. Real Endpoints sit behind different networks.
- **Light flows.** Each flow sends 512 bytes at a time. Bulk traffic during a restart was not measured.
- **The restart** has no grace. A Relay that drains first lets flows end on their own and asks Endpoints to leave, so fewer return together.
- **Managed assignments** came directly from the test, not from a Control server that restarted as well.

## Run it again

```sh
cargo test --lib a_restarted_relay_gets_every_endpoint_back -- --nocapture
cargo test --lib records_a_relay_restart_under_load -- --ignored --nocapture
cargo test --lib records_when_a_withdrawal_seals_placement -- --ignored --nocapture
```

The first is part of the ordinary suite and takes about three seconds. The ignored measurements take about half an hour and three minutes. Run them one at a time on an idle machine.
