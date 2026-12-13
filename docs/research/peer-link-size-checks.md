# What size checks on peer links cost

Evidence for [#567](https://github.com/runewarp/runewarp/issues/567), measured on 13 December 2026. A peer link proves that its largest packet, 1,247 bytes before the context ID, crosses in each direction before it carries flows, and it checks again at most every five seconds while active. This note shows how a check reaches exactly that size, measures what checks cost with real links and at the Relay's 16,384-link limit, and how they behave under sustained traffic on a narrow, lossy path. Links exist only in test builds. Production sends no datagrams.

## Answer

Checks are cheap per link, but they must stay spread out, and on a saturated lossy path they fail with the traffic around them.

- A check is exactly a link packet, and no inner packet is ever larger. A full 1,208-byte session datagram, the former check, took 1,238–1,246 bytes depending on what QUIC bundled with it, so it could not prove a link packet.
- 256 real active links cost about 0.67 Mbit/s into the host, 1.1 proofs per link every five seconds and about 225 KiB of memory per link. Nothing dropped. Exact-size checks cost the same as the former ones within measurement noise.
- Setting up a link takes one more 100 ms wait than before, because a host tells its caller it is ready only once it takes flows.
- At 16,384 links with checks spread evenly, the Relay forwarded every challenge and response. The offered load was 66.4 Mbit/s into the Relay, close to the [spec's](https://github.com/runewarp/runewarp/issues/563) 63.3 Mbit/s estimate. The whole debug-build process used 1.7 CPUs.
- When every link challenged at the same moment, about half the challenges were dropped before leaving their Endpoint, with or without the pacer. Bursts also shrank some Tunnel connections' packet estimates below a link packet, and links then refused packets as oversized. On a real link that would start a recovery.

- On an 8 Mbit/s path that lost about 23% of packets under bulk TCP, no link with an unchanged ceiling retired in 8 of 9 runs. One run with extra loss retired 2 of 8 link ends. Lost checks started 6–19 needless recoveries per 40 seconds across 8 link ends.
- On the same path, a real one-way shrink to one byte under a link packet retired every link end within 8.8–10.4 seconds of the shrink, inside the eleven-second bound.

Real links already spread their checks: each waits a random 80–100% of the interval after its last proof, and links start at different times. Nothing here argues for a different production cadence.

## A check of exactly a link packet

A check must be the largest packet the link sends, or a path could carry every check and still drop full stream packets. QUIC itself cannot carry such a check:

- Quinn sizes a datagram for the worst case: a four-byte packet number and an eight-byte length. A datagram packet is therefore up to nine bytes short of the link's packet size, and what QUIC bundles with it varies the rest. In `a_path_that_carries_exactly_a_link_packet_keeps_its_link_and_its_traffic`, the packet carrying a full UDP message measured 1,238, 1,244 and 1,246 bytes across runs.
- Stream data fills a packet exactly, but QUIC resends lost data in packets of any size, so delivered data proves no particular size.

So each challenge is a packet of exactly 1,247 bytes that the link's carriage sends on the context beside QUIC: a zero first byte, the nonce, the sender's recovery ID, zero fill and a 16-byte tag. The tag comes from the TLS exporter ([RFC 8446 §7.5](https://www.rfc-editor.org/rfc/rfc8446#section-7.5)) under a label for the sender's direction, with the rest of the packet as context, so only the other end of that TLS session could have sealed it and it cannot be reflected. The answer stays a 26-byte QUIC datagram. Inner QUIC never greases its fixed bit, so every QUIC packet has the bit set and the zero first byte marks a check. Inner MTU discovery is off: no packet exceeds the proven size even where the path would carry more.

Tests drive this through the Relay on real traffic. With one leg silently dropping packets over 1,246 bytes, small UDP still crosses, a check finds the shrink and the link retires, and a bulk TCP echo stalls. At exactly 1,247 bytes, a 256 KiB echo crosses, checks keep passing in both directions, and the largest packet recorded is 1,247 bytes.

## Real links

Each run starts one Relay, one host and N callers in one process. Every caller holds one link with one idle TCP flow, so the link counts as active and checks at production timings: a five-second interval, a one-second wait and a five-second recovery. The window is 30 seconds.

| Links | Setup | Memory per link | CPU, whole process | Proofs per link per 5 s | Into the host | Packets into the host | Drops |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 16 | 3.6 s | 369 KiB | 2.9% | 1.10 | 0.043 Mbit/s | 17/s | 0 |
| 64 | 14.3 s | 213 KiB | 8.7% | 1.10 | 0.170 Mbit/s | 67/s | 0 |
| 256 | 56.6 s | 226 KiB | 25.8% | 1.11 | 0.674 Mbit/s | 220/s | 0 |

These are with exact-size checks. With the former 1,208-byte datagram checks the same runs measured 364, 210 and 222 KiB per link, 2.8%, 9.1% and 26.9% CPU and 0.041, 0.171 and 0.674 Mbit/s, so the difference is noise. Setup took 1.9, 7.4 and 29.8 seconds then. The new setups take about 100 ms more per link: the caller's first check always meets a host that does not take flows yet, so the caller waits one reprobe interval before it asks again.

- **Memory per link** is the growth in resident memory from all nodes joined to all links set up, divided by N. It covers both ends' inner QUIC and WebTransport state, the flow and the host's backend connection.
- **CPU** is the whole process: the Relay, the host, every caller and the backend. Percent is of one core.
- **Into the host** is every UDP byte the host's Tunnel connection received, which includes inner keepalives, acknowledgements and Tunnel keepalives, not only checks.
- Setup grows with N because the callers set up one after another, each with a hybrid post-quantum handshake and its first two-way proof.

Scaling 256 links' traffic linearly to 16,384 gives about 43 Mbit/s into one host. That is an estimate, not a measurement: no host can hold 16,384 links, since one destination connection carries at most 1,024.

## The Relay at its link limit

Real inner QUIC for 16,384 links would not fit one test process, so this measurement uses raw contexts. 16 hosts and 256 callers join one Relay. Each caller opens 64 links spread over the hosts, for 1,024 per host connection and 16,384 in all. Each end of every link sends one 1,247-byte challenge every five seconds, and the other end answers each one it receives with 64 bytes. These are the sizes of an exact-size check's packets, which go through the same paced context send, so this measurement stands for them unchanged. The window is 30 seconds per row.

| Schedule | Pacer | Offered | Into the Relay | Challenges delivered | Responses delivered | Refused at the sender | CPU, whole process | Peak memory |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Spread over each 5 s | On | 6,631/s | 66.4 Mbit/s | 100.00% | 100.00% | 0 | 166% | 179 MiB |
| All at once | On | 7,646/s | 4.3 Mbit/s | 53.38% | 50.27% | 216,424 | 7.7% | 180 MiB |
| All at once | Off | 7,646/s | 31.8 Mbit/s | 69.41% | 78.03% | 134,063 | 28.4% | 197 MiB |

What the Endpoints and the Relay dropped:

| Schedule | Pacer | Endpoints: over rate or queue | Endpoints: too large | Relay: over rate or queue |
| --- | --- | --- | --- | --- |
| Spread over each 5 s | On | 0 | 0 | 0 |
| All at once | On | 216,572 | 3,136 | 386 |
| All at once | Off | 135,846 | 10,560 | 569 |

- **Into the Relay** counts challenges that left their sender, at 1,251 bytes with the context ID, before outer QUIC overhead.
- The "all at once" rows offer slightly more per second because a 30-second window holds seven period starts.
- Without the pacer, sends still fail once Quinn's 64 KiB datagram queue is full, which is the same counter. The pacer refuses earlier, at one 8 KiB burst queued.
- "Too large" means that the connection's own estimate fell below a link packet during the burst. On a real link, that refusal starts recovery.
- Before any link, the joined connections took about 56 MiB together. The 16,384 contexts added about 101 MiB, roughly 6 KiB per context counting both legs at the Relay, both ends and each end's reader task.

## A narrow, lossy path

One Relay, one host and four callers run at production timings, so eight link ends check. Every leg out of the Relay carries 8 Mbit/s with a 64 KiB burst and loses what exceeds it, as a full bottleneck queue does, and also loses every Nth packet. Nothing is random. Each caller echoes bulk TCP through one flow and sends twenty 1,200-byte UDP messages a second through another. A run lasts 40 seconds. In the shrink runs, the Relay's leg to the host starts dropping packets over 1,246 bytes at 15 seconds. "Restored" carries them again four seconds later, and "Kept" never does. Each row ran three times, and ranges cover all three. Path loss was counted only in the third. The first run restored the path a second after any link left Ready rather than after four seconds, which a needless recovery could trigger at once, so its restored row timed a shorter shrink.

| Run | Extra loss | Path loss | Bulk TCP echoed | UDP answered | Largest packet | Needless recoveries | Link ends retired | Not ready, link-seconds | Most challenges by one link in a second |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| No shrink | none | 23% | 6.8–7.1 Mbit/s | 84–86% | 1,247 | 9–16 | 0, 0, 0 | 9.8–19.0 | 4–10 |
| No shrink | 1 in 100 | 24% | 7.1 Mbit/s | 83–85% | 1,247 | 6–13 | 0, 0, 0 | 5.8–11.0 | 4–5 |
| No shrink | 1 in 20 | 24% | 7.1 Mbit/s | 77–80% | 1,247 | 14–19 | 0, 2, 0 | 17.4–87.8 | 5–11 |
| Shrink, restored after 4 s | 1 in 100 | 22% | 6.3–6.9 Mbit/s | 83–89% | 1,247 | 9–15 | 0, 6, 2 | 21.2–149.6 | 7–9 |
| Shrink, kept | 1 in 100 | 22% | 2.7 Mbit/s | 45–52% | 1,247 | 10–14 | 8, 8, 8 | 175–181 | 7–10 |

When the shrink was kept, every link end retired 10.4, 8.9 and 8.8 seconds after it, and the first 6.5 and 5.7 seconds after it in the two runs that timed it. In the first run, which restored the path a second after a link left Ready, every link end was Ready again 3.2 seconds after the restore. When the path was restored after four seconds, 6 and 2 link ends still retired in the later runs: lost checks had already started recoveries before or during the shrink, and their five seconds ran out before both directions proved themselves again on a path losing a fifth of its packets.

- **Path loss** is what the narrow legs lost of all they were offered. Almost all of it is the rate limit: on loopback the round trip is about a millisecond, so inner congestion control keeps overshooting a bottleneck that has no queue to absorb a burst.
- **Needless recoveries** count recoveries any link end started, shrink or not. With no shrink, each one is a check or its answer lost with the traffic around it. Each was proven away again except the two retirements in the second "1 in 20" run.
- **Not ready** is the time link ends spent other than Ready, sampled five times a second. A run holds 320 link-seconds.
- Retry bursts stay near ten a second at most: a link that hears "not ready" asks again after 100 ms, and one whose challenge goes unanswered after a second.
- Bulk TCP stalled for 16–25 seconds when the shrink was kept, until the links retired. With no shrink it never stalled for more than a sample.

## Limits

- Every measurement ran in one debug build, in one process, on one Apple M5 Pro virtual machine with 10 CPUs and macOS 27.2.1, over loopback. The real-link and Relay rows ran with nothing else running. The narrow-path runs and the repeated real-link run had a load average of about 2 from other work on the machine. Release builds, other machines and real network paths were not measured.
- CPU and memory cover every peer in the process. They do not separate the Relay from the Endpoints.
- The raw-context load answers challenges without inner QUIC, so it shows the Tunnel and Relay forwarding cost, not the cost of 16,384 inner connections.
- Checks cost bandwidth in proportion to active links, whatever the flows carry. Reusing recent full-size proof instead of a challenge, which the spec allows, is not implemented, so every check sends a challenge.
- The narrow path is a queueless rate limit over loopback, which loses far more than a real bottleneck with a queue and real delay. It shows how checks fail with saturated traffic, not how often they would on a real path. A lost check can still start a needless recovery and, rarely, retire a link that never shrank.
- The Relay sees which packets are checks and reads their nonce and recovery ID, but not their tag key. That reveals when a link checks or recovers, which timing and size already show.

## Run it again

```sh
cargo test --lib records_probe_cost_of_real_links -- --ignored --nocapture
cargo test --lib records_relay_probe_load_at_the_link_limit -- --ignored --nocapture
cargo test --lib records_checks_on_a_narrow_lossy_path_under_load -- --ignored --nocapture
```

The first takes about three minutes, the second about a minute and a half and the third about three and a half. Run them one at a time on an idle machine.
