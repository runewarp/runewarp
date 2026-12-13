# What size checks on peer links cost

Evidence for [#567](https://github.com/runewarp/runewarp/issues/567), measured on 13 December 2026 from one source version. Before a peer link carries flows, it proves that its largest packet crosses in each direction: 1,247 bytes before the context ID. While active, it checks again at most every five seconds. This note covers how a check reaches exactly that size inside the link's QUIC, what checks cost on real links and at the Relay's 16,384-link limit, and how they behave beside sustained traffic on a shaped path. Links exist only in test builds. Production sends no datagrams.

## Answer

- A check is a full-size datagram inside the link's encrypted QUIC. The carriage sends every inner packet that could hold one as exactly a link packet, and receivers drop any other form. No packet on a context is ever larger than 1,247 bytes.
- At production timings, a silent one-way shrink just after a check was found at both ends within 5.2–6.0 seconds. Both ends retired 5.0 seconds later, 10.2–11.0 seconds after the shrink, in each direction. Without load, the end that did not find it stopped new flows within 3 ms, through a small recovery notice.
- 256 real active links cost 0.68 Mbit/s into the host, 1.1 proofs per link every five seconds and about 226 KiB of memory per link. Nothing dropped.
- The [spec's](https://github.com/runewarp/runewarp/issues/563) estimate for 16,384 active links is 65.4 Mbit/s into the Relay. Spreading checks evenly offered 66.4 Mbit/s, and the Relay delivered 99.98% of challenges. When every link challenged at once, 56% arrived with the pacer and 66% without.
- On a shaped 8 Mbit/s path with no loss and no shrink, nothing retired. With a shrink that stayed, every link end retired 6.5–8.3 seconds after it. With a shrink restored two seconds after the first end found it, the links resumed in 4 of 6 runs. In 2 runs at 0% loss, one link retired: inner QUIC was still backing off from the blackhole when its recovery deadline passed.

Real links already spread their checks: each waits a random 80–100% of the interval after its last proof, and links start at different times. Nothing here argues for a different production cadence.

## A check of exactly a link packet

A check must be the largest packet the link sends. Otherwise a path could carry every check and still drop full stream packets.

### Raw QUIC sizes

Inner QUIC never sends a packet larger than 1,247 bytes. MTU discovery is off, and the initial and minimum MTU are both 1,247. Bulk stream data fills packets of exactly 1,247 bytes. A packet carrying a full 1,208-byte session datagram, either a check or a 1,200-byte UDP message under its 8-byte flow ID, comes out shorter. Quinn sizes datagrams for the worst-case packet number and frame length, and bundles whatever else it has. In tests, challenges took QUIC packets of 1,244 and 1,246 bytes, and full UDP messages took 1,238, 1,244 and 1,246 bytes.

Neither Quinn option fits:

- `pad_to_mtu` pads every packet, including keepalives and acknowledgements. A path one byte short would then lose small traffic too, so detecting the shrink would break the link.
- MTU discovery probes are padded to exact sizes, but the application cannot see or schedule them.

### Carriage wire form

The virtual socket below Quinn sends every inner packet of at least 1,228 bytes as exactly 1,247 bytes:

- A packet shorter than 1,228 bytes, or of exactly 1,247 bytes, crosses as it is.
- A packet of 1,228–1,246 bytes crosses as one byte holding the padding count (0–18), then the packet, then that many zero bytes.

1,228 is the smallest possible packet that can hold a full session datagram:

- one header byte;
- no connection ID;
- a one-byte packet number;
- the DATAGRAM frame type;
- a one-byte session ID;
- the 1,208-byte datagram;
- a 16-byte AEAD tag, which every cipher suite QUIC allows has.

Inner QUIC never greases its fixed bit, so a QUIC packet's first byte always has the 0x40 bit set. A padding count never has it.

The receiving carriage passes a packet to QUIC only in its one form:

- An unpadded packet of 1,228–1,246 bytes is dropped, so stripping the padding cannot make a shorter packet count.
- A padded packet must be exactly 1,247 bytes, with a count of at most 18, zero fill and a QUIC first byte.
- Anything larger than 1,247 bytes is dropped.

These drops are counted as rejected before QUIC sees them. A challenge can therefore reach QUIC only after crossing every leg at exactly 1,247 bytes. QUIC then decrypts and authenticates it, and discards duplicates.

Throughout this note, "inner packet" means the raw QUIC packet and "wire" means the form on the context. The 1,247-byte checks are carriage-padded, not raw Quinn output.

### Trade-offs

- **Padding cost.** Each near-full packet costs at most 18 more bytes. In the no-loss runs below, 5,084–5,355 of about 36,000 inner packets were padded per 30 seconds, mostly full UDP messages and checks.
- **What the Relay sees.** The padding count is plaintext, so the Relay learns each near-full packet's inner length, as it would from an unpadded packet. It cannot tell a check from a full UDP message or other near-full packets. Everything else it sees is QUIC ciphertext.

### Freshness and bounds

- **Messages.** Challenges, responses and recovery notices are datagrams under flow ID 0:
  - A challenge carries a fresh random nonce, the sender's challenge number and its latest recovery number, and zero fill to 1,208 bytes.
  - A response is 26 bytes with the nonce and a ready flag.
  - A notice is 17 bytes with the recovery number.
- **Ordering.** Numbers only increase. A challenge numbered no higher than one already seen is neither answered nor acted on, so a datagram that QUIC delivers out of order cannot undo newer state. A recovery number already heard changes nothing.
- **One outstanding challenge per direction.** A response to anything but the outstanding challenge is dropped and counted as stale.
- **Answer rate.** Answers are limited to a burst of four, then one per half reprobe interval (50 ms in production). An honest peer sends at most one per reprobe interval.
- **Retry rate.** Retries are paced by the one-second unanswered wait and the 100 ms reprobe. In every run below, no link end sent more than six challenges in any second.
- **Recovery notices.** A recovering end sends a notice beside each challenge. It crosses where full packets do not, so the other end stops new flows at once and shares the recovery deadline.

The notice rides inner QUIC too. When inner congestion control is blocked by full packets lost in a blackhole, the notice waits behind them. The other end then finds the shrink with its own check, which is still due within six seconds of the shrink on an active link.

Live tests with real TLS change packets on their way to the caller:

- **Changed packets.** Stripping the padding, cutting a byte or adding one is rejected by the carriage. Changing one byte is dropped by QUIC. In all four cases the caller answers no further challenge, and both ends retire without contacting a backend.
- **Replay.** Delivering every packet twice is answered once.
- **Reordering.** A challenge held back behind a newer one is dropped as stale without changing the link's state.
- **Reflection.** Sending the caller's own packets back to it, challenges included, does nothing.

## Silent shrink at production timings

One leg drops every packet over 1,246 bytes just after the check that proves its direction, while small UDP traffic keeps crossing. Each direction was measured on an idle link with one open TCP flow, over two runs:

| Shrinks toward | Found, both ends | Retired after finding | Retired after shrink | Other end stopped new flows |
| --- | --- | --- | --- | --- |
| The host | 5.44, 5.76 s | 4.999–5.003 s | 10.44, 10.76 s | within 3 ms |
| The caller | 5.23, 5.96 s | 4.999–5.002 s | 10.24, 10.96 s | within 3 ms |

New flows opened during recovery failed when the link retired without reaching the backend, and the open local TCP connection ended.

## Real links

Each run starts one Relay, one host and N callers in one process. Every caller holds one link with one idle TCP flow, so the link counts as active and checks at production timings: a five-second interval, a one-second wait and a five-second recovery. The window is 30 seconds.

| Links | Setup | Memory per link | CPU, whole process | Proofs per link per 5 s | Into the host | Packets into the host | Drops |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 16 | 3.6 s | 389 KiB | 2.7% | 1.09 | 0.043 Mbit/s | 18/s | 0 |
| 64 | 14.3 s | 205 KiB | 8.1% | 1.11 | 0.171 Mbit/s | 67/s | 0 |
| 256 | 55.5 s | 226 KiB | 27.8% | 1.11 | 0.676 Mbit/s | 226/s | 0 |

- **Memory per link** is the growth in resident memory from all nodes joined to all links set up, divided by N. It covers both ends' inner QUIC and WebTransport state, the flow and the host's backend connection.
- **CPU** is the whole process: the Relay, the host, every caller and the backend. Percent is of one core.
- **Into the host** is every UDP byte the host's Tunnel connection received. That includes inner keepalives, acknowledgements and Tunnel keepalives, not only checks.
- **Setup** grows with N because the callers set up one after another, each with a hybrid post-quantum handshake and its first two-way proof.

Scaling 256 links linearly to 16,384 gives about 43 Mbit/s into one host. That is an estimate, not a measurement: one destination connection carries at most 1,024 links.

## The Relay at its link limit

Real inner QUIC for 16,384 links would not fit one test process. This measurement is synthetic: it uses raw contexts with no inner QUIC, TLS or carriage. 16 hosts and 256 callers join one Relay. Each caller opens 64 links spread over the hosts, for 1,024 per host connection and 16,384 in all. Each end of every link sends one 1,247-byte packet every five seconds, and the other end answers each one it receives with 64 bytes. These are the wire sizes of a padded challenge and of a response with its inner QUIC. The window is 30 seconds per row.

| Schedule | Pacer | Offered | Into the Relay | Challenges delivered | Responses delivered | Refused at the sender | CPU, whole process | Peak memory |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Spread over each 5 s | On | 6,634/s | 66.4 Mbit/s | 99.98% | 100.00% | 0 | 168% | 181 MiB |
| All at once | On | 7,646/s | 4.5 Mbit/s | 56.29% | 67.02% | 215,845 | 8.0% | 182 MiB |
| All at once | Off | 7,646/s | 30.9 Mbit/s | 65.68% | 76.75% | 136,825 | 26.9% | 199 MiB |

What the Endpoints and the Relay dropped:

| Schedule | Pacer | Endpoints: over rate or queue | Endpoints: too large | Relay: over rate or queue |
| --- | --- | --- | --- | --- |
| Spread over each 5 s | On | 0 | 0 | 33 |
| All at once | On | 214,768 | 3,264 | 593 |
| All at once | Off | 132,869 | 16,768 | 3,033 |

- **Into the Relay** counts challenges that left their sender, at 1,251 bytes with the context ID, before outer QUIC overhead.
- **The spec's estimate:** two 1,247-byte packets per link every five seconds is about 65.4 Mbit/s into the Relay, and as much out, before framing, replies and retries. The spread schedule's 66.4 Mbit/s adds the context ID.
- **Offered rates:** the "all at once" rows offer slightly more per second because a 30-second window holds seven period starts.
- **Without the pacer,** sends still fail once Quinn's 64 KiB datagram queue is full, which is the same counter. The pacer refuses earlier, at one 8 KiB burst queued.
- **"Too large"** means the connection's own estimate fell below a link packet during the burst. On a real link, that refusal starts recovery.
- **CPU and memory** are the whole debug-build process, with every Endpoint and the Relay together. Before any link, the joined connections took about 54 MiB. The 16,384 contexts added about 103 MiB, roughly 6 KiB per context counting both legs at the Relay, both ends and each end's reader task. Inner QUIC would add far more per link: compare the real-link rows.

## A shaped path under load

One Relay, one host and four callers run at production timings, so eight link ends check. Each Endpoint reaches the Relay through its own shaped UDP path below the Tunnel connection's QUIC, so outer congestion control sees the bottleneck. Each direction of each path:

- carries 8 Mbit/s;
- holds up to 25 ms in its queue and drops what would wait longer;
- adds 5 ms of one-way delay;
- in the lossy rows, loses 1% of packets with a seeded generator.

Each caller offers bulk TCP at 1 Mbit/s (16 KiB every 125 ms), which the host echoes, and twenty 1,200-byte UDP messages a second, which the host answers. Four callers offer about 4.6 Mbit/s each way through the host's path before framing, below its rate.

A run lasts 30 seconds, with production check timings. At 12 seconds, the Relay's leg to the host starts dropping inner packets over 1,246 bytes. This is a separate fault from path loss: the shaped path still carries 1,247-byte link packets. "Restored" carries them again two seconds after the first link end leaves Ready. "Kept" never does. Every row ran three times. Ranges cover all three, and lists give each run.

| Run | Path loss | TCP echoed | UDP answered | Needless recoveries | Recoveries after shrink | Link ends retired | Found, first and all | All retired | Resumed after restore | Longest TCP stall while alive |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| No shrink | 0% | 3.98–4.07 Mbit/s | 98–99% | 1, 0, 0 | – | 0, 0, 0 | – | – | – | 0.21–0.26 s |
| Restored | 0% | 3.05–3.65 Mbit/s | 89–91% | 0, 0, 0 | 5, 7, 8 | 2, 0, 2 | 1.08–1.14 s; 2.49–4.98 s | – | 3.29 s in one run; none in two | 5.49–6.06 s |
| Kept | 0% | 1.60–1.62 Mbit/s | 39–40% | 0, 0, 0 | 7–8 | 8, 8, 8 | 1.08–1.19 s; 2.70–5.64 s | 6.54, 7.22, 7.35 s | – | 6.33–7.29 s |
| No shrink | 1% | 2.53–2.73 Mbit/s | 94–95% | 3, 1, 2 | – | 0, 0, 0 | – | – | – | 0.36–0.46 s |
| Restored | 1% | 2.11–2.31 Mbit/s | 86–91% | 0, 1, 2 | 4–9 | 0, 0, 0 | 0.86–1.95 s; 4.57 s in one run, not before restore in two | – | 2.27, 2.76, 4.38 s | 3.94–4.57 s |
| Kept | 1% | 1.04–1.06 Mbit/s | 37–38% | 1, 0, 1 | 7–8 | 8, 8, 8 | 1.07–1.44 s; 3.59–5.78 s | 8.15, 8.18, 8.26 s | – | 6.82–8.15 s |

Times are from the shrink, except resumption, which is from the restore. Sampling every 50 ms adds up to 50 ms.

What each run sent and dropped:

| Run | Path loss | Path: queue full | Inner packets sent | At 1,247 bytes | Padded | Largest | Pacer refused: Endpoints, Relay | Other drops | Carriage drops | Missed checks | Stale and excess | Most challenges by one link end in a second |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| No shrink | 0% | 0 | 35,555–37,845 | 30,921–31,502 | 5,084–5,355 | 1,247 | 1,459–1,654; 210–395 | 0 | 0 | 0–1 | 0 | 1–3 |
| Restored | 0% | 0 | 27,354–33,101 | 25,137–28,362 | 4,751–5,088 | 1,247 | 1,036–1,198; 182–383 | 0 | 0 | 31–36 | 17–21 stale | 3–4 |
| Kept | 0% | 0 | 15,059–16,548 | 12,622–12,707 | 2,170–2,418 | 1,247 | 466–625; 160–318 | 0 | 0 | 39–41 | 0 | 2–3 |
| No shrink | 1% | 0 | 23,990–25,004 | 23,714–24,687 | 4,872–4,903 | 1,247 | 1,592–1,617; 207–262 | 0 | 0 | 1–3 | 0 | 3–5 |
| Restored | 1% | 0 | 20,506–21,555 | 20,234–21,395 | 4,497–4,791 | 1,247 | 1,286–1,497; 201–213 | 0 | 0 | 16–32 | 10–18 stale | 3–6 |
| Kept | 1% | 0 | 10,007–10,302 | 9,751–10,110 | 2,007–2,032 | 1,247 | 635–658; 102–119 | 0 | 0 | 40–43 | 0 | 2–4 |

Column definitions:

- **Path loss** is the configured random loss. The queue never overflowed: the offered load stays below the path rate.
- **TCP echoed** is the echo rate the callers received over the window. They offered 4.19–4.20 Mbit/s, or 2.57–4.18 Mbit/s where writes blocked during a shrink. At 1% loss, two layers of congestion control cut the echo to 60–65% of what was offered.
- **Inner packets** count what every Endpoint's carriage sent on its contexts. "At 1,247 bytes" counts wire packets of exactly a link packet, and "Padded" those the carriage padded to reach it.
- **Pacer refused** counts sends each Tunnel connection's pacer refused. That was every sender drop: no send found a full queue, no packet was too large, and no reader overran. Packets refused this way are lost to the inner connection, which resends or backs off.
- **Carriage drops** are packets the virtual socket dropped, for an overrun or a wrong form.
- **Missed checks** are challenges sent in the window, less proofs, less challenges still outstanding at its end. Each missed check was lost, its answer was lost, or it was answered after a newer one replaced it. No check message was ever refused by QUIC.
- **Needless recoveries** are recoveries a link end started without any shrink: before it, or in a run that never shrank. Recoveries after a shrink may also include a few caused by loss.
- **Found** gives when the first link end left Ready and when all eight had. In restored runs some ends never did, because the path came back before their next check.
- **Longest TCP stall** is the longest time a caller's echo made no progress while its link was not yet retired. Time after retirement is excluded.

When the shrink stayed, every end retired within 6.5–8.3 seconds of it, inside the eleven-second bound, and needed no retry storm.

When the shrink was restored, all 8 ends were Ready again 2.3–4.4 seconds after the restore in four runs. In two runs at 0% loss, one link (two ends) retired, 6.1 and 6.8 seconds after the shrink. Its deadline ran out before fresh proof crossed.

A trace of one such run shows why. While full packets vanish, the inner sender's congestion window stays full of packets that are never acknowledged. Inner QUIC sends only probe timeouts with exponential backoff, and its 64 KiB datagram queue fills. After the restore, nothing crosses until the next probe, about 0.85 seconds later in the trace. Queued older challenges then go first, and their answers arrive as stale. With only three seconds of recovery left, a link can run out of time. The behaviour is inner QUIC's response to a blackhole, not a check retry storm. A retired link is set up again on new demand and replays nothing.

## Limits

- **Environment.** Every measurement ran in one debug build, in one process, on one Apple M5 Pro virtual machine with 10 CPUs and macOS 27.2.1, over loopback. The load average was 1.0–1.5 from other work on the machine. Release builds, other machines and real network paths were not measured; [#569](https://github.com/runewarp/runewarp/issues/569) repeats them on real paths.
- **CPU and memory** cover every peer in the process. They do not separate the Relay from the Endpoints.
- **The Relay limit is synthetic.** The raw-context load shows the Tunnel and Relay forwarding cost, not the cost of 16,384 inner connections, their TLS or their carriage.
- **The shaped path** is deterministic and small: five Endpoints, one bottleneck per Endpoint, one rate, one delay and one loss rate. The shrink is a separate fault injected at the Relay, not a path MTU change. Real paths queue, reorder and change differently.
- **Check cost** grows with active links, whatever the flows carry. Reusing recent full-size proof instead of a challenge, which the spec allows, is not implemented.
- **Pacer refusals** in the no-loss baseline show that each Tunnel connection's pacer refuses bursts of inner QUIC that the path itself would have carried.
- **Recovery after a restored path** depends on inner QUIC leaving its blackhole backoff. A link that cannot prove itself within its five seconds retires, as the bound requires.

## Run it again

```sh
cargo test --lib peers::checks::a_silent_shrink -- --nocapture
cargo test --lib records_probe_cost_of_real_links -- --ignored --nocapture
cargo test --lib records_relay_probe_load_at_the_link_limit -- --ignored --nocapture
cargo test --lib records_checks_on_a_shaped_path_under_load -- --ignored --nocapture
```

The first takes about 15 seconds and prints each end's timings. The ignored measurements take about three minutes, a minute and a half and ten minutes. Run them one at a time on an idle machine.
