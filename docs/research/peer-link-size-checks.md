# What size checks on peer links cost

Evidence for [#567](https://github.com/runewarp/runewarp/issues/567), measured on 13 December 2026. A peer link proves that full-size packets cross in each direction before it carries flows, and it checks again at most every five seconds while active. This note measures what that costs with real links, and what the Relay carries at its 16,384-link limit. Links exist only in test builds. Production sends no datagrams.

## Answer

Checks are cheap per link, but they must stay spread out.

- 256 real active links cost about 0.67 Mbit/s into the host, 1.1 proofs per link every five seconds and about 220 KiB of memory per link. Nothing dropped.
- At 16,384 links with checks spread evenly, the Relay forwarded every challenge and response. The offered load was 66.4 Mbit/s into the Relay, close to the [spec's](https://github.com/runewarp/runewarp/issues/563) 63.3 Mbit/s estimate. The whole debug-build process used 1.7 CPUs.
- When every link challenged at the same moment, about half the challenges were dropped before leaving their Endpoint, with or without the pacer. Bursts also shrank some Tunnel connections' packet estimates below a link packet, and links then refused packets as oversized. On a real link that would start a recovery.

Real links already spread their checks: each waits a random 80–100% of the interval after its last proof, and links start at different times. Nothing here argues for a different production cadence. Nothing here was measured on a constrained or lossy path.

## Real links

Each run starts one Relay, one host and N callers in one process. Every caller holds one link with one idle TCP flow, so the link counts as active and checks at production timings: a five-second interval, a one-second wait and a five-second recovery. The window is 30 seconds.

| Links | Setup | Memory per link | CPU, whole process | Proofs per link per 5 s | Into the host | Packets into the host | Drops |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 16 | 1.9 s | 364 KiB | 2.8% | 1.04 | 0.041 Mbit/s | 17/s | 0 |
| 64 | 7.4 s | 210 KiB | 9.1% | 1.09 | 0.171 Mbit/s | 71/s | 0 |
| 256 | 29.8 s | 222 KiB | 26.9% | 1.11 | 0.674 Mbit/s | 228/s | 0 |

- **Memory per link** is the growth in resident memory from all nodes joined to all links set up, divided by N. It covers both ends' inner QUIC and WebTransport state, the flow and the host's backend connection.
- **CPU** is the whole process: the Relay, the host, every caller and the backend. Percent is of one core.
- **Into the host** is every UDP byte the host's Tunnel connection received, which includes inner keepalives, acknowledgements and Tunnel keepalives, not only checks.
- Setup grows with N because the callers set up one after another, each with a hybrid post-quantum handshake.

Scaling 256 links' traffic linearly to 16,384 gives about 43 Mbit/s into one host. That is an estimate, not a measurement: no host can hold 16,384 links, since one destination connection carries at most 1,024.

## The Relay at its link limit

Real inner QUIC for 16,384 links would not fit one test process, so this measurement uses raw contexts. 16 hosts and 256 callers join one Relay. Each caller opens 64 links spread over the hosts, for 1,024 per host connection and 16,384 in all. Each end of every link sends one 1,247-byte challenge every five seconds, and the other end answers each one it receives with 64 bytes. These are the sizes of a real check's packets. The window is 30 seconds per row.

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

## Limits

- Both measurements ran in one debug build, in one process, on one Apple M5 Pro virtual machine with 10 CPUs and macOS 27.2.1, over loopback, with nothing else running. Release builds, other machines and constrained or lossy paths were not measured.
- CPU and memory cover every peer in the process. They do not separate the Relay from the Endpoints.
- The raw-context load answers challenges without inner QUIC, so it shows the Tunnel and Relay forwarding cost, not the cost of 16,384 inner connections.
- Checks cost bandwidth in proportion to active links, whatever the flows carry. Reusing recent full-size proof instead of a challenge, which the spec allows, is not implemented, so every check sends a challenge.
- A challenge's inner packet is about 1,238 bytes, while full stream packets are 1,247. A path that silently shrinks into those nine bytes passes checks but stalls TCP flows until something else ends them.

## Run it again

```sh
cargo test --lib records_probe_cost_of_real_links -- --ignored --nocapture
cargo test --lib records_relay_probe_load_at_the_link_limit -- --ignored --nocapture
```

The first takes about two minutes and the second about a minute and a half. Run them one at a time on an idle machine.
