# Forwards through the shipping binary

Evidence for [#569](https://github.com/runewarp/runewarp/issues/569), measured on 14 December 2026. It runs the release binary the way an operator does, with config files, `runewarp relay`, `runewarp run` and `runewarp connect`, and measures latency, shared load, path sizes, lost Relays, restarts and limits. The notes on [pacing](tunnel-datagram-pacing.md), [size checks](peer-link-size-checks.md) and [Relay restarts](relay-restart-reconnects.md) cover the same ground inside the test harness.

**No figure here comes from two machines on a real network.** The shaped figures come from Linux network namespaces: separate network stacks with real interfaces, routes, MTUs and queues, where the kernel simulates rate, delay and loss. The loopback figures only show that nothing in the binary is slow by itself.

## Answer

- **Load.** Bulk and interactive traffic shared connections in every combination tried, with no flow reconnecting and no link retired. The slowest of the small answers under load took 932 ms on the clean path and 832 ms on the lossy one. One bulk flow over a link reached 80 to 82 of 100 Mbit/s, against 89 to 91 for a Visitor alone.
- **Path size.** Links work when the path carries IP packets of 1,321 bytes over IPv4 and 1,341 over IPv6. One byte less and they fail, with the reason named, while Visitors on the same connection still work.
- **Shrinking path.** Links were retired 5.3 to 10.5 seconds after their path shrank, within the 11 allowed. The flow's local connection closed at the same moment. When the path recovered, new flows worked within 10 seconds.
- **Lost Relay.** With a second Relay, flows were back after 9 to 13 seconds on a clean path, and after up to 23 with loss. Without one it takes over a minute, as for Visitors.
- **Restart.** 64 Endpoints returned to a restarted Relay without a retry storm: at most 15 dials in any 100 ms and 7 by one Endpoint.
- **Far and lossy paths are the weak spot.** At 200 ms to the Relay with 1% loss, 8 of 20 `connect` calls missed the five-second limit. At 40 ms and 1% loss they all worked, but one flow carries only about 1 Mbit/s.

## Method

`scripts/measure-paths` starts every process on its own node:

| Node | Runs |
| --- | --- |
| `relay1`, `relay2` | A Relay each. The second only where a scenario needs it |
| `home` | Hosts for `laptop`, `third` and Visitors, and calls `laptop` |
| `laptop` | Hosts for `home`, and calls `home` |
| `third` | Only calls `home` |
| `visitor` | TLS connections to a Public hostname on `home`, through `relay1` |

Each node has its own namespace and subnet behind one router. Relay names resolve in one IP family per run, so nothing falls back to the other. The shaped paths apply to what the router sends to each node:

| Path | Rate | Between any two nodes and back | Queue | Random loss each way |
| --- | --- | --- | --- | --- |
| Clean | 100 Mbit/s | 20 ms | 40 ms | 0% |
| Lossy | 20 Mbit/s | 40 ms | 40 ms | 1% |
| Far | 10 Mbit/s | 200 ms | 40 ms | 1% |

The scenarios for path sizes, shrinking paths, a lost Relay, limits and size-check cost ran without this shaping. A flow between Endpoints crosses two such paths, so it sees twice the delay. Small messages are 64 bytes over TCP, answered by an echo backend, and one is open at a time. UDP messages are 1,200 bytes unless stated, 20 a second.

The shaped run used commit `78787c4` on a GitHub-hosted `ubuntu-26.04` runner with 4 CPUs and Linux 7.0, once per family ([run 49195641346](https://github.com/runewarp/runewarp/actions/runs/49195641346)). Every process shared those 4 CPUs. Ranges cover the IPv4 and IPv6 runs.

## Latency

| Family, path | `connect`, median / slowest of 10, ms | Failed | First flow, ms | Next flow, ms | Forward TCP, median / p99, ms | Forward UDP, median / p99, ms | UDP answered | Visitor, median / p99, ms |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| IPv4, Clean | 559 / 565 | 0 | 328 | 41 | 41 / 41 | 41 / 42 | 100% | 41 / 41 |
| IPv4, Lossy | 1,085 / 2,491 | 0 | 771 | 81 | 81 / 110 | 83 / 84 | 99% | 81 / 324 |
| IPv4, Far | 5,127 / 5,129 | 5 | None in 5 s | 3,225 | 404 / 3,831 | 745 / 2,181 | 75% | 401 / 643 |
| IPv6, Clean | 578 / 586 | 0 | 328 | 41 | 41 / 41 | 41 / 41 | 100% | 40 / 41 |
| IPv6, Lossy | 1,132 / 2,455 | 0 | 655 | 81 | 81 / 209 | 83 / 106 | 94% | 81 / 161 |
| IPv6, Far | 4,392 / 5,147 | 3 | 3,228 | 402 | 401 / 1,627 | 405 / 584 | 98% | 401 / 642 |

`connect` starts from nothing each time: it dials, joins, sets up the link, proves its size and then sends. A Forward keeps its link, so only a daemon's first flow pays for one. After that a message costs the path and nothing measurable on top.

On the far path setup takes most of the five seconds `connect` and a first flow get, and a lost packet or two uses up the rest. Small messages there can also wait for seconds, when losses have shrunk a connection's window to a few packets.

## Shared load

Each row loads the paths for 10 seconds while three small TCP flows and one UDP flow run beside it. "Up" is from the caller to the host. Stalls are the longest time without a byte arriving.

| Path | Load | Bulk, Mbit/s | Longest bulk stall, s | Link TCP, p99, ms | Other link TCP, p99, ms | Visitor, p99, ms | Slowest answer, ms | Link UDP answered |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Clean | none | None | None | 41 | 41 | 41 | 102 | 100% |
| Clean | one link flow | laptop down 80 to 82 | 0.04 | 73 to 74 | 55 to 62 | 75 to 76 | 138 | 99.5% to 100% |
| Clean | one Visitor | visitor down 89 to 91 | 0.09 | 99 to 100 | 99 to 100 | 128 to 130 | 191 | 99.5% to 100% |
| Clean | same link, both ways | laptop up 27 to 46, laptop down 30 to 59 | 0.98 | 117 to 135 | 91 to 93 | 102 to 103 | 932 | 97% to 99.5% |
| Clean | same role, two callers | laptop up 9.0 to 73, third up 9.2 to 71 | 0.14 | 72 to 92 | 72 to 76 | 73 to 102 | 277 | 99.5% |
| Clean | opposite roles | laptop up 58 to 68, home up 12 to 25 | 0.17 | 69 to 79 | 75 to 82 | 81 to 111 | 117 | 99.5% to 100% |
| Clean | all of them and a Visitor | laptop up 5.5 to 26, laptop down 10 to 23, third up 8.2 to 13, home up 6.8 to 8.9, visitor down 17 to 59 | 0.26 | 107 to 148 | 109 to 111 | 123 to 141 | 257 | 100% |
| Lossy | none | None | None | 179 to 203 | 271 to 279 | 162 to 324 | 571 | 96.5% to 98% |
| Lossy | one link flow | laptop down 0.9 to 1.1 | 0.2 | 145 to 310 | 271 to 272 | 130 to 163 | 675 | 94.5% to 96% |
| Lossy | one Visitor | visitor down 3.0 to 3.2 | 0.13 | 157 to 203 | 116 to 340 | 117 to 198 | 362 | 95.5% to 96.5% |
| Lossy | same link, both ways | laptop up 0.7 to 0.9, laptop down 0.5 to 0.9 | 0.41 | 446 to 665 | 276 to 280 | 168 to 328 | 665 | 95.5% to 98% |
| Lossy | same role, two callers | laptop up 0.7 to 0.9, third up 0.7 to 0.8 | 0.46 | 175 to 279 | 273 to 280 | 126 to 166 | 326 | 95% to 95.5% |
| Lossy | opposite roles | laptop up 1.0 to 1.1, home up 0.9 to 1.1 | 0.29 | 143 to 195 | 153 to 207 | 171 to 181 | 346 | 95.5% to 98.5% |
| Lossy | all of them and a Visitor | laptop up 0.3 to 0.7, laptop down 0.5 to 0.6, third up 0.8 to 0.9, home up 0.8, visitor down 1.5 to 1.9 | 1.05 | 380 to 832 | 240 to 420 | 331 | 832 | 95.5% |

| Highest on any node | Clean | Lossy |
| --- | --- | --- |
| Link packets refused by the pacer | 325 | 105 |
| Packets dropped by a full receive queue | 0 | 0 |
| Size checks unanswered | 1 | 1 |
| Links in recovery, then proven again | 1 | 1 |
| Links retired | 0 | 0 |
| CPU, percent of one core | 77 | 4 |
| Peak memory, MiB | 26 | 23 |

Two bulk flows do not share a path evenly. Either can hold most of it for the whole ten seconds, as the ranges show.

An idle Endpoint sent 0.5 to 0.7 kbit/s, and 7.2 to 7.7 kbit/s with one silent flow open, for 16 size checks in 30 seconds.

## First UDP messages

Each conversation sends one message, which Runewarp sends once, 5 ms behind the flow it opens. A message counts as answered if its echo arrives within 4 seconds, or 6 when it also sets up the link.

| Path | Messages | IPv4 answered | IPv6 answered | Dropped and counted |
| --- | --- | --- | --- | --- |
| Clean | 1200 bytes, sets up the link | 5 of 5 | 5 of 5 | None |
| Clean | 1200 bytes, apart | 20 of 20 | 20 of 20 | None |
| Clean | 64 bytes, apart | 20 of 20 | 20 of 20 | None |
| Clean | 1200 bytes, together | 20 of 20 | 20 of 20 | None |
| Lossy | 1200 bytes, sets up the link | 5 of 5 | 5 of 5 | None |
| Lossy | 1200 bytes, apart | 20 of 20 | 19 of 20 | None |
| Lossy | 64 bytes, apart | 18 of 20 | 19 of 20 | IPv4: 1 early at the host |
| Lossy | 1200 bytes, together | 15 of 20 | 15 of 20 | IPv4: 5 excess at the caller; IPv6: 5 excess at the caller |
| Far | 1200 bytes, sets up the link | 5 of 5 | 3 of 5 | None |
| Far | 1200 bytes, apart | 19 of 20 | 19 of 20 | IPv6: 1 early at the host |
| Far | 64 bytes, apart | 20 of 20 | 18 of 20 | IPv6: 2 early at the host |
| Far | 1200 bytes, together | 18 of 20 | 15 of 20 | IPv4: 2 late at the host; IPv6: 4 excess at the caller |

The rest crossed a path that loses 1% in each of four directions, or arrived after the wait. `early` is a message that overtook its flow's setup, `late` one for a flow already gone, and `excess` one the pacer refused in a burst of 20. Nothing is sent again, by design. An application that cannot lose a first message must repeat it itself.

## Path sizes

Every Tunnel packet above the size given vanished on its way to the caller and to the Relay, with nobody told. Each size got a fresh set of processes, up to three `connect` calls and two seconds of 1,200-byte UDP through a running Endpoint.

| IP packet size | `connect` answered | Running Endpoint, UDP answered | Visitor |
| --- | --- | --- | --- |
| IPv4, 1,321 bytes | 18 of 18 | 100%, six times | Works |
| IPv4, 1,320 bytes | 0 of 8 | 0%, six times | Works |
| IPv6, 1,341 bytes | 18 of 18 | 100%, six times | Works |
| IPv6, 1,340 bytes | 0 of 8 | 0%, six times | Works |
| Either, interface MTU 1,280 at the caller or at the host | 0 of 4 | 0% | Works |

Larger sizes tried, up to 1,500, all worked, and smaller ones all failed. Both limits are 1,293 bytes of UDP payload. A link needs 1,251 bytes in one datagram, and the Tunnel connection's own QUIC adds the rest.

These are measured sizes, not a promise. Quinn looks for the path's size in steps, and 1,293 is one of the sizes it tries, so another Quinn version could need a few bytes more. A probe must also get through: a path that loses many packets can look smaller for ten seconds.

An earlier run put the limits at 1,342 and 1,364 for `connect` alone, while a running Endpoint worked below them. Each side of a new connection looks for its own size, and `connect` gave up when the Relay was still looking. It now asks again until its time is up.

## A path that shrinks

One direction stops carrying link packets while flows run. Times count from that moment, and each end is watched on its own.

| Shrinks | Bulk flow | First end in recovery, s | Link retired, s | Local connection closed, s | New flow after recovery, s |
| --- | --- | --- | --- | --- | --- |
| To the caller, for good | No | 1.5 to 5.5 | 6.5 to 10.5 | 6.5 to 10.4 | Path stays narrow |
| To the Relay, for good | No | 1.3 to 1.5 | 6.3 to 6.5 | 6.2 to 6.5 | Path stays narrow |
| To the caller, for good | Yes | 0.2 to 0.4 | 5.3 to 5.4 | 5.2 to 5.4 | Path stays narrow |
| To the caller, for 3 s | No | 1.6 or never | Never | Never | The old flow went on |
| To the caller, for 3 s | Yes | 0.4 | 5.4 to 5.5 | 5.4 | 7.9 to 8.0 |
| To the caller, for 12 s | Yes | 0.4 | 5.4 to 5.5 | 5.4 | 9.1 |

Only one end retires the link. The other hears of it at once and ends its flows, which is why a single end shows the retirement. No flow was left open on a dead link. Visitors on the same connections never waited more than 45 ms.

Under load, three seconds cost the link although the path was back in time. Quinn had already given up the larger size and looks again after ten seconds. It used to wait a minute, and new flows with it.

## A lost Relay

Both Endpoints are joined to two Relays, and their flows run through the first.

| First Relay | Gap in the flows, s | UDP answered over 45 s |
| --- | --- | --- |
| Stops gracefully | None | 100% |
| Is killed | 9.0 to 12.7 | 72% to 80% |
| Is cut off from the network | 8.7 to 9.7 | 80% to 81% |

A killed Relay tells nobody. The Endpoints find out from unanswered size checks, then set up a link through the other Relay.

## A Relay restart

64 more Endpoints, each its own process and key, stay joined to both Relays while the first restarts.

| Path | First Relay | Dials | Most by one | Most in 100 ms | Rejoined after its return, median / slowest, s | Gap in a flow, s | Gap for a Visitor, s |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Clean | Stopped, back at once | 378 | 6 | 11 | 3.9 to 5.0 / 13.2 | None | None |
| Clean | Stopped, back after 5 s | 387 to 388 | 7 | 11 | 2.0 to 2.2 / 17.3 | None | None |
| Clean | Killed, back at once | 64 | 1 | 3 | 72.5 to 72.6 / 77.7 | 11.9 to 12.1 | 60.7 to 61.1 |
| Lossy | Stopped, back at once | 371 to 373 | 6 | 15 | 3.8 to 4.8 / 14.3 | None | None |
| Lossy | Stopped, back after 5 s | 385 to 386 | 7 | 13 | 2.0 to 3.2 / 17.6 | None | None |
| Lossy | Killed, back at once | 64 | 1 | 3 | 69.5 to 70.4 / 80.4 | 17.2 to 22.8 | 61.6 to 62.9 |

All 64 came back each time, and none lost its connection to the other Relay. The Relay used at most 0.4 seconds of CPU and 22 MiB.

After a kill, an Endpoint keeps its dead connection until it has been silent for 60 seconds, and only then dials again. Visitors of that Relay wait as long. That limit is older than Forwards.

## Limits of one link

| Measure | Result |
| --- | --- |
| TCP connections through one Forward | 256 opened, the next refused, a new one accepted once they closed |
| UDP conversations through one Forward | 64 of 80 answered |
| Another caller meanwhile | Still answered |
| Host's peak memory, idle and at the limits | 17 and 22 MiB |
| Graceful stop of the host after the UDP conversations | 53.6 to 53.7 s |

A UDP conversation counts as open until it has been silent for 60 seconds, so a host that served one waits for it when it stops.

## Upgrade and rollback

The released v0.3.0 binary, a build of `main` from before this change and commit `90090d8` took turns as Relay and Endpoint on one machine, with one set of identity and certificate files.

| Relay | Endpoint | Visitor | Reason given |
| --- | --- | --- | --- |
| v0.3.0 | v0.3.0 | Served | |
| New | v0.3.0 | Refused | The Relay names the missing hybrid key exchange |
| v0.3.0 | New | Refused | The Endpoint names the missing hybrid key exchange |
| New | Before this change | Refused | Status 400; the Relay says the other side must be upgraded |
| Before this change | New | Refused | The Endpoint says the other side must be upgraded |
| Before this change | Before this change | Served | |
| New | New | Served, and `connect` answered | |
| v0.3.0, rolled back | v0.3.0, rolled back | Served | |

In every mix `connect` exited with 1 and wrote nothing to stdout.

## Loopback

On a 10-CPU macOS machine with no shaping, commit `90090d8` carried 547 to 579 Mbit/s in one flow over a link. A Visitor got 1,401 to 1,439. Small messages took about 1 ms, or at most 109 ms under any load.

## Not measured

- Two or more machines on a real network, Wi-Fi, mobile links, NAT rebinding, and routers that reorder packets or limit UDP.
- More than 67 Endpoints, or a link at its limits on a shaped path.
- Loss in bursts. The loss here hits each packet independently.
- Anything longer than about 90 seconds at a time.
- Each shaped case ran once per family on a shared runner, so small differences mean nothing.

## Run it again

On Linux, as root. It makes its own network namespaces and leaves the machine's network alone:

```sh
cargo build --release
sudo ruby scripts/measure-paths --output paths.json
```

To cover a real network, run a Relay and two Endpoints on three machines with the configs from [Reach a peer](../usage.md#reach-a-peer). Repeat `connect`, a bulk copy through a Forward beside a Visitor download, and a Relay kill.

`--loopback` runs what needs no shaping on any Unix machine, without root. The whole set takes about 40 minutes per family.
