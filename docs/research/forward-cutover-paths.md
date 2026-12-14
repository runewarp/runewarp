# Forwards through the shipping binary

Evidence for [#569](https://github.com/runewarp/runewarp/issues/569), measured on 14 December 2026. It runs the release binary the way an operator does, with config files, `runewarp relay`, `runewarp run` and `runewarp connect`, and measures latency, shared load, path sizes, lost Relays, restarts and limits. The notes on [pacing](tunnel-datagram-pacing.md), [size checks](peer-link-size-checks.md) and [Relay restarts](relay-restart-reconnects.md) cover the same ground inside the test harness.

**No figure here comes from two machines on a real network.** The shaped figures come from Linux network namespaces: separate network stacks with real interfaces, routes, MTUs and queues, where the kernel simulates rate, delay and loss. The loopback figures only show that nothing in the binary is slow by itself.

## Answer

- **Load.** Bulk and interactive traffic shared connections in every combination tried, with no flow reconnecting and no link retired. The slowest of the small answers under load took 462 ms on the clean path and 1,036 ms on the lossy one. One bulk flow over a link reached 80 to 82 of 100 Mbit/s, against 89 to 91 for a Visitor alone.
- **Path size.** Links work when the path carries IP packets of 1,321 bytes over IPv4 and 1,341 over IPv6. One byte less and they fail, with the reason named, while Visitors on the same connection still work.
- **Shrinking path.** Links were retired 5.4 to 10.2 seconds after their path shrank, within the 11 allowed. The flow's local connection closed at the same moment. When the path recovered, new flows worked within 10 seconds.
- **Lost Relay.** With a second Relay, flows were back after 9 to 13 seconds, or 23 in the worst case of an earlier run with loss. Without one it takes over a minute, as for Visitors.
- **Restart.** 64 Endpoints returned to a restarted Relay without a retry storm: at most 16 dials in any 100 ms and 7 by one Endpoint.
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

The shaped run used commit `e252e6e` on a GitHub-hosted `ubuntu-26.04` runner with 4 CPUs and Linux 7.0, once per family ([run 49205293259](https://github.com/runewarp/runewarp/actions/runs/49205293259)). Every process shared those 4 CPUs. Ranges cover the IPv4 and IPv6 runs. A run of `78787c4`, before the pacer's last change, gave the same path sizes and the same picture.

## Latency

| Family, path | `connect`, median / slowest of 10, ms | Failed | First flow, ms | Next flow, ms | Forward TCP, median / p99, ms | Forward UDP, median / p99, ms | UDP answered | Visitor, median / p99, ms |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| IPv4, Clean | 576 / 577 | 0 | 328 | 41 | 41 / 41 | 41 / 41 | 100% | 41 / 41 |
| IPv4, Lossy | 1,009 / 2,089 | 0 | 1,839 | 82 | 81 / 176 | 83 / 84 | 97% | 81 / 342 |
| IPv4, Far | 4,378 / 5,141 | 3 | 3,659 | 1,318 | 1,405 / 2,876 | 1,226 / 1,672 | 84% | 402 / 899 |
| IPv6, Clean | 576 / 577 | 0 | 329 | 41 | 41 / 41 | 41 / 42 | 100% | 40 / 41 |
| IPv6, Lossy | 1,007 / 2,090 | 0 | 658 | 82 | 81 / 191 | 83 / 83 | 97% | 81 / 332 |
| IPv6, Far | 5,140 / 5,142 | 5 | 4,733 | 402 | 401 / 2,387 | 409 / 1,041 | 97% | 401 / 642 |

`connect` starts from nothing each time: it dials, joins, sets up the link, proves its size and then sends. A Forward keeps its link, so only a daemon's first flow pays for one. After that a message costs the path and nothing measurable on top.

On the far path setup takes most of the five seconds `connect` and a first flow get, and a lost packet or two uses up the rest. Small messages there can also wait for seconds, when losses have shrunk a connection's window to a few packets.

## Shared load

Each row loads the paths for 10 seconds while three small TCP flows and one UDP flow run beside it. "Up" is from the caller to the host. Stalls are the longest time without a byte arriving.

| Path | Load | Bulk, Mbit/s | Longest bulk stall, s | Link TCP, p99, ms | Other link TCP, p99, ms | Visitor, p99, ms | Slowest answer, ms | Link UDP answered |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Clean | none | None | None | 41 | 41 | 41 | 102 | 100% |
| Clean | one link flow | laptop down 80 to 82 | 0.07 | 72 to 76 | 69 to 71 | 75 to 101 | 226 | 100% |
| Clean | one Visitor | visitor down 89 to 91 | 0.09 | 98 to 100 | 98 to 100 | 118 to 124 | 416 | 99.5% |
| Clean | same link, both ways | laptop up 58 to 69, laptop down 17 to 26 | 0.15 | 87 to 94 | 84 to 92 | 91 | 103 | 99% to 100% |
| Clean | same role, two callers | laptop up 25 to 60, third up 23 to 55 | 0.15 | 72 to 76 | 71 to 72 | 91 to 106 | 122 | 99.5% to 100% |
| Clean | opposite roles | laptop up 31 to 62, home up 18 to 49 | 0.61 | 72 to 77 | 80 to 145 | 74 to 78 | 462 | 94.5% to 99% |
| Clean | all of them and a Visitor | laptop up 5.4 to 6.3, laptop down 5.9 to 8.5, third up 20 to 51, home up 5.7 to 9.9, visitor down 18 to 45 | 0.27 | 139 to 145 | 106 to 263 | 125 to 151 | 308 | 98% to 99.5% |
| Lossy | none | None | None | 174 to 180 | 271 to 274 | 323 to 326 | 528 | 97% to 97.5% |
| Lossy | one link flow | laptop down 0.8 to 1.1 | 0.16 | 195 to 217 | 283 to 294 | 130 to 135 | 307 | 95.5% to 98% |
| Lossy | one Visitor | visitor down 2.2 to 3.0 | 0.18 | 197 to 207 | 117 to 322 | 167 to 360 | 364 | 95% to 96.5% |
| Lossy | same link, both ways | laptop up 0.5 to 0.8, laptop down 0.8 | 0.36 | 312 to 447 | 89 to 284 | 129 to 163 | 986 | 95.5% to 98% |
| Lossy | same role, two callers | laptop up 0.8 to 1.0, third up 0.8 to 1.7 | 0.35 | 153 to 246 | 274 to 283 | 326 to 327 | 361 | 96% to 96.5% |
| Lossy | opposite roles | laptop up 0.8 to 0.9, home up 0.8 to 1.1 | 0.32 | 144 to 239 | 199 to 249 | 323 to 330 | 387 | 95% to 96.5% |
| Lossy | all of them and a Visitor | laptop up 0.4, laptop down 0.4, third up 0.7 to 1.2, home up 0.9 to 1.0, visitor down 1.9 to 2.0 | 0.69 | 489 to 1,036 | 216 to 280 | 344 to 359 | 1,036 | 93% to 94% |

| Highest on any node | Clean | Lossy |
| --- | --- | --- |
| Link packets refused by the pacer | 531 | 155 |
| Packets dropped by a full receive queue | 0 | 0 |
| Size checks unanswered | 2 | 2 |
| Links in recovery, then proven again | 2 | 1 |
| Links retired | 0 | 0 |
| CPU, percent of one core | 51 | 4 |
| Peak memory, MiB | 24 | 23 |

Two bulk flows do not share a path evenly. Either can hold most of it for the whole ten seconds, as the ranges show.

An idle Endpoint sent 0.5 to 0.8 kbit/s, and 7.3 to 7.8 kbit/s with one silent flow open, for 16 size checks in 30 seconds.

## First UDP messages

Each conversation sends one message, which Runewarp sends once, 5 ms behind the flow it opens. A message counts as answered if its echo arrives within 4 seconds, or 6 when it also sets up the link.

| Path | Messages | IPv4 answered | IPv6 answered | Dropped and counted |
| --- | --- | --- | --- | --- |
| Clean | 1200 bytes, sets up the link | 5 of 5 | 5 of 5 | None |
| Clean | 1200 bytes, apart | 20 of 20 | 20 of 20 | None |
| Clean | 64 bytes, apart | 20 of 20 | 20 of 20 | None |
| Clean | 1200 bytes, together | 20 of 20 | 20 of 20 | None |
| Lossy | 1200 bytes, sets up the link | 4 of 5 | 5 of 5 | None |
| Lossy | 1200 bytes, apart | 18 of 20 | 17 of 20 | IPv6: 1 early at the host |
| Lossy | 64 bytes, apart | 19 of 20 | 20 of 20 | None |
| Lossy | 1200 bytes, together | 11 of 20 | 14 of 20 | IPv4: 8 excess at the caller; IPv6: 5 excess at the caller |
| Far | 1200 bytes, sets up the link | 4 of 5 | 4 of 5 | None |
| Far | 1200 bytes, apart | 20 of 20 | 18 of 20 | None |
| Far | 64 bytes, apart | 19 of 20 | 20 of 20 | None |
| Far | 1200 bytes, together | 15 of 20 | 20 of 20 | IPv4: 3 excess at the caller, 1 late at the host |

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
| To the caller, for good | No | 1.3 | 6.3 | 6.3 | Path stays narrow |
| To the Relay, for good | No | 1.2 to 5.3 | 6.2 to 10.2 | 6.2 to 10.3 | Path stays narrow |
| To the caller, for good | Yes | 0.4 to 0.5 | 5.5 | 5.4 | Path stays narrow |
| To the caller, for 3 s | No | 1.3 or never | Never | Never | The old flow went on |
| To the caller, for 3 s | Yes | 0.4 to 0.9 | 5.5 to 5.9 | 5.4 to 5.8 | 8.0 to 8.2 |
| To the caller, for 12 s | Yes | 0.4 | 5.4 to 5.5 | 5.4 | 9.0 to 9.1 |

Only one end retires the link. The other hears of it at once and ends its flows, which is why a single end shows the retirement. No flow was left open on a dead link. Visitors on the same connections never waited more than 45 ms.

Under load, three seconds cost the link although the path was back in time. Quinn had already given up the larger size and looks again after ten seconds. It used to wait a minute, and new flows with it.

## A lost Relay

Both Endpoints are joined to two Relays, and their flows run through the first.

| First Relay | Gap in the flows, s | UDP answered over 45 s |
| --- | --- | --- |
| Stops gracefully | None | 100% |
| Is killed | 8.8 to 9.7 | 80% to 81% |
| Is cut off from the network | 9.2 to 9.8 | 80% |

A killed Relay tells nobody. The Endpoints find out from unanswered size checks, then set up a link through the other Relay.

## A Relay restart

64 more Endpoints, each its own process and key, stay joined to both Relays while the first restarts.

| Path | First Relay | Dials | Most by one | Most in 100 ms | Rejoined after its return, median / slowest, s | Gap in a flow, s | Gap for a Visitor, s |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Clean | Stopped, back at once | 378 | 6 | 11 | 3.7 to 4.4 / 13.5 | None | None |
| Clean | Stopped, back after 5 s | 386 to 391 | 7 | 12 | 1.9 to 3.1 / 20.5 | None | None |
| Clean | Killed, back at once | 64 | 1 | 4 | 72.5 to 72.7 / 77.8 | 11.6 to 11.7 | 61.0 |
| Lossy | Stopped, back at once | 372 to 373 | 6 | 14 | 4.0 to 4.1 / 13.4 | None | None |
| Lossy | Stopped, back after 5 s | 387 to 388 | 7 | 16 | 1.9 to 2.5 / 20.2 | None | None |
| Lossy | Killed, back at once | 64 | 1 | 3 | 69.2 to 69.7 / 77.6 | 12.6 | 60.9 to 61.1 |

All 64 came back each time, and none lost its connection to the other Relay. The Relay used at most 0.4 seconds of CPU and 22 MiB.

After a kill, an Endpoint keeps its dead connection until it has been silent for 60 seconds, and only then dials again. Visitors of that Relay wait as long. That limit is older than Forwards.

## Limits of one link

| Measure | Result |
| --- | --- |
| TCP connections through one Forward | 256 opened, the next refused, a new one accepted once they closed |
| UDP conversations through one Forward | 64 of 80 answered |
| Another caller meanwhile | Still answered |
| Host's peak memory, idle and at the limits | 17 and 22 MiB |
| Graceful stop of the host after the UDP conversations | 53.6 s |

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
