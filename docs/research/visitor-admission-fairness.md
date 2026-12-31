# Public Visitor admission on a shared Relay

[Issue #672](https://github.com/runewarp/runewarp/issues/672) asks how one busy Tunnel affects new Visitors to two independent healthy Tunnels. On this host, exhausting one small Endpoint's credit caused first-attempt losses elsewhere when pending opens competed for the last few slots. A separate run with 500 long-lived busy Visitors on a 512-slot Relay left room for the probes. Established healthy connections kept working in both cases.

This warrants investigating pending-open isolation on shared Relays, especially with small descriptor limits. These runs establish neither deployment frequency nor a service target. They do not select a policy.

## What can fill each pool?

[Admission](../protocol.md) releases intake before waiting for a stream. The Relay tries to take a global pending permit, opens a stream with a five-second deadline, then tries to take an active permit. The active permit can last for the life of the proxy. A fresh Visitor reaching either pool with every permit still held loses that attempt. Link setup also uses the pending pool. No links ran here.

The two `full_*_pool` tests in [listener_tests.rs](../../src/relay/listener_tests.rs) isolate that prediction with real sockets. One healthy and one busy Visitor exchange bytes. In the active case they occupy both slots with Endpoint credit spare. In the pending case a third active slot remains available, but a second busy Visitor waits for the sole busy credit and fills the one pending slot. A fresh healthy Visitor gets EOF or reset. The Relay reports exactly one rejection at the intended stage, zero at the other and zero global or source intake drops. The original healthy Visitor still exchanges bytes. Releasing the busy connection lets any waiter complete and a fresh healthy Visitor through. These injected limits prove only the mechanism.

With no HTTP redirects, [startup sizing](../configuration.md#file-descriptor-capacity) divides the Relay's descriptors above 512 between intake, pending and active work in a 1:1:16 ratio until the configured ceilings apply. Rounding favors active proxies. Each row assumes no other traffic. The last column is the approximate admitted wait rate needed to keep the pool full if each wait lasts five seconds. Shorter waits need more arrivals, and a mean rate alone cannot guarantee continuous saturation.

| Relay | Intake | Pending | Active | Waits/s |
| --- | ---: | ---: | ---: | ---: |
| Unclamped, at least 74,240 descriptors | 4,096 | 4,096 | 65,536 | 819.2 |
| Host default, effective 61,440 | 3,384 | 3,384 | 54,160 | 676.8 |
| Reduced to 1,088 | 32 | 32 | 512 | 6.4 |

For ordinary live handlers, count each participating Endpoint instance once. With one configured address, each gets at most half its descriptors above 513, capped at `max-visitor-streams`. Subtract other active work and idle permits reserved elsewhere. Up to 256 idle permits on the tested connection itself can turn into handlers. A second connection to the same instance adds no budget. See [Visitor streams and credit](../protocol.md#visitor-streams-and-credit).

- One fully available default instance contributes 16,384. Four can reach 65,536 in principle, with no margin. One other quiet connection reserving 256 on each leaves 64,512. Three defaults give 49,152, short of this host's 54,160. Four still suffice here even with those reservations. One suffices at 512. The two existing healthy Visitors reduce the busy share needed by two.
- Once all eligible members of the busy pool run out of credit, extra Visitors can wait independently of those handler counts. On the reduced Relay a default Endpoint can fill active slots first. With 256 busy handlers and two healthy holds, 254 active slots remain free, so pending saturation is reachable. The corresponding headroom on the host default is 53,902. With a full default Endpoint instead it would be 37,774. These are capacity calculations. Placement, transport credit updates and release timing affect actual occupancy.

## Measurement

Runtime revision `94fee1a1704b044be83c0347ca61c83b629496c4`, with the test-only changes alongside this note. macOS 27.2.1 arm64 VM, virtual Apple M5 Pro, 10 logical CPUs, 16 GiB RAM, Rust 1.96.0 release library tests and system Ruby 2.6.10. Startup selected 61,440 descriptors on this host despite a shell soft limit of 1,048,575 and unlimited hard limit. Only the reduced Relay child had both limits explicitly set to 1,088. The table above gives the measured aggregate limits for those two profiles. Both retained the configured source cap of 256.

Each trial starts one Static Relay, three Endpoint processes with separate identities and budgets, three TCP echo backends and one load process. Each process has four Tokio workers. Each Tunnel has one connection and a separate public hostname. All Visitors share one IPv4 loopback source. Backend sockets use IPv6 loopback. The processes share the host and scheduler.

Following the [Visitor capacity benchmark](visitor-capacity-benchmark.md), each attempt sends a rustls ClientHello with the route's SNI, an index and 256 known bytes. Only a full byte match within eight seconds counts. Successful latency runs from before TCP dial to first echoed byte, excluding application TLS. For each percentile take the sorted successful sample at zero-based index `floor((n - 1) * p / 100)`. No successes means undefined latency. Failures stay in the denominator. No retries.

The load process holds one connection on A and B throughout. Each five-second window schedules a pair of new healthy attempts every 5 ms, 200/s per Tunnel regardless of outstanding replies. Probes close after echo. Each trial uses idle, loaded and recovery windows in that order.

- For active pressure, open and validate busy connections sequentially with a 1 ms sleep after each. Hold 500 on the reduced Relay and 1,024 on the host default, with ordinary 16,384-handler budgets. The default run is a low-occupancy comparison. One default instance cannot fill the Relay. Even 16,384 simultaneous dials to the same listener would consume this host's entire ephemeral port range of 49,152 through 65,535 before adding probes.
- For pending pressure, set only the busy Endpoint to the supported minimum of 256 on both profiles. Hold all 256, then schedule extra attempts at `floor(pending limit × 15 / 16 / 5)` per second for 5.2 seconds before probes and throughout the loaded window. That gives 634/s and 6/s respectively. Load and probes share an absolute schedule within each stream of attempts. Late tasks can run together.
- After loaded probes finish, check both held healthy echoes while the busy sockets remain open. Let outstanding waits finish before dropping busy sockets. Start recovery probes one second later. This measures recovery after drain, not time to recovery.

## First attempts

Each cell gives successful echoes out of 1,000 and successful p50/p99 in milliseconds. Rows are separate paired trials. Default means this host's startup limits. The pilot used the host default with 750 extra busy attempts/s. Its load exceeded the effective pending ceiling, so it stands apart from the three near-capacity trials.

| Trial | Idle A | Idle B | Loaded A | Loaded B | Recovery A | Recovery B |
| --- | --- | --- | --- | --- | --- | --- |
| default active 1 | 1000 · 0.60/1.52 | 1000 · 0.58/1.47 | 1000 · 0.63/1.35 | 1000 · 0.62/1.33 | 1000 · 0.61/1.79 | 1000 · 0.60/1.76 |
| default active 2 | 1000 · 0.59/1.73 | 1000 · 0.57/1.72 | 1000 · 0.72/4.30 | 1000 · 0.70/2.57 | 1000 · 0.66/3.04 | 1000 · 0.64/3.02 |
| default active 3 | 1000 · 0.76/2.02 | 1000 · 0.74/2.02 | 1000 · 0.93/2.93 | 1000 · 0.92/2.91 | 1000 · 0.88/2.29 | 1000 · 0.87/2.20 |
| default pending 1 | 1000 · 0.61/1.79 | 1000 · 0.59/1.73 | 1000 · 0.64/1.90 | 1000 · 0.63/1.85 | 1000 · 0.66/1.75 | 1000 · 0.64/1.66 |
| default pending 2 | 1000 · 0.69/3.24 | 1000 · 0.68/3.14 | 1000 · 0.73/2.40 | 1000 · 0.73/2.43 | 1000 · 0.73/2.27 | 1000 · 0.73/2.33 |
| default pending 3 | 1000 · 0.79/1.64 | 1000 · 0.77/1.61 | 1000 · 0.77/2.66 | 1000 · 0.75/2.72 | 1000 · 0.95/1.97 | 1000 · 0.93/2.09 |
| pilot 1 | 1000 · 0.65/1.81 | 1000 · 0.63/1.83 | 896 · 0.62/2.07 | 890 · 0.63/2.00 | 1000 · 0.67/1.84 | 1000 · 0.66/1.90 |
| reduced active 1 | 1000 · 0.59/1.89 | 1000 · 0.59/1.77 | 1000 · 0.64/1.89 | 1000 · 0.63/1.76 | 1000 · 0.65/1.85 | 1000 · 0.64/1.87 |
| reduced active 2 | 1000 · 0.68/1.97 | 1000 · 0.65/2.01 | 1000 · 0.67/1.89 | 1000 · 0.66/1.77 | 1000 · 0.73/2.08 | 1000 · 0.71/2.10 |
| reduced active 3 | 1000 · 0.77/2.18 | 1000 · 0.74/2.22 | 1000 · 0.66/1.98 | 1000 · 0.64/1.94 | 1000 · 0.77/2.45 | 1000 · 0.75/2.54 |
| reduced pending 1 | 1000 · 0.58/0.96 | 1000 · 0.57/0.96 | 998 · 0.63/1.11 | 996 · 0.61/1.10 | 1000 · 0.61/1.74 | 1000 · 0.60/1.68 |
| reduced pending 2 | 1000 · 0.65/1.72 | 1000 · 0.64/1.72 | 1000 · 0.65/1.67 | 1000 · 0.64/1.67 | 1000 · 0.63/1.72 | 1000 · 0.62/1.72 |
| reduced pending 3 | 1000 · 0.59/1.16 | 1000 · 0.58/1.12 | 999 · 0.65/1.81 | 994 · 0.63/1.74 | 1000 · 0.59/1.70 | 1000 · 0.57/1.67 |

The three reduced pending trials lost 3 of 3,000 healthy attempts on A and 10 of 3,000 on B. Two or three free slots can disappear between scrapes, especially with paired probes and late launches. The pilot lost 104 on A and 110 on B despite a successful median near 0.63 ms. Every failed probe saw EOF waiting for the first byte. No healthy attempt failed at dial, write, remaining read or verification, and none hit the eight-second deadline. Both held echoes succeeded in every trial. Latency varied even in recovery. Three fixed-order repetitions on one VM do not establish a consistent latency penalty below saturation.

## Checks on attribution

The coordinator scraped the four runtimes sequentially about every 100 ms, keeping 47 or 48 samples per window entirely inside its phase markers. Ranges below include every retained loaded sample. The gauges can miss brief peaks. Final counters catch refusals between samples.

| Load | Active Relay proxies | Pending opens | Busy handlers | Busy idle credit | Extra busy attempts by trial | Relay open timeouts | Pending refusals |
| --- | ---: | ---: | ---: | ---: | --- | --- | --- |
| Default active | 1,026 to 1,028 | 0 | 1,024 | 256 | 0 | 0 | 0 |
| Reduced active | 502 to 507 | 0 | 500 | 256 | 0 | 0 | 0 |
| Default pending | 258 to 260 | 3,165 to 3,173 | 256 | 0 | 6,467 / 6,465 / 6,467 | 6,467 / 6,465 / 6,467 | 0 |
| Reduced pending | 258 to 262 | 29 to 31 | 256 | 0 | 62 / 62 / 62 | 62 / 61 / 62 | 6 / 1 / 7 |
| Pilot | 258 to 260 | 3,373 to 3,384 | 256 | 0 | 7,649 | 6,911 | 952 |

The extra busy attempts all saw EOF before the first byte, so their percentiles are undefined. Across each trial, their failures plus healthy failures equal open timeouts plus pending refusals. Only the busy Endpoint ran out of credit. The counters cover all routes together, so the split by cause for individual attempts is inferred. No active rejection, global or per-source intake rejection, guard reset, reconnect or backend dial failure occurred. Sampled intake peaked at four across the main windows and ten in the pilot. A and B always had at least 255 idle credits. During idle and recovery the busy Endpoint had no active handlers and 256 idle credits. Relay active counts ranged from two to nine and pending from zero to two.

For the main trials, per-window, per-Tunnel launch delay p50 ranged from 1.36 to 3.03 ms, p99 from 2.83 to 5.40 ms and the maximum reached 14.22 ms. Extra busy attempt p99 delays were 3.21 to 3.42 ms at 634/s and 4.58 to 10.44 ms at 6/s, with maxima of 16.90 and 12.52 ms. In the pilot the largest healthy and busy delays were 18.98 and 24.04 ms. Delay is measured separately from dial to first byte.

One default active trial had a one-second host CPU sample with zero idle time. All 6,000 healthy attempts succeeded but the table excludes that trial and includes a replacement. All retained trials had at least 68% idle CPU at one-second sampling and at most 15,155 files open system-wide against 122,880. These samples cannot exclude shorter scheduling stalls. The third default trials ran later the same day. An initial setup failed before probes because the generated Service lacked a name. A reduced active smoke run after fixing it passed all 6,000 probes and is outside the table. There were no sample shortfalls in the retained trials.

## Reproduce

Use a quiet Unix host with IPv4 and IPv6 loopback and sufficient descriptors and ephemeral ports. Run from the repository root. For the local series, the coordinator reused a frozen copy of the release test executable across trials. The initial runs supplied the rates above directly, then the runner computed them from the effective limit. Binary SHA-256 was `495c4042ee946e7deabde3352dcc666ae16cd9b19607f6a08294944513ed902e`. Different builds can have different hashes.

```sh
cargo test --lib relay::listener_tests::full_
ruby -e '3.times { %w[reduced-pending default-active default-pending reduced-active].each { |name| system("ruby", "scripts/benchmark-visitor-fairness", name) or abort } }'
```

The [runner](../../scripts/benchmark-visitor-fairness) builds the ignored library test and prints a private directory under `target/` per trial. Keep it local, including generated keys. Inspect `summary.json` for counts, stage errors, latency, launch delay in p50/p99/max order and occupancy ranges. Check `samples.jsonl` for effective limits, continuity and rejection counters, and `relay-0.counts.json` for final counts by limit in [AdmissionLimit::ALL order](../../src/relay/admission.rs). Monitor host headroom separately, here with `iostat -w 1` and one-second `sysctl -n kern.num_files` samples. Discard and report trials with intake drops, depleted healthy credit, unintended busy occupancy, reconnects, missing observations or exhausted host resources. The fixed active holds target the two limits above. Confirm the actual ratios before comparing another host. To reproduce the separate pilot, substitute 750 for the computed rate in the default pending case on a host with the same limits.
