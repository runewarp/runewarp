## Follow-up lab: real WebTransport carrier, Chrome and Caddy

This covers the three checks in [the follow-up comment](https://github.com/runewarp/runewarp/issues/180#issuecomment-7509395589). The lab is disposable and runs only on a local Docker host, with no production infrastructure.

**Setup.**
- **Carrier.** The lab Relay and Endpoint now carry Visitor QUIC over a real HTTP/3 WebTransport session, built like `src/tunnel`: Extended CONNECT, Draft07, one session, H3 datagrams from the `runewarp/h3` fork. Association control and TCP Visitors use WT bidi streams that the Relay opens.
- **Transport.** It mirrors `src/tunnel/config.rs`: Quinn MTU defaults (`min_mtu` 1200, `black_hole_cooldown` 60 s), a 60 s idle timeout and 20 s Endpoint keepalives.
- **Topology.** Chromium 156 (Linux, headless) → lab Relay → router → lab Endpoint → Caddy 2.11.9 (quic-go). The router sets a path MTU per direction by dropping Tunnel packets over an IP length. That is a black hole with no ICMP, which matches what Quinn and Chrome see anyway, since both ignore ICMP. The router also counts fragments and UDP packets without DF, and adds netem loss, delay and rate.
- **Direct baseline.** A direct Chrome → Caddy route crosses the same router, so tunnel and direct runs see the same network.
- **Reruns.** The loopback suite still passes on the new carrier.

### Linux finding first: the shared socket's demux must split GRO batches

Quinn enables `UDP_GRO` on the shared socket. On Linux, the demux's plain `recv_from` then received several coalesced datagrams as one. It routed the whole batch to the first packet's owner, so Tunnel packets after the first one disappeared.

Quinn read that loss as a PMTU black hole. It fell to `min_mtu`, and the Endpoint refused every new Visitor for the 60 s cooldown. There was no MTU limit at all, and a 1 MB download was enough to trigger it.

macOS never coalesces, so the earlier loopback lab missed this. The fix reads with quinn-udp's `RecvMeta` and splits each batch by `stride`. A real Relay needs the same, and that makes the GRO condition from the first resolution concrete.

### 1. MTU floor with the real carrier

Every run counted 0 IP fragments and 0 UDP packets without DF on the Tunnel path. Chrome's Initials were 1,250 bytes of UDP payload (1,253 framed). Caddy's were 1,200 (1,203 framed). The live ceiling is Quinn's `max_datagram_size`, which includes h3's 1-byte Quarter Stream ID.

Each trial started a fresh Tunnel with the limit already in place, then opened a fresh Chrome connection. Path MTU is the largest IP packet the router forwards.

| Direction limited | Path MTU (IP) | Quinn PMTUD (UDP payload) | Live ceiling | Fresh Chrome connection |
|---|---|---|---|---|
| Relay→Endpoint | 1,300 to 1,320 | 1,262 | 1,224 | refused (needs 1,253) |
| Relay→Endpoint | 1,325, 1,330, 1,500 | 1,293, 1,293, 1,452 | 1,255, 1,255, 1,414 | works |
| Endpoint→Relay, 1,280 policy gate | 1,240 to 1,350 | 1,200 to 1,293 | 1,158 to 1,251 | refused (needs 1,283) |
| Endpoint→Relay, 1,280 policy gate | 1,355 to 1,500 | 1,326 to 1,452 | 1,284 to 1,410 | works |
| Endpoint→Relay, gate at the measured 1,200 | 1,240 to 1,280 | 1,200 to 1,230 | 1,158 to 1,188 | refused (needs 1,203) |
| Endpoint→Relay, gate at the measured 1,200 | 1,300 | 1,262 | 1,220 | works |

Two things stand out.
- **Usable floor sits above the physical floor.** Chrome's framed Initial physically fits at an IP MTU of about 1,319, but Quinn's PMTUD search stops at fixed points (1,262, 1,293, 1,326 here). With a 1,320 path Quinn settles at 1,262, so the usable Relay→Endpoint floor is 1,321.
- **The Endpoint→Relay ceiling is 4 bytes lower than the other way.** Endpoint→Relay packets carry the Relay's 12-byte tagged CIDs, while Relay→Endpoint packets carry Quinn's default 8-byte CIDs.

**Shrinking the path mid-download.** A 100 MB download (router capped at 8 Mbit) ran on one association. I shrank one direction 5 s in, and fresh Chrome connections on new hostnames probed admission at fixed times.

- **Endpoint→Relay to 1,355, default cooldown.**
  - The Endpoint detected a black hole 77 ms after the shrink and fell to a 1,158 ceiling. The Relay's ceiling stayed at 1,414 for the whole run.
  - Fresh connections at 10, 20, 35 and 50 s were admitted by the Relay, refused by the Endpoint's OPEN check, and failed in Chrome after 4 s. That's 9 Relay admissions and 9 Endpoint refusals.
  - 64 s after detection, Quinn re-probed to 1,326 (ceiling 1,284), and fresh connections worked again from 70 s (TTFB 19 ms).
  - The download already running froze at 4.9 MB and stayed frozen for the remaining 195 s. Chrome surfaced no error. quic-go never shrinks its 1,404-byte packets, and its ACKs and small packets keep Chrome's idle timer alive, so the Visitor sees an endless hang.
- **Same shrink, `black_hole_cooldown` 2 s.** The ceiling was back at 1,284 4.5 s after detection, and every probe worked. The first one saw one refusal and a 925 ms TTFB. The running download froze exactly as before.
- **Relay→Endpoint to 1,300 (below Chrome's 1,319 floor).**
  - The running download was untouched (100 MB at 7.3 Mbps), because this direction only carries ACKs and requests.
  - The first fresh connection was admitted on the stale 1,414 ceiling and its Initials were dropped. Those Initials were the large packets that made the Relay's own Quinn detect a black hole, 2.2 s later.
  - From then on the Relay refused correctly, 12 refusals in all. After 61 s it re-probed to 1,262 (ceiling 1,224), still below 1,253, so refusals continued.

**Verdict on #1.**
- **The gate holds only as an upper bound until the stale side detects a black hole.** Who pays depends on the direction. In Relay→Endpoint, the Visitor whose Initials trigger detection is lost. In Endpoint→Relay, every new Visitor is lost until that side's cooldown expires.
- **Keep a short `black_hole_cooldown`.** It is the difference between 64 s and 4.5 s of refusals.
- **The 1,280 Endpoint gate costs about 55 bytes of path MTU.** Measured backend Initials need 1,203.
- **A Visitor connection that is mid-transfer when the path shrinks does not recover.** This is on top of the earlier quic-go finding: with Chrome it hangs rather than fails. Nothing in a blind Relay can fix that, so it belongs in #181's guarantees.

### 2. Visitors don't interfere with each other

Each run did 20 s of a long HTTP/3 download on one association plus back-to-back small GETs on another association on the same Tunnel. The router added 10 ms delay per hop and a 50 Mbit cap. Direct runs used the same router.

| Run | Small GET p95, idle | Small GET p50 / p95 during download | Download goodput |
|---|---|---|---|
| Tunnel, no loss (1 run) | 35 ms | 70 / 99 ms | 45.7 Mbps |
| Direct, no loss (1 run) | 33 ms | 99 / 120 ms | 47.3 Mbps |
| Tunnel, 1% loss (3 runs) | 34 to 36 ms | 30 to 32 / 40 to 46 ms | 5.8 to 6.4 Mbps |
| Direct, 1% loss (3 runs) | 33 to 35 ms | 25 / 26 to 29 ms | 7.3 to 7.9 Mbps |

No run had a failed small GET. Without loss the tunnel matches direct, and the netem queue dominates both. With 1% loss the tunnel pays about 15 ms extra at p95 and loses 13 to 26% of goodput. That is consistent with nested loss recovery: Quinn's Tunnel congestion controller and quic-go's both react to the same loss. It's modest, but it's a real cost, so I'd keep "ECN, pacing and nested congestion" on the not-yet-specified list.

**Association expiry.** With an 8 s association idle timeout, the idle association retired while the other kept downloading at a steady 18.4 Mbps, with no gap in its 1 s progress log. Chrome didn't reuse its idle connection for the next request. It opened a new one, which the Relay admitted, so the expiry was invisible.

A paused stream is different. I read 1 MB of a download, then stopped reading for 25 s.
- Chrome's receive buffer filled and the connection went quiet, so the association expired at 8 s.
- At about 15 s Chrome sent keepalive PINGs on the still-open connection. The Relay dropped them, counting them in `drop_unknown`.
- 6.6 s later Chrome closed the connection with "Network blackhole detected" (QUIC error 85), and the stream failed with "network error". A fresh request then worked in 12 ms.

So an association idle timeout below Chrome's 15 s in-stream PING interval breaks paused streams. Chrome closes connections that have no open streams after 29 s idle. The association timeout should exceed the Visitor-side QUIC idle timeout (about 30 s for Chrome and quic-go).

### 3. Relay restart from the Visitor's side

A 100 MB HTTP/3 download ran with the router capped at 20 Mbit. 5 s in I killed the lab Relay process, and restarted it 2 s later. The Relay host stayed up. A probe ran every 3 s with a 60 s timeout.

| | Forced h3, new Relay keys | Forced h3, keys kept across restart | h2 (TCP over WT streams) |
|---|---|---|---|
| Stalled request gave up | 65 ms after kill: `ERR_CONNECTION_REFUSED` from ICMP port unreachable | same | at once, TCP reset |
| Endpoint noticed the old Tunnel was dead | 59 s, idle timeout (`TimedOut`) | 1.2 s after restart, stateless reset (`Reset`) | 59 s, idle timeout |
| First fresh success after kill | 62.7 s (h3) | about 4.5 s (h3) | 62.9 s (h2) |
| Fresh requests during the gap | failed after 1 to 4 s (QUIC handshake timeout), `drop_no_tunnel` 20 | one 921 ms TTFB | failed within 10 ms |

**The 60 s gap is the Endpoint, not Chrome.** Chrome let go of the old connection at once. The Endpoint kept its dead Tunnel until the 60 s idle timeout. The restarted Relay generated a new CID tag key, so it classified the Endpoint's old packets as unknown and dropped them, with Quinn never seeing them.

With the CID tag key and Quinn's stateless-reset key persisted (lab `LAB_RELAY_KEY`), those packets reach Quinn. Quinn sends a stateless reset the Endpoint accepts, and the Endpoint reconnects at once. Visitor recovery fell from 62.7 s to about 4.5 s. A blind Relay never has to close the Visitor's connection: Chrome does that itself from ICMP, or after its idle timeout if the host is gone.

**Operator view during the gap.** The Relay logged that it was listening, then nothing. `drop_no_tunnel` and `drop_unknown` (old Visitor and Tunnel CIDs) rose without a log line. The Endpoint logged nothing until "tunnel closed: TimedOut; reconnecting" at 59 s. Visitors failing for a minute with no per-event diagnostic on either side is a gap worth closing.

**HTTP/3 versus fallback to HTTP/2.** Forced-QUIC runs measure pure HTTP/3 recovery. I could not measure Chrome's own HTTP/3 to HTTP/2 fallback. Chrome 156 rejected Alt-Svc HTTP/3 to a locally trusted lab CA (`CERTIFICATE_VERIFY_FAILED` on QUIC, while TCP accepted the same chain from the NSS store), so it stayed on h2 throughout. Measuring real fallback needs a publicly trusted certificate, which is outside this lab. The h2 run shows that fallback would not have helped anyway: h2 rides the same Tunnel and recovered at the same moment.

### For #181

- **Persist the Relay's CID tag key and stateless-reset key across restarts** (or share them across Relay replicas behind one address). That turns a 60 s Tunnel outage after a restart into about 1 to 2 s.
- **Visitor-visible timeouts.** A stalled request ends within about 100 ms when the Relay host answers with ICMP, and after Chrome's 29 s idle timeout when it doesn't. A refused or blackholed new connection fails after Chrome's 4 s handshake timeout. A Visitor connection caught mid-transfer by a path shrink hangs with no error.
- **Association idle timeout** must exceed the Visitor-side QUIC idle timeout (about 30 s), or paused streams die from "network blackhole" closes.
- **Diagnostics** should log, rate-limited, Visitor drops with no Tunnel, unknown-CID drops after a restart, admission refusals with both ceilings, and black-hole detections with the before and after ceiling.

### Evidence

Branch [`dtcristo/public-quic-prototype-180`](https://github.com/runewarp/runewarp/tree/dtcristo/public-quic-prototype-180), this commit.
- `examples/public_quic_critical_path_prototype/carrier.rs` has the WebTransport carrier. `labproc.rs` has the separate Relay and Endpoint processes. `relay.rs` has the GRO split and the persistent-key option.
- `docker/` holds the image, the Ruby harness (`lab.rb`), the Chrome driver page, and per-run logs and summaries under `docker/results/`.

