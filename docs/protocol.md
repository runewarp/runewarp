# Protocol

This document describes Runewarp's wire behavior and runtime invariants.

## Listener model

| Listener | Traffic | Behavior |
| --- | --- | --- |
| `visitor-listeners` (default `["0.0.0.0:443", "[::]:443"]`/tcp) | Visitor TLS | Read ClientHello, extract SNI, and route raw bytes without terminating customer TLS |
| `visitor-listeners` (same TCP listeners) | Relay ACME for `hostname` | Terminate only when SNI matches `hostname` and ALPN is `acme-tls/1` |
| `tunnel-listeners` (default `["0.0.0.0:443", "[::]:443"]`/udp) | Endpoint **Tunnel connections** | HTTP/3 over QUIC/TLS with ALPN `h3` |
| `http-redirect-listeners` (opt-in)/tcp | Plaintext HTTP/1.x | Answer locally with a redirect to HTTPS; never forward through a Tunnel ([HTTP redirect listener](#http-redirect-listener)) |

`visitor-listeners` and `tunnel-listeners` are array-only keys accepting 1 to 8 distinct literal socket addresses (empty arrays are rejected; omitting either defaults to `["0.0.0.0:443", "[::]:443"]`). Optional `readiness-listeners`, `metrics-listeners` and `http-redirect-listeners` follow the same 1 to 8 address array rule. Every IPv6 listener sets `IPV6_V6ONLY` on every OS, so IPv4 and IPv6 wildcard listeners bind side by side without conflict and a lone IPv6 listener never accepts IPv4 or IPv4-mapped peer addresses. Each address owns a listener; every listener shares the same Relay authorization, Tunnel pools, runtime generation, and admission limits. Startup binds all mandatory addresses (Visitor, Tunnel, readiness, HTTP redirect) before accepting work. Only the implicit default `[::]:443` entry is skipped, with a warning, when the host has no usable IPv6 (address family unsupported or address unavailable); any other bind failure, including any explicit IPv6 bind failure or an address-in-use or permission error on the default IPv6 entry, releases the earlier sockets and fails startup. Shutdown stops intake across all listeners and drains their Tunnel connections under one shared deadline. Tunnel ports are operator-selected, defaulting to UDP 443 with ALPN `h3` on every listener.

## Public TLS routing

For each inbound TCP connection on any configured `visitor-listeners` listener:

1. Acquire one pre-routing admission slot before starting per-Visitor work.
2. In direct mode, derive the canonical Visitor tuple from the socket. In strict PROXY v2 mode, verify the accepted peer against configured CIDRs and consume a bounded valid header.
3. Buffer bytes until the TLS ClientHello can be parsed. PROXY header plus ClientHello intake shares a **5-second** deadline; each has a **16 KB** cap.
4. Hold pre-routing capacity through the routing decision. Release it on any intake or routing drop, immediately before ACME challenge handling or Tunnel stream opening, or after the unauthorized alert write in step 11. Routed Visitor streams do not retain it.
5. If the deadline or byte cap is hit before SNI is extracted, drop the connection.
6. If the bytes are not valid TLS, drop the connection.
7. If TLS is valid but SNI is missing, drop the connection.
8. If SNI equals `hostname` (Relay hostname) and ALPN is `acme-tls/1`, acquire one ACME challenge slot and handle the challenge. If every slot is in use, drop the connection before any TLS work. The challenge's TLS accept and TLS shutdown share a **10-second** deadline, and shutdown or drain ends the challenge as soon as it starts.
9. If SNI equals `hostname` and ALPN is anything else, drop the connection.
10. Otherwise, select a **Tunnel** for the normalized **Public hostname** from the current **Authorization snapshot**: the exact entry first, then a **Wildcard Public hostname** naming the hostname's parent (the hostname with its first label removed). The lookup never returns a Tunnel for the Relay hostname. Static config supplies `tunnel[].visitor-hostnames`; Managed mode receives authorization from Control.
11. If no Tunnel owns that hostname, or if the winning Tunnel sets **Visitor networks** and the canonical Visitor source IP does not match, send a best-effort fatal TLS `unrecognized_name(112)` alert, shut down the TCP write half, then close the connection. See [Unauthorized Public hostname alert](#unauthorized-public-hostname-alert). The check runs before Tunnel connection selection, uses no pending-stream-open slot, Tunnel stream, or Endpoint credit, and has no `acme-tls/1` exemption.
12. If the selected Tunnel has no joined **Tunnel connection** eligible to host Visitors, drop the connection. The selection is final: an exact Tunnel never falls through to a wildcard Tunnel.
13. Reserve a pending placement within the [per-Tunnel limit](#relay-admission-and-overload) where it applies. Acquire one global pending stream-open permit, then wait up to **5 seconds** for permit-backed QUIC credit to open a WebTransport Visitor stream on the selected Tunnel connection. On success, acquire one active routed-stream permit, release the pending permit, write a regenerated PROXY v2 header containing the canonical Visitor TCP tuple, then forward the buffered ClientHello as raw WebTransport stream bytes and continue streaming in both directions. A failed or expired stream open drops the Visitor without retrying another pool member. Successfully established proxies have no additional lifetime or idle deadline.

At `log-level = "debug"`, stderr may include:

- the normalized **Public hostname**
- stable key=value fields such as `public-hostname`, `backend-address`, and `reason`, plus `relay-generation` and `connection-id` on Relay route and Tunnel connection diagnostics
- `relay acme challenge handled` with `relay-hostname=...` for `acme-tls/1` traffic on the **Relay hostname**
- separate Endpoint ACME challenge handling lines for terminating **Public hostnames**

It must not include HTTP headers, bodies, decrypted application plaintext, or the raw buffered ClientHello.

Runtime Tunnel failures keep full detail at debug level while operator-facing warning lines remain concise. The [operator guide](usage.md#runtime-logs) specifies the INFO `relay runtime started: relay-generation=<uuid>` contract, connection correlation and existing event levels. Log correlation changes no Tunnel or Managed-session wire fields.

Relay ACME uses independent ordinary-serving and challenge resolvers from initial bind. Ordinary Tunnel handshakes require a validated serving certificate; its snapshot never answers `acme-tls/1`. The challenge path serves only the process-held owner, including its fresh route-observation proof before ACME polling begins. First boot without a usable certificate stays unready. Certificate maintenance stops new handshakes and Visitor placement when finite recovery or certificate safety is exhausted. This adds no Tunnel or Managed wire fields and preserves customer TLS passthrough. See [Relay certificates](relay-certificates.md#relay-acme-ownership).

## Drop conditions

| Condition | Result |
| --- | --- |
| Non-TLS traffic on the public TCP listener | Drop immediately |
| TLS without SNI | Drop immediately |
| Application traffic addressed to the **Relay hostname** | Drop unless it is ACME TLS-ALPN-01 |
| **Public hostname** not owned by any **Tunnel** in the current **Authorization snapshot** | Best-effort fatal TLS `unrecognized_name(112)` alert, then close |
| Canonical **Visitor** source IP outside the winning **Tunnel**'s **Visitor networks** | Best-effort fatal TLS `unrecognized_name(112)` alert, then close (whether or not an Endpoint is connected) |
| Authorization snapshot superseded between Tunnel selection and placement | Drop silently, even when the new snapshot still authorizes the hostname |
| No eligible Visitor host for the selected **Tunnel** | Drop immediately |
| No matching Endpoint **Service** | The Endpoint writes the same `unrecognized_name(112)` alert into the Tunnel stream, then closes it; the Relay forwards it to the Visitor unchanged |
| Terminating hostname with no ready ACME certificate | TLS handshake failure at the Endpoint (fail closed) |

Every Relay-side drop other than the unauthorized alert writes zero bytes. That includes non-TLS or malformed, incomplete or oversized ClientHellos, missing or invalid SNI, untrusted or malformed PROXY v2 headers, intake timeout, admission saturation, the Relay hostname without `acme-tls/1` or without ACME TLS config, a managed Relay certificate that is not serving, no eligible Visitor host, stream-open failure, and shutdown.

### Unauthorized Public hostname alert

The Relay sends the fixed 7-byte plaintext TLS alert record `15 03 03 00 02 02 70`: content type alert, legacy record version TLS 1.2, length 2, level fatal, description `unrecognized_name(112)` (RFC 6066 §3). An alert is valid before ServerHello in both TLS 1.2 and TLS 1.3, so the Relay builds no TLS configuration, certificate or connection state and still terminates no customer TLS. The decision is made only at the pre-stream Authorization snapshot lookup, after ClientHello and SNI parsing succeed, the hostname is not the **Relay hostname**, and any managed Relay certificate is serving. Never-authorized hostnames, revoked hostnames, and hostnames not available to this source under the winning Tunnel's **Visitor networks** receive the same alert, whether or not an Endpoint is connected.

- **Accounting first.** The debug route line (`reason=unauthorized-public-hostname` or `reason=source-not-allowed`, with no Visitor IP or Tunnel ID), the `unauthorized_hostname` or `source_not_allowed` rejection, and the `visitor` span outcome `rejected` (status unset) are recorded before the write starts, so a slow, failed or cancelled write never changes them. The alert is not counted in Visitor stream bytes, and write failures and timeouts log nothing.
- **Bounds.** The Visitor keeps its global and per-source pre-routing admission slots during the write, so rejected Visitors stay inside the existing pending-Visitor limits and file-descriptor sizing. The write and TCP write shutdown end by `min(now + 1 second, intake deadline)`; once that deadline passes, nothing more is written, even if a stalled write becomes ready. Shutdown takes priority over the deadline, and both take priority over a writer that is ready, so rejected Visitors never delay shutdown or drain.
- **Best-effort delivery.** A ClientHello-only exchange receives the alert and then EOF. The Relay stops reading once the ClientHello parses and never drains bytes left unread, so if a Visitor sends more (such as TLS 1.3 early data or pipelined bytes), closing with them unread can reset the connection (RFC 9293 §3.6.1) before the alert is read.
- **Distinguishability.** A hostname a Tunnel admits but no Endpoint **Service** matches receives the same best-effort alert and FIN from the Endpoint (see [Endpoint-side Service selection](#endpoint-side-service-selection)), so when delivery succeeds a Visitor gets the same bytes and EOF as for a name no Tunnel owns. Response timing is not covered, nor is a Visitor that sends bytes after its ClientHello: the Relay may reset its own rejection, while an Endpoint rejection runs through the placed-stream proxy. Because a Tunnel with no active Tunnel connection still drops silently, a Visitor can tell an unauthorized hostname from an authorized one whose Endpoint is offline. No certificate or customer identity is disclosed either way.
- **Placed Visitors.** Revoking a hostname or narrowing a Tunnel's **Visitor networks** under an already placed Visitor whose canonical source no longer matches resets its Tunnel stream and closes the Visitor connection. No plaintext alert is ever written into an established TLS session.

## HTTP redirect listener

`http-redirect-listeners` is the one plaintext exception on the Relay's public edge. It answers a Visitor that arrives over ordinary HTTP with a local response and never forwards plaintext through a Tunnel, so customer TLS still terminates only at the Endpoint or Local backend. It is off unless configured.

Each connection serves one HTTP/1.1 or HTTP/1.0 request with keep-alive off, a hyper read buffer of 8 KiB that also caps the request head, and a **5-second** deadline covering any PROXY v2 header, the request head and the response. When `visitor-tcp-proxy-protocol = "v2"` is set, the same trusted-peer check and strict PROXY v2 header apply before HTTP parsing, and the per-source limit uses the canonical source.

The request is decided once its head parses:

1. **Host.** Exactly one `Host` header is required. An optional `:port` of `1` to `65535` is stripped, then a trailing `.`, then ASCII is lowercased, and the result must be a valid **Public hostname**. IP literals, wildcards, malformed ports and non-ASCII names fail.
2. **Target.** `CONNECT`, the asterisk form (`OPTIONS *`), the authority form, and an absolute form whose scheme is not `http` or whose hostname differs from `Host` fail. The path and query must start with `/` and hold only visible ASCII.
3. **Readiness.** A Managed Relay answers `503 Service Unavailable` until its first valid Managed apply commits, so a booting instance never claims a hostname is unknown. A valid empty first publication completes the first apply; an invalid one does not. Relay certificate serving state is not consulted.
4. **Authorization.** The current **Authorization snapshot** is read once. Its lookup runs as for SNI: the exact entry first, then the wildcard covering the name. If the winning Tunnel sets **Visitor networks** and the canonical Visitor source IP does not match, the answer is `421` (`outcome="source_not_allowed"`). Otherwise the Tunnel's `http-redirect` flag decides: `true` redirects whether or not an Endpoint is connected, `false` gets `421`. Any other valid hostname, including a revoked one and the **Relay hostname**, gets `421`. An exact entry's `visitor-networks` and `http-redirect` apply to that name even under another Tunnel's wildcard, and a wildcard's apply to every name it matches. Both live in the same snapshot as the hostname map, so a replacement changes them together.

| Outcome | Response |
| --- | --- |
| Authorized Public hostname whose Tunnel allows the source and has `http-redirect` on, any method except `CONNECT` | `308 Permanent Redirect` with `Location: https://<canonical-hostname>[:<http-redirect-https-port>]<raw-path-and-query>` |
| Valid hostname not in the snapshot, the Relay hostname, a source refused by `visitor-networks`, or a hostname whose Tunnel has `http-redirect` off | `421 Misdirected Request` |
| Unusable `Host`, method or target | `400 Bad Request` |
| Managed Relay before its first apply | `503 Service Unavailable` |
| Unparsable or oversized head, control bytes the HTTP parser refuses, deadline, admission saturation, untrusted or malformed PROXY v2 | Close without writing a byte |

Every response has an empty body with `Content-Length: 0`, `Cache-Control: no-store` and `Connection: close`, and no `Date` header. `Location` omits the port when `http-redirect-https-port` is `443`, never reflects the incoming port, and copies the raw encoded path and query verbatim. It always starts `https://<canonical-hostname>/`, so a `//` path cannot leave that host. Unknown, revoked and opted-out hostnames receive byte-identical `421` responses. Only the response bytes are identical, not the timing.

The request body is never read. Hyper sends `100 Continue` only when the body is polled, so an `Expect: 100-continue` upload receives the final response at once and is never invited to send plaintext. Closing with unread request bytes may reset the connection after the response, as with the unauthorized TLS alert.

The snapshot is read when the head finishes parsing, not when the socket was accepted. A socket opened before a revocation whose head completes afterwards sees the revoked snapshot. When the decision is `308 Permanent Redirect`, the Relay registers the redirect under the authorization gate before opening the socket for writes and holds that registration until the socket closes. A concurrent replacement that removes the hostname, disables `http-redirect`, or narrows `visitor-networks` past the canonical source cancels the in-flight redirect, stops further writes, closes the socket, and awaits its release before the commit returns.

Redirect intake has its own admission pool of **256** connections globally and **32** per canonical source IP, separate from Visitor TLS intake, so a port-80 flood cannot starve TLS Visitors or active Visitor streams. Saturation closes the newest connection. Orderly shutdown and Managed drain close the redirect listeners at once. Admitted connections finish under their own deadline or close when the Relay stops, whichever comes first; Fast shutdown closes them at once. They never delay drain. Redirects are counted only by `runewarp_relay_http_redirects_*` [metrics](metrics.md), never as Visitors.

## Relay admission and overload

Relay admission uses fixed production maxima; these are runtime safety policy, not operator configuration. Unix startup can lower pending Visitor, pending-open and active routed-stream capacities to fit the fd allowance, as documented in [configuration](configuration.md#file-descriptor-capacity).

| Work | Limit | Saturation behavior |
| --- | ---: | --- |
| Visitor pre-routing work | **4,096** globally | Close the newest accepted socket before spawning its handler |
| Visitor pre-routing work from one canonical source IP | **256** | Close the newest socket from that source after direct/proxied tuple resolution |
| Concurrent Relay-side QUIC handshakes | **256** | Refuse the newest QUIC `Incoming` before spawning handshake work |
| QUIC connection attempts queued on one `tunnel-listeners` address before the accept loop takes them | **256** | Quinn ignores the newest Initial packet; the Endpoint retransmits it |
| Concurrent Relay ACME `acme-tls/1` challenge handshakes for the Relay hostname | **16** | Close the newest challenge connection before any TLS work; Visitor intake is unaffected |
| Pending Relay Visitor stream opens per Tunnel on a shared Relay | **3,838** before fd sizing, see below | Drop the newest Visitor before taking a global permit |
| Pending Relay Visitor stream opens globally | **4,096** | Drop the newest Visitor before waiting for Visitor stream credit |
| Active routed Visitor streams | **65,536** | Drop and reset the newest assigned Tunnel stream before proxying |
| Active Tunnel connections | **4,096** globally | Complete authentication, then close the newest connection |
| Active Tunnel connections in one Tunnel pool | **256** | Close the newest connection; keep existing pool members |
| Active Tunnel connections for one Endpoint identity | **64** globally | Close the newest connection; keep existing connections for that identity |
| Explicit caller grants (`allow-peers` keys) | **256** per Tunnel, **16,384** per Relay, in both modes | Reject the configuration or Managed revision; a repeated key counts once |
| Endpoint links | See [Endpoint links](#setup-on-the-relay) | `failed` with `busy` after authorization |
| HTTP redirect connections | **256** globally, **32** per canonical source IP | Close the newest socket without a response; Visitor TLS intake is unaffected |

The global slot protects PROXY header and ClientHello intake. The per-source slot uses the direct socket source or the validated tuple from a trusted strict-PROXY peer. Core never trusts `Forwarded`, `X-Forwarded-For`, or PROXY bytes from an untrusted peer. Both slots stay held through Tunnel selection and are released on any intake or routing drop, before ACME challenge handling or Tunnel stream opening, or after the bounded unauthorized alert write.

When at least two configured Tunnels have Public hostnames, the Relay limits pending Visitor placements per Tunnel. Offline Tunnels count. Link-only Tunnels do not. All hostnames, listeners, sources, Endpoint identities and connections for a Tunnel share its count. Once the Relay has selected a host and checked the snapshot, it drops the newest Visitor at the limit without writing bytes, queuing, retrying, taking a global permit or opening a Tunnel stream.

Let N be the effective global pending limit and L the [link setup limit](#setup-on-the-relay). For N ≥ 2 the per-Tunnel limit is `N - min(N - 1, L + 2)`. At N = 32 it is 28. At N = 0 or 1 only global admission applies. For N ≥ 4 this leaves room in steady state for two concurrent opens across all other Tunnels even with L link setups. At N = 2 or 3 one busy Visitor and one link leave zero or one slot respectively. Link setup releases its setup permit before its shared permit, so replacements can briefly hold more than L shared permits. Multiple busy Tunnels can still fill the global pool.

A placement counts from reservation through release or conversion to active work, slightly longer than its global permit. On authorization replacement, the Relay charges surviving waits to the Tunnel that now owns the hostname and still admits the source and serving identity. A merge or a switch to shared admission can leave a Tunnel above its limit. The Relay refuses new work on that Tunnel until the count falls below the limit. The original deadline and final snapshot check still apply. Revoked waits stop counting locally at cancellation but can hold global permits until cleanup finishes, temporarily reducing the room for other Tunnels.

Global pending stream-open capacity is acquired immediately before waiting for Visitor stream credit and released on assignment, failure, the **5-second** stream-open deadline, active-stream rejection, cancellation, and shutdown. Tunnel selection reserves a tracked pending placement under the active-Visitor-work gate (recording its Public hostname, canonical Visitor source, and Endpoint identity) before opening the Tunnel stream, and runs the stream open under that reservation's cancellation handle. After a successful open, synchronous registration under that gate requires the route's Authorization snapshot to remain current and revalidates its Public hostname, canonical Visitor source, and Endpoint identity, then atomically converts the reservation into one lease owning active routed-stream capacity, Tunnel-pool member load, routing identity, revocation, and cleanup for the proxy lifetime. Authorization commit and selective revocation run under the same gate: a commit cancels affected pending placements, active Visitor streams, and active HTTP redirects atomically with the snapshot swap, drops the Tunnel-pool lock so unrelated routing and joins keep progressing, and awaits release of the cancelled forwarding resources (Tunnel streams, Visitor TCP sockets, permits, and redirect sockets) before returning. A route whose open finished just before a narrowing swap drops its Tunnel stream and Visitor socket before releasing its pending reservation, so withdrawal never completes while those resources remain open and an immediate identical regrant cannot resurrect withdrawn work. Shutdown seals the gate; later registration is rejected and resets the assigned Tunnel stream. Normal return, error, revocation, cancellation, panic, and unpolled drop all release accounting exactly once. Graceful shutdown waits through event notification until both pre-seal reservations and leases are gone, not periodic polling. Established proxies have no additional lifetime or idle deadline in this policy.

ACME challenge slots are separate from Visitor pre-routing admission, which a challenge leaves once its ClientHello is parsed. Each slot is held from the routing decision until the challenge completes, fails, reaches its **10-second** deadline, is cancelled by shutdown or drain, or is aborted, whether or not a challenge certificate is available.

The Relay holds a handshake slot through the [join](#joining) and releases it on acknowledgement, rejection, timeout, cancellation or listener shutdown. Every joined connection, hosting or caller-only, takes one active Tunnel slot. Hosting membership in a Tunnel pool is separate from that slot. Active Tunnel slots are retained for the connection lifetime, including Authorization pool realignment, and released after connection termination. If realignment combines previously admitted pools above the per-Tunnel limit, those existing healthy connections remain grandfathered; new connections are rejected until churn returns the pool below its limit. Reaching any active-connection limit during admission rejects the newest connection without evicting a healthy pool member.

The accept loop serves the Visitor and Tunnel listeners fairly: after either accepts, the other is polled first next, so a continuously ready Visitor listener cannot starve Tunnel handshakes or the reverse. Fatal failures and shutdown always win over both. Each accepted Visitor intake or Tunnel handshake runs as its own task. Every new task first removes the finished ones, so stored tasks stay within the admission budgets however busy the listeners stay; finished tasks may linger only until the next accept. A task that panics is logged as `relay task panicked: task=<visitor-intake|tunnel-handshake>` under its own connection IDs, without the panic message, and ends like any other: its admission slots are released and the Relay keeps serving. That line never carries the panic message, and neither does the `runewarp` binary's panic report on stderr ([security](security.md#panic-reports)). Shutdown aborts and waits for every remaining task.

Transient Visitor listener accept failures retry after `10ms`, doubling to a maximum `1s`. A successful accept resets the backoff to `10ms` and emits recovery. Errors outside the transient socket/resource classes remain fatal: readiness drops and the Relay exits according to its existing fatal-error policy.

Admission saturation warnings include the active-work count and limit and are limited to one line per scope every **10 seconds**. Repetitive unauthorized-identity and QUIC handshake-failure warnings use the same bound. The first successful admission or handshake after a corresponding failure emits one recovery line. The per-Tunnel pending warning is the exception. It reports the count and limit at refusal across one shared log scope, with no Tunnel label or recovery line. A success on another Tunnel cannot show recovery. Timeout and routing rejection details remain debug-level events, while accepted and terminated Tunnel connections retain their existing lifecycle events.

## Tunnel connection handshake

`runewarp run` maintains one primary QUIC connection per effective **Relay address** over UDP. During replacement, the daemon can add a [candidate](#candidate-tunnel-connections) to the same address. A one-shot [`runewarp connect`](#choosing-a-relay) tries one Relay address at a time and never starts a candidate. Effective **Relay addresses** come from `relays` in `config.toml`, the runtime `run --relays` flag, or a Control-published Managed assignment. Static configuration requires 1 to 256 distinct normalized addresses after CLI overrides; Managed assignments allow 0 to 256. Both modes use the same production ceiling to bound assigned-address fanout. Config validation prepares Endpoint admission (static vs managed) once from Control address presence; Endpoint startup wires one Address controller from that outcome. The controller owns the complete assigned Relay-address lifecycle (one worker per normalized address, maintenance intent, production Retiring / reconnect-vs-exit policy, assignment convergence, apply acknowledgment, and shutdown) so static fanout and Managed-session assignment changes cannot start duplicate dial loops for the same target. Every worker uses the same production Tunnel-connection-attempt implementation, which owns resolution, per-attempt material reload, QUIC establishment, the WebTransport session and join, typed failure/connection-end classification, and reporting context:

1. Resolve the hostname portion of one effective **Relay address**.
2. Dial the UDP port from that **Relay address**, defaulting to `443` when the port is omitted.
3. Negotiate QUIC with ALPN `h3` over TLS 1.3 with the hybrid post-quantum key exchange group X25519MLKEM768, the only group either peer offers or accepts.
4. Validate the Relay certificate for that **Relay address**'s **Relay hostname**, using either system trust (default) or root `ca-file` / `--ca-file` with an exclusive PEM trust bundle.
5. Present a certificate built in memory from the Endpoint `identity-key`. The Relay accepts only an ECDSA P-256 public key with an uncompressed point and the `ecdsa_secp256r1_sha256` signature scheme, and checks that the key appears in at least one Tunnel's `allow-hosts` or `allow-peers`. The handshake authenticates the identity. The [join](#joining) determines what this connection can host.
6. Exchange HTTP/3 SETTINGS with Extended CONNECT, WebTransport and H3 Datagrams enabled (see [WebTransport session](#webtransport-session)). No Runewarp-specific SETTINGS marker is sent or required.
7. Send one Extended CONNECT to `https://<Relay hostname>/v1/tunnel` offering the WebTransport subprotocol `runewarp-tunnel.1`. Once the Relay accepts and selects it, open the [Tunnel control stream](#tunnel-control-stream), wait for the first valid snapshot and [join](#joining). The attempt succeeds only after `joined`. Only a connection granted the Visitor role reserves permits and offers Visitor credit. A failed negotiation, CONNECT, contract or join is an ordinary attempt failure under the same retry policy. Static Endpoint readiness and Managed Endpoint assignment convergence count only joined connections.

Rules:

- QUIC **0-RTT is disabled**
- both peers require X25519MLKEM768 and fail closed against a peer without it, such as a 0.3 release; the Relay logs that the Endpoint must support it and the Endpoint logs that the Relay must support it ([ADR 0016](adr/0016-controlled-links-require-hybrid-key-exchange.md))
- the hybrid ClientHello spans two 1,200-byte QUIC Initial datagrams; losing one costs a retransmission within the handshake timeout
- when DNS returns multiple addresses, the Endpoint deduplicates them in resolver order, interleaves address families starting with the first answer's family, and rotates the start position within each family on each worker retry without caching a family preference between reconnects
- each address attempt binds its own UDP socket for the target's address family, with `IPV6_V6ONLY` enabled for IPv6, so Endpoint sockets are never dual-stack and never use IPv4-mapped peers
- primary attempts race only the QUIC handshake (including TLS trust and Endpoint mTLS) with at most two attempts in flight per Relay address: the second starts after **250 ms** or immediately if the first fails, later addresses start only when a slot frees, and the **10-second** handshake timeout is the overall selection budget; the WebTransport session and join run on the winner only, while losing attempts are closed through their QUIC endpoint and dropped
- reconnect attempts re-resolve the hostname portion of each effective **Relay address** every time, including the first jittered retry window
- every worker attempt loads the selected system or exclusive-CA trust roots and the Endpoint certificate/key once before dialing any address; exclusive-CA mode never loads or combines system roots, and missing or invalid local material fails at once instead of retrying per address. In Managed mode, each attempt also checks that `identity-key` still matches the SPKI fingerprint recorded at startup, refusing a changed identity before dialing any address while still permitting same-SPKI certificate regeneration and CA updates; Static mode keeps reloading `identity-key` on reconnect
- fatal local errors short-circuit, per-address transport errors advance to the next candidate, and when every candidate fails the reported retryable outcome prefers unauthorized and wrong-generation errors over transport errors while listing the addresses tried; successful connections log the winning socket address
- QUIC handshakes time out after **10 seconds** on both sides (as the overall selection budget for raced Endpoint attempts)
- after the QUIC handshake, each peer allows one absolute **60-second** establishment window: SETTINGS, CONNECT, the control stream and its kind, the first snapshot, `join` and `joined`. Expiry closes the connection with session code `0` before any Visitor credit. The Relay reserves capacity during admission and holds its handshake permit until it writes `joined`
- idle timeout is **60 seconds**; an Endpoint usually learns of a [restarted Relay](#relay-restart) much sooner
- only the Endpoint sends QUIC keepalive pings, every **20 seconds**
- both peers bound CONNECT request and response header sections at **16 KiB**: the Relay creates no session for an oversized request, and the Endpoint fails establishment on an oversized response without offering credit
- both peers advertise **64 MiB connection receive credit** and **1,250,000 bytes of stream receive credit**

## WebTransport session

Both peers run WebTransport over HTTP/3 with `web-transport-quinn` ([ADR 0017](adr/0017-web-transport-quinn-stack.md)). Each advertises Extended CONNECT, H3 Datagrams and one WebTransport session under both the draft-07 identifier (`0xc671706a`) and the earlier draft-02 identifiers, and accepts a peer that enables WebTransport either way: a draft-02-only peer gets a session. The Extended CONNECT token is `webtransport` and the bidirectional stream signal is `0x41`. The connection requires the existing pinned Endpoint-identity mTLS; the session grants no additional identity or Public-hostname authority.

The CONNECT uses stream `0`, so the session ID is `0`, and stays open for the connection's lifetime. It targets `https://<Relay hostname>/v1/tunnel`. The Relay compares only the host with its Relay hostname and ignores the port, so NAT and port mapping cannot cause false mismatches. Another host or path gets a bodyless `404`, and the Relay closes the connection: one connection carries one CONNECT, so the Endpoint retries on a new connection. A request that is not a WebTransport CONNECT, such as an ordinary `GET`, fails establishment and closes the connection.

The CONNECT must offer the WebTransport subprotocol `runewarp-tunnel.1` and the `200` response must select exactly that value. This marker names the Tunnel contract. The Relay answers a request without it with `400` and closes the connection. The Endpoint fails establishment on a response that selects nothing or anything else, before it opens the control stream, so a Relay that predates the contract can never register it. There is no second choice, no downgrade and no custom ALPN. A later incompatible Tunnel change needs its own coordinated cutover and a new marker ([ADR 0020](adr/0020-coordinated-v1-cutover-and-contract-markers.md)).

Every bidirectional stream after CONNECT starts with the WebTransport header (`0x41`, session ID `0`) and then one QUIC varint **stream kind**:

| Kind | Stream | Opened by |
| --- | --- | --- |
| `0x00` | [Tunnel control stream](#tunnel-control-stream) | The Endpoint, exactly once, as its first stream after CONNECT |
| `0x01` | Visitor TCP stream | The Relay, one per Visitor; see [Visitor streams and credit](#visitor-streams-and-credit) |

- the Relay admits **2** Endpoint-initiated bidirectional streams, CONNECT and control, so the Endpoint gets no credit for a third. A first Endpoint stream of any other kind closes the connection with session code `1`
- the Endpoint resets a Relay-opened stream of any other kind, returning its credit, and never delivers it
- a stream with a wrong or truncated WebTransport header is stopped with STOP_SENDING and finished, and is never delivered
- the Relay opens bidirectional streams only for kinds that consume Visitor credit; every other Relay signal goes on the control stream

Datagrams carry [Endpoint links](#endpoint-links). The payload after the quarter stream ID is one QUIC varint context ID followed by exactly one opaque packet. Each Tunnel connection has one context namespace. The Relay allocates every ID from `1` to `2^30 - 1` in announcement order, announces it on the control stream before use and never reuses one. ID `0` is reserved. Rejected and stale offers advance the high-water mark too. A connection that has issued the last ID opens no further contexts. Datagrams that are unknown, still pending, retired, malformed or too large are counted and dropped. Nothing is fragmented, buffered or retried.

One dispatcher task per connection reads every datagram. One pacer per sending Tunnel connection limits everything it sends on every context, independently at the Endpoint and at the Relay: 80% of the congestion window per RTT, saved up to one window (at least 13 KiB, at most the 64 KiB Quinn send buffer). Once that much waits in the send buffer, nothing joins it until the buffer is empty. Excess drops without blocking streams or the control stream. The congestion window keeps growing while a connection uses half of it, though the pacer never fills it. On the Relay the dispatcher passes each packet straight to the other leg of its link, changing only the context ID. See the [pacing research](research/tunnel-datagram-pacing.md) for the measured basis.

Session close codes are `0` for every orderly close and `1` for a protocol error, each with a short ASCII reason for logs. Every stream reset uses code `0`. The crate carries a session close in a CLOSE_WEBTRANSPORT_SESSION capsule and in the QUIC application close, mapped into the HTTP/3 error space (`0` maps to `0x52e4a40fa8db`). A failed establishment closes QUIC at once, so its code can arrive in the mapped QUIC close alone; peers read the same code from either. No peer acts on a received code. A close capsule or CONNECT stream end observed by either peer closes the whole Tunnel connection; the Endpoint's address worker reconnects, and no session is reopened on an existing connection. Connection loss ends the session, and Authorization revocation closes the connection at once with code `0`.

## Visitor streams and credit

The Endpoint grants the Relay zero bidirectional credit during the QUIC handshake. Once `joined` grants the Visitor role, the connection acquires permits from the Endpoint-instance budget to maintain up to **T = 256 idle Visitor credits**, named `MAX_IDLE_VISITOR_CREDIT`. Every idle credit and active Visitor holds one permit from the same configured budget, **16,384 permits by default before Unix fd sizing**, shared across every connection of that Endpoint instance. An arrival transfers an idle permit into its `TunnelStream`; a background acquisition replenishes idle credit when a permit becomes available. The accept task delivers streams without awaiting handler work. Active concurrency can exceed T and reach the entire budget on one connection. A quiet connection can reserve up to T permits, reducing capacity available to its peers. T bounds the initial burst per connection per credit round trip, about 12,800 arrivals per second at a 20 ms RTT before other costs.

All credit updates serialize under the connection controller's state mutex. After each update, the configured Quinn target equals active plus idle held permits. The update sets that held target, temporarily sets zero, then restores the held target before returning. It never sets a target above held permits. Quinn 0.11.12 with quinn-proto 0.11.19 otherwise batches increments of at most configured concurrency / 8, which can withhold the last reserved credit indefinitely. The temporary zero target queues already-allocated unsent credit with a zero batching threshold. This dependency on the pinned Quinn setter and batching behavior is covered by the raw eight-to-nine regression and full-budget tests; see [ADR 0007](adr/0007-webtransport-visitor-streams.md) and the [approved amendment](https://github.com/runewarp/runewarp/issues/256#issuecomment-6392362183).

The three public calls acquire separate Quinn locks and are not atomic to its driver or concurrent FIN, ACK and EOF processing. Lowering never revokes already-issued credit. A transport completion during the zero interval allocates no replacement until restore; a completion before or after it can issue irrevocable replacement credit even while its handler retains a permit. Such credit does not reserve new handler capacity. An arrival without an idle permit tries the aggregate budget exactly once without waiting. Failure resets and stops the stream before handing it to a handler, using the existing saturation log rate limit. Normal burst and full-budget simultaneous admission have zero guard rejections. At an exhausted budget, FIN/ACK/EOF can permit a replacement before the previous handler releases its final half, including under production scheduling. That arrival is rejected by the guard. Concurrent tests cover load with handler headroom and saturated rounds whose handlers release before replacement work, separately from the deterministic retained-handler rejection case. No behavior depends on a received reset code.

Both application halves share a resource lease. The final half's Drop lowers the configured target before releasing its transport fields. The actual semaphore permit remains in the lease until both halves' transport fields have dropped, including when their Drops run concurrently. Finished or failed write handles stay retained until application Drop. Transport state can still be freed before application Drop, so the over-issue guard remains necessary.

Sealed placement on the Relay preserves the Endpoint's idle reservations and maintenance, because a committed Visitor can arrive on an independently ordered stream before `drain`. On `drain`, the Endpoint cancels its pending semaphore acquisition, stops replenishment and lowers the configured target before releasing all idle permits to sibling connections. Successful Relay proxies have already observed Endpoint FIN before local completion, so their Endpoint streams own active or application-queued leases before `drain`. Those leases remain tracked until both halves drop; intake and the no-wait guard remain live. A Visitor stream whose kind has not arrived by `drain` is reset and returns its permit. Aborted proxies gain no delivery guarantee. Connection teardown also releases idle permits; active permits return when their stream halves drop.

Every Relay-opened stream holds QUIC stream credit, so held permits bound the streams whose header or kind is still arriving. A stalled header or kind never blocks other streams, saturation recovery or drain. The application handoff queue is bounded by held permits rather than waiting on handlers. Each peer permits eight unidirectional streams for HTTP/3 control, QPACK and reserved-stream headroom.

With no budget permit, credit maintenance waits and emits saturation warnings at most once every **10 seconds**. The next acquired permit emits one recovery line only if a saturation warning was emitted; suppressed warnings do not arm another recovery.

### Saturation recovery

Quinn frees a released Visitor's transport stream when the peer acknowledges its FIN or RESET, which lands after the handler dropped its handles and after the last credit update, or for a receive stop when the handle drops. That free raises Quinn's allocated credit without queueing MAX_STREAMS below the configured concurrency / 8 batching threshold, and a receive stop frees without queueing at all ([quinn-rs/quinn#3071](https://github.com/quinn-rs/quinn/issues/3071)). Neither `web-transport-quinn` nor Quinn exposes that moment on every path, so at stream-budget saturation one completion or abort could otherwise strand the replacement credit until the Relay's five-second open deadline.

The Endpoint therefore re-advertises. After each Visitor permit release (both handler halves and their transport handles dropped), the connection's credit controller repeats the same serialized `held → 0 → held` update at once, unless a repeat ran within the last 100 ms, then every **100 ms** while any permit was released within the last **60 seconds**, matching the QUIC idle timeout. Every repeat, immediate or periodic, is at least 100 ms after the previous one, so a connection re-advertises at most ten times per second however often Visitors complete. A connection with no release in the last 60 seconds never re-advertises. The connection's existing session task drives the periodic repeats; there is no task per permit. Repeats stop when replenishment stops on placement withdrawal, on `drain` and on close. Each repeat queues only credit Quinn already allocated against held permits, so one completion admits exactly one waiting Visitor, usually within about 100 ms of the peer acknowledging the released stream. Like every other update it is not atomic to Quinn's driver, so the no-wait admission guard is unchanged: a re-advertise can send credit for a finished transport whose handler still retains its permit, and that arrival is reset before any handler work.

This is a bounded best-effort mitigation, not a transport fix. A transport free that lands after the window's last repeat, about 60 seconds after the connection's last permit release, can still strand one replacement credit until the next release. The window is removed once Quinn advertises single replacements itself ([#362](https://github.com/runewarp/runewarp/issues/362)).

## Tunnel control stream

All Tunnel signaling runs on one **Tunnel control stream** inside the WebTransport session: kind `0x00`, opened by the Endpoint as its first stream after CONNECT. The Endpoint sends nothing until the first snapshot. The Relay writes that snapshot as soon as the control stream opens, then waits for [`join`](#joining). There are no ordinary HTTP/3 requests and no HTTP/3 GOAWAY.

Messages are JSON Lines: one compact JSON object with a `type` field on each LF-terminated line. A line is at most **4 KiB** including its LF. Unknown types and unknown fields are ignored, including before the first snapshot. A known message must carry every field it requires. Writes are serialized, queued work is bounded and terminal writes are reserved. A peer that cannot finish a partial line closes the connection. Messages are small, so the Visitor hot path stays binary.

```text
{"type":"snapshot","generation":"01928f3e-7b6a-7c3d-8e4f-0123456789ab","replacement_generation":"01928f3e-9c1d-7fed-9cba-9876543210fe"}
{"type":"join","generation":"01928f3e-7b6a-7c3d-8e4f-0123456789ab","visitor":true,"peer":true}
{"type":"joined","visitor":true,"peer":false}
{"type":"grants","visitor":true,"peer":true}
{"type":"open","request":1,"target":"rw1…","timeout_ms":2500}
{"type":"offer","context":7,"caller":"rw1…"}
{"type":"accept","context":7}
{"type":"opened","request":1,"context":3}
{"type":"failed","request":2,"reason":"unavailable"}
{"type":"too_small","context":3}
{"type":"withdraw"}
{"type":"drain"}
```

| Message | Sender | Meaning |
| --- | --- | --- |
| `snapshot` | Relay | The Relay's full current state |
| `join` | Endpoint | The generation it read and what it offers to host: `visitor` (Visitor TCP streams) and `peer` (links from other Endpoints). See [Joining](#joining) |
| `joined` | Relay | What the Relay accepted of the offer under current grants |
| `grants` | Relay | What the key is granted after a policy change that alters it |
| `open`, `cancel` | Endpoint (caller) | Ask for a link to an exact `target` within `timeout_ms`, or give up on `request`. See [Endpoint links](#endpoint-links) |
| `opened`, `failed` | Relay | The link runs on `context`, or there is none and why |
| `offer` | Relay | Ask the host to take a link from `caller` on `context` |
| `accept`, `reject` | Endpoint (host) | Answer an `offer` |
| `close` | Either | End a link's context. Idempotent |
| `too_small` | Relay | A packet this Endpoint sent on `context` was too large for the other leg |
| `drain` | Relay | No Visitor or link work remains on this connection at the Relay. See [Relay drain](#stream-lifecycle) or [withdrawal](#placement-withdrawal) confirmation |
| `withdraw` | Endpoint | [Placement withdrawal](#placement-withdrawal) |

`generation` is required. The Relay mints a fresh UUIDv7 at every start and sends it in canonical form: 36 lowercase characters with hyphens (`8-4-4-4-12`), version 7, and the RFC 9562 variant. Uppercase, unhyphenated, braced, URN, and other-version forms are invalid. In Managed mode, the Relay also sends this exact value in `runewarp-relay-generation` when opening `/v1/relay/events` before receiving authorization (see [`managed.md`](managed.md#relay-runtime-generation-binding)). Endpoints compare generations for equality only. A UUIDv7 embeds its mint time, so a generation reveals when that Relay runtime started. `replacement_generation` is an optional **Replacement hint** with the same encoding. When present, it names another Relay runtime generation behind the same Relay address; absent means no hint. `null`, another JSON type, or an invalid encoding makes the snapshot malformed. Snapshots carry no configuration, addresses, or credentials.

The Relay writes the first snapshot, then a new full snapshot whenever the advertised hint changes, and none after `drain`. All Tunnel connections on one Relay runtime follow the same current snapshot. The Relay holds at most one unsent snapshot per connection: a change published while a write is blocked replaces any unwritten one, so the next write carries only the latest.

Static Relays never send a hint. In Managed mode, Control supplies the hint in the Relay input; a value equal to the Relay's own generation is not advertised (see [`managed.md`](managed.md#relay-input)). An Endpoint acts on a hint by opening a candidate connection; see [candidate Tunnel connections](#candidate-tunnel-connections).

The Endpoint offers zero Visitor credit until `joined` grants it the Visitor role; credit is the placement gate. After that, either peer closes the whole connection with session code `1` when the control stream it reads ends, resets or fails, or carries a line over 4 KiB, a truncated or malformed line, a changed generation, or a known message from the wrong sender. There is no resubscribe. There is no application keepalive, silence timeout or blocked-write cancel: a silent control stream keeps the connection, and the Endpoint's QUIC keepalive and the idle timeout cover liveness. A Relay application that hangs while its QUIC stack still answers pings goes undetected.

## Joining

A Tunnel connection can host for its Endpoint identity's one **Tunnel**, call other Endpoints, or both. Each role needs its own explicit grant: the key in a Tunnel's `allow-hosts` to host, and in some Tunnel's `allow-peers` to call. A key with neither is refused at the handshake.

1. After a valid first snapshot (and, for a [candidate](#candidate-tunnel-connections), the hinted generation), the Endpoint sends `join` with the generation it read and the roles it offers: `visitor` when it has a Service with Visitor hostnames, `peer` when it has a Service with `allow-peers`. `runewarp connect` offers neither.
2. The Relay checks the generation and narrows the offer to the key's current grants. It reserves a session slot for every connection and pool membership for hosts only. It then writes `joined` with the effective roles. `joined` goes out ahead of any work on the wire. Until then the connection receives no placement, contributes no Managed coverage and reserves no Visitor credit. [Relay metrics](metrics.md#relay) count the connection from admission. A connection offering `visitor` gets Visitor credit only if `joined` grants it, and a peer-only or caller-only connection never offers credit.
3. A joined connection sends a new `join` when what its Endpoint hosts changes on a live reload. Roles it gains arrive with the new `joined`; roles it drops leave at once. An offer never grants authority by itself.
4. When a policy change alters what the key is granted, the Relay sends `grants`. A role that went is gone at once, including its pending and committed work. A role that came needs a fresh `join` before anything is placed. A connection left with no role at all closes. Revoking one permission never closes a connection that keeps another role.

The `join` and `joined` exchange runs inside the 60-second establishment window and holds the establishment permit. A missing, malformed or wrong-generation `join`, a `join` before the first snapshot, or a join that loses its authorization before `joined` is written fails establishment. The [admission limits](#relay-admission-and-overload) count every joined connection, caller-only included, against one session budget, and a reconnect can fail at saturation. Nothing is evicted or reserved by role.

## Placement withdrawal

An Endpoint sends `withdraw` on one Tunnel connection during graceful shutdown or when a Static config reload removes the Relay address. Withdrawal permanently seals that connection against new Visitor and link placement. The Endpoint identity and other connections remain available under their own grants.

- **Commit:** the Relay commits the withdrawal when it reads the complete `withdraw` line. A partial line commits nothing.
- **Placement commitment:** a Visitor commits to a connection when its WebTransport stream opens. That commitment and the withdrawal commit are serialized, so a Visitor either committed first and may finish, or is never placed there. After commit the Relay opens no new Visitor stream on the connection, even on credit it already holds; pending opens still waiting for credit end, and those Visitors are dropped without re-placement. Pool placement skips withdrawn members. Later Authorization changes or pool realignment never restore eligibility.
- **Private flows.** The withdrawing Endpoint stops opening and accepting flows on the connection, closes empty links and lets admitted flows finish within the grace period. The Relay seals both calling and hosting against new links. Pending setups cannot commit after the seal.
- **Withdrawal quiescence.** The Relay sends `drain` once no Visitor work, pending link reservations or committed link legs remain on the withdrawn connection. Idle Visitor credit does not delay confirmation.
- **Exactly once:** the Endpoint sends one `withdraw` per connection. A second one is a protocol error, and the Relay closes with session code `1`.
- **Close:** the Relay closes the connection when it sees the Endpoint's session close, or with session code `0` a fixed **5 seconds** after it queued `drain` as a backstop, so an Endpoint that stops reading cannot hold the connection open. Unread Visitor data can use up the connection's flow-control credit and block both `drain` and the session close. The Relay then closes the QUIC connection after three round trips or 100 ms, whichever is longer, and keeps its control stream open until it does, so the Endpoint sees a lost connection, not a control stream that ended. While the Relay itself shuts down, its graceful deadline bounds the close instead. Fast escalation still closes earlier.

When graceful shutdown withdraws a connection, the Endpoint immediately stops replenishing idle credit and cancels any pending budget acquisition, but keeps the idle permits it already offered. The Relay may still commit Visitors on that credit until its withdrawal commit, and the Endpoint honors them. Any `drain` confirms the withdrawal, whether it arrives before, during or after the `withdraw` write; a withdrawal that starts after `drain` sends nothing and is confirmed at once. On confirmation the Endpoint records the result, returns its idle permits to the Endpoint-instance budget, waits for its local Visitor leases to drain so final bytes already in flight reach their handlers, and closes the session with code `0`. A deadline or Fast escalation during that local wait keeps the confirmation.

| Withdrawal result | Endpoint classification |
| --- | --- |
| `drain` received | Confirmed |
| The connection closes first (including revocation and a Relay protocol-error close), the deadline expires or Fast shutdown supersedes it | Unconfirmed drain |
| The Endpoint closes the connection because the Relay broke the control protocol | Withdrawal protocol failure |

An unconfirmed drain logs a warning with the Relay address and closes that connection; active Visitors on it may have been terminated. A withdrawal protocol failure logs an error and closes that connection; other connections keep draining and the process exits nonzero after teardown, reporting the first failure. The Endpoint never opens or reconnects a Tunnel connection to withdraw. A Relay `drain` does not trigger withdrawal. Authorization revocation always takes effect immediately: if it closes the connection first the drain is unconfirmed.

## Candidate Tunnel connections

A **Candidate Tunnel connection** moves one Relay address to another Relay runtime without migrating streams. While the primary connection's snapshot carries a hint, the address worker keeps at most one candidate toward the hinted generation. A validated candidate joins as a second active connection; both carry Visitors until one goes away.

- **Start:** a valid primary snapshot whose `replacement_generation` differs from the primary's own generation starts one candidate attempt after a full-jitter delay from the first reconnect window. A hint naming the primary's generation is ignored.
- **Attempt:** the candidate resolves the Relay address, loads trust and identity material once, orders and rotates candidates like a primary attempt, and walks the candidate list sequentially without racing—using a fresh family-specific UDP socket (`IPV6_V6ONLY` on IPv6), QUIC, pinned-identity mTLS, the WebTransport session and the control-stream gate for each address—so a faster old-generation path cannot strand a replacement. Its first snapshot must name the hinted generation.
- **Wrong generation:** any other generation, including the primary's (for example when NAT or a load balancer maps the new socket to the old runtime), closes only that candidate connection with session code `0`, before any credit, and advances to the next address in the current candidate walk. If every address in the walk fails, the worker schedules a retry. Hints in the candidate's own snapshots are ignored while it is not the primary.
- **Join:** a validated candidate offers no credit until the worker confirms the primary still hints that generation. It then becomes a second active connection and offers permit-backed credit only if granted the Visitor role. The Endpoint sends no withdrawal on the old connection.
- **Leave:** a connection that receives `drain` drains under the [Relay-drain rules](#stream-lifecycle) and keeps its last hint. When the primary closes or is lost, for any reason, while a second connection is active, that connection becomes the primary without a reconnect. Otherwise the ordinary reconnect runs. While a second connection is active, no further candidate starts.
- **Retry:** failed candidates retry through the [reconnect sequence](#retry-behavior) with full jitter for as long as the same hint stands. Admission-limit closes are ordinary candidate failures. The sequence restarts after a join or a hint change.
- **Hint changes:** the same hint again is a no-op. A different hint aborts an unvalidated candidate and starts one for the new generation. A snapshot without a hint aborts an unvalidated candidate. A hint change never affects a joined connection.
- **Abort:** closes the candidate with session code `0`. An unvalidated candidate carried no Visitor and holds no credit, so abort affects no traffic.
- **`drain` on the primary:** the last valid hint stands, and an in-flight candidate continues and may join.
- **Retiring and shutdown:** removing the address from a Managed assignment aborts its candidate, and a Retiring address starts none; its active connections stay until remote close, shutdown, or a [worker-budget](managed.md#managed-endpoint-behavior) close of the oldest Retiring addresses. Re-adding it re-adopts them, and the standing hint can start a candidate again. Endpoint graceful and fast shutdown abort candidates at once; graceful shutdown then [withdraws](#placement-withdrawal) every active connection, both during an overlap. A Static config reload that removes an address also aborts its candidate, then withdraws each of its active connections the same way.

Unvalidated candidates never count for Static Endpoint readiness or Managed Endpoint assignment convergence, which stay per Relay address. A restarted runtime has a new generation, so candidates toward the old hint keep failing on the wrong generation until the hint changes or is withdrawn.

At `info`, the Endpoint logs `endpoint tunnel candidate starting`, `joined` and `aborted` with the `relay-address`, plus the generation (`replacement-generation` or `relay-generation`) or abort `reason`, and `endpoint tunnel handed over` when a second connection takes over from the primary. Rejected (`reason=wrong-generation`) and failed candidates log a warning with `next-retry-delay`.

## Endpoint-side Service selection

When a WebTransport Visitor stream arrives:

1. Deliver its Tunnel stream to the Endpoint handler. The stream already holds one Endpoint-instance budget permit, retained until both stream halves drop.
2. Validate and consume the mandatory internal PROXY v2 header, then buffer the forwarded ClientHello. Header and ClientHello intake share a **5-second** completion deadline and have separate **16 KB** caps.
3. Extract the canonical Visitor TCP tuple from the header and the normalized SNI hostname from the ClientHello.
4. Under [assignment-only routing](managed.md#endpoint-input), use only the exact or single-label wildcard assignment valid at acceptance and after intake. Require an opted-in Service and a supported certificate source: a passthrough Service accepts `supplied` and proceeds to step 7; a Terminate-mode Service proceeds to step 8 for `supplied` only when its own `cert-file` and `key-file` cover the exact assignment or carry the identical wildcard SAN for a wildcard assignment, or for exact `acme` assignments when `[acme]` is configured (using that grant's authority-gated ACME serving and temporary `acme-tls/1` challenge resolvers, never substituting `cert-file`/`key-file`, local ACME, or another Service's certificate). Proceed to step 6 on failure.
5. With local routing permission at acceptance and after intake, try `service[].visitor-hostnames` in order of precedence, exact, one-label wildcard, then Catch-all (`["*"]`).
6. If no permitted route matches, reject the stream: record the `no_service` rejection, then write the Relay's fixed `unrecognized_name(112)` alert record (`15 03 03 00 02 02 70`) and finish the stream's write direction with FIN, best-effort within **1 second**. The Relay forwards both to the Visitor unchanged, so the Visitor sees exactly what an [unauthorized Public hostname](#unauthorized-public-hostname-alert) gets. The Endpoint sends no certificate and builds no TLS state. The Relay sees an ordinary placed Visitor: it counts the alert in `to_visitor` stream bytes, and its rejection counters do not change. Plain HTTP is unaffected: the [HTTP redirect listener](#http-redirect-listener) answers from the Authorization snapshot without asking the Endpoint, so a wildcard-admitted name with no Service gets whatever its Tunnel's `http-redirect` flag selects (`308` or `421`).
7. If the matched Service uses TLS passthrough (`visitor-tls = "passthrough"`, the default):
   a. Open a TCP connection to the `service[].backend` address with a **5-second** connect deadline.
   b. Forward the buffered ClientHello bytes with a **5-second** initial-write deadline, then continue streaming in both directions.
8. If the matched Service uses Terminate mode (`visitor-tls = "terminate"`):
   a. Complete the TLS handshake with the Visitor within **5 seconds** using the Service certificate from that block's `cert-file` and `key-file` when it has them (manual path), or otherwise from `[acme]` (ACME path, exact hostnames only). One Endpoint can mix both paths across Services. Certificate lookup follows the same order, so an exact Service's certificate wins over a wildcard Service's. If the ACME path serves that hostname and its certificate is not yet ready, the TLS handshake fails immediately (fail closed); there is no fallback to passthrough. ACME `acme-tls/1` challenge handshakes use the same **5-second** bound.
   b. Open a TCP connection to the `service[].backend` address with a **5-second** connect deadline.
   c. Proxy decrypted data between the TLS stream and the plaintext backend connection.

The Endpoint-instance semaphore bounds idle Visitor credits and handler work together across every Tunnel connection. Rejecting an assigned stream drops it and resets its unfinished write direction, except the no-Service alert above, which ends with FIN while the stream keeps its permit. Successfully established proxies have no additional lifetime or idle deadline.

Notes:

- the ClientHello may span multiple reads on both TCP and Tunnel streams
- the parser must accumulate bytes until the TLS record is complete before attempting to extract SNI
- a passthrough Service's backend must terminate TLS itself; a Terminate-mode Service's backend receives plaintext TCP with no HTTP forwarding headers
- when `[acme]` is configured in `config.toml` (or `run --acme` supplies it), `acme-tls/1` challenge connections for the **Public hostnames** of Terminate-mode Services without their own files arrive through the Relay's normal Visitor routing path and are handled by the Endpoint's ACME resolver alongside regular TLS connections for those hostnames
- Endpoint ACME challenge success is logged as soon as the TLS handshake completes. Best-effort shutdown and drain have a separate **5-second** bound; a validator reset or teardown timeout does not change that success.

## Endpoint links

An **Endpoint link** is an encrypted QUIC connection from one Endpoint instance (the caller) to one exact Endpoint identity (the host) through one Relay instance. The Relay pairs a datagram context on each leg and forwards packets it cannot read. There is no stitching across Relays and no direct path.

### Setup on the Relay

1. The caller sends `open` with a request ID of its own, the exact target identity and the time it has left in milliseconds. It never sends an absolute clock. Request IDs are monotonic per connection and run up to `2^53 - 1`.
2. The Relay requires a joined caller connection and an explicit current grant: the caller's key in the `allow-peers` of the target's Tunnel. It then picks the least-active joined connection of that exact key with the `peer` role on the same Relay instance. Replicas of one key must be interchangeable. An unknown, denied and offline target all get the same `failed` with `unavailable`. Only an authorized caller can learn `busy` or `too_small`.
3. The Relay takes a link permit and a setup permit before allocating anything, sends `offer` with a fresh context and the caller's identity to the host, and waits for `accept` or `reject`. With a second eligible replica it keeps half its budget for one alternative when the first offer times out. A timed-out replica stays suspect until it carries fresh traffic.
4. On `accept` the Relay rechecks both connections, the grant and every limit, commits the paired contexts and their charges, and sends `opened` with the caller's context. Anything else sends `failed` with `unavailable`, `busy`, `too_small`, `timeout` or `cancelled`. An unknown reason from a newer peer reads as `unavailable`.
5. `cancel` may cross `opened`, and `close` is idempotent. Late answers are retired without leaking charges. Revoking a directed caller grant retires both legs of each affected committed link and fails affected link requests under the pool write lock before publishing the replacement snapshot (stopping new Flows and local datagram forwarding immediately), cancels affected pending link setups atomically with the snapshot swap, and awaits release of cancelled pending link reservations and offer work after releasing the pool lock before the commit returns. Authorized reverse directions, other callers on the same host, Visitors, distinct host Service `allow-peers` rules, and drains stay untouched, and serialized uninterruptible commits ensure an immediate identical regrant or a Control disconnect mid-apply cannot resurrect or skip old pending work. [Endpoint withdrawal](#placement-withdrawal) and [Relay drain](#stream-lifecycle) seal new placement and allow existing work to finish within a deadline. In Managed mode, the Relay emits `completed_change_seq` only after both affected public Visitor work and private Endpoint link cleanup finish locally, without waiting for peer acknowledgement; packets and application bytes already delivered to a Peer, Local backend, or Visitor before local closure cannot be recalled.

| Link work | Limit |
| --- | ---: |
| Link setups in flight on the Relay | `min(256, ceil(P/16), max(0, P-1))` for P pending stream-open permits, plus one shared pending stream-open permit each |
| Committed links per Relay | **16,384** |
| Links one caller connection holds | **64** |
| Contexts one host connection holds | **1,024** |
| Link handshakes one Endpoint instance runs at once | **256** |
| Flows per link | **256** |
| UDP conversations per Forward | **64** |

### Inside the link

Every link of one Endpoint instance shares one Quinn endpoint, with one virtual peer per link. The link runs QUIC with TLS 1.3, X25519MLKEM768 only, no SNI and no 0-RTT. Both ends present their Endpoint identity certificate. The caller accepts only the key it resolved and the host only the caller the Relay announced. A mismatch is terminal before any flow or backend contact, and the caller never retries it elsewhere. Inside, the caller sends one WebTransport CONNECT to `/v1/link` and needs a `200`. The link uses Cubic, a 5-second keepalive and a 20-second transport idle timeout, and closes after **60 seconds** with no application traffic.

### Size checks

A link must carry an intact 1,200-byte UDP message in each direction, even when it only carries TCP. That needs an inner QUIC packet of **1,247 bytes**: 1,200 bytes of message, 8 bytes of flow ID, 1 inner session byte and 38 bytes of measured inner QUIC overhead. The outer context adds up to 4 more. Every inner packet that could carry a full-size datagram crosses padded to exactly 1,247 bytes, so a proof at that size holds for every flow.

- Inner datagram prefix `0` is reserved for size checks. Each end sends a padded, encrypted challenge with a nonce and gets a small response with that nonce. A smaller packet, such as a keepalive, proves nothing, and a response is never answered.
- A link takes flows only once its own challenge came back and the other end said it is ready. Before then a known inadequate path gets `too_small` and anything else ends at the setup deadline.
- On an active link each end checks again 80–95% of 5 seconds after its last proof, so checks spread out. A challenge left unanswered for 1 second, a local send limit below 1,247 bytes or a Relay `too_small` notice starts one **5-second** recovery deadline. New flows stop at once. A recovering end tells the other, which proves its own direction again too. Duplicate signals never extend the deadline. Without fresh proof both ways by then, the link is retired and its flows fail. Detection takes at most 6 seconds after a silent shrink, so a link recovers or retires within 11 seconds.
- Each end numbers its challenges and recoveries, ignores stale ones and keeps one outstanding challenge per direction. When the other end answers that it is not ready yet, an end asks again at once up to twice in a row, so a new link is ready after round trips rather than waits, and then at least 100 ms apart.
- The Relay sends `too_small` for a context at most once a second when a packet does not fit the other leg.

On a minimum 1,280-byte IPv6 path the outer Tunnel carries about 1,232 bytes of UDP payload, which cannot hold even a padded inner Initial. Links, including SSH-only ones, fail there with `too_small` or a timeout, while Visitor TCP on the same Tunnel connection keeps working.

### Flows

Only the caller opens flows. Each flow is one bidirectional WebTransport stream that starts with one transport byte (`0` TCP, `1` UDP), one length byte and the Service name. The caller may send data right after the header. The host checks the Service name, its transport and its `allow-peers` before contacting a backend, and answers an unknown Service, a denied caller and a missing transport with the same stream reset, code `1`.

- **TCP** carries raw bytes with independent FINs in each direction.
- **UDP** uses the stream for the conversation's lifetime. Each message is a link datagram prefixed with the stream's full 8-byte ID. A conversation is one source address and port on one Forward, with its own flow and its own backend socket. The first message goes out once, 5 ms after the header, without waiting for an acknowledgement. QUIC sends datagrams ahead of stream data, so without that pause the message would nearly always overtake its header. It still can on the way, in which case the host drops it. Further messages from that source drop until the flow is ready. Early, unknown, late and oversized packets are counted and dropped, never buffered or replayed. Conversations end after 60 seconds idle.

Loss of the Tunnel connection, its control stream or the link ends every flow on it: TCP resets, UDP conversations end and mappings are released. Nothing replays. A new flow may set up a new link to the same key, through any joined Relay, within its own setup budget.

### Choosing a Relay

`runewarp run` reuses a ready link to the same key on a joined, unsealed connection first, and coalesces concurrent setups to one key. A new link snapshots the joined connections once in assignment order (Control's order in Managed mode, configuration order in Static mode, primary before any replacement) and tries each Relay instance at most once. It skips Retiring addresses and connections that lost eligibility. One absolute **5-second** budget starts at local demand and covers every attempt. When another Relay remains, an attempt gets at most half the time left. `unavailable`, `busy`, `too_small`, `timeout` and a lost connection move on to the next Relay. A key mismatch, a Service refusal or a flow already sent never retries.

`runewarp connect` dials instead of reusing a daemon's connections. It resolves the target once, then tries the assigned Relay addresses in order, one at a time: dial, join as a caller only, set up the link. A retryable failure closes that attempt before the next address. Each side of a new connection finds its own path size, so a `too_small` from the Relay is asked again every 100 ms until the attempt ends. The 5-second budget starts before the first dial and covers every dial, join and setup, under the same half rule. It never shuffles, overlaps attempts or starts a replacement. An address that leaves the assignment is skipped or abandoned, and a changed pin ends the call. Once a link is ready, its one Tunnel connection carries the single flow and closes on exit. An empty or exhausted list exits nonzero.

## Stream lifecycle

Every Visitor stream begins its Relay-to-Endpoint bytes with a regenerated PROXY protocol v2 header containing the canonical Visitor TCP source and original destination. The Endpoint validates and consumes it before parsing the Visitor ClientHello; original TLS bytes follow immediately. Invalid metadata rejects only that stream.

One internal Tunnel-framing module owns this ordering for Relay encoding and Endpoint decoding. **Backend PROXY v2 emission** is separate and independently controlled per Service.

Tunnel connections support only ALPN `h3`. There is no fallback or dual protocol. Both peers require the `runewarp-tunnel.1` subprotocol and the join on `/v1/tunnel`, so operators must upgrade Endpoints and Relays together ([upgrade guide](upgrading-v0.3-to-v0.4.md)). A new Endpoint fails establishment against an older Relay, which selects no subprotocol, before it opens the control stream. An older Endpoint offers none and gets `400` from a new Relay. Old `runewarp/1` binaries are incompatible in both directions.

Runewarp uses symmetric close behavior:

- a TCP FIN maps to WebTransport stream FIN in the same direction
- a WebTransport stream FIN maps to TCP half-close in the same direction
- errors, aborts, or dropping an unfinished write half reset the stream; connection loss terminates all its streams
- proxy writes flush before waiting for the peer and finish their write direction after copying to EOF
- each TCP/Tunnel proxy direction owns its halves. Under TLS passthrough, on the Relay and the Endpoint alike:
  - a direction that copies to EOF finishes its write direction, and the other direction keeps running
  - a direction whose destination stops accepting bytes (STOP_SENDING or a failed TCP write) also ends alone, like a half-close, so a response already in flight still reaches its peer
  - a direction whose source fails (a stream reset, a TCP error or connection loss) cancels the other at once: its unfinished Tunnel write half resets and its TCP socket closes, even while that peer stays open and idle. This releases the Relay's Visitor lease and active routed-stream permit, or the Endpoint's Visitor credit permit, without waiting for the other peer
  - losing the Tunnel connection ends the proxy the same way, even when the only direction left is waiting on an idle TCP peer after the Tunnel's FIN
  - the proxy returns an error when either direction failed
- in Terminate mode, an error in either direction ends both, and losing the Tunnel connection ends the proxy even when the Local backend stays open and idle after the Visitor half-closes
- a Visitor remains in flight until both TCP directions finish; receiving the backend response or its TLS close notification does not close the Visitor's TCP write direction, which can keep graceful shutdown or Managed drain waiting until the deadline
- no peer depends on a received STOP_SENDING or RESET_STREAM code; any stop or reset ends that direction or stream

When a QUIC connection drops, all streams on that connection are lost. They are not migrated elsewhere.

For orderly local shutdown that the runtime controls:

- when `readiness-listeners` is configured in `relay.toml`, Relay readiness is a set of probe-only TCP listeners sharing one readiness state whose accept success means the Relay is eligible for new ingress admission
- the Relay drops readiness immediately when orderly shutdown begins
- the Relay stops accepting new Visitor TCP traffic, new **Tunnel connections**, and new streams on already-open **Tunnel connections** before it closes active **Tunnel connections**
- **Graceful Relay shutdown** seals every Tunnel connection against new Visitor streams and new Endpoint links. Existing Visitors and links have one `graceful-shutdown-duration` window to finish. The Endpoint keeps its idle credit because a committed Visitor can still arrive. Until the Endpoint learns of the drain, it can open more flows on an existing link. The Relay cannot inspect those flows. Authorization revocations still take effect immediately
- once Visitor work, link reservations and committed link legs on a connection have ended, the Relay sends `drain` on its control stream. The Endpoint releases its idle permits, stops replenishing and re-advertising, waits for its Visitor leases, including streams queued for application acceptance and unread final bytes, then closes the session with code `0`. The Relay closes when it sees that close; idle Visitor credit does not prolong drain
- when that graceful deadline expires, the Relay force-closes remaining active **Tunnel connections**
- a **Managed drain** runs the same graceful steps when Control requests it with `drain: true`, then keeps the process running and reporting. To an Endpoint, a drained Relay looks exactly like one in graceful shutdown: `drain`, then close. Nothing Managed-specific is added to the Tunnel wire (see [`managed.md`](managed.md#managed-drain))
- **Fast shutdown** and graceful-to-fast escalation close immediately with session code `0`
- the Endpoint instance stops new dial and retry work before it withdraws or closes active **Tunnel connections**
- **Graceful Endpoint shutdown** stops offering Visitor credit and withdraws every live Tunnel connection concurrently under one Endpoint-instance-wide `graceful-shutdown-duration` deadline (from `config.toml`), which defaults to `60s` and starts with shutdown; see [placement withdrawal](#placement-withdrawal). Each connection closes after its confirmation; the rest close at the deadline as unconfirmed. `0s` makes graceful Endpoint shutdown behave as fast
- **Fast Endpoint shutdown** skips withdrawal and closes every connection at once. Graceful-to-fast escalation cancels outstanding withdrawals, keeps confirmations already received and reports the rest unconfirmed. `SIGTERM` and the first `Ctrl-C` start graceful Endpoint shutdown; `SIGQUIT` on Unix starts fast shutdown, and after a first `Ctrl-C`, a second `Ctrl-C` or `SIGQUIT` escalates to fast
- both orderly shutdown modes still send the normal QUIC connection close and then wait the short fixed runtime-owned **QUIC close flush duration** before exit

### Relay restart

An orderly shutdown closes every Tunnel connection. A Relay that is killed or loses power says nothing, and its Endpoints keep their side open. Once the Relay runs again at the same Tunnel listener address, it answers the Endpoint's next packet on the old connection, at the latest a keepalive or its retransmission, with a QUIC stateless reset. The Endpoint then drops the connection and [reconnects](#retry-behavior).

This needs the [transport keys](security.md#relay-transport-keys) that the Relay instance keeps across restarts. While the Relay stays down, comes back with other keys or at another address, or is replaced by another instance, the Endpoint notices the loss only at its 60-second idle timeout.

## Retry behavior

Endpoint instance reconnect behavior is:

1. after any failed or closed **Tunnel connection**, pick the next runtime-owned retry window from this exact sequence: `1, 2, 3, 5, 8, 12, 18, 27, 41, 60`
2. apply full jitter over `0..window` for that retry and sleep for the chosen delay
3. keep using the same sequence, capped at `60` seconds, until a **Tunnel connection** joins
4. reset back to the first `1` second window after every successful [join](#joining) on a new connection

This reconnect policy is fixed. There is no reconnect tuning knob in the config or the CLI-only startup path.

Unauthorized **Endpoint identity** failures are classified from the TLS access-denied alert and use the same reconnect policy as every other reconnect failure. There is no dedicated immediate-retry exception for that case.

Failure and reconnect logs report the chosen next retry delay as `next-retry-delay=<Ns>`. The runtime rounds that displayed value up to whole seconds and never shows `0s`, even when jitter selects a sub-second delay.

When the remote **Relay** exits gracefully, the **Endpoint instance** still treats the closed **Tunnel connection** as an ordinary disconnect and keeps the same reconnect model above. There is no shutdown-specific reconnect branch.

The **Tunnel pool** on one **Relay instance** contains the joined connections hosting for that **Tunnel**. Caller-only connections stay outside the pool. Each new Visitor stream is placed onto the eligible pool member with the fewest active proxied streams; withdrawn and sealed members are skipped but stay registered until they close, with round-robin tie-breaking when load is equal. If the chosen member dies before the proxied stream is established, the Visitor connection fails immediately; the Relay does not retry placement onto a different pool member.

## Managed-session Control protocol

In **Managed mode**, each **Relay instance** or **Endpoint instance** opens one mutually authenticated HTTP/2 **Managed session** to the configured **Control address**: one role-specific SSE downlink (`GET /v1/relay/events` or `GET /v1/endpoint/events`) plus full **Managed state documents** (`PUT /v1/relay/state` or `PUT /v1/endpoint/state`) on the same connection, sent after each successfully handled snapshot and when a reported fact changes, at most once per second. The downlink requires one canonical UUIDv7 `runewarp-session-id` response header, echoed on every state PUT for that downlink. Invalid or missing IDs fail the connection before snapshot acceptance. The events request and its success response each carry exactly one `runewarp-contract: 2` header. On `GET /v1/endpoint/events`, Core also sends exactly one `runewarp-endpoint-role` header (`hosting` for `runewarp run`, `caller` for `runewarp connect`) so hosting and caller sessions open independently; an occupied hosting slot `409` retries with bounded backoff up to 5 consecutive attempts before exiting cleanly without displacing the incumbent. An absent, repeated or different contract marker on either side fails the session before admission or any apply, and state PUTs are checked against that admitted downlink. The downlink follows the [SSE profile](sse.md).

The 60-second first-snapshot/silence windows and Tunnel reconnect backoff apply as documented in [`managed.md`](managed.md). Quiet SSE downlinks use Control-owned comment keepalives; live hosting Endpoint sessions refresh their state document every 30 seconds by default, while Relay and caller sessions send no periodic refresh. That document is the canonical Core contract for endpoints, SSE framing, input schemas, revision semantics, Managed state documents, Managed drain, Relay authorization, Endpoint assignment/Retiring, failure taxonomy, wire examples, and Control interoperability.

## Runtime invariants

- each **Endpoint instance** has one or more **Tunnel connections** once dialing has succeeded
- in Static mode, `runewarp run` emits one **Endpoint readiness** signal when the first connection to a configured **Relay address** joins; Managed mode uses **Endpoint assignment convergence** instead (see [`managed.md`](managed.md))
- failure, retry, and recovery stay isolated per effective **Relay address**
- Visitor placement requires a joined, unsealed pool member with the Visitor role. The Relay chooses the least active eligible member, breaking ties round-robin
- private link placement requires an eligible peer host for the exact destination key and a caller grant on its Tunnel. Another identity in the same pool cannot stand in for that key
- once placed, a proxied stream stays bound to its chosen **Tunnel connection**; there is no live stream migration
- the runtime does not validate cross-side hostname coverage under **Hostname mirroring**
- there is no pre-flight **Local backend** health check
- multiple Endpoint instances across different Tunnels are supported
- one Tunnel connection carries Visitor streams, hosted links and the links its own Endpoint calls, as its join allows
- a link joins two connections on one Relay instance and carries one caller's flows to one exact key; flows never move between links or Relays
- a persistent Forward resolves only a literal `rw1` key or a local `[peers]` pin and never consults Control's peer directory, across reloads and restarts ([ADR 0023](adr/0023-persistent-forwards-require-local-pins.md), [configuration](configuration.md#endpoint-reload))
- orderly runtime shutdown offers a bounded graceful-drain opportunity but does not guarantee stream completion or migration
