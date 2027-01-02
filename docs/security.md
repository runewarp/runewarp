# Security

In the default passthrough mode, Runewarp does not terminate customer TLS on the public Relay. The Relay inspects the initial ClientHello metadata needed to route traffic but cannot read application plaintext. When a Service opts into Terminate mode, the Endpoint terminates TLS and the Local backend receives plaintext.

## Secure deployment checklist

- choose system trust or an explicit `ca-file` bundle deliberately for every Relay and Control connection
- protect Endpoint and Relay identity keys, Relay transport keys, Relay and Service TLS private keys, and explicit ACME state directories
- expose only the intended Visitor TCP, Tunnel UDP, readiness, metrics, HTTP redirect, and Control listeners; every configured listener address opens a listener
- bind `metrics-listeners` to loopback or a private network; the [metrics](metrics.md) listener has no authentication or TLS, though its series carry no hostnames, addresses, identities or Tunnel IDs
- leave root `otlp-traces-endpoint` unset unless spans should leave the process; [traces](traces.md) carry no hostnames, addresses, identities or Tunnel IDs, and an `https` endpoint uses system trust
- account for the Relay's visibility into SNI, Visitor source addresses, timing, and byte counts
- probe `readiness-listeners` rather than Visitor TLS when readiness is configured
- grant each caller twice and no wider than it needs: its key in the Relay Tunnel's `allow-peers`, and its name or key in each Service's `allow-peers`; `["*"]` on a Service admits every caller the Relay admits
- keep Forward listeners on loopback; anyone who reaches one acts with this Endpoint's rights
- use `visitor-tls = "terminate"` (Terminate mode) only when Endpoint-side TLS termination and plaintext delivery to the Local backend are intended

## What the Relay can and cannot see

| Visible to the Relay | Not visible to the Relay |
| --- | --- |
| Initial ClientHello bytes and metadata, including **Public hostname** from SNI and offered ALPN | HTTP headers and bodies inside TLS |
| With `http-redirect-listeners`, the plaintext HTTP request head a Visitor sends before being redirected | Any request body; the redirect listener never reads one |
| For Endpoint links, both Endpoints' identities, and the timing, sizes and number of packets | The peer name, Service name, transport, backend and every byte of a private flow |
| Canonical Visitor source and original destination IP addresses and ports | Application plaintext |
| Connection timing and byte counts | Local backend TLS private keys |
| Authenticated **Endpoint identity** | Decrypted customer traffic |

## Security boundaries

| Boundary | What it protects |
| --- | --- |
| Relay-side **Public hostname** authorization | Prevents traffic for unauthorized hostnames from entering a Tunnel just because some Endpoint is connected |
| Per-Tunnel **Visitor networks** | Limits which canonical Visitor source IP ranges may reach a Tunnel's Public hostnames on both Visitor TLS and HTTP redirect listeners; layer 4 network scoping only, not Visitor authentication or DoS protection |
| Relay certificate validation | Confirms the Endpoint is connected to the intended **Relay hostname** |
| **Exclusive CA trust** | Limits trust for the Tunnel connection to the configured CA bundle |
| **Control trust** | Limits trust for the Control endpoint to system roots or an exclusive CA bundle |
| Pinned **Endpoint identity** | Confirms the Endpoint public key authorized for the selected Tunnel |
| **Caller grant** (`tunnel[].allow-peers`) | Decides which exact caller keys may open Endpoint links to a Tunnel's hosts |
| Service `allow-peers` | Decides, at the host and per flow, which callers reach that Service. Set only in local config, so a compromised Relay or Control cannot grant itself a Service |
| Endpoint link TLS | Pins both exact keys end to end, so the Relay that forwards a link can neither read nor impersonate either end |
| Backend TLS termination (passthrough) | Keeps customer TLS termination off the public edge in the default mode |
| **Service certificate** (terminate) | Certificate presented to Visitors when the Endpoint terminates TLS, from `[acme]` or per-Service `cert-file`/`key-file` |

**Public hostname authorization** and **Visitor networks** are routing and network-scoping boundaries, not Visitor authentication or application access control. The Local backend or application remains responsible for authenticating Visitors and authorizing their actions.

## Diagnostics visibility

Runtime diagnostics follow the same boundary.

**May be logged**

- normalized **Public hostname**
- routing outcome, connection timing, and transport errors
- Relay runtime generation and process-local connection IDs for log correlation, never authentication; the UUIDv7 generation reveals its mint time
- effective Endpoint `relay-address` values plus resolved socket addresses on connection-attempt lines
- rejected or authenticated **Endpoint identity** values (`endpoint-identity`) on tunnel-auth warnings
- Endpoint `backend-address` values in routing diagnostics
- graceful-shutdown lifecycle lines
- Managed-session role and reconnect outcome
- `relay acme challenge handled` with `relay-hostname=...` for `acme-tls/1` traffic on the **Relay hostname**
- distinct Endpoint ACME challenge-handling lines for terminating **Public hostnames**
- `relay acme failed` and `endpoint acme failed` lines with the failure cause: state-directory and file errors, challenge-route errors, and ACME errors including the CA's problem response, never key or account material

**Must not be logged**

- peer names and keys, peer Service names, and the local addresses of peer Services and Forwards; startup logs how many of each there are, warnings give a Forward's position in the config, and every later line counts or gives a reason. Only an error that stops startup quotes the setting at fault, such as an address already in use
- local source addresses of Forward connections and UDP conversations, and anything a flow carries
- buffered ClientHello bytes
- HTTP headers or bodies
- decrypted application plaintext
- Control snapshot input and opaque revision values
- remote socket addresses for Relay tunnel lifecycle or forwarded-route events

### Panic reports

A panic message may carry peer-derived data, such as a hostname or address, and Rust's default panic hook prints it to stderr. The `runewarp` binary replaces that hook at startup, before it builds the Tokio runtime. Its report keeps the thread name and the source location, and never the message. `RUST_BACKTRACE` controls the stack backtrace as it does for the default hook (`1` or any other value for short, `full` for full, unset or `0` for none, with the same hints), though a short backtrace still lists the runtime frames that the default hook trims. `RUST_LIB_BACKTRACE` has no effect on it:

```text
thread 'tokio-runtime-worker' panicked at src/relay.rs:123:45; message omitted
```

The hook is process-wide, so only the binary installs it. The library installs none and leaves the embedding process's hook in place: an embedder that needs the same guarantee installs its own. Installing it inside the runtime would cover embedders too, but a library would then silently replace its host's hook. Panics are bugs, and the location plus backtrace is enough to find one without the message.

## Public traffic invariants

- customer TLS is never terminated on the **Relay**
- the Relay reads only enough of the ClientHello to route
- the Relay bounds initial ClientHello intake by time, size, global capacity, and canonical source IP; strict PROXY v2 metadata is trusted only from configured peer CIDRs
- the Relay routes only **Public hostnames** explicitly authorized on the matched **Tunnel**, exactly or by a **Wildcard Public hostname**; a wildcard grants every matching label, including names with no DNS record, so operators scope wildcards to subtrees they control
- the **Relay hostname** never routes to a Tunnel, even when a wildcard covers it
- Visitor traffic forwarded through a Tunnel must be TLS. Private TCP and UDP use [Endpoint links](protocol.md#endpoint-links) with their own end-to-end encryption
- the opt-in HTTP redirect listener answers plaintext HTTP locally with an empty redirect, `421`, `400` or `503` and forwards nothing; it never reads a request body, never logs request headers, paths or queries, and never counts as a Visitor ([protocol](protocol.md#http-redirect-listener))
- unknown, revoked, source-refused, and opted-out hostnames receive byte-identical `421` responses on the redirect listener, with no customer metadata, so a Tunnel with `http-redirect` off or a source outside `visitor-networks` is indistinguishable on the wire from one that does not exist (response timing is not covered); authorized hostnames whose Tunnel redirects do so even when their Endpoint is offline, so the redirect listener reveals which of those are authorized to allowed sources
- the Visitor listener drops non-TLS traffic and TLS without SNI
- a Visitor naming an unauthorized **Public hostname**, or whose canonical source IP is outside the winning Tunnel's **Visitor networks**, receives only a fixed plaintext TLS `unrecognized_name(112)` alert, with no certificate, TLS termination or Tunnel stream, whether or not an Endpoint is connected; the write is bounded by the Visitor's pre-routing admission slots, a deadline of at most one second, and shutdown, and the Relay never drains bytes the Visitor sends after its ClientHello
- **Visitor networks** checks the canonical Visitor source IP after SNI parsing, so refused Visitors still use pre-routing intake slots until SNI is parsed; it is not DoS protection. Behind a load balancer without `visitor-tcp-proxy-protocol = "v2"`, the Relay sees the balancer's IP rather than the Visitor's, so a list can unintentionally allow everyone or refuse everyone. Restricted hostnames have no `acme-tls/1` exemption, so Endpoint ACME fails closed when the CA's validation source is outside the list; use certificate files issued outside Runewarp (for example via DNS-01) for restricted Terminate-mode hostnames
- a hostname a Tunnel admits but no Endpoint **Service** matches receives the same best-effort alert, written by the Endpoint into the Tunnel stream within one second and forwarded unchanged, so in a ClientHello-only exchange it gets the same bytes and EOF as an unauthorized hostname (response timing, and how each side handles bytes sent after the ClientHello, are not covered); the Relay still terminates no customer TLS and the Endpoint sends no certificate
- unauthorized and authorized-but-offline hostnames are distinguishable on the wire: the first gets the alert and the second a silent close; neither discloses a certificate or customer identity
- for Visitor traffic, **Local backends** must terminate TLS behind a passthrough Service (the default)
- the **Endpoint** terminates TLS for a Service with `visitor-tls = "terminate"` (Terminate mode); the Local backend receives plaintext

## Private traffic invariants

- two independent checks authorize every flow: the Relay's caller grant for the host's Tunnel, and the host Service's `allow-peers`; neither implies the other, and a link one way grants nothing the other way
- a link reaches one exact key. The caller ends the call if any other key answers, and never retries a mismatch on another Relay
- peer names are local shorthand. Persistent TCP and UDP Forwards resolve only exact `rw1` keys and local `[peers]` pins, never Control's directory, across reloads and restarts. Compare the remote Endpoint's fingerprint (`runewarp identity show`) out of band and pin it manually in `[peers]`
- Control's peer directory applies only to one-shot `runewarp connect` calls, where local `[peers]` pins still take precedence. An unpinned Managed `runewarp connect` trusts Control for the key behind the name; pin the key locally or pass a literal `rw1` key when that matters
- removing a local `[peers]` pin stops the Forwards using it immediately and retires their links, even when Control's directory carries the same key. Neither a directory update nor a process restart selects a replacement; only an explicit local rebind does ([ADR 0023](adr/0023-persistent-forwards-require-local-pins.md))
- restricted inbound `[[service]]` `allow-peers` accepts only exact `rw1` keys and local `[peers]` pins, never Control's directory. Explicit `allow-peers = ["*"]` delegates caller admission for that Service to the Relay (and Control in Managed mode), admitting present and future Relay-authorized callers without a host reload; omission disables peer ingress and `[]` denies all
- the Relay answers an unknown, denied and offline destination the same way, and a host answers an unknown Service, a denied caller and a missing transport the same way
- dropping a grant or a caller, or removing a Service, ends the affected links or flows at once
- a Service shared by Visitors and peers cannot use `visitor-tcp-proxy-protocol`, because a peer flow has no address metadata and its bytes would otherwise be read as a forged header
- link keys use the same TLS 1.3 and X25519MLKEM768-only policy as Tunnel connections, with no 0-RTT
- the number of links, setups, flows and UDP conversations is [bounded](protocol.md#setup-on-the-relay) per connection and per process. A caller with a grant can still use a host's share of those limits, so grants are for peers you trust not to
- the Relay can drop, delay or replay link packets, or refuse a link. QUIC rejects a changed or replayed packet, and a link that stops carrying full-size packets is retired

## Tunnel HTTP/3 boundary

Tunnel connections require ALPN `h3`, Relay certificate validation, and pinned Endpoint-identity mTLS. Application 0-RTT is disabled in both certificate and resolver configurations. The Relay holds its handshake admission permit through the [join](protocol.md#joining), under one 60-second deadline after the QUIC handshake. Session resumption cannot bypass this exchange. Only a connection whose `joined` acknowledgement grants the Visitor role can offer Visitor credit. Idle credit and active streams share the bounded Endpoint-instance budget.

Both peers bound CONNECT request and response header sections at **16 KiB**, and `web-transport-quinn` bounds other buffered HTTP/3 frames, such as SETTINGS, at 64 KiB. The Relay creates no session for an oversized CONNECT, and the Endpoint fails establishment on an oversized response without offering credit.

Each authenticated Tunnel connection carries one WebTransport session, the Endpoint's CONNECT on stream 0. The Relay compares the CONNECT host with its Relay hostname and the path with `/v1/tunnel`, ignoring the port; any other target gets a bodyless `404` and the connection closes without a session. A session does not replace mTLS or Public-hostname authorization. Session termination closes the whole connection; there is no in-place reopen.

The Relay admits only two Endpoint-initiated bidirectional streams, CONNECT and the control stream, so an Endpoint cannot open streams that compete with Visitor credit or signaling. A first Endpoint stream of any other kind closes the connection. The Endpoint delivers only Relay-opened streams in its own session with kind `0x01`: a wrong or truncated WebTransport header is stopped and finished, another kind is reset, and neither spawns Visitor work. A stalled header or kind holds only QUIC stream credit the Endpoint already offered, and never blocks other streams or drain. WebTransport datagrams carry only the packets of [Endpoint links](protocol.md#endpoint-links), which the Relay drops unless their context belongs to a committed link.

Every idle Visitor credit and active stream holds one of the configured aggregate Endpoint-instance permits, 16,384 by default before Unix fd sizing. Connections reserve at most 256 idle credits each, so quiet connections can reduce the capacity available to others. Sealed placement on the Relay leaves reserved capacity for committed Visitors arriving on independently ordered streams. On `drain`, the Endpoint cancels pending acquisition, stops refill and lowers the target before returning idle permits to the shared budget, without ending active or application-queued leases. Successful Relay proxies already observed Endpoint FIN before `drain`, proving those Endpoint streams own leases. Aborted streams gain no delivery guarantee; immediate session termination and the no-wait guard remain in force. The Relay starts with zero bidirectional credit at handshake; reservation starts only after the first valid snapshot. The configured target equals active plus idle permits after each serialized `held → 0 → held` update. The temporary lower target forces Quinn to advertise already-backed increments despite batching; no configured target exceeds held permits. These calls are not atomic to Quinn's driver, and lowering does not revoke credit. FIN/ACK/EOF may free transport state before handler Drop, so an arrival without idle credit tries the budget once and resets/stops immediately on failure, before any handler work. This rejection can occur at budget exhaustion during production completion scheduling; transport credit does not promise a newly free handler. Saturation uses the existing ten-second log rate limit. The final application-half Drop lowers the target before releasing its transport handles, while the actual permit remains retained until both transport halves drop. [ADR 0007](adr/0007-webtransport-visitor-streams.md) records the pinned API assumptions and residual over-issue case.

After each permit release, the Endpoint repeats the same `held → 0 → held` update at once (unless a repeat ran within 100 ms) and then every 100 ms for 60 seconds, so a single completion at saturation admits the next Visitor. Repeats never target more than held permits, run at most ten times per second per connection, never run on a connection without a release in the last 60 seconds, and stop on withdrawal, `drain` and close. They can send credit for a finished transport whose handler still holds its permit, which the unchanged no-wait guard rejects. A transport free after the window's last repeat can still strand one replacement credit until the next release; see [Saturation recovery](protocol.md#saturation-recovery).

Both peers set a **64 MiB connection receive window** and a **1,250,000-byte stream receive window**. These bound unread QUIC transport data across streams and per stream. A control-stream line is at most 4 KiB, and the reader buffers at most one line. QUIC allows eight concurrent unidirectional streams for HTTP/3 control and QPACK. Authenticated peer input still requires validation.

The connection receive window is shared across streams, which creates an availability trade-off. A Visitor that stops reading responses or a Local backend that stops reading requests can propagate backpressure through the TCP/Tunnel proxy, leaving QUIC stream data unread. Enough unread data across streams can exhaust connection receive credit and delay unrelated Visitors and signaling on the same Tunnel connection in that direction. Established proxies have no idle timeout, so stalled streams can retain credit while the connection remains live. WebTransport session capsules and the control stream share that window. The [capacity benchmark](research/visitor-capacity-benchmark.md) records slow-reader observations and the retained-window rationale; the finite windows do not provide per-stream signaling fairness.

Tunnel control-stream snapshots contain only the opaque Relay runtime generation and an optional replacement hint. A generation is a UUIDv7, so it tells every authenticated Endpoint, and Control through Relay acknowledgments, when that Relay runtime started. It carries no other host or secret information and is never used as a credential. A hint is another opaque generation, never an address, credential, or configuration, so a Relay cannot use it to send an Endpoint elsewhere. A candidate connection it starts uses the same Relay address, Relay-hostname trust, Endpoint identity certificate and pinned-identity mTLS as every attempt, counts against the same Relay admission limits and shares the Endpoint-instance Visitor budget. Revocation closes a candidate like any other connection. Static Relays send no hints; in Managed mode only Control sets them. Configuration remains on the separate Managed session. Invalid stream framing affects that stream; an incompatible control line closes the Tunnel connection with session code 1. Runewarp never acts on received STOP_SENDING, RESET_STREAM or session close codes, including transports that deliver a zero cancellation code. Graceful Relay shutdown sends `drain` on the control stream after its local Visitor work ends and waits for Endpoint Visitor leases to release before the Endpoint's session close. This prevents an enqueued final FIN from being mistaken for Endpoint consumption. Both phases remain under the original graceful deadline. Authorization revocation still closes affected connections or resets affected Visitors immediately, including during graceful shutdown and Endpoint placement withdrawal. `withdraw` carries no fields, cannot restore placement once committed, and cannot extend a Relay shutdown deadline; a second one is a protocol error. The fixed five-second backstop, started when `drain` is queued, bounds an Endpoint that never closes or stops reading.

## Admission and overload protection

The Relay and Endpoint bound work at each public or authenticated trust boundary before it can consume unbounded runtime resources. All Relay bind addresses share these limits, authorization and Tunnel pools; adding a listener grants no extra admission capacity:

- per-source Visitor limits use the canonical source only after direct or trusted-PROXY tuple resolution
- Relay ACME `acme-tls/1` challenge handshakes have their own fixed budget of **16** concurrent challenges, each bounded by a **10-second** deadline over TLS accept and shutdown and cancelled when shutdown or drain starts; a challenge over budget closes at once, so challenge floods can neither hold Visitor intake capacity nor grow without bound
- the Relay accept loop serves Visitor and Tunnel listeners fairly, Quinn queues at most the handshake budget of connection attempts per Tunnel listener, and finished Visitor intake and handshake tasks are removed as new ones start, so sustained traffic cannot starve one listener or accumulate completed-task state
- a panicking Visitor intake or handshake task releases its admission slots and never stops the Relay; its `relay task panicked` log line omits the panic message (see [Panic reports](#panic-reports))
- HTTP redirect intake has its own bounded global and per-source pool, so plaintext floods cannot consume Visitor TLS admission
- on a shared Relay, a [per-Tunnel pending limit](protocol.md#relay-admission-and-overload) keeps one Tunnel waiting for Visitor credit from taking all pending capacity when at least two slots exist. It can refuse a burst that would otherwise succeed. It provides no per-Tunnel reservation or protection against multiple overloaded Tunnels, exhausted intake, active proxies or host resources
- saturation rejects the newest work and never evicts a healthy Tunnel connection
- authorization replacement commits routing and handshake admission together, cancels affected pending Visitor placements, active Visitor streams, in-flight HTTP redirects, and pending Endpoint link setups, retires both legs of affected committed Endpoint links to stop new Flows and local forwarding immediately, and awaits release of their local forwarding and pending setup resources before returning without disturbing unrelated names, other callers, authorized reverse directions, or drains
- existing healthy connections remain accounted for when managed pool continuity changes
- repetitive saturation and authentication warnings are rate-limited and exclude buffered ClientHello bytes and remote Tunnel socket addresses

[`protocol.md`](protocol.md#relay-admission-and-overload) is canonical for exact limits, deadlines, accounting lifetimes, and failure behavior.

## Tunnel authentication

The tunnel-connection trust model is:

1. the Relay presents a certificate for `hostname` (from `[acme]` or `cert-file`/`key-file`)
2. the Endpoint validates that certificate through system trust (default) or through root `ca-file` / `--ca-file` with an exclusive PEM trust bundle; exclusive mode never loads or combines system roots, and treats every certificate in the bundle as a trust anchor (including a self-signed certificate from `runewarp relay cert`)
3. the Endpoint presents an in-memory certificate derived from its `identity-key`
4. the Relay checks the key against `allow-hosts` and `allow-peers` across its Tunnels. Either grant allows authentication. Hosting requires a host grant and an acknowledged role. Calling requires a caller grant for the destination Tunnel and permission from the destination Service

The pinned value is the Endpoint public key, not the certificate lifetime or serial number. Handshake admission and Public-hostname routing consult one shared **Authorization snapshot**, so identity additions and removals can replace admission without rebinding the tunnel listener. Live Tunnel connections retain their authenticated Endpoint identity, and admitted Visitor streams retain their Public hostname and serving connection, so the runtime can dispatch targeted connection closes and stream resets without disturbing unrelated work.

Static fanout is limited to 1 to 256 distinct effective Relay addresses after CLI overrides, matching the Managed production ceiling and bounding assigned-address worker and endpoint fanout. Managed assignments may be empty. Static fanout does not change these trust boundaries. When an Endpoint dials multiple **Relay addresses**, each **Tunnel connection** still uses the same shared Endpoint identity, `ca-file` trust policy, and local Service-routing config.

## Control authentication (managed mode)

The Managed-session protocol, endpoints, and Control interoperability checklist are in [`managed.md`](managed.md). Managed mode introduces a separate trust boundary for Control:

1. the Relay authenticates to Control with its **Relay identity** key at `identity-key` in `relay.toml`
2. the Endpoint authenticates to Control with the same Endpoint identity key it uses for Tunnel mTLS, at `identity-key` in `config.toml`
3. each process validates Control through system trust (default) or its root `ca-file` / `--ca-file` exclusive trust bundle (on `runewarp run`, the same `ca-file` governs both Relays and Control)
4. each **Managed session** requires mutually authenticated TLS with mandatory HTTP/2 ALPN; Core does not follow Control redirects and does not fall back to HTTP/1.1
5. each peer reports its full **Managed state document** on that same authenticated connection after each successfully handled snapshot and when a reported fact changes, at most once per second. The Relay document carries the applied opaque **Revision**, its opaque **Relay runtime generation**, whether it is draining, the number of hosting members per **Tunnel ID**, the [count of TCP Visitors and committed link legs](managed.md#managed-state-documents), and optional `completed_change_seq` when Control supplied `change_seq`. The Endpoint document carries the revision and, per assigned **Relay address**, the Relay runtime generations of its joined connections and of those that can receive Visitors and links from peers. Hosting Endpoint sessions (`runewarp run`) also carry `services` (`seq` and the sorted names of Services with `managed-hostnames = true`, capped at 64 KiB encoded pre-activation without truncation) and refresh every 30 s by default while idle; `runewarp connect` caller sessions and Relay sessions omit `services` and send no periodic refresh. Documents carry no private-only Services, Local backends, file paths, keys, `allow-peers` policies, Endpoint identities, Public hostnames, Visitor addresses, or other per-Visitor data. A document does not represent **Relay readiness** or **Endpoint assignment convergence**. State reporting defers new PUT starts while an apply is in flight and renders payloads while idle so old revisions or completion sequences never pair with mid-apply router state, staying off the downlink reconciliation critical path (one request in flight, one pending) with 5-second request and response deadlines; success requires exact bodyless `204`
6. Managed-session SSE framing, snapshot bytes, and role-input cardinalities are hard-bounded (documented in [`managed.md`](managed.md)). The snapshot byte limit is checked before parsing, and input decodes straight into typed fields, skipping unknown fields without keeping them. Control is a trusted, mTLS-authenticated peer, so Core does not bound decoding further. Limit violations fail the session without partial apply and log only bounded metadata. Rejected input logs name the field and its position with a fixed reason, never the rejected value
7. Managed Relay authorization and managed Endpoint assignment apply through the role adapters documented in [`managed.md`](managed.md): one Authorization replacement or Address-controller intent replacement, selective revocation or Retiring without local close except to keep Maintaining and Retiring address workers within their 512-worker budget, Control-loss retention of last-applied state, and nonzero exit only for unrecoverable post-commit or worker-task failures

A Managed Endpoint requires an explicit [routing policy](managed.md#endpoint-input) before it uses local Visitor rules. Assignment-only routing admits only an assigned SNI with a current local opt-in and a usable certificate source. The backend supplies TLS for passthrough. An unavailable source, missing Service or empty publication never falls through to local rules. Withdrawal or local opt-out cancels affected public streams, including when Control is offline for a local change. Restoring consent alone cannot reactivate an old assignment.

**Withdrawal completion boundaries and limits.** In Managed mode, `completed_change_seq` binds withdrawal completion to the authenticated mTLS Relay identity (enrollment), the current `runewarp-session-id`, the bound `RelayRuntimeGeneration` (`runewarp-relay-generation` matching body `generation`), and the Control-assigned monotonic `change_seq`. Control must validate `(completed_change_seq, revision)` against snapshots published to that `(enrollment, generation)` and certify withdrawal `W` only when every published snapshot in `[W, C]` continuously omitted the withdrawn grant; it must never certify a withdrawal from `revision` equality alone, aggregate `tunnels`/`visitors` counts, a stale session ID, an overlapping or replaced generation, a change never published to that generation, or a later withdrawal separated by an intervening regrant. Completion proves only that this Relay instance stopped admitting and forwarding affected public Visitor work and private Endpoint link traffic locally and released those local resources; it does not wait for remote peer acknowledgement, does not add leases, per-connection history, or provider isolation machinery, and cannot recall bytes already delivered to a Visitor, Local backend, or Peer before local closure. During Control loss, a Managed Relay retains its last applied authorization in memory until it reconnects and receives a newer snapshot or stops, so withdrawals published while Control is unreachable take effect only after reconnect. Automated fixture tests in `tests/managed_session_apply.rs`, `src/relay/join/tests/peers/managed/revisions.rs`, and `tests/managed_relay_authorization.rs` verify this boundary against local in-process Relay, Endpoint, and stand-in Control servers; live verification against a deployed Control server is separate from those fixture runs.

**Relay identity** is not the **Relay certificate**. The Relay certificate identifies the Relay to Endpoints. Relay identity is a pinned public-key identity presented only to Control.

The successful Managed downlink must carry exactly one `runewarp-contract: 2` and exactly one canonical UUIDv7 `runewarp-session-id`. On `GET /v1/relay/events`, the Relay also sends exactly one canonical UUIDv7 `runewarp-relay-generation` identifying the running Relay process before Control allocates a session or sends grants, keeping the same value across reconnects within that process and minting a fresh one on restart. On `GET /v1/endpoint/events`, the Endpoint sends exactly one `runewarp-endpoint-role` header (`hosting` for `runewarp run`, `caller` for `runewarp connect`) so Control can keep one hosting slot separate from concurrent caller sessions under the same identity without displacing an incumbent host on `409`. Core validates the response headers before accepting snapshots and echoes the session ID on every state PUT for that downlink. Control validates the Relay generation and Endpoint role at stream open (rejecting missing, invalid, and conflicting bindings before session allocation) and compares the session incarnation before report mutation alongside the existing identity, role and source-connection checks. None of these headers replace mTLS or grant authority, and `runewarp-session-id` stays distinct from `runewarp-relay-generation`. UUIDv7 reveals its mint time, so both IDs are correlation metadata rather than secrets. Both runtime roles and Control require a coordinated compatible upgrade.

Trust material and the in-memory identity certificate are reloaded when establishing each new Managed-session connection, so Control CA updates and same-SPKI certificate regeneration take effect without a restart. Each Managed Relay and Managed Endpoint pins its startup SPKI identity fingerprint and refuses any key with a different fingerprint on reload or live reconnect with an actionable restart requirement, opening no new Managed stream or Tunnel dial under the changed identity and carrying no prior authorization onto another identity. Other post-start reload failures remain recoverable in-process through the existing reconnect policy.

## Management origin verification and sessions

`runewarp cloud login` verifies the management origin, completes OAuth device authorization (RFC 8414 and RFC 8628), and stores one protected per-origin bearer session:

1. The management origin defaults to `cloud.runewarp.com` (port 443) and can be overridden with `--cloud` or `RUNEWARP_CLOUD` (flag beats environment) in `host[:port]` form. Input is rejected before hostname normalization if it contains a scheme, userinfo, path, query, fragment, whitespace, multiple trailing dots, an empty host, port 0 or a non-numeric port, an IPv4 or IPv6 literal, or any host shape other than `cloud.<suffix>` where `<suffix>` has at least two valid DNS labels.
2. Core fetches `GET https://<cloud>/.well-known/oauth-authorization-server` over TLS 1.3 with X25519MLKEM768 only, refuses all HTTP redirects (3xx), and bounds response size (64 KiB) and request timeout.
3. Core checks every metadata field against the configured HTTPS origin and exact effective port before making any further request: `issuer` must equal the exact canonical origin (`https://<host>` for port 443, `https://<host>:<port>` otherwise), `device_authorization_endpoint` and `token_endpoint` must be `https://` URLs with the exact normalized host and effective port and no userinfo or fragment, and `runewarp_control` must parse as a valid Control address equal to `control.<suffix>` on the exact same effective port.
4. Core sends the RFC 8628 device authorization request (`POST` flat `application/x-www-form-urlencoded` with `client_id=runewarp-cli` and no client secret) to the verified `device_authorization_endpoint` over the same hybrid TLS client with redirects refused, checks that `verification_uri` and any `verification_uri_complete` match the exact HTTPS origin and port with no userinfo or fragment, and displays the verified URL and `user_code` for manual entry.
5. Core polls the verified `token_endpoint` (`POST` flat `application/x-www-form-urlencoded` with `grant_type=urn:ietf:params:oauth:grant-type:device_code`, `device_code`, and `client_id=runewarp-cli`) over the same hybrid TLS client with redirects refused, honoring the server's `interval` (default 5 s), adding 5 s on each `slow_down`, applying bounded backoff (capped at 30 s) on transient network timeouts and transport errors, enforcing the `expires_in` deadline, and stopping immediately without retry on `access_denied`, `expired_token`, `SIGINT`/`SIGTERM` cancellation, or other terminal OAuth, TLS, or HTTP errors. Core accepts an opaque `Bearer` `access_token` without requiring a `refresh_token`.
6. Both `device_code` and `access_token` are kept private: neither is printed to stdout or stderr, logged, passed in CLI arguments or browser URLs, or exposed in JSON decode errors; both are redacted in `Debug` output and best-effort overwritten with zeroes on drop alongside raw response and serialized session buffers.
7. `RUNEWARP_CLOUD` is reserved outside the Endpoint and Relay runtime config namespaces and skipped before UTF-8 decoding, so exporting it never affects Static mode or an independently configured Control (`--control` / `RUNEWARP_CONTROL`).

### Human and machine credential boundary

Human management sessions are stored separately from machine Endpoint identity keys (`$XDG_DATA_HOME/runewarp/identity.key`) and service configuration files (`$XDG_CONFIG_HOME/runewarp/config.toml`). `runewarp cloud login` stores one scoped opaque bearer session per OS user and normalized management origin under `$XDG_STATE_HOME/runewarp/management/` (`~/.local/state/runewarp/management/`), binding the normalized origin, issuer, paired Control address, opaque bearer token, and optional metadata (`scope`, `session_id`, `user_id`, `account_id`, `created_at`). Signing out or revoking management sessions never modifies or deletes Endpoint `identity.key` files, Relay keys, or service configuration files.

On Unix, the session store fails closed rather than warning:

- the store directory is created `0700` and lock, temporary, and session files are created `0600` regardless of process umask
- symlinks and non-regular files at the store directory, per-origin lock file, or per-origin session file are refused
- existing store directories or session files with any group or other permission bit set (`mode & 0o077 != 0`) are refused with an actionable `chmod` error; Runewarp never auto-chmods them or falls back to a looser store
- replacement is serialized under an exclusive per-origin advisory file lock and written atomically via a unique `0600` temporary file, `sync_all`, and `rename`
- any denial, expiry, cancellation, or error during replacement login leaves the previously stored session untouched

Authenticated management reads and revocations (`runewarp cloud status`, `runewarp cloud account show`, `runewarp cloud session list`, `runewarp cloud session revoke <ID>`, and `runewarp cloud logout [--all]`) use the same TLS 1.3 with X25519MLKEM768 client, refuse all HTTP redirects, bound response size and request timeouts, keep bearer tokens out of stdout, stderr, `--json` output, logs, errors, and CLI arguments, and sanitize untrusted display labels and JSON decode errors:

- `runewarp cloud session revoke <ID>` validates `<ID>` as a single safe ASCII path segment before sending `DELETE /v1/sessions/<ID>`
- structured recent-verification challenges on `session revoke` and `logout --all` (`recent_verification_required`, `fresh_verification_required`, or `step_up_required`) exit non-zero, never auto-retry, and direct the operator to run `runewarp cloud login` and explicitly retry the command; `logout --all` preserves the local session when refused for fresh verification
- `runewarp cloud logout` and `runewarp cloud logout --all` never hold the per-origin file lock across network I/O; after the remote request finishes, Runewarp acquires the origin lock, rereads the stored session, and deletes it only if its token still matches the session being logged out, so a newer session written by a concurrent `runewarp cloud login` survives
- when the management server is unreachable or returns a transport or 5xx error during logout, Runewarp still removes the matching local session under lock and reports uncertain remote revocation on stderr; `logout --all` exits non-zero because global revocation could not be confirmed remotely

Automated tests verify this boundary (origin verification, device authorization, token polling, protected storage, symlink and loose-permission refusal, prior-session preservation, concurrent replacement, account and session inspection, recent-verification challenges, offline logout uncertainty, and logout racing concurrent login) against local HTTPS test fixtures; live service verification against a deployed management server is separate from those fixture runs.

### Enrolled Endpoint management

`runewarp cloud endpoint {list,show,rename,retire}` manages enrolled Endpoints from any machine holding a verified management session (`SessionStore`) without reading or requiring the Endpoint's `identity.key`, `config.toml`, or `binding.json`:

1. Core sends authenticated requests over the same TLS 1.3 with X25519MLKEM768 client (refusing HTTP redirects and bounding response size and timeouts) to `/v1/endpoints` (`GET` list), `/v1/endpoints/<ID>` (`GET` show, `PATCH` rename with `{"name", "expected_version"}`), and `/v1/endpoints/<ID>/retire` (`POST` retire with `{"expected_version", "expected_name", "expected_endpoint_identity"}`), validating `<ID>` as a single safe ASCII path segment and `expected_version` as a positive integer (`>= 1`) before sending network requests.
2. Every response parser checks raw and sanitized fields against the active bearer token (failing closed with `ReflectedSecret` if reflected), discards Serde parse diagnostics and arbitrary server error text so secrets never leak to stdout or stderr, validates every `endpoint_identity` as a canonical `rw1...` Bech32m fingerprint, and derives `comparison_fingerprint` and copyable local Peer entries (`[peers]` and `--peer`) client-side from that parsed identity.
3. `list` and `show` emit one secret-free JSON object on stdout under `--json` (writing nothing to stdout on error) and keep last-known Service inventory (`last_known_inventory.services`), freshness (`fresh`, `stale`, `unknown`), confirmed contract incompatibility (`connection.state = "incompatible"`), retirement (`lifecycle = "retired"`, plus `enforcement` `pending` vs `enforced`), and unknown connection failures (`connection.state = "unknown_failure"`) distinct.
4. `rename` targets only the immutable Endpoint ID with an explicit `--expected-version` so stale requests fail with a version conflict (`409`/`412`) and never affect a replacement Endpoint that reused an alias.
5. `retire` requires an interactive Unix terminal (refusing non-TTY stdin and pre-supplied input queued before the confirmation prompt flushes), displays the immutable ID, current name, version, comparison fingerprint, and full `rw1...` fingerprint (on stderr in `--json` mode so stdout stays a single JSON value), requires typing the exact current name, rechecks `GET /v1/endpoints/<ID>` to confirm the ID, version, name, and full identity did not change while confirming, and then sends the version- and identity-bound retire request. When the server returns `202 Accepted` or `enforcement: "pending"`, Core reports retirement with pending server-side enforcement rather than claiming immediate data-path disconnection.
6. Structured expired-proof or recent-verification challenges (`expired_proof`, `proof_expired`, `recent_verification_required`, `fresh_verification_required`, `step_up_required`) exit non-zero without auto-retrying and direct explicit `runewarp cloud login` and command retry. Access denial (`403` without step-up) is distinguished from session revocation (`401`). None of these commands create or rotate keys, modify `binding.json`, or edit local `config.toml` or `[peers]` pins.

Automated tests in `tests/cloud_endpoint_cli.rs` and `src/cloud/endpoints.rs` verify this boundary (clean-machine operation without local keys or config, two distinct keys with alias reuse, stale rename rejection, replacement protection, interactive PTY retirement with fingerprint display, exact name check, pre-supplied and non-TTY refusal, pre-commit ID/version recheck, pending enforcement reporting, expired-proof explicit login and retry without auto-retry, denied access, reflected-secret refusal, and error-free stdout) against local HTTPS test fixtures; live verification against a deployed management server is separate from those fixture runs.

### Directional Caller grant management

`runewarp cloud grant {list,create,revoke}` inspects, creates, and revokes directional Caller grants between two enrolled Endpoints from any machine holding a verified management session (`SessionStore`) without editing local `config.toml` or `[peers]` pins, rotating keys, or changing forwarding paths:

1. Core sends authenticated requests over the same TLS 1.3 with X25519MLKEM768 client (refusing HTTP redirects and bounding response size and timeouts) to `/v1/grants` (`GET` list with optional `caller_endpoint_id` and `host_endpoint_id` filters, `POST` create with `Idempotency-Key` and `request_id`), `/v1/grants/<ID>` (`GET` inspect), and `/v1/grants/<ID>/revoke` (`POST` revoke with `Idempotency-Key` and `request_id`), validating all Endpoint, grant, and request IDs as safe ASCII path segments and all expected versions as positive integers (`>= 1`) before sending network requests.
2. Every grant is strictly directional (`direction = "caller_to_host"`): Core rejects any response with another direction or swapped caller/host identities, never infers reverse access (`host -> caller`), and warns explicitly during creation and listing that any host Service configured with `allow-peers = ["*"]` accepts all present and future Relay-admitted callers.
3. `create` and `revoke` require an interactive Unix terminal (refusing non-TTY stdin and pre-supplied input queued before the confirmation prompt flushes), display both caller and host display names, stable IDs, versions, comparison fingerprints, and full `rw1...` fingerprints (on stderr in `--json` mode so stdout stays one secret-free JSON object), work for offline peers, recheck the target Endpoints or grant immediately before committing so concurrent name/version/identity changes abort cleanly, and reject reflected bearer tokens with `ReflectedSecret` while keeping stdout empty on error.
4. Both `create` and `revoke` generate (or accept via `--request-id`) a stable request identity (`Idempotency-Key` header and `request_id` body field), preserve that exact request identity across bounded recovery retries on uncertain replies (transport error, timeout, or HTTP 5xx), print the exact `--request-id` retry command if uncertainty remains, and distinguish `pending` (`202 Accepted` or `enforcement: "pending"`) from `enforced` (`enforcement: "enforced"`) including on identical regrants (`outcome: "unchanged"`).

Automated tests in `tests/cloud_grant_cli.rs` and `src/cloud/grants.rs` verify this boundary (offline peers, stale or reused Endpoint names, denied reverse access, non-TTY and pre-supplied input refusal, concurrent version drift recheck, uncertain 5xx recovery preserving the original request identity, exhausted-retry `--request-id` guidance, identical regrant distinguishing `pending` from `enforced`, safe machine-readable lists, and reflected-secret refusal) against local HTTPS test fixtures; live verification against a deployed management server is separate from those fixture runs.

### Persistent public ingress Gateway management

`runewarp cloud gateway {create,list,show,rename}` creates, inspects, and renames persistent public ingress Gateways for managed Runewarp from any machine holding a verified management session (`SessionStore`) without reading or modifying local `config.toml`, `identity.key`, `binding.json`, or `[peers]` pins:

1. Core sends authenticated requests over the same TLS 1.3 with X25519MLKEM768 client (refusing HTTP redirects and bounding response size and timeouts) to `/v1/gateways` (`GET` list, `POST` create with `Idempotency-Key` and `request_id`) and `/v1/gateways/<ID>` (`GET` show, `PATCH` rename with `{"name", "expected_version"}`), validating all Gateway, Endpoint, and request IDs as safe ASCII path segments and all expected versions as positive integers (`>= 1`) before sending network requests.
2. `create` requires an explicitly selected enrolled Endpoint ID (`--endpoint <ID>`), never infers the target from the CLI machine's local installation or identity key, fetches and binds the selected Endpoint's immutable ID, version, and full `rw1...` identity into the request, verifies the server's response matches that Endpoint and publishes no Service (`published_services` empty), and displays the target Endpoint's name, ID, version, comparison fingerprint, and full `rw1...` identity before the user assigns hostnames.
3. `create` preserves the original `request_id` (`Idempotency-Key`) across bounded recovery retries on uncertain replies (transport error, timeout, or HTTP 5xx) to reuse any existing allocation, rejects conflicting replays (`RequestIdConflict`), and prints the `--request-id` retry command on remaining uncertainty or retained failed-provisioning allocations.
4. `list` and `show` emit one secret-free JSON object on stdout under `--json` (keeping diagnostics and errors on stderr and stdout empty on error), reject reflected bearer tokens with `ReflectedSecret`, distinguish `provisioning`, `provisioning_failed`, `active`, `suspended`, and missing targets, and suggest explicit creation when no target exists. `rename` targets only the immutable Gateway ID with `--expected-version`, preserves the stable public address, and rejects stale versions (`409`/`412`) without silently retargeting another resource. Recent-verification challenges (`403` with `expired_proof` or step-up codes) exit non-zero without auto-retrying and direct explicit `runewarp cloud login` and retry, distinct from `403` access denial and `401` session revocation.

Automated tests in `tests/cloud_gateway_cli.rs` and `src/cloud/gateways.rs` verify this boundary (no-target guidance, explicit enrolled Endpoint selection with decoy local binding/key/config untouched, no Service published on create, failed provisioning with retained allocation retry, lost-reply recovery preserving `Idempotency-Key` and manual `--request-id` retry, conflicting replay refusal, rename preserving stable address, stale version conflict without retargeting, state distinctions, secret-free JSON stdout, redirect refusal, reflected-secret refusal, and 401 vs 403 vs step-up classification) against local HTTPS test fixtures; live verification against a deployed management server is separate from those fixture runs.

### Endpoint proof-of-possession enrollment

`runewarp cloud enroll` authorizes an existing ECDSA P-256 Endpoint identity key from another device without placing or sending a human bearer token on the host, and `runewarp cloud login --enroll` runs the same enrollment flow as a separate step after login succeeds:

1. Core resolves and reads the existing P-256 `identity.key` (`--identity-key`, `RUNEWARP_IDENTITY_KEY`, `identity-key` in `config.toml`, or the default XDG path) and fails before making network requests if the key is missing or not ECDSA P-256, or if an installation binding already exists on disk. Enrollment never creates or rotates a key, never opens or writes the human session store during `enroll`-only operation, and never silently replaces or moves an existing binding or modifies service configuration.
2. Core verifies the management origin's RFC 8414 metadata (`issuer` and paired `runewarp_control`) over TLS 1.3 with X25519MLKEM768 only, refusing all HTTP redirects (3xx) and bounding response size (64 KiB) and request timeout.
3. Every signed enrollment request (`POST /v1/enrollments`, `POST /v1/enrollments/status`, `POST /v1/enrollments/finalize`) first fetches a short-lived one-use challenge (`POST /v1/enrollments/challenges`, TTL bounded to at most 300 s, purpose validated before use) and signs a domain-separated ECDSA P-256 SHA-256 proof (`runewarp-enrollment-proof-v1`) binding `purpose`, canonical HTTPS `origin`, HTTP `method`, request `target`, `challenge_id`, single-use `nonce`, full public key (`endpoint_identity` and canonical DER SPKI), and the SHA-256 digest of the exact raw HTTP request body bytes.
4. The private `enrollment_handle` travels only inside JSON `POST` request bodies (never in URLs, query strings, headers, CLI arguments, stdout, stderr, `--json` output, logs, or errors), is redacted in `Debug`, is overwritten with zeroes on drop alongside request and response buffers, and is rejected if reflected in any response field, verification URL, or subsequent challenge `challenge_id` or `nonce` before signing or sending proof headers.
5. Before finalizing, Core displays and flushes the verified environment, paired Control address, approving account and user identity, installation name (including any remote edit made on the approving device), user code, short comparison fingerprint, and full `rw1...` Endpoint identity (`runewarp identity show [--json]` inspects the full identity offline). Enrollment requires an interactive Unix originating terminal, rejects non-TTY stdin and pre-supplied input queued before the approval details finish flushing (checked immediately after writing and flushing the approval summary and before issuing the confirmation prompt), requires an explicit newline-terminated confirmation (`y`/`yes`) rather than accepting partial input on EOF, enforces the start-anchored enrollment deadline through polling and confirmation, and aborts without sending a finalize request if confirmation is declined, closed, expired, or cancelled.
6. After confirmation, if the approval response offers existing enrolled callers (`available_callers`), Core presents them with none selected by default (`[none]`), showing each caller's name, stable ID, version, comparison fingerprint, and full `rw1...` fingerprint alongside directionality and the wildcard Service warning. Selecting any caller requires a separate explicit terminal confirmation (also rejecting pre-supplied input); declining aborts enrollment without finalizing and preserves the saved management login under `runewarp cloud login --enroll`. Selected callers are bound into the signed final consent commitment (`runewarp-enrollment-consent-v1`) alongside `origin`, paired `control`, `enrollment_id`, confirmed owner (`account_id` and `user_id`), confirmed `installation_name`, and full key, and sent with a stable `grant_request_id` under a fresh `enrollment.finalize` challenge and proof with the original private `enrollment_handle` and no human bearer token. A stale caller selection (`409`/`412` or `stale_caller_selection`) rejects enrollment as a whole without writing `binding.json`. Core verifies that the server's response matches every confirmed field and exact selected caller set, and persists only the verified installation metadata (`version`, `origin`, `issuer`, paired `control`, `installation_id`, and full `rw1...` `endpoint_identity` fingerprint) to `$XDG_STATE_HOME/runewarp/installation/binding.json` (`~/.local/state/runewarp/installation/binding.json`).
7. Terminal errors (`access_denied`/`enrollment_denied`, expiry, `challenge_expired`, `proof_replayed`, `invalid_proof`, `owner_mismatch`, `identity_retired`/`retired_identity`/`identity_revoked`/`installation_retired`, declined or pre-supplied confirmation, redirects, TLS errors) stop immediately without retrying and write no binding. Uncertain finalize replies (timeouts, dropped connections, transport errors, or HTTP 5xx) retry within bounded attempts and the enrollment deadline using the original private handle with a fresh challenge and fresh one-use proof on every attempt; once a finalize HTTP request has been dispatched to the server, any remaining uncertainty, deadline exhaustion, or cancellation preserves an uncertain-outcome error rather than claiming pre-send expiry or clean cancellation. Under `runewarp cloud login --enroll`, any enrollment failure exits non-zero while leaving the previously saved human login session intact.

**Persisted installation binding and recovery.** The installation binding lives in its own owner-only directory (`$XDG_STATE_HOME/runewarp/installation/binding.json`), separate from human bearer sessions (`$XDG_STATE_HOME/runewarp/management/`), Endpoint `identity.key` files (`$XDG_DATA_HOME/runewarp/`), and service configuration (`$XDG_CONFIG_HOME/runewarp/config.toml`). It stores no bearer token, private handle, or private key. On Unix, writes create the directory `0700` and files `0600` regardless of umask, serialize under an exclusive advisory lock (`binding.lock`), check compare-and-swap state under lock so concurrent stale replacements are refused without overwriting, write via a unique `0600` temporary file with `sync_all` and `renameat`, and refuse symlinks (including at the application-owned `runewarp` parent directory), non-regular files (such as FIFOs), and loose permissions (`mode & 0o077 != 0`) without auto-chmodding. Reads open the parent and store directory and `binding.json` read-only without opening or creating `binding.lock`, so read-only owner-protected locations (`0500` or `0700` directory, `0400` file, such as a systemd `RuntimeDirectoryMode=0700` target populated from `LoadCredential=` via an `ExecStart=` wrapper using `/usr/bin/install -m 0400` before `exec /usr/bin/runewarp`) work without a writable sidecar while keeping strict `O_NOFOLLOW` and `mode & 0o077 == 0` validation unchanged. When `installation-binding` is set explicitly (mutually exclusive with `relays` and `control`), a missing file fails closed; when omitted and neither `relays` nor `control` is explicitly set, both `runewarp run` and `runewarp connect` load the default `binding.json`. In either case Core verifies that the selected `identity.key` exists and matches the bound `rw1...` fingerprint at both config validation and runtime startup (never auto-creating or rotating a key for enrolled operation), and dials the recorded `ControlAddress` directly over mTLS without management origin rediscovery or a human bearer token. Signing out (`runewarp cloud logout [--all]`) and restarting processes leave the installation binding intact; explicit `relays` or `control` settings continue to select independent Static or Control operation. While `binding.json` exists locally, Core refuses any enrollment targeting a different key, different environment, or existing binding before making network requests. Once `binding.json` is deleted while `identity.key` remains intact, Core has no local binding record and enforces a fresh proof-of-possession and terminal-confirmation enrollment flow; the management server is responsible for recognizing the existing active key, preserving the installation identity on matching-owner approval, and rejecting a different key, different owner, or retired identity.

**Correlation and shared-key trust.** An Endpoint identity (`rw1...` and its P-256 SPKI) is a stable public key across enrollment, Managed sessions, and Tunnel connections. The management server, Control, and Relays can correlate every session and Tunnel connection that authenticates with that key to the enrolled installation. Copying one `identity.key` onto multiple hosts grants every holder the ability to sign enrollment proofs and authenticate as that same Endpoint identity; Core cannot distinguish hosts that share a private key. Generate a separate P-256 key per host unless shared identity is deliberate. If a key copy is exposed, rotating locally alone leaves the exposed copy authorized wherever its old `rw1...` fingerprint remains trusted: rotate the key with `runewarp identity rotate` (passing `--identity-key` or `RUNEWARP_IDENTITY_KEY` in Managed mode; see [Participant identities](#participant-identities) and [Private file permissions](#private-file-permissions)), remove the old `rw1...` fingerprint from Relay `allow-hosts`/`allow-peers` and Service `allow-peers`, and revoke or remove the old installation authorization on the management server or Control.

Automated tests in `tests/cloud_enroll_cli.rs`, `src/cloud/enrollment.rs`, and `src/cloud/installation.rs` verify this boundary (independent P-256 proof and stored-approval consent verification, no human bearer on enrollment or Control requests, challenge handle-reflection refusal before signing, offline identity inspection, interactive PTY confirmation with non-TTY and pre-supplied input refusal, editable name and remote edit display, EOF and idle-expiry refusal, cancellation during discovery/start, denial, expiry, single-use replay refusal, owner mismatch in error and 200 replies, retired-identity refusal, uncertain reply recovery and near-deadline uncertainty preservation with original private handle and fresh proofs, `login --enroll` authenticated session preservation across denial and decline, locked atomic owner-only binding persistence and read-only `0500`/`0400` loading without a lock sidecar, stale concurrent replacement refusal, symlink/FIFO/loose-permission refusal without auto-chmod, logout and restart preservation, `runewarp run` and `runewarp connect` dialing the recorded Control address without rediscovery or bearer while validating the selected key and refusing automatic key creation, metadata-only loss recovery via fresh same-active-key approval, and independent Static and independent Control preservation) against local HTTPS and mTLS Control test fixtures. Live verification against a deployed management and Control server is separate from these fixture runs.

## Crypto provider and key exchange

Every TLS connection Runewarp makes or accepts uses rustls with the aws-lc-rs crypto provider, and only that provider. ring is not in the build. `web-transport-quinn` compiles `rind`, a pure-Rust cryptography library, and its rustls provider for its own keys; Core never uses them for a link. See [ADR 0015](adr/0015-aws-lc-rs-crypto-provider.md).

- Controlled links require hybrid post-quantum key exchange and fail closed. Tunnel connections (both peers), Endpoint links, Managed sessions (to a Control server's TLS terminator), and native management requests (`runewarp cloud`) accept only TLS 1.3 with X25519MLKEM768. A peer without it fails the handshake, and the log or error names the peer and the requirement. See [ADR 0016](adr/0016-controlled-links-require-hybrid-key-exchange.md).
- Uncontrolled links prefer X25519MLKEM768 and fall back to classical groups (P-384, X25519, P-256) and TLS 1.2 when the peer doesn't offer it. This applies to Visitor TLS termination, ACME, OTLP trace export, Relay certificate checks and other outbound HTTPS. A classical-only Visitor or server still connects.
- Hybrid key exchange protects recorded traffic against later decryption by a quantum computer. It does not change authentication. Participant identities stay ECDSA P-256, the pinned Endpoint verifier still accepts only `ecdsa_secp256r1_sha256`, and certificate chains still use classical signatures.
- Visitor TLS passthrough is unchanged. The Visitor and the Local backend negotiate end to end, and Runewarp never sees that handshake.
- Runewarp passes its provider explicitly to every rustls and Quinn configuration and never installs a process-wide default. A host that embeds Runewarp and installs its own default provider doesn't change Runewarp's links.

## Certificate and identity lifecycle

### Participant identities

An Endpoint identity and a Relay identity are each one ECDSA P-256 private key file, stored as unencrypted PKCS#8 PEM. The identity is the pinned public key: the SHA-256 of its DER SubjectPublicKeyInfo (SPKI). There is no CA, no certificate issuance and no renewal. See [ADR 0009](adr/0009-identity-is-a-pinned-public-key.md).

- `runewarp identity init` writes only the key, with mode `0600` whatever the umask. It never overwrites an existing file.
- Runewarp builds a self-signed certificate in memory from the key for each Tunnel or Control connection attempt. It uses notBefore 1970-01-01, the RFC 5280 no-expiry notAfter `99991231235959Z`, `digitalSignature` key usage and `clientAuth` extended key usage. Its serial is unspecified and its bytes change on every build because ECDSA signatures are randomized; neither carries meaning, and only the SPKI is a compatibility contract.
- The Relay's pinned Endpoint verifier authorizes the exact SPKI fingerprint. It ignores issuer, chain, SAN, validity, revocation, key usage and extended key usage, so no certificate detail can widen access.
- The verifier accepts only ECDSA P-256 public keys and advertises and accepts only the `ecdsa_secp256r1_sha256` signature scheme. Ed25519, RSA, P-384 and other keys fail the handshake even when their fingerprint is authorized.
- The canonical SPKI uses the uncompressed point, which Core always derives from the private key, so one key has one fingerprint. The verifier rejects a peer SPKI with a compressed point.
- Fingerprint text is `rw1` and 58 lowercase Bech32m characters, matched against the whole value with no trimming or case folding, so one fingerprint has one spelling. The checksum rejects a mistyped value instead of pinning a different key. The prefix only labels a public key fingerprint; a fingerprint never grants access without proof of possession of its key. See [ADR 0018](adr/0018-identity-text-form-rw1-bech32m.md).
- A loose key logs a startup warning but still runs. See [Private file permissions](#private-file-permissions).
- `runewarp identity rotate` replaces the key atomically and therefore changes the identity.

Control should enforce the same P-256 and uncompressed-SPKI rules when it admits identities.

### Private file permissions

Both roles follow one rule for private keys and ACME state: Runewarp writes them private and warns when they are loose. It never refuses to start over a loose mode, and it never changes the mode of an existing file or directory. "Loose" means any group or other permission bit is set.

| Path | Written as | If group or others have access at startup |
| --- | --- | --- |
| ACME state directory (`acme.state-dir`, default or explicit) | `0700` | warn once; keep running |
| ACME cache files (account key, certificate keys, certificates, state files) | `0600`, replaced atomically | warn once per file; keep running |
| Identity keys (`identity.key`, `relay-identity.key`) | `0600`, parent `0700` | warn once; keep running |
| Relay transport keys (`relay-transport.key`) | `0600`, parent `0700` | warn once; keep running |
| TLS private keys (`relay.key` and `key-file` in `relay.toml` and `[[service]]`) | `0600` | warn once; keep running |
| Management session directory and files (`$XDG_STATE_HOME/runewarp/management/`) | `0700` dir, `0600` files, replaced atomically under lock | refuse with `chmod` error; never auto-chmod (symlinks also refused) |

Runewarp sets these modes whatever the umask. The Endpoint checks its ACME state at startup. The Relay checks its ACME state when it takes ACME ownership, which in the default CLI mode is at startup; a Relay that only serves an existing snapshot warns once it becomes the owner. The same condition logs the same warning in both roles, for example ``relay warning: ACME state directory /var/lib/runewarp/acme is accessible by group or others (mode 0755); restrict it with `chmod 700` ``.

Warning instead of refusing is deliberate. Common deployments make these paths loose on purpose: Kubernetes Secret mounts default to `0644`, and `fsGroup` volumes are group-writable with the setgid bit. An operator-supplied key that others can read is the worst exposure in the table, and Runewarp has only ever warned about it, so refusing over a less sensitive ACME directory would be inconsistent.

Both roles still refuse a state directory they can't create.

A warning doesn't make a loose state directory safe. When group or others can write the ACME state directory, they can plant or replace ACME state in both roles, including the account key, for example by renaming `committed/` away and putting their own directory there. If that is a risk on your host, keep the directory `0700` and owned by the user Runewarp runs as.

Both roles follow one symlink rule. Runewarp writes ACME state privately, warns when it's loose, and refuses symlinks inside the state directory. The configured `state-dir` itself may be a symlink. Inside it, each role refuses a symlink, or anything that isn't a real directory or regular file, wherever it reads or writes: the Relay at `owner.lock`, `committed/`, `committed/generations/` and the files in them, and the Endpoint at its `cached_account_*` and `cached_cert_*` files. Neither role creates or truncates a file through a link: new files are created with `create_new`, and replacements are renamed into place. Identity keys and TLS private keys may be symlinks, because Kubernetes Secret mounts are.

One limit remains. Runewarp checks a path and then opens it, so a link swapped in between those two steps is still followed when it reads state or opens an existing `owner.lock`, and the Relay opens its certificate exports for syncing without a check.

Earlier releases wrote Endpoint ACME cache files with mode `0644`, and the explicit Endpoint `acme.state-dir` was never checked. Check existing deployments: run `ls -la` on the state directory and each key file, then `chmod 700` the directories and `chmod 600` the files. If you can't rule out that someone else read an ACME account key, certificate key, identity key or TLS private key, rotate it. Stop both roles and empty the ACME state directory so the account and certificates are issued again, run `runewarp identity rotate` and update `allow-hosts`, and replace TLS keys together with their certificates.

### Relay transport keys

A Relay that is killed can't close its Tunnel connections. After it restarts, it answers packets for a connection it no longer knows with a QUIC stateless reset, which ends that connection at the Endpoint. Two secrets make this work, and the Relay keeps both in `relay-transport.key` in its data directory:

- the 32-byte HMAC-SHA256 **stateless-reset key**, which proves to the Endpoint that the reset is genuine
- the 16-byte **connection ID key**, which lets the Relay recognize connection IDs it issued before the restart and ignore all others

The Relay creates the file with random keys on first start, in Static and Managed mode, and never changes it. It refuses to start when the file exists but is unreadable or malformed, or is missing and can't be created. It never falls back to temporary keys. Deleting the file while the Relay is stopped makes new keys on the next start. The only cost is that Endpoints left connected by the last run wait for their idle timeout.

Each Relay instance has its own file. Never copy it to another instance or bake it into an image. An instance holding another's keys can be made to send a valid reset for a connection that is still alive on the other, so anyone who sees that connection's packets could close it. For the same reason the Relay derives a separate reset key for each Tunnel listener from its bound address. Changing a listener's address therefore also leaves old connections to their idle timeout.

The keys protect availability only. They decrypt nothing and grant no access.

Visitors never receive stateless resets. The keys apply to Tunnel listeners alone.

### Relay certificate

Runewarp Core does not run a certificate authority ([ADR 0011](adr/0011-core-issues-no-ca-signed-certificates.md)). It supports two mutually exclusive Relay-certificate paths in `relay.toml`:

- Relay ACME (`[acme]`) for `hostname`
- File-based certificate and key (`cert-file` and `key-file`, defaulting to `$XDG_DATA_HOME/runewarp/relay.crt` and `relay.key`), either generated self-signed with `runewarp relay cert` (ECDSA P-256, no CA `basicConstraints`, `notAfter = 99991231235959Z`, refuses overwrite) or supplied from any operator CA

At startup, `runewarp relay` checks only that `key-file` matches the leaf in `cert-file` and that the leaf's SAN covers `hostname`. It performs no chain or issuer check and never renews or rewrites file-based certificates.

Existing QUIC connections continue with the certificate from their original handshake until they reconnect.

Each new Tunnel-connection attempt reloads the Endpoint's selected trust roots (`ca-file` or system) and rebuilds its in-memory certificate from `identity-key`. In Static mode, replacing `identity-key` or `ca-file` takes effect on reconnect without changing established Tunnel connections. In Managed mode, CA updates and same-SPKI certificate regeneration take effect on reconnect, while a changed `identity-key` SPKI fingerprint is refused until process restart.

### Service certificates (TLS termination)

When one or more Services set `visitor-tls = "terminate"`, the Endpoint needs Service certificates for those hostnames. Each Terminate-mode Service takes one of two sources in `config.toml`, and the two can mix:

- **Per-Service files (`service[].cert-file` and `service[].key-file`):** a Terminate-mode `[[service]]` that supplies its own certificate and key files (no default path) uses them, even when `[acme]` is set. Wildcard Services must use this path. At startup, `runewarp run` checks that the key matches the leaf and that the leaf's SANs cover every entry in `service[].visitor-hostnames`, with no chain or issuer verification. Core does not issue or renew Service certificates; operators generate private certificates with external tools such as `mkcert` or `step` and distribute that CA to Visitors.
- **Endpoint ACME (`[acme]`):** the Endpoint automatically provisions and renews certificates from the configured ACME CA (Let's Encrypt by default) for the `visitor-hostnames` of every terminating `[[service]]` block without its own files. The **Endpoint instance** owns one live ACME manager per terminating **Public hostname** for as long as the config keeps that hostname (a config reload adds and removes managers; shared across Relay-address workers and reconnects) without blocking on certificate readiness. Terminating hostnames without a ready certificate fail closed at the TLS handshake; there is no fallback to passthrough.

## ACME scope

Runewarp uses `rustls-acme` in **TLS-ALPN-01 only** mode. ACME is on only when `[acme]` is present (or `--acme` supplies an empty one); it is never on by default or implied. Both roles share these properties:

- `acme.directory` selects the CA, Let's Encrypt production by default. It must be `https`. Any RFC 8555 CA that needs no External Account Binding works; External Account Binding is not supported.
- `acme.directory-ca-file` replaces system roots for the directory's TLS and is never combined with them. The Relay validates the certificate it is issued against system roots plus that bundle, so a private CA root does not drop public trust. A missing, unreadable, empty or invalid bundle fails validation instead of falling back to system roots.
- `acme.email` is optional. Without it the account is registered with an empty contact list, so the account carries no personal data, and the CA can't send expiry or incident email. An empty `email = ""` is rejected so a blank template value isn't mistaken for a deliberate choice.
- Each role caches its account per contact and directory, so changing `email` or `directory` registers a new account.
- Registering an account accepts the CA's terms of service (the Let's Encrypt Subscriber Agreement by default). Publicly trusted CAs publish every certificate they issue to public Certificate Transparency logs, so each Relay hostname and Public hostname issued through ACME becomes public; use certificate files for hostnames that must stay private.
- The Relay runtime controller interface also accepts an explicit HTTPS CA transport and trust policy.

### Relay ACME

`[acme]` in `relay.toml` provisions the certificate for `hostname` only. When a Visitor connects to the Relay hostname with ALPN `acme-tls/1`, the Relay handles the challenge itself. All other application traffic addressed to the Relay hostname is dropped.

- when omitted, `acme.state-dir` defaults to `$XDG_STATE_HOME/runewarp/acme/`, shared with the Endpoint, and is created with mode `0700` at startup; the Relay writes it privately; a group- or other-writable state directory logs a warning and lets those users plant ACME state, so keep it `0700` if that is a risk; the directory may be a symlink, but symlinks inside it are refused (see [Private file permissions](#private-file-permissions))
- Runewarp warns for each `visitor-listeners` address not on TCP 443, but that warning stays advisory because the externally reachable port may still be 443 through container or NAT mapping
- any explicit `acme.state-dir` should be protected like secret-bearing material

Relay ACME requires one stable local process-held owner lock and private atomic durable cache generations. Passive serving opens only the separate immutable certificate/key export, validates hostname, key match, trusted chain, time and remaining lifetime, and never drives ACME or writes owner state. A replacement retains that validated certificate until a durable independently validated active candidate is available. A certificate snapshot never answers a challenge.

Before ACME starts, the owner proves that the exact Relay-hostname TCP `acme-tls/1` route reaches its fresh ephemeral TLS proof. That proof has no CA authorization extension and is never used for ordinary Tunnel serving. Routed callers supply an external consumed-route observer; config writes and Visitor/Tunnel promotion cannot substitute for that observation. Ownership lasts until process exit, including after drain or cancellation. In-flight orders may be abandoned and retried. Finite recovery and certificate safety checks terminate admission rather than reviving a drained Relay. See [Relay certificates](relay-certificates.md#relay-acme-ownership) for filesystem assumptions, defaults, controls and limits.

### Endpoint ACME

`[acme]` in `config.toml` provisions certificates for the **Public hostnames** of terminating Services. The managed hostname set is derived from every Service that has `visitor-tls = "terminate"`, named `visitor-hostnames` and no `cert-file`/`key-file` of its own. TLS-ALPN-01 cannot issue wildcard certificates, so a terminating wildcard Service without its own files is rejected at config load and at startup. `[acme]` with an empty managed hostname set logs a startup warning and runs no ACME.

For Endpoint ACME, `acme-tls/1` challenge connections for **Public hostnames** reach the Endpoint through the Relay's normal Visitor routing path: the Relay does not inspect ALPN for Public hostname traffic and forwards the raw bytes to the Endpoint through the Tunnel. The Endpoint's ACME resolver handles both `acme-tls/1` challenge connections and regular TLS connections for those hostnames.

The **Endpoint instance** owns one live ACME manager per terminating **Public hostname** for as long as the config keeps that hostname, and does not block on certificate readiness. Independent Relay-address workers and Tunnel-connection reconnects reuse that shared state; a config reload that removes the hostname, and process shutdown, stop and await its ACME task. Terminating hostnames without a ready ACME certificate fail closed at the TLS handshake; there is no fallback to passthrough.

- `acme.state-dir` defaults to `$XDG_STATE_HOME/runewarp/acme/`, shared with the Relay, and is created with mode `0700` at startup when omitted; cache files are written `0600` and replaced atomically; a group- or other-writable state directory logs a warning and lets those users plant ACME state, so keep it `0700` if that is a risk; the directory may be a symlink, but symlinks inside it are refused (see [Private file permissions](#private-file-permissions))
- Endpoint ACME depends on the same public TCP 443 reachability at the Relay edge because TLS-ALPN-01 challenge traffic still enters through the Relay's Visitor listener before it reaches the Endpoint
- any explicit `acme.state-dir` should be protected like secret-bearing material

## Dependency advisory scanning

Core's CI scans the resolved dependency graph for RustSec vulnerabilities and informational advisories. Contributor commands and exception policy belong in [`CONTRIBUTING.md`](../CONTRIBUTING.md).

## Operational limits and trade-offs

Visitor address trust is explicit. Direct ingress uses accepted socket addresses. PROXY v2 ingress first verifies the socket peer against configured CIDRs, then requires a PROXY-command TCP/IPv4 or TCP/IPv6 header. Missing, malformed, `LOCAL`, non-TCP, mismatched-family, and oversized headers fail closed. TLVs are consumed but never retained, logged, or propagated. Global admission covers header parsing; per-source admission uses the canonical source. Internal and optional backend headers are regenerated from typed addresses.

Tunnel connections are authenticated by key, not address. Behind a UDP proxy or load balancer, the Relay sees the proxy's address on every Tunnel connection. Endpoint-identity admission, per-Tunnel and per-identity connection limits, and revocation key on pinned identities and are unaffected. Relay logs that record a Tunnel connection's remote socket address then show the proxy rather than the Endpoint, and any limit an operator keys on source address in front of the Relay applies to the proxy as a whole. Core keys no Tunnel limit on source address.

A **Managed drain** can only start from Control over the authenticated Managed session. It is one-way and bounded by `graceful-shutdown-duration` in `relay.toml`, so a compromised or confused Control can stop a Relay from serving but cannot make it serve again or hold connections open past that bound. Endpoints see a drained Relay exactly as one in graceful shutdown.

| Concern | Behavior |
| --- | --- |
| Cross-side hostname drift | The runtime does not validate cross-side hostname coverage under **Hostname mirroring** |
| Local backend health | There is no pre-flight Local backend health check |
| Unified `ca-file` trust | Setting `ca-file` replaces system roots for every Runewarp peer the process dials (Relays and Control on `run`); mixing a private CA for one peer with system roots for another is not supported |
| Same-Tunnel member policing | The runtime keeps a connected pool member in service even if that member rejects some placed streams; there is no automatic ejection or quarantine |

These are current limits, not hidden guarantees.

## Capacity sizing at startup

`max-visitor-streams` (in `config.toml`) accepts 256 through 1,048,576 and bounds idle reservations plus active handlers across every connection of one Endpoint instance. It also sizes a separate budget for the sockets of Forwards and peer Services. Relay fixed maxima are 4,096 pending Visitors, 4,096 pending opens and 65,536 active routed streams, with unchanged 256-per-source intake and 256 handshakes. Unix startup raises the soft nofile limit where permitted, then reduces effective Visitor capacities to fit the readable fd allowance after reserved headroom. Pending opens retain their TCP sockets after intake admission is released and are included separately. Startup warns once rather than rejecting a valid configuration solely for insufficient fd capacity. Effective Endpoint capacity may fall below 256, including zero. See [configuration](configuration.md#file-descriptor-capacity) for the fixed reserve, endpoint allowance, clamp arithmetic and operational limitations.

Higher concurrency admits more task, proxy, kernel TCP and TLS state. The measured loopback results do not establish a memory bound for adversarial or different workloads. The mandatory over-issue reset guard, ClientHello size and time limits, admission rejection, mTLS and Public-hostname authorization remain in force. Receive windows remain shared, and established proxies retain their existing lack of an idle timeout.
