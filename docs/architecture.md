# Architecture

Runewarp keeps public ingress simple: the Relay routes encrypted traffic to an Endpoint, and the Local backend still terminates TLS unless a Service opts into Terminate mode at the Endpoint. Endpoints can also reach each other's private TCP and UDP Services through the same Relay, encrypted end to end between the two.

## Summary

| Concern | Runewarp design |
| --- | --- |
| Public traffic | TLS passthrough by default; the public edge does not terminate customer TLS |
| Visitor addresses | Direct sockets or trusted PROXY v2 ingress become one canonical TCP tuple carried on every Visitor stream |
| Routing authority | The **Relay** selects the **Tunnel** from the current **Authorization snapshot** |
| **Endpoint instance behavior** | The **Endpoint instance** selects a **Service** locally and either forwards TLS bytes to a TLS-terminating **Local backend** (**TLS passthrough**) or terminates TLS itself before proxying plaintext to the **Local backend** (**Terminate mode**) |
| Private traffic | A Forward carries TCP or UDP. `runewarp connect` carries one TCP flow. Both use an encrypted **Endpoint link** that hides the Service name and application bytes from the Relay |
| Tunnel transport | One WebTransport session per **Tunnel connection**. A daemon maintains one primary connection per assigned **Relay address** |
| Trust model | Relay certificate validation plus pinned **Endpoint identity** authentication |
| Process lifecycle | Separate Endpoint and Relay role runtimes own preparation, static/Managed construction, ACME, shutdown, fatal propagation, and teardown |

## Roles

| Component | Responsibility |
| --- | --- |
| **Visitor** | Connects to a **Public hostname** over TLS |
| **Relay** | Accepts Visitor traffic, extracts SNI, selects a **Tunnel**, and forwards the original encrypted stream |
| **Endpoint instance** | Maintains one or more **Tunnel connections**, selects a **Service**, and forwards traffic to a **Local backend** |
| **Local backend** | Terminates TLS under **TLS passthrough** or receives plaintext in **Terminate mode** and serves the operator application |

Relay ingress and backend emission are independent. An opted-in Service receives a regenerated PROXY v2 header before TLS bytes in passthrough mode or before plaintext in Terminate mode. Other Services receive no header.

A second audience uses the same Tunnel connections. A **Peer** is an Endpoint that calls another one:

| Component | Responsibility |
| --- | --- |
| Calling **Endpoint instance** | Resolves a peer name to one exact key, asks a Relay for an **Endpoint link** to it, and turns local connections and UDP conversations into **Flows** |
| **Relay** | Checks the caller grant on the host's **Tunnel**, pairs the two Tunnel connections and forwards opaque packets between them |
| Hosting **Endpoint instance** | Checks the caller's key and the **Service**'s own `allow-peers` for every Flow, then connects to the **Local backend** |

One Endpoint can do both at once, and one Tunnel connection carries its Visitors, hosted links and calls together.

## Config handling

Runewarp prepares config in three steps:

1. Select the active config input, apply CLI overrides where allowed, and resolve defaults and config-relative paths.
2. Validate routing, trust, and mutual-exclusion rules against the prepared config.
3. Perform startup side effects only after validation succeeds.

Runtime commands request a full prepared-and-validated **Relay** or **Endpoint** config from Config preparation. Material-management commands request command-specific outcomes from the same seam (material directories, Relay hostname, terminating Public hostnames, managed-mode detection) without reopening raw config sections or coordinating parsing helpers themselves.

This keeps config discovery and defaulting predictable without mixing them into startup side effects.

After Config preparation, the binary is only a process adapter: it translates CLI input and operating-system signals, then crosses one `EndpointRuntime` or `RelayRuntime` library seam. The separate role runtimes own startup side effects, static-versus-Managed construction, optional ACME work, child-runtime completion, orderly shutdown, and teardown. Endpoint and Relay deliberately do not share a generic runtime framework because their drain and Managed-session lifetimes differ. The crate-root `EndpointRuntime` and `RelayRuntime` exports are the supported process-integration surface. CLI-only lifecycle mechanics stay private. The remaining crate-root startup, transport, and controller exports are intentional lower-level library and integration-test surfaces; Relay certificate ownership is integrated through the role runtime and its certificate controller.

For each transport, the Relay accepts an array of 1 to 8 distinct literal socket addresses through `visitor-listeners` and `tunnel-listeners` (each defaulting to `["0.0.0.0:443", "[::]:443"]`, skipping the implicit IPv6 entry with a warning on IPv4-only hosts), plus optional `readiness-listeners` and `metrics-listeners` arrays. Every IPv6 listener sets `IPV6_V6ONLY`. All listeners feed one accept loop with shared Visitor intake, handshake admission, Tunnel pools, authorization, runtime generation and shutdown. Listener count does not multiply admission capacity. Optional `http-redirect-listeners` run beside them with their own bounded admission pool and answer plaintext HTTP locally with a redirect to HTTPS. Startup reserves all mandatory listener sockets (Visitor, Tunnel, and readiness) before starting QUIC drivers or accepting work, and any bind failure releases the earlier reservations.

## Hostname domain values

Runewarp turns hostname input into opaque canonical domain values at the first validation seam:

- `hostname` (in `relay.toml`), the host portion of `relays[]` / `--relays`, and the host portion of `control` / `--control` become **Relay hostname** / **Control address** values
- `tunnel[].visitor-hostnames`, `service[].visitor-hostnames` (other than the Catch-all `"*"`), and parsed ClientHello SNI become **Public hostname** values
- lowercase normalization and trailing-dot stripping happen before duplicate detection and route lookup

After a hostname crosses that seam, routing and service-selection code carries the typed value instead of raw strings. That keeps normalization, equality, and hashing rules in one place while preserving the domain distinction between the public routed hostname and the Runewarp edge hostname.

## End-to-end flow

```mermaid
flowchart TD
    V[Visitor]
    C["Endpoint instance"]
    B["Local backend"]

    subgraph S["Relay"]
        direction TB
        P["Visitor listener<br/>TCP 443 by default / Visitor TLS"]
        R["SNI router<br/>select Tunnel by Public hostname"]
        U["Tunnel listener<br/>UDP 443 by default / QUIC/TLS"]
        T["Active Tunnel connection"]

        P -->|"read ClientHello + SNI"| R
        U -->|"accept and authenticate"| T
        R -->|"open stream"| T
    end

    V -->|"Visitor TLS for a Public hostname"| P
    C -->|"establish QUIC/TLS"| U
    T -->|"deliver encrypted stream"| C
    C -->|"select Service and proxy"| B
```

In passthrough mode, the forwarded byte stream stays encrypted until the local backend terminates TLS. In Terminate mode, the Endpoint terminates TLS and proxies plaintext TCP to the backend.

## Routing model

Runewarp keeps public routing authority on the Relay:

- each Static Relay `[[tunnel]]` serving Visitors lists explicit `visitor-hostnames`, each exact or a single-label wildcard such as `*.preview.example.com`; Managed mode receives the same authorization from Control
- the Relay routes only those hostnames into a **Tunnel**
- the Endpoint does not register hostnames with the Relay
- identical hostname entries are rejected within Relay **Tunnels** and within Endpoint **Services**; an exact entry under a wildcard is allowed and always wins, so every hostname still routes through exactly one Tunnel ([ADR 0012](adr/0012-single-label-wildcard-public-hostname-authorization.md))

That keeps public hostname ownership explicit even when the Endpoint uses a different local routing shape.

A Managed Endpoint starts without Visitor routing permission. The Address controller installs the [routing policy](managed.md#endpoint-input) before starting workers for the same Revision. The Endpoint captures routing permission at stream acceptance and checks it again after reading SNI. A grant during intake cannot expose a Service removed before that grant. A local reload replaces Services independently and cannot change the policy. Static Endpoints and Managed Endpoints with local routing use the shapes below.

Under **Assignment-only routing**, each **Hostname assignment** keeps the Service name and certificate source together. Assignments reject overlaps, including exact names under a wildcard. The Endpoint admits only rows with an opted-in TCP Service and a supported certificate source (`supplied` or exact `acme`; `provider` stays refused until implemented). Passthrough Services accept `supplied` and leave TLS to the Local backend. Terminate-mode Services handle `supplied` by presenting their own `cert-file` and `key-file` when the leaf SANs cover an exact assignment or carry the identical wildcard SAN for a wildcard assignment, and handle exact `acme` assignments when `[acme]` is configured by gating automatic TLS-ALPN-01 issuance and renewal on live hosting authority (the current authenticated hosting session) and published Terminate demand. Incomplete, mismatched, expired, or unvalidated certificates are rejected and never substitute another certificate source; a failed replacement preserves the last valid unexpired certificate while unaffected names keep serving. Local rules never participate, even with zero names. A Service reload can remove or opt out a grant, rotate a valid supplied certificate, or update a target (fencing in-flight assigned ACME work), while only a fresh publication can add a grant. Withdrawal, Service removal/opt-out, or hosting session disconnect removes temporary `acme-tls/1` challenge handling immediately; withdrawal and Service removal/opt-out also cancel pending handshakes, pending backend connects, and active proxies for that grant across all Tunnel connections. Unchanged grants and already-installed valid certificates survive replacement and Control loss (while automatic ACME work pauses until hosting authority returns).

## Supported routing shapes

| Shape | Relay side (`relay.toml`) | Endpoint side (`config.toml`) | Use when |
| --- | --- | --- | --- |
| **Hostname mirroring** | Explicit `visitor-hostnames` on each `[[tunnel]]` | Explicit `visitor-hostnames` on each `[[service]]` | The Endpoint needs per-host local routing decisions |
| **Catch-all Service** | Explicit `visitor-hostnames` on each `[[tunnel]]` | One sole `[[service]]` with `visitor-hostnames = ["*"]` and its own `name` | One backend should receive every hostname the Relay already authorized for that Tunnel |
| **Explicit-hostname Services plus a Catch-all** | Explicit `visitor-hostnames` on each `[[tunnel]]` | One `[[service]]` with `visitor-hostnames = ["*"]` beside `[[service]]` blocks that list hostnames (each with its own unique `name`) | Some hostnames need their own Services, and one passthrough backend should receive the rest |

These shapes describe public ingress. Peer-only Tunnels and Services can coexist with any of them and omit `visitor-hostnames`.

## Data path

### Passthrough (default)

1. A **Visitor** connects to the **Relay** on any configured TCP listener in `visitor-listeners` (defaults to `["0.0.0.0:443", "[::]:443"]`).
2. One Relay Visitor-intake module owns global admission, trusted direct-or-strict-PROXY tuple resolution, canonical-source admission, the shared intake deadline, ClientHello parsing, routing, permit release, the unauthorized-hostname alert, shutdown cancellation, and rejection/recovery reporting.
3. The Relay buffers enough of the ClientHello to extract SNI.
4. The Relay rejects non-TLS traffic, missing-SNI traffic, and non-ACME application traffic addressed to the **Relay hostname**.
5. The Relay selects a **Tunnel** by **Public hostname**, exact entry before wildcard. If no Tunnel owns it, or if the winning Tunnel sets **Visitor networks** and the canonical Visitor source IP does not match, the Relay sends a best-effort fatal TLS `unrecognized_name(112)` alert under the Visitor's pre-routing admission and a bounded deadline, then closes the connection, before checking for an active Tunnel connection.
6. If that Tunnel has no joined connection eligible to host Visitors, the Relay drops the connection.
7. Otherwise, one Tunnel-framing module writes the canonical Visitor tuple followed by the original encrypted bytes over the selected Tunnel connection.
8. The receiving **Endpoint instance** crosses the same framing seam to validate and consume the tuple before re-reading the forwarded ClientHello, selecting a **Service**, and connecting to the **Local backend**.
9. If no Endpoint Service matches, the Endpoint writes the same best-effort `unrecognized_name(112)` alert into the Tunnel stream and finishes it, and the Relay forwards it to the Visitor, so a Visitor sees the same rejection as in step 5.
10. The Local backend terminates TLS and serves the application.

### Terminate (opt-in per Service)

Steps 1–9 are the same. In step 8, when the matched Service sets `visitor-tls = "terminate"`:

8a. The Endpoint completes the TLS handshake with the Visitor using the Service certificate from that `[[service]]` block's `cert-file` and `key-file` when it has them (manual path), or otherwise from `[acme]` (ACME path); one Endpoint can mix both. With Endpoint ACME the **Endpoint instance** owns one live ACME manager per **Public hostname** on the ACME path for as long as the config keeps that hostname on it (a config reload adds and removes managers), shared across independent Relay-address workers and Tunnel-connection reconnects, and does not block startup on certificate readiness; a hostname without a ready certificate fails closed at the TLS handshake with no fallback to passthrough.
8b. The Endpoint connects to the Local backend in plaintext TCP.
8c. The Endpoint proxies decrypted data between the TLS stream and the plaintext backend connection.

The Local backend receives unencrypted bytes directly and does not need to terminate TLS.

The Tunnel-framing module owns the internal PROXY v2 envelope carried in each WebTransport Visitor stream on both ends. **Backend PROXY v2 emission** remains a distinct per-Service seam and only reuses the PROXY v2 codec internally.

Every Tunnel connection uses ordinary HTTP/3 with ALPN `h3`, required pinned-identity mTLS, and no application 0-RTT, and carries one WebTransport session: the Endpoint's CONNECT to `/v1/tunnel` on stream 0. The Endpoint then opens one Tunnel control stream (kind `0x00`), waits for a valid first snapshot, and joins by offering what it can host. The Relay answers with the roles its current grants allow. Only a connection that may host Visitors then reserves up to 256 idle Visitor credits backed by permits. The Relay opens one WebTransport bidirectional stream (kind `0x01`) per Visitor without a per-Visitor acceptance exchange. Idle credits and active streams share an Endpoint-instance budget, configured by `max-visitor-streams` with a 16,384 default across all connections; one connection can carry up to that budget. A quiet connection can retain 256 permits. Sealed placement on the Relay preserves those reservations for committed streams still in transit. On `drain`, the Endpoint cancels pending acquisition, stops refill and releases idle permits before connection close, while active and application-queued Visitors retain their leases. Datagrams carry [Endpoint links](#private-data-path) and nothing else. The control stream carries JSON Lines: the Relay runtime generation and an optional replacement hint in each `snapshot`, the join, link setup, `drain` and `withdraw`, with no configuration. Every Tunnel connection on one Relay runtime follows one shared snapshot source; Managed mode publishes hints from the Relay input. Static and Managed modes, file-based certificates, and ACME use this same transport.

The `tunnel` module uses the published `web-transport-quinn` crate ([ADR 0017](adr/0017-web-transport-quinn-stack.md)), pinned exactly, on a caller-built `quinn::Connection`, so Runewarp keeps its own endpoint, socket, rustls configuration and credit controller. Core reads and paces the session's datagrams itself. The session carries Visitor bytes as raw bidirectional streams. Both peers bound CONNECT header sections at 16 KiB and use a 64 MiB connection receive window with a 1,250,000-byte stream receive window; see [security](security.md#tunnel-http3-boundary).

The Relay holds the establishment permit through CONNECT, the control stream, the first snapshot and the [join](protocol.md#joining). A joined connection consumes a session slot. Only a host enters its Tunnel pool. A caller-only connection can open links under its grants without receiving Visitor credit or hosting links.

The Relay and Endpoint keep the control stream open for the connection's lifetime. A protocol error closes the session with code 1. The address worker handles reconnection. Each Relay instance keeps its QUIC stateless-reset and connection ID keys on disk, so after a crash its Endpoints leave their dead connections [without waiting for the idle timeout](protocol.md#relay-restart). FIN on a Visitor stream ends one direction, while errors and aborted writes reset streams.

The two sides stop work differently.

- **Endpoint withdrawal** applies to one connection. The Endpoint refuses new flows, retires empty links and sends `withdraw`. The Relay seals placement and sends `drain` when Visitor work, pending link reservations and committed link legs have ended. All withdrawing connections share one shutdown deadline. A protocol failure on one connection leaves the others draining.
- **Relay drain** seals new Visitor and link placement across the Relay. An existing link can still carry new flows until its Endpoints learn of the drain. The Relay sends `drain` separately as each connection finishes its work. The Endpoint waits for local Visitor leases so bytes in flight reach their handlers. The Relay enforces one deadline across all connections.

In either case, revoking a grant still ends the affected work immediately. See [placement withdrawal](protocol.md#placement-withdrawal) and [stream lifecycle](protocol.md#stream-lifecycle).

A replacement hint moves an address to another Relay instance without migrating streams. The address worker keeps at most one candidate Tunnel connection beside the primary. The candidate binds a fresh QUIC socket and runs the production attempt, but the Endpoint side of the Tunnel module checks the first snapshot against the hinted generation, so a candidate that reached the wrong runtime closes before it holds credit. A validated candidate joins as a second active connection. It can offer Visitor credit only after the worker confirms the hint and the Relay grants the Visitor role. Nothing withdraws the old one: it leaves when its runtime drains it or the connection is lost, and the joined connection takes over as primary without a reconnect. The primary's hint watch stops when its control stream ends, so the worker needs no control-stream knowledge. Endpoint assignment convergence and Endpoint readiness stay per address and ignore candidates. [`protocol.md`](protocol.md#candidate-tunnel-connections) owns the full lifecycle.

The credit controller serializes the target update `held → 0 → held` under its state mutex and restores the configured limit to active plus idle permits before returning. The temporary lower target forces Quinn's batched MAX_STREAMS advertisement without granting a target above held permits. Quinn's own locks are separate for each call, so transport completions can interleave. Previously sent credit is irrevocable; the Endpoint tries the budget once on an arrival without idle credit, then resets and stops it before handler work if exhausted. At budget exhaustion, a replacement can reach this guard while the previous handler still retains a finished stream, including under production scheduling. The two stream halves retain the permit until both transport handles drop, lowering the target before the final half releases its handles. [ADR 0007](adr/0007-webtransport-visitor-streams.md) records the API dependency and interleaving argument.

Quinn frees a released stream's transport state after that last update and does not advertise a single replacement below its batching threshold, so after each permit release the controller repeats `held → 0 → held` at once (unless a repeat ran within 100 ms) and then every 100 ms for 60 seconds, matching the QUIC idle timeout. The connection's session task drives these repeats, at most ten per second per connection; withdrawal, `drain` and close stop them. A free after the window's last repeat can still strand one replacement credit until the next release; see [Saturation recovery](protocol.md#saturation-recovery).

Every Relay-opened stream holds QUIC stream credit, so held permits bound the streams whose header or kind is still arriving, and a stalled one blocks neither intake nor drain. The application handoff owns permits, so it cannot accumulate more Visitors than the aggregate budget. Signaling uses the one control stream, independent of Relay-opened Visitor credit. There are no idle Visitor CONNECT requests or slot queues. Relay admission allows 4,096 pending opens and 65,536 active routed streams before Unix fd sizing. When multiple Tunnels have Public hostnames, the Relay also [limits pending placements per Tunnel](protocol.md#relay-admission-and-overload) so one busy Tunnel leaves room for others. Opens wait for credit under the existing five-second deadline without retrying another pool member.

## Private data path

A Forward and `runewarp connect` share one flow opener. [`protocol.md`](protocol.md#endpoint-links) owns the wire format, limits and deadlines.

```mermaid
flowchart LR
    A["Local application"]
    B["Local backend"]

    subgraph C["Calling Endpoint"]
        F["Forward or connect"]
    end
    subgraph R["Relay"]
        P["Caller grant,<br/>paired contexts"]
    end
    subgraph H["Hosting Endpoint"]
        S["Service allow-peers"]
    end

    A --> F
    F <-->|"Endpoint link: QUIC inside Tunnel datagrams"| P
    P <-->|"same opaque packets"| S
    S --> B
```

1. The target `PEER/SERVICE` resolves to one exact Endpoint identity: from a literal `rw1` key or local `[peers]` only for persistent Forwards, and from local `[peers]` ahead of Control's directory for one-shot `runewarp connect`.
2. The caller reuses a proven link to that key, or asks a joined Relay for one. `run` keeps a Tunnel connection to every assigned address and tries them in order. `connect` dials one address at a time and stops at the first that works.
3. The Relay checks the caller grant, offers the link to one joined connection of the exact key, and pairs one datagram context on each side. From then on it only changes the context ID on each packet.
4. The two Endpoints run QUIC with TLS 1.3 inside that pair. Each pins the other's exact key. Both then prove that a full-size packet crosses in their direction before any flow opens, and keep proving it while flows run.
5. Each TCP connection or UDP conversation becomes one flow. It names its Service inside the link, so the Relay never sees the name. The host checks `allow-peers` before it contacts a backend.

A flow stays on the link it started on. If the Relay or the link goes away, the flow ends and the next connection sets up a new link, through another Relay if needed. Nothing is replayed.

Links share the Tunnel connection with Visitors. Their packets are QUIC datagrams, which Quinn sends ahead of stream data, so one pacer per connection holds all of them to 80% of the path's estimated rate and drops the excess. That leaves room for Visitor streams and the control stream whatever the links carry. The link's own QUIC treats a drop as congestion and slows down. The pacer never fills the congestion window, so `tunnel` wraps Quinn's Cubic to let the window grow while half of it is in use, and asks again within a second when congestion makes Quinn doubt the path's packet size. See the [pacing research](research/tunnel-datagram-pacing.md).

## Trust model

| Trust boundary | Design |
| --- | --- |
| **Relay hostname** | Identifies the public Runewarp Relay, not the operator application |
| **Relay certificate** | Protects the Tunnel listener and is validated by the Endpoint; supplied by `[acme]`, `runewarp relay cert`, or operator files (`cert-file`/`key-file`); operator files are re-read on each [config reload](configuration.md#config-reload) and served to new handshakes through a swappable certificate resolver, while established Tunnel connections keep theirs |
| **Exclusive CA trust (`ca-file`)** | Optional PEM bundle replacing system roots for every Runewarp peer the process dials over TLS (Relays and Control on `run`; Control on `relay`); every cert in the bundle acts as a trust anchor |
| **Endpoint identity** | Pinned public-key identity (`identity-key`) used to authenticate the Endpoint to the Relay and Control; each Tunnel may authorize one or more of them |
| **Caller grant** | A caller key in `tunnel[].allow-peers`, or in Control-published `allow_peers`, that lets it open Endpoint links to that Tunnel's hosts. Part of the **Authorization snapshot** |
| **Service `allow-peers`** | The host's own list of callers per Service, checked on every flow. Only local config can set it, so neither the Relay nor Control can grant access to a Service |
| **Public hostname authorization** | Owned by the current **Authorization snapshot**: static `tunnel[].visitor-hostnames`, loaded at startup and on each [config reload](configuration.md#config-reload), or Control-published snapshots in **Managed mode** |
| **Authorization snapshot** | Immutable Relay-owned set of Public-hostname routing and trusted Endpoint identities; Public-hostname routing and QUIC Endpoint-identity handshake admission consult the same current snapshot. Static snapshots have no Tunnel ID; managed snapshots carry Tunnel IDs as pool continuity keys |
| **Managed session** | Authenticated Control relationship for versioned full-input snapshots, full **Managed state documents**, and the one-way **Managed drain**; separate from Relay readiness, Visitor traffic, and **Tunnel connections** (see [`managed.md`](managed.md)) |
| **Service certificate** (file-based) | Operator-supplied `service[].cert-file` and `service[].key-file` on a Terminate-mode `[[service]]` block; re-read on each [config reload](configuration.md#endpoint-reload) and served to new Visitor streams, while open streams keep theirs |
| **Service certificate via Endpoint ACME** | Automatically provisioned by the configured ACME CA (Let's Encrypt by default) via `[acme]` in `config.toml` for exact **Public hostnames** of terminating Services without their own files (under local routing) or exact `acme` Hostname assignments targeting opted-in Terminate-mode Services gated on live hosting authority (under Managed assignment-only routing); `acme-tls/1` challenge traffic for those hostnames is routed through the Relay to the Endpoint like ordinary Visitor TLS |

The Endpoint validates the Relay certificate through typed system trust or an exclusive CA bundle. Exclusive-CA attempts do not load or combine system roots. The Relay authenticates a pinned **Endpoint identity** from the Endpoint's ECDSA P-256 public key alone. The Endpoint builds its certificate in memory from its one key file on each attempt, and the Relay ignores every certificate field except the public key ([ADR 0009](adr/0009-identity-is-a-pinned-public-key.md)).

In **Static mode**, the Relay loads its **Authorization snapshot** from `[[tunnel]]` at startup and replaces it on each `SIGHUP` [config reload](configuration.md#config-reload), and `runewarp run` starts one address worker per configured **Relay address**, with 1 to 256 addresses after CLI overrides. In **Managed mode**, Control replaces the same complete authorization or assignment inputs. Relay replacement commits routing and handshake admission together (see [Live authorization replacement](#live-authorization-replacement)); Endpoint replacement adds, Retires, or re-adopts address workers without duplicate dialing. Managed assignments allow 0 to 256 Relay addresses; the shared production ceiling bounds assigned-address fanout in both modes.

Static and Managed Endpoint address workers cross the same production Tunnel-connection-attempt module. That module owns ordered DNS selection, per-attempt trust and Endpoint-identity reload, QUIC establishment, the WebTransport session and join, typed attempt and connection-end classification, and lifecycle reporting context. DNS is its only internal seam: the runtime uses the system resolver and deterministic tests use scripted results. The Address worker remains the sole owner of retry jitter, delay reporting, waiting, and reset.

Each Managed runtime maintains one mutually authenticated HTTP/2 **Managed session**. Its successful downlink supplies a Control-issued UUIDv7 incarnation in `runewarp-session-id`, validated before snapshot acceptance and echoed on every state PUT. Reconnect replaces the incarnation while preserving last-applied input in memory. The full apply, readiness, convergence, Retiring, Control-loss, and drain contract is in [`managed.md`](managed.md).

### Live authorization replacement

A Managed apply and a Static config reload run one Relay commit. The candidate is validated beside the live **Authorization snapshot**; a Static candidate that is equivalent to it (the same grants, identities, `http-redirect` and `visitor-networks` per Tunnel, in any order or spelling) commits nothing. Otherwise the commit swaps the snapshot for routing and handshake admission together, then:

- closes every Tunnel connection of an Endpoint identity that keeps no role, neither hosting nor calling, with `authorization revoked`; that identity's new handshakes are refused. An identity that keeps one role keeps its connections and loses only the other role's work
- retires both legs of every affected committed Endpoint link and fails affected link requests under the pool write lock before publishing the new snapshot (stopping new Flows and local datagram forwarding immediately), cancels affected pending link setups (including unanswered and accepted-but-uncommitted offers) atomically with the snapshot swap, and awaits release of the cancelled pending link reservations and setup work after releasing the pool lock so unrelated links, other callers on the same host, authorized reverse directions, Visitors and drains continue without interruption, and serialized commits prevent an immediate identical regrant from resurrecting old pending work
- rebuilds the Tunnel pools and moves surviving hosts into the pools their Endpoint identities map to. Connections with only a caller grant stay outside the pools. Managed pools are rematched by **Tunnel ID**; Static Tunnels have no ID, so every Static pool is new. A moved connection keeps its live Visitors, load, admission permit and lifecycle, but its pool's round-robin position and member numbering restart
- cancels affected pending Visitor placements (including queued Tunnel stream opens), active Visitor streams (ending new requests over existing HTTP/1.1, HTTP/2, or WebSocket connections), and in-flight HTTP redirects atomically with the snapshot swap, then releases the pool lock and awaits closure and release of those forwarding resources before the commit returns. Placed Visitor streams reset only when their concrete Public hostname no longer maps to the Tunnel of the Endpoint identity serving them, or their canonical source falls outside that Tunnel's `visitor-networks`. Exact entries win over wildcards in both directions ([ADR 0012](adr/0012-single-label-wildcard-public-hostname-authorization.md)): adding an exact hostname under a wildcard moves only that hostname's streams, removing it moves them back to the wildcard's Tunnel, and an exact-match Tunnel with no live connection never falls back to the wildcard. A change to `http-redirect` alone touches no Tunnel connection or TLS Visitor stream, cancelling only in-flight HTTP redirects for the affected scope. Unrelated Public hostnames on the same Relay, private Endpoint links, and graceful drains continue without interruption, and serialized commits prevent an immediate identical regrant from resurrecting withdrawn work
- keeps a merged pool's connections even when they exceed the per-Tunnel connection limit; new registrations for that Tunnel are refused until it is back under the limit

A Visitor that was routed under the previous snapshot but not yet placed when a non-equivalent commit lands is refused as `unauthorized_hostname`, even when the new snapshot still authorizes its hostname. Tunnel registration holds the pool layout while it inserts, so a connection registering during a commit lands in the new pools. Once a commit acquires the commit lock, pool realignment, local cleanup waiting, and Managed post-commit announcements finish atomically even if the Control session disconnects mid-apply, preventing orphaned pool members or forgotten cancelled work on reconnect. In Managed mode, the Relay emits session-bound `completed_change_seq` only after that commit returns; see [Ordered withdrawal completion](managed.md#ordered-withdrawal-completion). A Static reload leaves **Relay readiness** to the certificate gate; first-success readiness is Managed-only. Once shutdown starts, pending Static reloads are discarded, and a commit already in progress finishes. Automated tests verify this withdrawal boundary (queued placement, HTTP redirects, TCP, WebSocket, HTTP/2, unrelated hostnames, pending and committed private TCP and UDP Endpoint links, distinct permitted and denied Services, reverse directions, other callers on the same host, drains, immediate identical regrant, disconnect before, during, and after apply, reconnect with equal Revision, stale session and overlapping generation rejection, and repeated withdrawal after regrant) against local in-process Relay, Endpoint, and Control fixtures; live verification against a deployed Control server is separate from those fixture runs.

### Live Service replacement

An Endpoint instance holds its validated Services and their Terminate-mode TLS configs as one **Services snapshot**. Every Tunnel connection of the instance shares it, in both modes. A `SIGHUP` [config reload](configuration.md#endpoint-reload) builds a candidate off the async worker: it re-reads `config.toml` and every Service's `cert-file` and `key-file`, then swaps the snapshot whole, or rejects the candidate and keeps the running one. With `[acme]`, each Endpoint ACME hostname has its own runtime, and its TLS configs, whose resolver picks up each certificate the runtime issues or renews, carry over into the new snapshot while the hostname stays. The reload builds runtimes for added hostnames before it applies anything, starts them beside the swap, and stops the renewal tasks of removed hostnames, waiting for each to end.

With local routing permission, each Visitor stream loads the snapshot once, when the Endpoint accepts it, and holds it until the stream ends:

- a stream open before the swap finishes on its old Service: its backend, TLS mode, `visitor-tcp-proxy-protocol` setting and Terminate-mode certificate
- a stream accepted after the swap selects its Service from the new snapshot, so a removed hostname is rejected as `no_service`
- a Service reload lets existing Visitor streams finish. A change to the roles the Endpoint offers triggers a fresh join before the Relay places newly offered work

Peer flows follow [Service access rules](configuration.md#endpoint-reload). Removing a caller, Service or transport ends affected flows immediately. Changing only a backend leaves established flows on the old backend.

A Static Endpoint's reload also replaces its configured Relay addresses through the address controller, in the same apply as the Services snapshot. The controller adds and retires workers by address, as a Managed assignment does, but without its convergence acknowledgement:

- a kept address keeps its worker and Tunnel connections
- an added address starts a worker that dials it
- a removed address's worker stops dialing and withdraws each live Tunnel connection. Committed Visitors and admitted flows can finish within `graceful-shutdown-duration` from the reload. Fast shutdown closes the connections immediately
- adding a removed address back while it is still withdrawing starts a fresh worker beside the withdrawing one, since a withdrawal cannot be undone

A Managed Endpoint takes its Relay addresses from Control, so a reload never changes them.

Once shutdown starts, pending Endpoint reloads are discarded; a reload that has already begun applying finishes.

## Relay certificate lifecycle

Relay ACME installs ordinary-serving and TCP challenge resolver wrappers at initial bind. The certificate controller keeps a validated immutable Relay certificate snapshot while one local process-held owner drives ACME. Takeover requires actual owner exit, the stable exclusive lock and a fresh consumed challenge-route observation. Interrupted orders may be retried. Cache generations and separate serving exports are atomically published and synced; failed activation retains the snapshot through finite recovery, then stops admission in certificate maintenance. The [Relay certificate guide](relay-certificates.md#relay-acme-ownership) owns the controller interface, caller lifetime budgets, route evidence, storage contract and sequential migration requirements.

## Operational boundaries

- Visitor intake, QUIC handshakes, Relay ACME challenge handshakes, stream opening, active streams, and Endpoint stream handlers are bounded; overload rejects the newest work
- the Relay serves its Visitor and Tunnel listeners fairly, and its finished intake and handshake tasks are removed while it runs
- each effective **Relay address** has an independent connection and retry lifecycle, so one failure does not tear down healthy connections to other addresses
- the daemon resolves every address for each **Relay hostname**, deduplicates and interleaves address families starting with the first answer's family, rotates the start position within each family on retries, and races at most two QUIC handshakes at a time (250 ms stagger, 10 s overall budget) over family-specific UDP sockets (`IPV6_V6ONLY` on IPv6) with no cached family preference; Managed replacement candidates walk the candidate list in order through the generation check without racing
- availability depends on the requested work. Visitor placement needs a joined member accepting Visitors. Private calls need an eligible peer host for the exact key. A live caller-only connection provides neither
- a placed stream stays on its selected **Tunnel connection** and is never migrated
- Static and Managed modes are mutually exclusive startup shapes; switching requires configuration replacement and process restart
- a Static daemon emits **Endpoint readiness** once, on its first join. A Managed daemon reports **Endpoint assignment convergence**. A managed `runewarp connect` reports its own session without waiting for convergence
- optional **Relay readiness** reports ingress admission only, not Tunnel coverage or application health
- optional Prometheus [metrics](metrics.md) are per runtime, read only atomics on scrape, and never gate serving: a metrics bind failure only disables metrics
- optional OTLP [traces](traces.md) are per process: spans go to a bounded queue that drops when full, a background thread exports them, and the log formatter never sees them, so trace export never gates serving or changes text log lines; JSON lines inside a sampled span add only its `trace_id` and `span_id` (see [traces](traces.md#logs))
- graceful shutdown seals placement and gives existing work a bounded opportunity to finish. Fast shutdown closes the connections immediately
- Visitor TLS passes through by default. Public ingress to plain HTTP backends requires Terminate mode
- the opt-in HTTP redirect listener is the only plaintext Relay listener for Visitors; it redirects authorized Public hostnames whose Tunnel has `http-redirect` on to HTTPS from the current Authorization snapshot, never forwards through a Tunnel, and stops at once on shutdown or drain ([ADR 0013](adr/0013-relay-http-redirects-are-local-only.md))

[`protocol.md`](protocol.md) is canonical for exact wire ordering, limits, deadlines, retry, placement, and shutdown behavior. [`managed.md`](managed.md) owns Managed-session limits and reconciliation behavior.

## Capacity and process resources

Both static and Managed Endpoint runtimes prepare one shared effective Visitor budget before address workers start. Unix startup attempts to raise the soft fd limit to hard through `rlimit`, respecting macOS's kernel ceiling, then clamps Visitor capacities when necessary. It reserves 512 descriptors plus Endpoint endpoint headroom. One active Visitor normally owns one backend TCP socket on the Endpoint. Forwards and peer Services share a second budget of the same size, and a low fd limit is split evenly between the two. On the Relay, pre-routing intake, pending stream opens and active routed proxies each own separate Visitor TCP sockets; sizing includes all three, despite intake permits being released before stream opening. Relay clamping distributes the available descriptors proportionally across those stages without raising any fixed maximum. See [configuration](configuration.md#file-descriptor-capacity) for exact arithmetic, low-limit behavior and operator guidance.

The [capacity benchmark](research/visitor-capacity-benchmark.md) uses real role runtimes and counts working Visitors. The 64 MiB connection and 1,250,000-byte stream receive windows bound unread transport bytes, not whole-process memory. Per-Visitor proxy buffers, task and stream state, TLS and TCP buffers add costs. Shared receive credit can be retained by slow readers and stall unrelated Visitors or signaling. A larger Visitor budget increases possible resource use; neither fd sizing nor finite QUIC windows provide per-stream fairness or a process RSS cap.

Unpaced Visitor bursts can lose or delay connections in the kernel listen queue before the Relay accepts them. Each Visitor listener requests a backlog of 4,096 instead of Tokio's default 128, sized from a 2,000-Visitor burst and Linux's default `net.core.somaxconn`; the HTTP redirect listener keeps 128. Linux clamps the backlog to `net.core.somaxconn` (default 4,096), and overflow drops handshake packets, so connects wait for SYN retransmission. macOS clamps it to `kern.ipc.somaxconn` (default 128), and overflow resets connections. See [Prepare DNS and the network](usage.md#1-prepare-dns-and-the-network). The bounded attribution is in [Burst loss attribution](research/visitor-capacity-benchmark.md#burst-loss-attribution). The recorded runs do not establish high-load reliability, and further stress and performance work is outside the current alpha scope.
