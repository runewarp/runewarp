# Managed session protocol

This is the Core contract for **Managed mode**: how a Runewarp **Relay** or **Endpoint instance** talks to a **Control** service, applies versioned full-input snapshots, and reports its state, including the successfully applied opaque revision.

> [!TIP]
> Running a Managed Endpoint against an existing Control? You need only the [Managed mode walkthrough](usage.md#managed-mode-connect-to-a-control) and the [configuration reference](configuration.md). This document is the wire contract for Control implementers.

Use it when you implement a compatible Control service or integrate Core runtimes with one. Operator config keys live in [`configuration.md`](configuration.md). Tunnel wire behavior stays in [`protocol.md`](protocol.md). Trust boundaries are in [`security.md`](security.md). System shape is in [`architecture.md`](architecture.md). Domain terms are in [`GLOSSARY.md`](../GLOSSARY.md).

This document describes what Core implements today. Product policy (lifecycle labels, persistence, certificate issuance, identity cardinality) is out of scope and called out explicitly.

## Contract at a glance

- **Audience:** Control implementers and Core runtime integrators
- **Session:** one mutually authenticated HTTP/2 connection per Relay or Endpoint runtime
- **Downlink:** one role-specific SSE stream carrying versioned full snapshots, with one required `runewarp-session-id` response header echoed on every state PUT
- **Contract marker:** exactly one `runewarp-contract: 2` header on the events request and on its success response, required both ways before admission or apply
- **Relay runtime generation:** exactly one canonical lowercase hyphenated UUIDv7 `runewarp-relay-generation` header on `GET /v1/relay/events`, binding the running Relay instance before Control allocates a session or sends authorization; kept identical across reconnects within one process, fresh on restart, and omitted on Endpoint events and state PUTs
- **Endpoint session role:** exactly one `runewarp-endpoint-role` header (`hosting` for `runewarp run`, `caller` for `runewarp connect`) on `GET /v1/endpoint/events`, omitted on Relay events and state PUTs; an occupied hosting slot returns `409`, which Core retries up to a bounded consecutive attempt limit before exiting cleanly without displacing the incumbent
- **Managed state document:** a full role state document carrying the applied revision, sent after each successfully handled snapshot and when a reported fact changes, at most once per second; Managed Relays also emit `completed_change_seq` after finishing local authorization and forwarding cleanup for a snapshot carrying `change_seq`; live hosting Endpoint sessions also carry the complete opted-in Service inventory (`services`) and refresh every 30 s by default while Relay and caller sessions send no periodic refresh
- **Role inputs:** Relay authorization (hosting and caller grants) and Endpoint routing policy, ordered Relay addresses and optional peer directory use separate schemas
- **Sessions per key:** Control must accept several simultaneous sessions under one identity, such as a daemon and each `runewarp connect`, and keep their reports apart by session ID
- **Failure model:** protocol or reporting failure replaces the session; reconnect retains last-applied in-memory state after the first successful apply

## Related documentation

| Document | What it owns |
| --- | --- |
| [`architecture.md`](architecture.md) | System shape, data paths, and trust model |
| [`protocol.md`](protocol.md) | Tunnel/QUIC wire behavior and stream lifecycle |
| [`sse.md`](sse.md) | SSE profile of the downlink |
| [`security.md`](security.md) | Authentication and revocation boundaries |
| [`configuration.md`](configuration.md) | Root `control`, `ca-file`, identity keys, and validation |
| [`usage.md`](usage.md) | Operator workflows for Static and Managed setup |
| [`GLOSSARY.md`](../GLOSSARY.md) | Canonical domain vocabulary |
| [`roadmap.md`](roadmap.md) | Forward-looking work outside this implemented contract |

## Domain boundary

| Term | Role in managed mode |
| --- | --- |
| **Control** | HTTPS service that publishes desired inputs and observes applied revisions |
| **Control address** | DNS hostname with optional port; HTTPS is mandatory and inferred |
| **Managed mode** | Startup-selected shape when an effective Control address is present |
| **Managed session** | Authenticated live relationship between one Relay instance or Endpoint instance and Control for versioned snapshots and **Managed state documents**; Core implements it as one mutually authenticated HTTP/2 connection behind the `ManagedSession` domain seam |
| **Relay instance** / **Endpoint instance** | Running processes that open a Managed session; they still own the data-path listeners and Tunnel connections |
| **Tunnel connection** | QUIC data-path session between Endpoint instance and Relay instance; separate from the Managed session |
| **Authorization snapshot** | Relay-side Public-hostname routing plus trusted Endpoint identities applied from Control; managed tunnels are keyed by **Tunnel ID** |
| **Tunnel ID** | Control-owned opaque identifier for one managed Relay **Tunnel**; continuity key for live pools; absent in static mode |
| **Managed state document** | Complete current state a Managed Relay instance or Endpoint instance sends with `PUT .../state`, carrying its applied **Revision** and current role facts |
| **Endpoint assignment convergence** | Endpoint aggregate of whether assigned Relay addresses are Connected (separate from the reported revision) |
| **Retiring** | Connected address removed from assignment intent: reconnect stops; live Tunnel connection stays until remote Relay closure, process shutdown, or a worker-budget close |
| **Relay readiness** | Ingress-admission signal; gated on first successful Relay input apply in managed mode |
| **Managed drain** | One-way, bounded drain of a running Managed Relay instance, requested by `drain: true` in its input; the Relay instance keeps running and reporting until the process is terminated |
| **Reported quiescence** | A draining Relay reports zero `visitors` after all TCP Visitors and committed Endpoint link legs have finished |
| **Withdrawal completion** | Session-bound ordered evidence (`completed_change_seq`) a Managed Relay emits only after both affected public Visitor work and private Endpoint link forwarding end locally for that ordered change |

Visitor TLS and Tunnel QUIC traffic never share the Control connection.

## Mode selection and configuration

Managed mode is enabled when an effective Control address is present after config and CLI preparation. There is no separate boolean.

| Concern | Behavior |
| --- | --- |
| Config key | Root `control` in `relay.toml` or `config.toml` |
| Runtime override | `runewarp relay --control` / `runewarp run --control` (runtime commands only) |
| Precedence | CLI flag, then config |
| Address shape | DNS hostname with optional port; default port `443`; schemes, paths, and IP literals rejected |
| Trust | System roots by default, or exclusive PEM bundle via root `ca-file` / `--ca-file` (no implicit default CA path; on `run`, `ca-file` governs both Control and Relays) |
| Static exclusivity | Managed Relay forbids `[[tunnel]]`; Managed Endpoint forbids `relays` and `--relays` |
| Relay identity | Managed Relay requires a valid key at `identity-key` in `relay.toml` (or `--identity-key` / `RUNEWARP_RELAY_IDENTITY_KEY`). The default `$XDG_DATA_HOME/runewarp/relay-identity.key` is created on first start when missing; an explicit path must exist. Create it ahead with `runewarp identity init --identity-key <path>` to register its fingerprint first |
| Endpoint identity | Managed Endpoint reuses `identity-key` in `config.toml` (or `--identity-key` / `RUNEWARP_IDENTITY_KEY`; defaults to `$XDG_DATA_HOME/runewarp/identity.key`, created on first start when missing) for Tunnel and Control mTLS |
| Mode switch | Static↔managed requires config replacement plus process restart; no in-process switch or static fallback |
| Restart | Applied input and revision are memory-only; a fresh process waits for a new first snapshot |

Relative `ca-file` and `identity-key` paths in TOML resolve from the selected config file; paths from flags and environment variables resolve from the current working directory. Omitted identity paths use the XDG defaults in [`configuration.md`](configuration.md). The two roles keep separate key files, so a Relay and an Endpoint on one host never share an identity fingerprint. See [Run a Managed Relay](usage.md#run-a-managed-relay) for creating the Relay key.

## Trust and identities

| Plane | Credential | Purpose |
| --- | --- | --- |
| Control (Relay role) | Relay identity key at `identity-key` in `relay.toml` | Authenticates the Relay to Control |
| Control (Endpoint role) | Endpoint identity key at `identity-key` in `config.toml` | Authenticates the Endpoint to Control |
| Control TLS trust | System roots (default) or root `ca-file` / `--ca-file` | Validates the certificate Control presents |
| Tunnel listener | Relay certificate (`[acme]` or `cert-file`/`key-file`) / Endpoint identity | Unchanged data-path trust; separate from Relay identity |

**Relay identity** is not the **Relay certificate**. Core validates and loads the Relay identity key, and creates it only when the defaulted path is missing on first start; it never rotates or watches it. Core builds each role's identity certificate in memory from its key; Control admits it by SPKI fingerprint alone, without CA chain checks. Each Managed Relay and Managed Endpoint records its SPKI identity fingerprint at startup. On each new Managed-session connection attempt (and on Managed Endpoint `SIGHUP` reload or Tunnel reconnect), Core reloads trust roots (`ca-file` or system) and rebuilds the in-memory certificate, permitting Control/Relay CA updates and same-SPKI certificate regeneration without a restart, while refusing any key whose SPKI fingerprint differs with an actionable restart requirement. No new Managed stream is opened under a changed identity, and no prior authorization or grants are carried onto another identity. Changing a Managed process's identity requires restarting the process, which then waits for fresh Control input before serving or dialing traffic.

## Transport contract

Each Managed session:

1. Dials the Control hostname over TLS 1.3 with ALPN `h2` only (no HTTP/1.1 fallback) and the hybrid post-quantum key exchange group X25519MLKEM768 only. A Control TLS terminator without TLS 1.3 or X25519MLKEM768 fails the handshake, and the session logs that Control's TLS terminator must support it. See [ADR 0016](adr/0016-controlled-links-require-hybrid-key-exchange.md).
2. Presents a certificate built in memory from the role identity key and validates Control through the configured trust mode.
3. Opens exactly one role-specific SSE downlink on that connection, sending exactly one `runewarp-contract: 2` header. A Relay also sends exactly one canonical UUIDv7 `runewarp-relay-generation` header (and no `runewarp-endpoint-role`); an Endpoint sends exactly one `runewarp-endpoint-role` header (`hosting` or `caller`, and no `runewarp-relay-generation`).
4. Validates exactly one `runewarp-contract: 2` and exactly one canonical UUIDv7 `runewarp-session-id` response header before reading snapshots or applying input.
5. Sends every state document with that exact ID on additional HTTP/2 streams of the same connection.
6. On any downlink or state-document failure, closes the entire HTTP/2 connection before reconnecting.

Core does not follow redirects, honor `Retry-After`, or attach hostname selectors to requests, and never attaches a runtime-instance ID to Endpoint requests. The credential and role path select the input. On Relay events open, `runewarp-relay-generation` binds the running Relay process before Control sends grants; the session incarnation (`runewarp-session-id`) only correlates reports to the accepted downlink.

## Paths

| Role | Method | Path | Success | Notes |
| --- | --- | --- | --- | --- |
| Relay | `GET` | `/v1/relay/events` | `200` + `Content-Type: text/event-stream` (optional charset) + one `runewarp-session-id` + one `runewarp-contract: 2` | Core sends `Accept: text/event-stream`, which Control ignores, one `runewarp-contract: 2`, and one canonical UUIDv7 `runewarp-relay-generation` (no `runewarp-endpoint-role`); empty body |
| Endpoint | `GET` | `/v1/endpoint/events` | same | Core sends `Accept: text/event-stream`, which Control ignores, one `runewarp-contract: 2`, and one `runewarp-endpoint-role` (`hosting` or `caller`, no `runewarp-relay-generation`); empty body |
| Relay | `PUT` | `/v1/relay/state` | `204` with empty body | `Content-Type: application/json` + one `runewarp-session-id`; Relay state document |
| Endpoint | `PUT` | `/v1/endpoint/state` | same | `Content-Type: application/json` + one `runewarp-session-id`; Endpoint state document |

Core uses no other paths, including the pre-release `/v1/server/*` and `/v1/client/*`. The pre-release input fields `public_hostnames`, `client_identities`, and `server_addresses` are unknown fields that Core skips, so a snapshot that carries them without `visitor_hostnames`, `allow_hosts`, or `relays` fails validation as missing those fields. Core never emits the pre-release Endpoint state field `servers`.

SSE status `204`, redirects, other non-success statuses, missing `Content-Type`, wrong media types and a missing, repeated or different `runewarp-contract` all fail the session and trigger reconnect. A state write that is not exact `204` with an already-ended empty body also fails the session and triggers reconnect.

## Contract marker

`runewarp-contract: 2` names the Managed contract both sides implement. Core sends exactly one on every events request. Control must check it before admitting the session or allocating a session ID, and must send exactly one on the success response. Core checks the response before it reads a snapshot. An absent value, a repeated header, a comma-joined list or any other value fails the session on either side. Core distinguishes confirmed contract incompatibility on a `200` event-stream response (missing, duplicate, or mismatched header) from ambiguous transport or non-`200` server errors in its failure diagnostic without logging the received header value, and never negotiates or falls back to marker `1`. The marker carries no authority and negotiates nothing: each side accepts exactly one value. State PUTs carry no marker, because the session ID already ties them to the admitted downlink. The executable fixture cases are in [`contract-markers.json`](../tests/fixtures/v1-managed/contract-markers.json); fixture tests verify Core's wire behavior against stand-in servers, separate from live Control verification.

## Relay runtime generation binding

A Managed Relay binds its **Relay runtime generation** when it opens `GET /v1/relay/events`, before Control can allocate a session or send authorization grants. Waiting for the first `PUT /v1/relay/state` arrives too late to identify which Relay process could have consumed a grant.

- Core sends exactly one `runewarp-relay-generation` header on every `GET /v1/relay/events` request, carrying the process's canonical lowercase hyphenated 36-character UUIDv7 (RFC 4122 variant), the same value it sends on Tunnel control-stream snapshots and in `PUT /v1/relay/state` bodies.
- Within one running Relay process, every reconnect sends the exact same `runewarp-relay-generation` value while receiving a fresh `runewarp-session-id`. Process restart mints a fresh `RelayRuntimeGeneration`.
- Core never sends `runewarp-relay-generation` on `GET /v1/endpoint/events` or on `PUT .../state`. State PUTs stay bound to the admitted downlink via `runewarp-session-id`, and the Relay state body carries `generation`.
- Control must validate `runewarp-relay-generation` on `GET /v1/relay/events` before admitting the session, allocating a `runewarp-session-id`, or sending the first snapshot. Missing, duplicate, comma-joined, uppercase, unhyphenated, non-UUIDv7, wrong-variant, or otherwise invalid values must be rejected with an empty `400`. Conflicting generation identities (such as a different Relay identity claiming a generation already bound to another Relay identity) must be rejected with an empty `409`, without allocating a session or streaming snapshots.
- `runewarp-relay-generation`, `runewarp-contract: 2`, mTLS identity, the original HTTP/2 connection, and `runewarp-session-id` are distinct. The generation grants no authentication or authorization authority and is never substituted for session incarnation binding.

The executable header fixture cases are in [`relay-generation-headers.json`](../tests/fixtures/v1-managed/relay-generation-headers.json). Fixture tests verify Core and stand-in Control behavior against those cases, separate from live Control verification.

## Endpoint session role declaration

A Managed Endpoint declares whether it is opening a hosting daemon session or an independent caller session when it opens `GET /v1/endpoint/events`, so Control can enforce one active hosting slot per Endpoint identity while admitting concurrent caller sessions under the same identity key.

- Core sends exactly one `runewarp-endpoint-role` header on every `GET /v1/endpoint/events` request: `hosting` from `runewarp run`, and `caller` from `runewarp connect`.
- Core never sends `runewarp-endpoint-role` on `GET /v1/relay/events` or on `PUT .../state`. State PUTs stay bound to the admitted downlink via `runewarp-session-id`.
- Control must validate `runewarp-endpoint-role` on `GET /v1/endpoint/events` before admitting the session, allocating a `runewarp-session-id`, or sending the first snapshot. Missing, duplicate, comma-joined, uppercase, whitespace-padded, or unknown values must be rejected with an empty `400`.
- Control may allow at most one live `hosting` session per Endpoint identity while allowing any number of simultaneous `caller` sessions under that same identity. When a `hosting` slot is already occupied, Control rejects the competing `hosting` events request with an empty `409` without displacing the incumbent session or allocating a session ID.
- On `GET /v1/endpoint/events` for a `hosting` session, Core distinguishes `409 Conflict` from generic retryable failures. Core retries with the standard reconnect backoff up to a finite consecutive attempt limit (5 consecutive attempts by default; the counter resets once a session is admitted). Once the limit is exhausted, `runewarp run` shuts down cleanly and exits nonzero with an actionable error instead of retrying forever. `runewarp connect` (`caller`) and `runewarp relay` keep generic retryable handling for `409`.
- `runewarp-endpoint-role` grants no authentication or authorization authority. Static-mode `runewarp run` processes open no Managed session and remain usable alongside Managed sessions.

The executable header fixture cases are in [`endpoint-role-headers.json`](../tests/fixtures/v1-managed/endpoint-role-headers.json). Fixture tests and black-box process tests against stand-in Control servers verify Core's wire behavior and concurrency handling, separate from live Control verification.

## Session incarnation

Control mints a fresh UUIDv7 for every admitted Relay or Endpoint downlink, including reconnects on the same process or HTTP/2 connection and after Control restart. It sends exactly one `runewarp-session-id` response header on a successful events GET. The value must be lowercase, hyphenated, 36-character UUIDv7 with the RFC variant, for example `01928f3e-7b6a-7c3d-8e4f-0123456789ab`. Missing, duplicate, comma-joined, uppercase, other-version and other noncanonical forms fail the connection before Core accepts snapshots, applies input or sends state. Validation remains inside the existing 60-second connection/first-snapshot deadline and reconnect policy. There is no compatibility fallback.

Every state PUT echoes exactly one `runewarp-session-id` for that successful downlink, including fact changes, repeated revisions and the first report after reconnect. The connection owns this value; retaining an applied revision never retains the old ID. Control must atomically compare the exact incarnation before revision, generation or report mutation, while preserving identity, role and source-connection checks. A missing, malformed, duplicate, stale or nonmatching request ID receives an ended empty `409` without modifying or closing the current session. Ordinary malformed-report handling may use `400`; a stale ID must never close a current recipient for an unknown revision.

The incarnation identifies a session, not a process. It grants no authentication, authorization, timestamp ordering, replacement or rollout authority. It belongs in HTTP headers, outside the revisioned input and report bodies, so snapshot revisions remain unchanged. UUIDv7 reveals its mint time and must not be treated as a secret. Compatible Control, Relay and Endpoint versions must upgrade together; older peers cannot bypass the requirement. Static mode has no Managed-session handshake and keeps its existing behavior.

## SSE framing

The downlink follows the [SSE profile](sse.md), which owns framing, the line and event-type limits, keepalive and silence timing, delivery, and versioning. Downlink specifics:

- accumulated event data, and so a complete snapshot, is capped at **4 MiB**
- the first-snapshot deadline starts at connection start, so it also bounds dial, TLS, and opening the SSE request
- missing required snapshot fields, an empty revision, invalid JSON, and input limit violations fail the session like framing errors do

Every v1 data event must be `event: snapshot`. The first data event on every connection must be a snapshot. V1 never emits patches.

### Snapshot envelope

```json
{
  "revision": "<non-empty opaque string>",
  "input": { }
}
```

`revision` uses the same opaque-string rules as **Tunnel ID**: non-empty, at most 128 Unicode scalars, no ASCII whitespace or control characters. Core compares equality only.

Core ignores unknown JSON fields except inside `routing`, where it rejects unknown fields to avoid dropping a restriction. A known field repeated in one `input` object or Tunnel entry is rejected. Every field the contract requires must be present.

Version policy: within one contract marker, Control may add only fields an older Core can safely ignore, and Core adds fields per [Mirroring Static config](#mirroring-static-config). An incompatible change is a coordinated cutover. It needs its own explicit decision, changes the contract marker before either side accepts the new form, and upgrades Control, Relays and Endpoints together. The paths stay `/v1/`. Marker `1` was the first such cutover ([ADR 0020](adr/0020-coordinated-v1-cutover-and-contract-markers.md)), and marker `2` is the current cutover ([ADR 0022](adr/0022-managed-contract-marker-2.md)). Neither decision authorizes a later break.

### Relay `input`

```json
{
  "tunnels": [
    {
      "id": "<opaque Tunnel ID>",
      "visitor_hostnames": ["app.example.com"],
      "allow_hosts": ["rw1faak775mpuxjhy0f9j99ma4yfcqjx3t83x4ummcpydzk0zdtehhsxsqd7a"],
      "allow_peers": ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"],
      "http_redirect": true,
      "visitor_networks": ["203.0.113.0/24", "2001:db8::/32"]
    }
  ],
  "replacement_generation": "01928f3e-9c1d-7fed-9cba-9876543210fe",
  "drain": true,
  "change_seq": 42
}
```

Rules (as implemented):

- `tunnels` is required and may be `[]`
- each entry requires non-empty `id` and non-empty `allow_hosts` (no singular aliases), plus `visitor_hostnames`, `allow_peers` or both; the v0.3 names `hostnames` and `authorized_identities` are unknown fields that Core skips
- `visitor_hostnames` is non-empty when present. Omit it for a peer-only Tunnel, which then gets no Visitor routing, redirect or ACME work and must not set `http_redirect` or `visitor_networks`
- `allow_peers` lists the [identity fingerprints](configuration.md#identity-fingerprints) of callers that may open links to this Tunnel's hosts. Omitting it disables peer ingress, `[]` denies every caller, and there are no names or wildcards. A key repeated within the Tunnel counts once. It is required when `visitor_hostnames` is absent. One key may call many Tunnels, and a host's key may also call. A caller needs no hosting Tunnel
- `allow_hosts` entries are [identity fingerprints](configuration.md#identity-fingerprints): `rw1` and 58 lowercase Bech32m characters, with no other spelling. An entry in another form, such as a v0.3 `rwid_` value, or with a bad checksum makes the input `Rejected`; its rejection log names the field and the expected `rw1` form but not the value
- `http_redirect` decides what the Tunnel's Public hostnames get on the Relay's [HTTP redirect listener](protocol.md#http-redirect-listener): `true` a `308` to HTTPS, `false` the same empty `421` as an unknown hostname. It has no effect on a Relay without `http-redirect-listeners`. It is optional and defaults to `true`, like Static `tunnel[].http-redirect`. `null` or another JSON type makes the input `Rejected` and keeps the prior authorization. A later input that changes only `http_redirect` applies with the rest of the snapshot and leaves Tunnel connections and Visitor streams alone.
- `visitor_networks` is optional and mirrors Static `tunnel[].visitor-networks`: omitting it allows every Visitor source, `[]` refuses every Visitor, and a non-empty array restricts the Tunnel to canonical Visitor sources matching those IPv4 or IPv6 CIDRs (bare IPs and IPv4-mapped IPv6 CIDR literals are rejected). `null`, another JSON type, or an invalid CIDR makes the input `Rejected` and keeps the prior authorization. Narrowing a Tunnel's list resets placed Visitor streams whose canonical source no longer matches; widening or unrelated changes leave existing streams and Tunnel connections alone.
- `id` is a **Tunnel ID**: non-empty opaque string, at most 128 Unicode scalars, no ASCII whitespace or control characters; unique across the whole set
- `visitor_hostnames` entries are exact or single-label wildcards (`*.preview.example.com`) with the same rules as [static config](configuration.md#wildcard-public-hostnames); an exact entry wins over a wildcard, including on another Tunnel
- `visitor_hostnames` entries must be fully qualified, with at least two labels, like [static config](configuration.md#hostname-rules); a single-label entry such as `app` makes the input `Rejected` and keeps the prior authorization
- normalized Public hostname entries and Endpoint identities must be unique across the whole set; an exact entry under a wildcard is not a duplicate
- hostname limits count each wildcard entry once
- cardinality is bounded (see [Input and reporting limits](#input-and-reporting-limits)): at most 4,096 tunnels, 4,096 Public hostnames total / 256 per Tunnel, 4,096 Endpoint identities total / 64 per Tunnel, 16,384 Visitor networks total / 64 per Tunnel, and 16,384 caller grants total / 256 per Tunnel
- unknown per-tunnel JSON fields are ignored
- `replacement_generation` is optional. It is a **Replacement hint** naming another **Relay runtime generation** behind the same Relay address, in the same canonical UUIDv7 form as Tunnel control-stream snapshots (see [`protocol.md`](protocol.md#tunnel-control-stream)). `null`, another JSON type, or an invalid encoding makes the input `Rejected` and keeps the prior authorization and hint.
- `drain` is optional and must be a boolean. `true` starts a [Managed drain](#managed-drain). Drain is one-way: a later input with `false` or without `drain` is applied as usual but does not resume serving. Any other JSON type makes the input `Rejected`.
- `change_seq` is optional and must be a positive integer (`u64 >= 1`). Control assigns a strictly increasing value per ordered Relay authorization publication so Core can emit session-bound [ordered withdrawal completion](#ordered-withdrawal-completion) evidence (`completed_change_seq`) after local cleanup finishes. Omitting `change_seq` keeps the prior behavior and omits `completed_change_seq` from Relay state documents. `0`, `null`, negative numbers, floats, strings, or other JSON types make the input `Rejected` and keep the prior authorization. Within one live connection, Core retains the highest accepted `(change_seq, revision)` even if a later unsequenced snapshot supersedes the pending slot, and rejects any lower `change_seq` or any reuse of that `change_seq` with a different `revision`.
- a `replacement_generation` equal to the Relay's own generation means no hint on that runtime, so Control can publish the same input to the old and new runtime. Any other value is advertised on every live Tunnel control stream of that runtime (see [`protocol.md`](protocol.md#tunnel-control-stream)). Omitting or changing the value advertises a new full snapshot.

### Endpoint `input`

```json
{
  "routing": {"policy": "local"},
  "relays": ["tunnel-b.example.com:8443", "tunnel-a.example.com"],
  "peers": {"home": "rw1lmwt4xrk2sepplkuh2v8v4pjzrldew5cwe2ryy87mjafsaj5xggqgau9hw"}
}
```

Rules (as implemented):

- `relays` is required and may be `[]`
- each entry is a DNS hostname with optional port (default `443`); IP literals and URL schemes are rejected
- addresses must be unique after normalization
- at most 256 Relay addresses (see [Input and reporting limits](#input-and-reporting-limits))
- order matters: new links and `runewarp connect` try Relays in the order given, and Core never sorts or shuffles it. Control can vary the order per caller
- `peers` is an optional object of peer names to [identity fingerprints](configuration.md#identity-fingerprints), at most 4,096 entries. Omitting it supplies an empty directory. Names follow the [peer name rules](configuration.md#peers-and-forwards): 1 to 63 lowercase letters, digits or interior hyphens, never starting `rw1`. A repeated name, `null`, a non-object, a non-string value or an invalid key or name rejects the input
- the directory only resolves names for one-shot `runewarp connect` calls. It never resolves persistent `[[forward]]` listeners (which require a literal `rw1` key or a local `[peers]` pin across reloads and restarts) and never grants inbound access (`allow-peers` on a local Service accepts only exact keys, local `[peers]` names, or explicit `["*"]`). On `runewarp connect`, a local `[peers]` name stays strictly ahead of Control's directory, with a count-only warning when the keys differ
- Control should send each caller only the names it needs. Core never infers a permission from a name

Both Endpoint session roles require `routing` as part of the [marker 2 cutover](adr/0022-managed-contract-marker-2.md). Send each recipient only its own input. A caller hosts nothing and needs only `{"policy":"local"}`. On a hosting session, `local` permits local Visitor rules and forbids an `assignments` field. For **Assignment-only routing**, replace the example's `routing` value with an object like this one.

```json
{
  "policy": "assignment_only",
  "assignments": [
    {"hostname":"app.example.com","service":"web","certificate_source":"provider","provider_wildcard":"*.example.com"},
    {"hostname":"*.preview.example.com","service":"web","certificate_source":"supplied"},
    {"hostname":"api.example.com","service":"api","certificate_source":"supplied"},
    {"hostname":"api.other.example","service":"acme-api","certificate_source":"acme"}
  ]
}
```

- Send the complete array on every assignment-only snapshot. To withdraw every name, send `{"policy":"assignment_only","assignments":[]}`. Never switch to `local` to express removal.
- `hostname` follows the same normalization and single-label wildcard rules as `visitor_hostnames`. Reject duplicate patterns and any exact name covered by an assigned wildcard, even on the same Service. A wildcard excludes its parent and deeper descendants.
- `service` is a local Service name of 1 to 63 lowercase ASCII letters, digits or interior hyphens. An assignment conveys no target, local consent, TLS mode or Peer access.
- `certificate_source` is required. Use `supplied` for exact or wildcard names, `acme` for exact names, or `provider` for exact names with a required `provider_wildcard` matching that one-label child. Omit `provider_wildcard` otherwise. A certificate wildcard grants no sibling routes.
- Core validates the whole Revision before applying it. It retains the previous input and sends no acknowledgment for a malformed replacement. An acknowledgment confirms input acceptance only.

For example, add these Services to the Managed Endpoint configuration. A passthrough Service leaves TLS to its Local backend; a Terminate-mode Service either supplies its own `cert-file` and `key-file` for `supplied` assignments or relies on `[acme]` for exact `acme` assignments (and can carry both when serving mixed sources).

```toml
[acme]
email = "ops@example.com"

[[service]]
name = "web"
managed-hostnames = true
backend = "tcp://127.0.0.1:8080"
visitor-tls = "terminate"
cert-file = "/etc/runewarp/preview-wildcard.crt"
key-file = "/etc/runewarp/preview-wildcard.key"

[[service]]
name = "api"
managed-hostnames = true
backend = "tcp://127.0.0.1:9443"

[[service]]
name = "acme-api"
managed-hostnames = true
backend = "tcp://127.0.0.1:8081"
visitor-tls = "terminate"
```

With the Relay grants in place, `a.preview.example.com` terminates TLS on the Endpoint with `preview-wildcard.crt` (which must carry the identical `*.preview.example.com` SAN) and proxies plaintext to port 8080, `api.example.com` passes TLS through to port 9443, and `api.other.example` terminates TLS on `acme-api` via Endpoint ACME and proxies plaintext to port 8081. For `supplied` assignments in Terminate mode, an exact assignment requires a matching DNS SAN and a wildcard assignment requires the identical wildcard SAN; incomplete or mismatched files are rejected without substituting ACME, provider, or another Service's certificate, and a rejected reload preserves the last valid certificate while unaffected names keep serving.

For exact `acme` assignments targeting an opted-in Terminate-mode Service when `[acme]` is configured, the Endpoint gates automatic TLS-ALPN-01 issuance and renewal on both published Terminate demand and the current authenticated hosting session (live hosting authority). Wildcards and `provider` or `supplied` assignments never trigger Endpoint ACME or substitute it, and an `acme` assignment on a Service without `[acme]` or in passthrough mode is refused without falling back to `cert-file`/`key-file`. Before installing any cached or newly issued certificate, the Endpoint rechecks live hosting authority, active Terminate demand, and the grant's fence generation (fencing stale work across restart, target change, and identical regrant), and validates the certificate for the expected local private key, a sole DNS SAN matching the exact assigned hostname, current validity (`not_before <= now < not_after`), a non-CA server leaf, and a trusted chain (system roots, plus `acme.directory-ca-file` only when configured). Valid authorized cached material is reused on startup and regrant without unnecessary re-issuance. Expired names stay unready until replaced by a valid certificate, and a failed or rejected replacement preserves the last valid unexpired certificate while unaffected names keep serving. Hostname withdrawal, Service removal or opt-out (including switching `visitor-tls` from `terminate` to `passthrough`), or hosting session disconnect removes temporary TLS-ALPN-01 challenge handling immediately; already-installed valid certificates continue serving ordinary Visitor TLS during Control loss, while automatic ACME work stays paused until hosting authority returns. The Endpoint refuses `app.example.com` (`provider`) because provider wildcard termination is not yet implemented, and never tries local rules, another certificate source, or another TLS mode. The Relay still handles HTTP redirects independently.

Publish after the Service opts in. A missing or opted-out Service gets no route. Withdrawing a row, changing its Service or certificate source, or successfully removing or opting out the Service closes its assigned streams (both passthrough and terminated). Control loss alone leaves accepted routes in memory. Local removal works offline, and restoring consent needs a fresh snapshot even if the Revision repeats on reconnect. A rejected reload leaves routes and last valid certificates intact and cannot prevent later withdrawal. Peer access still follows local `allow-peers`. Local certificate source, expiry, readiness, and local errors are reported in Endpoint logs (`endpoint certificate ready`, `endpoint certificate expired`, `endpoint certificate error`, and `endpoint acme ...`) and local diagnostics separately from routing and `PUT /v1/endpoint/state`, without claiming external reachability.

Recovery for blocked, expired, or failing automatic assigned certificates:

- **Blocked validation**: Confirm the hostname's DNS points to the assigned Relay, the Relay's Visitor listener is reachable on public TCP 443, the hosting session is connected (`endpoint assignment convergence: status=converged`), and the target Service keeps `managed-hostnames = true` and `visitor-tls = "terminate"`. Once reachable, the Endpoint retries with bounded backoff and activates the certificate atomically without restart.
- **Expired certificate**: An expired assigned ACME certificate stops serving immediately (`endpoint certificate expired`) so visitors never receive expired material. Keep the hosting session connected and restore TCP 443 / CA reachability so automatic renewal replaces it atomically, or switch the assignment to `supplied` with valid local `cert-file`/`key-file` if ACME cannot reach the CA.
- **Failing or rejected replacement**: Inspect `endpoint certificate error` and `endpoint acme recoverable failure` for the exact cause (such as CA unreachable, invalid SAN, untrusted chain, or unwritable `acme.state-dir`). If the previously installed certificate is still valid, it keeps serving unaffected while retries continue; fix `acme.directory`, `acme.directory-ca-file`, permissions on `acme.state-dir`, or CA reachability and restart only if `[acme]` keys changed.

Automated fixture tests in `tests/peer_cli.rs`, `tests/endpoint_assigned_acme.rs`, `tests/endpoint_reload_candidate.rs`, `src/endpoint/assigned_acme.rs`, `src/endpoint/service.rs`, `src/endpoint/config_reload.rs`, and `src/tls_material.rs` verify real SNI and TLS-ALPN-01 challenge flows, blocked validation, expiry, renewal, authority loss, fencing across restart/target change/identical regrant, certificate validation checks, unaffected names, and last-valid preservation against controlled local in-process CA, Relay, Endpoint, and stand-in Control fixtures. Those fixture runs do not prove live internet TCP 443 reachability, live public CA issuance, or live deployed Control behavior, which must be verified separately in a live environment.

### Mirroring Static config

Managed `input` mirrors the Static config it replaces. A field that has a Static counterpart takes the same requiredness, default and value rules, except for the deliberate differences below, so the same Tunnel or Relay list means the same thing in either mode. Outside a coordinated cutover, a field Core adds within `/v1/` is optional, and omitting it keeps the behaviour from before the field existed; a present field must still be valid, so `null` or the wrong JSON type is rejected.

| Static key | Managed field | Required | Default |
|---|---|---|---|
| `relay.toml` `[[tunnel]]` | `tunnels` | Static: at least one block; Managed: key required, may be `[]` | — |
| `tunnel[].visitor-hostnames` | `tunnels[].visitor_hostnames` | Non-empty if present. Omit only for a peer-only Tunnel, which then takes no `http-redirect` or `visitor-networks` | — |
| `tunnel[].allow-hosts` | `tunnels[].allow_hosts` | yes, non-empty | — |
| `tunnel[].allow-peers` | `tunnels[].allow_peers` | Required without Visitor hostnames. Explicit caller keys only, no names or wildcard | unset (peer ingress off); `[]` denies every caller |
| `tunnel[].http-redirect` | `tunnels[].http_redirect` | no | `true` |
| `tunnel[].visitor-networks` | `tunnels[].visitor_networks` | no | unset (every source) |
| `config.toml` `relays` | `relays` | Static: at least one entry; Managed: key required, may be `[]`; both at most 256 | port `443` per entry |
| `config.toml` `[peers]` | `peers` | no; at most 4,096 entries in Managed input | empty directory |

Deliberate differences:

- **Key spelling:** TOML keys are kebab-case and JSON fields snake_case, following each format's convention.
- **Unknown fields:** Static config rejects them; Managed `input` outside `routing` ignores them, so Control can add fields an older Core can safely ignore.
- **Empty lists:** `tunnels` and `relays` may be `[]`, an empty assignment from Control. Static mode has nothing to serve without them.
- **Cross-checks against local config:** Static rejects an explicit `tunnel[].http-redirect` unless `http-redirect-listeners` is set. Managed accepts `http_redirect` on any Relay, where it has no effect without the listener, because Control cannot see a Relay's local listeners.
- **Cardinality limits:** both modes cap Relay addresses at 256, and caller grants at 256 per Tunnel and 16,384 per Relay, because both build the same runtime permission index. Only Managed `input` caps Tunnels, Public hostnames, Endpoint identities, Visitor networks and the `peers` directory, per [Input and reporting limits](#input-and-reporting-limits), to protect the Relay or Endpoint from Control; Static config is trusted local input.
- **Peer names:** Control's `peers` directory resolves names for one-shot `runewarp connect` calls only. On `runewarp connect`, a local `[peers]` pin stays strictly ahead of Control's directory with a count-only warning when the keys differ. Persistent `[[forward]]` listeners and local Service `allow-peers` never consult Control's directory; they require exact `rw1` keys or local `[peers]` pins (or explicit `["*"]` on `allow-peers`). Static mode has no directory beyond `[peers]`.
- **Managed-only fields:** Endpoint `routing` sets Visitor policy. `tunnels[].id`, `replacement_generation`, `drain`, and `change_seq` carry continuity, replacement, drain, and ordered completion, which Static mode lacks.
- **Local-only config:** Endpoint `[[service]]` and `[[forward]]` blocks, listeners, backends and certificates stay in local config in both modes, because they name local backends, sockets and key material that Control should neither see nor control.

## Revision and reconciliation

| Rule | Behavior |
| --- | --- |
| Opacity | Revisions and Tunnel IDs are opaque strings; Core compares equality only |
| Immutability expectation | A revision identifies immutable complete role content excluding Relay publication-ordering metadata (`change_seq`); changed role content needs a changed revision (Control responsibility), while repeated content may reuse `revision` with an advancing `change_seq` |
| Tunnel ID | Required on every managed Relay tunnel; keys live Tunnel pools across applies; static mode has no Tunnel ID |
| Desired versus applied | Control owns desired publication and any drift comparison; Core reports the applied revision in every state document |
| Equal while idle | On the same connection while idle with no queued snapshot, skip apply and report the snapshot again only when both `revision` and `change_seq` match the connection's last applied snapshot; a new `change_seq` with equal `revision` always applies; on reconnect, apply fresh input and report a fresh full state document even when `revision` and `change_seq` repeat |
| Rollback | Previously applied non-current revisions remain valid candidates |
| Latest-state | One apply at a time; newer snapshots collapse to a single pending candidate; superseded revisions emit `Superseded` |
| Invalid input / apply error | Emit `Rejected`; do not report the revision; keep SSE open; retain prior applied revision and live state |
| Memory-only | Applied revision does not survive process restart |

Runtime reconciliation events (no status API):

| Event | Meaning |
| --- | --- |
| Received (`Snapshot`) | A valid snapshot envelope arrived |
| `Applying` | Role adapter apply started |
| `Applied` | Apply succeeded; state documents report the revision |
| `Rejected` | Input validation or apply failed |
| `Superseded` | A queued snapshot was discarded for a newer candidate |
| `Reconnecting` | The Managed session is replacing the HTTP/2 connection |

A Relay state document reports a revision (and `completed_change_seq` when supplied) only after the atomic authorization swap, retirement of both legs of affected committed Endpoint links, release of all cancelled pending Visitor placements, active Visitor streams, in-flight HTTP redirects, and pending Endpoint link setups, publication of the input's replacement hint to Tunnel control streams, and the start of any requested drain, without awaiting peer closure, snapshot writes, or drain completion. Once a Relay commit acquires the commit lock, it runs to completion even if the Control session disconnects mid-apply, so a reconnect commit blocks behind it until affected local cleanup finishes and never leaves partial Tunnel pools or forgotten cancelled work. An Endpoint state document reports a revision after Address-controller maintenance intent is replaced, without awaiting DNS, handshake, or connection success.

## Ordered withdrawal completion

Applied **Revision** text and aggregate `tunnels` / `visitors` counts cannot distinguish two withdrawals separated by an identical regrant, nor can they prove which Relay runtime generation or Managed session finished stopping affected forwarding. Managed Relays report ordered, bounded completion evidence by pairing Control-assigned `change_seq` inputs with `completed_change_seq` on `PUT /v1/relay/state` under the existing contract 2 bindings:

- **Binding.** Every completion claim is bound together to four facts: the authenticated mTLS Relay identity (enrollment), the current active `runewarp-session-id` on that connection, the Relay runtime generation (`runewarp-relay-generation` at stream open matching `generation` in the state body), and `completed_change_seq`. Control must reject reports carrying a stale, missing, or mismatched `runewarp-session-id` or mismatched `generation` with an empty `409` without mutating or closing the active session. Reports from an overlapping or replaced Relay runtime generation apply only to that generation and never certify another generation.
- **What `completed_change_seq` proves.** Core emits `completed_change_seq: N` only after snapshot `N` was parsed, validated, atomically committed, and finished local cleanup of all affected public Visitor work (pending placements, active Visitor streams, in-flight HTTP redirects) and private Endpoint link forwarding (pending link setups, offers, and both committed legs). Core renders the state document while idle so an old `revision` or `completed_change_seq` never pairs with post-swap router facts, and defers starting new state PUTs while an apply is in flight.
- **How Control orders changes and certifies a withdrawal.** Control assigns a strictly increasing positive `change_seq` (`1, 2, 3, ...`) to every Relay authorization publication, including repeated content, identical regrants, and rollbacks (which may reuse `revision` text for unchanged role content while advancing `change_seq`). Control validates `(completed_change_seq, revision)` against snapshots published to that `(enrollment, generation)` and certifies withdrawal `W` of a Public hostname or Caller grant on `(enrollment, generation)` only when it receives an accepted `PUT /v1/relay/state` on that generation's current session with `completed_change_seq = C >= W` AND every snapshot published to that `(enrollment, generation)` in `[W, C]` continuously omitted that grant.
- **Consecutive withdrawals, coalescing, supersession, immediate regrant, and rejection.** Because every snapshot is complete, uninterrupted consecutive withdrawals (`W1 < W2` where every published snapshot in `[W1, W2]` omits the grant) coalesce safely: completing `W2` ends both grants locally and certifies both `W1` and `W2` in O(1) bounded state. If any regrant `R > W` is published after `W`, it invalidates outstanding withdrawal evidence for `W` for every `C >= R`: neither `completed_change_seq = R` nor a later withdrawal `W2 > R` can certify the superseded withdrawal `W`, even if `W` was skipped in Core's latest-state queue or missed across a disconnect. Control must wait for a completion report `C` with `W <= C < R` before regranting if it requires `W` to be certified first. Rejected snapshots never update `revision` or `completed_change_seq`.
- **Disconnect and reconnect.** If Control disconnects before apply, the Relay retains its last applied authorization in memory until it reconnects and receives the current snapshot. If Control disconnects during apply, Core's uninterruptible commit finishes pool realignment and local cleanup under the commit lock before any reconnect commit can run. If Control disconnects after apply (or a state PUT fails) and the Relay reconnects receiving the same `revision` and `change_seq`, the fresh connection has no connection-applied state, so it applies and sends a fresh `PUT /v1/relay/state` bound to the new `runewarp-session-id` with `completed_change_seq`.
- **Limits.** Completion is local to one Relay instance and one process incarnation. It uses no leases, no per-connection history, and no provider isolation machinery. During Control loss, a disconnected Relay retains its last applied authorization until it reconnects or stops. Local closure proves the Relay stopped admitting and forwarding affected traffic locally and released its local sockets, streams, and link routes; it does not wait for remote peer acknowledgement, and bytes already delivered to a Visitor, Local backend, or Peer before local closure cannot be recalled.

Endpoint sessions and Static Relays do not use `change_seq` or `completed_change_seq` and keep their existing semantics.

## Managed state documents

`PUT .../state` carries the peer's full current **Managed state document**. There is no separate acknowledgment or heartbeat: the document reports the applied **Revision** together with the role's facts.

Relay document:

```json
{"revision":"rly-42","generation":"01928f3e-7b6a-7c3d-8e4f-0123456789ab","draining":false,"tunnels":{"<tunnel id>":2},"visitors":17,"completed_change_seq":42}
```

- `generation` is the **Relay runtime generation** as a canonical lowercase hyphenated UUIDv7.
- `draining` is `true` from the start of a [Managed drain](#managed-drain) until the process ends.
- `tunnels` maps every authorized **Tunnel ID** to the number of joined connections hosting for it (members of its Tunnel pool). A Tunnel with no member reports `0`. A caller-only connection is in no Tunnel and never counts. Connections leave the count when they close or lose every hosting role, not at `drain` or withdrawal.
- `visitors` counts in-flight work placed on this Relay instance: each TCP Visitor, plus one per leg of each committed Endpoint link, the caller-only leg included, until that leg retires. Flows are not counted separately. Pending link setups are reserved against withdrawal, and both legs are sealed against late commits before a drained `0` is reported.
- `completed_change_seq` is present when the applied Relay snapshot carried `change_seq`, and omitted otherwise. It is a positive integer (`u64 >= 1`) emitted after `visitors` only after both affected public Visitor work and private Endpoint link forwarding have ended locally for that snapshot.
- **Reported quiescence** is `draining` with `visitors` equal to `0`.

Endpoint document (hosting session, `runewarp run`):

```json
{"revision":"ep-7","relays":{"tunnel-a.example.com:443":{"joined":["01928f3e-7b6a-7c3d-8e4f-0123456789ab"],"peer":[],"visitor":["01928f3e-7b6a-7c3d-8e4f-0123456789ab"]}},"services":{"seq":1,"names":["api","web"]}}
```

- `relays` maps every assigned **Relay address**, written as normalized `host:port` with the port always present, to an object of three sorted, duplicate-free arrays of **Relay runtime generations**. All three are required. An assigned address with no joined connection reports three empty arrays, and an empty assignment reports `{}`. Retiring addresses are not assigned and are not reported.
  - `joined` lists every joined connection on that address, caller-only connections and a validated candidate included. An unvalidated candidate never appears.
  - `visitor` lists the joined connections that can receive Visitor TCP streams, and `peer` those that can receive links from other Endpoints, as acknowledged by `joined` or later narrowed by `grants`. A withdrawing connection stays in `joined` until it closes but leaves both hosting arrays. Outstanding Visitor credit does not matter. A connection that loses a role leaves that array.
- `services` is present on every `PUT /v1/endpoint/state` sent by a `hosting` session (`runewarp run`) and omitted on every `caller` session (`runewarp connect`) and Relay session. It reports the Endpoint's **loaded opted-in Services**, distinct from **observed reachability / Relay coverage** in `relays`: a Service listed in `services.names` is locally loaded with `managed-hostnames = true` even when `relays` has no joined connections yet, and joining a Relay never adds a Service to `services.names`.
  - `seq` is a strictly monotonic positive integer (`1, 2, 3, ...`) scoped to the live hosting session (`runewarp-session-id`), incremented on each state PUT initiated on that connection, independent of `revision`, and reset to `1` on reconnect.
  - `names` is the complete, sorted, duplicate-free list of local Service names with `managed-hostnames = true`, with an explicit empty array `[]` when no Services opt in. Private-only Visitor or Peer Services, Local backends, file paths, keys, and `allow-peers` policies are never included.
  - Core enforces a **64 KiB** (`65,536` bytes) pre-activation limit on the worst-case JSON-encoded size of the `services` object (measured at `seq = u64::MAX` so an accepted config can never outgrow the cap as `seq` increases). Oversized inventories are rejected cleanly before activation without truncation, preserving the prior accepted inventory on `SIGHUP` reload.
  - Freshness TTL policy and inventory persistence stay on Control; Core keeps no freshness policy or disk state.
- `runewarp run` counts each assigned address with a joined generation once toward **Endpoint assignment convergence**.
- `runewarp connect` reports every assigned address too, with a `joined` generation only for the Relay it is joined to now and empty arrays everywhere else. Its `visitor` and `peer` arrays are always empty, it omits `services` completely (so a caller can never send or replace host inventory), and it does not wait for convergence. For example:

```json
{"revision":"ep-7","relays":{"relay.example.com:443":{"joined":["01928f3e-7b6a-7c3d-8e4f-0123456789ab"],"peer":[],"visitor":[]}}}
```

Control must keep simultaneous sessions under one identity apart by session ID. A daemon and each `runewarp connect` report on their own sessions. A report never replaces another live session's report because the key matches, and only the disconnected session's report goes away. Caller-only reports contribute no hosting coverage and carry no `services` inventory.

Both documents put `revision` first, then the role facts in the order shown (with optional `completed_change_seq` last on Relay sessions, and `services` last on hosting Endpoint sessions with `seq` before `names`). Their size is bounded by the existing Authorization, assignment, and 64 KiB Service-inventory limits. Control must ignore unknown fields: later `/v1/` versions may add facts.

Sending rules:

1. Echo the current downlink's `runewarp-session-id` on every request. Send a document after each valid snapshot envelope whose `(revision, change_seq)` is newly applied or already matches the connection's last applied snapshot while idle with no queued snapshot, and whenever a reported fact changes (including when a `SIGHUP` reload changes the opted-in Service name list; backend-only or private-only changes do not trigger a report). Before a connection reports its first revision, fact changes send nothing; that connection's first snapshot sends the full document.
2. Live `hosting` Endpoint sessions also schedule a periodic state refresh **30 s** after the last state PUT started whenever a revision has been applied, no report is pending, and no PUT is in flight (resetting whenever any PUT starts, still subject to the 1-second spacing and 1-in-flight rules). Each periodic refresh increments `services.seq` even when `revision` is unchanged. Relay and `caller` sessions never run this periodic refresh.
3. Every document is complete, so the first request on every new session gives Control the full current facts without polling.
4. Keep at most one request in flight and at most one pending. Core defers starting a new state request while an apply is in flight and renders role facts asynchronously off the reconciliation critical path within the state request deadline, discarding any unfinished render when a newer apply starts so an old `revision` or `completed_change_seq` never pairs with mid-apply role state and a newer completed change replaces an unsent one.
5. Start at most one request per second on a connection. Bursts of fact changes coalesce into the next request.
6. Treat exact `204` with an already-ended empty body as success. Non-204 and body-bearing responses are rejected without collecting an unbounded body.
7. On any state-write failure or deadline miss, replace the whole Managed session while retaining the latest successfully applied revision in memory for reporting after reconnect.

Rejected and superseded revisions are never reported. Documents never include desired revision, **Relay readiness**, the **Endpoint assignment convergence** aggregate, or rejection reasons. Control health and staleness classification remain outside this protocol. SSE reads, snapshot application, silence/first-snapshot timers, and Authorization revocations stay responsive while a state request is slow or failed.

## Input and reporting limits

Core enforces fixed production limits (injectable smaller values in tests only; no operator configuration or wire negotiation). The [SSE profile](sse.md#limits) adds its 4 KiB line and 64 B event-type limits:

| Limit | Production default |
| --- | --- |
| Accumulated SSE event data / complete snapshot | **4 MiB** |
| Revision / Tunnel ID | **128** Unicode scalars |
| Tunnels | **4,096** |
| Public hostnames (total / per Tunnel) | **4,096 / 256** |
| Endpoint identities (total / per Tunnel) | **4,096 / 64** |
| Visitor networks (total / per Tunnel) | **16,384 / 64** |
| Caller grants, `allow_peers` (total / per Tunnel) | **16,384 / 256** |
| Endpoint hostname assignments | **256** (the per-Tunnel Public hostname limit) |
| Endpoint `peers` directory entries | **4,096** |
| Relay addresses | **256** |
| Hosted Service inventory (`services` object, worst-case at `seq = u64::MAX`) | **64 KiB** (`65,536` bytes), enforced pre-activation without truncation |
| State request deadline (through response headers) | **5 s** |
| State response deadline (ended body) | **5 s** |

Static Endpoint configuration uses the same production ceiling of 256 Relay addresses to bound assigned-address fanout, with a minimum of one. Managed assignments still allow an empty list. Static Relay configuration has the same caller-grant ceilings as Managed input. Count and encoded bytes are checked separately. Split large snapshots across SSE `data:` lines at JSON whitespace. Include the prefix in the 4 KiB line budget and the joined newlines and envelope in the 4 MiB data budget.

The snapshot byte limit is checked before any parsing. Core then decodes `input` straight into its known fields with serde and skips unknown fields outside `routing` without keeping them, so the byte limit also bounds decoding. Unknown fields get only the syntax checks serde_json applies when skipping a value, at any nesting depth within the snapshot byte limit. Every schema and count check runs before apply, but which one names a rejection is not part of the contract: a field of the wrong type can fail decoding before a count limit is checked, with the reason `relay input was not a JSON object with tunnel entries` or `endpoint input was not a JSON object with relays`. A snapshot at every count limit with ASCII values at their longest, such as 4,096 Tunnels each with a 128-character ASCII ID, a 253-byte hostname and an identity, comes to about 2.1 MB, or 2.5 MB pretty-printed. IDs and revisions count Unicode scalars, so non-ASCII or `\u`-escaped IDs take more bytes and can exceed the byte limit before the count limits.

Limit violations fail the entire Managed session and reconnect; Core never partially applies an oversized snapshot. Limit logs include only bounded metadata (limit name and counts), never full snapshots or attacker-sized payloads. Logs for rejected input name the field and its position, such as `tunnels[3].visitor_hostnames[7] is invalid: hostname labels must not be empty`, with a fixed reason. They never include the rejected value, so a hostname, Relay address, Tunnel ID or identity from a rejected input never reaches a log line.

Limit logs name the limit with one of these labels: `sse-line-bytes`, `sse-event-type-bytes`, `sse-event-data-bytes`, `snapshot-bytes`, `revision-chars`, `tunnels`, `visitor-hostnames-total`, `visitor-hostnames-per-tunnel`, `allow-hosts-total`, `allow-hosts-per-tunnel`, `visitor-networks-total`, `visitor-networks-per-tunnel`, `allow-peers-total`, `allow-peers-per-tunnel`, `peers`, and `relay-addresses`.

## Timing and reconnect

| Window | Value | Notes |
| --- | --- | --- |
| First-snapshot deadline | **60 s** from connection start | Bounds dial + TLS + SSE open + first valid snapshot envelope; keepalive comments do not extend it |
| Silence timeout | **60 s** without any SSE bytes | Per the [SSE profile](sse.md#timing) |
| State request deadline | **5 s** | Bounds `PUT .../state` through response headers |
| State request spacing | **1 s** | Minimum time between the starts of two state requests on one connection |
| Hosting state refresh interval | **30 s** | Periodic reobservation on idle live `hosting` Endpoint sessions (`last_started + 30 s`); never runs on Relay or `caller` sessions |
| State response deadline | **5 s** | Bounds classifying an already-ended bodyless `204` |
| Control keepalive cadence | Less than **60 s** between SSE bytes | Per the [SSE profile](sse.md#timing); **20 s** is recommended, not required |
| Reconnect backoff | `1, 2, 3, 5, 8, 12, 18, 27, 41, 60` s | Full jitter over `0..window`; same policy as Tunnel reconnect |

Any downlink or state-document failure closes the whole connection. That connection carries only the downlink and its state documents, so replacing it costs no traffic. A Tunnel control-stream failure instead closes its Tunnel connection: the control stream is the connection's protocol boundary. Reconnect backoff resets after a valid snapshot envelope establishes the new session, even when its role input is later rejected. On reconnection, the first fresh full snapshot always validates and applies its input and sends a fresh full state document under the new `runewarp-session-id`, even when its `revision` and `change_seq` match the previous connection. Within one live connection while idle with no queued snapshot, a repeated snapshot skips re-apply and reports again only when both `revision` and `change_seq` match the connection's last applied snapshot; a newer `change_seq` with equal `revision` always applies.

## Managed Relay behavior

1. Startup validates local credentials and binds listeners, but **Relay readiness** stays unavailable and no Tunnel or Visitor work is admitted until the first successful Relay input apply. Relay ACME additionally requires a usable validated Relay certificate.
2. Authorization replacement is one Relay operation on managed authorization: a candidate is validated beside the live **Authorization snapshot**, then committed atomically across Public-hostname routing and Endpoint-identity handshake admission, Tunnel-ID-keyed pool realignment, selective live-work revocation, and first-success **Relay readiness**. Static authorization has no Tunnel IDs and is replaced only by a Static [config reload](configuration.md#config-reload), which runs the same commit with every pool rebuilt; Static and Managed authorization never replace each other. Config validation prepares Relay admission (static vs managed) once; startup builds Authorization and readiness from that outcome. The Managed Relay role adapter supplies validated input and observes success or failure; it does not coordinate those phases.
3. A valid empty `tunnels` collection may keep **Relay readiness** available while authorizing no work.
4. Live continuity uses **Tunnel ID** for pool identity, plus Endpoint identity and Public hostname facts for admission and revocation:
   - surviving Tunnel pools are rematched by Tunnel ID when Control reorders tunnels
   - an Endpoint identity that moves to another Tunnel ID is rehomed without closing the live Tunnel connection
   - removing an Endpoint identity denies new handshakes and closes that identity's live Tunnel connections and streams, unless the key keeps another role, such as a caller grant
   - removing a caller grant stops that caller's pending link setups and detaches its links to that Tunnel's hosts in the same step; its other links and roles survive
   - removing only a Public hostname resets matching Visitor streams
   - narrowing a Tunnel's `visitor_networks` resets placed Visitor streams whose canonical source no longer matches; widening or unrelated changes leave existing streams alone
   - unrelated authorized work survives
5. After the first successful apply, Control loss retains the last authorization and readiness while the session reconnects, subject to the independent Relay ACME certificate safety gate.
6. The Relay role runtime owns Relay and Managed-session completion together. **Graceful shutdown** drops readiness immediately but keeps the Managed session, snapshot application, and state documents active through bounded drain so Authorization changes still apply; the session ends when the HTTP/2 connection closes at final process exit. **Fast shutdown** may close the session immediately.
7. A [Managed drain](#managed-drain) runs the graceful shutdown steps without ending the process.
8. A pre-commit failure retains prior authorization. An unrecoverable failure after commit begins never restores revoked authorization: readiness drops and the process exits nonzero.

## Managed drain

Control drains a Managed Relay by publishing an input with `drain: true`. The drain starts once that input applies, before the state document reports its revision. The Relay then:

1. stops accepting new Tunnel connections, Visitor streams and Endpoint links. Both legs are sealed against late link commits before the Relay reports `draining: true`.
2. drops **Relay readiness** and closes its public and Tunnel listeners.
3. lets existing Visitors and links finish. Until an Endpoint learns of the drain, it may still open flows on an existing link. The Relay continues to apply revocations.
4. sends [`drain`](protocol.md#stream-lifecycle) on each connection when its Visitor and link work ends. One `graceful-shutdown-duration` deadline from the start of the drain covers all connections. The Relay closes any that remain at the deadline.
5. keeps running, applying input, and sending Managed state documents until the process is terminated. `tunnels` falls to `0` per Tunnel as connections close, and `visitors` reaching `0` marks **Reported quiescence**.

Drain is one-way for the life of the process. A later input without `drain` updates authorization and the replacement hint as usual, but the Relay never reopens its listeners or readiness. Process shutdown during a drain joins it under the drain's original deadline; a second signal still escalates to Fast shutdown. Static Relays have no Control and never drain this way.

With Relay ACME, completion of drain stops local ACME polling and challenge handling, but process-held certificate ownership is retained until actual exit. A replacement must acquire that lock and observe its consumed Relay-hostname challenge route before driving ACME. A retained validated Relay certificate snapshot can support overlap; it transfers no authorization or order state. Finite certificate recovery can fast-stop the replacement without reviving the drained process. Certificate controls and caller budget obligations are described in [Relay certificates](relay-certificates.md#relay-acme-ownership); they add no fields to Managed inputs or reports.

## Managed Endpoint behavior

Both Endpoint roles validate the complete Revision, including `routing`, ordered `relays` and the optional `peers` directory, before applying any part. The following rules describe the hosting session (`runewarp run`).

1. Before the first successful Endpoint apply, the Endpoint maintains no Relay connections.
2. Each hosting apply replaces the ordered `relays` list and `routing` together. The daemon discards the validated `peers` directory. A cancelled apply still queued when its session ends is discarded.
3. Added addresses start independent connect/reconnect loops.
4. Removing an Establishing or Reconnecting address cancels unresolved DNS, handshake, or backoff work immediately.
5. Removing a Connected address marks it **Retiring**. Existing flows can finish, but new outbound calls skip that address even if it has a ready link. Its connection stays open until the remote Relay closes it, process shutdown or a worker-budget close (item 6).
6. One budget of 512 address workers, twice the 256-address assignment limit, covers Maintaining and Retiring addresses together. An apply that would exceed it still applies; the Endpoint then closes the oldest Retiring connections first, by the time each address became Retiring, until the total fits, and logs `endpoint tunnel connection closed` with `reason=worker-budget` for each. Maintaining addresses are never closed for the budget, so any valid assignment fits.
7. Re-adding a Retiring address before it closes re-adopts that connection without duplicate dialing. An address closed for the budget, or by its Relay, starts a fresh connection when assigned again.
8. A valid empty assignment applies and is Converged; it does not locally close Retiring connections.
9. **Endpoint assignment convergence** is separate from applied revision: Unconverged / Partially converged / Converged; empty assignments are Converged; Retiring connections are excluded.
10. Healthy assigned Relays keep serving during partial convergence; one unavailable address never blocks others.
11. After the first successful apply, Control loss retains the last assignment and independent reconnect loops while the session reconnects.
12. Process restart restores no managed input or applied revision and dials nothing until a fresh snapshot applies.
13. Managed Endpoint mode emits per-address Establishing, Connected, Reconnecting, Retiring, Closed, and failed-attempt events plus convergence transitions. It does not emit the Static-mode one-shot Endpoint readiness event.
14. Persistent Forwards use only literal keys or local `[peers]` pins. A directory change cannot redirect them. Removing a local pin stops the affected Forwards on [Endpoint reload](configuration.md#endpoint-reload).
15. A name that resolves nowhere fails locally: a Forward drops connections to it with a warning. Nothing waits for Control to supply it later.

Service selection, Services, Forwards, Local backends, and TLS mode remain Endpoint-local configuration.

### One-shot calls

`runewarp connect` in Managed mode opens its own Managed session under the same identity, independent of any running daemon. Each caller apply replaces the ordered Relay addresses and peer directory together. The caller ignores the validated Visitor routing policy. It waits for a fresh first snapshot, resolves the peer name once from local `[peers]` and that snapshot, then dials the assigned Relay addresses in order as described in [Endpoint links](protocol.md#choosing-a-relay). An unresolved name makes the call exit nonzero. The caller reports full Endpoint state documents with only caller data. A later snapshot that removes the address it is using abandons that attempt; one that changes the pin ends the call. It never offers to host, so it can never take hosted work.

## Failure taxonomy

| Condition | Outcome |
| --- | --- |
| Invalid local config / missing or invalid initial identity key / listener bind failure | Exit nonzero at startup |
| SSE / invalid session-incarnation header / silence / first-snapshot / malformed or unknown event / connection loss | Close HTTP/2 connection; reconnect in-process |
| Occupied hosting slot (`409 Conflict` on `GET /v1/endpoint/events` with `runewarp-endpoint-role: hosting`) | Retry with bounded backoff up to 5 consecutive attempts (reset once admitted), then exit nonzero with an actionable error without displacing the incumbent |
| Invalid snapshot input or apply error | `Rejected`; SSE stays open; prior live state retained |
| State `PUT` failure | Close HTTP/2 connection; reconnect in-process; report the new connection's first snapshot |
| Post-start TLS material reload failure (missing/unreadable CA or key) | Recoverable in-process via reconnect |
| Changed identity fingerprint on Managed reconnect or reload | Refused with an actionable restart requirement; no new Managed stream or Tunnel dial is opened under the changed key; restart required (fresh process waits for fresh Control input) |
| Control TLS terminator without TLS 1.3 or X25519MLKEM768 | Handshake fails; reconnect in-process; log names the upgrade |
| Per-address DNS / connect / authorization failures (Endpoint) | Isolated worker retry |
| Unrecoverable Endpoint controller or worker-task failure | Exit nonzero |
| Unrecoverable Relay failure after authorization commit begins | Drop readiness; exit nonzero |
| Control loss after first apply | Retain last authorization / assignment; reconnect |

Before the first successful apply, remote and protocol failures keep the process alive but inactive or Unready. After apply, Managed-session failure preserves last-applied data-plane behavior while reconnecting.

## Wire examples

### Relay snapshot

```text
event: snapshot
data: {"revision":"rly-42","input":{"tunnels":[{"id":"550e8400-e29b-41d4-a716-446655440000","visitor_hostnames":["app.example.com"],"allow_hosts":["rw1faak775mpuxjhy0f9j99ma4yfcqjx3t83x4ummcpydzk0zdtehhsxsqd7a"],"http_redirect":true},{"id":"tun-laptop","allow_hosts":["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"],"allow_peers":["rw1faak775mpuxjhy0f9j99ma4yfcqjx3t83x4ummcpydzk0zdtehhsxsqd7a"]}],"replacement_generation":"01928f3e-9c1d-7fed-9cba-9876543210fe","change_seq":42}}

```

### Endpoint snapshot

```text
event: snapshot
data: {"revision":"ep-7","input":{"routing":{"policy":"local"},"relays":["tunnel.example.com"],"peers":{"laptop":"rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"}}}

```

### Keepalive comment

```text
: keepalive

```

### Managed state documents

```http
PUT /v1/relay/state HTTP/2
Host: control.example.com
runewarp-session-id: 01928f3e-7b6a-7c3d-8e4f-0123456789ab
Content-Type: application/json

{"revision":"rly-42","generation":"01928f3e-7b6a-7c3d-8e4f-0123456789ab","draining":false,"tunnels":{"550e8400-e29b-41d4-a716-446655440000":2,"tun-laptop":0},"visitors":17,"completed_change_seq":42}
```

```http
PUT /v1/endpoint/state HTTP/2
Host: control.example.com
runewarp-session-id: 01928f3e-7b6a-7c3d-8e4f-0123456789ab
Content-Type: application/json

{"revision":"ep-7","relays":{"tunnel.example.com:443":{"joined":["01928f3e-7b6a-7c3d-8e4f-0123456789ab"],"peer":[],"visitor":["01928f3e-7b6a-7c3d-8e4f-0123456789ab"]}},"services":{"seq":1,"names":["api","web"]}}
```

Successful response: `204` with an empty body.

### Representative failures

| Example | Core behavior | Covered by |
| --- | --- | --- |
| `event: patch` | Session failure → reconnect | Black-box / integration fixtures |
| Endpoint `relays` containing an IP literal | `Rejected`; SSE stays open | `tests/managed_session_apply.rs` |
| Relay `replacement_generation` in the retired 32-hex form | `Rejected`; prior authorization and hint retained | `tests/managed_relay_authorization.rs` |
| Control TLS terminator offering only classical groups or only TLS 1.2 | Session failure → reconnect, before any HTTP/2 | `tests/managed_session_downlink.rs` |
| SSE response `307` redirect | Session failure → reconnect (redirects not followed) | `tests/managed_session_downlink.rs` |
| State response `500` | Session failure → reconnect; first snapshot on the new connection applies fresh input and sends a fresh full state PUT even when `revision` repeats | `tests/managed_session_apply.rs` |
| 60 s silence after first snapshot | Session failure → reconnect | `tests/managed_session_downlink.rs` |
| Snapshot with empty `"revision":""` | Session failure → reconnect | Unit coverage in `src/managed_session/snapshot.rs` |
| Snapshot over 4 MiB | Session failure → reconnect, before any parsing | Unit coverage in `src/managed_session/snapshot.rs` |
| Identity key replaced with a different SPKI fingerprint under a running Managed process | Refused before opening a new Control TLS/HTTP/2 stream or Tunnel dial, logging an actionable restart requirement; same-SPKI cert regeneration and CA updates continue to succeed | `tests/managed_session_downlink.rs`, `tests/managed_relay_authorization.rs`, `tests/managed_endpoint_assignment.rs` |
| Relay snapshot at every count limit with the longest values | Applied | `tests/managed_session_apply.rs` |
| Competing hosting `runewarp run` receiving `409 Conflict` while an incumbent host and concurrent `runewarp connect` callers share the key | Competing host exits nonzero after 5 bounded attempts; incumbent host and callers keep serving | `src/managed_session/contract/tests.rs`, `tests/peer_cli.rs` |
| Endpoint `empty -> active -> empty` assignment on one hosting session | Zero Relay dials on empty, converged empty state `{"revision":...,"relays":{},"services":{"seq":...,"names":[]}}`, active traffic, and preserved `Retiring` connection until remote close | `tests/managed_endpoint_assignment.rs` |
| Assigned Visitor passthrough through a loopback Relay and Control fixture | Exact and one-label wildcard SNI, competing local rules, unavailable TLS, reassignment, withdrawal, offline reload, reconnect and a surviving private flow. These tests exercise local sockets, not a deployed Control server. | `tests/peer_cli.rs` |
| Hosting Service inventory across `SIGHUP` opt-in, rejected/oversized reload, caller churn, stale session PUT (`409`), opt-out, periodic refresh, and reconnect | Sorted opted-in names only (never private Services, backends, paths, keys, or policies), 64 KiB pre-activation cap without truncation, monotonic per-session `seq` reset to `1` on reconnect, caller omission | `src/managed_session/state.rs`, `src/endpoint/config_reload.rs`, `tests/managed_session_apply.rs`, `tests/peer_cli.rs` |
| Ordered Relay withdrawal completion across disconnect before, during, and after apply, reconnect with equal Revision, stale session and overlapping/replaced generation reports (`409`), repeated withdrawal after identical regrant, coalescing, supersession, and held affected forwarding | `completed_change_seq` emitted only after both affected public Visitor work and private Endpoint link forwarding end locally, cancel-safe commit across disconnect, no premature completion or old-revision/new-state pairing, unrelated traffic preserved (fixture verification against stand-in Control servers, separate from live Control verification) | `tests/managed_session_apply.rs`, `src/relay/join/tests/peers/managed/revisions.rs`, `tests/managed_relay_authorization.rs` |

Black-box fixtures under `tests/managed_session_*.rs`, `tests/managed_relay_authorization.rs`, and `tests/managed_endpoint_assignment.rs` are the executable reference for session, Relay, and Endpoint outcomes.

### Wire fixtures

Canonical JSON for each role and direction lives in [`tests/fixtures/v1-managed/`](../tests/fixtures/v1-managed/), and Core's parsing, validation and serialization tests run against every file. Control implementers can use the same files as conformance fixtures. Object keys in state documents appear in the order Core writes them. Fixture tests and black-box tests against stand-in Control servers verify Core's wire behavior, separate from live Control verification.

| Fixture | Direction | Covers |
| --- | --- | --- |
| `contract-markers.json` | Both events headers | The one accepted `runewarp-contract` value and the rejected absent, repeated, joined and other values |
| `relay-generation-headers.json` | `GET /v1/relay/events` header | The canonical UUIDv7 `runewarp-relay-generation` form and the rejected absent, malformed, non-UUIDv7, repeated and joined values |
| `endpoint-role-headers.json` | `GET /v1/endpoint/events` header | The accepted `hosting` and `caller` values for `runewarp-endpoint-role` and the rejected absent, empty, uppercase, unknown, whitespace, repeated and joined values |
| `relay-snapshot.json` | `GET /v1/relay/events` snapshot | Visitor-only, mixed and peer-only Tunnels, `allow_peers` omitted, populated and `[]`, `http_redirect`, `visitor_networks`, `replacement_generation`, and `change_seq` |
| `relay-snapshot-drain.json` | `GET /v1/relay/events` snapshot | A peer-only Tunnel with `drain: true` and `change_seq` |
| `relay-snapshot-empty.json` | `GET /v1/relay/events` snapshot | Empty `tunnels` with `change_seq` |
| `relay-inputs-rejected.json` | `GET /v1/relay/events` inputs | Named Relay inputs Core rejects, such as a Tunnel with neither role, a named or wildcard caller, Visitor settings on a peer-only Tunnel, and zero, null, negative, or non-integer `change_seq` values |
| `relay-state.json` | `PUT /v1/relay/state` body | Occupied and unoccupied Tunnels with in-flight work and `completed_change_seq` |
| `relay-state-drained.json` | `PUT /v1/relay/state` body | Reported quiescence after a drain with `completed_change_seq` |
| `endpoint-snapshot.json` | `GET /v1/endpoint/events` snapshot | Assignment-only routing with all three certificate sources, unsorted `relays` with default and explicit ports, and a `peers` directory |
| `endpoint-snapshot-empty.json` | `GET /v1/endpoint/events` snapshot | Local routing and empty `relays` with the directory omitted |
| `endpoint-inputs-rejected.json` | `GET /v1/endpoint/events` inputs | Named Endpoint inputs Core rejects, including invalid policy, overlaps, wildcard scope, peer names, keys and directory shapes |
| `endpoint-state.json` | `PUT /v1/endpoint/state` body | Hosting and validated replacement generations split across `joined`, `visitor` and `peer`, a caller-only join, an unjoined Relay, and hosting `services` (`seq` and sorted `names`) |
| `endpoint-state-one-shot.json` | `PUT /v1/endpoint/state` body | A `runewarp connect` caller session joined to one of three assigned Relays, omitting `services` |
| `endpoint-state-empty.json` | `PUT /v1/endpoint/state` body | Hosting session with empty `relays` map and explicit empty `services.names` (`[]`) |

## Interoperability checklist for Control

Label each requirement as **Control must** (wire contract Control implements) or **Core does** (runtime behavior Control can rely on).

### Control must

- [ ] Serve HTTPS with a certificate the runtime trusts under system roots or `ca-file`
- [ ] Terminate TLS 1.3 with the X25519MLKEM768 key exchange group; Core offers no other group or version. Upgrade the TLS terminator before upgrading Relays and Endpoints
- [ ] Require TLS client certificates and authorize by role identity
- [ ] Negotiate HTTP/2 (`h2`); reject HTTP/1.1-only peers
- [ ] Require exactly one `runewarp-contract: 2` on every events request before admitting the session, and send exactly one on the success response
- [ ] Require exactly one canonical lowercase hyphenated UUIDv7 `runewarp-relay-generation` on `GET /v1/relay/events` before admitting the session, allocating a session ID, or sending a snapshot; reject missing or invalid values with empty `400` and conflicting generation identities with empty `409`, and keep session incarnation distinct from Relay runtime generation
- [ ] Require exactly one `runewarp-endpoint-role` (`hosting` or `caller`) on `GET /v1/endpoint/events` before admitting the session, allocating a session ID, or sending a snapshot; reject missing or invalid values with empty `400`, reject a competing `hosting` session on an occupied slot with empty `409` without displacing the incumbent, and allow concurrent `caller` sessions alongside the hosting session under the same identity
- [ ] Accept several simultaneous sessions under one identity and keep each session's reports separate
- [ ] Expose exact paths `/v1/relay/events`, `/v1/endpoint/events`, `/v1/relay/state`, `/v1/endpoint/state`
- [ ] Accept exactly one SSE downlink per connection for the matching role path
- [ ] Respond to SSE with status `200` and `Content-Type: text/event-stream`, ignoring `Accept`
- [ ] Mint one fresh canonical UUIDv7 `runewarp-session-id` per accepted downlink and require its exact echo alongside identity/source binding on every state PUT
- [ ] Reject missing, malformed, duplicate or stale request IDs, and Relay state bodies whose `generation` disagrees with the session-bound `runewarp-relay-generation`, with empty ended `409` before mutation or unknown-revision closure of the current session
- [ ] Assign a strictly increasing positive `change_seq` (`>= 1`) per Relay authorization publication when tracking ordered withdrawal completion (advancing on repeated content, identical regrants, and rollbacks), validate `(completed_change_seq, revision)` against snapshots published to that `(enrollment, generation)`, and certify a withdrawal `W` on `(enrollment, generation)` only from an accepted current-session report with `completed_change_seq = C >= W` where every snapshot published to that `(enrollment, generation)` in `[W, C]` continuously omitted the withdrawn grant (never from `revision` equality, aggregate counts, another generation's report, or a later withdrawal after an intervening regrant)
- [ ] Emit `event: snapshot` full documents only (no v1 patches)
- [ ] Send a current full snapshot as the first data event on every connection
- [ ] Use non-empty opaque `revision` values that identify immutable complete role content excluding Relay `change_seq` publication metadata (max 128 Unicode scalars; no ASCII whitespace or controls)
- [ ] Require unique opaque `tunnels[].id` (**Tunnel ID**) on every managed Relay tunnel (same opaque-string rules as revision)
- [ ] Use plural-only Relay fields `tunnels[].visitor_hostnames` / `tunnels[].allow_hosts` / `tunnels[].allow_peers` and Endpoint fields `routing` / `relays` / `peers`, with `rw1` identity values
- [ ] Give each Tunnel `visitor_hostnames`, `allow_peers` or both, and send `http_redirect` and `visitor_networks` only beside `visitor_hostnames`
- [ ] Send each Endpoint only the `peers` names it should resolve; a name grants nothing
- [ ] Upgrade Control, Relays and Endpoints together for a contract cutover; see the [upgrade guide](upgrading-v0.3-to-v0.4.md)
- [ ] Allow empty overall `tunnels` / `relays` collections
- [ ] Send Relay `replacement_generation` only as a canonical lowercase hyphenated UUIDv7, and omit it when there is no hint
- [ ] Send Relay `drain` only as a boolean, and treat drain as one-way: a drained Relay never serves again
- [ ] Send `http_redirect` only as a boolean, or omit it for `true`.
- [ ] Send `visitor_networks` only as an array of valid IPv4/IPv6 CIDRs, or omit it to allow every source (`[]` refuses every Visitor).
- [ ] Emit SSE comment keepalives often enough that silence stays under 60 s (20 s cadence recommended)
- [ ] Accept state `PUT` only after the matching downlink is active on that connection
- [ ] Respond to successful state writes with exact `204` and an already-ended empty body
- [ ] Keep snapshots within Core's documented size and cardinality limits ([SSE profile](sse.md#limits) 4 KiB line and 64 B event type, 4 MiB snapshot / event data, 4,096 tunnels, 4,096/256 Public hostnames, 4,096/64 Endpoint identities, 16,384/64 Visitor networks, 16,384/256 caller grants, 256 Relay addresses, 256 hostname assignments, 4,096 peer names)
- [ ] Accept the Relay and Endpoint state documents shown above (including hosting `services` with per-session monotonic `seq` and sorted `names`, and its absence on `caller` sessions), own any inventory freshness/storage policy on Control, and ignore unknown fields
- [ ] Do not rely on Core following redirects or honoring `Retry-After`
- [ ] Do not rely on SSE `id` / `retry` / Last-Event-ID replay

### Core does

- [ ] Open one Managed session per runtime, including each `runewarp connect`, with one SSE downlink and full state documents
- [ ] Require exactly one `runewarp-contract: 2` on the events response before reading any snapshot
- [ ] Send exactly one canonical UUIDv7 `runewarp-relay-generation` on `GET /v1/relay/events`, identical across reconnects within one running Relay process and fresh on restart, and omit it on Endpoint events and state PUTs
- [ ] Send exactly one `runewarp-endpoint-role` (`hosting` for `runewarp run`, `caller` for `runewarp connect`) on `GET /v1/endpoint/events`, omit it on Relay events and state PUTs, and retry `409 Conflict` on a `hosting` session with bounded backoff up to 5 consecutive attempts (reset once admitted) before exiting cleanly without displacing the incumbent
- [ ] Validate one canonical response incarnation before snapshot acceptance and echo that downlink's ID on every state report, including after reconnect
- [ ] Fail the session on malformed/unknown SSE events, size/cardinality limit violations, and reconnect with the shared backoff policy
- [ ] Ignore unknown JSON fields outside `routing` in known v1 snapshots
- [ ] Skip apply on equal already-applied `(revision, change_seq)` while idle with no queued snapshot on the same connection; always apply a newer `change_seq` even when `revision` repeats, reject regressed or conflicting `change_seq` on a live connection, and always apply fresh input and send a fresh full state PUT on reconnect even when `revision` and `change_seq` repeat
- [ ] Collapse mid-apply snapshots to the newest candidate without ever reporting superseded or rejected `change_seq` values
- [ ] Report only successfully applied revisions, deferring new state PUTs while applying and rendering payloads while idle so old revisions and completion sequences never pair with post-swap router facts
- [ ] Emit `completed_change_seq` on Relay state documents only after both affected public Visitor work and private Endpoint link forwarding end locally, completing in-progress Relay commits safely across Control disconnect without leaving partial Tunnel pools or forgotten cancelled work
- [ ] Send a state document when a reported fact changes, keeping one request in flight, one pending, and at most one start per second, off the reconciliation critical path
- [ ] Include `services` (`{"seq": <u64>, "names": [...]}` with explicit `[]` when empty) on every `hosting` Endpoint state PUT with per-session monotonic `seq` reset to `1` on reconnect, enforce the 64 KiB pre-activation encoded cap without truncation, and omit `services` on every `caller` and Relay state PUT
- [ ] Refresh idle live `hosting` Endpoint state every 30 s by default (resetting whenever any PUT starts); send no periodic refresh on Relay or `caller` sessions
- [ ] Gate managed Relay readiness on the first successful apply; retain authorization through later Control loss
- [ ] Keep **Relay readiness** available for a valid empty Tunnel collection while authorizing no work
- [ ] Maintain managed Endpoint assignments independently per address; Retire removals without local close; re-adopt on re-add
- [ ] Pin the process's startup SPKI identity fingerprint and refuse a changed identity key on reload or live reconnect with an actionable restart requirement, opening no new Managed stream under the changed identity while still permitting same-SPKI certificate regeneration and Control CA updates without restart
- [ ] Keep applied state memory-only across process restart
- [ ] Keep the Managed session active through Relay graceful shutdown until final process exit, and after a Managed drain until the process is terminated
- [ ] Finish a Managed drain within `graceful-shutdown-duration` (from `relay.toml`) of its start
- [ ] Leave desired-versus-applied drift comparison and health classification to Control; report only the applied revision and the documented role facts
- [ ] Suppress a Relay `replacement_generation` equal to the Relay's own generation; publish any other hint to Tunnel control streams before reporting the revision

## Outside the Core contract

The following remain outside this contract and must not be assumed from Core:

- hosting topology, persistence, publication transactions, and desired-versus-applied comparison
- Warming / Degraded / staleness product labels and health classification
- Certificate issuance, enrollment, offline/delete APIs, and identity-cardinality policy
- Lifecycle classification, capacity ownership, and the policy for when to drain a Relay
- v1 patch events, capability negotiation, HTTP/3 Control, and browser EventSource compatibility

Process termination still uses Core's graceful process shutdown path. A Managed drain reuses those steps without ending the process.
