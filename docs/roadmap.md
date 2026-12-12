# Roadmap

The reference docs describe current Runewarp behavior. This page summarizes future Core themes; live GitHub issues own detailed investigation and implementation state.

Status terms are intentionally broad:

- **Active:** tracked by a current issue map
- **Exploring:** useful direction without a committed design

## Current baseline

Runewarp ships TLS-over-TCP ingress through a public Relay and outbound QUIC Tunnel connections to Endpoints. It supports static and Managed-session configuration, explicit Public-hostname authorization, Endpoint-side passthrough or Terminate mode, pooled Endpoint instances, static fanout, readiness, bounded graceful shutdown, ACME and manual trust paths, multi-architecture container publication, and documented service-manager operation: hardened systemd units in the Linux packages and a `brew services` Endpoint on macOS (see the [service-manager guide](service-manager.md)).

See [architecture](architecture.md), [protocol](protocol.md), and [configuration](configuration.md) for implemented behavior.

## Protocol evolution — Active

The [HTTP/3 reverse-tunnel issue map](https://github.com/runewarp/runewarp/issues/167) tracks the remaining HTTP/3 reverse-tunnel work. Endpoint and Relay runtimes now run one WebTransport session per Tunnel connection on the published `web-transport-quinn` crate ([ADR 0017](adr/0017-web-transport-quinn-stack.md)), with ALPN `h3`, required mTLS, no application 0-RTT, the Tunnel control-stream gate and Relay-opened Visitor streams. Permit-backed credit shares the Endpoint-instance budget across connections. Graceful Relay shutdown seals placement, sends `drain` and lets Endpoint Visitors complete. Each Tunnel wire change requires a lockstep upgrade of Endpoints and Relays, without fallback.

Graceful Endpoint shutdown withdraws every Tunnel connection from placement and lets committed Visitors finish under one Endpoint deadline. Managed configuration stays on the separate Managed session.

Generic private access, mesh, NAT traversal, CONNECT-UDP, and CONNECT-IP remain outside this committed Core track.

## Public QUIC passthrough — Active

The [Public QUIC issue map](https://github.com/runewarp/runewarp/issues/114) plans two milestones. In both, the Relay reads only routing metadata and never sees payload.

### Milestone 1: Public QUIC passthrough

The [Public QUIC passthrough spec](https://github.com/runewarp/runewarp/issues/540) plans Visitor QUIC, including browser HTTP/3, through to a Service's own QUIC backend. Today Visitors reach Services over TCP only.

- By default, the Relay's Tunnel UDP sockets will also accept Visitor QUIC. The Relay reads the SNI from a new Visitor's Initial packet, as it reads the SNI from a TLS ClientHello today, and decrypts nothing past it. An SNI equal to the Relay hostname marks a Tunnel connection.
- The Relay carries each Visitor's UDP payloads as WebTransport datagrams on the existing Tunnel connection, one Visitor association per Visitor. The Endpoint sends them on to the Service's `udp://` backend over a UDP socket of its own per Visitor. The backend terminates QUIC and TLS, so neither the Relay nor the Endpoint can read the traffic.
- A refused Visitor gets a QUIC close with `unrecognized_name` and falls back to TCP. The Relay never sends version negotiation, Retry or a stateless reset toward a Visitor.
- Visitor QUIC shares the `tunnel-listeners` sockets by default, so a Relay opens no new port. The Relay key `visitor-quic-listeners` can move it to other addresses.

New keys:

- Relay `[[tunnel]] visitor-protocols` defaults to `["tls"]`. `["tls", "quic"]` turns on Visitor QUIC for that Tunnel. Managed snapshots mirror it as `tunnels[].visitor_protocols`.
- Service `backend` takes one target or a list with at most one target per transport, such as `["tcp://127.0.0.1:8443", "udp://127.0.0.1:8443"]`.
- Service `visitor-quic = "passthrough"` opts a Service in and needs a `udp://` target.
- Relay `visitor-quic-listeners` lists the UDP addresses for Visitor QUIC.

Milestone 1 leaves out:

- Visitor address disclosure to the backend ([#503](https://github.com/runewarp/runewarp/issues/503)). The backend sees the Endpoint, not the Visitor.
- Connection migration and address rebinding for Visitors ([#467](https://github.com/runewarp/runewarp/issues/467)). A Visitor whose address changes reconnects, and an established Visitor QUIC connection does not move to another Relay or Endpoint. Multi-instance Relays rely on per-instance UDP affinity.
- Endpoint termination of Visitor QUIC ([#507](https://github.com/runewarp/runewarp/issues/507)).
- Public raw UDP routed by port ([#504](https://github.com/runewarp/runewarp/issues/504)).
- A second HTTP/3 session on the Tunnel connection, such as CONNECT-IP ([#466](https://github.com/runewarp/runewarp/issues/466)).

### Milestone 2: Forward mode

Forward mode will let an Endpoint reach another Endpoint's Services through the Relay over an end-to-end encrypted Endpoint link, for any protocol. It adds peers, `[[forward]]` and `runewarp connect`. Its spec is not written yet; the map records the decisions so far.

## Availability — Exploring

- predictable handling of pre-establishment placement failure
- clearer pool-member diagnostics and replica identity failures
- multi-node Relay routing and failover without centralizing the data path
- zero-downtime Relay rollout mechanics around readiness and bounded drain

## Routing and metadata — Exploring

- health-aware routing that fails closed when no healthy target exists
- routing lint and doctor tooling for Hostname mirroring drift and trust-material errors

## Operator experience — Exploring

- validated live config reload with explicit in-flight behavior
- `config show`, `config init`, and `config edit` workflows
- shorter Endpoint startup forms, such as positional `HOST=TARGET` arguments
- IP-literal Relay addresses; deferred because Visitors need DNS names for SNI anyway, and `sslip.io` with a self-signed Relay certificate covers an IP-only Relay link today
- clearer external/NAT port mapping and later per-hostname public ports; Relay listeners already support multiple IPv4/IPv6 addresses and configurable ports through `visitor-listeners` and `tunnel-listeners`

## Performance and timeouts — Exploring

- benchmark backend connection reuse before adding pooling complexity; keeping one backend connection per stream is an acceptable outcome
- review handshake, connection, retry, idle, and shutdown timers against Runewarp's transport model before changing defaults

## Trust and privacy — Exploring

- Encrypted ClientHello where ecosystem support can coexist with SNI-based authorization
- overlapping Endpoint-identity and Relay certificate trust rotation without coordinated outages

## Managed extensions — Exploring

The implemented Core Managed-session contract is normative in [`managed.md`](managed.md). Potential extensions include Control-issued attestations for existing durable Endpoint identities and explicit Relay-management APIs. Persistence, product lifecycle state, certificate issuance, and hosted deployment topology remain outside the current Core contract.

## Deliberate non-goals

- customer TLS termination on the public Relay edge
- plaintext HTTP ingress on the public edge, beyond the opt-in local redirect to HTTPS
- HTTP-layer routing, including paths, headers, or request transformation
- generic private-network, mesh, or VPN behavior

Plain HTTP Local backends are supported only behind a Service with `visitor-tls = "terminate"`, where the Endpoint terminates Visitor TLS before forwarding plaintext TCP.
