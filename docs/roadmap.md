# Roadmap

The reference docs describe current Runewarp behavior. This page summarizes future Core themes; live GitHub issues own detailed investigation and implementation state.

Status terms are intentionally broad:

- **Active:** tracked by a current issue map
- **Exploring:** useful direction without a committed design

## Current baseline

Runewarp ships TLS-over-TCP ingress through a public Relay and outbound QUIC Tunnel connections to Endpoints. It supports static and Managed-session configuration, explicit Public-hostname authorization, Endpoint-side passthrough or Terminate mode, pooled Endpoint instances, static fanout, readiness, bounded graceful shutdown, ACME and manual trust paths, and multi-architecture container publication.

See [architecture](architecture.md), [protocol](protocol.md), and [configuration](configuration.md) for implemented behavior.

## Protocol evolution — Active

The [HTTP/3 reverse-tunnel issue map](https://github.com/runewarp/runewarp/issues/167) tracks the remaining HTTP/3 reverse-tunnel work. Endpoint and Relay runtimes now use ordinary HTTP/3 on the git-pinned `runewarp/h3` fork's `h3`, `h3-quinn` and `h3-webtransport`, with ALPN `h3`, required mTLS, no application 0-RTT, the Tunnel event-stream gate and Relay-opened WebTransport Visitor streams. Permit-backed credit shares the Endpoint-instance budget across connections. Graceful Relay shutdown uses GOAWAY followed by WebTransport DRAIN/CLOSE and Endpoint Visitor completion. Endpoints and Relays require a lockstep upgrade from the earlier receive-slot carrier and `runewarp/1`, without fallback.

Graceful Endpoint shutdown withdraws every Tunnel connection from placement and lets committed Visitors finish under one Endpoint deadline. Managed configuration stays on the separate Managed session.

Generic private access, mesh, NAT traversal, CONNECT-UDP, and CONNECT-IP remain outside this committed Core track.

## Public QUIC passthrough — Active

The [Public QUIC issue map](https://github.com/runewarp/runewarp/issues/114) investigates routing ordinary QUIC-native Visitors, including browser HTTP/3, to QUIC-capable Local backends while keeping customer traffic opaque to the public Relay.

The open questions are shared UDP listener classification, routing and trust, relay substrate, lifecycle guarantees, and operator configuration. DTLS and generic UDP forwarding remain exploratory until their routing and authorization model is equally clear.

Visitor HTTP/3 QUIC passthrough needs its own UDP listener configuration key. A single-IP self-hosted deployment must share UDP 443 between Visitor QUIC and Tunnel QUIC, so routing must inspect SNI in the QUIC Initial. This is a future constraint; the current Visitor listener accepts TCP only and the Tunnel listeners carry HTTP/3 with ALPN `h3`.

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
- documented service-manager operation before any background-process CLI surface: Linux packages ship hardened systemd units with a [service-manager guide](service-manager.md); a Homebrew service on macOS is next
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

Plain HTTP Local backends are supported only behind a Service with a `tcp://` backend, where the Endpoint terminates Visitor TLS before forwarding plaintext TCP.
