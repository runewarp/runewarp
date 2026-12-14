# Roadmap

This page separates what Core implements on `main` from deferred work and ideas under exploration. See the [changelog](../CHANGELOG.md) for release status.

## Current baseline

Runewarp carries two kinds of traffic over the same outbound WebTransport Tunnel connections.

- **Public ingress.** Visitors reach a Public hostname over TLS on TCP. The Relay routes by SNI. The Endpoint passes TLS through to the backend or terminates it locally.
- **Forward mode.** Endpoints reach a named private Service by exact Endpoint identity. A Forward listens locally for TCP or UDP. `runewarp connect` carries one TCP connection over standard input and output. Both the Relay and the Service authorize the caller. Private UDP opens no public UDP service.

Both paths support Static and Managed mode. See [Reach a peer](usage.md#reach-a-peer), [configuration and reload](configuration.md#config-reload), [the protocol](protocol.md) and the [coordinated v0.4 upgrade](upgrading-v0.3-to-v0.4.md).

## Forward mode acceptance — Deferred

The [implementation](https://github.com/runewarp/runewarp/issues/563) is complete. [Measurements through the binary](research/forward-cutover-paths.md) cover shaped IPv4 and IPv6 paths on one machine. [Real-network acceptance](https://github.com/runewarp/runewarp/issues/578) resumes when Forward mode is first deployed against managed Runewarp. It covers contention, packet sizes, loss, recovery and Relay restarts across separate machines.

## Public QUIC passthrough — Deferred

Public Visitors still use TCP. [Public QUIC passthrough](https://github.com/runewarp/runewarp/issues/540) would carry Visitor QUIC traffic to a backend that terminates QUIC and TLS. The [Retry prototype](https://github.com/runewarp/runewarp/issues/556#issuecomment-7647955741) did not establish how a Relay could independently bound traffic back to a Visitor when Retry is skipped or the Visitor disappears.

The [decision to defer passthrough](https://github.com/runewarp/runewarp/issues/557#issuecomment-7689105858) closed the [Wayfinder map](https://github.com/runewarp/runewarp/issues/114). Implementation can resume only after the maintainer [approves a design for independent return-traffic protection](https://github.com/runewarp/runewarp/issues/581). Final lab acceptance also requires [implementing and verifying that protection](https://github.com/runewarp/runewarp/issues/582). Public QUIC is independent of Forward mode and is not required for v0.4.

Other explorations cover [Visitor address disclosure](https://github.com/runewarp/runewarp/issues/503), [migration](https://github.com/runewarp/runewarp/issues/467), [Endpoint termination of Visitor QUIC](https://github.com/runewarp/runewarp/issues/507) and [public UDP by port](https://github.com/runewarp/runewarp/issues/504).

## Private connectivity — Exploring

These ideas have no committed design or delivery date.

- [IP networking with CONNECT-IP](https://github.com/runewarp/runewarp/issues/466)
- [Direct and LAN paths](https://github.com/runewarp/runewarp/issues/508) and [single-layer forwarding](https://github.com/runewarp/runewarp/issues/502)
- [Sharing a local daemon](https://github.com/runewarp/runewarp/issues/506) and [embedding a forwarder](https://github.com/runewarp/runewarp/issues/509)
- [Load balancing a Service across independent identities](https://github.com/runewarp/runewarp/issues/562) and [alternative membership and link rules](https://github.com/runewarp/runewarp/issues/505)

## Availability — Exploring

- predictable handling of pre-establishment placement failure
- clearer pool-member diagnostics and replica identity failures
- multi-node Relay routing and failover without centralizing the data path
- zero-downtime Relay rollout mechanics around readiness and bounded drain

## Routing and metadata — Exploring

- health-aware routing that fails closed when no healthy target exists
- routing lint and doctor tooling for Hostname mirroring drift and trust-material errors

## Operator experience — Exploring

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
- mesh or VPN behavior, such as routing whole networks; a Forward reaches one named Service

For public ingress to a plain HTTP backend, use `visitor-tls = "terminate"` at the Endpoint. Private flows carry the application's own bytes through the encrypted Endpoint link.
