# PROXY v2 address boundaries and stream framing

## Status

Accepted for the PROXY v2 boundary; its transport and ALPN statements are superseded by [ADR 0006](0006-http3-tunnel-connections.md). Terminology updated per [ADR 0010](0010-rename-server-and-client-to-relay-and-endpoint.md).

## Context

Runewarp can accept Visitors directly or behind a TCP load balancer, while Local backends independently decide whether they can consume PROXY protocol. Passing an upstream header through unchanged would couple those trust boundaries and retain unneeded metadata. Carrying the canonical address tuple on Tunnel streams changes the existing `runewarp/1` application-stream framing.

## Decision

The Relay normalizes direct socket addresses or a trusted strict-PROXY-v2 header into one **Canonical Visitor TCP tuple**. Every Relay-opened `runewarp/1` application stream starts with a newly encoded PROXY v2 TCP header containing that tuple. The Endpoint always validates and consumes this internal header, then independently regenerates a PROXY v2 header only for Services that opt into **Backend PROXY emission**.

The `runewarp/1` ALPN remains unchanged. Mixed binaries using old and new application-stream framing are unsupported; Relay and Endpoint must be upgraded together.

## Consequences

- ingress TLVs and raw bytes never cross trust boundaries
- direct and load-balanced ingress produce the same internal address contract
- each Service explicitly controls its Local backend byte stream
- invalid internal framing rejects only that application stream
- deployments cannot roll Relay and Endpoint framing changes independently

## Amendment, 14 December 2026

Forward mode keeps the internal header on every Visitor stream and adds peer traffic that never carries one. The operator names change in the [v1 cutover](0020-coordinated-v1-cutover-and-contract-markers.md), with no aliases: Relay `visitor-proxy-protocol` and `visitor-proxy-trusted-networks` become `visitor-tcp-proxy-protocol` and `visitor-tcp-proxy-trusted-networks`, and Service `proxy-protocol` becomes `visitor-tcp-proxy-protocol`. The old keys, flags and non-empty `RUNEWARP_RELAY_VISITOR_PROXY_*` variables fail startup instead of warning.

- Relay ingress applies only to the Visitor and HTTP redirect TCP listeners. Each side is still off unless set, and `"v2"` and a non-empty trusted list require each other.
- A Service emits a fresh header only for Visitor traffic. A peer flow carries no address or identity metadata and no UDP header, so a Service with `allow-peers` rejects `visitor-tcp-proxy-protocol`. A backend shared by both audiences must accept the bytes of both.
- A peer is never treated as a TLS Visitor, even when its payload looks like a ClientHello.
