# Relay-authoritative routing with Hostname mirroring

## Status

Accepted (terminology updated per [ADR 0010](0010-rename-server-and-client-to-relay-and-endpoint.md))

## Context

The **Relay** must authorize public traffic before an **Endpoint** can select a local **Service**, while **TLS passthrough** prevents either side from relying on HTTP-layer metadata.

## Decision

Runewarp keeps public routing authority on the **Relay** and does not use Endpoint registration or in-protocol Service identifiers. Operators mirror **Public hostnames** in Relay **Tunnels** and Endpoint **Services** when both sides need exact hostname matching. The Relay chooses the Tunnel and the Endpoint chooses the Service from the forwarded ClientHello.

## Consequences

- **Public hostname authorization** remains explicit and Relay-owned
- the public data path stays independent of **Control** negotiation
- operators must keep mirrored hostname sets consistent when they do not use a **Catch-all Service**
- Tunnel and Service groupings may differ as long as the hostname coverage agrees
