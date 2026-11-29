# Manual Relay CA and exclusive Endpoint trust

## Status

Accepted (terminology and trust selection updated per [ADR 0010](0010-rename-server-and-client-to-relay-and-endpoint.md)). The manual Relay CA is superseded by [ADR 0011](0011-core-issues-no-ca-signed-certificates.md); Exclusive CA trust stands.

## Context

Private deployments need a stable trust anchor for the **Relay hostname** without silently retaining trust in unrelated public roots.

## Decision

Until v0.3, the manual **Relay certificate** path used a private **Relay CA** to issue the Relay leaf. From v0.3, Core runs no Relay CA (see ADR 0011), and the manual path uses a self-signed Relay certificate from `runewarp relay cert` or operator-supplied files.

In v0.3, setting root `ca-file` (or `--ca-file`) selects **Exclusive CA trust** against that PEM bundle for every Runewarp peer the process dials over TLS (Relays for `serve`, Control for both `serve` and `relay`), and omitting it selects system roots. Every certificate in the bundle is a trust anchor, so the bundle may hold a CA certificate or a self-signed Relay certificate. There is no `trust` mode key and no implicit default CA path; an empty, missing, unreadable, certificate-less, or invalid bundle fails closed rather than falling back to system roots.

## Consequences

- configured private trust does not combine with the system trust store
- starting in v0.3, operators name one trust bundle explicitly via root `ca-file` or `--ca-file` when opting out of system roots
- using a private CA for one peer and system roots for another is no longer supported; an operator who opts out of system roots must include every required peer certificate or CA in that bundle
- a self-signed Relay certificate in `ca-file` never expires, so Endpoint trust changes only when the operator replaces it
- **Relay ACME** remains the expected default for most publicly reachable deployments
