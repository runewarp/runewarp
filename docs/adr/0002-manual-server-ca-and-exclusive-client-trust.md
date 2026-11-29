# Manual Relay CA and exclusive Endpoint trust

## Status

Accepted (terminology and trust selection updated per [ADR 0010](0010-rename-server-and-client-to-relay-and-endpoint.md))

## Context

Private deployments need a stable trust anchor for the **Relay hostname** without silently retaining trust in unrelated public roots.

## Decision

The manual **Relay certificate** path uses a private **Relay CA** to issue the Relay leaf. In v0.3, setting root `ca-file` (or `--ca-file`) selects **Exclusive CA trust** against that PEM CA bundle for every Runewarp peer the process dials over TLS (Relays for `serve`, Control for both `serve` and `relay`), and omitting it selects system roots. There is no `trust` mode key and no implicit default CA path; an empty, missing, unreadable, certificate-less, or invalid bundle fails closed rather than falling back to system roots.

## Consequences

- ordinary Relay leaf renewal does not change Endpoint trust
- configured private trust does not combine with the system trust store
- starting in v0.3, operators name one CA bundle explicitly via root `ca-file` or `--ca-file` when opting out of system roots
- using a private CA for one peer and system roots for another is no longer supported; an operator who opts out of system roots must include every required peer CA in that bundle
- the simple path may colocate the private Relay CA key with the public Relay in `state/`, trading stronger key separation for operational simplicity
- **Relay ACME** remains the expected default for most publicly reachable deployments
