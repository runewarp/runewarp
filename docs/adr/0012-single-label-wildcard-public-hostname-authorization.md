# Single-label wildcard Public hostname authorization

Operators running dynamic subdomains, such as per-branch previews (`pr-123.preview.example.com`) or per-tenant hosts, had to list every **Public hostname** on a Relay **Tunnel** and change config or Managed input for each new name. `tunnel[].hostnames`, `service[].hostnames`, and Managed `tunnels[].hostnames` now also accept a **Wildcard Public hostname**, `*.parent.domain`, alongside exact hostnames. A wildcard matches exactly one leftmost label: `*.preview.example.com` covers `a.preview.example.com`, not `preview.example.com` or `a.b.preview.example.com`. The parent needs at least two labels and at most 251 bytes, so `*.com` is rejected and the shortest child still fits 253 bytes. There is no Public Suffix List.

An exact grant always wins over a wildcard, including when the exact hostname sits on another Tunnel or Service. Single-label wildcards with different parents never overlap, so that is the only precedence rule. One overlap rule serves static Relay config, Managed input, the Relay Authorization snapshot, and Endpoint Service validation: identical normalized entries are rejected within and across Tunnels or Services; an exact entry under any wildcard is allowed; an exact Relay hostname entry is rejected; a wildcard covering the Relay hostname is allowed, and the lookup itself never routes the Relay hostname.

The Authorization snapshot keeps an exact map and a wildcard-parent map. Lookup is an exact `get`, then a `get` of the parent left after stripping the first label, with no allocation. The chosen Tunnel is final: an offline exact Tunnel never falls through to a wildcard Tunnel. Authorization replacement uses the same lookup to decide which live Visitor streams stay authorized, so adding or removing a carve-out moves only its hostname and resets only that hostname's streams.

This narrows the "explicit Public hostnames" wording of [ADR 0001](0001-server-authoritative-routing-with-hostname-mirroring.md) but keeps its decision: routing authority stays Relay-owned, and a wildcard is an explicit operator grant.

## Considered options

- **Multi-label (`**`) or suffix wildcards.** Rejected because they overlap each other, need longest-match precedence, and do not match TLS certificate wildcard semantics.
- **Public Suffix List validation.** Rejected because it adds a moving dependency for little gain; requiring two parent labels stops the common `*.com` typo.
- **Falling through to a wildcard Tunnel when the exact Tunnel is offline.** Rejected because traffic for a carved-out name would silently reach a different operator boundary.
- **Exclusion syntax (`!name`).** Rejected because an exact carve-out on another Tunnel already expresses it.

## Consequences

- A wildcard grants every matching label, including names with no DNS record, so operators scope wildcards to subtrees they control.
- Terminate-mode wildcard Services serve an operator-supplied wildcard certificate from their own `cert-file` and `key-file`. The startup SAN check treats a wildcard SAN as covering the identical wildcard entry. Core issues no certificates ([ADR 0011](0011-core-issues-no-ca-signed-certificates.md)).
- Endpoint ACME stays exact-only because TLS-ALPN-01 cannot issue wildcard certificates. A terminating wildcard Service needs its own `cert-file` and `key-file`, and a config error names that fix if it lacks them; `[acme]` can still issue certificates for exact-hostname Services alongside it.
- Logs keep the concrete Visitor hostname. An offline wildcard Tunnel logs per-Visitor warnings at the same rate as an offline exact Tunnel, with more distinct hostname values.
- The Rust API changes the hostname fields of `RelayTunnelConfig` and `ServiceConfig` to `PublicHostnamePattern`. There is no compatibility shim.
