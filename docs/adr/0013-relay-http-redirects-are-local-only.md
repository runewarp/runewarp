# Relay HTTP redirects are local only

Visitors who type a bare hostname arrive over plain HTTP on port 80, and the Relay had no listener for them, so operators ran a separate redirector in front of it. The Relay now has an opt-in **HTTP redirect listener** (`http-redirect-listeners`). It parses one HTTP/1.x request head, decides from the current **Authorization snapshot**, and answers locally with an empty `308` to HTTPS, or `421`, `400` or `503`. It never forwards plaintext through a **Tunnel**, never reads a request body and never logs request heads, so customer TLS still terminates only at the Endpoint or Local backend.

This narrows the "public traffic must be TLS" invariant: plaintext is accepted only to be redirected. Routing authority stays with the Relay, and the decision reuses the Authorization snapshot's Public-hostname lookup, so exact entries, wildcards and the Relay hostname behave as they do for SNI.

## Considered options

- **Redirect every valid hostname without consulting authorization.** Rejected because the Relay would vouch for names it does not route, turning it into an open redirector for any `Host`.
- **Forward plaintext HTTP to the Endpoint and let it redirect.** Rejected because it puts plaintext customer requests inside a Tunnel and makes the Endpoint parse HTTP for passthrough Services.
- **Share Visitor TLS admission.** Rejected because a port-80 flood could then starve TLS intake; the listener has its own 256 global and 32 per-source pool.
- **A separate HTTP stack.** Rejected because hyper is already a dependency; gating writes until the service runs keeps hyper's own `400`/`431` for unparsable heads off the wire.

## Consequences

- An authorized hostname redirects even with no connected Endpoint, so the redirect listener reveals which hostnames are authorized; unauthorized ones look the same whether never authorized or revoked.
- A Managed Relay answers `503` until its first valid apply, so a booting instance never reports a real hostname as unknown.
- Redirect connections have their own metrics and fd accounting and never count as Visitors.

### Amendment (30 November 2026)

The listener stays Relay-wide, but each Tunnel now carries an `http-redirect` flag (`http_redirect` in Managed input, required there; default `true` in Static config). A hostname whose Tunnel has it off gets the same byte-identical `421` as an unknown hostname, so opting out hides the Tunnel from port 80, and the metric counts it as `disabled`. Lookup precedence is unchanged: the flag of the Tunnel the exact-then-wildcard lookup returns applies. The first consequence above now holds only for Tunnels that redirect.
