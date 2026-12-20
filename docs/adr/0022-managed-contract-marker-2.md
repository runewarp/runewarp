# Increment Managed contract marker to 2

Upcoming Managed session changes, including binding the Relay runtime generation at stream open and refusing identity fingerprint changes within a running process, change the Managed contract incompatibly before v0.4.0. Under [ADR 0020](0020-coordinated-v1-cutover-and-contract-markers.md), an incompatible Managed change needs its own explicit decision and a new marker value before either side accepts the new form.

Both Managed events handshakes (`/v1/relay/events` and `/v1/endpoint/events`) now require `runewarp-contract: 2` on the request and on its `200` `text/event-stream` response before session admission or snapshot processing. The `/v1/` paths, state PUT `runewarp-session-id` binding, mTLS, hybrid TLS, and the Tunnel marker (`runewarp-tunnel.1`) stay unchanged.

Core distinguishes confirmed contract incompatibility on a `200` event-stream response (missing, duplicate, or mismatched `runewarp-contract` header) from ambiguous transport or non-`200` server errors in its failure diagnostic, without logging the untrusted header value. Neither side negotiates or falls back to marker `1`. All incompatible Managed changes under marker `2` ship together in one coordinated v0.4 release without publishing intermediate incompatible dialects.

## Considered options

- **Keep marker `1` until the follow-up Managed changes land.** Rejected: ADR 0020 requires incrementing the marker before either side accepts an incompatible form, so marker-1 and marker-2 peers fail closed immediately instead of half-working.
- **Accept marker `1` beside marker `2`, or fall back on rejection.** Rejected: dual acceptance invites dialect drift and silent downgrade across a coordinated cutover.
- **Move Managed endpoints to `/v2/` or bump `runewarp-tunnel.1`.** Rejected: the Tunnel wire contract is unchanged, and ADR 0020 keeps `/v1/` paths with ordinal Managed markers.

## Consequences

- Control, Relays, and Endpoints upgrade together for v0.4. A marker-2 Core rejects a marker-1 or unmarked Control before any snapshot applies or any state PUT is sent, and a marker-2 Control must reject a marker-1 or unmarked participant before allocating a session.
- Executable fixture cases in `tests/fixtures/v1-managed/contract-markers.json` and `tests/fixtures/v1-managed/relay-generation-headers.json` pin marker `2` and the Relay stream-open `runewarp-relay-generation` header. Automated fixture tests prove Core's wire behavior against stand-in servers; live cutover still requires verifying a matching Control deployment.
- Any further incompatible Managed break after v0.4.0 requires its own explicit decision and a new marker.
