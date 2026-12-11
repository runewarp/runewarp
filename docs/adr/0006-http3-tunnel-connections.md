# Ordinary HTTP/3 Tunnel connections

The receive-slot carrier, slot maintenance, slot capacity and abandoned-slot statements below are superseded by [ADR 0007](0007-webtransport-visitor-streams.md). They record the earlier decision; the HTTP/3 signaling, authentication and event gate remain in force.

Runewarp uses ordinary HTTP/3 on git-pinned `h3`, `h3-quinn` and `h3-webtransport` from the `runewarp/h3` fork, with ALPN `h3`, required pinned Endpoint-identity mTLS, and no application 0-RTT. This replaces raw `runewarp/1` streams with a hard lockstep break: old and new Endpoints and Relays are incompatible, and deployments must upgrade both together. There is no dual ALPN, fallback, or compatibility shim.

The Endpoint's first valid `GET /v1/tunnel/events` state is the compatibility gate. No custom SETTINGS marker is required. After passing the gate, the Endpoint establishes the mandatory WebTransport draft07 session on `/v1/tunnel/session` before offering plain-CONNECT receive slots. The WebTransport session owns Tunnel connection lifetime, while receive slots still carry Visitors. Reserving a concrete slot assigns one Visitor, whose PROXY v2 envelope and buffered ClientHello follow the Relay's `200` response as DATA without a per-Visitor Endpoint round trip. ADR 0005's canonical-address and backend-emission boundaries remain in force.

One deep transport module owns HTTP/3 state, event subscription, slot maintenance, FIN/reset adaptation, and stock `shutdown(1)` GOAWAY with Runewarp enforcing rejection at or above the first-unprocessed boundary. The event stream carries version and a fresh generation per Relay runtime, never configuration. No peer depends on received STOP_SENDING or RESET_STREAM codes. This accepts delayed detection of abandoned idle slots in exchange for using ordinary HTTP/3 receive slots without a private wire extension.

The [#261 WebTransport session integration](https://github.com/runewarp/runewarp/issues/261) requires the Endpoint to establish one draft07 WebTransport session per Tunnel connection through the fork's separate Relay driver and admission handle. WebTransport session termination closes the entire connection with `H3_NO_ERROR`; GOAWAY alone preserves the WebTransport session during Visitor drain. The Endpoint cannot connect to an older receive-slot-only Relay, while the Relay still accepts an older slot-only Endpoint. Operators must upgrade Endpoints and Relays together.

The [#253 decision](https://github.com/runewarp/runewarp/issues/253) selects the `runewarp/h3` fork while retaining receive slots and the wire behavior above.

The settled decisions are recorded in [#225](https://github.com/runewarp/runewarp/issues/225), [#226](https://github.com/runewarp/runewarp/issues/226), [#239](https://github.com/runewarp/runewarp/issues/239), and the [#246 amendment](https://github.com/runewarp/runewarp/issues/246).

## Amendment (11 December 2026): in-session signaling on web-transport-quinn

Under [WebTransport - Spec: WebTransport foundation](https://github.com/runewarp/runewarp/issues/526), the WebTransport session becomes the whole Tunnel protocol boundary, and [ADR 0017](0017-web-transport-quinn-stack.md) replaces the `runewarp/h3` fork with `web-transport-quinn`. ALPN `h3`, required pinned-identity mTLS, no application 0-RTT, the lockstep upgrade rule and the generation-only snapshot remain in force. The rest of this decision changes:

- The Endpoint sends one CONNECT to `/v1/tunnel` on stream 0, so the session ID is 0. `/v1/tunnel/events`, `/v1/tunnel/withdrawal` and `/v1/tunnel/session` are gone, with no ordinary HTTP/3 requests and no HTTP/3 GOAWAY. An older Relay answers the new path with `404` at once, and an older Endpoint's first `GET` fails establishment.
- The compatibility gate is the first valid `snapshot` on the Tunnel control stream: kind `0x00`, opened by the Endpoint as its first stream after CONNECT, carrying JSON Lines `snapshot` and `drain` from the Relay and `withdraw` from the Endpoint. The Relay admits two Endpoint-initiated bidirectional streams, CONNECT and control.
- A control stream that ends, resets or carries a malformed or unexpected line closes the whole connection with session code 1. There is no resubscribe, keepalive or silence timeout. Orderly closes use session code 0, every stream reset uses code 0, and no peer acts on a received code.
- Graceful Relay shutdown seals placement locally and then sends `drain`, replacing GOAWAY and the DRAIN capsule.
- Both peers accept draft-02 and draft-07 WebTransport peers.
