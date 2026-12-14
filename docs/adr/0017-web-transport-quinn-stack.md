# WebTransport on web-transport-quinn

Accepted under [WebTransport - Spec: WebTransport foundation](https://github.com/runewarp/runewarp/issues/526), after [WebTransport - Decide WebTransport stack and H3 fork go/no-go](https://github.com/runewarp/runewarp/issues/516) and the prototype gates in [WebTransport - Prototype the dedicated WebTransport Tunnel carrier](https://github.com/runewarp/runewarp/issues/518). This supersedes the `runewarp/h3` fork named in [ADR 0006](0006-http3-tunnel-connections.md) and [ADR 0007](0007-webtransport-visitor-streams.md).

Tunnel connections run WebTransport over HTTP/3 with the published `web-transport-quinn` crate, pinned exactly (`=0.14.0`), on Quinn 0.11.12 and quinn-proto 0.11.19. Core builds the `quinn::Connection` itself and hands it to the crate on both roles, so Runewarp keeps its own endpoint, sockets, rustls configuration with the aws-lc-rs provider, pinned-identity mTLS and Visitor credit controller. The `h3`, `h3-quinn` and `h3-webtransport` git dependencies and the fork's Nix output hash are gone; every Tunnel transport crate now comes from crates.io. Upgrades of the crate are reviewed, because Core depends on the behaviors below.

## What Core relies on

- **SETTINGS.** Each peer advertises Extended CONNECT, H3 Datagrams, one session under the draft-07 identifier and the draft-02 identifiers, and a 16 KiB field-section bound, and accepts a peer that enables WebTransport either way. A draft-02-only peer gets a session.
- **One CONNECT per connection.** The Relay's accept takes SETTINGS and then the first bidirectional stream as the CONNECT. It has no deadline of its own, so Core wraps establishment in one absolute deadline. A rejected CONNECT ends the connection; the Endpoint retries on a new one.
- **Header sections.** CONNECT request and response header sections are bounded at 16 KiB in both directions, and other buffered frames at 64 KiB.
- **Stream headers.** The crate reads each incoming stream's WebTransport header concurrently, so a stalled header never blocks another stream. A wrong session ID or an unreadable header is stopped with STOP_SENDING and finished, and never delivered. The application stream kind that follows is Core's.
- **Close.** `Session::close(code, reason)` records the close, writes a CLOSE_WEBTRANSPORT_SESSION capsule, waits up to three RTTs (at least 100 ms) for the peer, then closes QUIC with the session code mapped into the HTTP/3 error space. The first close wins. A received capsule makes the receiving peer close QUIC locally. Dropping the last `Session` clone closes at once with mapped code 0, so Core closes with code 1 before it drops a session on a protocol error. Relay metrics count mapped code 0 and a local close as an orderly close.
- **Stream drops.** Dropping a receive half stops it with code 0, and dropping a send half finishes it. Core resets an unfinished Visitor write half explicitly, as before.

## Considered options

- **Keep the `runewarp/h3` fork.** Rejected: crates.io rejects git dependencies, the fork costs ongoing maintenance, and its WebTransport client session cannot open a bidirectional stream, which the in-session control stream needs.
- **`wtransport`.** Rejected: it owns the endpoint and cannot run a client on a caller-built connection or socket.
- **Upstream `h3` with `h3-webtransport`.** Rejected: there is no WebTransport client.
- **`web-transport-quiche`.** Rejected: it drops rustls and aws-lc-rs.

## Consequences

- The crate also compiles `rind`, a pure-Rust cryptography library, and `rind-rustls`, a rustls provider built on it, for its own Retry and endpoint keys. Core never passes them to a rustls or Quinn configuration, so aws-lc-rs stays the only provider Core uses and ring is still never compiled ([ADR 0015](0015-aws-lc-rs-crypto-provider.md)). `web-transport-quinn` 0.14.0 fails to build against `rind-rustls` 0.23.4 and later, so `Cargo.toml` pins `rind-rustls = "=0.23.3"` until a crate release builds against them. `rind`'s libcrux crates pull in the unmaintained build-time proc-macro `proc-macro-error2`, so `.cargo/audit.toml` ignores RUSTSEC-2026-0173 until that chain drops it.
- The crates.io publishing pause no longer has a git dependency behind it. Lifting it is separate work.
- Session and stream behaviors above can change with a crate upgrade. The loopback suites in `src/tunnel/tests` exercise each one, including draft-02 peers, the header bounds, stalled headers and close codes.

## Amendment, 14 December 2026

The [v1 cutover](0020-coordinated-v1-cutover-and-contract-markers.md) adds two dependencies on the crate:

- **Subprotocol selection.** The Endpoint offers `runewarp-tunnel.1` on CONNECT and the Relay selects it with the crate's explicit protocol API (web-transport-quinn 0.14.0 `server.rs` and `session.rs`, web-transport-proto 0.7.0 `connect.rs`). Both reject any other outcome before the control stream.
- **Datagrams and nested sessions.** Tunnel datagrams now carry Endpoint links, so Core relies on the crate's H3 Datagram framing and its quarter stream ID prefix. Each link runs its own `web-transport-quinn` session on `/v1/link` over a Quinn endpoint whose "socket" is a datagram context. Core reads a flow's reset code with `proto::error_from_http3` to tell a refused Service from a transport failure.
