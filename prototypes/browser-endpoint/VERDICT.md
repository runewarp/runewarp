## Result

**Yes, with one blocker for the protocol as specified.** Stock Chrome 159 can act as a calling Endpoint: it opens a Tunnel session on Core's WebTransport stack, proves its identity inside the session, and runs an independently pinned inner QUIC/HTTP/3 link to a native peer through a Relay that only forwards packets. The blocker is packet size. Chrome's datagram ceiling is 1,211 bytes here, and the specified `OPEN` gate needs 1,242, so forward mode as specified would refuse this link with `too_small`.

This is one browser, on loopback, against a lab Relay. Production Core still refuses browsers, and nothing here changes that.

### Setup

- Google Chrome 159.0.8154.58, stock and headless with its sandbox on, macOS 27.2.1 arm64. Core at `c9d7448`.
- Lab Relay and peer: Rust on Core's `Cargo.lock` (`web-transport-quinn` 0.14.0, Quinn 0.11.12, quinn-proto 0.11.19). The peer uses Core's own `make_relay_tunnel_h3_config` unmodified, so its mTLS, pin check and X25519MLKEM768-only policy are the native ones.
- Inner caller: quic-go 0.66.0 compiled to WASM with Go 1.27.3, running on the page's main thread.
- 32 checks passed on five consecutive full runs. Two deliberate breakages of the Relay (admit every proof, drop the exporter from the proof) each made the matching check fail.

### Verdict per layer

| Layer | Verdict | Evidence |
| --- | --- | --- |
| Native admission is unchanged | **Holds** | Core's Relay TLS config refuses Chrome: `peer sent no certificates` |
| Outer session on Core's stack | **Supported** | Chrome negotiates TLS with X25519MLKEM768 against a server that accepts nothing else, and reports `supports-unreliable` |
| In-session framing | **Supported** | Browser-opened control stream (kind `0x00`), snapshot, Relay-opened stream (kind `0x01`) with bytes and FIN both ways, reset of an unknown kind, `withdraw`, `drain`, close code 0 |
| Identity proof bound to the session | **Supported in the lab** | A non-extractable WebCrypto P-256 key signs role, Relay authority, Origin and the WebTransport session exporter. The Relay derives the same exporter bytes |
| Rejection before placement | **Supported in the lab** | Seven bad cases got only a close with code 1: random signature, key not enrolled, wrong role, wrong Relay name, replay from another live session, proof forwarded by another Relay, no proof within 5 s. Ten datagrams sent before a proof were read and dropped |
| Inner link | **Supported at the minimum QUIC packet size** | TLS 1.3, ALPN `h3`, no SNI, X25519MLKEM768, mutual authentication, `/v1/link`. 256 KiB over a stream and one datagram, each answered by a test Service inside the peer |
| Pinning | **Holds** | A lying Relay that routes to an impostor fails with `pinned identity mismatch`. The same impostor works when it is the pinned peer. A caller the peer did not pin is refused by Core's verifier |
| Relay blindness | **Holds for this path** | No inner plaintext in the 560 KB of link packets the Relay handled. An unencrypted probe did show up in the Relay's other capture |
| Native packet-size floor | **Unsupported on Chrome 159** | See below |
| Other browsers, real networks, background tabs | **Untested** | |

### Packet size is the first hard constraint

| | Bytes |
| --- | --- |
| Browser to Relay ceiling, 8-byte Relay connection IDs, IPv4 and IPv6 | 1,211 |
| Same with 4, 16 and 20-byte IDs (IPv4) | 1,215, 1,203, 1,199 |
| Relay to browser ceiling | 1,295 at open, 1,421 once discovered |
| Smallest inner QUIC packet plus a one-byte context | 1,201 |
| Largest application UDP message, browser to peer | 1,171 |
| Largest application UDP message, peer to browser | 1,384 |
| Specified `OPEN` gate | 1,242 |

- The ceiling did not grow after 10,000 datagrams on loopback, so Chrome did not raise it by path discovery in this test.
- The ceiling shrinks one byte per byte of Relay connection ID. The 16-byte IDs planned for the shared listener would leave 2 spare bytes. With 20-byte IDs no inner QUIC handshake fits.
- Context IDs above 63 take two bytes and above 16,383 take four. IDs are never reused on a connection, so with 16-byte connection IDs a long-lived session would eventually stop fitting new links.
- One byte over the ceiling, `write()` still resolves and the datagram never arrives.

### What a design would need to handle

- **Credit is not a placement gate in browsers.** Chrome grants the Relay 100 bidirectional streams during the handshake, and JavaScript cannot withhold them. The Relay has to enforce "no placement before proof" itself.
- **Early datagrams need an explicit drop.** Quinn buffers datagrams that arrive before the proof. The Relay must drain them, or they are processed after admission.
- **A stream over the limit fails at once.** Chrome rejects `createBidirectionalStream()` with `NetworkError` and does not wait for credit.
- **Backpressure differs.** Streams stall correctly: 1.6 MB were accepted against a Relay that did not read. Datagram writes resolve regardless, and `desiredSize` only counts the local queue. In the other direction, 1,014 of 5,000 burst datagrams reached the page. The test does not show where the rest were dropped.
- **Async signing works.** Go's TLS stack blocks one goroutine while WebCrypto signs, so the key never leaves WebCrypto. Both the certificate and the handshake signature come from it.
- **Library versions do not line up.** `webtransport-go` 0.14 requires a later WebTransport draft than Core's stack offers. The inner session uses quic-go's HTTP/3 client with the few WebTransport framing bytes written by hand. The WASM binary is 12.6 MB uncompressed.
- **Local Network Access.** Chrome blocked a page it did not treat as local from reaching a loopback Relay. A page on a public origin with a Relay on a private address should expect the same check.

### Lab concessions, and what they leave unproven

- The lab Relay turns client certificates off and accepts the in-session proof instead. The proof format is a lab construction. It had no cryptographic review, and it is not shown to be equivalent to mTLS. [#510](https://github.com/runewarp/runewarp/issues/510) owns that.
- `serverCertificateHashes` with a seven-day certificate replaces WebPKI. Browser trust in an ACME Relay certificate is untested.
- The Relay reaches the peer over plain loopback UDP, not through the peer's own Tunnel. Destination `OPEN`, `ACCEPT` and placement on a second session are untested.
- The lab link opens with a floor of 1,201 bytes, not 1,242.
- The page, its WASM and the key share one origin. Code served by a hostile party could use the key. Key persistence, enrollment and revocation are untested.
- Only the calling direction ran. Hosting a Service in the browser, which needs a QUIC server in WASM, is untested.
- Loss, congestion, real path MTU, sleeping or background tabs, Workers, Firefox, Safari and mobile are untested.

### Smallest next decision

**Should an Endpoint link be allowed to run below the 1,242-byte floor when its carrier is a browser?** The alternative is to require 1,200-byte application UDP everywhere and leave Chrome out until its ceiling rises. Recommended: allow it as a declared per-link limit for TCP flows and smaller UDP messages, decided when Browser Endpoint is charted. It needs no change to the Forward mode spec now, beyond not assuming that every future carrier meets 1,242.
