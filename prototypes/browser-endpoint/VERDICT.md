## Result

**Yes in the lab, with one blocker for the protocol as specified.** Stock Chrome 159 can act as a calling Endpoint. It opens a session on Core's WebTransport stack, proves its identity inside the session, and runs an independently pinned inner QUIC/HTTP/3 link to a native peer through a Relay that only forwards packets.

The blocker is packet size. Chrome could send at most 1,211-byte datagrams to this Relay, and the [specified `OPEN` gate](https://github.com/runewarp/runewarp/issues/181#issuecomment-7514940511) needs 1,242 in every send direction. The lab link opened only because the lab lowered that floor to 1,201.

This is one browser, on loopback, against a lab Relay. It says nothing about Firefox or Safari. Production Core still refuses browsers, and nothing here changes that.

### Setup

- **Browser:** Google Chrome 159.0.8154.58, stock, headless, sandbox on, macOS 27.2.1 arm64.
- **Code:** branch [`dtcristo/browser-webtransport-prototype`](https://github.com/runewarp/runewarp/tree/dtcristo/browser-webtransport-prototype/prototypes/browser-endpoint), prototype commit `893e961`, on Core `c9d7448`. Throwaway, no PR. Run it with `./run`.
- **Lab Relay and peer:** Rust on Core's pinned `web-transport-quinn` 0.14.0, Quinn 0.11.12 and quinn-proto 0.11.19. Core has no destination link listener yet, so the peer uses Core's unmodified Relay Tunnel config (`make_relay_tunnel_h3_config`) as a stand-in. Its mTLS, pin check and X25519MLKEM768-only policy are the native ones.
- **Inner caller:** quic-go 0.66.0 compiled to WASM with Go 1.27.3, on the page's main thread.
- **Evidence:** [`result.json`](https://github.com/runewarp/runewarp/blob/893e961df1d029e35094299055e70f3e6992d258/prototypes/browser-endpoint/evidence/result.json). All 44 checks passed on [five consecutive runs](https://github.com/runewarp/runewarp/blob/893e961df1d029e35094299055e70f3e6992d258/prototypes/browser-endpoint/evidence/runs.txt). [Three deliberate breakages](https://github.com/runewarp/runewarp/blob/893e961df1d029e35094299055e70f3e6992d258/prototypes/browser-endpoint/evidence/mutations.txt) of the admission logic each failed a matching check.

### Verdict per layer

| Layer | Verdict | Measured |
| --- | --- | --- |
| Native admission unchanged | **Holds** | Core's Relay TLS config refuses Chrome: `peer sent no certificates` |
| Outer session on Core's stack | **Supported** | Chrome negotiates X25519MLKEM768 with a server that accepts nothing else, and reports `supports-unreliable` |
| In-session framing | **Supported, with one added message** | Browser-opened control stream, snapshot, Relay-opened stream with bytes and FIN both ways, reset of an unknown kind, `withdraw`, `drain`, close code 0. The lab adds a `proof` message before admission. Core today admits when the control stream opens |
| Identity proof bound to the session | **Supported in the lab** | A non-extractable WebCrypto P-256 key signs the role, Relay authority, Origin and `WebTransport.exportKeyingMaterial()` output. The Relay derives the same exporter bytes |
| Nothing placed before the proof | **Supported in the lab** | Seven bad cases got only a close with code 1. Four have a bad signature, key or field. Two are valid proofs from another session, replayed or forwarded by a hostile Relay, and fail only on the exporter. One sends no proof |
| Inner link | **Supported at QUIC's minimum packet size** | TLS 1.3, ALPN `h3`, no SNI, X25519MLKEM768, mutual authentication, `/v1/link`. 256 KiB over a stream and a datagram exchange, both answered by a test Service inside the peer process |
| Pinning | **Holds** | A lying Relay that routes to an impostor fails with `pinned identity mismatch`, and the same impostor works when it is the pinned peer. The real peer's certificate without its key fails on the signature. Core's verifier refuses a caller the peer did not pin |
| Relay blindness | **Holds for this path** | No inner plaintext in about 560 KB of link packets. Plaintext sent on the link context on purpose does show up in the same capture |
| Specified packet-size floor | **Unsupported on Chrome 159** | See below |
| Other browsers, real networks, background tabs, hosting | **Untested** | |

### Packet size is the first hard constraint

| | Bytes |
| --- | --- |
| Browser to Relay ceiling, 8-byte Relay connection IDs, IPv4 and IPv6 | 1,211 |
| The same over IPv4 with 4, 16 and 20-byte IDs | 1,215, 1,203, 1,199 |
| Relay to browser ceiling, after CONNECT and later | 1,295, then 1,421 |
| Largest application UDP message, browser to peer | 1,171 |
| Largest application UDP message, peer to browser | 1,384 |
| Smallest inner QUIC packet plus a one-byte context | 1,201 |
| Specified `OPEN` gate | 1,242 |

Each browser ceiling is the reported `maxDatagramSize`, confirmed by an echo at that size and silence one byte above it.

- **Only the browser can see the problem.** The Relay sees 1,421 on its own side and would pass its gate. The caller's gate has to refuse, or the browser has to report its ceiling in band, as [#515](https://github.com/runewarp/runewarp/issues/515) advised. If neither happens, packets vanish silently: above the ceiling `write()` still resolves and nothing arrives.
- **It did not grow.** The ceiling stayed at 1,211 after 10,000 datagrams on loopback.
- **Longer Relay connection IDs cost the browser directly.** With the 16-byte IDs in the [paused shared-listener design](https://github.com/runewarp/runewarp/issues/540), a minimum inner packet has 2 spare bytes. By arithmetic, a one or two-byte context ID still fits and a four-byte one, needed above 16,383, does not. With 20-byte IDs even a one-byte context does not fit.

### What a design would need to handle

- **Stream credit is not a placement gate in browsers.** Chrome gave the Relay credit for 100 bidirectional streams before any proof. The page has no control over that, so the Relay must enforce admission itself.
- **Early datagrams need an explicit drop.** Without one, ten datagrams sent before the proof were processed after admission. With it, none were.
- **A stream over the limit fails at once.** `createBidirectionalStream()` rejects with `NetworkError` and does not wait for credit.
- **Streams apply backpressure.** The browser stopped after 1.6 MB against a Relay that did not read. A burst of 5,000 datagrams arrived complete in each direction on loopback, once the Relay's send buffer was large enough. Quinn's default 1 MiB buffer dropped 3,986 of 5,000 on the Relay. Datagram behavior under real congestion is untested.
- **Async signing works.** Go's TLS stack waits on WebCrypto without blocking the page, so the private key never leaves WebCrypto. It signed both the certificate and the handshake.
- **Library versions do not line up.** `webtransport-go` 0.14 requires a later draft than Core's stack offers. The inner session uses quic-go's HTTP/3 client with the WebTransport framing bytes written by hand. The WASM binary is 12.6 MB uncompressed.
- **Local Network Access applies.** Chrome blocked a page it did not treat as local from reaching the loopback Relay (`ERR_BLOCKED_BY_LOCAL_NETWORK_ACCESS_CHECKS`). I expect the same for a public page and a Relay on a private address, which I did not test.

### Lab concessions, and what they leave unproven

- **Admission.** The lab Relay turns client certificates off and accepts the in-session proof instead. The proof format is a lab construction with no cryptographic review, and it is not shown to be equivalent to mTLS. [#510](https://github.com/runewarp/runewarp/issues/510) owns that. From #515, not tested here: the exporter needs Chrome 159 or Firefox 155 on desktop, is missing on Firefox for Android, and may not be session-bound in WebKit.
- **Session ID.** The lab computes the exporter for session ID 0, which is what Chrome used.
- **Relay certificate.** `serverCertificateHashes` with a seven-day certificate replaces WebPKI. An ACME Relay certificate is untested.
- **Second leg.** The Relay reaches the peer over plain loopback UDP, not through the peer's own Tunnel. Destination `OPEN`, `ACCEPT` and placement are untested.
- **Trust in the page.** The page, its WASM and the key share one origin, so hostile code served there could use the key. Key persistence, enrollment and revocation are untested.
- **Direction.** Only calling was tested. Hosting a Service in a browser would need a QUIC server in WASM.
- **Conditions.** Loss, congestion, real path MTU, sleeping tabs, Workers and mobile are untested.

### Smallest next decision

**When [Browser Endpoint](https://github.com/runewarp/runewarp/issues/465) is charted: should a link with a browser carrier be allowed below the packet-size floor?** That would amend item 20 of the [Endpoint link protocol](https://github.com/runewarp/runewarp/issues/462#issuecomment-7511047678), which says a link must carry a 1,200-byte application UDP message or not run. Chrome falls 29 bytes short, and shortening Relay connection IDs from 8 to 4 bytes recovers only 4.

- **Allow it (recommended):** the link declares a smaller UDP limit. TCP flows work, and UDP messages up to that limit work.
- **Keep the floor:** Chrome stays out until its ceiling rises.

Forward mode does not need this decision, and native links keep their floor either way.
