# PROTOTYPE: browser Endpoint over WebTransport

Throwaway code for [#553](https://github.com/runewarp/runewarp/issues/553). Never merge it.

Run `./run`. It needs Rust, Go 1.27, Node and Google Chrome, uses only loopback and random ports, and takes about 25 seconds once built. Results go to `out/result.json`. `evidence/result.json` is a captured run.

| File | Role |
| --- | --- |
| `src/main.rs` | Lab Relay, native peer and the native-mTLS negative control, on Core's pinned stack and `Cargo.lock` |
| `inner/main.go` | Inner link caller: quic-go in WASM over a virtual `PacketConn` |
| `page/endpoint.js` | Browser Endpoint: Tunnel framing, identity proof, carrier tests |
| `run.mjs` | Starts everything and asserts each layer |
| `mutations.sh` | Breaks one defence at a time and shows the checks catch it |
| `VERDICT.md` | Findings |
