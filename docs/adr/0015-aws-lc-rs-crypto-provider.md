# aws-lc-rs is the only crypto provider

Runewarp moves every TLS connection from ring to the aws-lc-rs rustls provider. ring has no post-quantum key exchange groups, and rustls 0.23.48 deprecates its ring provider. aws-lc-rs ships hybrid X25519MLKEM768 in its default groups, first in preference order, with classical groups after it. Every link prefers hybrid key exchange. On uncontrolled links a peer without it still connects with a classical group. Controlled links require it; see [ADR 0016](0016-controlled-links-require-hybrid-key-exchange.md).

ring is not built for any supported target, in normal or dev builds. Quinn still declares it for `wasm32-unknown-unknown`, which Runewarp doesn't target. If both providers are compiled and nothing installs a process default, rustls can't choose one, and an implicit `ServerConfig::builder()` or `ClientConfig::builder()` panics at runtime. A test runs `cargo tree` for the host target and fails if ring comes back.

One internal function, `crypto::provider()`, returns the provider, and every rustls and Quinn configuration in Core takes it, or the controlled-link variant built from it, explicitly. That covers Tunnel connections, Managed sessions, Visitor TLS termination, ACME, OTLP export, Relay certificate checks, and certificate loading. Core never calls `install_default`. Before this change the Relay's Tunnel server read the process default when one was installed. Now a host that embeds Runewarp and installs its own provider, for example one with only classical groups, changes nothing about Runewarp's links. The host's provider still governs the host's own TLS.

Two algorithm sets stay separate:

- The participant signature allowlist. The pinned Endpoint verifier accepts only ECDSA P-256 keys and the `ecdsa_secp256r1_sha256` scheme ([ADR 0009](0009-identity-is-a-pinned-public-key.md)). The provider switch leaves it as it was.
- Certificate-chain verification. Relay certificates, Control certificates, ACME directories and OTLP collectors are verified with webpki and the provider's full verification algorithm set (ECDSA, RSA and Ed25519), because public and private CAs issue all of them.

Existing P-256 PKCS#8 identity keys load unchanged and keep their `rwid_` value. A committed fixture written by the ring build guards this.

## Considered options

- **Keep ring.** Rejected: it has no ML-KEM, and its rustls provider is deprecated.
- **Compile both providers and install aws-lc-rs as the process default.** Rejected: the install races with an embedding host, the loser's implicit builders panic, and the host's choice would silently change Runewarp's links.
- **Keep reading the process default when a host installs one.** Rejected: a host could then downgrade Runewarp's links to classical groups without Runewarp knowing.
- **The FIPS build of aws-lc-rs.** Rejected for now: it needs CMake and Go to build and adds no protocol benefit here.

## Consequences

- Building Core compiles AWS-LC from C, so it needs a C compiler. ring needed one too, so build requirements don't change on supported targets.
- The macOS release binary grows by about 1.3 MB (9%).
- Restricting groups and TLS versions on controlled links builds on the same explicit provider ([ADR 0016](0016-controlled-links-require-hybrid-key-exchange.md)).
- Embedders who relied on their installed default provider to configure Runewarp must stop relying on it. No setting replaces it.

## Amendment (11 December 2026): rind from web-transport-quinn

[ADR 0017](0017-web-transport-quinn-stack.md) adds `web-transport-quinn`, which compiles `rind`, a pure-Rust cryptography library, and `rind-rustls`, a rustls provider built on it, for its own Retry and endpoint keys. The rule is now: aws-lc-rs is the only provider Core uses; ring is never compiled. Core passes its aws-lc-rs provider to every rustls and Quinn configuration as before, never `rind-rustls`, and `rind-rustls` is not a rustls feature, so rustls's implicit provider choice is unchanged. The no-ring dependency-graph test stays.

Considered: **using `rind` as Core's provider.** Rejected: aws-lc-rs ships the hybrid X25519MLKEM768 group that [ADR 0016](0016-controlled-links-require-hybrid-key-exchange.md) requires and is the provider every other link already uses, and one provider keeps a single cryptographic implementation to audit.
