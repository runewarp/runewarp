# Post-quantum signature readiness

This is a research record for [#420](https://github.com/runewarp/runewarp/issues/420), part of the post-quantum map [#348](https://github.com/runewarp/runewarp/issues/348). It asks whether Core can authenticate both directions of an Endpoint–Relay QUIC mTLS handshake with ML-DSA using released upstream code. It covers composite ML-DSA-65 + ECDSA P-256 ([RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html)) first, then pure ML-DSA-65. It records findings and doesn't decide anything. Core's runtime still uses P-256 identities, as [security.md](../security.md#crypto-provider-and-key-exchange) describes.

Everything here was checked on 2026-12-07 against Core at `a5fdb148a460f9dda4cc7a6068b13cbc424e21e4`. Recheck versions and draft status before acting on it.

## Verdict

| Profile | Released upstream code | Result |
| --- | --- | --- |
| Composite ML-DSA-65 + ECDSA P-256 (`id-MLDSA65-ECDSA-P256-SHA512`) | No | Blocked: no TLS codepoint, and no composite support in AWS-LC, aws-lc-rs, rustls-pki-types, rustls-webpki, rustls or rcgen. See [Composite blockers](#composite-blockers). |
| Pure ML-DSA-65 | Yes | Works upstream: the [witness](#pure-ml-dsa-65-witness) runs Core's stack (rustls, Quinn, aws-lc-rs and Core's controlled provider) on both peers and authenticates both directions with `mldsa65` (0x0905). Core itself still pins P-256 and needs its own changes, listed under [#423](#for-423-pq-participant-identity-profile); the only upstream gap among them is that no released rcgen reloads an ML-DSA key. |

Usable TLS support means a released rustls can sign and verify `CertificateVerify` with the scheme in both directions, and a certificate verifier accepts the key. Primitive support in aws-lc-rs alone is not enough.

## Versions checked

The witness pins Core's rustls, Quinn, aws-lc-rs, rustls-webpki, rustls-pki-types, x509-parser and Tokio versions exactly. It uses rcgen 0.14.11 rather than Core's 0.14.8, because 0.14.8 generates ML-DSA keys only behind its `aws_lc_rs_unstable` feature.

| Crate | Version | Released | Source commit | In Core's lock |
| --- | --- | --- | --- | --- |
| [rustls](https://github.com/rustls/rustls) | 0.23.48 | 2026-12-03 | `caa8b108a545eebbb9e7425a501660f464389a82` | 0.23.48 |
| [aws-lc-rs](https://github.com/aws/aws-lc-rs) | 1.19.0 | 2026-10-28 | `5d496f88b40f327e28315deecc1a5a1fd1e81e95` | 1.19.0 |
| aws-lc-sys (bundles AWS-LC 5.12.0) | 0.47.0 | 2026-10-28 | `5d496f88b40f327e28315deecc1a5a1fd1e81e95` | 0.47.0 |
| [quinn](https://github.com/quinn-rs/quinn) | 0.11.12 | 2026-09-14 | `eaec0db4bcb698f76df736d89938743c88a2ad5f` | 0.11.12 |
| quinn-proto | 0.11.19 | 2026-09-30 | `8192ed399a26a6e8f0aba43d10ec8badaa5b905e` | 0.11.19 |
| [rcgen](https://github.com/rustls/rcgen) | 0.14.11 | 2026-12-04 | `193a2600586cf524dd9a2a80d8addd8837c9c85c` | 0.14.8 |
| [rustls-webpki](https://github.com/rustls/webpki) | 0.103.16 | 2026-10-20 | `8ecdcc76f56b68fda67a6adf7976f5eed5006a4c` | 0.103.16 |
| [rustls-pki-types](https://github.com/rustls/pki-types) | 1.15.0 | 2026-06-30 | `ab46a65e3b5f25ef4b33eba6805c9a23cd01aae1` | 1.15.0 |
| [x509-parser](https://github.com/rusticata/x509-parser) | 0.18.1 | 2026-02-05 | `33b15d2db5a19b15c17bb15fa57b08691316ee95` | 0.18.1 |
| [oid-registry](https://github.com/rusticata/oid-registry) | 0.8.1 | 2025-02-10 | `33b20513b73ce04e1de48232beba3fa89df33b1d` | 0.8.1 |

Source commits come from each published crate's `.cargo_vcs_info.json`. The newest releases on 2026-12-07 were rustls 0.23.48 (0.24 is still `-dev`), aws-lc-rs 1.19.0, Quinn 0.11.12, rcgen 0.14.11, rustls-webpki 0.103.17 and rustls-pki-types 1.16.0. Default branches checked for unreleased composite work: rustls `713a71d3084670a6b098672d6abe4ef84144a58c`, AWS-LC `5f092fe7125a8ed86468ea3e2c4d36178bd03395`, aws-lc-rs `9792ad654a153e6315d43813f20b80bb3b19b8a8`.

## Standards status

| Document | Status on 2026-12-07 | What it defines |
| --- | --- | --- |
| [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) | Published | ML-DSA in X.509: OIDs `id-ml-dsa-44/65/87` (2.16.840.1.101.3.4.3.17/18/19), parameters absent, SPKI and PKCS#8 private key forms |
| [draft-ietf-tls-mldsa-06](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/) | RFC Editor queue, state Blocked | ML-DSA in TLS 1.3: `mldsa44` 0x0904, `mldsa65` 0x0905, `mldsa87` 0x0906. [IANA](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-signaturescheme) has registered these codepoints, Recommended N. TLS 1.2 is forbidden. |
| [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html) | Published November 2026 | Composite ML-DSA in X.509. `id-MLDSA65-ECDSA-P256-SHA512` is 1.3.6.1.5.5.7.6.45, label `COMPSIG-MLDSA65-ECDSA-P256-SHA512`, pre-hash SHA-512. The ML-DSA component signs with context string = the label. |
| [draft-ietf-tls-composite-mldsa-00](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | TLS WG Last Call | Composite ML-DSA in TLS 1.3. `mldsa65_ecdsa_secp256r1_sha512` is `TBD2`: no codepoint is assigned, and IANA lists 0x0907–0x0910 as unassigned. TLS uses an empty composite context string. TLS 1.2 is forbidden. |

## Component findings

### aws-lc-rs and AWS-LC

- Pure ML-DSA is stable API in aws-lc-rs 1.19.0: `signature::ML_DSA_65` verifies and `ML_DSA_65_SIGNING` with `PqdsaKeyPair` signs. Sizes: public key 1,952 bytes, signature 3,309 bytes.
- `PqdsaKeyPair::from_pkcs8` accepts the RFC 9881 seed, expanded and both forms. `to_pkcs8v1` writes the seed form only.
- Signing and verification always use an empty context string. Context strings are requested in [aws-lc-rs#1079](https://github.com/aws/aws-lc-rs/issues/1079) and proposed behind `unstable` in [aws-lc-rs#1340](https://github.com/aws/aws-lc-rs/pull/1340) (open).
- Neither AWS-LC 5.12.0 nor aws-lc-rs 1.19.0, nor either default branch, has a composite ML-DSA algorithm, OID or TLS codepoint. Code and issue searches found no tracking issue.

### rustls

- rustls 0.23.48 defines `SignatureScheme::ML_DSA_44/65/87` with the IANA codepoints.
- The aws-lc-rs provider enables ML-DSA by default since 0.23.44, whose release commit is the merge of [rustls#3249](https://github.com/rustls/rustls/pull/3249) (the 0.23 backport of [rustls#3237](https://github.com/rustls/rustls/pull/3237)). Its `signature_verification_algorithms` map each ML-DSA scheme to the rustls-webpki algorithm, and `any_supported_type` loads an ML-DSA PKCS#8 key as a `SigningKey`. The separate `rustls-post-quantum` crate is no longer needed.
- Both `CertificateVerify` paths work for both roles: a server signs with an ML-DSA leaf, a client signs with an ML-DSA client certificate, and `verify_tls13_signature` verifies either. `SignatureScheme::supported_in_tls13` allows the ML-DSA codepoints. Both drafts forbid TLS 1.2, and controlled links are TLS 1.3 only, so this research didn't check how rustls treats ML-DSA in TLS 1.2.
- Because the default provider already lists ML-DSA, rustls's `WebPkiServerVerifier` on Core's controlled provider accepts an ML-DSA-65 Relay chain today. Core's pinned Endpoint verifier doesn't: it advertises and accepts only `ecdsa_secp256r1_sha256`.
- No composite `SignatureScheme`, signing key or verification algorithm exists in rustls 0.23.48 or on its default branch.

### Quinn

Quinn 0.11.12 passes the rustls `ServerConfig` and `ClientConfig` through unchanged. It doesn't filter signature schemes or certificate types, so ML-DSA works over QUIC without Quinn changes. ML-DSA certificates make the handshake larger: the witness's Endpoint sent about 14.1 KB in 12 datagrams and received about 10.8 KB in 9 or 10 datagrams on loopback (counts vary slightly between runs), with a 5.5 KB Relay leaf and a 5.5 KB Endpoint certificate. This research measured no P-256 baseline, latency, loss or anti-amplification behaviour.

### rcgen

- rcgen generates ML-DSA keys and signs certificates with them under its stable `aws_lc_rs` feature since 0.14.10, whose release commit is the merge of [rcgen#447](https://github.com/rustls/rcgen/pull/447). Core's pinned 0.14.8 needs `aws_lc_rs_unstable`. Generated keys serialize to RFC 9881 seed-form PKCS#8 (54 bytes for ML-DSA-65).
- No released rcgen loads an existing ML-DSA PKCS#8 key. In 0.14.11, `KeyPair::try_from(&PrivateKeyDer::Pkcs8(..))` returns `CouldNotParseKeyPair`, which the witness shows, and `KeyPair::from_pkcs8_der_and_sign_algo(.., &PKCS_ML_DSA_65)` panics with "Unknown SignatureAlgorithm specified!". Core reloads its stored identity key with `KeyPair::try_from` before it signs the in-memory identity certificate. The fix merged on 2026-12-06 ([rcgen#466](https://github.com/rustls/rcgen/issues/466), [rcgen#469](https://github.com/rustls/rcgen/pull/469), [rcgen#470](https://github.com/rustls/rcgen/pull/470)), and the 0.14.12 backport is open ([rcgen#471](https://github.com/rustls/rcgen/pull/471)).
- No rcgen version supports composite keys or signatures.

### x509-parser

x509-parser 0.18.1 parses ML-DSA certificates generically: the witness reads their signature and SPKI algorithm OIDs as 2.16.840.1.101.3.4.3.18 with absent parameters, and the raw SPKI bytes. oid-registry 0.8.1 has no ML-DSA names ([oid-registry#25](https://github.com/rusticata/oid-registry/pull/25), open), and x509-parser can't verify ML-DSA signatures ([x509-parser#264](https://github.com/rusticata/x509-parser/issues/264), [x509-parser#265](https://github.com/rusticata/x509-parser/pull/265), both open). Core uses x509-parser to read the SPKI for `rwid_` and to check file and ACME Relay certificates' DNS names and validity, and never to verify signatures, so neither gap blocks Core. Those paths read fields that don't depend on the signature algorithm. Core's own `endpoint_identity_from_certificate_der` rejects any SPKI that isn't P-256 by design.

### PKCS#8 and SPKI encodings

| Item | ML-DSA-65 ([RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html)) | Composite ML-DSA-65 + P-256 ([RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html)) |
| --- | --- | --- |
| Algorithm OID | 2.16.840.1.101.3.4.3.18, parameters absent | 1.3.6.1.5.5.7.6.45, parameters absent |
| SPKI public key | 1,952-byte raw key; SPKI is 1,974 bytes | ML-DSA public key followed by the 65-byte uncompressed P-256 point |
| PKCS#8 private key | `seed [0]` (32 bytes), `expandedKey`, or `both`; aws-lc-rs writes the seed | 32-byte ML-DSA seed followed by a DER `ECPrivateKey` (RFC 5915) with the `secp256r1` named-curve parameter and no `publicKey` field |
| Signature | 3,309 bytes | ML-DSA signature followed by the DER ECDSA signature |
| TLS SignatureScheme | `mldsa65` 0x0905 | `mldsa65_ecdsa_secp256r1_sha512`, TBD |

`rwid_` is the SHA-256 of the SPKI DER and doesn't depend on the algorithm, so the same derivation would apply to either profile's SPKI.

## Pure ML-DSA-65 witness

[`pq-signatures/witness/`](pq-signatures/witness/) is a standalone Cargo project with its own `Cargo.lock`. It isn't a Core workspace member. It mirrors the Tunnel's shape:

- Both peers use the aws-lc-rs provider restricted to X25519MLKEM768 and TLS 1.3, as `crypto::controlled_*_config_builder` does.
- The Relay requires a client certificate and admits it by the SHA-256 of its SPKI, as `quic::PinnedEndpointCertVerifier` does, but it advertises and accepts only `mldsa65`.
- The Endpoint verifies the Relay's chain with rustls's `WebPkiServerVerifier` against a root store, as `tunnel::config` does. The root CA, the Relay leaf and the Endpoint's self-signed identity certificate are all ML-DSA-65.
- Each verifier records the `CertificateVerify` scheme it checked, and the run fails unless both are `ML_DSA_65` and a stream echoes.
- Two negative cases must fail the handshake on the Relay with a specific TLS alert: a pinned P-256 Endpoint with `certificate_required` (116), and an unpinned ML-DSA-65 Endpoint with `access_denied` (49). Any other failure, such as a setup error or timeout, fails the witness.

Run it from a clean checkout (AWS-LC builds from source, so it needs a C compiler and CMake):

```sh
cd docs/research/pq-signatures/witness
cargo run --release --locked
```

Observed on 2026-12-07 on macOS 27.2.1 arm64, Rust 1.96.0, Apple clang 21.0.0 and CMake 4.4.5. Keys are random per run, so the pin changes:

```text
== Versions
rustls 0.23.48, quinn 0.11.12, rcgen 0.14.11, x509-parser 0.18.1 (see Cargo.lock)

== Encodings
root CA: cert 5485 bytes, signatureAlgorithm 2.16.840.1.101.3.4.3.18 (params: absent), SPKI algorithm 2.16.840.1.101.3.4.3.18 (params: absent), SPKI 1974 bytes, public key 1952 bytes
Relay leaf: cert 5478 bytes, signatureAlgorithm 2.16.840.1.101.3.4.3.18 (params: absent), SPKI algorithm 2.16.840.1.101.3.4.3.18 (params: absent), SPKI 1974 bytes, public key 1952 bytes
Endpoint identity: cert 5453 bytes, signatureAlgorithm 2.16.840.1.101.3.4.3.18 (params: absent), SPKI algorithm 2.16.840.1.101.3.4.3.18 (params: absent), SPKI 1974 bytes, public key 1952 bytes
Endpoint identity PKCS#8: 54 bytes, version 0, algorithm 2.16.840.1.101.3.4.3.18, privateKey form: seed [0], 32 bytes
Endpoint pin (SPKI SHA-256): 3e6d8c459719f84e31260698843980bde17f23e6dd045c44cde552f80b454a2d
rcgen KeyPair::try_from(ML-DSA-65 PKCS#8): error: Could not parse key pair

== Positive: ML-DSA-65 in both directions
TLS 1.3 with X25519MLKEM768: the only version and group either peer offers
ALPN: Some("runewarp-pq-witness")
Relay CertificateVerify scheme, verified by Endpoint: Some(ML_DSA_65)
Endpoint CertificateVerify scheme, verified by Relay: Some(ML_DSA_65)
echoed over a bidirectional stream: "ping"
Endpoint UDP at handshake completion: sent 14144 bytes in 12 datagrams, received 10840 bytes in 10 datagrams

== Negative: P-256 Endpoint identity, pinned
rejected with CertificateRequired: Endpoint: read error: connection lost; Relay: the cryptographic handshake failed: error 116: peer sent no certificates

== Negative: unpinned ML-DSA-65 Endpoint identity
rejected with AccessDenied: Endpoint: read error: connection lost; Relay: the cryptographic handshake failed: error 49: invalid peer certificate: ApplicationVerificationFailure

Witness passed.
```

The P-256 Endpoint sends no certificate because the Relay's CertificateRequest lists only `mldsa65`, so rustls finds no usable client key. In TLS 1.3 the client completes its handshake before the server checks its certificate, so a rejected Endpoint fails later, on its first stream. Depending on timing it sees a lost connection or the Relay's close reason, so the witness checks the Relay's alert instead.

The witness doesn't exercise Core's own builders, the `rwid_` text form, ACME, the Managed HTTP/2 session to a Control server, or handshakes over lossy or 1,200-byte paths.

## Composite blockers

Each item names the smallest upstream change that would remove it. None of them has a tracking issue in the named project on 2026-12-07 unless one is linked.

1. **TLS codepoint.** `mldsa65_ecdsa_secp256r1_sha512` is `TBD2` in [draft-ietf-tls-composite-mldsa-00](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/), which is in WG Last Call. Smallest change: IANA assigns the codepoint, through early allocation or publication. Without it, every implementation would pick its own value, which #348's invariants rule out.
2. **Composite primitive in AWS-LC and aws-lc-rs.** Neither implements RFC 10073. Smallest change: aws-lc-rs ships `MLDSA65-ECDSA-P256-SHA512` signing and verification with PKCS#8 and SPKI parsing, either natively in AWS-LC or in aws-lc-rs from its ML-DSA and ECDSA primitives. The second route needs ML-DSA context strings, because RFC 10073 signs the ML-DSA component with the label as context: [aws-lc-rs#1079](https://github.com/aws/aws-lc-rs/issues/1079), with [aws-lc-rs#1340](https://github.com/aws/aws-lc-rs/pull/1340) open behind `unstable`.
3. **rustls-pki-types and rustls-webpki.** No `AlgorithmIdentifier` for 1.3.6.1.5.5.7.6.45 and no `SignatureVerificationAlgorithm` for it. Smallest change: add the identifier and an aws-lc-rs-backed verification algorithm, as [webpki#523](https://github.com/rustls/webpki/pull/523) did for ML-DSA.
4. **rustls.** No composite `SignatureScheme`, signing key or provider mapping. Smallest change: add the scheme once it has a codepoint, map it in the aws-lc-rs provider's verification algorithms, and let `any_supported_type` load composite PKCS#8 keys, as [rustls#3237](https://github.com/rustls/rustls/pull/3237) did for ML-DSA.
5. **rcgen.** No composite key generation or certificate signing. Smallest change: a `PKCS_MLDSA65_ECDSA_P256_SHA512` signature algorithm backed by the aws-lc-rs primitive. Core needs this for its self-signed identity certificate, and its `runewarp relay cert` command would need it for a self-signed composite Relay certificate.

Core could build composite signing and verification itself on top of rustls's `SigningKey` and verifier traits and aws-lc-rs primitives, but that means custom cryptography and an unassigned codepoint, which #348's invariants rule out. This research didn't build such a demonstration.

## Implications

These are findings for the downstream tickets, not decisions.

### For #423 (PQ participant identity profile)

- Pure ML-DSA-65 participant authentication over the Tunnel works with released rustls 0.23.48, aws-lc-rs 1.19.0 and Quinn 0.11.12, and needs no new crypto provider or Quinn change. Composite can't ship from released code, and its first blocker is an IANA codepoint.
- Core changes the witness implies for an ML-DSA-65 profile: the pinned verifier would advertise and accept `mldsa65`, `endpoint_identity_from_certificate_der` would accept the ML-DSA-65 SPKI, rcgen would move to a release with ML-DSA PKCS#8 import (0.14.12 if [rcgen#471](https://github.com/rustls/rcgen/pull/471) ships), and the Relay identity to Control would follow whatever profile is chosen.
- `rwid_` derivation is algorithm-agnostic over SPKI DER, so its format can stay unchanged for either profile. A new key gives a new `rwid_`, so migration means re-authorizing identities.
- RFC 9881 allows three private-key forms. aws-lc-rs accepts all three and writes the seed form, so a canonical on-disk form would be a Core decision.
- ML-DSA certificates are about 5.5 KB, and the handshake carries about 25 KB in total on loopback. That bears on the existing 1,200-byte path and handshake-budget tests and on QUIC anti-amplification, which this research didn't measure.
- Managed sessions authenticate to a Control server with the same identity keys over HTTP/2 mTLS, so a Control server's TLS terminator would need to accept the chosen profile. This research didn't check any terminator.

### For #422 (PQ authentication of server certificates)

- An Endpoint on Core's current controlled provider already verifies an ML-DSA-65 Relay chain through rustls's `WebPkiServerVerifier`, because the aws-lc-rs provider lists ML-DSA by default. For verification, the limit is which certificates exist and are trusted, not rustls.
- rcgen 0.14.10 and later can sign a self-signed or private-CA ML-DSA-65 Relay certificate for exclusive `ca-file` trust. `runewarp relay cert` generates P-256 today, so it would need a change to produce one. Loading one on the Relay differs by path. File `cert-file`/`key-file` material loads through rustls, which accepts ML-DSA PKCS#8 keys, though this research didn't run that path. Validating an ACME or cached `RelayCertificateSnapshot` re-serializes the key through `rcgen::KeyPair::try_from`, which rejects ML-DSA until the unreleased rcgen fix above ships.
- This research didn't check whether ACME or public CAs issue ML-DSA or composite certificates. Composite Relay certificates have the same blockers as composite identities.

## Sources

- [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html), [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html), [draft-ietf-tls-mldsa](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/), [draft-ietf-tls-composite-mldsa](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/), and the [IANA TLS SignatureScheme registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-signaturescheme) (last modified 2026-11-06).
- Published crate sources at the versions and commits above, especially `rustls/src/crypto/aws_lc_rs/{mod,sign}.rs`, `rustls/src/enums.rs`, `aws-lc-rs/src/pqdsa/key_pair.rs`, `rustls-webpki/src/aws_lc_rs_algs.rs`, `rustls-pki-types/src/alg_id.rs` and `rcgen/src/{key_pair,sign_algo}.rs`.
- The upstream issues and pull requests linked in each section.
