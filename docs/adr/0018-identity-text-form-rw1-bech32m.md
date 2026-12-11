# Identity text form `rw1` Bech32m

Accepted under [Public QUIC - Spec: Config and identity cutover](https://github.com/runewarp/runewarp/issues/532). This supersedes [ADR 0014](0014-identity-text-form.md).

An identity fingerprint is written as Bech32m ([BIP 350](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki)) with human-readable part `rw`: `rw1` followed by 58 lowercase characters, 61 in all. The 52 data characters carry the 32-byte SHA-256 digest that [ADR 0009](0009-identity-is-a-pinned-public-key.md) derives from the key's DER SubjectPublicKeyInfo, with 4 zero padding bits, and the last 6 are the checksum. Endpoint and Relay identities share the form and one parser. Every external text boundary uses it: `runewarp identity` output, `authorized-identities` in `relay.toml`, Managed snapshot `authorized_identities` and log lines.

The parser matches the whole value, with no trimming or case folding, and checks in a fixed order so every implementation reports the same error: exactly 61 characters, then the `rw1` prefix, then the lowercase Bech32 charset, then the Bech32m checksum (classic Bech32 fails), then zero padding bits, then a 32-byte payload. The error kinds are missing prefix, wrong length, invalid character, bad checksum and non-zero padding. Core uses the `bech32` crate for the checksum and wraps it with these rules, because the crate accepts uppercase and splits on the last `1`.

The change is a hard break in v0.4, the same lockstep release as hybrid post-quantum key exchange. There is no dual parsing, legacy alias, hint or converter: an `rwid_` value fails the ordinary `rw1` error. Keys, digests and their derivation don't change, so no key is rotated; operators get each new value from `runewarp identity show`. [`tests/fixtures/identity/vectors.json`](../../tests/fixtures/identity/vectors.json) publishes a test key, its SPKI, canonical value, two certificates and invalid values with the error kind each parser must report.

## Considered options

- **Keep `rwid_` and 64 hex characters (ADR 0014).** We shipped it in v0.3 and dropped it. At 69 characters it does not fit a 63-character DNS label, and it has no checksum, so a mistyped value fails only as an unknown key. ADR 0014 rejected a checksum because values are copied, not typed, but Relay operators now type values handed to them by Endpoint operators, and Forward mode puts identities in more places.
- **Classic Bech32 (BIP 173).** Rejected: its checksum misses `q` characters inserted or deleted just before a final `p`; Bech32m fixes that.
- **Base32 or Base58 without a checksum.** Rejected: shorter than hex but catches no typos, and case or alphabet rules still need a canonical form.
- **A hint or converter from `rwid_`.** Rejected: migration-only code for one release; `runewarp identity show` already prints the new value.

## Consequences

- OpenSSL alone can no longer derive the value in a one-liner. Third-party tools need a Bech32m implementation and should check it against the vectors.
- A Static Relay operator who holds only `rwid_` values for third-party Endpoints must ask each Endpoint operator for its `rw1` value.
- A Control server must send `rw1` values in `authorized_identities` from v0.4, or every Relay snapshot is rejected.
- A different digest scheme needs a new human-readable part and a staged change, because only the digest is pinned and stored, not the public key.
