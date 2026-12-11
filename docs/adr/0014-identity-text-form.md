# Identity text form

Superseded by [ADR 0018](0018-identity-text-form-rw1-bech32m.md), which replaces `rwid_` and 64 hex characters with the `rw1` Bech32m form in v0.4. This ADR records the earlier decision.

An identity fingerprint is written as `rwid_` followed by the 64 lowercase hex characters of the SHA-256 digest that [ADR 0009](0009-identity-is-a-pinned-public-key.md) derives from the key's DER SubjectPublicKeyInfo. The whole value must match `rwid_[0-9a-f]{64}`: no surrounding whitespace, uppercase, separators, truncation or other prefix. Every external text boundary uses this one form: `runewarp identity` output, `authorized-identities` in `relay.toml`, Managed snapshot `authorized_identities` and log lines. A CLI line ends with one newline, which is not part of the value.

Bare hex was a coordinated hard break before Core v0.3.0, with no dual parsing, legacy alias or compatibility window. A value that is exactly 64 lowercase hex characters fails with a hint that names the `rwid_` spelling. Static config errors already echo the rejected value, so they show the full corrected value; Managed rejection logs carry field paths but no values, so they name only the prefix to add.

The prefix changes spelling only. The digest, its derivation, the key file and the in-memory representation are unchanged, so existing keys keep their identity: rewrite each pin by adding `rwid_`, with no key rotation or re-enrollment. The prefix tells a public key fingerprint apart from artifact digests, revisions and secrets; it is not a logical Relay or Endpoint ID and grants no authorization.

OpenSSL computes the value without Runewarp:

```sh
openssl pkey -in identity.key -pubout -outform DER | openssl dgst -sha256 -r | awk '{print "rwid_" $1}'
```

[`tests/fixtures/identity/vectors.json`](../../tests/fixtures/identity/vectors.json) publishes a test key, its SPKI, canonical value, two certificates for the key and invalid values with the error each parser must report, so other implementations can check that they agree.

## Considered options

- **Keep bare hex.** Rejected: it has no type tag and looks the same as revision hashes, image digests and other SHA-256 values.
- **Colon or hyphen prefixes** (`sha256:`, `spki-sha256:`, `rwrp:key:`). Rejected: a double-click selects only part of the value, and `sha256:` reads as an OCI content digest. The underscore keeps the value to `[A-Za-z0-9_]`, so it selects whole and needs no quoting in shells, TOML, JSON, URLs or paths.
- **Base64, Base64url, Base32 or Base58.** Rejected: `+ / = -` break selection, case-sensitive encodings need padding and canonicality rules, and OpenSSL and macOS cannot produce Base32 or Base58 in a one-liner.
- **RFC 6920 `ni:`/`nih:`, JWK thumbprints, `did:key` or multihash.** Rejected: they need shell quoting, hash different input or encode the raw key instead of a fingerprint.
- **A checksum (Bech32 or similar).** Rejected: these values are copied, not typed, and a mistyped value already fails to match any pin.
- **`rwrp_` with the full brand.** Rejected in favour of a kind prefix in the style of `pk_`/`sk_`/`cus_`: `rwid_` names what the value is, and future value types get their own prefix.

## Consequences

- Any future shared value, especially a secret, needs its own prefix that cannot be mistaken for `rwid_` and that secret scanners can match.
- Hash agility comes from the prefix. A different digest scheme needs a new prefix and a staged change, because only the digest is pinned and stored, not the public key.
- A Managed snapshot at the 4,096-identity cap grows by about 20 KB. With every Tunnel ID and revision at 128 four-byte characters sent as raw UTF-8, it still fits the 4 MiB snapshot limit; `\u` escapes would not.
- Components that exchange identity text must change together; old and new builds don't interoperate on identity text.
