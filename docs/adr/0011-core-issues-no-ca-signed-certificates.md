# Core issues no CA-signed certificates

Before v0.3, Runewarp Core ran two private certificate authorities: a Relay CA (`runewarp server cert init|renew|rotate-ca`) and a Service CA (`runewarp client public-cert init|renew|rotate-ca`). Each kept a CA key on disk, stored hostnames for renewal, issued 90-day leaves the operator had to renew, and needed rules for hostname mismatches and CA rotation. From v0.3, Core stops being a CA. The Relay certificate comes from Relay ACME, from operator-supplied `cert-file` and `key-file`, or from `runewarp relay cert`, which writes one self-signed ECDSA P-256 certificate whose only SAN is the Relay hostname, with no CA `basicConstraints` and `notAfter` `99991231235959Z` (RFC 5280 §4.1.2.5, "no well-defined expiration date"). A Terminate-mode Service certificate comes from Endpoint ACME or from that Service's own `cert-file` and `key-file`.

Endpoints trust a self-signed Relay certificate by putting it in `ca-file`. rustls' `WebPkiServerVerifier` accepts a self-signed end-entity certificate (no `basicConstraints`, or `CA:false`) as its own trust anchor for its SAN, rejects a CA certificate presented as the end entity (`CaUsedAsEndEntity`), and rejects other hostnames. `tests/self_signed_relay_trust.rs` pins that behavior.

## Considered options

- **Keep the Relay CA and Service CA, merged into one idempotent `issue` command.** Rejected because it kept CA keys, stored hostnames, renewal, and rotation in Core, which is the complexity this decision removes.
- **Bring-your-own files only.** Rejected for the Relay because a private Relay without ACME would then need an outside tool before first start. One self-signed command covers that case without a CA.
- **A self-signed certificate with a short lifetime.** Rejected because it brings renewal back. With no CA in the chain, rotating means replacing the file Endpoints trust, so a fixed expiry adds work without adding a trust boundary.

## Consequences

- `client.public-cert-dir`, `server.cert-dir`, the CA files, `state/`, and the stored Relay hostname are removed. `runewarp relay cert` refuses to overwrite existing files; rotating means deleting both files and rerunning it, then giving Endpoints the new certificate.
- Relay startup without ACME needs only a certificate whose SAN covers the Relay hostname and a matching key, from any issuer. It no longer verifies a chain or requires a CA certificate in the bundle.
- Operators who need private Service certificates use their own CA tooling, such as `mkcert` or `step`. Runewarp never renews operator-supplied files.
- v0.2 CA-signed Relay and Service certificates keep working as `cert-file` and `key-file`, with the old Relay CA in the Endpoint's `ca-file`, but renewing them becomes the operator's job.
- The Relay certificate stays separate from the Managed Relay identity: Endpoints check the certificate, Control checks the identity.
