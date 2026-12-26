# Controlled links require hybrid key exchange

Tunnel connections between Endpoints and Relays, and Managed sessions from Relays and Endpoints to a Control server, are controlled links, because Runewarp or a Control server runs both ends. They accept only TLS 1.3 with the hybrid post-quantum key exchange group X25519MLKEM768. A peer without it fails the handshake. There is no classical fallback, no transition period and no setting.

Every other link keeps the aws-lc-rs defaults from [ADR 0015](0015-aws-lc-rs-crypto-provider.md). Visitor TLS termination, ACME, OTLP trace export, Relay certificate checks and other outbound HTTPS prefer X25519MLKEM768 and fall back to classical groups, because browsers, CAs and collectors vary. Visitor TLS passthrough is end to end and Runewarp never sees it.

`crypto::controlled_server_config_builder()` and `crypto::controlled_client_config_builder()` build the controlled-link configs. They use the aws-lc-rs provider with `kx_groups = [X25519MLKEM768]` and TLS 1.3 only:

- X25519MLKEM768 is defined only for TLS 1.3, so TLS 1.2 is off.
- With one group, a client lists only that group and sends only its key share. It never offers a classical share a peer could pick, and it refuses a HelloRetryRequest for any other group.
- A server with only the hybrid group finds no common group with a classical-only client and sends `handshake_failure`.
- Cipher suites and signature algorithms stay the provider's TLS 1.3 defaults. `TLS_AES_128_GCM_SHA256`, which QUIC Initial packets use, stays available.

Hybrid key exchange protects recorded traffic against later decryption. It does not change authentication. Participant identities, `rwid_` values, the pinned verifier's P-256 scheme and certificate chains are unchanged.

## Failure reporting

When a handshake fails in a way that may mean a peer lacks TLS 1.3 or X25519MLKEM768, each side names the peer and the requirement:

- A Relay logs `relay tunnel connection failed: Endpoint must support hybrid post-quantum key exchange (TLS 1.3 with X25519MLKEM768); upgrade it if it doesn't`.
- An Endpoint logs `endpoint tunnel connection failed: ... Relay must support hybrid post-quantum key exchange (TLS 1.3 with X25519MLKEM768); upgrade it if it doesn't`.
- A Managed session logs `managed session failed` with `control TLS handshake failed: Control's TLS terminator must support hybrid post-quantum key exchange (TLS 1.3 with X25519MLKEM768); upgrade it if it doesn't`, followed by the TLS error.

The messages state the requirement instead of claiming the cause. A `handshake_failure`, `protocol_version` or `insufficient_security` alert also covers other mismatches, such as cipher suites or signature schemes, so a side that only receives the alert can't be sure. Between Runewarp peers, which share every other TLS 1.3 default, the key exchange policy is the likely cause.

## Considered options

- **Prefer hybrid with classical fallback on controlled links.** Rejected: an attacker who can interfere with the handshake, or a misconfigured peer, would silently get classical key exchange. Both ends are Runewarp or a Control server, so fallback buys nothing once they are upgraded.
- **A transition period or a setting to allow classical groups.** Rejected: Runewarp is pre-1.0, breaking changes are accepted, and operators should never choose algorithms.
- **Offer X25519MLKEM768 and X25519 and reject X25519 after the handshake.** Rejected: it sends a classical key share for nothing and fails later and less clearly.
- **Higher-security hybrids such as SecP384r1MLKEM1024.** Deferred: no evidence requires them yet, and X25519MLKEM768 is the widely deployed group.

## Consequences

- Endpoints, Relays and Control servers upgrade together. A 0.3 Endpoint or Relay can't connect to an upgraded peer, and rollback means downgrading both peers.
- A Control server's TLS terminator must support TLS 1.3 with X25519MLKEM768 and must be upgraded before its Relays and Endpoints.
- The hybrid ClientHello is larger than one 1,200-byte QUIC Initial datagram, so it spans two. A test drops the first Initial on a 1,200-byte path and checks that the handshake still completes within the existing handshake budget. Handshake datagram count, latency, CPU and memory on loopback did not change measurably against the previous default groups.

## Amendment, 14 December 2026

Endpoint links are controlled links too: Runewarp runs both ends. Their inner QUIC uses the same TLS 1.3 and X25519MLKEM768-only builders, with no SNI and no 0-RTT, so the Relay forwarding them cannot downgrade the key exchange. The hybrid inner Initial is one reason a link needs a 1,247-byte inner packet and fails on a minimum 1,280-byte IPv6 path where Visitor TCP still works; see [protocol](../protocol.md#size-checks).

## Amendment, 26 December 2026

Native management requests made by `runewarp cloud` are controlled links too: Runewarp runs the CLI and managed Runewarp runs the HTTPS edge. Metadata discovery (`/.well-known/oauth-authorization-server`) and RFC 8628 device authorization requests use `crypto::controlled_client_config_builder()` with TLS 1.3 and X25519MLKEM768 only and fail closed against a classical-only peer. When a handshake fails in a way that may mean the server lacks TLS 1.3 or X25519MLKEM768, the CLI reports `management TLS handshake failed: the management server's TLS terminator must support hybrid post-quantum key exchange (TLS 1.3 with X25519MLKEM768); upgrade it if it doesn't`, followed by the TLS error.
