# Public QUIC shared-listener classification

This is a research record for [#176](https://github.com/runewarp/runewarp/issues/176), part of the Public QUIC map [#114](https://github.com/runewarp/runewarp/issues/114). It asks whether one public `443/udp` listener on a Relay can privately and reliably tell authenticated Runewarp H3 Tunnel connections (Endpoint to Relay, WebTransport over HTTP/3) apart from ordinary Visitor QUIC, using only what a passthrough Relay may read from QUIC Initial and TLS ClientHello metadata. It records findings and decides nothing. Feeds the trust and privacy grilling [#178](https://github.com/runewarp/runewarp/issues/178) and routing [#179](https://github.com/runewarp/runewarp/issues/179).

Checked on 2026-12-07 against the primary specs listed under [Sources](#sources). Items marked "not re-fetched" come from prior knowledge of the spec and need a recheck before anyone relies on them.

## Verdict

Yes, for Visitor QUIC v1 and v2 with a plaintext ClientHello that fits in its Initial CRYPTO data, but classification is not the security boundary and should not be treated as one.

- Classification is a routing hint. The Tunnel's authentication stays with its own TLS stack (pinned-identity mTLS, [#254](https://github.com/runewarp/runewarp/issues/254)), so a Visitor misclassified as a Tunnel fails the handshake and a Tunnel misclassified as a Visitor is relayed opaquely and fails at the Endpoint side. Neither grants access.
- The shared listener has three real weak points: ALPN cannot tell the two apart, ECH hides SNI and ALPN, and post-handshake routing cannot rely on Connection IDs that the Relay does not control.
- Recommendation for the grilling: keep the Tunnel listener on a separate UDP port unless an operator constraint forces sharing. If sharing is required, classify only on an explicit Tunnel marker in the Initial (SNI on a Relay-reserved name, plus a Runewarp-specific ALPN instead of `h3`), default everything else to Visitor only when a Public hostname route exists, and drop the rest silently.

## Why ALPN alone fails

The Tunnel keeps ALPN `h3` ([#254](https://github.com/runewarp/runewarp/issues/254), "The connection keeps ALPN `h3`"). HTTP/3 selects `h3` in the TLS handshake ([RFC 9114 section 3.2](https://www.rfc-editor.org/rfc/rfc9114.html)). Ordinary browsers offer `h3` too, so ALPN cannot separate a Tunnel from a browser Visitor. A Runewarp-specific ALPN token would separate them, but it is visible to any observer and can be copied by a Visitor. That is acceptable for routing, because the Tunnel's own mTLS still rejects it, but it means the marker is not a secret.

## Initial packets and decryption

- Initial keys derive from the client's Destination Connection ID with a public, version-specific salt: "the Destination Connection ID in the Initial packet sent by the client" is the IKM ([RFC 9001 section 5.2](https://www.rfc-editor.org/rfc/rfc9001.html)).
- RFC 9001 section 5 says these packets have no confidentiality or integrity against anyone who knows the derivation, which is everyone. Relays can therefore read the ClientHello in Initial packets without holding any key.
- Decryption is cheap: HKDF, AEAD, and header protection on one datagram. Feasibility is not the constraint; policy is.
- The Relay must not decrypt Visitor 1-RTT traffic, and it has no reason to. Only Initial CRYPTO data is read.
- Privacy: the Relay already has to see plaintext SNI on the TCP path for Public hostname routing, so reading SNI from Initial adds no new exposure class. It does add a new one for QUIC if the Relay logs it, so logging rules belong in #178.

## Version handling

- QUIC v1 is `0x00000001` ([RFC 9000 section 15](https://www.rfc-editor.org/rfc/rfc9000.html), not re-fetched for this line).
- QUIC v2 is `0x6b3343cf`, with its own Initial salt, and it changes the long-header packet type bits: Initial `0b01`, 0-RTT `0b10`, Handshake `0b11`, Retry `0b00` ([RFC 9369 sections 3.1-3.3](https://www.rfc-editor.org/rfc/rfc9369.html)). The classifier must map the type bits per version, not assume v1 values.
- RFC 9369 section 4 says v2 is a compatible version of v1 and that endpoints supporting both SHOULD use compatible version negotiation to avoid a round trip.
- Unknown versions: RFC 8999 gives the version-invariant fields only (long-header bit, Version, DCID and SCID lengths) ([RFC 8999 sections 5-6](https://www.rfc-editor.org/rfc/rfc8999.html)). Without a known salt the Relay cannot decrypt Initial, so an unknown version cannot be classified by its ClientHello. The safe default is to treat it as Visitor-opaque or drop it, decided in #178. It must never be classified as Tunnel.
- RFC 8999 section 6 says an endpoint "might send" Version Negotiation for an unsupported version; it does not require it. Short-header packets never trigger it.
- RFC 8999 section 6 also says an endpoint "MUST ignore a packet that contains no Supported Version fields", which covers malformed VN-shaped input.
- The Relay should not generate Version Negotiation for the Visitor path. Visitor VN is produced by the Local backend and passes through opaquely. For the Tunnel listener, the Relay answers only versions it supports and drops the rest.

## Retry

- A Retry from the Local backend is an opaque Visitor packet and passes through. The Relay does not need to parse it, but it must route the client's next Initial correctly.
- After Retry the client uses the Retry's SCID as its new DCID and derives new Initial keys from it ([RFC 9000 section 17.2.5](https://www.rfc-editor.org/rfc/rfc9000.html), not re-fetched; the key derivation is [RFC 9001 section 5.2](https://www.rfc-editor.org/rfc/rfc9001.html)). Classification therefore has to run on each Initial with its own DCID, and the Relay needs to bind the new DCID to the same Visitor association.
- Retry integrity and packet protection (RFC 9001 section 5.8, not re-fetched) do not help a passthrough Relay. It cannot forge or check the tag without the ODCID, and it has no need to.
- A Relay-issued Retry would terminate address validation at the Relay and break passthrough. Do not do that.

## Initial ClientHello spanning packets

- A ClientHello can span several Initial packets and datagrams, with CRYPTO frames at increasing offsets ([RFC 9000 section 19.6](https://www.rfc-editor.org/rfc/rfc9000.html) and section 7; not re-fetched). Post-quantum key shares make this common: a hybrid ClientHello can exceed one 1,200-byte datagram.
- Classification must reassemble CRYPTO data across datagrams keyed by DCID, with bounded buffering, a per-DCID timeout, and a cap on the number of pending classifications. The first datagram alone is not enough for those clients.
- A Visitor whose ClientHello never completes in the buffer is classified as unknown, which triggers the fail-closed rule below.

## Coalesced packets

- Senders MUST NOT coalesce packets with different Connection IDs into one datagram. Receivers may route on the first packet, must ignore later packets whose DCID differs, and must process coalesced packets ([RFC 9000 section 12.2](https://www.rfc-editor.org/rfc/rfc9000.html), quoted from the fetched text).
- The classifier should read the first long-header packet in the datagram and check that its DCID matches the rest of the coalesced packets.
- Initial plus 0-RTT or Handshake coalescing (same DCID) is ordinary, so the classifier must skip non-Initial long-header types without treating them as unknown.

## ECH

- ECH is RFC 9849, published March 2026 (previously draft-ietf-tls-esni) ([RFC 9849](https://www.rfc-editor.org/rfc/rfc9849.html), via the datatracker page).
- The outer ClientHello carries `public_name` in SNI, and the inner ClientHello, which holds the real SNI and ALPN, is encrypted ([RFC 9849 sections 1, 6.1](https://www.rfc-editor.org/rfc/rfc9849.html)).
- When the server cannot decrypt the inner hello it continues with the outer one (section 7.1). For a passthrough Relay that means the Relay sees only `public_name`.
- Consequence for the Relay: an ECH Visitor cannot be routed by Public hostname at all. Its SNI is the Relay's `public_name` or a placeholder. It can only reach a Catch-all Service, or be dropped. This is the same limit TCP has, and it has to be stated in the routing design rather than discovered later.
- A Tunnel should never rely on ECH. Tunnel connections are Runewarp-to-Runewarp, so the Tunnel ClientHello should not use ECH, and the Relay should reject a Tunnel-marked ClientHello that carries an ECH extension.

## Post-handshake routing

- Short-header packets carry only the DCID and no SNI ([RFC 9000 section 5.2](https://www.rfc-editor.org/rfc/rfc9000.html), checked in the fetched text: short headers carry a DCID "immediately following the first byte"). Routing after the handshake must use a connection-ID or 4-tuple table built during classification.
- The Relay does not choose CIDs for passthrough Visitors. The Local backend does. The Relay can learn the first SCID from the server's Initial, but later CIDs arrive in 1-RTT NEW_CONNECTION_ID frames, which are encrypted. The Relay cannot track them.
- Consequence: a CID-only table breaks on CID rotation. The workable primary key is the Visitor's 4-tuple mapped to an association, as the Public QUIC design already assumes ([#252](https://github.com/runewarp/runewarp/issues/252) association IDs). Then NAT rebinding or a changed source port breaks the mapping, which is the open migration risk below.
- Stateless reset: RFC 9000 section 5.2 says endpoints "can send a Stateless Reset" for packets not attributable to a connection ([RFC 9000 section 5.2](https://www.rfc-editor.org/rfc/rfc9000.html), fetched text). The Relay must not generate its own stateless resets for unattributed Visitor packets, because that answers as the Visitor's backend. Unattributed packets are dropped.
- Anti-amplification: a Relay that answers before the address is validated can amplify. Visitor responses come from the Local backend, so the Relay adds no new amplification as long as it sends nothing of its own pre-validation. Any Relay-originated response (drop notices, resets) must stay inside the 3x budget (RFC 9000 section 8.1, not re-fetched).

## Fail-closed behavior

- Positive Tunnel classification only. A datagram is a Tunnel connection only if it matches the explicit Tunnel marker. Everything else is Visitor or dropped.
- Visitor classification requires a Public hostname route. A Visitor with no parseable SNI, an unknown version, a too-large or never-completing ClientHello, a malformed Initial, or an ECH outer hello with no Catch-all route is dropped silently. Silence is the fail-closed answer; it avoids leaking that the listener parsed the packet.
- Malformed Initial must not reach a stateful table. Bound the table by count and time, and never allocate per-datagram state before the first Initial header parses.
- Logs and metrics must not record SNI or DCIDs for dropped traffic by default. #178 owns that.

## Load balancers and self-hosted Core

- QUIC-LB is still a working-group draft, not an RFC: draft-ietf-quic-load-balancers-22, Proposed Standard intent, "I-D Exists" with no telechat date, last updated 2026-10-23 ([datatracker](https://datatracker.ietf.org/doc/draft-ietf-quic-load-balancers/)).
- It encodes a server ID into CIDs the server generates. Config bits are the first three bits of the CID; config `0b111` is reserved; a CID is "unroutable" when its config matches no active configuration, is too short to decode, or maps to no active server (draft sections 3.1, 4.1). Nonce must be at least 4 octets, server ID at least 1, sum at most 19 (section 5.3).
- The draft's routing steps fall back to 4-tuple tables when a DCID is not routable (section 4.2). A client-chosen Initial DCID cannot carry a server ID before the server picks its CID, so Initial routing depends on the fallback path or on load-balancer state. The fetched text did not contain the Initial-routing requirement, so this line is inferred from section 4.2 and needs a direct check.
- A plain UDP load balancer in front of several Relays hashes on the 4-tuple. That is correct until NAT rebinding or ECMP reshuffles a flow. Any Relay pool needs either sticky 4-tuple affinity or a QUIC-LB encoding that the Local backends can produce. Local backends are arbitrary servers, so the Relay cannot require QUIC-LB from them.
- Cross-Relay migration of a Visitor connection is out of scope ([#114](https://github.com/runewarp/runewarp/issues/114)). Keep the Visitor pinned to one Relay for its lifetime.

## Existing implementations

- nginx `ngx_stream_ssl_preread` extracts SNI and ALPN from ClientHello without terminating TLS, and its docs describe TCP-style `listen` only; the fetched page says nothing about UDP or QUIC Initial parsing ([nginx stream ssl_preread](https://nginx.org/en/docs/stream/ngx_stream_ssl_preread_module.html)). Treat nginx as having no documented QUIC SNI routing.
- HAProxy: the QUIC docs URL redirected and the redirected fetch returned 404, so this is not verified here. Recheck directly before citing.
- Envoy: the TLS inspector and filter-chain SNI matching are documented for TCP ([Envoy matching filter chains](https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/advanced/matching/matching_listener), [TLS Inspector](https://www.envoyproxy.io/docs/envoy/latest/configuration/listeners/listener_filters/tls_inspector)). A search found no QUIC inspector, but that is not proof of absence. Not verified.
- Cloudflare, quinn, and Caddy: not verified in this pass. Do not cite them for QUIC SNI routing until checked against their source.
- An IFIP Networking 2026 paper describes the closest design: a control-plane analyzer decodes the Initial ClientHello, selects a backend by SNI, and steady state runs on CIDs, with generic L4 UDP forwarding called insufficient for connection semantics ([IFIP Networking 2026 paper](https://dl.ifip.org/db/conf/networking/networking2026/1571248359.pdf), read via search summary, not re-fetched in full). It supports the same split this doc recommends.
- A Traefik community thread reports a client falling back from QUIC to TCP and breaking TCP SNI passthrough ([Traefik forum](https://community.traefik.io/t/tcp-passthrough-routing-failing-when-falling-back-from-quic-to-tcp/29803.md)). It is anecdotal and relevant to the Visitor's fallback behavior, not to Runewarp directly.

## Open risks

- Shared-listener ALPN is not private: the Tunnel marker is visible. Choose between a Runewarp ALPN and a separate port in #178.
- ECH Visitors cannot be routed by Public hostname. Confirm the Catch-all or drop behavior in #179.
- Post-handshake routing without CID control breaks on NAT rebinding and CID rotation. Decide the migration story (or its absence) in #179.
- Post-quantum ClientHellos span several Initial datagrams. Reassembly is needed and must be bounded.
- Version coverage for future QUIC versions depends on a new salt and type-bit map. Fail closed for unknown versions.
- Multi-Relay pools need 4-tuple affinity or QUIC-LB, and QUIC-LB is still a draft.
- Not verified: Retry and anti-amplification detail from RFC 9000 sections 8.1, 10.3, 17.2.5; RFC 9001 section 5.8; the QUIC-LB Initial-routing requirement; Envoy, HAProxy, Cloudflare, quinn, and Caddy behavior. These need one more pass before the design is final.

## Sources

- [RFC 9000 (QUIC transport)](https://www.rfc-editor.org/rfc/rfc9000.html): sections 5.1, 5.2, 6 (via RFC 8999), 12.2, 14.1, 17.2.2 fetched; 8.1, 10.3, 17.2.5 not re-fetched.
- [RFC 9001 (QUIC-TLS)](https://www.rfc-editor.org/rfc/rfc9001.html): sections 5 and 5.2 fetched; 5.8 not re-fetched.
- [RFC 8999 (version-invariant QUIC)](https://www.rfc-editor.org/rfc/rfc8999.html): sections 5-6 fetched.
- [RFC 9369 (QUIC v2)](https://www.rfc-editor.org/rfc/rfc9369.html): sections 3-4 fetched.
- [RFC 9114 (HTTP/3)](https://www.rfc-editor.org/rfc/rfc9114.html): section 3.2 fetched.
- [RFC 9849 (TLS ECH)](https://www.rfc-editor.org/rfc/rfc9849.html): sections 1, 3.2, 6.1, 7.1 fetched via the datatracker summary.
- [draft-ietf-quic-load-balancers-22](https://datatracker.ietf.org/doc/draft-ietf-quic-load-balancers/): sections 3-5 fetched; Initial-routing text absent from the fetched part.
- [nginx ssl_preread](https://nginx.org/en/docs/stream/ngx_stream_ssl_preread_module.html), [Envoy matching](https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/advanced/matching/matching_listener), [Envoy TLS Inspector](https://www.envoyproxy.io/docs/envoy/latest/configuration/listeners/listener_filters/tls_inspector), [IFIP 2026](https://dl.ifip.org/db/conf/networking/networking2026/1571248359.pdf), [Traefik forum](https://community.traefik.io/t/tcp-passthrough-routing-failing-when-falling-back-from-quic-to-tcp/29803.md).
