# Coordinated v1 cutover and contract markers

Forward mode changed the Tunnel and Managed contracts incompatibly: Tunnel connections must join before work, Relay input gained caller grants and optional Visitor hostnames, Endpoint input gained a peer directory, and the Endpoint state document changed shape. We kept the `/v1/tunnel`, `/v1/link` and Managed `/v1/{relay,endpoint}/{events,state}` paths and broke them in place, as one coordinated cutover of Control, Relays and Endpoints with no compatibility mode, aliases, dual publication or downgrade.

Each contract now carries an ordinal marker that both sides require exactly. Tunnel connections offer and select the WebTransport subprotocol `runewarp-tunnel.1` on CONNECT, and the Endpoint opens its control stream only after the Relay selects it. The Managed events request and its success response each carry exactly one `runewarp-contract: 1` header, checked before the session is admitted or any snapshot applies. A participant accepts exactly one value, so an absent, repeated or different marker fails at once instead of half-working. A marker carries no authority and negotiates nothing.

This is an explicit exception to the earlier promise in `managed.md` and `sse.md` that `/v1/` changes stay additive and anything else needs a new path version. That promise was to start with v0.4.0 and is broken here on purpose, before that release. From now on, additions that an older peer can safely ignore stay allowed within one marker. A later incompatible change needs its own explicit decision, a new marker value before either side accepts the new form, and another coordinated cutover. This decision authorizes no future break.

## Considered options

- **New path versions (`/v2/`).** Rejected: operators upgrade every component together anyway, and two path families invite dual publication, which the cutover deliberately avoids.
- **Accept the old contract beside the new one.** Rejected: an old Relay ignores an unknown query and registers a connection as soon as it sees control kind zero, so a marker inside the first snapshot arrives too late. Dual parsing would also keep the retired Static key names alive.
- **A feature name as the marker (`runewarp-contract: forward`).** Rejected: an ordinal lets the next cutover bump it without inventing a name.
- **A custom ALPN.** Rejected: WebTransport subprotocol selection is the standard place, and the ALPN stays `h3`.

## Consequences

- Control, Relays and Endpoints upgrade together. An old Endpoint gets `400` from a new Relay, a new Endpoint fails before its control stream against an old Relay, and either Managed side fails the session against the other's old version. The [upgrade guide](../upgrading-v0.3-to-v0.4.md) gives the order and rollback.
- An old process that stays connected can keep serving its prior grants until it is stopped, so the cutover stops or isolates old serving participants first. A rejected snapshot never counts as a revocation.
- Fixtures in `tests/fixtures/v1-managed/` pin the marker and every changed document.
