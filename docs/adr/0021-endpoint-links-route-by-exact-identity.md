# Endpoint links route by exact identity

> [!NOTE]
> Amended by [ADR 0023](0023-persistent-forwards-require-local-pins.md): persistent TCP and UDP Forwards now resolve literal `rw1` keys and local `[peers]` pins only across startup, reloads, and restarts. Control's per-caller directory applies to one-shot `runewarp connect` only.

> [!NOTE]
> Amended by [ADR 0023](0023-persistent-forwards-require-local-pins.md): persistent TCP and UDP Forwards now resolve only literal `rw1` keys and local `[peers]` pins in both Static and Managed mode, never Control's peer directory, across reloads and restarts. Control's directory applies only to one-shot `runewarp connect` calls.

An Endpoint reaches another Endpoint's Service through an **Endpoint link**: a QUIC connection inside a datagram context that one Relay instance pairs between the caller's and the host's Tunnel connections. The caller names the destination by its exact Endpoint identity. Persistent Forwards resolve names only from local `[peers]`, while one-shot `runewarp connect` resolves from `[peers]` first and then Control's per-caller directory, and neither uses DNS. The Relay places the link only on a joined connection of that exact key, after checking an explicit caller grant on the host's Tunnel, and never stitches links across Relays.

The link's own TLS 1.3 handshake pins both keys: the caller accepts only the key it resolved, and the host only the caller the Relay announced. The Service name travels inside that encrypted link, so the Relay sees keys, timing and sizes, never the alias, Service, backend or bytes. The host checks the Service and its own `allow-peers` before contacting a backend, and answers an unknown Service, a denied caller and a missing transport the same way. The Relay answers an unknown, denied and offline destination the same way too.

Two independent layers authorize every flow: the Relay's caller grant for the Tunnel, and the host Service's `allow-peers`. Neither implies the other, and a link in one direction grants nothing in the other.

## Considered options

- **Route by Service name or hostname at the Relay.** Rejected: the Relay would learn private Service names, and two hosts offering the same name could be confused. An exact key cannot be.
- **Trust Control's directory for inbound names.** Rejected: only local names may authorize inbound traffic, so a Control compromise cannot grant itself access to a host.
- **Separate per-role connections or a dedicated data path.** Rejected: one primary Tunnel connection per Relay address carries Visitors, hosted links and calls, which keeps admission, drain and coverage in one place.
- **A persistent trust store of seen keys.** Rejected for now: a literal key or an independently maintained local pin gives continuity across processes without new state on disk.

## Consequences

- An unpinned one-shot `runewarp connect` in Managed mode trusts Control for the key. Operators who need independent assurance compare fingerprints out of band and pin keys in `[peers]` or pass a literal `rw1` key.
- Persistent Forwards never consult Control's directory at startup, on directory updates, on reload, or across restarts (see [ADR 0023](0023-persistent-forwards-require-local-pins.md)): removing a local pin stops the Forward immediately until an explicit local rebind supplies a key again.
- Packets on a link are opaque to the Relay, so size limits are proven end to end with padded checks rather than inferred from Relay counters.
