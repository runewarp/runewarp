# Visitor associations over Tunnel datagrams

Accepted under [Public QUIC - Spec: Public QUIC passthrough](https://github.com/runewarp/runewarp/issues/540), after [ADR 0020](0020-shared-tunnel-and-visitor-quic-socket.md) put Visitor QUIC on the Tunnel socket.

A QUIC Visitor is a UDP flow, and neither the Relay nor the Endpoint can see when its QUIC connection starts or ends. The Relay carries it as a **Visitor association**: one Visitor flow on one Tunnel connection, from the Relay's table entry to a UDP socket at the Endpoint.

- **Datagrams on the session that exists.** Each Visitor UDP payload travels whole in one WebTransport datagram on the Tunnel connection's session, after a varint context ID. Loss and reordering stay visible to the Visitor's own QUIC, which recovers from them.
- **One context-ID namespace per Tunnel connection.** The Relay allocates every ID, from 1 upward, and never reuses one. An ID is allocated and its `association_open` queued under one lock, ahead of the single control writer, so opens arrive in ID order. The Endpoint keeps one high-water mark, which only a valid open for the next ID advances. A datagram above the mark arrived early and waits briefly, and one at or below it with no live association is stale and drops. Links between Endpoints will later take their IDs from the same namespace and the same mark.
- **No accept.** Datagrams follow the open at once. The Endpoint answers only to refuse (`association_reject`) or to end (`association_close`). Waiting for an accept would add a Tunnel round trip to every Visitor handshake and make the Relay buffer meanwhile.
- **Two states at the Relay.** An association is *unconfirmed* until the Visitor sends a short-header packet, which an honest client can only do after the backend answered. Unconfirmed associations get a short fixed lifetime and small caps, also per source address, because an attacker with a spoofed address can create them. Confirmed ones get an idle timeout and a large cap. The state is accounting only: the blind Relay cannot authenticate the packet, so it never gates traffic. The backend answers before confirmation, and its own anti-amplification limit holds end to end.
- **Drain waits for associations.** An association counts as Visitor work on its Tunnel connection, like a Visitor stream, so a withdrawn or draining connection sends `drain` only after its associations end. A Visitor that goes away without a word ends by going idle.
- **Exhaustion replaces the connection.** A connection whose last context ID is used keeps its associations and takes no new ones. Both peers know the limit, so nothing is signalled: the Relay stops placing there, and the Endpoint withdraws the connection and opens another at once.
- **No capability message.** Relays and Endpoints upgrade together ([ADR 0007](0007-webtransport-visitor-streams.md)), so both always know these messages. The session's datagram ceiling is what decides whether a connection can carry a Visitor.

## Considered options

- **One WebTransport stream per Visitor.** Rejected: a stream retransmits and orders what QUIC already retransmits and orders, so one lost packet would stall the Visitor and the two loss recoveries would fight.
- **The Visitor's connection ID as the key.** Rejected: the Relay would have to learn the IDs the backend issues, which are encrypted. The full local and remote tuple needs nothing from the payload. The cost is that a Visitor whose address changes must reconnect.
- **The hostname in every datagram instead of an open message.** Rejected: it spends bytes of a tight MTU on every packet and gives neither side a moment to allocate or refuse.
- **One state with one timeout.** Rejected: a timeout long enough for a quiet Visitor lets spoofed Initials hold table entries for a minute each.

## Consequences

- A Tunnel connection carries Visitor QUIC only once path MTU discovery finds room for a full Initial: 1,200 bytes plus a 4-byte context-ID allowance at the session.
- `web-transport-quinn` starts each datagram with the CONNECT stream ID, where RFC 9297 has the Quarter Stream ID, and delivers every datagram of the connection to its one session. Both are harmless while the session is on stream 0, and both need another look before a second HTTP/3 session shares the connection.
- Two QUIC connections that a client runs to different hostnames from one UDP port share a tuple. The second one's Initials drop, and it falls back as if the network blocked it.
- A lost `association_close` leaves the other side's state until its own idle timeout.
