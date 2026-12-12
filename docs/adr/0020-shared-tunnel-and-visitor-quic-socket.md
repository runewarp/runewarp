# Shared Tunnel and Visitor QUIC socket

Accepted under [Public QUIC - Spec: Public QUIC passthrough](https://github.com/runewarp/runewarp/issues/540).

Visitor QUIC arrives on the same UDP port as Tunnel QUIC, usually 443, so the Relay must tell the two apart on one socket without decrypting either. A demux reads every socket that carries Visitor QUIC and classifies each datagram. Quinn runs on an abstract socket that the demux feeds, and sees only Tunnel datagrams.

- **SNI is the only Tunnel marker.** A fresh Initial is Tunnel QUIC only when its ClientHello SNI equals the Relay hostname. The Relay decrypts the Initial with the version's public Initial keys, which anyone on the path can do, so reading the SNI reveals nothing the Visitor did not already send in the clear. The Relay hostname never routes as a Public hostname, so the two never overlap.
- **Keyed connection ID tags.** Quinn issues 16-byte connection IDs: 8 random bytes followed by the first 8 bytes of HMAC-SHA256 over them. The key is fresh on every start and shared by the demux and Quinn. Every later Tunnel packet carries a Relay-issued DCID, so the demux routes it with one MAC check and no table lookup. A Visitor cannot forge a tag, and a restart invalidates every old tag along with the connections it named.
- **Socket roles.** A shared socket carries both Tunnel and Visitor QUIC and goes through the demux. A Tunnel-only socket keeps direct Quinn ownership with no demux in the path. Every Tunnel socket is shared today. The Tunnel-only role is the seam for listener layouts that split Tunnel and Visitor addresses.
- **Classifier order.** First match wins:
  1. A long header with an unsupported version drops. Tunnel QUIC is v1 only. Visitors may use v1 or v2.
  2. A DCID that validates as a Relay-issued tag goes to Quinn.
  3. A Tunnel handshake route, keyed by source address and the client's original DCID, goes to Quinn. It covers the client's Initial and Handshake packets before it switches to a Relay-issued DCID, and lasts as long as the Tunnel handshake timeout.
  4. A live Visitor association, keyed by the full local and remote address, takes every packet on its tuple. A new ClientHello for another hostname drops instead ([ADR 0021](0021-visitor-associations-over-tunnel-datagrams.md)).
  5. A fresh Initial goes to bounded reassembly per source address and original DCID: 4 datagrams, 16 KiB and 1 s, with global caps on entries and bytes. Relay-hostname SNI goes to Quinn, creates the route in step 3, and replays the buffered datagrams once. Any other SNI goes to Visitor routing, which opens an association or drops the datagrams and counts them. An Initial datagram under 1,200 bytes drops, as does a 0-RTT packet with no route.
  6. Everything else drops.
- **Nothing toward Visitors.** The Relay never sends version negotiation, Retry or a stateless reset toward a Visitor. Every dropped datagram is silent. This limits rule 7 of the [Public QUIC trust and privacy boundary](https://github.com/runewarp/runewarp/issues/178) to Visitor connections: Quinn still sends stateless resets for unknown short-header packets that carry a Relay-issued tag, which only a Tunnel peer from the same process lifetime, or someone who saw its packets, can hold.

## Considered options

- **A separate UDP port for Visitor QUIC.** Rejected as the default: Visitors expect QUIC on 443, and the Relay already owns that port for Tunnels. Socket roles leave room for separate Visitor addresses later.
- **ALPN or a custom transport parameter as the Tunnel marker.** Rejected: SNI is already how the TCP path routes, the Relay already owns its hostname, and a second marker would need to agree with it.
- **A connection ID table instead of keyed tags.** Rejected: the demux would have to track every ID Quinn issues and retires. A keyed tag needs no shared state beyond the key.
- **A demux task that forwards to Quinn over a channel.** Rejected: it adds a copy and a hop to every Tunnel packet, and has to carry the reply source IP, ECN and GRO segment size by hand. Classifying inside the abstract socket's receive call keeps Quinn's metadata as the kernel gave it.

## Consequences

- Every Tunnel connection pays one HMAC per received datagram.
- Tunnel connections need a ClientHello that fits within 4 datagrams and 16 KiB, which a stock QUIC client meets with room to spare.
- Classifier state belongs to one socket. A Tunnel client whose path moves to a different Relay socket mid-handshake fails that handshake and retries.
